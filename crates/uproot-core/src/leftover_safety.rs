//! Decides what may never be offered for removal, whichever scan mode found it.
//!
//! Three kinds of rule. Some locations belong to Windows and are off limits outright. Some
//! folders and keys are containers that everything uses — Program Files, AppData, a file
//! extension's key — which may hold leftovers but may never be removed themselves. And some
//! things belong to another program that is still installed: its folders, and names that match it
//! better than they match the program being removed.
//!
//! The scanner consults this when it builds the list, and the remover consults it again
//! immediately before deleting anything, so an item cannot reach deletion without passing twice.

use std::collections::HashSet;
use std::path::Path;

use crate::backup_trust;
use crate::firewall::FirewallRuleInfo;
use crate::installation;
use crate::installed_program::InstalledProgram;
use crate::path_rules;
use crate::program_names::{self, NameMatch};
use crate::reg_value;
use crate::registry_location::{Hive, RegistryLocation};
use crate::removal_backup;
use crate::text::{ends_with_ic, eq_ic, fold, starts_with_ic};
use crate::uninstaller_analyzer;
use crate::win;

/// The folders a safety policy protects, separated from how they are found so tests can supply their own.
#[derive(Clone, Debug, Default)]
pub struct SafetyRules {
    /// Nothing at or below these may be removed.
    pub protected_trees: Vec<String>,
    /// These folders may not be removed, though what is inside them may.
    pub protected_folders: Vec<String>,
    /// Carve-outs from `protected_trees`: anything strictly below these is allowed.
    pub allowed_within_trees: Vec<String>,
    /// Uproot's own data and the backups it restores from, WGUpdater's included. Nothing at or
    /// below these may be removed: a scan for a program whose name matches a backup's folder would
    /// otherwise offer the backup of its own last removal.
    pub own_trees: Vec<String>,
    /// Keys to treat as environment blocks for PATH entries, besides every account's own
    /// Environment key and the machine-wide one, which always count. Tests supply their own.
    pub environment_keys: Vec<RegistryLocation>,
}

/// Standard subfolders of every Start menu, which belong to Windows rather than to any program.
const START_MENU_SUBFOLDERS: &[&str] = &[
    "Startup",
    "Accessories",
    "Administrative Tools",
    "System Tools",
    "Windows PowerShell",
    "Maintenance",
    "Accessibility",
    "Windows Accessories",
    "Windows Administrative Tools",
    "Windows Ease of Access",
    "Windows System",
    "Windows Tools",
];

impl SafetyRules {
    /// `profile_roots`: every profile folder on the PC. `known_folders`: accounts' own folders
    /// wherever they have been redirected — Documents in OneDrive, say — and their OneDrive
    /// folders, from [`crate::user_profiles::known_folders`]. Standard folders like any other:
    /// never removed themselves, and nothing holding one is either.
    pub fn for_this_machine(profile_roots: &[String], known_folders: &[String]) -> SafetyRules {
        use win::Folder;
        let folder = win::folder;
        let j = |parts: &[&str]| win::join_all(parts);

        let windows = win::windows_directory();
        let program_files = win::env("ProgramW6432").unwrap_or_else(|| folder(Folder::ProgramFiles));
        let program_files_x86 = folder(Folder::ProgramFilesX86);
        let program_data = folder(Folder::CommonApplicationData);
        let system_drive = win::path_root(&windows).unwrap_or_else(|| r"C:\".into());
        let users = win::parent(folder(Folder::UserProfile).trim_end_matches('\\'))
            .map(str::to_string)
            .unwrap_or_else(|| j(&[&system_drive, "Users"]));
        let public_profile = win::env("PUBLIC").unwrap_or_else(|| j(&[&users, "Public"]));
        let common_programs = folder(Folder::CommonPrograms);

        let mut trees = vec![
            windows.clone(),
            j(&[&system_drive, "$Recycle.Bin"]),
            j(&[&system_drive, "System Volume Information"]),
            j(&[&system_drive, "Recovery"]),
            j(&[&system_drive, "Boot"]),
            j(&[&users, "Default"]),
            j(&[&users, "All Users"]),
            j(&[&program_data, "Package Cache"]),
            j(&[&program_data, "regid.1991-06.com.microsoft"]),
            j(&[&program_files, "WindowsApps"]),
            j(&[&program_files, "ModifiableWindowsApps"]),
        ];

        for name in [
            "Windows",
            "Windows Defender",
            "Crypto",
            "Windows NT",
            "Network",
            "Diagnosis",
            "Search",
            "Provisioning",
            "DeviceSync",
            "Vault",
            "IdentityCRL",
            "Spectrum",
            "NetFramework",
            "Windows Security Health",
            "User Account Pictures",
            "Storage Health",
        ] {
            trees.push(j(&[&program_data, "Microsoft", name]));
        }

        for root in [&program_files, &program_files_x86] {
            for name in [
                "Windows Defender",
                "Windows Defender Advanced Threat Protection",
                "Windows NT",
                "Windows Mail",
                "Windows Media Player",
                "Windows Photo Viewer",
                "Windows Portable Devices",
                "Windows Security",
                "Windows Sidebar",
                "WindowsPowerShell",
                "Internet Explorer",
                r"Common Files\microsoft shared",
                r"Common Files\System",
                r"Common Files\Services",
                r"Common Files\SpeechEngines",
            ] {
                trees.push(j(&[root, name]));
            }
        }

        let mut own = vec![
            removal_backup::data_root(),
            removal_backup::legacy_default_root(),
            backup_trust::admin_root(),
            backup_trust::legacy_admin_root(),
            installation::folder(),
        ];

        let mut folders = vec![
            // The folder Uproot runs from: it may hold other things, but it is not a leftover.
            win::app_base_directory(),
            program_files.clone(),
            program_files_x86.clone(),
            j(&[&program_files, "Common Files"]),
            j(&[&program_files_x86, "Common Files"]),
            program_data.clone(),
            j(&[&program_data, "Microsoft"]),
            users.clone(),
            public_profile.clone(),
            folder(Folder::CommonStartMenu),
            common_programs.clone(),
            folder(Folder::CommonDesktop),
            folder(Folder::CommonDocuments),
        ];

        folders.extend(START_MENU_SUBFOLDERS.iter().map(|s| j(&[&common_programs, s])));
        folders.extend(win::drive_roots());

        for name in ["Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos"] {
            folders.push(j(&[&public_profile, name]));
        }

        for profile in profile_roots {
            let roaming = j(&[profile, "AppData", "Roaming"]);
            let local = j(&[profile, "AppData", "Local"]);
            let start_menu = j(&[&roaming, "Microsoft", "Windows", "Start Menu"]);
            let programs = j(&[&start_menu, "Programs"]);
            let quick_launch = j(&[&roaming, "Microsoft", "Internet Explorer", "Quick Launch"]);

            folders.extend([
                profile.clone(),
                j(&[profile, "AppData"]),
                roaming.clone(),
                local.clone(),
                j(&[profile, "AppData", "LocalLow"]),
                j(&[&local, "Programs"]),
                j(&[&local, "Temp"]),
                j(&[&roaming, "Microsoft"]),
                j(&[&local, "Microsoft"]),
                j(&[&roaming, "Microsoft", "Windows"]),
                start_menu.clone(),
                programs.clone(),
                quick_launch.clone(),
                j(&[&quick_launch, "User Pinned"]),
                j(&[&quick_launch, "User Pinned", "TaskBar"]),
                j(&[&roaming, "Microsoft", "Internet Explorer"]),
            ]);

            folders.extend(START_MENU_SUBFOLDERS.iter().map(|s| j(&[&programs, s])));

            own.push(j(&[&local, "Uproot"]));
            own.push(j(&[&local, "WGUpdater", "Uninstall backups"]));

            for name in [
                "Desktop",
                "Documents",
                "Downloads",
                "Music",
                "Pictures",
                "Videos",
                "Favorites",
                "Links",
                "Saved Games",
                "Contacts",
                "Searches",
                "OneDrive",
            ] {
                folders.push(j(&[profile, name]));
            }

            trees.extend([
                j(&[&local, "Microsoft", "Windows"]),
                j(&[&local, "Microsoft", "WindowsApps"]),
                j(&[&local, "Packages"]),
                j(&[&roaming, "Microsoft", "Windows", "Recent"]),
                j(&[&roaming, "Microsoft", "Windows", "SendTo"]),
                j(&[&roaming, "Microsoft", "Windows", "Themes"]),
                j(&[&roaming, "Microsoft", "Windows", "Libraries"]),
                j(&[&roaming, "Microsoft", "Windows", "Network Shortcuts"]),
                j(&[&roaming, "Microsoft", "Windows", "Printer Shortcuts"]),
                j(&[&roaming, "Microsoft", "Windows", "Templates"]),
                j(&[&roaming, "Microsoft", "Protect"]),
                j(&[&roaming, "Microsoft", "Crypto"]),
                j(&[&roaming, "Microsoft", "SystemCertificates"]),
            ]);
        }

        folders.extend(known_folders.iter().cloned());

        SafetyRules {
            protected_trees: trees,
            protected_folders: folders,
            own_trees: own,
            // The all-users Start menu sits inside Windows' own ProgramData folder, but program
            // shortcuts and folders in it are exactly the leftovers worth removing.
            allowed_within_trees: vec![common_programs],
            environment_keys: Vec::new(),
        }
    }
}

/// What another installed program lays claim to: its folders and its names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramClaim {
    pub display_name: String,
    pub folders: Vec<String>,
    pub names: Vec<String>,
}

impl ProgramClaim {
    pub fn new(display_name: impl Into<String>, folders: Vec<String>, names: Vec<String>) -> Self {
        Self { display_name: display_name.into(), folders, names }
    }

    pub fn from_program(program: &InstalledProgram) -> ProgramClaim {
        let mut folders: Vec<String> = Vec::new();
        let mut add = |path: Option<&str>| {
            if let Some(normalized) = path.and_then(path_rules::normalize)
                && !folders.iter().any(|f| eq_ic(f, &normalized))
            {
                folders.push(normalized);
            }
        };

        add(program.install_location.as_deref());
        add(program.value("Inno Setup: App Path"));

        // The folders its own executables sit in, unless those are shared system locations that
        // prove nothing about ownership: msiexec lives in System32, Burn caches in Package Cache.
        let icon = program.display_icon.as_deref().map(|i| i.split(',').next().unwrap_or(i));
        for command in [program.uninstall_string.as_deref(), icon] {
            let Some(exe) = path_rules::command_executable(command) else { continue };
            if is_shared_executable_location(&exe) {
                continue;
            }
            add(uninstaller_analyzer::program_folder_from_executable(&exe).as_deref());
        }

        let names = program_names::product_names(
            Some(&program.display_name),
            program.publisher.as_deref(),
            program.install_location.as_deref(),
            &[],
        );
        ProgramClaim { display_name: program.display_name.clone(), folders, names }
    }
}

pub(crate) fn is_shared_executable_location(executable: &str) -> bool {
    let windows = win::windows_directory();
    let program_data = win::folder(win::Folder::CommonApplicationData);
    let temp = std::env::temp_dir().to_string_lossy().into_owned();

    path_rules::is_within(executable, &windows)
        || path_rules::is_within(executable, &win::join(&program_data, "Package Cache"))
        || path_rules::is_within(executable, &win::join(&program_data, "Microsoft"))
        || path_rules::is_within(executable, &temp)
}

/// The outcome of checking a candidate name against every other installed program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameVerdict {
    pub blocked: bool,
    pub note: Option<String>,
}

impl NameVerdict {
    pub const CLEAR: NameVerdict = NameVerdict { blocked: false, note: None };
}

/// Why something must be kept, and how firmly.
///
/// An absolute verdict is a floor nobody can override: Windows itself, the standard folders and
/// keys every program shares, and anything the removal could not be contained to. The rest —
/// another program's folder, a name that matches another program better, a service whose program
/// cannot be identified — are judgements a person may overrule, having been warned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyVerdict {
    pub reason: String,
    pub absolute: bool,
    /// The installed programs whose things this would take, when that is the reason. A person who
    /// overrides protection is shown them; the remover checks none has been added since.
    pub claimants: Vec<String>,
}

impl SafetyVerdict {
    pub fn always(reason: impl Into<String>) -> Self {
        Self { reason: reason.into(), absolute: true, claimants: Vec::new() }
    }

    pub fn unless_overridden(reason: impl Into<String>) -> Self {
        Self { reason: reason.into(), absolute: false, claimants: Vec::new() }
    }

    /// The firmer of two verdicts: absolute beats overridable, and either beats none.
    pub fn firmest(a: Option<SafetyVerdict>, b: Option<SafetyVerdict>) -> Option<SafetyVerdict> {
        match (a, b) {
            (None, b) => b,
            (a, None) => a,
            (Some(a), Some(b)) => Some(if b.absolute && !a.absolute { b } else { a }),
        }
    }
}

// ---- Registry rule tables ---------------------------------------------------------------

const PROTECTED_MACHINE_TREES: &[&str] = &[
    "SAM",
    "SECURITY",
    "HARDWARE",
    "BCD00000000",
    "SYSTEM",
    r"SOFTWARE\Microsoft\Windows NT",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows NT",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer",
    r"SOFTWARE\Classes\Installer",
    r"SOFTWARE\Microsoft\Cryptography",
    r"SOFTWARE\Microsoft\Windows Defender",
    r"SOFTWARE\Policies",
    r"SOFTWARE\WOW6432Node\Policies",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Setup",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy",
    r"SOFTWARE\Classes\Local Settings",
];

const PROTECTED_USER_TREES: &[&str] = &[
    r"Software\Policies",
    r"Software\Microsoft\Windows\CurrentVersion\Policies",
    r"Software\Microsoft\Windows\CurrentVersion\Group Policy",
    r"Software\Classes\Local Settings",
    r"Software\Microsoft\Windows\Shell",
    r"Software\Microsoft\Windows NT",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
    "Control Panel",
    "Keyboard Layout",
    "Printers",
    "System",
    "Network",
    "Console",
    "AppEvents",
];

const PROTECTED_KEYS: &[&str] = &[
    "",
    "SOFTWARE",
    r"SOFTWARE\WOW6432Node",
    r"SOFTWARE\Classes",
    r"SOFTWARE\Classes\WOW6432Node",
    r"SOFTWARE\Microsoft",
    r"SOFTWARE\WOW6432Node\Microsoft",
    r"SOFTWARE\Microsoft\Windows",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved",
    r"SOFTWARE\Clients",
    r"SOFTWARE\RegisteredApplications",
    r"SOFTWARE\WOW6432Node\RegisteredApplications",
    "Environment",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer",
];

/// Class keys shared by every program: file types, "*", folders, drives.
const SHARED_CLASS_KEYS: &[&str] = &[
    "*",
    "Directory",
    "Drive",
    "Folder",
    "AllFilesystemObjects",
    "SystemFileAssociations",
    "Applications",
    "Unknown",
    "exefile",
    "lnkfile",
    "batfile",
    "cmdfile",
    "txtfile",
    "htmlfile",
    "http",
    "https",
    "InternetShortcut",
    "CLSID",
    "Interface",
    "TypeLib",
    "AppID",
    "WOW6432Node",
    "Background",
    "DesktopBackground",
    "LibraryFolder",
    "MIME",
    "Protocols",
    "PackagedCom",
];

/// Keys that are only ever containers for other programs' registrations.
const CONTAINER_KEYS: &[&str] = &[
    "shell",
    "shellex",
    "ContextMenuHandlers",
    "PropertySheetHandlers",
    "DragDropHandlers",
    "CopyHookHandlers",
    "ColumnHandlers",
    "IconHandler",
    "OpenWithProgids",
    "OpenWithList",
    "ShellNew",
    "PersistentHandler",
    "Implemented Categories",
    "Content Type",
];

/// Keys in which Windows keeps one value per program, named by the program's path: the names
/// Explorer caches for menus, and the compatibility settings and records. Windows recreates any of
/// them it needs, so a value for a program that is gone is safe to remove — the key itself never is.
pub const USER_TRACE_KEYS: &[&str] = &[
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
];

pub const MACHINE_TRACE_KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
];

const SHARED_DLLS_KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs",
];

fn in_list(list: &[&str], value: &str) -> bool {
    list.iter().any(|item| eq_ic(item, value))
}

/// The machine-wide environment block.
pub fn machine_environment_key() -> RegistryLocation {
    RegistryLocation::machine(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
}

/// The path a trace value is named after, without MuiCache's suffixes.
pub fn traced_path(value_name: Option<&str>) -> Option<&str> {
    let value_name = value_name.filter(|v| !v.is_empty())?;
    for suffix in [".FriendlyAppName", ".ApplicationCompany"] {
        if ends_with_ic(value_name, suffix) {
            return Some(&value_name[..value_name.len() - suffix.len()]);
        }
    }
    Some(value_name)
}

/// The log and source of an event log source key, when that is what the key is.
pub fn event_log_source_of(key: &RegistryLocation) -> Option<(String, String)> {
    if key.hive == Hive::LocalMachine { event_log_source(&key.sub_key) } else { None }
}

/// The log and source names of HKLM\SYSTEM\CurrentControlSet\Services\EventLog\<log>\<source>.
fn event_log_source(relative: &str) -> Option<(String, String)> {
    let segments: Vec<&str> = relative.split('\\').collect();
    (segments.len() == 6
        && eq_ic(segments[0], "SYSTEM")
        && eq_ic(segments[1], "CurrentControlSet")
        && eq_ic(segments[2], "Services")
        && eq_ic(segments[3], "EventLog"))
    .then(|| (segments[4].to_string(), segments[5].to_string()))
}

/// .NET's shared event message file, which any program's event source may use.
pub(crate) fn is_generic_message_file(path: &str) -> bool {
    eq_ic(win::file_name(path), "EventLogMessages.dll")
}

/// A key's path with the user-hive prefix removed, so HKCU\Software\X, HKU\S-1-5-21-…\Software\X
/// and a mounted HKU\Uproot_…\Software\X are judged by the same rules.
fn relative(key: &RegistryLocation) -> (bool, String) {
    match key.hive {
        Hive::CurrentUser => (true, key.sub_key.clone()),
        Hive::Users => {
            let (hive_name, rest) = match key.sub_key.find('\\') {
                Some(i) => (&key.sub_key[..i], &key.sub_key[i + 1..]),
                None => (key.sub_key.as_str(), ""),
            };

            // HKU\<sid>_Classes is that user's Software\Classes.
            if ends_with_ic(hive_name, "_Classes") {
                return (
                    true,
                    if rest.is_empty() { r"Software\Classes".into() } else { format!(r"Software\Classes\{rest}") },
                );
            }

            (true, rest.to_string())
        }
        _ => (false, key.sub_key.clone()),
    }
}

fn is_key_within(relative: &str, tree: &str) -> bool {
    eq_ic(relative, tree) || starts_with_ic(relative, &format!(r"{tree}\"))
}

/// Windows programs that tasks routinely use to run someone else's script. A task running
/// rundll32 or PowerShell is not Windows' task on that account.
fn is_common_host(executable: &str) -> bool {
    matches!(
        win::file_name(executable).to_ascii_lowercase().as_str(),
        "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "msiexec.exe"
            | "conhost.exe"
            | "pwsh.exe"
    )
}

fn join_names(names: &[String]) -> String {
    match names.len() {
        1 => names[0].clone(),
        2 => format!("{} and {}", names[0], names[1]),
        n => format!("{} and {}", names[..n - 1].join(", "), names[n - 1]),
    }
}

// ---- The policy --------------------------------------------------------------------------

pub struct LeftoverSafety {
    rules: SafetyRules,
    /// Other programs' claims, their folders as recorded: commands and values are matched against
    /// that text, the way the program wrote it.
    others: Vec<ProgramClaim>,
    /// The same folders normalized, in the same order, for deciding what is inside what.
    others_normalized: Vec<Vec<String>>,
    protected_folders: Vec<String>,
    protected_folder_keys: HashSet<String>,
}

impl LeftoverSafety {
    pub fn new(rules: SafetyRules, other_programs: impl IntoIterator<Item = ProgramClaim>) -> LeftoverSafety {
        let normalize_all =
            |list: &[String]| -> Vec<String> { list.iter().filter_map(|p| path_rules::normalize(p)).collect() };

        let protected_folders = normalize_all(&rules.protected_folders);
        let protected_folder_keys = protected_folders.iter().map(|f| fold(f)).collect();

        let rules = SafetyRules {
            protected_trees: normalize_all(&rules.protected_trees),
            allowed_within_trees: normalize_all(&rules.allowed_within_trees),
            own_trees: normalize_all(&rules.own_trees),
            protected_folders: protected_folders.clone(),
            environment_keys: rules.environment_keys,
        };

        let mut safety = LeftoverSafety {
            rules,
            others: Vec::new(),
            others_normalized: Vec::new(),
            protected_folders,
            protected_folder_keys,
        };

        // A claim on a protected folder is noise — some installers record C:\ or Program Files as
        // their location — and honouring it would block everything underneath.
        for claim in other_programs {
            let mut kept = Vec::new();
            let mut normalized = Vec::new();

            for folder in &claim.folders {
                let Some(n) = path_rules::normalize(folder) else { continue };
                if safety.is_protected_folder(&n) || safety.is_in_protected_tree(&n) {
                    continue;
                }
                kept.push(folder.clone());
                normalized.push(n);
            }

            safety.others.push(ProgramClaim { folders: kept, ..claim });
            safety.others_normalized.push(normalized);
        }

        safety
    }

    pub fn other_programs(&self) -> &[ProgramClaim] {
        &self.others
    }

    pub fn rules(&self) -> &SafetyRules {
        &self.rules
    }

    pub fn for_this_machine(
        other_programs: &[InstalledProgram],
        profile_roots: &[String],
        known_folders: &[String],
    ) -> LeftoverSafety {
        LeftoverSafety::new(
            SafetyRules::for_this_machine(profile_roots, known_folders),
            other_programs.iter().map(ProgramClaim::from_program),
        )
    }

    // ---- Files and folders ----------------------------------------------------------------

    /// Why a file or folder must not be removed, or None when it may be.
    pub fn check_path(&self, path: &str) -> Option<String> {
        self.judge_path(path).map(|v| v.reason)
    }

    /// Why a file or folder must not be removed, and whether that can be overridden. Windows'
    /// folders, shared standard folders, drive roots and network paths never can; another
    /// installed program's folder can.
    pub fn judge_path(&self, path: &str) -> Option<SafetyVerdict> {
        let Some(normalized) = path_rules::normalize(path) else {
            return Some(SafetyVerdict::always("Not a full local path."));
        };

        // Nothing a program leaves behind lives on a network share, and a UNC spelling of a local
        // folder (\\localhost\C$\Windows) would otherwise match none of the rules below.
        if normalized.starts_with(r"\\") {
            return Some(SafetyVerdict::always("A network path; only local leftovers are removed."));
        }

        if let Some(root) = win::path_root(&normalized)
            && normalized.len() <= root.len()
        {
            return Some(SafetyVerdict::always("A drive root."));
        }

        if self.rules.own_trees.iter().any(|t| path_rules::is_within_normalized(&normalized, t)) {
            return Some(SafetyVerdict::always("Uproot's own files, or the backups it puts removed items back from."));
        }

        if self.is_in_protected_tree(&normalized) {
            return Some(SafetyVerdict::always("Part of Windows or a location Windows manages."));
        }

        if self.is_protected_folder(&normalized) {
            return Some(SafetyVerdict::always("A standard folder that other programs use too."));
        }

        if starts_with_ic(win::file_name(&normalized), "OneDrive")
            && win::parent(&normalized).is_some_and(|parent| self.is_protected_folder(parent))
        {
            return Some(SafetyVerdict::always("A OneDrive folder."));
        }

        // A folder holding a protected one cannot go either, whatever anyone chooses: the protected
        // folder would go with it. The standard folders sit at fixed places inside each other, so
        // this only matters for a path that is not itself one of them. Both lists are normalized
        // already, so a plain prefix test is enough and keeps this cheap on a hot path.
        let prefix = format!(r"{normalized}\");
        if let Some(inside) =
            self.protected_folders.iter().chain(self.rules.protected_trees.iter()).find(|f| starts_with_ic(f, &prefix))
        {
            return Some(SafetyVerdict::always(format!(
                "Contains {inside}, which is part of Windows or a standard folder."
            )));
        }

        if let Some(backups) = self.rules.own_trees.iter().find(|f| starts_with_ic(f, &prefix)) {
            return Some(SafetyVerdict::always(format!(
                "Contains {backups}, where Uproot keeps the backups it puts removed items back from."
            )));
        }

        // Every installed program the folder belongs to or holds, not just the first: overriding
        // protection takes all of them, so all of them are named.
        let mut belongs_to: Vec<String> = Vec::new();
        let mut contains: Vec<String> = Vec::new();

        for (other, folders) in self.others.iter().zip(&self.others_normalized) {
            for folder in folders {
                if path_rules::is_within_normalized(&normalized, folder) {
                    belongs_to.push(other.display_name.clone());
                    break;
                }
                if path_rules::is_within_normalized(folder, &normalized) && !eq_ic(folder, &normalized) {
                    contains.push(other.display_name.clone());
                    break;
                }
            }
        }

        if belongs_to.is_empty() && contains.is_empty() {
            return None;
        }

        let mut parts: Vec<String> = Vec::new();
        if !belongs_to.is_empty() {
            parts.push(format!("Belongs to {}", join_names(&belongs_to)));
        }
        if !contains.is_empty() {
            parts.push(format!("{} {}", if parts.is_empty() { "Contains" } else { "contains" }, join_names(&contains)));
        }

        let plural = belongs_to.len() + contains.len() > 1;
        let mut claimants: Vec<String> = Vec::new();
        for name in belongs_to.iter().chain(contains.iter()) {
            if !claimants.contains(name) {
                claimants.push(name.clone());
            }
        }

        Some(SafetyVerdict {
            claimants,
            ..SafetyVerdict::unless_overridden(format!(
                "{}, which {} still installed.",
                parts.join(" and "),
                if plural { "are" } else { "is" }
            ))
        })
    }

    fn is_protected_folder(&self, normalized: &str) -> bool {
        self.protected_folder_keys.contains(&fold(normalized))
    }

    fn is_in_protected_tree(&self, normalized: &str) -> bool {
        self.rules.protected_trees.iter().any(|t| path_rules::is_within_normalized(normalized, t))
            && !self
                .rules
                .allowed_within_trees
                .iter()
                .any(|a| path_rules::is_within_normalized(normalized, a) && !eq_ic(normalized, a))
    }

    /// Why a command, image path or value that mentions a path belongs to another installed
    /// program, or None. A task or service pointing into someone else's folder is theirs, however
    /// it was found.
    pub fn claimed_by_other(&self, text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        // Matched against the folder as the program recorded it and as normalized, since the text
        // may spell it either way: a command line keeps whatever form its writer used, while an
        // image path has already been normalized, with any 8.3 short names expanded.
        for (other, normalized) in self.others.iter().zip(&self.others_normalized) {
            for folder in other.folders.iter().chain(normalized) {
                if path_rules::references(text, folder) {
                    return Some(format!(
                        "Runs something in {}'s folder, and it is still installed.",
                        other.display_name
                    ));
                }
            }
        }
        None
    }

    // ---- Names ----------------------------------------------------------------------------

    /// Checks a name-matched candidate against every other installed program. A name that matches
    /// another program better is theirs; one that matches equally well, or that is the start of
    /// another program's name ("Acrobat" when "Acrobat Reader" is installed), is ambiguous.
    pub fn check_name(&self, candidate_name: &str, our_match: NameMatch) -> NameVerdict {
        let mut note: Option<String> = None;

        for other in &self.others {
            let (theirs, _) = program_names::best(Some(candidate_name), other.names.iter().map(String::as_str));

            if theirs > our_match {
                return NameVerdict {
                    blocked: true,
                    note: Some(format!("Matches {}, which is still installed, more closely.", other.display_name)),
                };
            }

            if theirs != NameMatch::None && theirs == our_match && note.is_none() {
                note = Some(format!("Also matches {}, which is still installed.", other.display_name));
            }

            if our_match == NameMatch::Exact
                && note.is_none()
                && other
                    .names
                    .iter()
                    .any(|n| program_names::compare(Some(n), Some(candidate_name)) == NameMatch::Prefix)
            {
                note = Some(format!("{} is also installed and may keep its data here.", other.display_name));
            }
        }

        match note {
            None => NameVerdict::CLEAR,
            Some(note) => NameVerdict { blocked: false, note: Some(note) },
        }
    }

    // ---- Registry ---------------------------------------------------------------------------

    /// Why a registry key must not be removed, or None when it may be.
    pub fn check_registry_key(&self, key: &RegistryLocation) -> Option<String> {
        self.judge_registry_key(key).map(|v| v.reason)
    }

    /// Why a registry key must not be removed. Every rule here is absolute: Windows' own trees, the
    /// standard keys and shared class keys hold everyone's settings, so no choice can make removing
    /// them safe. An event log source is the one key inside Windows' trees that may go, and only
    /// when its messages come from the program's own files.
    pub fn judge_registry_key(&self, key: &RegistryLocation) -> Option<SafetyVerdict> {
        let (is_user, relative) = relative(key);

        if relative.is_empty() {
            return Some(SafetyVerdict::always("A registry hive root."));
        }

        if !is_user && let Some((log, name)) = event_log_source(&relative) {
            return self.judge_event_log_source_key(key, &log, &name);
        }

        let trees = if is_user { PROTECTED_USER_TREES } else { PROTECTED_MACHINE_TREES };
        if trees.iter().any(|t| is_key_within(&relative, t)) {
            return Some(SafetyVerdict::always("Part of Windows' own configuration."));
        }

        if in_list(PROTECTED_KEYS, &relative) || (is_user && eq_ic(&relative, "Software")) {
            return Some(SafetyVerdict::always("A standard key that other programs use too."));
        }

        // Under Classes, shared class keys and the containers beneath them stay; a program's own
        // ProgID, CLSID or verb underneath them may go.
        let classes_prefix = if is_user { r"Software\Classes\" } else { r"SOFTWARE\Classes\" };
        if starts_with_ic(&relative, classes_prefix) {
            let rest = &relative[classes_prefix.len()..];
            let segments: Vec<&str> = rest.split('\\').collect();
            let leaf = segments[segments.len() - 1];

            if segments.len() == 1 && (leaf.starts_with('.') || in_list(SHARED_CLASS_KEYS, leaf)) {
                return Some(SafetyVerdict::always("A file type or class key that other programs use too."));
            }

            if in_list(CONTAINER_KEYS, leaf) || leaf.starts_with('.') || in_list(SHARED_CLASS_KEYS, leaf) {
                let under_shared = segments[..segments.len() - 1]
                    .iter()
                    .any(|s| s.starts_with('.') || in_list(SHARED_CLASS_KEYS, s) || in_list(CONTAINER_KEYS, s));

                if under_shared || in_list(CONTAINER_KEYS, leaf) {
                    return Some(SafetyVerdict::always(
                        "A shared container key; only the entries inside it that belong to the program may go.",
                    ));
                }
            }
        }

        None
    }

    /// Why a single value must not be removed. Values inside protected trees stay.
    pub fn check_registry_value(&self, key: &RegistryLocation, value_name: Option<&str>) -> Option<String> {
        self.judge_registry_value(key, value_name).map(|v| v.reason)
    }

    /// Why a single value must not be removed. Values inside Windows' trees stay, except in the
    /// few keys where Windows keeps one value per program path — its compatibility records and the
    /// like — and then only a value naming a path that is not Windows' own.
    pub fn judge_registry_value(&self, key: &RegistryLocation, value_name: Option<&str>) -> Option<SafetyVerdict> {
        let (is_user, relative) = relative(key);

        if in_list(if is_user { USER_TRACE_KEYS } else { MACHINE_TRACE_KEYS }, &relative) {
            return self.judge_trace_value(value_name);
        }

        let trees = if is_user { PROTECTED_USER_TREES } else { PROTECTED_MACHINE_TREES };
        if trees.iter().any(|t| is_key_within(&relative, t)) {
            return Some(SafetyVerdict::always("Part of Windows' own configuration."));
        }

        // PATH and the like are single values holding many programs' entries. Their parts are
        // removed one at a time as PATH entries instead.
        if is_user && eq_ic(&relative, "Environment") {
            return Some(SafetyVerdict::always("An environment variable that other programs use too."));
        }

        if !is_user && in_list(SHARED_DLLS_KEYS, &relative) {
            return self.judge_shared_dlls_value(value_name);
        }

        None
    }

    fn judge_trace_value(&self, value_name: Option<&str>) -> Option<SafetyVerdict> {
        let Some(path) = traced_path(value_name).and_then(path_rules::normalize) else {
            return Some(SafetyVerdict::always("Not a record about a program path."));
        };

        match self.judge_path(&path) {
            None => None,
            Some(v) if v.absolute => {
                Some(SafetyVerdict::always("Windows' record about one of its own programs or folders."))
            }
            other => other,
        }
    }

    /// A SharedDLLs count goes only when the file it counts is gone and is not Windows' own: while
    /// the file is there, the count is what stops the next uninstaller deleting it from under
    /// whoever else uses it.
    fn judge_shared_dlls_value(&self, value_name: Option<&str>) -> Option<SafetyVerdict> {
        let Some(path) = value_name.and_then(path_rules::normalize) else {
            return Some(SafetyVerdict::always("Not a file path."));
        };

        if self.judge_path(&path).is_some_and(|v| v.absolute) {
            return Some(SafetyVerdict::always("Counts a file that is part of Windows."));
        }
        if Path::new(&path).is_file() {
            return Some(SafetyVerdict::always("The file is still there, and other programs may count on it."));
        }

        None
    }

    fn judge_event_log_source_key(&self, key: &RegistryLocation, log: &str, source: &str) -> Option<SafetyVerdict> {
        let open = key.open()?;

        let files: Vec<String> = ["EventMessageFile", "CategoryMessageFile", "ParameterMessageFile"]
            .iter()
            .filter_map(|name| reg_value::get_string(&open, name))
            .flat_map(|v| v.split(';').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())
            .collect();

        self.judge_event_log_source(log, source, &files)
    }

    /// An event log source may go when every file it takes its messages from is the program's: not
    /// Windows', and not another installed program's. The log's own key never goes, and nor does a
    /// source with no message files, whose owner cannot be told.
    pub(crate) fn judge_event_log_source(
        &self,
        log: &str,
        source: &str,
        message_files: &[String],
    ) -> Option<SafetyVerdict> {
        if eq_ic(source, log) {
            return Some(SafetyVerdict::always("The event log's own source."));
        }

        let files: Vec<Option<String>> = message_files.iter().map(|f| path_rules::normalize(f)).collect();
        if files.is_empty() || files.iter().any(Option::is_none) {
            return Some(SafetyVerdict::always("Whose messages these are cannot be told."));
        }

        // .NET's shared message file says nothing about whose a source is — any program's may use
        // it — so it neither protects the source nor proves it the program's. The scanner then goes
        // by the source's name.
        for file in files.iter().flatten().filter(|f| !is_generic_message_file(f)) {
            if self.is_windows_program(file) {
                return Some(SafetyVerdict::always("An event source for part of Windows."));
            }
            if let Some(claimed) = self.claimed_by_other(file) {
                return Some(SafetyVerdict::unless_overridden(claimed));
            }
        }

        None
    }

    // ---- PATH entries -----------------------------------------------------------------------

    /// True for an account's own Environment key or the machine-wide one.
    pub fn is_environment_key(&self, key: &RegistryLocation) -> bool {
        let (is_user, relative) = relative(key);
        (is_user && eq_ic(&relative, "Environment"))
            || *key == machine_environment_key()
            || self.rules.environment_keys.contains(key)
    }

    /// Whether one entry may be taken out of a PATH value. Only PATH, only in an environment key,
    /// and only an entry naming a folder that could itself be removed: C:\Windows\System32 stays on
    /// PATH whatever anyone chooses, while another program's folder can be overridden.
    pub fn judge_path_entry(
        &self,
        key: &RegistryLocation,
        value_name: Option<&str>,
        entry: &str,
    ) -> Option<SafetyVerdict> {
        if !self.is_environment_key(key) {
            return Some(SafetyVerdict::always("Not an environment variable."));
        }
        if !value_name.is_some_and(|v| eq_ic(v, "Path")) {
            return Some(SafetyVerdict::always("Only entries in PATH are removed this way."));
        }

        match self.judge_path(entry.trim().trim_matches('"')) {
            None => None,
            Some(v) if v.absolute => {
                Some(SafetyVerdict::always(format!("A PATH entry for {entry}, which stays: {}", v.reason)))
            }
            other => other,
        }
    }

    // ---- Services, tasks, firewall rules ----------------------------------------------------

    /// Why a service must not be removed: one whose program is part of Windows — anywhere in its
    /// protected folders, which includes Defender's platform under ProgramData — or belongs to
    /// another installed program. A service with no readable image path is refused too, since
    /// nothing can then be said about whose it is.
    pub fn check_service(&self, name: &str, image_path: Option<&str>) -> Option<String> {
        self.judge_service(name, image_path).map(|v| v.reason)
    }

    pub fn judge_service(&self, name: &str, image_path: Option<&str>) -> Option<SafetyVerdict> {
        if name.trim().is_empty() || name.contains('\\') || name.contains('/') {
            return Some(SafetyVerdict::always("Not a valid service name."));
        }

        let Some(image) = path_rules::service_image(image_path) else {
            return Some(SafetyVerdict::unless_overridden("Its program could not be identified."));
        };

        if self.is_windows_program(&image) {
            return Some(SafetyVerdict::always("Runs a program that is part of Windows."));
        }

        self.claimed_by_other(&image).map(SafetyVerdict::unless_overridden)
    }

    /// Why a scheduled task must not be removed: Windows' own, or one that runs another program.
    pub fn check_task(&self, task_path: &str, commands: &[String]) -> Option<String> {
        self.judge_task(task_path, commands).map(|v| v.reason)
    }

    pub fn judge_task(&self, task_path: &str, commands: &[String]) -> Option<SafetyVerdict> {
        if starts_with_ic(task_path, r"\Microsoft\") {
            return Some(SafetyVerdict::always("Windows' own scheduled task."));
        }

        let mut verdict: Option<SafetyVerdict> = None;

        for command in commands {
            if let Some(exe) = path_rules::command_executable(Some(command))
                && self.is_windows_program(&exe)
                && !is_common_host(&exe)
            {
                return Some(SafetyVerdict::always("Runs a program that is part of Windows."));
            }

            if verdict.is_none()
                && let Some(claimed) = self.claimed_by_other(command)
            {
                verdict = Some(SafetyVerdict::unless_overridden(claimed));
            }
        }

        verdict
    }

    /// Whether a set of firewall rules sharing a name may go. They are removed by name, so every
    /// rule with it is judged: one that is Windows' own, or not tied to a single program, keeps them all.
    pub fn judge_firewall_rules(&self, rules: &[FirewallRuleInfo]) -> Option<SafetyVerdict> {
        let mut verdict: Option<SafetyVerdict> = None;

        for rule in rules {
            if rule.grouping.as_deref().is_some_and(|g| g.starts_with('@')) {
                return Some(SafetyVerdict::always("One of Windows' own firewall rules."));
            }

            let Some(application) = rule.application_name.as_deref().filter(|a| !a.trim().is_empty()) else {
                return Some(SafetyVerdict::always("A rule shares this name without being tied to one program."));
            };

            let Some(app) = path_rules::normalize(application) else {
                return Some(SafetyVerdict::always("Its program could not be identified."));
            };
            if self.is_windows_program(&app) {
                return Some(SafetyVerdict::always("Lets a Windows program through the firewall."));
            }

            if verdict.is_none()
                && let Some(claimed) = self.claimed_by_other(&app)
            {
                verdict = Some(SafetyVerdict::unless_overridden(claimed));
            }
        }

        verdict
    }

    /// Inside a protected tree, or in the real Windows folder whatever rules this policy was given:
    /// nothing Windows itself runs is ever a leftover.
    fn is_windows_program(&self, path: &str) -> bool {
        let normalized = path_rules::normalize(path).unwrap_or_else(|| path.to_string());
        self.is_in_protected_tree(&normalized) || path_rules::is_within(&normalized, &win::windows_directory())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        root: String,
        program_files: String,
        windows: String,
        start_menu: String,
    }

    fn fixture() -> Fixture {
        let root = win::join(&std::env::temp_dir().to_string_lossy(), "uproot-safety");
        Fixture {
            program_files: win::join(&root, "Program Files"),
            windows: win::join(&root, "Windows"),
            start_menu: win::join_all(&[&root, "ProgramData", "Microsoft", "Windows", "Start Menu", "Programs"]),
            root,
        }
    }

    fn policy(f: &Fixture, others: Vec<ProgramClaim>) -> LeftoverSafety {
        LeftoverSafety::new(
            SafetyRules {
                protected_trees: vec![
                    f.windows.clone(),
                    win::join_all(&[&f.root, "ProgramData", "Microsoft", "Windows"]),
                ],
                protected_folders: vec![
                    f.program_files.clone(),
                    win::join(&f.root, "ProgramData"),
                    f.start_menu.clone(),
                ],
                allowed_within_trees: vec![f.start_menu.clone()],
                ..Default::default()
            },
            others,
        )
    }

    fn claim(name: &str, folders: &[&str], names: &[&str]) -> ProgramClaim {
        ProgramClaim::new(
            name,
            folders.iter().map(|s| s.to_string()).collect(),
            names.iter().map(|s| s.to_string()).collect(),
        )
    }

    // ---- Files ----

    #[test]
    fn nothing_inside_windows_may_go() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        assert!(safety.check_path(&f.windows).is_some());
        assert!(safety.check_path(&win::join_all(&[&f.windows, "System32", "msvcp140.dll"])).is_some());
    }

    #[test]
    fn standard_folders_stay_but_what_is_inside_them_may_go() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        assert!(safety.check_path(&f.program_files).is_some());
        assert!(safety.check_path(&win::join(&f.program_files, "Contoso")).is_none());
    }

    #[test]
    fn drive_roots_and_relative_paths_are_refused() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        assert!(safety.check_path(r"C:\").is_some());
        assert!(safety.check_path(r"relative\folder").is_some());
        assert!(safety.check_path("").is_some());
    }

    #[test]
    fn other_spellings_of_a_protected_folder_are_refused_too() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        assert!(safety.check_path(&format!(r"\\?\{}", win::join(&f.windows, "System32"))).is_some());
        assert!(safety.check_path(&format!(r"\??\{}", win::join(&f.windows, "System32"))).is_some());
        assert!(safety.check_path(r"\\localhost\C$\Windows").is_some());
        assert!(safety.check_path(&format!(r"\\?\{}", f.program_files)).is_some());
    }

    #[test]
    fn tasks_and_services_that_run_another_programs_files_are_theirs() {
        let f = fixture();
        let gadget = win::join_all(&[&f.program_files, "Contoso", "Gadget"]);
        let safety = policy(&f, vec![claim("Contoso Gadget", &[&gadget], &["Contoso Gadget"])]);

        assert!(
            safety
                .check_task(r"\Contoso Widget Updater", &[format!("\"{}\" /check", win::join(&gadget, "update.exe"))])
                .is_some()
        );
        assert!(
            safety
                .check_task(
                    r"\Contoso Widget Updater",
                    &[format!("\"{}\"", win::join_all(&[&f.program_files, "Contoso", "Widget", "update.exe"]))]
                )
                .is_none()
        );
        assert!(safety.check_service("ContosoSvc", Some(&format!("\"{}\"", win::join(&gadget, "svc.exe")))).is_some());
    }

    #[test]
    fn a_task_is_not_windows_own_just_because_it_uses_a_windows_host() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        let rundll = win::join(&win::system_directory(), "rundll32.exe");
        assert!(safety.check_task(r"\Contoso Cleanup", &[format!(r#"{rundll} "C:\Contoso\clean.dll",Run"#)]).is_none());
        assert!(safety.check_task(r"\Odd One", &[win::join(&win::system_directory(), "defrag.exe")]).is_some());
    }

    #[test]
    fn a_service_whose_program_cannot_be_identified_is_refused() {
        let f = fixture();
        assert!(policy(&f, vec![]).check_service("Mystery", None).is_some());
        assert!(policy(&f, vec![]).check_service(r"Bad\Name", Some(r"C:\x.exe")).is_some());
    }

    #[test]
    fn start_menu_entries_are_allowed_even_inside_windows_own_programdata_folder() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        assert!(safety.check_path(&win::join(&f.start_menu, "Contoso Widget.lnk")).is_none());
        assert!(safety.check_path(&win::join(&f.start_menu, "Contoso")).is_none());
        assert!(safety.check_path(&f.start_menu).is_some());
        assert!(
            safety.check_path(&win::join_all(&[&f.root, "ProgramData", "Microsoft", "Windows", "Caches"])).is_some()
        );
    }

    #[test]
    fn another_programs_folder_and_anything_containing_it_are_refused() {
        let f = fixture();
        let gadget = win::join_all(&[&f.program_files, "Contoso", "Gadget"]);
        let safety = policy(&f, vec![claim("Contoso Gadget", &[&gadget], &["Contoso Gadget", "Gadget"])]);

        assert!(safety.check_path(&gadget).unwrap().contains("Contoso Gadget"));
        assert!(safety.check_path(&win::join(&gadget, "data.db")).unwrap().contains("Contoso Gadget"));
        assert!(safety.check_path(&win::join(&f.program_files, "Contoso")).unwrap().contains("Contoso Gadget"));
        assert!(safety.check_path(&win::join_all(&[&f.program_files, "Contoso", "Widget"])).is_none());
    }

    #[test]
    fn a_claim_on_a_standard_folder_is_ignored_rather_than_blocking_everything() {
        // Some installers record Program Files itself as their location.
        let f = fixture();
        let safety = policy(&f, vec![claim("Sloppy Installer", &[&f.program_files], &["Sloppy"])]);
        assert!(safety.check_path(&win::join(&f.program_files, "Contoso")).is_none());
    }

    // ---- Names ----

    #[test]
    fn a_name_that_matches_another_installed_program_better_is_theirs() {
        let f = fixture();
        let safety = policy(&f, vec![claim("Adobe Acrobat Reader", &[], &["Adobe Acrobat Reader", "Acrobat Reader"])]);
        // Uninstalling Acrobat found "Acrobat Reader" by prefix; Reader matches it exactly.
        assert!(safety.check_name("Acrobat Reader", NameMatch::Prefix).blocked);
    }

    #[test]
    fn a_name_that_starts_another_installed_programs_name_is_flagged_not_blocked() {
        let f = fixture();
        let safety = policy(&f, vec![claim("Adobe Acrobat Reader", &[], &["Adobe Acrobat Reader", "Acrobat Reader"])]);
        // %APPDATA%\Adobe\Acrobat is used by both Acrobat and Reader.
        let verdict = safety.check_name("Acrobat", NameMatch::Exact);
        assert!(!verdict.blocked);
        assert!(verdict.note.unwrap().contains("Adobe Acrobat Reader"));
    }

    #[test]
    fn two_versions_of_the_same_product_make_every_name_ambiguous() {
        // Removing one .NET SDK must not take the folders the others share.
        let f = fixture();
        let safety =
            policy(&f, vec![claim("Microsoft .NET SDK 10.0.401 (x64)", &[], &["Microsoft .NET SDK", ".NET SDK"])]);
        assert!(safety.check_name(".NET SDK", NameMatch::Exact).note.is_some());
    }

    #[test]
    fn an_unrelated_name_is_clear() {
        let f = fixture();
        let safety = policy(&f, vec![claim("Contoso Gadget", &[], &["Contoso Gadget", "Gadget"])]);
        assert_eq!(safety.check_name("Widget", NameMatch::Exact), NameVerdict::CLEAR);
    }

    // ---- Registry ----

    #[test]
    fn shared_and_system_machine_keys_are_refused() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        for sub_key in [
            r"SOFTWARE",
            r"SOFTWARE\WOW6432Node",
            r"SOFTWARE\Microsoft",
            r"SOFTWARE\Classes",
            r"SOFTWARE\Classes\CLSID",
            r"SOFTWARE\Classes\.pdf",
            r"SOFTWARE\Classes\.pdf\OpenWithProgids",
            r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
            r"SOFTWARE\Classes\Directory\shell",
            r"SOFTWARE\Classes\Directory\Background",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            r"SYSTEM\CurrentControlSet\Services\SomeService",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            r"SOFTWARE\Classes\Installer\Products\68AB67CA3301FFFF7706CB5110E47A00",
            r"SOFTWARE\Policies\Adobe",
        ] {
            assert!(safety.check_registry_key(&RegistryLocation::machine(sub_key)).is_some(), "{sub_key}");
        }
    }

    #[test]
    fn a_programs_own_keys_under_those_are_allowed() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        for sub_key in [
            r"SOFTWARE\Adobe\Adobe Acrobat",
            r"SOFTWARE\Classes\CLSID\{CA8A9780-280D-11CF-A24D-444553540000}",
            r"SOFTWARE\Classes\WOW6432Node\CLSID\{CA8A9780-280D-11CF-A24D-444553540000}",
            r"SOFTWARE\Classes\AcroExch.Document.DC",
            r"SOFTWARE\Classes\Directory\shell\VSCode",
            r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers\Adobe.Acrobat.ContextMenu",
            r"SOFTWARE\Classes\.pdf\OpenWithList\Acrobat.exe",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{AC76BA86-1033-FFFF-7760-BC15014EA700}",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Acrobat.exe",
        ] {
            assert!(safety.check_registry_key(&RegistryLocation::machine(sub_key)).is_none(), "{sub_key}");
        }
    }

    #[test]
    fn user_hives_are_judged_alike_however_they_are_reached() {
        let f = fixture();
        let safety = policy(&f, vec![]);

        assert!(safety.check_registry_key(&RegistryLocation::current_user("Software")).is_some());
        assert!(safety.check_registry_key(&RegistryLocation::users(r"S-1-5-21-1-2-3-1001\Software")).is_some());
        assert!(
            safety
                .check_registry_key(&RegistryLocation::users(r"Uproot_S-1-5-21-1-2-3-1001\Software\Policies\X"))
                .is_some()
        );
        assert!(safety.check_registry_key(&RegistryLocation::users(r"S-1-5-21-1-2-3-1001_Classes\.pdf")).is_some());

        assert!(
            safety
                .check_registry_key(&RegistryLocation::users(r"Uproot_S-1-5-21-1-2-3-1001\Software\Contoso"))
                .is_none()
        );
        assert!(
            safety
                .check_registry_key(&RegistryLocation::users(r"S-1-5-21-1-2-3-1001_Classes\Contoso.Document"))
                .is_none()
        );
    }

    #[test]
    fn environment_values_like_path_are_never_removed_whole() {
        let f = fixture();
        assert!(
            policy(&f, vec![])
                .check_registry_value(&RegistryLocation::current_user("Environment"), Some("Path"))
                .is_some()
        );
        assert!(
            policy(&f, vec![])
                .check_registry_value(
                    &RegistryLocation::current_user(r"Software\Microsoft\Windows\CurrentVersion\Run"),
                    Some("Contoso")
                )
                .is_none()
        );
    }

    #[test]
    fn windows_own_services_and_tasks_are_refused() {
        let f = fixture();
        let safety = policy(&f, vec![]);
        let svchost = win::join_all(&[&win::windows_directory(), "System32", "svchost.exe"]);

        assert!(safety.check_service("Dnscache", Some(&format!("{svchost} -k NetworkService"))).is_some());
        assert!(
            safety
                .check_service(
                    "AdobeARMservice",
                    Some(r#""C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\armsvc.exe""#)
                )
                .is_none()
        );
        assert!(safety.check_task(r"\Microsoft\Windows\Defrag\ScheduledDefrag", &[]).is_some());
        assert!(safety.check_task(r"\Adobe Acrobat Update Task", &[]).is_none());
    }

    #[test]
    fn the_real_machine_protects_its_own_standard_folders() {
        let profile = win::folder(win::Folder::UserProfile);
        let safety = LeftoverSafety::for_this_machine(&[], std::slice::from_ref(&profile), &[]);
        let app_data = win::folder(win::Folder::ApplicationData);

        assert!(safety.check_path(&win::folder(win::Folder::ProgramFiles)).is_some());
        assert!(safety.check_path(&app_data).is_some());
        assert!(safety.check_path(&win::folder(win::Folder::CommonApplicationData)).is_some());
        assert!(safety.check_path(&win::join(&win::windows_directory(), "System32")).is_some());
        assert!(safety.check_path(&profile).is_some());
        assert!(safety.check_path(&win::join(&profile, "Documents")).is_some());
        assert!(safety.check_path(&win::join(&app_data, "Contoso")).is_none());
    }

    #[test]
    fn verdicts_combine_firmest_first() {
        let soft = SafetyVerdict::unless_overridden("soft");
        let hard = SafetyVerdict::always("hard");
        assert_eq!(SafetyVerdict::firmest(Some(soft.clone()), Some(hard.clone())), Some(hard.clone()));
        assert_eq!(SafetyVerdict::firmest(Some(hard.clone()), Some(soft.clone())), Some(hard));
        assert_eq!(SafetyVerdict::firmest(None, Some(soft.clone())), Some(soft));
        assert_eq!(SafetyVerdict::firmest(None, None), None);
    }
}
