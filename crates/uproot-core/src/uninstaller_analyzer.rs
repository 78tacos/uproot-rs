//! Looks at a program's uninstaller before it runs, to uninstall better than Apps & Features
//! would: the right command, an unattended mode where one exists, and a record of what the
//! installer put where, so the leftover scan afterwards knows exactly what to check.

use std::fs::File;
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

use crate::cancel::{Cancel, Cancelled};
use crate::elevation;
use crate::file_version::FileVersion;
use crate::inno_setup_log::InnoSetupLog;
use crate::installed_program::{InstalledProgram, InstallerTechnology, ProgramScope};
use crate::leftover_safety::is_shared_executable_location;
use crate::msi::{self, MsiFootprint};
use crate::path_rules;
use crate::program_names;
use crate::sizes::count;
use crate::store_apps;
use crate::text::{contains_ic, ends_with_ic, eq_ic};
use crate::uninstall_command::UninstallCommand;
use crate::win;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingTone {
    Info,
    Good,
    Warning,
}

/// One thing the analysis learned about an uninstaller, in words a person can act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalysisFinding {
    pub tone: FindingTone,
    pub title: String,
    pub detail: String,
}

impl AnalysisFinding {
    pub fn new(tone: FindingTone, title: impl Into<String>, detail: impl Into<String>) -> Self {
        AnalysisFinding { tone, title: title.into(), detail: detail.into() }
    }
}

/// Everything Uproot worked out about a program's built-in uninstaller before running it: what
/// framework built it, what it will run, whether it can run unattended, and what it is expected
/// to leave behind.
#[derive(Clone, Debug)]
pub struct UninstallerProfile {
    pub program: InstalledProgram,
    pub technology: InstallerTechnology,
    /// The command the registry entry holds, parsed.
    pub registered_command: Option<UninstallCommand>,
    /// What Uproot will run for an interactive uninstall, which is not always the registered command.
    pub interactive_command: Option<UninstallCommand>,
    /// An unattended variant, when one is known. None means the uninstaller has to be answered.
    pub quiet_command: Option<UninstallCommand>,
    pub uninstaller_missing: bool,
    pub uninstaller_company: Option<String>,
    pub uninstaller_description: Option<String>,
    /// Where the program lives, from the entry or worked out from its files.
    pub install_location: Option<String>,
    pub msi: Option<MsiFootprint>,
    pub inno: Option<InnoSetupLog>,
    pub findings: Vec<AnalysisFinding>,
}

impl UninstallerProfile {
    /// A profile that knows nothing beyond the program itself.
    pub fn bare(program: InstalledProgram) -> Self {
        UninstallerProfile {
            program,
            technology: InstallerTechnology::Unknown,
            registered_command: None,
            interactive_command: None,
            quiet_command: None,
            uninstaller_missing: false,
            uninstaller_company: None,
            uninstaller_description: None,
            install_location: None,
            msi: None,
            inno: None,
            findings: Vec::new(),
        }
    }

    pub fn technology_name(&self) -> &'static str {
        describe(self.technology)
    }

    pub fn can_uninstall(&self) -> bool {
        self.interactive_command.is_some() && !self.uninstaller_missing
    }
}

pub fn describe(technology: InstallerTechnology) -> &'static str {
    match technology {
        InstallerTechnology::WindowsInstaller => "Windows Installer (MSI)",
        InstallerTechnology::InnoSetup => "Inno Setup",
        InstallerTechnology::Nsis => "NSIS",
        InstallerTechnology::InstallShield => "InstallShield",
        InstallerTechnology::WixBurn => "WiX bundle",
        InstallerTechnology::Squirrel => "Squirrel",
        InstallerTechnology::ChromiumSetup => "Chromium installer",
        InstallerTechnology::ClickToRun => "Office Click-to-Run",
        InstallerTechnology::Msix => "Microsoft Store app",
        InstallerTechnology::Unknown => "Unknown",
    }
}

/// The framework, from the registry entry alone. Cheap enough for every row of a list; the full
/// analysis also looks inside the uninstaller binary.
pub fn quick_detect(program: &InstalledProgram) -> InstallerTechnology {
    if program.is_store_app() {
        return InstallerTechnology::Msix;
    }

    let command = UninstallCommand::parse(program.uninstall_string.as_deref());
    let file_name = command.as_ref().map(|c| win::file_name(&c.file_name)).unwrap_or("");
    let arguments = command.as_ref().map(|c| c.arguments.as_str()).unwrap_or("");

    if program.is_windows_installer || command.as_ref().is_some_and(UninstallCommand::is_msi_exec) {
        return InstallerTechnology::WindowsInstaller;
    }

    if ends_with_ic(program.key_name(), "_is1") || program.value("Inno Setup: Setup Version").is_some() {
        return InstallerTechnology::InnoSetup;
    }

    if ["BundleCachePath", "BundleUpgradeCode", "BundleProviderKey"].iter().any(|v| program.value(v).is_some()) {
        return InstallerTechnology::WixBurn;
    }

    if eq_ic(file_name, "Update.exe") && contains_ic(arguments, "--uninstall") {
        return InstallerTechnology::Squirrel;
    }

    if eq_ic(file_name, "OfficeClickToRun.exe") {
        return InstallerTechnology::ClickToRun;
    }

    if eq_ic(file_name, "setup.exe")
        && contains_ic(arguments, "--uninstall")
        && command.as_ref().is_some_and(|c| contains_ic(&c.file_name, r"\Application\"))
    {
        return InstallerTechnology::ChromiumSetup;
    }

    let text = program.uninstall_string.as_deref().unwrap_or("");
    if contains_ic(text, "InstallShield Installation Information")
        || contains_ic(text, "-runfromtemp")
        || contains_ic(text, "IsUninst")
    {
        return InstallerTechnology::InstallShield;
    }

    InstallerTechnology::Unknown
}

/// The full analysis. Reads the uninstaller binary, the MSI database or Inno log where there is
/// one, and works out the commands to use. Can take a few seconds for a large MSI.
pub fn analyze(program: &InstalledProgram, cancel: &Cancel) -> Result<UninstallerProfile, Cancelled> {
    if program.is_store_app() {
        return Ok(analyze_store_app(program));
    }

    let registered = UninstallCommand::parse(program.uninstall_string.as_deref());
    let mut technology = quick_detect(program);

    let uninstaller_path = registered.as_ref().filter(|c| !c.is_msi_exec()).map(|c| c.file_name.clone());
    let missing = registered.is_none() || uninstaller_path.as_deref().is_some_and(|p| !Path::new(p).is_file());

    if technology == InstallerTechnology::Unknown
        && let Some(path) = uninstaller_path.as_deref()
        && !missing
    {
        technology = detect_from_binary(path);
    }

    let (mut company, mut description) = (None, None);
    if let Some(path) = uninstaller_path.as_deref()
        && !missing
        && let Some(version) = FileVersion::read(path)
    {
        company = version.non_blank("CompanyName");
        description = version.non_blank("FileDescription");
    }

    cancel.check()?;

    let mut msi = None;
    if let Some(product_code) = program.product_code()
        && msi::is_product_installed(&product_code)
    {
        msi = MsiFootprint::read(&product_code, cancel)?;
    }

    let mut inno = None;
    if technology == InstallerTechnology::InnoSetup
        && let Some(log_path) = InnoSetupLog::log_path_for(uninstaller_path.as_deref())
    {
        inno = InnoSetupLog::read(&log_path);
    }

    let install_location = infer_install_location(program, registered.as_ref(), msi.as_ref());
    let (interactive, quiet) = commands(program, technology, registered.as_ref());

    let mut profile = UninstallerProfile {
        program: program.clone(),
        technology,
        registered_command: registered,
        interactive_command: interactive,
        quiet_command: quiet,
        uninstaller_missing: missing,
        uninstaller_company: company,
        uninstaller_description: description,
        install_location,
        msi,
        inno,
        findings: Vec::new(),
    };
    profile.findings = findings(&profile);
    Ok(profile)
}

/// A packaged app has no uninstaller of its own: Windows removes the package, its folder and its
/// data. The command shown is what Uproot has Windows run.
fn analyze_store_app(program: &InstalledProgram) -> UninstallerProfile {
    let command = program
        .package_full_name
        .as_deref()
        .filter(|n| store_apps::is_valid_full_name(Some(n)))
        .map(store_apps::remove_command);

    let mut findings = vec![AnalysisFinding::new(
        FindingTone::Good,
        "Removed by Windows",
        "A Microsoft Store (MSIX) app. Windows removes its install folder and its data folder in \
         AppData\\Local\\Packages itself, so there is no uninstaller to follow. The leftover scan looks for what \
         the app wrote outside its package: firewall rules, startup entries, folders of its own.",
    )];

    // Elevated with someone else's administrator credentials, packages are that account's.
    let current = elevation::current_user_sid();
    if let Some(interactive) = elevation::interactive_user_sid()
        && !current.is_some_and(|c| eq_ic(&c, &interactive))
    {
        findings.push(AnalysisFinding::new(
            FindingTone::Warning,
            "For the account Uproot runs as",
            "Uproot is running under a different account from the person signed in, so this is that account's copy \
             of the app, and removing it leaves the signed-in person's copy in place.",
        ));
    } else {
        findings.push(AnalysisFinding::new(
            FindingTone::Info,
            "Only for this account",
            "It is removed for you. If other people on this PC installed it too, they keep their copies.",
        ));
    }

    UninstallerProfile {
        technology: InstallerTechnology::Msix,
        interactive_command: command.clone(),
        quiet_command: command.clone(),
        uninstaller_missing: command.is_none(),
        install_location: store_apps::package_folder(program),
        findings,
        ..UninstallerProfile::bare(program.clone())
    }
}

// ---- Commands --------------------------------------------------------------

fn commands(
    program: &InstalledProgram,
    technology: InstallerTechnology,
    registered: Option<&UninstallCommand>,
) -> (Option<UninstallCommand>, Option<UninstallCommand>) {
    let vendor_quiet = UninstallCommand::parse(program.quiet_uninstall_string.as_deref());

    if technology == InstallerTechnology::WindowsInstaller
        && let Some(product_code) = program.product_code()
    {
        // /X removes; /I opens the maintenance wizard. Using /X for the interactive run too means
        // "Uninstall" does what it says rather than offering Modify and Repair first.
        let original = registered.map(|r| r.arguments.as_str());
        return (
            Some(UninstallCommand::msi_remove(&product_code, false, original)),
            Some(UninstallCommand::msi_remove(&product_code, true, original)),
        );
    }

    let Some(registered) = registered else { return (None, vendor_quiet) };

    let quiet = vendor_quiet.or_else(|| match technology {
        InstallerTechnology::InnoSetup => {
            Some(registered.with_switches(&["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]))
        }
        InstallerTechnology::Nsis => Some(registered.with_switches(&["/S"])),
        InstallerTechnology::WixBurn => Some(registered.with_switches(&["/quiet", "/norestart"])),
        InstallerTechnology::Squirrel => Some(registered.with_switches(&["-s"])),
        InstallerTechnology::ChromiumSetup => Some(registered.with_switches(&["--force-uninstall"])),
        InstallerTechnology::ClickToRun => Some(registered.with_switches(&["DisplayLevel=False"])),
        _ => None,
    });

    (Some(registered.clone()), quiet)
}

// ---- Binary signatures -----------------------------------------------------

const SIGNATURES: [(&[u8], InstallerTechnology); 5] = [
    (b"Nullsoft.NSIS", InstallerTechnology::Nsis),
    (b"Nullsoft Install System", InstallerTechnology::Nsis),
    (b"Inno Setup", InstallerTechnology::InnoSetup),
    (b".wixburn", InstallerTechnology::WixBurn),
    (b"InstallShield", InstallerTechnology::InstallShield),
];

/// Identifies an uninstaller by strings its framework always embeds. Reads at most 32 MB, in
/// overlapping chunks so a signature straddling two reads is still found.
pub fn detect_from_binary(path: &str) -> InstallerTechnology {
    const CHUNK: usize = 1024 * 1024;
    const LIMIT: u64 = 32 * 1024 * 1024;
    // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
    let overlap = SIGNATURES.iter().map(|(s, _)| s.len()).max().unwrap_or(0);

    let Ok(mut file) = std::fs::OpenOptions::new().read(true).share_mode(SHARE_ALL).open(path) else {
        return InstallerTechnology::Unknown;
    };

    let mut buffer = vec![0u8; CHUNK + overlap];
    let mut carried = 0usize;
    let mut total = 0u64;

    while total < LIMIT {
        let read = match read_once(&mut file, &mut buffer[carried..carried + CHUNK]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };

        let span = &buffer[..carried + read];
        for (signature, technology) in SIGNATURES {
            if contains_bytes(span, signature) {
                return technology;
            }
        }

        let keep = overlap.min(span.len());
        let start = span.len() - keep;
        buffer.copy_within(start..start + keep, 0);
        carried = keep;
        total += read as u64;
    }

    InstallerTechnology::Unknown
}

/// Like FileStream.Read: one read, which may return fewer bytes than asked for.
fn read_once(file: &mut File, buffer: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match file.read(buffer) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ---- Install location ------------------------------------------------------

/// Where the program actually lives. Many MSI packages never record InstallLocation, so this
/// falls back to what the installer did record, then to the folder its own executables sit in —
/// skipping shared places like System32 or the package cache that prove nothing.
pub fn infer_install_location(
    program: &InstalledProgram,
    registered: Option<&UninstallCommand>,
    msi: Option<&MsiFootprint>,
) -> Option<String> {
    let usable = |path: Option<&str>| -> Option<String> {
        let normalized = path_rules::normalize_opt(path)?;
        if !Path::new(&normalized).is_dir() {
            return None;
        }
        if is_shared_executable_location(&format!(r"{normalized}\x")) {
            return None;
        }
        (!is_too_broad(&normalized)).then_some(normalized)
    };

    if let Some(recorded) = usable(program.install_location.as_deref()) {
        return Some(recorded);
    }

    if let Some(inno) = usable(program.value("Inno Setup: App Path")) {
        return Some(inno);
    }

    if let Some(from_msi) = usable(msi.and_then(|m| m.install_location.as_deref())) {
        return Some(from_msi);
    }

    let icon = program.display_icon.as_deref().map(|i| i.split(',').next().unwrap_or(""));
    let uninstaller = registered.filter(|r| !r.is_msi_exec()).map(|r| r.file_name.as_str());
    for command in [icon, uninstaller] {
        let Some(exe) = path_rules::command_executable(command) else { continue };
        if is_shared_executable_location(&exe) {
            continue;
        }
        if let Some(folder) = usable(program_folder_from_executable(&exe).as_deref()) {
            return Some(folder);
        }
    }

    None
}

/// The program folder an executable belongs to, climbing out of the subfolders installers put
/// their uninstallers in: "…\Mozilla Firefox\uninstall\helper.exe" is Firefox's folder, and
/// "…\Brave-Browser\Application\1.2.3\Installer\setup.exe" is Brave's. Never climbs into a
/// folder too broad to be one program's.
pub fn program_folder_from_executable(executable: &str) -> Option<String> {
    let mut folder = win::parent(executable).map(str::to_string);

    for _ in 0..4 {
        let Some(current) = folder.clone() else { break };
        let leaf = win::file_name(&current);
        let climb = program_names::is_version_like(Some(leaf))
            || ["uninstall", "uninst", "_uninstall", "uninstaller", "installer", "application"]
                .iter()
                .any(|n| eq_ic(leaf, n));

        if !climb {
            break;
        }

        match win::parent(&current) {
            Some(parent) if !is_too_broad(parent) => folder = Some(parent.to_string()),
            _ => break,
        }
    }

    folder
}

/// A folder too general to be any one program's: a drive root, Program Files, a profile.
pub fn is_too_broad(folder: &str) -> bool {
    let Some(normalized) = path_rules::normalize(folder) else { return true };

    if let Some(root) = win::path_root(&normalized)
        && normalized.trim_end_matches('\\').len() < root.len()
    {
        return true;
    }

    let local = win::folder(win::Folder::LocalApplicationData);
    let broad = [
        win::env("ProgramW6432").unwrap_or_else(|| win::folder(win::Folder::ProgramFiles)),
        win::folder(win::Folder::ProgramFilesX86),
        win::folder(win::Folder::CommonProgramFiles),
        win::folder(win::Folder::CommonProgramFilesX86),
        win::folder(win::Folder::CommonApplicationData),
        win::folder(win::Folder::UserProfile),
        local.clone(),
        win::folder(win::Folder::ApplicationData),
        win::join(&local, "Programs"),
        win::windows_directory(),
    ];

    broad.iter().any(|b| !b.is_empty() && path_rules::same_path(b, &normalized))
}

// ---- Findings --------------------------------------------------------------

fn findings(profile: &UninstallerProfile) -> Vec<AnalysisFinding> {
    use FindingTone::{Good, Info, Warning};
    let program = &profile.program;
    let mut findings = Vec::new();

    if !program.is_registered {
        return vec![match &profile.install_location {
            Some(folder) => AnalysisFinding::new(
                Info,
                "Searching by name and folder",
                format!(
                    "No program by this name is registered. The scan treats {folder} as its install folder: the folder \
                     itself, and anything pointing into it — shortcuts, startup entries, services, tasks, COM classes, \
                     firewall rules, PATH entries — is taken as the program's. Folders and keys named after it are \
                     found as well."
                ),
            ),
            None => AnalysisFinding::new(
                Info,
                "Searching by name only",
                "No program by this name is registered, so the scan works from the name and publisher alone: \
                 folders, keys, services and tasks named after it, and anything left pointing at files that \
                 no longer exist in a folder named after it.",
            ),
        }];
    }

    if profile.uninstaller_missing {
        findings.push(AnalysisFinding::new(
            Warning,
            "The uninstaller is missing",
            match &profile.registered_command {
                Some(command) => format!(
                    "The entry points at {}, which no longer exists. Use \"Remove leftovers only\" to clean up what is left.",
                    command.file_name
                ),
                None => "The entry has no uninstall command at all. Use \"Remove leftovers only\" to clean up what is left."
                    .to_string(),
            },
        ));
    }

    match (profile.technology, &profile.msi) {
        (InstallerTechnology::WindowsInstaller, Some(msi)) => {
            findings.push(AnalysisFinding::new(
                Good,
                "Windows Installer package",
                format!(
                    "Windows keeps a record of everything this package installed: {} components, \
                     {} of them on this PC, covering {} files and \
                     {} registry entries. That record was read before uninstalling, so \
                     afterwards each item can be checked individually rather than guessed at.",
                    count(msi.component_count),
                    count(msi.installed_component_count),
                    count(msi.files.len()),
                    count(msi.registry.len())
                ),
            ));

            if msi.shared_component_count > 0 {
                let system_files = if msi.shared_system_file_count > 0 {
                    format!(
                        ", including {} files in the Windows folder such as the Visual C++ runtime",
                        count(msi.shared_system_file_count)
                    )
                } else {
                    String::new()
                };
                findings.push(AnalysisFinding::new(
                    Info,
                    format!("{} shared components are protected", count(msi.shared_component_count)),
                    format!(
                        "These are used by other installed programs or marked permanent by the package{system_files}. \
                         Windows Installer leaves them on purpose, and they are never offered for removal."
                    ),
                ));
            }

            if msi.custom_action_count > 0 {
                findings.push(AnalysisFinding::new(
                    Warning,
                    format!("{} custom actions", count(msi.custom_action_count)),
                    "The package runs its own code while installing and uninstalling. Anything that code creates \
                     — settings, caches, scheduled tasks, services — is invisible to Windows Installer and is \
                     the usual source of leftovers.",
                ));
            }

            findings.push(AnalysisFinding::new(
                Info,
                "Files created after installing will stay",
                "Windows Installer only removes what it installed. Settings, caches and logs the program wrote \
                 into user profiles later are not in its record, so expect those to be left behind.",
            ));

            if msi.patch_count > 0 {
                findings.push(AnalysisFinding::new(
                    Info,
                    format!("{} patch(es) applied", msi.patch_count),
                    "They are removed along with the product.",
                ));
            }

            if !msi.services.is_empty() {
                findings.push(AnalysisFinding::new(Info, "Installs services", msi.services.join(", ")));
            }

            if !msi.related_products.is_empty() {
                findings.push(AnalysisFinding::new(
                    Info,
                    format!("{} related package(s) installed", msi.related_products.len()),
                    "Other packages share this product's upgrade code — often language packs or add-ons. They \
                     have their own entries and keep their own files.",
                ));
            }
        }

        (InstallerTechnology::WindowsInstaller, None) => findings.push(AnalysisFinding::new(
            Warning,
            "Windows Installer record unavailable",
            "This is registered as an MSI package, but Windows Installer does not know the product or its \
             cached package is gone. The leftover scan will rely on names and paths instead.",
        )),

        (InstallerTechnology::InnoSetup, _) => findings.push(AnalysisFinding::new(
            Good,
            "Inno Setup uninstaller",
            match &profile.inno {
                Some(inno) => format!(
                    "Its log lists {} files and folders and {} registry keys it \
                     installed. Those were read before uninstalling so each can be checked afterwards. Anything the \
                     program created later — settings in AppData, for one — is not in the log.",
                    count(inno.files.len()),
                    count(inno.registry_keys.len())
                ),
                None => "Inno Setup logs what it installs, but the log could not be read. Settings the program \
                         created later are never in the log anyway."
                    .to_string(),
            },
        )),

        (InstallerTechnology::Nsis, _) => findings.push(AnalysisFinding::new(
            Info,
            "NSIS uninstaller",
            "NSIS keeps no record of what it installed; the uninstaller removes whatever its author \
             listed. It copies itself to your Temp folder and relaunches from there, so Uproot \
             follows the relaunched copy rather than assuming it finished when the first process exits.",
        )),

        (InstallerTechnology::WixBurn, _) => findings.push(AnalysisFinding::new(
            Info,
            "WiX bundle",
            "A bootstrapper that installed a chain of packages. Uninstalling it removes each package in turn.",
        )),

        (InstallerTechnology::Squirrel, _) => findings.push(AnalysisFinding::new(
            Info,
            "Squirrel installer",
            "Removes the per-user app folder. Settings in AppData\\Roaming usually survive it.",
        )),

        (InstallerTechnology::ChromiumSetup, _) => findings.push(AnalysisFinding::new(
            Info,
            "Chromium-based installer",
            "Browsing data — bookmarks, history, passwords — lives in the profile's User Data folder and is \
             kept unless you tick the option to delete it in the uninstaller's own dialog.",
        )),

        (InstallerTechnology::InstallShield, _) => findings.push(AnalysisFinding::new(
            Info,
            "InstallShield",
            "InstallShield setups have no reliable unattended uninstall without a response file, so its own \
             dialogs will ask the questions.",
        )),

        (InstallerTechnology::ClickToRun, _) => findings.push(AnalysisFinding::new(
            Info,
            "Office Click-to-Run",
            "Office removes itself through its own service. Microsoft's Support and Recovery Assistant is \
             the tool for a removal that has gone wrong.",
        )),

        _ => {}
    }

    if profile.registered_command.as_ref().is_some_and(UninstallCommand::is_msi_maintenance_mode) {
        findings.push(AnalysisFinding::new(
            Info,
            "The registered command opens the maintenance wizard",
            "Its entry runs msiexec /I, which offers Modify and Repair before Remove. Uproot runs msiexec /X \
             instead, which goes straight to removal.",
        ));
    }

    if !profile.uninstaller_missing {
        findings.push(match &profile.quiet_command {
            Some(quiet) => AnalysisFinding::new(Good, "Can run unattended", quiet.display()),
            None => AnalysisFinding::new(
                Info,
                "No unattended mode known",
                "You will answer the uninstaller's own questions.",
            ),
        });
    }

    if program.scope == ProgramScope::User && elevation::is_elevated() {
        findings.push(AnalysisFinding::new(
            Warning,
            "Per-user entry, elevated session",
            "This command comes from a registry key the account itself can change, and Uproot is running \
             as administrator, so it will run with administrator rights too.",
        ));
    }

    if profile.install_location.is_none() && !profile.uninstaller_missing {
        findings.push(AnalysisFinding::new(
            Info,
            "Install folder not recorded",
            "The entry does not say where the program lives and it could not be worked out, so the scan \
             will rely on names.",
        ));
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_location::RegistryLocation;
    use crate::text::fold;

    const CODE: &str = "{11111111-2222-3333-4444-555555555555}";

    fn program(key_name: &str, uninstall: Option<&str>, msi: bool, values: &[(&str, &str)]) -> InstalledProgram {
        InstalledProgram {
            key: RegistryLocation::machine(&format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}")),
            display_name: "Contoso Widget".into(),
            uninstall_string: uninstall.map(str::to_string),
            is_windows_installer: msi,
            scope: ProgramScope::Machine,
            values: values.iter().map(|(n, v)| (fold(n), v.to_string())).collect(),
            is_registered: true,
            ..Default::default()
        }
    }

    #[test]
    fn installer_frameworks_are_recognised_from_the_entry() {
        let detect = |key: &str, uninstall: &str, msi: bool, values: &[(&str, &str)]| {
            quick_detect(&program(key, Some(uninstall), msi, values))
        };

        assert_eq!(detect(CODE, &format!("MsiExec.exe /X{CODE}"), true, &[]), InstallerTechnology::WindowsInstaller);
        assert_eq!(detect("Contoso_is1", r#""C:\Contoso\unins000.exe""#, false, &[]), InstallerTechnology::InnoSetup);
        assert_eq!(
            detect(
                "{bundle}",
                r#""C:\ProgramData\Package Cache\{x}\setup.exe" /uninstall"#,
                false,
                &[("BundleUpgradeCode", "{y}")]
            ),
            InstallerTechnology::WixBurn
        );
        assert_eq!(
            detect("Contoso", r#""C:\Users\a\AppData\Local\Contoso\Update.exe" --uninstall"#, false, &[]),
            InstallerTechnology::Squirrel
        );
        assert_eq!(
            detect(
                "Contoso",
                r#""C:\Program Files\Contoso\Application\1.2.3\Installer\setup.exe" --uninstall --system-level"#,
                false,
                &[]
            ),
            InstallerTechnology::ChromiumSetup
        );
        assert_eq!(detect("Contoso", r#""C:\Contoso\remove.exe""#, false, &[]), InstallerTechnology::Unknown);
    }

    #[test]
    fn an_msi_product_code_comes_from_the_key_or_the_command() {
        assert_eq!(program(CODE, None, true, &[]).product_code().as_deref(), Some(CODE));
        assert_eq!(
            program("Contoso", Some("MsiExec.exe /x{aaaaaaaa-2222-3333-4444-555555555555}"), false, &[])
                .product_code()
                .as_deref(),
            Some("{AAAAAAAA-2222-3333-4444-555555555555}")
        );
        assert_eq!(program("Contoso", Some(r"C:\Contoso\uninstall.exe"), false, &[]).product_code(), None);
    }

    #[test]
    fn the_program_folder_is_found_above_uninstaller_subfolders() {
        for (executable, expected) in [
            (r"C:\Program Files\Mozilla Firefox\uninstall\helper.exe", r"C:\Program Files\Mozilla Firefox"),
            (
                r"C:\Program Files\Brave\Brave-Browser\Application\1.2.3\Installer\setup.exe",
                r"C:\Program Files\Brave\Brave-Browser",
            ),
            (r"C:\Users\a\AppData\Local\Discord\app-1.0.9003\Discord.exe", r"C:\Users\a\AppData\Local\Discord"),
            (r"C:\Program Files\Notepad++\uninstall.exe", r"C:\Program Files\Notepad++"),
            (r"C:\Apps\Contoso\uninst\u.exe", r"C:\Apps\Contoso"),
            (r"C:\Apps\Contoso\app.exe", r"C:\Apps\Contoso"),
        ] {
            let found = program_folder_from_executable(executable);
            assert!(found.as_deref().is_some_and(|f| eq_ic(f, expected)), "{executable} gave {found:?}");
        }
    }

    #[test]
    fn never_climbs_into_a_broad_folder() {
        let program_files = win::folder(win::Folder::ProgramFiles);
        let exe = win::join_all(&[&program_files, "uninstall", "u.exe"]);
        assert!(path_rules::same_path(
            &program_folder_from_executable(&exe).unwrap(),
            &win::join(&program_files, "uninstall")
        ));
        assert!(is_too_broad(&program_files));
        assert!(is_too_broad(r"C:\"));
        assert!(!is_too_broad(&win::join(&program_files, "Contoso")));
    }

    #[test]
    fn uninstaller_binaries_are_recognised_by_their_embedded_signatures() {
        let root = std::env::temp_dir().join(format!("uproot-analyzer-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();

        let cases = [
            ("Nullsoft.NSIS.exehead", InstallerTechnology::Nsis),
            ("Inno Setup Setup Data", InstallerTechnology::InnoSetup),
            (".wixburn", InstallerTechnology::WixBurn),
            ("nothing recognisable", InstallerTechnology::Unknown),
        ];
        for (i, (marker, expected)) in cases.into_iter().enumerate() {
            // Far enough in that it lands in the second read, with the overlap carrying it across.
            let mut seed = 0x2545_F491u32.wrapping_add(i as u32);
            let mut bytes: Vec<u8> = (0..(1024 * 1024 - 4))
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    match seed as u8 {
                        b'N' | b'I' | b'.' => 0,
                        b => b,
                    }
                })
                .collect();
            bytes.extend_from_slice(marker.as_bytes());
            bytes.extend_from_slice(&[0u8; 64]);

            let path = root.join(format!("uninstall{i}.exe"));
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(detect_from_binary(path.to_str().unwrap()), expected, "{marker}");
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_unregistered_program_is_searched_for_by_name() {
        let mut target = InstalledProgram::for_name("Contoso Widget", None, None);
        target.is_registered = false;
        let found = findings(&UninstallerProfile::bare(target));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].title, "Searching by name only");
    }

    #[test]
    fn an_msi_entry_is_removed_with_x_both_ways() {
        let entry = program(CODE, Some(&format!("MsiExec.exe /I{CODE}")), true, &[]);
        let registered = UninstallCommand::parse(entry.uninstall_string.as_deref());
        assert!(registered.as_ref().unwrap().is_msi_maintenance_mode());

        let (interactive, quiet) = commands(&entry, InstallerTechnology::WindowsInstaller, registered.as_ref());
        let (interactive, quiet) = (interactive.unwrap(), quiet.unwrap());
        assert!(contains_ic(&interactive.arguments, &format!("/X{CODE}")));
        assert!(contains_ic(&quiet.arguments, &format!("/X{CODE}")));
        assert_ne!(interactive.arguments, quiet.arguments);
    }

    #[test]
    fn known_frameworks_get_their_silent_switches() {
        let entry = program("Contoso_is1", Some(r#""C:\Contoso\unins000.exe""#), false, &[]);
        let registered = UninstallCommand::parse(entry.uninstall_string.as_deref());
        let (interactive, quiet) = commands(&entry, InstallerTechnology::InnoSetup, registered.as_ref());
        assert_eq!(interactive, registered);
        assert!(quiet.unwrap().arguments.contains("/VERYSILENT"));

        let (_, none) = commands(&entry, InstallerTechnology::InstallShield, registered.as_ref());
        assert!(none.is_none());
    }

    #[test]
    fn a_vendor_quiet_command_wins() {
        let mut entry = program("Contoso", Some(r#""C:\Contoso\remove.exe""#), false, &[]);
        entry.quiet_uninstall_string = Some(r#""C:\Contoso\remove.exe" /silent"#.into());
        let registered = UninstallCommand::parse(entry.uninstall_string.as_deref());
        let (_, quiet) = commands(&entry, InstallerTechnology::Nsis, registered.as_ref());
        assert_eq!(quiet.unwrap().arguments, "/silent");
    }
}
