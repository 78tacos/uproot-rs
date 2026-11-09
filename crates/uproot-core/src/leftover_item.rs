//! Something a program left behind, with the evidence for thinking so.

use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::path_rules;
use crate::registry_location::RegistryLocation;
use crate::text::{contains_ic, ends_with_ic, starts_with_ic};

/// How hard the leftover scan looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ScanMode {
    /// Only what is provably the program's: its install folder, what its installer recorded, its
    /// own Publisher\Product keys and folders, and anything pointing into its install folder.
    Safe,
    /// Adds name-based matches in the usual places: Program Files, ProgramData, every included
    /// profile's AppData, the Start menu, services, tasks and COM registrations, and the records
    /// Windows keeps about programs it has run.
    #[default]
    Moderate,
    /// Adds partial name matches, publisher folders, Temp and Documents, and a search for the
    /// install path across HKLM\SOFTWARE and HKCU\Software. Uncertain items are never pre-selected.
    Expert,
}

impl FromStr for ScanMode {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "safe" => Ok(ScanMode::Safe),
            "moderate" => Ok(ScanMode::Moderate),
            "expert" => Ok(ScanMode::Expert),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for ScanMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ScanMode::Safe => "Safe",
            ScanMode::Moderate => "Moderate",
            ScanMode::Expert => "Expert",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LeftoverKind {
    File,
    Folder,
    RegistryKey,
    RegistryValue,
    Service,
    ScheduledTask,
    /// One entry in a PATH variable; the variable itself stays, with the rest of its entries.
    PathEntry,
    /// Windows Firewall rules sharing one name, all for the program.
    FirewallRule,
}

impl LeftoverKind {
    /// The name the C# version used, which manifests store.
    pub fn as_str(self) -> &'static str {
        match self {
            LeftoverKind::File => "File",
            LeftoverKind::Folder => "Folder",
            LeftoverKind::RegistryKey => "RegistryKey",
            LeftoverKind::RegistryValue => "RegistryValue",
            LeftoverKind::Service => "Service",
            LeftoverKind::ScheduledTask => "ScheduledTask",
            LeftoverKind::PathEntry => "PathEntry",
            LeftoverKind::FirewallRule => "FirewallRule",
        }
    }

    pub fn parse(name: &str) -> Option<LeftoverKind> {
        Some(match name {
            "File" => LeftoverKind::File,
            "Folder" => LeftoverKind::Folder,
            "RegistryKey" => LeftoverKind::RegistryKey,
            "RegistryValue" => LeftoverKind::RegistryValue,
            "Service" => LeftoverKind::Service,
            "ScheduledTask" => LeftoverKind::ScheduledTask,
            "PathEntry" => LeftoverKind::PathEntry,
            "FirewallRule" => LeftoverKind::FirewallRule,
            _ => return None,
        })
    }
}

/// How leftovers are grouped for review, in the order they are shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LeftoverCategory {
    Entry,
    Services,
    ScheduledTasks,
    Startup,
    Firewall,
    Environment,
    Settings,
    Registrations,
    WindowsRecords,
    Shortcuts,
    Files,
}

/// How sure the scan is that something belongs to the program being removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LeftoverConfidence {
    /// A plausible match that needs a person to judge. Never pre-selected.
    Possible,
    /// Matched by name in a place programs keep their own things. Pre-selected.
    Likely,
    /// Recorded by the installer, or points into the program's own folder. Pre-selected.
    Certain,
}

#[derive(Clone, Debug)]
pub struct LeftoverItem {
    pub kind: LeftoverKind,
    /// File or folder path; for registry items the key; for services and tasks their name; for a
    /// PATH entry the entry as written; for firewall rules the rules' name.
    pub path: String,
    /// The key a registry item, service or PATH entry lives in.
    pub registry_key: Option<RegistryLocation>,
    /// The value's name for a registry value or PATH entry; empty string is the key's default value.
    pub value_name: Option<String>,
    pub confidence: LeftoverConfidence,
    /// Why this was flagged, in plain words.
    pub reason: String,
    /// The least thorough mode that finds it.
    pub mode: ScanMode,
    /// A folder or key removed only if it is empty by the time its turn comes — a publisher
    /// folder, say, that should go only once everything of this program's inside it has.
    pub only_if_empty: bool,
    pub size_bytes: Option<u64>,
    /// The account a per-user item belongs to. None for machine-wide items.
    pub owner: Option<String>,
    /// Set when the item was found but may not be removed; shown so nothing is silently skipped.
    pub protected_because: Option<String>,
    /// A protected item that may never be removed, whatever anyone chooses: part of Windows, a
    /// standard folder, or something removing would take a protected thing along with it. The rest
    /// of the protected items can be removed by someone who turns protection off.
    pub kept_always: bool,
    /// A caveat that stops short of protecting it: another program might use it too.
    pub caution: Option<String>,
    /// Removing this needs administrator rights.
    pub needs_elevation: bool,
}

impl LeftoverItem {
    /// A new item with the defaults the C# record had: found in Safe mode, nothing else set.
    pub fn new(
        kind: LeftoverKind,
        path: impl Into<String>,
        confidence: LeftoverConfidence,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            path: path.into(),
            registry_key: None,
            value_name: None,
            confidence,
            reason: reason.into(),
            mode: ScanMode::Safe,
            only_if_empty: false,
            size_bytes: None,
            owner: None,
            protected_because: None,
            kept_always: false,
            caution: None,
            needs_elevation: false,
        }
    }

    pub fn is_protected(&self) -> bool {
        self.protected_because.is_some()
    }

    /// Protected, but a person who has been warned may choose to remove it anyway.
    pub fn can_override(&self) -> bool {
        self.is_protected() && !self.kept_always
    }

    /// Pre-selected: not protected, not in doubt.
    pub fn recommended(&self) -> bool {
        !self.is_protected() && self.caution.is_none() && self.confidence >= LeftoverConfidence::Likely
    }

    pub fn display_path(&self) -> String {
        match self.kind {
            LeftoverKind::RegistryValue => {
                let name = self.value_name.as_deref().filter(|n| !n.is_empty()).unwrap_or("(Default)");
                format!(r"{}\{}", self.path, name)
            }
            LeftoverKind::PathEntry => format!(
                "{}   (PATH in {})",
                self.path,
                self.registry_key.as_ref().map(|k| k.display_path()).unwrap_or_default()
            ),
            LeftoverKind::FirewallRule => format!("Firewall rule \"{}\"", self.path),
            _ => self.path.clone(),
        }
    }

    /// Identity for de-duplication: the same thing found two ways is one item.
    pub fn identity(&self) -> String {
        format!("{}|{}", self.kind.as_str(), self.display_path()).to_uppercase()
    }

    pub fn category(&self) -> LeftoverCategory {
        match self.kind {
            LeftoverKind::Service => LeftoverCategory::Services,
            LeftoverKind::ScheduledTask => LeftoverCategory::ScheduledTasks,
            LeftoverKind::FirewallRule => LeftoverCategory::Firewall,
            LeftoverKind::PathEntry => LeftoverCategory::Environment,
            LeftoverKind::RegistryKey | LeftoverKind::RegistryValue => {
                let path = self.registry_key.as_ref().map(|k| k.sub_key.as_str()).unwrap_or(&self.path);
                if contains_ic(path, r"\CurrentVersion\Uninstall\") {
                    return LeftoverCategory::Entry;
                }
                if contains_ic(path, r"\CurrentVersion\Run") || contains_ic(path, r"\App Paths\") {
                    return LeftoverCategory::Startup;
                }
                if is_windows_record(path) {
                    return LeftoverCategory::WindowsRecords;
                }

                let first_segment_is_classes = self
                    .registry_key
                    .as_ref()
                    .is_some_and(|k| ends_with_ic(k.sub_key.split('\\').next().unwrap_or(""), "_Classes"));

                if contains_ic(path, r"\Classes")
                    || starts_with_ic(path, "Classes")
                    || first_segment_is_classes
                    || contains_ic(path, r"\Shell Extensions\")
                    || contains_ic(path, r"\ShellIconOverlayIdentifiers\")
                    || contains_ic(path, r"\Browser Helper Objects\")
                    || ends_with_ic(path, r"\RegisteredApplications")
                {
                    LeftoverCategory::Registrations
                } else {
                    LeftoverCategory::Settings
                }
            }
            LeftoverKind::File | LeftoverKind::Folder => {
                if ends_with_ic(&self.path, ".lnk") || contains_ic(&self.path, r"\Start Menu\") {
                    LeftoverCategory::Shortcuts
                } else {
                    LeftoverCategory::Files
                }
            }
        }
    }

    pub fn category_name(&self) -> &'static str {
        category_name(self.category())
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            LeftoverKind::File => "File",
            LeftoverKind::Folder if self.only_if_empty => "Folder (if empty)",
            LeftoverKind::Folder => "Folder",
            LeftoverKind::RegistryKey if self.only_if_empty => "Registry key (if empty)",
            LeftoverKind::RegistryKey => "Registry key",
            LeftoverKind::RegistryValue => "Registry value",
            LeftoverKind::Service => "Service",
            LeftoverKind::ScheduledTask => "Scheduled task",
            LeftoverKind::PathEntry => "PATH entry",
            LeftoverKind::FirewallRule => "Firewall rule",
        }
    }
}

/// The heading a category is shown under.
pub fn category_name(category: LeftoverCategory) -> &'static str {
    match category {
        LeftoverCategory::Entry => "Apps & Features entry",
        LeftoverCategory::Services => "Services",
        LeftoverCategory::ScheduledTasks => "Scheduled tasks",
        LeftoverCategory::Startup => "Startup entries and App Paths",
        LeftoverCategory::Firewall => "Windows Firewall rules",
        LeftoverCategory::Environment => "PATH entries",
        LeftoverCategory::Settings => "Program settings in the registry",
        LeftoverCategory::Registrations => "COM classes, file types and menu entries",
        LeftoverCategory::WindowsRecords => "Windows' records of the program",
        LeftoverCategory::Shortcuts => "Shortcuts",
        LeftoverCategory::Files => "Files and folders",
    }
}

/// Keys where Windows itself keeps records about programs, rather than the program keeping its own.
fn is_windows_record(sub_key: &str) -> bool {
    contains_ic(sub_key, r"\Shell\MuiCache")
        || contains_ic(sub_key, r"\AppCompatFlags\")
        || contains_ic(sub_key, r"\Installer\Folders")
        || contains_ic(sub_key, r"\SharedDLLs")
        || contains_ic(sub_key, r"\Services\EventLog\")
}

#[derive(Clone, Debug, Default)]
pub struct LeftoverScanOptions {
    pub mode: ScanMode,
    /// Look in every profile on the PC, not just the signed-in person's. Needs administrator rights.
    pub include_all_profiles: bool,
    /// True when the program's uninstaller has not been run, or failed: everything is still in use,
    /// and removing it is a forced uninstall rather than a clean-up.
    pub program_still_installed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct LeftoverScanResult {
    pub items: Vec<LeftoverItem>,
    pub notes: Vec<String>,
    pub elapsed: Duration,
    /// How long each stage took, for working out why a scan was slow.
    pub timings: Vec<(String, Duration)>,
}

impl LeftoverScanResult {
    pub fn recommended_count(&self) -> usize {
        self.items.iter().filter(|i| i.recommended()).count()
    }

    pub fn recommended_bytes(&self) -> u64 {
        total_bytes(self.items.iter().filter(|i| i.recommended()))
    }
}

/// Disk space the items occupy, counting a file or folder inside another listed folder once. A
/// certain file can be listed inside a merely likely folder, and adding both would double it.
pub fn total_bytes<'a>(items: impl IntoIterator<Item = &'a LeftoverItem>) -> u64 {
    let list: Vec<&LeftoverItem> = items.into_iter().filter(|i| i.size_bytes.is_some_and(|s| s > 0)).collect();
    let folders: Vec<(usize, &LeftoverItem)> =
        list.iter().copied().enumerate().filter(|(_, i)| i.kind == LeftoverKind::Folder && !i.only_if_empty).collect();

    list.iter()
        .enumerate()
        .filter(|(index, item)| {
            !folders.iter().any(|(f_index, f)| f_index != index && path_rules::is_strictly_within(&item.path, &f.path))
        })
        .map(|(_, item)| item.size_bytes.unwrap_or(0))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: LeftoverKind, path: &str) -> LeftoverItem {
        LeftoverItem::new(kind, path, LeftoverConfidence::Certain, "test")
    }

    #[test]
    fn categories_follow_where_things_are() {
        let mut uninstall =
            item(LeftoverKind::RegistryKey, r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X");
        uninstall.registry_key =
            Some(RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\X"));
        assert_eq!(uninstall.category(), LeftoverCategory::Entry);

        let mut mui = item(LeftoverKind::RegistryValue, "x");
        mui.registry_key = Some(RegistryLocation::current_user(
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
        ));
        assert_eq!(mui.category(), LeftoverCategory::WindowsRecords);

        assert_eq!(item(LeftoverKind::File, r"C:\Users\a\Desktop\X.lnk").category(), LeftoverCategory::Shortcuts);
        assert_eq!(item(LeftoverKind::Folder, r"C:\Program Files\X").category(), LeftoverCategory::Files);
        assert_eq!(item(LeftoverKind::FirewallRule, "X").display_path(), "Firewall rule \"X\"");
    }

    #[test]
    fn only_unprotected_likely_items_are_recommended() {
        let mut i = item(LeftoverKind::Folder, r"C:\X");
        assert!(i.recommended());
        i.confidence = LeftoverConfidence::Possible;
        assert!(!i.recommended());
        i.confidence = LeftoverConfidence::Likely;
        i.caution = Some("shared".into());
        assert!(!i.recommended());
        i.caution = None;
        i.protected_because = Some("Windows".into());
        assert!(!i.recommended());
        assert!(i.can_override());
        i.kept_always = true;
        assert!(!i.can_override());
    }

    #[test]
    fn sizes_inside_a_listed_folder_count_once() {
        let mut folder = item(LeftoverKind::Folder, r"C:\App");
        folder.size_bytes = Some(100);
        let mut file = item(LeftoverKind::File, r"C:\App\a.dll");
        file.size_bytes = Some(40);
        let mut elsewhere = item(LeftoverKind::File, r"C:\Other\b.dll");
        elsewhere.size_bytes = Some(5);
        assert_eq!(total_bytes([&folder, &file, &elsewhere]), 105);
    }

    #[test]
    fn identities_ignore_case() {
        assert_eq!(item(LeftoverKind::Folder, r"C:\App").identity(), item(LeftoverKind::Folder, r"c:\app").identity());
        assert_ne!(item(LeftoverKind::Folder, r"C:\App").identity(), item(LeftoverKind::File, r"C:\App").identity());
    }

    #[test]
    fn modes_parse_without_case() {
        assert_eq!("EXPERT".parse::<ScanMode>(), Ok(ScanMode::Expert));
        assert!("reckless".parse::<ScanMode>().is_err());
    }
}
