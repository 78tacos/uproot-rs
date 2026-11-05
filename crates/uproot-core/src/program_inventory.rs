//! Reads the installed-programs list from the places Windows keeps it: the 64-bit and 32-bit
//! machine Uninstall keys, and the current account's own.

use std::collections::HashMap;

use chrono::NaiveDate;
use winreg::RegKey;
use winreg::enums::RegType;

use crate::elevation;
use crate::installed_program::{InstalledProgram, ProgramScope};
use crate::program_owner;
use crate::reg_value;
use crate::registry_location::RegistryLocation;
use crate::text::{contains_ic, eq_ic, fold};

pub const UNINSTALL_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
pub const UNINSTALL32_PATH: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

/// One place programs are registered: the Uninstall key, who it is for, and whether 32-bit
/// installers wrote it.
#[derive(Clone, Debug)]
pub struct InventoryRoot {
    pub root: RegistryLocation,
    pub scope: ProgramScope,
    pub is_32bit: bool,
}

/// Everything registered, including the entries Apps & Features hides. The leftover scanner
/// needs those: a hidden MSI component still owns its install folder, and treating that folder as
/// unclaimed would offer it for deletion.
pub fn read_all() -> Vec<InstalledProgram> {
    read_all_from(&default_roots()).into_iter().map(program_owner::tag).collect()
}

/// What Apps & Features would list: no system components, no updates.
pub fn read_visible() -> Vec<InstalledProgram> {
    read_all().into_iter().filter(|p| !p.is_system_component && !p.is_update_or_component).collect()
}

pub fn read_all_from(roots: &[InventoryRoot]) -> Vec<InstalledProgram> {
    let mut programs = Vec::new();

    for root in roots {
        let Some(key) = root.root.open() else { continue };
        for name in reg_value::subkey_names(&key) {
            if let Some(program) = read(&root.root.child(&name), root.scope, root.is_32bit) {
                programs.push(program);
            }
        }
    }

    programs.sort_by_key(|p| fold(&p.display_name));
    programs
}

pub fn default_roots() -> Vec<InventoryRoot> {
    let mut roots = vec![
        InventoryRoot {
            root: RegistryLocation::machine(UNINSTALL_PATH),
            scope: ProgramScope::Machine,
            is_32bit: false,
        },
        InventoryRoot {
            root: RegistryLocation::machine(UNINSTALL32_PATH),
            scope: ProgramScope::Machine,
            is_32bit: true,
        },
        // HKCU\Software is shared between the two views, so one read covers per-user entries
        // written by 32-bit and 64-bit installers alike.
        InventoryRoot {
            root: RegistryLocation::current_user(UNINSTALL_PATH),
            scope: ProgramScope::User,
            is_32bit: false,
        },
    ];

    // Elevated with someone else's administrator credentials, HKCU is that administrator's. The
    // person at the keyboard still expects to see their own programs.
    let interactive = elevation::interactive_user_sid();
    let process = elevation::current_user_sid();
    if let Some(interactive) = interactive
        && !process.as_deref().is_some_and(|p| eq_ic(&interactive, p))
    {
        roots.push(InventoryRoot {
            root: RegistryLocation::users(&format!(r"{interactive}\{UNINSTALL_PATH}")),
            scope: ProgramScope::User,
            is_32bit: false,
        });
    }

    roots
}

/// Reads one Uninstall subkey. None when it has no display name, as Windows treats it.
pub fn read(location: &RegistryLocation, scope: ProgramScope, is_32bit: bool) -> Option<InstalledProgram> {
    let key = location.open()?;
    let display_name = reg_value::get_string(&key, "DisplayName").filter(|d| !d.trim().is_empty())?;

    let mut values: HashMap<String, String> = HashMap::new();
    for name in reg_value::value_names(&key) {
        if let Some(text) = reg_value::get_string(&key, &name).filter(|t| !t.trim().is_empty()) {
            values.insert(fold(&name), text.trim().to_string());
        }
    }

    let text = |name: &str| values.get(&fold(name)).cloned();
    let release_type = text("ReleaseType");

    Some(InstalledProgram {
        key: location.clone(),
        scope,
        is_32bit,
        display_name: display_name.trim().to_string(),
        display_version: text("DisplayVersion"),
        publisher: text("Publisher"),
        install_location: text("InstallLocation"),
        install_source: text("InstallSource"),
        display_icon: text("DisplayIcon"),
        uninstall_string: text("UninstallString"),
        quiet_uninstall_string: text("QuietUninstallString"),
        modify_path: text("ModifyPath"),
        install_date: text("InstallDate").and_then(|d| NaiveDate::parse_from_str(&d, "%Y%m%d").ok()),
        estimated_size_kb: number(&key, "EstimatedSize"),
        is_windows_installer: number(&key, "WindowsInstaller") == Some(1),
        is_system_component: number(&key, "SystemComponent") == Some(1),
        is_update_or_component: text("ParentKeyName").is_some()
            || matches!(
                release_type.as_deref(),
                Some("Update" | "Hotfix" | "Security Update" | "Update Rollup" | "Service Pack")
            ),
        values,
        ..Default::default()
    })
}

/// A number the way .NET reads one: a DWORD (signed), a QWORD, or a string of digits.
fn number(key: &RegKey, name: &str) -> Option<i64> {
    let value = key.get_raw_value(name).ok()?;
    match value.vtype {
        RegType::REG_DWORD => reg_value::dword(&value).map(|d| d as i32 as i64),
        RegType::REG_QWORD if value.bytes.len() >= 8 => Some(i64::from_le_bytes(value.bytes[..8].try_into().ok()?)),
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => reg_value::string(&value.bytes).trim().parse().ok(),
        _ => None,
    }
}

/// Finds programs for a command-line query: an exact registry path or key name first, then an
/// exact display name, then a name containing the text. Ambiguity is the caller's to report.
pub fn find<'a>(programs: &'a [InstalledProgram], query: &str) -> Vec<&'a InstalledProgram> {
    let needle = query.trim();
    if needle.is_empty() {
        return Vec::new();
    }

    let by_key: Vec<_> = programs.iter().filter(|p| eq_ic(&p.id(), needle) || eq_ic(p.key_name(), needle)).collect();
    if !by_key.is_empty() {
        return by_key;
    }

    let exact: Vec<_> = programs.iter().filter(|p| eq_ic(&p.display_name, needle)).collect();
    if !exact.is_empty() {
        return exact;
    }

    programs.iter().filter(|p| contains_ic(&p.display_name, needle)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::HKEY_CURRENT_USER;

    struct TestKey(String);

    impl TestKey {
        fn new() -> Self {
            Self(format!(r"Software\Uproot.Tests\{}", std::process::id() as u64 * 1000 + rand_suffix()))
        }
        fn location(&self) -> RegistryLocation {
            RegistryLocation::current_user(&self.0)
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&self.0);
        }
    }

    fn rand_suffix() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos() as u64).unwrap_or(0)
    }

    #[test]
    fn an_uninstall_entry_reads_like_apps_and_features() {
        let test = TestKey::new();
        let (entry, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(format!(r"{}\Contoso", test.0)).unwrap();
        entry.set_value("DisplayName", &" Contoso Notes ").unwrap();
        entry.set_value("Publisher", &"Contoso Ltd").unwrap();
        entry.set_value("InstallDate", &"20261018").unwrap();
        entry.set_value("EstimatedSize", &2048u32).unwrap();
        entry.set_value("WindowsInstaller", &1u32).unwrap();
        entry.set_value("Inno Setup: App Path", &r"C:\Contoso").unwrap();
        entry.set_value("ReleaseType", &"Hotfix").unwrap();

        let roots = [InventoryRoot { root: test.location(), scope: ProgramScope::User, is_32bit: false }];
        let programs = read_all_from(&roots);

        assert_eq!(programs.len(), 1);
        let p = &programs[0];
        assert_eq!(p.display_name, "Contoso Notes");
        assert_eq!(p.publisher.as_deref(), Some("Contoso Ltd"));
        assert_eq!(p.install_date, NaiveDate::from_ymd_opt(2026, 10, 18));
        assert_eq!(p.estimated_size_kb, Some(2048));
        assert!(p.is_windows_installer);
        assert!(p.is_update_or_component);
        assert_eq!(p.value("inno setup: app path"), Some(r"C:\Contoso"));
        assert_eq!(p.scope, ProgramScope::User);
    }

    #[test]
    fn an_entry_without_a_name_is_not_a_program() {
        let test = TestKey::new();
        let (entry, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(format!(r"{}\Nameless", test.0)).unwrap();
        entry.set_value("UninstallString", &r"C:\x\u.exe").unwrap();

        let roots = [InventoryRoot { root: test.location(), scope: ProgramScope::User, is_32bit: false }];
        assert!(read_all_from(&roots).is_empty());
    }

    #[test]
    fn queries_prefer_keys_then_exact_names_then_partial_names() {
        let make = |name: &str, key: &str| InstalledProgram {
            key: RegistryLocation::machine(&format!(r"{UNINSTALL_PATH}\{key}")),
            display_name: name.into(),
            ..Default::default()
        };
        let programs = vec![
            make("Microsoft Teams", "Teams"),
            make("Teams Machine-Wide Installer", "{GUID}"),
            make("Notes", "Notes"),
        ];

        assert_eq!(find(&programs, "Teams")[0].display_name, "Microsoft Teams"); // by key name
        assert_eq!(find(&programs, "notes").len(), 1);
        assert_eq!(find(&programs, "machine-wide").len(), 1);
        assert!(find(&programs, "  ").is_empty());
    }
}
