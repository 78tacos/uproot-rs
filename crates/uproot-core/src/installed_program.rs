//! One entry from the Uninstall keys — the same list Apps & Features shows — plus the values an
//! uninstaller analysis needs.

use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::NaiveDate;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::registry_location::RegistryLocation;
use crate::sizes;
use crate::text::{contains_ic, fold};

/// Who an installed program was installed for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProgramScope {
    /// Registered under HKLM: installed for everyone, usually needs administrator rights.
    #[default]
    Machine,
    /// Registered under one account's own hive.
    User,
}

/// The installer framework behind an uninstaller, as far as it can be told.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InstallerTechnology {
    #[default]
    Unknown,
    WindowsInstaller,
    InnoSetup,
    Nsis,
    InstallShield,
    WixBurn,
    Squirrel,
    ChromiumSetup,
    ClickToRun,
    /// A Microsoft Store or other MSIX package, which Windows itself removes.
    Msix,
}

#[derive(Clone, Debug)]
pub struct InstalledProgram {
    /// The Uninstall subkey itself.
    pub key: RegistryLocation,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub install_source: Option<String>,
    pub display_icon: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub modify_path: Option<String>,
    pub install_date: Option<NaiveDate>,
    pub estimated_size_kb: Option<i64>,
    pub is_windows_installer: bool,
    pub is_system_component: bool,
    /// Set for updates, hotfixes and the hidden parts of a bundle.
    pub is_update_or_component: bool,
    pub scope: ProgramScope,
    /// True for an entry under WOW6432Node: a 32-bit installer wrote it.
    pub is_32bit: bool,
    /// The account a per-user entry belongs to, when it is not the person signed in: elevated with
    /// an administrator's credentials, HKCU and the Store answer for that administrator's account.
    /// See [`crate::program_owner`].
    pub owner: Option<String>,
    /// The SID of `owner`, so its leftovers are looked for in that account's profile.
    pub owner_sid: Option<String>,
    /// Every string value in the key, for installer-specific ones like Inno's App Path. Keyed by
    /// the folded value name; read with [`InstalledProgram::value`].
    pub values: HashMap<String, String>,
    /// False for a program described only by name — one already uninstalled, or never listed —
    /// whose leftovers are being hunted. It has no entry to run or remove.
    pub is_registered: bool,
    /// The package's full name, for a Microsoft Store or other MSIX app. Set only by
    /// [`crate::store_apps`] from Windows' own package list — never from registry values, which
    /// any Uninstall entry could carry.
    pub package_full_name: Option<String>,
}

impl Default for InstalledProgram {
    fn default() -> Self {
        Self {
            key: RegistryLocation::machine(""),
            display_name: String::new(),
            display_version: None,
            publisher: None,
            install_location: None,
            install_source: None,
            display_icon: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            modify_path: None,
            install_date: None,
            estimated_size_kb: None,
            is_windows_installer: false,
            is_system_component: false,
            is_update_or_component: false,
            scope: ProgramScope::Machine,
            is_32bit: false,
            owner: None,
            owner_sid: None,
            values: HashMap::new(),
            is_registered: true,
            package_full_name: None,
        }
    }
}

pub(crate) static GUID_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}").unwrap()
});

impl InstalledProgram {
    /// Stable identity on this machine: the registry path of the entry.
    pub fn id(&self) -> String {
        self.key.display_path()
    }

    /// The subkey's name: a product code for MSI packages, "AppId_is1" for Inno Setup.
    pub fn key_name(&self) -> &str {
        self.key.leaf_name()
    }

    /// One of the entry's string values, by name, ignoring case.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(&fold(name)).map(String::as_str)
    }

    /// Who it is installed for, in a few words: "Everyone", "Just me", or "LFND_Admin only".
    pub fn installed_for(&self) -> String {
        match (self.scope, &self.owner) {
            (ProgramScope::Machine, _) => "Everyone".into(),
            (ProgramScope::User, Some(owner)) => format!("{} only", short_account(owner)),
            (ProgramScope::User, None) => "Just me".into(),
        }
    }

    /// A Microsoft Store or other MSIX app, removed by Windows rather than by an uninstaller of its own.
    pub fn is_store_app(&self) -> bool {
        self.package_full_name.is_some()
    }

    /// A program known only by its name and publisher — and, when someone knows it, the folder it
    /// was installed in — for finding what a program removed some other way left behind. Its key
    /// names no real entry.
    pub fn for_name(name: &str, publisher: Option<&str>, install_folder: Option<&str>) -> InstalledProgram {
        InstalledProgram {
            key: RegistryLocation::machine(&format!(r"SOFTWARE\Uproot\Unregistered\{name}")),
            display_name: name.trim().to_string(),
            publisher: publisher.map(str::trim).filter(|p| !p.is_empty()).map(str::to_string),
            install_location: install_folder.map(str::trim).filter(|f| !f.is_empty()).map(str::to_string),
            scope: ProgramScope::Machine,
            is_registered: false,
            ..Default::default()
        }
    }

    /// The MSI product code, when this is a Windows Installer package: the key name, or failing
    /// that the GUID in an msiexec uninstall command.
    pub fn product_code(&self) -> Option<String> {
        let key_name = self.key_name();
        if self.is_windows_installer && key_name.len() == 38 && GUID_PATTERN.is_match(key_name) {
            return Some(key_name.to_ascii_uppercase());
        }

        let command = self.uninstall_string.as_deref()?;
        if !contains_ic(command, "msiexec") {
            return None;
        }
        GUID_PATTERN.find(command).map(|m| m.as_str().to_ascii_uppercase())
    }

    /// A one-line summary for lists: publisher, version, size and date.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(publisher) = self.publisher.as_deref().filter(|p| !p.trim().is_empty()) {
            parts.push(publisher.to_string());
        }
        if let Some(version) = self.display_version.as_deref().filter(|v| !v.trim().is_empty()) {
            parts.push(version.to_string());
        }
        if let Some(kb) = self.estimated_size_kb.filter(|&kb| kb > 0) {
            parts.push(sizes::format(kb as u64 * 1024));
        }
        if let Some(date) = self.install_date {
            parts.push(date.format("%-d %b %Y").to_string());
        }
        parts.join("  ·  ")
    }
}

impl std::fmt::Display for InstalledProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.display_name)
    }
}

/// "LFND_Admin" from "LFND\LFND_Admin": on a label this short the domain says nothing.
pub fn short_account(account: &str) -> String {
    match account.rfind('\\') {
        Some(slash) if slash < account.len() - 1 => account[slash + 1..].to_string(),
        _ => account.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_use_the_account_without_its_domain() {
        assert_eq!(short_account(r"LFND\LFND_Admin"), "LFND_Admin");
        assert_eq!(short_account("LFND_Admin"), "LFND_Admin");
        assert_eq!(short_account(r"PC\"), r"PC\");
    }

    #[test]
    fn product_codes_come_from_the_key_or_the_command() {
        let msi = InstalledProgram {
            key: RegistryLocation::machine(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{ac76ba86-1033-ffff-7760-bc15014ea700}",
            ),
            display_name: "Adobe Acrobat".into(),
            is_windows_installer: true,
            ..Default::default()
        };
        assert_eq!(msi.product_code().as_deref(), Some("{AC76BA86-1033-FFFF-7760-BC15014EA700}"));

        let by_command = InstalledProgram {
            key: RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Contoso"),
            display_name: "Contoso".into(),
            uninstall_string: Some("MsiExec.exe /X{11111111-2222-3333-4444-555555555555}".into()),
            ..Default::default()
        };
        assert_eq!(by_command.product_code().as_deref(), Some("{11111111-2222-3333-4444-555555555555}"));

        let neither = InstalledProgram { display_name: "Plain".into(), ..Default::default() };
        assert!(neither.product_code().is_none());
    }

    #[test]
    fn a_program_known_by_name_names_no_real_entry() {
        let program = InstalledProgram::for_name(" Old Tool ", Some(" "), Some(r"C:\Tools\Old"));
        assert_eq!(program.display_name, "Old Tool");
        assert!(program.publisher.is_none());
        assert!(!program.is_registered);
        assert_eq!(program.install_location.as_deref(), Some(r"C:\Tools\Old"));
    }

    #[test]
    fn who_it_is_installed_for() {
        let mut p = InstalledProgram { scope: ProgramScope::User, ..Default::default() };
        assert_eq!(p.installed_for(), "Just me");
        p.owner = Some(r"LFND\LFND_Admin".into());
        assert_eq!(p.installed_for(), "LFND_Admin only");
        p.scope = ProgramScope::Machine;
        assert_eq!(p.installed_for(), "Everyone");
    }
}
