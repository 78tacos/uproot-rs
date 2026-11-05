//! A registry key named by hive and literal path.
//!
//! Everything is opened through the 64-bit view, with 32-bit locations spelled out as literal
//! WOW6432Node segments rather than reached through the 32-bit view. That way redirection never
//! happens behind the scanner's back: the path a leftover is shown with is exactly the key that
//! gets exported and deleted.

use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};
use winreg::RegKey;
use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE,
};

use crate::text::{eq_ic, fold, starts_with_ic};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Hive {
    LocalMachine,
    CurrentUser,
    Users,
    ClassesRoot,
}

impl Hive {
    pub fn short_name(self) -> &'static str {
        match self {
            Hive::LocalMachine => "HKLM",
            Hive::CurrentUser => "HKCU",
            Hive::Users => "HKU",
            Hive::ClassesRoot => "HKCR",
        }
    }

    pub fn predef(self) -> RegKey {
        RegKey::predef(match self {
            Hive::LocalMachine => HKEY_LOCAL_MACHINE,
            Hive::CurrentUser => HKEY_CURRENT_USER,
            Hive::Users => HKEY_USERS,
            Hive::ClassesRoot => HKEY_CLASSES_ROOT,
        })
    }
}

#[derive(Clone, Debug)]
pub struct RegistryLocation {
    pub hive: Hive,
    pub sub_key: String,
}

impl PartialEq for RegistryLocation {
    fn eq(&self, other: &Self) -> bool {
        self.hive == other.hive && eq_ic(&self.sub_key, &other.sub_key)
    }
}

impl Eq for RegistryLocation {}

impl Hash for RegistryLocation {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hive.hash(state);
        fold(&self.sub_key).hash(state);
    }
}

impl fmt::Display for RegistryLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_path())
    }
}

/// Subkeys of Software\Classes that WOW64 still redirects for 32-bit code. The rest of Classes
/// has been shared between the two views since Windows 7.
const REDIRECTED_CLASSES_KEYS: &[&str] = &["CLSID", "DirectShow", "Interface", "Media Type", "MediaFoundation"];

/// Keys directly under HKLM\SOFTWARE that 32-bit code sees unredirected.
const SHARED_SOFTWARE_KEYS: &[&str] = &["Classes", "Policies", "RegisteredApplications", "WOW6432Node", "Clients"];

fn trim(sub_key: &str) -> String {
    sub_key.trim().trim_matches('\\').to_string()
}

impl RegistryLocation {
    pub fn new(hive: Hive, sub_key: &str) -> Self {
        Self { hive, sub_key: trim(sub_key) }
    }

    pub fn machine(sub_key: &str) -> Self {
        Self::new(Hive::LocalMachine, sub_key)
    }

    pub fn current_user(sub_key: &str) -> Self {
        Self::new(Hive::CurrentUser, sub_key)
    }

    pub fn users(sub_key: &str) -> Self {
        Self::new(Hive::Users, sub_key)
    }

    pub fn hive_name(&self) -> &'static str {
        self.hive.short_name()
    }

    /// The path as a person reads it, and as reg.exe accepts it.
    pub fn display_path(&self) -> String {
        if self.sub_key.is_empty() {
            self.hive_name().to_string()
        } else {
            format!(r"{}\{}", self.hive_name(), self.sub_key)
        }
    }

    pub fn leaf_name(&self) -> &str {
        match self.sub_key.rfind('\\') {
            Some(i) => &self.sub_key[i + 1..],
            None => &self.sub_key,
        }
    }

    pub fn parent(&self) -> Option<RegistryLocation> {
        if self.sub_key.is_empty() {
            return None;
        }
        let sub = match self.sub_key.rfind('\\') {
            Some(i) => &self.sub_key[..i],
            None => "",
        };
        Some(RegistryLocation { hive: self.hive, sub_key: sub.to_string() })
    }

    pub fn depth(&self) -> usize {
        if self.sub_key.is_empty() { 0 } else { self.sub_key.matches('\\').count() + 1 }
    }

    pub fn child(&self, name: &str) -> RegistryLocation {
        let sub = if self.sub_key.is_empty() { name.to_string() } else { format!(r"{}\{}", self.sub_key, name) };
        RegistryLocation { hive: self.hive, sub_key: sub }
    }

    /// True when this key is the same as, or sits underneath, `other`.
    pub fn is_within(&self, other: &RegistryLocation) -> bool {
        self.hive == other.hive
            && (other.sub_key.is_empty()
                || eq_ic(&self.sub_key, &other.sub_key)
                || starts_with_ic(&self.sub_key, &format!(r"{}\", other.sub_key)))
    }

    /// Opens the key through the 64-bit view. None when it does not exist or cannot be opened.
    pub fn open(&self) -> Option<RegKey> {
        self.open_with(KEY_READ)
    }

    pub fn open_writable(&self) -> Option<RegKey> {
        self.open_with(KEY_READ | KEY_WRITE)
    }

    pub fn open_with(&self, access: u32) -> Option<RegKey> {
        let root = self.hive.predef();
        root.open_subkey_with_flags(&self.sub_key, access | KEY_WOW64_64KEY).ok()
    }

    pub fn exists(&self) -> bool {
        self.open().is_some()
    }

    /// Parses "HKLM\SOFTWARE\X", "HKEY_CURRENT_USER\Software\X" and the like. None when the hive
    /// is not one this app works with.
    pub fn parse(path: &str) -> Option<RegistryLocation> {
        let path = path.trim();
        if path.is_empty() {
            return None;
        }
        let trimmed = path.trim_matches('\\');
        let (hive_name, rest) = match trimmed.find('\\') {
            Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
            None => (trimmed, ""),
        };

        let hive = match hive_name.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Hive::LocalMachine,
            "HKCU" | "HKEY_CURRENT_USER" => Hive::CurrentUser,
            "HKU" | "HKEY_USERS" => Hive::Users,
            _ => return None,
        };

        Some(RegistryLocation::new(hive, rest))
    }

    /// Where a key written by 32-bit code actually lives, spelled with WOW6432Node. A 32-bit MSI
    /// component that writes HKLM\SOFTWARE\Adobe lands in HKLM\SOFTWARE\WOW6432Node\Adobe, and
    /// the leftover has to be looked for there.
    pub fn as_32bit_write(&self) -> RegistryLocation {
        let parts: Vec<&str> = self.sub_key.split('\\').collect();
        if parts.len() < 2 {
            return self.clone();
        }

        let software_index = if self.hive == Hive::Users { 1 } else { 0 };
        if parts.len() <= software_index + 1 || !eq_ic(parts[software_index], "Software") {
            return self.clone();
        }

        let next = parts[software_index + 1];

        if eq_ic(next, "Classes") {
            if parts.len() > software_index + 2
                && REDIRECTED_CLASSES_KEYS.iter().any(|k| eq_ic(k, parts[software_index + 2]))
            {
                return self.insert(&parts, software_index + 2, "WOW6432Node");
            }
            return self.clone();
        }

        // HKCU\Software is shared apart from Classes; only the machine hive redirects wholesale.
        if self.hive != Hive::LocalMachine {
            return self.clone();
        }
        if SHARED_SOFTWARE_KEYS.iter().any(|k| eq_ic(k, next)) {
            return self.clone();
        }

        self.insert(&parts, software_index + 1, "WOW6432Node")
    }

    fn insert(&self, parts: &[&str], index: usize, segment: &str) -> RegistryLocation {
        let mut list: Vec<&str> = parts.to_vec();
        list.insert(index, segment);
        RegistryLocation { hive: self.hive, sub_key: list.join("\\") }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_displays() {
        let key = RegistryLocation::parse(r"HKEY_LOCAL_MACHINE\SOFTWARE\Contoso\").unwrap();
        assert_eq!(key.hive, Hive::LocalMachine);
        assert_eq!(key.display_path(), r"HKLM\SOFTWARE\Contoso");
        assert_eq!(key.leaf_name(), "Contoso");
        assert_eq!(key.depth(), 2);
        assert_eq!(key.parent().unwrap().display_path(), r"HKLM\SOFTWARE");
        assert!(RegistryLocation::parse(r"HKCR\.txt").is_none());
        assert!(RegistryLocation::parse("  ").is_none());
    }

    #[test]
    fn compares_without_case() {
        let a = RegistryLocation::machine(r"SOFTWARE\Contoso");
        let b = RegistryLocation::machine(r"software\CONTOSO");
        assert_eq!(a, b);
        let set: std::collections::HashSet<_> = [a.clone(), b].into_iter().collect();
        assert_eq!(set.len(), 1);
        assert!(RegistryLocation::machine(r"SOFTWARE\Contoso\App").is_within(&a));
        assert!(!RegistryLocation::machine(r"SOFTWARE\ContosoTools").is_within(&a));
    }

    #[test]
    fn finds_where_32bit_writes_land() {
        assert_eq!(
            RegistryLocation::machine(r"SOFTWARE\Adobe\Acrobat").as_32bit_write().sub_key,
            r"SOFTWARE\WOW6432Node\Adobe\Acrobat"
        );
        assert_eq!(
            RegistryLocation::machine(r"SOFTWARE\Classes\CLSID\{x}").as_32bit_write().sub_key,
            r"SOFTWARE\Classes\WOW6432Node\CLSID\{x}"
        );
        assert_eq!(
            RegistryLocation::machine(r"SOFTWARE\Classes\.txt").as_32bit_write().sub_key,
            r"SOFTWARE\Classes\.txt"
        );
        assert_eq!(
            RegistryLocation::current_user(r"Software\Contoso").as_32bit_write().sub_key,
            r"Software\Contoso"
        );
        assert_eq!(
            RegistryLocation::users(r"S-1-5-21-1\Software\Classes\CLSID\{x}").as_32bit_write().sub_key,
            r"S-1-5-21-1\Software\Classes\WOW6432Node\CLSID\{x}"
        );
    }
}
