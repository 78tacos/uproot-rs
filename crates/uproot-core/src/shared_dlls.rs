//! The legacy shared-file reference counts under CurrentVersion\SharedDLLs.
//!
//! Before Windows Installer tracked components itself, installers counted shared files here, and
//! many still do. Windows Installer honours the count: a file whose count is still above zero
//! after a product is removed is kept, because some other program — MSI or not — still uses it.
//! The leftover scan has to honour it too, or it offers exactly the files Windows kept on purpose.

use std::collections::HashMap;

use winreg::enums::RegType;

use crate::path_rules;
use crate::registry_location::RegistryLocation;
use crate::text::fold;

const KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs",
];

/// Counted paths, normalized and folded for case-insensitive lookup.
#[derive(Clone, Debug, Default)]
pub struct SharedDllCounts(HashMap<String, u32>);

impl SharedDllCounts {
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, u32)>) -> Self {
        let mut map = HashMap::new();
        for (path, count) in pairs {
            if let Some(file) = path_rules::normalize(&path) {
                let entry = map.entry(fold(&file)).or_insert(0);
                *entry = (*entry).max(count);
            }
        }
        Self(map)
    }

    pub fn get(&self, file: &str) -> Option<u32> {
        path_rules::normalize(file).and_then(|n| self.0.get(&fold(&n)).copied())
    }

    /// True when a file is counted as used by more programs than `own_uses` — one while the
    /// program being removed still holds its own reference, none once it is gone.
    pub fn is_in_use_by_others(&self, file: &str, own_uses: u32) -> bool {
        self.get(file).is_some_and(|count| count > own_uses)
    }
}

/// Every counted path and its count, from both registry views.
pub fn read() -> SharedDllCounts {
    let mut pairs = Vec::new();

    for path in KEYS {
        let Some(key) = RegistryLocation::machine(path).open() else { continue };

        for (name, value) in key.enum_values().filter_map(Result::ok) {
            if value.vtype == RegType::REG_DWORD && value.bytes.len() >= 4 {
                let count = u32::from_le_bytes([value.bytes[0], value.bytes[1], value.bytes[2], value.bytes[3]]);
                pairs.push((name, count));
            }
        }
    }

    SharedDllCounts::from_pairs(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_counted_for_others_is_in_use() {
        let counts =
            SharedDllCounts::from_pairs([(r"C:\Shared\common.dll".into(), 2), (r"c:\shared\COMMON.dll".into(), 1)]);
        assert!(counts.is_in_use_by_others(r"C:\Shared\common.dll", 1));
        assert!(!counts.is_in_use_by_others(r"C:\Shared\common.dll", 2));
        assert!(!counts.is_in_use_by_others(r"C:\Shared\other.dll", 0));
    }
}
