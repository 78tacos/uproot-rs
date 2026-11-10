//! Reading registry values the way .NET's RegistryKey.GetValue does, which the engine's rules
//! were written against: REG_EXPAND_SZ comes back expanded unless asked otherwise, numbers come
//! back as numbers, and anything unreadable is simply absent.

use winreg::enums::RegType;
use winreg::{RegKey, RegValue};

use crate::win;

/// A REG_SZ-style byte buffer (UTF-16LE, possibly null-terminated) as a String.
pub fn string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    win::from_wide(&units)
}

/// A REG_MULTI_SZ byte buffer as its strings.
pub fn multi_string(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    units.split(|&u| u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

/// The value's text, as `GetValue(name) as string`: REG_SZ as written, REG_EXPAND_SZ expanded,
/// anything else (numbers, binary, multi-strings) None.
pub fn get_string(key: &RegKey, name: &str) -> Option<String> {
    let value = key.get_raw_value(name).ok()?;
    match value.vtype {
        RegType::REG_SZ => Some(string(&value.bytes)),
        RegType::REG_EXPAND_SZ => Some(win::expand_env(&string(&value.bytes))),
        _ => None,
    }
}

/// The value's text without expanding environment variables, as
/// `GetValue(name, null, DoNotExpandEnvironmentNames) as string`.
pub fn get_raw_string(key: &RegKey, name: &str) -> Option<String> {
    let value = key.get_raw_value(name).ok()?;
    match value.vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => Some(string(&value.bytes)),
        _ => None,
    }
}

/// A REG_DWORD, as `GetValue(name) is int`.
pub fn get_dword(key: &RegKey, name: &str) -> Option<u32> {
    let value = key.get_raw_value(name).ok()?;
    dword(&value)
}

/// A REG_DWORD value's number.
pub fn dword(value: &RegValue) -> Option<u32> {
    (value.vtype == RegType::REG_DWORD && value.bytes.len() >= 4)
        .then(|| u32::from_le_bytes([value.bytes[0], value.bytes[1], value.bytes[2], value.bytes[3]]))
}

/// A REG_MULTI_SZ, as `GetValue(name) as string[]`.
pub fn get_multi_string(key: &RegKey, name: &str) -> Option<Vec<String>> {
    let value = key.get_raw_value(name).ok()?;
    (value.vtype == RegType::REG_MULTI_SZ).then(|| multi_string(&value.bytes))
}

/// The names of the key's values; empty when they cannot be read.
pub fn value_names(key: &RegKey) -> Vec<String> {
    key.enum_values().filter_map(Result::ok).map(|(name, _)| name).collect()
}

/// The names of the key's subkeys; empty when they cannot be read.
pub fn subkey_names(key: &RegKey) -> Vec<String> {
    key.enum_keys().filter_map(Result::ok).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn strings_decode_from_utf16() {
        assert_eq!(string(&utf16("Contoso")), "Contoso");
        assert_eq!(string(&[]), "");
        let multi: Vec<u8> = ["a", "bc"].iter().flat_map(|s| utf16(s)).chain([0, 0]).collect();
        assert_eq!(multi_string(&multi), vec!["a", "bc"]);
    }
}
