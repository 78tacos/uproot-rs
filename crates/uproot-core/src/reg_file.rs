//! A .reg export as reg.exe writes it, read back for restoring.
//!
//! A backup file sits in a folder that is not always trustworthy, so it is read once, into memory,
//! checked, and then written back from what was checked: reg.exe is never handed the path, which
//! it would read again, and nothing a different parser might see in the file can reach the
//! registry. Parsing is strict — the header on the first line, every key naming a hive this app
//! works with, nothing after a header's closing bracket or a string's closing quote — and anything
//! else marks the file invalid.

use std::io;

use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{HKEY, REG_VALUE_TYPE, RegSetValueExW};
use windows::core::PCWSTR;
use winreg::RegKey;
use winreg::enums::{KEY_READ, KEY_WOW64_64KEY, KEY_WRITE};

use crate::registry_location::RegistryLocation;
use crate::text::{eq_ic, starts_with_ic, strip_prefix_ic};
use crate::win;

const HEADER: &str = "Windows Registry Editor Version 5.00";

/// REG_LINK: a registry symbolic link, which a genuine export of a leftover never holds.
const REG_LINK: u32 = 6;

/// The data of one value from a .reg file.
///
/// The types the C# engine had a .NET kind for keep their own variant; any other type — a
/// resource list, say, or a REG_DWORD written as `hex(4)` with the wrong number of bytes — is
/// [`RegFileData::Unknown`], kept as its bytes with its registry type number and written back
/// through the registry API with that type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegFileData {
    /// REG_NONE, from `hex(0):`.
    None(Vec<u8>),
    /// REG_SZ, from `"text"`.
    String(String),
    /// REG_EXPAND_SZ, from `hex(2):`, without its terminating nulls.
    ExpandString(String),
    /// REG_BINARY, from `hex:`.
    Binary(Vec<u8>),
    /// REG_DWORD, from `dword:` or a four-byte `hex(4):`.
    DWord(u32),
    /// REG_MULTI_SZ, from `hex(7):`, without the empty strings its terminator leaves.
    MultiString(Vec<String>),
    /// REG_QWORD, from an eight-byte `hex(b):`.
    QWord(u64),
    /// Any other type, as its raw bytes and registry type number.
    Unknown { raw_type: u32, bytes: Vec<u8> },
}

impl RegFileData {
    /// The registry type number this is written with.
    pub fn raw_type(&self) -> u32 {
        match self {
            RegFileData::None(_) => 0,
            RegFileData::String(_) => 1,
            RegFileData::ExpandString(_) => 2,
            RegFileData::Binary(_) => 3,
            RegFileData::DWord(_) => 4,
            RegFileData::MultiString(_) => 7,
            RegFileData::QWord(_) => 0xb,
            RegFileData::Unknown { raw_type, .. } => *raw_type,
        }
    }

    /// The text of a REG_SZ or REG_EXPAND_SZ, and None for anything else.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RegFileData::String(s) | RegFileData::ExpandString(s) => Some(s),
            _ => None,
        }
    }

    /// The bytes handed to RegSetValueExW, laid out as .NET's RegistryKey.SetValue laid them out:
    /// strings with their terminating null, a multi-string with a null after each string and one
    /// more at the end, numbers little-endian.
    pub fn to_bytes(&self) -> Vec<u8> {
        fn utf16(units: impl Iterator<Item = u16>) -> Vec<u8> {
            units.flat_map(u16::to_le_bytes).collect()
        }

        match self {
            RegFileData::None(bytes) | RegFileData::Binary(bytes) | RegFileData::Unknown { bytes, .. } => bytes.clone(),
            RegFileData::String(s) | RegFileData::ExpandString(s) => utf16(s.encode_utf16().chain([0])),
            RegFileData::DWord(n) => n.to_le_bytes().to_vec(),
            RegFileData::QWord(n) => n.to_le_bytes().to_vec(),
            RegFileData::MultiString(strings) => {
                utf16(strings.iter().flat_map(|s| s.encode_utf16().chain([0])).chain([0]))
            }
        }
    }
}

/// One value from a .reg file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegFileValue {
    /// The value's name; empty for the default value (`@`).
    pub name: String,
    /// None for a deletion (`"name"=-`), which an export never holds and
    /// [`RegFile::only_touches`] refuses.
    pub data: Option<RegFileData>,
}

impl RegFileValue {
    /// The text of a REG_SZ or REG_EXPAND_SZ value.
    pub fn as_str(&self) -> Option<&str> {
        self.data.as_ref().and_then(RegFileData::as_str)
    }
}

/// One key section of a .reg file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegFileKey {
    pub location: RegistryLocation,
    /// A `[-HKEY_…]` section, which deletes the key.
    pub delete: bool,
    pub values: Vec<RegFileValue>,
}

/// A parsed .reg file. Only [`RegFile::parse`] and [`RegFile::read`] make one, so what is written
/// back is always exactly what was parsed and checked.
#[derive(Clone, Debug)]
pub struct RegFile {
    keys: Vec<RegFileKey>,
    valid: bool,
}

impl RegFile {
    pub fn keys(&self) -> &[RegFileKey] {
        &self.keys
    }

    /// False when the header is missing, a key header names something unrecognisable, or a line
    /// could not be understood.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Reads the file's bytes once. reg.exe writes UTF-16 with a byte order mark; the encoding is
    /// told by the byte order mark as .NET's File.ReadAllText tells it, UTF-8 when there is none.
    pub fn read(path: &str) -> io::Result<RegFile> {
        Ok(Self::parse(&decode(&std::fs::read(path)?)))
    }

    /// True when every key the file would write is `key` or beneath it, and it deletes nothing:
    /// what a genuine export of that key looks like, and nothing else.
    pub fn only_touches(&self, key: &RegistryLocation) -> bool {
        self.valid
            && !self.keys.is_empty()
            && self.keys.iter().all(|k| {
                !k.delete
                    && !k.location.sub_key.is_empty()
                    && k.location.is_within(key)
                    && k.values.iter().all(|v| v.data.is_some())
            })
    }

    /// The value `name` (empty for the default value) in the first section for `key`.
    pub fn find_value(&self, key: &RegistryLocation, name: &str) -> Option<&RegFileValue> {
        self.keys.iter().find(|k| k.location == *key)?.values.iter().find(|v| eq_ic(&v.name, name))
    }

    /// Writes back exactly what was parsed, and only if all of it lies within `key`. Keys are
    /// created parent first, as the export lists them; values are set one by one.
    pub fn write_within(&self, key: &RegistryLocation) -> Result<(), String> {
        if !self.only_touches(key) {
            return Err(format!("The backup holds more than {}.", key.display_path()));
        }

        for section in &self.keys {
            let root = section.location.hive.predef();
            let (open, _) = root
                .create_subkey_with_flags(&section.location.sub_key, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
                .map_err(|e| format!("Could not create {}: {e}", section.location.display_path()))?;

            for value in &section.values {
                Self::write(&open, value)?;
            }
        }

        Ok(())
    }

    /// Sets one parsed value, including types that have no variant of their own.
    pub fn write(key: &RegKey, value: &RegFileValue) -> Result<(), String> {
        let Some(data) = &value.data else {
            return Err(format!("No data for {}.", value.name));
        };

        let name = win::wide(&value.name);
        let bytes = data.to_bytes();
        let result = unsafe {
            RegSetValueExW(
                HKEY(key.raw_handle()),
                PCWSTR(name.as_ptr()),
                None,
                REG_VALUE_TYPE(data.raw_type()),
                Some(&bytes),
            )
        };

        if result != ERROR_SUCCESS {
            return Err(format!("Could not set {}: {}", value.name, io::Error::from_raw_os_error(result.0 as i32)));
        }
        Ok(())
    }

    pub fn parse(text: &str) -> RegFile {
        let mut keys = Vec::new();
        let lines = logical_lines(text.trim_start_matches('\u{feff}'));

        // The header, and nothing but blank lines before it.
        let first = lines.iter().position(|l| !l.trim().is_empty());
        let Some(first) = first.filter(|&i| lines[i].trim() == HEADER) else {
            return RegFile { keys, valid: false };
        };

        let mut valid = true;
        let mut current: Option<RegistryLocation> = None;
        let mut deleting = false;
        let mut values = Vec::new();

        fn flush(
            keys: &mut Vec<RegFileKey>,
            current: &Option<RegistryLocation>,
            deleting: bool,
            values: &mut Vec<RegFileValue>,
        ) {
            let values = std::mem::take(values);
            if let Some(location) = current {
                keys.push(RegFileKey { location: location.clone(), delete: deleting, values });
            }
        }

        for line in &lines[first + 1..] {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }

            if trimmed.starts_with('[') {
                flush(&mut keys, &current, deleting, &mut values);

                // The key is everything up to the closing bracket, which must end the line.
                if !trimmed.ends_with(']') {
                    valid = false;
                    current = None;
                    continue;
                }

                let mut inner = &trimmed[1..trimmed.len() - 1];
                deleting = inner.starts_with('-');
                if deleting {
                    inner = &inner[1..];
                }

                current = RegistryLocation::parse(inner);
                if current.is_none() {
                    valid = false;
                }
                continue;
            }

            // A value outside any key is not something reg.exe writes.
            if current.is_none() {
                valid = false;
                continue;
            }

            match parse_value(trimmed) {
                Some(value) => values.push(value),
                None => valid = false,
            }
        }

        flush(&mut keys, &current, deleting, &mut values);
        RegFile { keys, valid }
    }
}

/// Text from a file's bytes, the encoding told by its byte order mark as .NET's StreamReader
/// tells it: UTF-16 either way round, UTF-32 either way round, UTF-8 with or without one.
/// Anything that does not decode becomes U+FFFD.
pub(crate) fn decode(bytes: &[u8]) -> String {
    fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
        let (pairs, odd) = bytes.as_chunks::<2>();
        let mut text = String::from_utf16_lossy(&pairs.iter().map(|&pair| unit(pair)).collect::<Vec<_>>());
        if !odd.is_empty() {
            text.push('\u{fffd}');
        }
        text
    }

    fn utf32(bytes: &[u8], unit: fn([u8; 4]) -> u32) -> String {
        let (quads, odd) = bytes.as_chunks::<4>();
        let mut text: String = quads.iter().map(|&quad| char::from_u32(unit(quad)).unwrap_or('\u{fffd}')).collect();
        if !odd.is_empty() {
            text.push('\u{fffd}');
        }
        text
    }

    match bytes {
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xff, 0xfe, 0, 0, rest @ ..] => utf32(rest, u32::from_le_bytes),
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0, 0, 0xfe, 0xff, rest @ ..] => utf32(rest, u32::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Lines, with reg.exe's continuations joined up. Any of CR LF, LF or a lone CR ends a line;
/// only a hex value's data is ever wrapped, so only a line of one continues onto the next.
fn logical_lines(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = Vec::new();
    let mut builder = String::new();

    for raw in text.split('\n') {
        let line = if builder.is_empty() { raw } else { raw.trim_start() };
        let trimmed_end = line.trim_end();
        let is_hex_value = !builder.is_empty() || is_hex_value_line(trimmed_end);

        if is_hex_value && trimmed_end.ends_with(",\\") {
            builder.push_str(&trimmed_end[..trimmed_end.len() - 1]);
            continue;
        }

        builder.push_str(line);
        lines.push(std::mem::take(&mut builder));
    }

    if !builder.is_empty() {
        lines.push(builder);
    }
    lines
}

fn is_hex_value_line(line: &str) -> bool {
    let start = line.trim_start();
    if !(start.starts_with('"') || start.starts_with('@')) {
        return false;
    }

    let equals = if start.starts_with('@') {
        1
    } else {
        match read_quoted(start) {
            Some((end, _)) => end,
            None => return false,
        }
    };

    starts_with_ic(start[equals..].trim_start(), "=hex")
}

fn parse_value(line: &str) -> Option<RegFileValue> {
    let (name, rest) = if line.starts_with('@') {
        (String::new(), 1)
    } else if line.starts_with('"') {
        let (end, name) = read_quoted(line)?;
        (name, end)
    } else {
        return None;
    };

    let rest = skip_spaces(line, rest);
    if !line[rest..].starts_with('=') {
        return None;
    }
    let data = line[rest + 1..].trim();

    // A deletion: never in an export, and refused by only_touches.
    if data == "-" {
        return Some(RegFileValue { name, data: None });
    }

    if data.starts_with('"') {
        let (end, text) = read_quoted(data)?;
        if !data[end..].trim().is_empty() {
            return None;
        }
        return Some(RegFileValue { name, data: Some(RegFileData::String(text)) });
    }

    if let Some(digits) = strip_prefix_ic(data, "dword:") {
        if digits.encode_utf16().count() != 8 {
            return None;
        }
        let number = dotnet_hex(digits)?;
        return Some(RegFileValue { name, data: Some(RegFileData::DWord(number)) });
    }

    if !starts_with_ic(data, "hex") {
        return None;
    }

    let colon = data.find(':')?;

    let mut raw_type = 3;
    let prefix = &data[..colon];
    if prefix.len() > 3 {
        let inner = strip_prefix_ic(prefix, "hex(")?.strip_suffix(')')?;
        // Read as a signed number, as the C# did, and a negative type refused: eight digits from
        // 80000000 up are negative.
        raw_type = dotnet_hex(inner).filter(|&n| n <= i32::MAX as u32)?;
    } else if !prefix.eq_ignore_ascii_case("hex") {
        return None;
    }

    if raw_type == REG_LINK {
        return None;
    }
    let bytes = bytes(&data[colon + 1..])?;

    let data = match raw_type {
        0 => RegFileData::None(bytes),
        2 => RegFileData::ExpandString(utf16(&bytes).trim_end_matches('\0').to_string()),
        3 => RegFileData::Binary(bytes),
        4 if bytes.len() == 4 => RegFileData::DWord(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        7 => RegFileData::MultiString(multi_string(&bytes)),
        0xb if bytes.len() == 8 => {
            let mut number = [0u8; 8];
            number.copy_from_slice(&bytes);
            RegFileData::QWord(u64::from_le_bytes(number))
        }

        // A type with no variant of its own — a resource list, say — kept as its bytes and
        // written back through the registry API with its own type number.
        _ => RegFileData::Unknown { raw_type, bytes },
    };

    Some(RegFileValue { name, data: Some(data) })
}

/// The byte index of the first character at or after `index` that is not white space.
fn skip_spaces(text: &str, index: usize) -> usize {
    let rest = &text[index..];
    index + rest.len() - rest.trim_start().len()
}

/// Reads a quoted string with .reg escapes, from the opening quote that starts `text`; returns
/// the byte index after the closing quote, and the text inside.
fn read_quoted(text: &str) -> Option<(usize, String)> {
    let mut value = String::new();
    let mut chars = text.char_indices().skip(1);

    while let Some((i, c)) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some((_, escaped)) => value.push(escaped),
                // A backslash at the very end escapes nothing, and no closing quote follows.
                None => return None,
            }
            continue;
        }

        if c == '"' {
            return Some((i + 1, value));
        }

        value.push(c);
    }

    None
}

/// A hexadecimal number as .NET's NumberStyles.HexNumber reads one: optional white space (tab to
/// carriage return, or a space) either side of the digits, no sign or "0x", and — a quirk of
/// .NET's number parsing — any number of null characters after it all. None when it does not
/// fit in 32 bits.
fn dotnet_hex(text: &str) -> Option<u32> {
    let is_white = |c: char| matches!(c, '\t'..='\r' | ' ');
    let rest = text.trim_start_matches(is_white);
    let end = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
    let (digits, tail) = rest.split_at(end);

    if digits.is_empty() || !tail.trim_start_matches(is_white).chars().all(|c| c == '\0') {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

/// Comma-separated pairs of hex digits. Empty entries are skipped; any entry that is not
/// exactly two digits makes the whole thing invalid.
fn bytes(hex: &str) -> Option<Vec<u8>> {
    hex.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            if part.encode_utf16().count() != 2 {
                return None;
            }
            dotnet_hex(part).and_then(|n| u8::try_from(n).ok())
        })
        .collect()
}

/// Little-endian UTF-16, an odd last byte dropped.
fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    String::from_utf16_lossy(&units)
}

fn multi_string(bytes: &[u8]) -> Vec<String> {
    let text = utf16(bytes);
    let mut parts: Vec<String> = text.split('\0').map(str::to_string).collect();

    // Terminated by a double null: drop the empty strings it leaves at the end.
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_links::tests::TestKey;
    use windows::Win32::System::Registry::RegQueryValueExW;

    const EXPORT: &str = r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Contoso\Widget]
@="default"
"Name"="Contoso \"Widget\" C:\\Tools"
"Count"=dword:0000002a
"Big"=hex(b):01,00,00,00,00,00,00,00
"Path"=hex(2):25,00,54,00,45,00,4d,00,50,00,25,00,00,00
"List"=hex(7):61,00,00,00,62,00,00,00,00,00
"Blob"=hex:de,ad,\
  be,ef

[HKEY_CURRENT_USER\Software\Contoso\Widget\Sub]
"X"="y""#;

    const HEAD: &str = "Windows Registry Editor Version 5.00\r\n\r\n";

    fn user(sub_key: &str) -> RegistryLocation {
        RegistryLocation::current_user(sub_key)
    }

    fn data<'a>(file: &'a RegFile, key: &RegistryLocation, name: &str) -> &'a RegFileData {
        file.find_value(key, name).and_then(|v| v.data.as_ref()).unwrap()
    }

    /// The type number and bytes of a value, straight from the registry.
    fn raw_value(key: &RegKey, name: &str) -> (u32, Vec<u8>) {
        let name = win::wide(name);
        let mut kind = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        unsafe {
            let first = RegQueryValueExW(
                HKEY(key.raw_handle()),
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            );
            assert_eq!(first, ERROR_SUCCESS);
            let mut bytes = vec![0u8; size as usize];
            let second = RegQueryValueExW(
                HKEY(key.raw_handle()),
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(bytes.as_mut_ptr()),
                Some(&mut size),
            );
            assert_eq!(second, ERROR_SUCCESS);
            bytes.truncate(size as usize);
            (kind.0, bytes)
        }
    }

    #[test]
    fn a_reg_export_is_read_back_value_by_value() {
        let file = RegFile::parse(EXPORT);
        let key = user(r"Software\Contoso\Widget");

        assert!(file.is_valid());
        assert_eq!(file.keys().len(), 2);
        assert_eq!(file.find_value(&key, "").unwrap().as_str(), Some("default"));
        assert_eq!(file.find_value(&key, "Name").unwrap().as_str(), Some(r#"Contoso "Widget" C:\Tools"#));
        assert_eq!(data(&file, &key, "count"), &RegFileData::DWord(42));
        assert_eq!(data(&file, &key, "Big"), &RegFileData::QWord(1));
        assert_eq!(data(&file, &key, "Path"), &RegFileData::ExpandString("%TEMP%".into()));
        assert_eq!(data(&file, &key, "List"), &RegFileData::MultiString(vec!["a".into(), "b".into()]));
        assert_eq!(data(&file, &key, "Blob"), &RegFileData::Binary(vec![0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn a_reg_file_is_trusted_only_for_its_own_key() {
        let file = RegFile::parse(EXPORT);

        assert!(file.only_touches(&user(r"Software\Contoso\Widget")));
        assert!(file.only_touches(&user(r"Software\Contoso")));
        assert!(!file.only_touches(&user(r"Software\Contoso\Widget\Sub")));

        let contoso = user(r"Software\Contoso");
        let evil = format!("{EXPORT}\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Evil]\r\n");
        let deleting = format!("{EXPORT}\r\n[-HKEY_CURRENT_USER\\Software\\Contoso\\Widget]\r\n");
        let gone = format!("{EXPORT}\r\n\"Gone\"=-\r\n");
        assert!(!RegFile::parse(&evil).only_touches(&contoso));
        assert!(!RegFile::parse(&deleting).only_touches(&contoso));
        assert!(!RegFile::parse(&gone).only_touches(&contoso));
        assert!(!RegFile::parse("[HKEY_CLASSES_ROOT\\x]\r\n").only_touches(&user("x")));
    }

    #[test]
    fn anything_a_genuine_export_would_not_contain_marks_a_reg_file_invalid() {
        let key = user(r"Software\Contoso");
        let parse = |rest: &str| RegFile::parse(&format!("{HEAD}{rest}"));

        // The header has to come first.
        assert!(!RegFile::parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\n").is_valid());
        assert!(!RegFile::parse(&format!("; note\r\n{HEAD}[HKEY_CURRENT_USER\\Software\\Contoso]\r\n")).is_valid());

        // A header is one key to its last bracket — key names may hold brackets — so a second
        // header on the same line is just part of an odd key name, and not within Contoso.
        assert!(!parse("[HKEY_CURRENT_USER\\Software\\Contoso] [HKEY_LOCAL_MACHINE\\SOFTWARE]\r\n").only_touches(&key));
        assert!(!parse("[HKEY_CURRENT_USER\\Software\\Contoso] trailing\r\n").is_valid());

        // Nothing after a string's closing quote.
        assert!(!parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\n\"a\"=\"b\" \"c\"\r\n").is_valid());

        // A lone carriage return ends a line, so a header cannot hide on the end of another.
        let hidden =
            parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\"a\"=\"b\"\r[HKEY_LOCAL_MACHINE\\SOFTWARE\\Evil]\r\n");
        assert!(!hidden.only_touches(&key));

        // Only a hex value's data continues onto the next line.
        let joined =
            parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\n; ,\\\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Evil]\r\n");
        assert!(!joined.only_touches(&key));

        // Registry links, malformed numbers and malformed bytes are refused.
        assert!(!parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\n\"SymbolicLinkValue\"=hex(6):5c,00\r\n").is_valid());
        assert!(!parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\n\"n\"=dword:1\r\n").is_valid());
        assert!(!parse("[HKEY_CURRENT_USER\\Software\\Contoso]\r\n\"b\"=hex:1,2\r\n").is_valid());
    }

    #[test]
    fn a_value_of_a_type_with_no_variant_is_written_back_with_its_own_type() {
        let root = TestKey::new();
        let key = user(&format!(r"{}\Resources", root.0));

        // REG_DWORD_BIG_ENDIAN: a real type that .NET had no kind for, written back as bytes.
        let file = RegFile::parse(&format!(
            "{HEAD}[HKEY_CURRENT_USER\\{}\\Resources]\r\n\"Big\"=hex(5):01,02,03,04\r\n\"Name\"=\"x\"\r\n",
            root.0
        ));
        assert!(file.only_touches(&key));

        file.write_within(&key).unwrap();

        let open = key.open().unwrap();
        assert_eq!(raw_value(&open, "Big"), (5, vec![1, 2, 3, 4]));
        assert_eq!(open.get_value::<String, _>("Name").unwrap(), "x");

        // Writing outside the key it was checked against is refused outright.
        assert!(file.write_within(&user(&format!(r"{}\Other", root.0))).is_err());
    }

    #[test]
    fn every_kind_is_written_as_dotnet_wrote_it() {
        let root = TestKey::new();
        let key = user(&root.0);
        let lines = [
            r#"@="default""#,
            r#""Count"=dword:0000002a"#,
            r#""Big"=hex(b):01,00,00,00,00,00,00,00"#,
            r#""Path"=hex(2):25,00,54,00,25,00,00,00"#,
            r#""List"=hex(7):61,00,00,00,62,00,00,00,00,00"#,
            r#""Empty"=hex(7):00,00"#,
            r#""Blob"=hex:de,ad"#,
            r#""Nothing"=hex(0):"#,
        ];
        let file = RegFile::parse(&format!("{HEAD}[HKEY_CURRENT_USER\\{}]\r\n{}\r\n", root.0, lines.join("\r\n")));
        assert!(file.only_touches(&key));
        file.write_within(&key).unwrap();

        let open = key.open().unwrap();
        let utf16z = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(raw_value(&open, ""), (1, utf16z("default")));
        assert_eq!(raw_value(&open, "Count"), (4, vec![0x2a, 0, 0, 0]));
        assert_eq!(raw_value(&open, "Big"), (0xb, vec![1, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(raw_value(&open, "Path"), (2, utf16z("%T%")));
        assert_eq!(raw_value(&open, "List"), (7, [utf16z("a"), utf16z("b"), vec![0, 0]].concat()));
        assert_eq!(raw_value(&open, "Empty"), (7, vec![0, 0]));
        assert_eq!(raw_value(&open, "Blob"), (3, vec![0xde, 0xad]));
        assert_eq!(raw_value(&open, "Nothing"), (0, vec![]));
    }

    #[test]
    fn a_file_as_reg_exe_writes_it_is_read_from_disk() {
        let path = std::env::temp_dir().join(format!("uproot-regfile-{:x}.reg", std::process::id()));
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(EXPORT.replace('\n', "\r\n").encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&path, bytes).unwrap();

        let file = RegFile::read(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);

        let file = file.unwrap();
        let widget = user(r"Software\Contoso\Widget");
        assert!(file.is_valid());
        assert!(file.only_touches(&user(r"Software\Contoso")));
        assert_eq!(data(&file, &widget, "Blob"), &RegFileData::Binary(vec![0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn numbers_are_read_as_dotnet_read_them() {
        assert_eq!(dotnet_hex("0000002a"), Some(0x2a));
        assert_eq!(dotnet_hex(" 000002a"), Some(0x2a));
        assert_eq!(dotnet_hex("2a\0"), Some(0x2a));
        assert_eq!(dotnet_hex("ffffffff"), Some(u32::MAX));
        assert_eq!(dotnet_hex("1ffffffff"), None);
        assert_eq!(dotnet_hex("0x2a"), None);
        assert_eq!(dotnet_hex("+2a"), None);
        assert_eq!(dotnet_hex("2 a"), None);
        assert_eq!(dotnet_hex(""), None);

        let value = |data: &str| parse_value(&format!("\"v\"={data}")).and_then(|v| v.data);
        assert_eq!(value("hex(5):01"), Some(RegFileData::Unknown { raw_type: 5, bytes: vec![1] }));
        assert_eq!(value("hex(4):01,00"), Some(RegFileData::Unknown { raw_type: 4, bytes: vec![1, 0] }));
        assert_eq!(value("hex(80000000):01"), None);
        assert_eq!(value("hex():01"), None);
        assert_eq!(value("hexx:01"), None);
        assert_eq!(value("HEX:01, ,02"), Some(RegFileData::Binary(vec![1, 2])));
        assert_eq!(value("dword:0000002A"), Some(RegFileData::DWord(42)));
    }
}
