//! What an Inno Setup uninstaller's log (unins000.dat) says was installed.
//!
//! Inno Setup writes every file, folder and registry key it creates into this log, and its
//! uninstaller replays the log in reverse. When the file matches Inno Setup's binary (b) log
//! format, its CRC-framed record stream is decoded by opcode so only file/folder installation
//! records (and not [Run]/[UninstallRun] commands, [UninstallDelete] rules, or pre-existing files)
//! populate `files`. If the binary framing cannot be verified, parsing falls back to regex
//! extraction and marks `parsed_records` as false so the scanner does not auto-select unverified
//! paths outside the install folder.
//!
//! Registry records keep their hive as a separate number the extraction does not resolve here, so
//! the keys come back without one; the scanner tries them against the hive the program was
//! registered in.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::text::{contains_ic, fold};

/// What an Inno Setup log recorded: the app it belongs to, and the paths and registry keys in it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InnoSetupLog {
    pub app_id: Option<String>,
    pub app_name: Option<String>,
    pub is_64bit: bool,
    /// True when the log's binary records were decoded by opcode, so `files` contains only
    /// file/folder installation records rather than regex-scraped paths.
    pub parsed_records: bool,
    /// Files and folders, de-duplicated and sorted ignoring case.
    pub files: Vec<String>,
    /// Registry keys without their hive, de-duplicated and sorted ignoring case.
    pub registry_keys: Vec<String>,
}

/// The log is skipped past this size: a real one is a few megabytes at most.
const MAXIMUM_SIZE: u64 = 64 * 1024 * 1024;

/// The fixed header: a 64-byte ID, then the AppId and AppName as 128-byte fields, then the rest.
const HEADER_SIZE: usize = 448;
const CRC_HEADER_SIZE: usize = 12;
const RECORD_HEADER_SIZE: usize = 10;
const FLAG_DONT_CHECK_REC_CRCS: i32 = 0x02;

// Inno Setup TUninstallRecTyp opcodes (Shared.UninstallLog.pas).
const UT_DELETE_DIR_OR_FILES: u16 = 0x81;
const UT_DELETE_FILE: u16 = 0x82;
const UT_DELETE_GROUP_OR_ITEM: u16 = 0x83;
const UT_REG_DELETE_ENTIRE_KEY: u16 = 0x86;
const UT_REG_CLEAR_VALUE: u16 = 0x87;
const UT_REG_DELETE_KEY_IF_EMPTY: u16 = 0x88;
const UT_REG_DELETE_VALUE: u16 = 0x89;

// Inno Setup utDeleteFile ExtraData flag: file already existed before this install ran.
const UT_DELETE_FILE_EXISTED_BEFORE_INSTALL: i32 = 0x01;

// Inno Setup utDeleteDirOrFiles ExtraData flags (Setup.UninstallLog.pas).
const UT_DELETE_DIR_OR_FILES_EXTRA: i32 = 0x01;
const UT_DELETE_DIR_OR_FILES_IS_DIR: i32 = 0x02;
const UT_DELETE_DIR_OR_FILES_DELETE_FILES: i32 = 0x04;
const UT_DELETE_DIR_OR_FILES_DELETE_SUBDIRS_ALSO: i32 = 0x08;

// A path runs until a character no real path in a log would contain. Everything past Latin is
// excluded because a stray length field decodes as CJK and would otherwise glue itself on.
static PATH_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z]:\\[\x20-\x7E\u{A0}-\u{24F}]{2,259}").unwrap());

/// A registry key under Software or SYSTEM. The C# pattern also required that no letter come
/// right before it, (?<![A-Za-z]); the regex crate has no look-behind, so [`registry_keys_in`]
/// checks that itself.
static REGISTRY_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(Software|SYSTEM)\\[\x20-\x7E\u{A0}-\u{24F}]{2,255}").unwrap());

impl InnoSetupLog {
    pub const HEADER_PREFIX: &'static str = "Inno Setup Uninstall Log";

    /// The log beside an Inno uninstaller: unins000.exe keeps unins000.dat.
    pub fn log_path_for(uninstaller_path: Option<&str>) -> Option<String> {
        let path = uninstaller_path.filter(|p| !p.trim().is_empty())?;
        let log = change_extension(path, ".dat");
        Path::new(&log).is_file().then_some(log)
    }

    /// Reads a log. None when the file is missing, too large, or not an Inno Setup log.
    pub fn read(path: &str) -> Option<InnoSetupLog> {
        let bytes = read_limited(path, HEADER_SIZE as u64, MAXIMUM_SIZE)?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Option<InnoSetupLog> {
        if bytes.len() < HEADER_SIZE {
            return None;
        }

        // Header: a 64-byte ID, then the AppId and AppName as fixed 128-byte ANSI fields.
        let id = ascii(&bytes[0..64]);
        let id = id.trim_end_matches(['\0', ' ']);
        if !id.starts_with(Self::HEADER_PREFIX) {
            return None;
        }

        let app_id = ascii(&bytes[64..192]);
        let app_id = app_id.trim_end_matches(['\0', ' ']);
        let app_name = ascii(&bytes[192..320]);
        let app_name = app_name.trim_end_matches(['\0', ' ']);

        // Keyed by the folded text, so the first spelling found wins and iteration is sorted
        // ignoring case.
        let mut files = BTreeMap::new();
        let mut keys = BTreeMap::new();

        let parsed_records = try_parse_binary_records(bytes, &mut files, &mut keys);

        if !parsed_records {
            // Fallback for older or unrecognized binary layouts: regex-scrape paths and keys,
            // leaving parsed_records = false so the scanner treats external paths conservatively.
            // Unicode builds store UTF-16 strings, which can start on either byte, and older ANSI
            // builds store single-byte ones; all three decodings are searched.
            let texts = [utf16(bytes), utf16(&bytes[1..]), latin1(bytes)];

            for text in &texts {
                for found in PATH_PATTERN.find_iter(text) {
                    let value = clean_tail(found.as_str());

                    // Wildcards are delete patterns ("new_*"), not things that were installed.
                    if value.chars().count() > 3 && !value.contains('*') && !value.contains('?') {
                        files.entry(fold(value)).or_insert_with(|| value.to_string());
                    }
                }

                for found in registry_keys_in(text) {
                    let value = clean_tail(found);
                    if value.contains('\\') && !value.contains('*') {
                        keys.entry(fold(value)).or_insert_with(|| value.to_string());
                    }
                }
            }
        }

        Some(InnoSetupLog {
            app_id: (!app_id.trim().is_empty()).then(|| app_id.to_string()),
            app_name: (!app_name.trim().is_empty()).then(|| app_name.to_string()),
            is_64bit: contains_ic(id, "64-bit"),
            parsed_records,
            files: files.into_values().collect(),
            registry_keys: keys.into_values().collect(),
        })
    }
}

fn try_parse_binary_records(
    bytes: &[u8],
    files: &mut BTreeMap<String, String>,
    keys: &mut BTreeMap<String, String>,
) -> bool {
    let header_crc = u32::from_le_bytes(bytes[HEADER_SIZE - 4..HEADER_SIZE].try_into().unwrap());
    if header_crc != compute_crc32(&bytes[..HEADER_SIZE - 4]) {
        return false;
    }

    let num_recs = i32::from_le_bytes(bytes[324..328].try_into().unwrap());
    let end_offset = u32::from_le_bytes(bytes[328..332].try_into().unwrap());
    let flags = i32::from_le_bytes(bytes[332..336].try_into().unwrap());

    if num_recs < 0 || (end_offset as usize) < HEADER_SIZE || (end_offset as usize) > bytes.len() {
        return false;
    }

    let check_rec_crcs = (flags & FLAG_DONT_CHECK_REC_CRCS) == 0;
    let end = end_offset as usize;
    let mut stream = Vec::with_capacity(end - HEADER_SIZE);
    let mut offset = HEADER_SIZE;

    while offset < end {
        if end - offset < CRC_HEADER_SIZE {
            return false;
        }

        let block_size = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let not_size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
        let block_crc = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
        offset += CRC_HEADER_SIZE;

        if not_size != !block_size || (block_size as usize) > end - offset {
            return false;
        }

        let block = &bytes[offset..offset + block_size as usize];
        if check_rec_crcs && block_crc != compute_crc32(block) {
            return false;
        }

        stream.extend_from_slice(block);
        offset += block_size as usize;
    }

    let mut parsed_files = BTreeMap::new();
    let mut parsed_keys = BTreeMap::new();
    let mut pos = 0usize;

    for _ in 0..num_recs {
        if stream.len() - pos < RECORD_HEADER_SIZE {
            return false;
        }

        let typ = u16::from_le_bytes(stream[pos..pos + 2].try_into().unwrap());
        let extra_data = i32::from_le_bytes(stream[pos + 2..pos + 6].try_into().unwrap());
        let data_size = u32::from_le_bytes(stream[pos + 6..pos + 10].try_into().unwrap()) as usize;
        pos += RECORD_HEADER_SIZE;

        if data_size > stream.len() - pos {
            return false;
        }

        let data = &stream[pos..pos + data_size];
        pos += data_size;

        match typ {
            UT_DELETE_FILE => {
                if (extra_data & UT_DELETE_FILE_EXISTED_BEFORE_INSTALL) != 0 {
                    continue;
                }
                let Some(path) = try_read_first_string(data) else { return false };
                add_candidate_path(&mut parsed_files, &path);
            }
            UT_DELETE_DIR_OR_FILES => {
                // Only directories created by Setup set IsDir without Extra or delete-pattern flags;
                // [UninstallDelete] rules carry Extra and/or omit IsDir.
                if (extra_data & UT_DELETE_DIR_OR_FILES_IS_DIR) == 0
                    || (extra_data
                        & (UT_DELETE_DIR_OR_FILES_EXTRA
                            | UT_DELETE_DIR_OR_FILES_DELETE_FILES
                            | UT_DELETE_DIR_OR_FILES_DELETE_SUBDIRS_ALSO))
                        != 0
                {
                    continue;
                }
                let Some(path) = try_read_first_string(data) else { return false };
                add_candidate_path(&mut parsed_files, &path);
            }
            UT_DELETE_GROUP_OR_ITEM => {
                let Some(path) = try_read_first_string(data) else { return false };
                add_candidate_path(&mut parsed_files, &path);
            }
            UT_REG_DELETE_ENTIRE_KEY | UT_REG_CLEAR_VALUE | UT_REG_DELETE_KEY_IF_EMPTY | UT_REG_DELETE_VALUE => {
                let Some(reg_key) = try_read_first_string(data) else { return false };
                let cleaned = clean_tail(reg_key.trim_start_matches('\\'));
                if cleaned.contains('\\') && !cleaned.contains('*') {
                    parsed_keys.entry(fold(cleaned)).or_insert_with(|| cleaned.to_string());
                }
            }
            _ => {}
        }
    }

    if pos != stream.len() {
        return false;
    }

    for (k, v) in parsed_files {
        files.entry(k).or_insert(v);
    }
    for (k, v) in parsed_keys {
        keys.entry(k).or_insert(v);
    }
    true
}

fn add_candidate_path(files: &mut BTreeMap<String, String>, raw: &str) {
    let value = clean_tail(raw);
    if value.chars().count() > 3 && !value.contains('*') && !value.contains('?') {
        files.entry(fold(value)).or_insert_with(|| value.to_string());
    }
}

/// Reads the first Inno Setup length-prefixed string from a record payload.
/// Returns `None` only if the payload is structurally malformed.
fn try_read_first_string(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return Some(String::new());
    }

    let tag = data[0];
    if tag == 0xFF {
        return Some(String::new());
    }

    let (offset, byte_length, unicode) = if tag <= 0xFC {
        (1usize, usize::from(tag), false)
    } else if tag == 0xFD {
        if data.len() - 1 < 2 {
            return None;
        }
        let len = u16::from_le_bytes([data[1], data[2]]) as usize;
        (3usize, len, false)
    } else {
        // 0xFE
        if data.len() - 1 < 4 {
            return None;
        }
        let signed_len = i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
        if signed_len == i32::MIN {
            return None;
        }
        if signed_len < 0 {
            let len = (-signed_len) as usize;
            if (len & 1) != 0 {
                return None;
            }
            (5usize, len, true)
        } else {
            (5usize, signed_len as usize, false)
        }
    };

    if byte_length > data.len() - offset {
        return None;
    }

    let slice = &data[offset..offset + byte_length];
    Some(if unicode { utf16(slice) } else { latin1(slice) })
}

static CRC32_TABLE: LazyLock<[u32; 256]> = LazyLock::new(|| {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    table
});

fn compute_crc32(data: &[u8]) -> u32 {
    let table = &*CRC32_TABLE;
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Every match of the registry pattern that is not preceded by a letter, found the way .NET
/// scans with a look-behind: a match rejected for the letter before it is retried one character
/// later, not skipped past whole.
fn registry_keys_in(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(m) = REGISTRY_PATTERN.find_at(text, start) {
        if text[..m.start()].chars().next_back().is_some_and(is_letter) {
            start = m.start() + text[m.start()..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        found.push(m.as_str());
        start = m.end();
    }
    found
}

/// [A-Za-z] matched ignoring case, as the look-behind was: the Kelvin sign and the long s fold to
/// ASCII letters too.
fn is_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '\u{212A}' || c == '\u{17F}'
}

fn clean_tail(value: &str) -> &str {
    value.trim_end_matches([' ', '.', '\\'])
}

/// .NET's ASCII decoding: bytes above 0x7F become '?'.
fn ascii(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| if b < 0x80 { char::from(b) } else { '?' }).collect()
}

/// Little-endian UTF-16, with unpaired surrogates and an odd trailing byte as U+FFFD.
fn utf16(bytes: &[u8]) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    let mut text = String::from_utf16_lossy(&units);
    if bytes.len() % 2 == 1 {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

/// ISO-8859-1: every byte is the character with the same number.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// .NET's Path.ChangeExtension: the extension starts at the last dot after the last separator,
/// and a name without one gets the new extension appended.
fn change_extension(path: &str, extension: &str) -> String {
    let mut end = path.len();
    for (i, b) in path.bytes().enumerate().rev() {
        if b == b'.' {
            end = i;
            break;
        }
        if b == b'\\' || b == b'/' {
            break;
        }
    }
    format!("{}{extension}", &path[..end])
}

/// Reads a file of a plausible size. The size is checked on the open handle and the read is
/// capped, so a file that grows in between is refused rather than read whole.
fn read_limited(path: &str, minimum: u64, maximum: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() < minimum || metadata.len() > maximum {
        return None;
    }

    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).ok()?);
    file.take(maximum + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= maximum).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inno_log(id: &str, app_id: &str, app_name: &str, strings: &[&str]) -> Vec<u8> {
        let mut header = vec![0u8; HEADER_SIZE];
        header[..id.len()].copy_from_slice(id.as_bytes());
        header[64..64 + app_id.len()].copy_from_slice(app_id.as_bytes());
        header[192..192 + app_name.len()].copy_from_slice(app_name.as_bytes());

        let mut body = Vec::new();
        for value in strings {
            let units: Vec<u16> = value.encode_utf16().collect();
            body.extend_from_slice(&((units.len() * 2) as i32).to_le_bytes());
            body.extend(units.iter().flat_map(|u| u.to_le_bytes()));
            body.extend_from_slice(&[0xFE, 0xFF, 0x01, 0x00]);
        }

        [header, body].concat()
    }

    #[test]
    fn an_inno_log_yields_its_app_and_the_paths_and_keys_it_recorded() {
        let bytes = inno_log(
            "Inno Setup Uninstall Log (b) 64-bit",
            "{771FD6B0-FA20-440A-A002-3B3BAC16DC50}",
            "Visual Studio Code",
            &[
                r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Visual Studio Code\Visual Studio Code.lnk",
                r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\new_*",
                r"Software\Classes\VSCode.ascx",
                r"Software\Classes\directory\shell\VSCode\command",
            ],
        );

        let log = InnoSetupLog::parse(&bytes).expect("an Inno Setup log");

        assert_eq!(log.app_id.as_deref(), Some("{771FD6B0-FA20-440A-A002-3B3BAC16DC50}"));
        assert_eq!(log.app_name.as_deref(), Some("Visual Studio Code"));
        assert!(log.is_64bit);
        assert!(log.files.iter().any(|f| f == r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe"));
        assert!(log.files.iter().any(|f| f.ends_with("Visual Studio Code.lnk")));
        assert!(!log.files.iter().any(|f| f.contains('*'))); // a delete pattern, not an installed file
        assert!(log.registry_keys.iter().any(|k| k == r"Software\Classes\VSCode.ascx"));
        assert!(log.registry_keys.iter().any(|k| k == r"Software\Classes\directory\shell\VSCode\command"));
    }

    #[test]
    fn something_that_is_not_an_inno_log_parses_to_nothing() {
        assert_eq!(InnoSetupLog::parse(&[0u8; 1024]), None);
        assert_eq!(InnoSetupLog::parse(&inno_log("Nullsoft Install System", "x", "y", &[])), None);
    }

    #[test]
    fn a_registry_key_glued_to_a_word_is_not_one_but_a_later_one_still_counts() {
        let bytes = inno_log(
            "Inno Setup Uninstall Log (u)",
            "x",
            "y",
            &[
                r"MySoftware\Contoso",
                r"xSoftware\Software\Contoso\Widget",
                r"HKLM\SYSTEM\CurrentControlSet\Services\Widget\",
            ],
        );
        let log = InnoSetupLog::parse(&bytes).unwrap();

        assert!(!log.is_64bit);
        assert!(!log.registry_keys.iter().any(|k| k.starts_with(r"Software\Contoso") && !k.contains("Widget")));
        assert!(log.registry_keys.iter().any(|k| k == r"Software\Contoso\Widget"));
        assert!(log.registry_keys.iter().any(|k| k == r"SYSTEM\CurrentControlSet\Services\Widget"));
    }

    #[test]
    fn duplicates_differing_in_case_are_listed_once_and_sorted() {
        let bytes = inno_log(
            "Inno Setup Uninstall Log (u)",
            "x",
            "y",
            &[r"C:\Program Files\Widget\b.dll", r"C:\PROGRAM FILES\WIDGET\B.DLL", r"C:\Program Files\Widget\A.dll"],
        );
        let log = InnoSetupLog::parse(&bytes).unwrap();

        assert_eq!(log.files, vec![r"C:\Program Files\Widget\A.dll", r"C:\Program Files\Widget\b.dll"]);
        assert_eq!(log.app_id.as_deref(), Some("x"));
    }

    #[test]
    fn the_log_beside_an_uninstaller_is_found_and_read() {
        let folder = std::env::temp_dir().join(format!("uproot-tests-{}-inno", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let exe = folder.join("unins000.exe");
        let dat = folder.join("unins000.dat");
        std::fs::write(&dat, inno_log("Inno Setup Uninstall Log (u)", "Widget", "Widget", &[r"C:\Widget\w.exe"]))
            .unwrap();

        let found = InnoSetupLog::log_path_for(exe.to_str());
        let log = found.as_deref().and_then(InnoSetupLog::read);
        let missing = InnoSetupLog::log_path_for(folder.join("other.exe").to_str());
        let _ = std::fs::remove_dir_all(&folder);

        assert_eq!(found.as_deref(), dat.to_str());
        assert_eq!(log.map(|l| l.files), Some(vec![r"C:\Widget\w.exe".to_string()]));
        assert_eq!(missing, None);
        assert_eq!(InnoSetupLog::log_path_for(Some("  ")), None);
        assert_eq!(InnoSetupLog::log_path_for(None), None);
    }

    #[test]
    fn extensions_change_as_dotnet_changes_them() {
        assert_eq!(change_extension(r"C:\a\unins000.exe", ".dat"), r"C:\a\unins000.dat");
        assert_eq!(change_extension(r"C:\a.b\unins000", ".dat"), r"C:\a.b\unins000.dat");
        assert_eq!(change_extension(r"C:\a\file.", ".dat"), r"C:\a\file.dat");
    }

    fn encode_inno_unicode_string(s: &str) -> Vec<u8> {
        let units: Vec<u16> = s.encode_utf16().collect();
        let byte_len = -((units.len() * 2) as i32);
        let mut out = Vec::with_capacity(5 + units.len() * 2);
        out.push(0xFE);
        out.extend_from_slice(&byte_len.to_le_bytes());
        out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        out
    }

    fn build_binary_inno_log(records: &[(u16, i32, &str)]) -> Vec<u8> {
        let mut payload = Vec::new();
        for &(typ, extra, text) in records {
            let data = encode_inno_unicode_string(text);
            payload.extend_from_slice(&typ.to_le_bytes());
            payload.extend_from_slice(&extra.to_le_bytes());
            payload.extend_from_slice(&(data.len() as u32).to_le_bytes());
            payload.extend_from_slice(&data);
        }

        let mut block = Vec::new();
        let size = payload.len() as u32;
        block.extend_from_slice(&size.to_le_bytes());
        block.extend_from_slice(&(!size).to_le_bytes());
        block.extend_from_slice(&compute_crc32(&payload).to_le_bytes());
        block.extend_from_slice(&payload);

        let mut header = vec![0u8; HEADER_SIZE];
        let id = b"Inno Setup Uninstall Log (b) 64-bit";
        header[..id.len()].copy_from_slice(id);
        header[324..328].copy_from_slice(&(records.len() as i32).to_le_bytes());
        let end_offset = (HEADER_SIZE + block.len()) as u32;
        header[328..332].copy_from_slice(&end_offset.to_le_bytes());
        let header_crc = compute_crc32(&header[..HEADER_SIZE - 4]);
        header[HEADER_SIZE - 4..HEADER_SIZE].copy_from_slice(&header_crc.to_le_bytes());

        [header, block].concat()
    }

    #[test]
    fn binary_inno_log_decodes_opcodes_and_filters_preexisting_and_uninstall_delete() {
        let bytes = build_binary_inno_log(&[
            (UT_DELETE_FILE, 0, r"C:\App\installed.dll"),
            (UT_DELETE_FILE, UT_DELETE_FILE_EXISTED_BEFORE_INSTALL, r"C:\Windows\System32\shared.dll"),
            (UT_DELETE_DIR_OR_FILES, UT_DELETE_DIR_OR_FILES_IS_DIR, r"C:\App\CreatedDir"),
            (
                UT_DELETE_DIR_OR_FILES,
                UT_DELETE_DIR_OR_FILES_IS_DIR | UT_DELETE_DIR_OR_FILES_EXTRA,
                r"C:\Users\me\Documents\Data",
            ),
            (UT_DELETE_DIR_OR_FILES, UT_DELETE_DIR_OR_FILES_DELETE_FILES, r"C:\Temp\Cache"),
            (0x8A, 0, r"C:\Tools\helper.exe"),
            (UT_REG_DELETE_ENTIRE_KEY, 0, r"\Software\Contoso\App"),
        ]);

        let log = InnoSetupLog::parse(&bytes).unwrap();
        assert!(log.parsed_records);
        assert!(log.is_64bit);
        assert_eq!(log.files, vec![r"C:\App\CreatedDir", r"C:\App\installed.dll"]);
        assert_eq!(log.registry_keys, vec![r"Software\Contoso\App"]);
    }

    #[test]
    fn regex_fallback_marks_parsed_records_false() {
        let bytes = inno_log("Inno Setup Uninstall Log (u)", "x", "y", &[r"C:\Widget\w.exe"]);
        let log = InnoSetupLog::parse(&bytes).unwrap();
        assert!(!log.parsed_records);
        assert_eq!(log.files, vec![r"C:\Widget\w.exe"]);
    }
}
