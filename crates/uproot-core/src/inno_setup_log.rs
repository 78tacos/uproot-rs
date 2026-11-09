//! What an Inno Setup uninstaller's log (unins000.dat) says was installed.
//!
//! Inno Setup writes every file, folder and registry key it creates into this log, and its
//! uninstaller replays the log in reverse. The format is a private binary one, so rather than
//! decode every record type this pulls out the strings that are recognisably paths and registry
//! keys. That is enough for what the scanner needs — a list of places to check afterwards — and it
//! degrades to "nothing found" rather than to a wrong answer if the format changes.
//!
//! Registry records keep their hive as a separate number the extraction cannot see, so the keys
//! come back without one; the scanner tries them against the hive the program was registered in.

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
    /// Files and folders, de-duplicated and sorted ignoring case.
    pub files: Vec<String>,
    /// Registry keys without their hive, de-duplicated and sorted ignoring case.
    pub registry_keys: Vec<String>,
}

/// The log is skipped past this size: a real one is a few megabytes at most.
const MAXIMUM_SIZE: u64 = 64 * 1024 * 1024;

/// The fixed header: a 64-byte ID, then the AppId and AppName as 128-byte fields, then the rest.
const HEADER_SIZE: usize = 448;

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

        Some(InnoSetupLog {
            app_id: (!app_id.trim().is_empty()).then(|| app_id.to_string()),
            app_name: (!app_name.trim().is_empty()).then(|| app_name.to_string()),
            is_64bit: contains_ic(id, "64-bit"),
            files: files.into_values().collect(),
            registry_keys: keys.into_values().collect(),
        })
    }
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
}
