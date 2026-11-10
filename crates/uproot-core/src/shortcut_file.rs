//! Reading the target path out of a .lnk file (ShortcutFile).
//!
//! This parses the Shell Link format directly rather than going through WScript.Shell, because
//! the scanner reads hundreds of shortcuts and Windows Script Host is commonly disabled by policy
//! on managed machines — the very machines an uninstaller like this gets pointed at. Only the
//! fields that carry a filesystem path are read.
//!
//! Offsets are 32-bit signed numbers that wrap on overflow, exactly as the C# original computed
//! them, so a corrupt or hostile file is rejected at the same point it was there: any read that
//! falls outside the file means "no target".

use std::fs::File;
use std::io::Read;

use crate::win;

const HAS_LINK_TARGET_ID_LIST: i32 = 0x1;
const HAS_LINK_INFO: i32 = 0x2;
const HAS_NAME: i32 = 0x4;
const HAS_RELATIVE_PATH: i32 = 0x8;
const HAS_WORKING_DIR: i32 = 0x10;
const HAS_ARGUMENTS: i32 = 0x20;
const HAS_ICON_LOCATION: i32 = 0x40;
const IS_UNICODE: i32 = 0x80;

const ENVIRONMENT_BLOCK_SIGNATURE: u32 = 0xA000_0001;
const DARWIN_BLOCK_SIGNATURE: u32 = 0xA000_0006;

/// The fixed header every shell link starts with.
const HEADER_SIZE: i32 = 0x4C;

/// A shortcut is skipped past this size: a real one is a few kilobytes.
const MAXIMUM_SIZE: u64 = 1024 * 1024;

/// The path a shortcut points at, or None when it has none: an MSI advertised shortcut, a shell
/// namespace item, or a file that is not a shortcut at all.
pub fn read_target(path: &str) -> Option<String> {
    let bytes = read_limited(path, HEADER_SIZE as u64, MAXIMUM_SIZE)?;
    parse(&bytes)
}

/// The target recorded in a shortcut's bytes. None when there is none, or when the bytes are not
/// a well-formed shell link.
pub fn parse(data: &[u8]) -> Option<String> {
    // The original indexes a .NET array, which cannot be longer than i32::MAX.
    let length = i32::try_from(data.len()).ok()?;
    if length < HEADER_SIZE || u32_at(data, 0)? != HEADER_SIZE as u32 {
        return None;
    }

    let flags = i32_at(data, 0x14)?;
    let mut offset = HEADER_SIZE;

    if flags & HAS_LINK_TARGET_ID_LIST != 0 {
        offset = offset.wrapping_add(2).wrapping_add(i32::from(u16_at(data, offset)?));
    }

    let mut target: Option<String> = None;

    if flags & HAS_LINK_INFO != 0 {
        let info_start = offset;
        let info_size = i32_at(data, info_start)?;
        let header_size = i32_at(data, info_start.wrapping_add(4))?;
        let info_flags = i32_at(data, info_start.wrapping_add(8))?;

        // VolumeIDAndLocalBasePath: the target lives on a local volume.
        if info_flags & 1 != 0 {
            if header_size >= 0x24 {
                let unicode_offset = i32_at(data, info_start.wrapping_add(0x1C))?;
                if unicode_offset > 0 {
                    target = Some(read_unicode_z(data, info_start.wrapping_add(unicode_offset), i32::MAX)?);
                }
            }

            if is_empty(&target) {
                let ansi_offset = i32_at(data, info_start.wrapping_add(0x10))?;
                target = Some(read_ansi_z(data, info_start.wrapping_add(ansi_offset), i32::MAX)?);
            }
        }

        offset = info_start.wrapping_add(info_size);
    }

    let unicode = flags & IS_UNICODE != 0;
    let mut relative_path: Option<String> = None;
    let mut working_dir: Option<String> = None;

    for flag in [HAS_NAME, HAS_RELATIVE_PATH, HAS_WORKING_DIR, HAS_ARGUMENTS, HAS_ICON_LOCATION] {
        if flags & flag == 0 {
            continue;
        }

        let count = i32::from(u16_at(data, offset)?);
        offset = offset.wrapping_add(2);
        let byte_count = if unicode { count * 2 } else { count };
        let bytes = range(data, offset, byte_count)?;
        let value = if unicode { utf16(bytes) } else { latin1(bytes) };
        offset = offset.wrapping_add(byte_count);

        if flag == HAS_RELATIVE_PATH {
            relative_path = Some(value);
        } else if flag == HAS_WORKING_DIR {
            working_dir = Some(value);
        }
    }

    // Extra data blocks: an environment-variable target overrides a stale local path, and a
    // Darwin descriptor marks an MSI advertised shortcut with no real target.
    while offset.wrapping_add(8) <= length {
        let size = i32_at(data, offset)?;
        if size < 8 || offset.wrapping_add(size) > length {
            break;
        }

        let signature = u32_at(data, offset.wrapping_add(4))?;

        if signature == DARWIN_BLOCK_SIGNATURE && is_empty(&target) {
            return None;
        }

        if signature == ENVIRONMENT_BLOCK_SIGNATURE && size >= 0x314 {
            let mut expanded = read_unicode_z(data, offset.wrapping_add(8).wrapping_add(260), 520)?;
            if expanded.is_empty() {
                expanded = read_ansi_z(data, offset.wrapping_add(8), 260)?;
            }
            if !expanded.is_empty() {
                target = Some(win::expand_env(&expanded));
            }
        }

        offset = offset.wrapping_add(size);
    }

    if is_empty(&target)
        && let (Some(relative), Some(working)) = (&relative_path, &working_dir)
        && !relative.is_empty()
        && !working.is_empty()
        && let Some(full) = full_path(&combine(working, relative))
    {
        target = Some(full);
    }

    target.filter(|t| !t.trim().is_empty())
}

/// True for a missing or empty string, as .NET's string.IsNullOrEmpty.
fn is_empty(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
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

// ---- Reading fields -----------------------------------------------------------
//
// Each returns None exactly where the C# original threw (BitConverter and Encoding.GetString
// reject a range outside the array, and indexing a negative position throws), which there meant
// "not a shortcut".

/// `count` bytes from `offset`, when the whole range lies inside the data.
fn range(data: &[u8], offset: i32, count: i32) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let count = usize::try_from(count).ok()?;
    data.get(start..start.checked_add(count)?)
}

fn u16_at(data: &[u8], offset: i32) -> Option<u16> {
    range(data, offset, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn i32_at(data: &[u8], offset: i32) -> Option<i32> {
    range(data, offset, 4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u32_at(data: &[u8], offset: i32) -> Option<u32> {
    range(data, offset, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The byte at a position, or None for one outside the data (negative included).
fn byte_at(data: &[u8], index: i32) -> Option<u8> {
    data.get(usize::try_from(index).ok()?).copied()
}

/// A null-terminated single-byte string of at most `max` bytes.
fn read_ansi_z(data: &[u8], offset: i32, max: i32) -> Option<String> {
    let length = data.len() as i64;
    let mut end = offset;
    while i64::from(end) < length && end.wrapping_sub(offset) < max {
        if byte_at(data, end)? == 0 {
            break;
        }
        end = end.wrapping_add(1);
    }
    range(data, offset, end.wrapping_sub(offset)).map(latin1)
}

/// A null-terminated UTF-16 string of at most `max_bytes` bytes.
fn read_unicode_z(data: &[u8], offset: i32, max_bytes: i32) -> Option<String> {
    let length = data.len() as i64;
    let mut end = offset;
    while i64::from(end.wrapping_add(1)) < length && end.wrapping_sub(offset) < max_bytes {
        if byte_at(data, end)? == 0 && byte_at(data, end.wrapping_add(1))? == 0 {
            break;
        }
        end = end.wrapping_add(2);
    }
    range(data, offset, end.wrapping_sub(offset)).map(utf16)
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

// ---- Paths, as .NET's Path class builds them ------------------------------------

fn is_separator(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// .NET's Path.IsPathRooted: "\x", "/x" or "C:...".
fn is_path_rooted(path: &str) -> bool {
    let b = path.as_bytes();
    (!b.is_empty() && is_separator(b[0])) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

/// .NET's Path.Combine: the second part on its own when it is rooted, otherwise the two joined
/// with one separator unless either side already has one.
fn combine(first: &str, second: &str) -> String {
    if first.is_empty() {
        return second.to_string();
    }
    if second.is_empty() {
        return first.to_string();
    }
    if is_path_rooted(second) {
        return second.to_string();
    }
    if is_separator(first.as_bytes()[first.len() - 1]) || is_separator(second.as_bytes()[0]) {
        format!("{first}{second}")
    } else {
        format!("{first}\\{second}")
    }
}

/// .NET's Path.GetFullPath: "\\?\" paths as they are, anything else made absolute with 8.3 short
/// names expanded. None where .NET threw: a path with a null character in it.
fn full_path(path: &str) -> Option<String> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    let b = path.as_bytes();
    if b.len() >= 4 && b[0] == b'\\' && (b[1] == b'\\' || b[1] == b'?') && b[2] == b'?' && b[3] == b'\\' {
        return Some(path.to_string());
    }
    let full = win::full_path(path)?;
    Some(if full.contains('~') { expand_short_names(&full) } else { full })
}

/// The longest existing prefix of a path in its long form, with the rest appended as written.
fn expand_short_names(path: &str) -> String {
    if let Some(long) = win::long_path(path) {
        return long;
    }
    match win::parent(path) {
        Some(parent) if parent != path => win::join(&expand_short_names(parent), win::file_name(path)),
        _ => path.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal .lnk: header, then LinkInfo with a local base path.
    pub(crate) fn shortcut(target: &str) -> Vec<u8> {
        let mut header = vec![0u8; 0x4C];
        header[0..4].copy_from_slice(&0x4Ci32.to_le_bytes());
        header[0x14..0x18].copy_from_slice(&0x2i32.to_le_bytes()); // HasLinkInfo

        let mut path: Vec<u8> = target.chars().map(|c| c as u8).collect();
        path.push(0);
        let mut volume = vec![0u8; 0x11];
        volume[0..4].copy_from_slice(&0x11i32.to_le_bytes());

        let info_header = 0x1Cusize;
        let volume_offset = info_header;
        let path_offset = volume_offset + volume.len();
        let suffix_offset = path_offset + path.len();
        let info_size = suffix_offset + 1;

        let mut info = vec![0u8; info_size];
        info[0..4].copy_from_slice(&(info_size as i32).to_le_bytes());
        info[4..8].copy_from_slice(&(info_header as i32).to_le_bytes());
        info[8..12].copy_from_slice(&1i32.to_le_bytes()); // VolumeIDAndLocalBasePath
        info[0x0C..0x10].copy_from_slice(&(volume_offset as i32).to_le_bytes());
        info[0x10..0x14].copy_from_slice(&(path_offset as i32).to_le_bytes());
        info[0x18..0x1C].copy_from_slice(&(suffix_offset as i32).to_le_bytes());
        info[volume_offset..volume_offset + volume.len()].copy_from_slice(&volume);
        info[path_offset..path_offset + path.len()].copy_from_slice(&path);

        [header, info, vec![0, 0, 0, 0]].concat()
    }

    /// An extra data block of the given signature, `size` bytes long.
    fn block(signature: u32, size: usize) -> Vec<u8> {
        let mut block = vec![0u8; size];
        block[0..4].copy_from_slice(&(size as i32).to_le_bytes());
        block[4..8].copy_from_slice(&signature.to_le_bytes());
        block
    }

    /// A shortcut with `blocks` inserted before the terminal block.
    fn with_blocks(target: &str, blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = shortcut(target);
        bytes.truncate(bytes.len() - 4);
        for b in blocks {
            bytes.extend_from_slice(b);
        }
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn a_shortcuts_target_is_read_without_windows_script_host() {
        assert_eq!(
            parse(&shortcut(r"C:\Program Files\Contoso\Widget.exe")).as_deref(),
            Some(r"C:\Program Files\Contoso\Widget.exe")
        );
    }

    #[test]
    fn something_that_is_not_a_shortcut_has_no_target() {
        assert_eq!(parse(b"not a shortcut at all, just text padding it out beyond the header length"), None);
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn an_advertised_shortcut_with_no_local_path_has_no_target() {
        let mut header = vec![0u8; 0x4C];
        header[0..4].copy_from_slice(&0x4Ci32.to_le_bytes());
        let bytes = [header, block(DARWIN_BLOCK_SIGNATURE, 0x314), vec![0, 0, 0, 0]].concat();
        assert_eq!(parse(&bytes), None);

        // A Darwin block after a real local path does not erase it.
        let bytes = with_blocks(r"C:\App\app.exe", &[block(DARWIN_BLOCK_SIGNATURE, 0x314)]);
        assert_eq!(parse(&bytes).as_deref(), Some(r"C:\App\app.exe"));
    }

    #[test]
    fn an_environment_block_overrides_the_local_path() {
        let mut environment = block(ENVIRONMENT_BLOCK_SIGNATURE, 0x314);
        let unicode: Vec<u8> = r"%SystemRoot%\notepad.exe".encode_utf16().flat_map(u16::to_le_bytes).collect();
        environment[8 + 260..8 + 260 + unicode.len()].copy_from_slice(&unicode);

        let bytes = with_blocks(r"C:\Stale\notepad.exe", &[environment]);
        let expected = format!(r"{}\notepad.exe", win::windows_directory());
        assert_eq!(parse(&bytes).map(|t| t.to_lowercase()), Some(expected.to_lowercase()));
    }

    #[test]
    fn a_truncated_link_info_has_no_target() {
        let bytes = shortcut(r"C:\App\app.exe");
        assert_eq!(parse(&bytes[..0x4C + 6]), None);
    }

    #[test]
    fn a_shortcut_file_is_read_from_disk() {
        let folder = std::env::temp_dir().join(format!("uproot-tests-{}-shortcut", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("Widget.lnk");
        std::fs::write(&file, shortcut(r"C:\Program Files\Contoso\Widget.exe")).unwrap();
        let small = folder.join("small.lnk");
        std::fs::write(&small, [0x4Cu8, 0, 0, 0]).unwrap();

        let target = read_target(file.to_str().unwrap());
        let too_small = read_target(small.to_str().unwrap());
        let missing = read_target(folder.join("missing.lnk").to_str().unwrap());
        let _ = std::fs::remove_dir_all(&folder);

        assert_eq!(target.as_deref(), Some(r"C:\Program Files\Contoso\Widget.exe"));
        assert_eq!(too_small, None);
        assert_eq!(missing, None);
    }

    #[test]
    fn paths_combine_as_dotnet_does() {
        assert_eq!(combine(r"C:\a", "b"), r"C:\a\b");
        assert_eq!(combine(r"C:\a\", "b"), r"C:\a\b");
        assert_eq!(combine(r"C:\a", r"D:\b"), r"D:\b");
        assert_eq!(combine(r"C:\a", r"\b"), r"\b");
        assert_eq!(combine("", "b"), "b");
        assert_eq!(combine("a", ""), "a");
        assert_eq!(full_path("C:\\a\0b"), None);
        assert_eq!(full_path(r"C:\a\..\b").as_deref(), Some(r"C:\b"));
    }
}
