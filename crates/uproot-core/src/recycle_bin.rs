//! Finds items in an account's Recycle Bin by where they came from, puts them back, and sends
//! files and folders there in the first place.
//!
//! Each drive has its own bin, $Recycle.Bin\<SID>, holding every deleted item as a pair: $R… is
//! the item itself and $I… its record, which says where it came from and when it was deleted.
//! Reading the records directly finds an item by its full original path whatever the display
//! language or Explorer's settings, which the shell's own interface cannot promise.

use std::fs;
use std::os::windows::fs::MetadataExt;

use chrono::{DateTime, Utc};
use windows::Win32::Storage::FileSystem::{MOVEFILE_COPY_ALLOWED, MoveFileExW};
use windows::Win32::UI::Shell::{
    FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FOF_WANTNUKEWARNING, SHFILEOPSTRUCTW,
    SHFileOperationW,
};
use windows::core::PCWSTR;

use crate::path_rules;
use crate::text::{eq_ic, strip_prefix_ic};
use crate::win;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// Something in the Recycle Bin: where it came from, when it went, and where it is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecycledItem {
    pub original_path: String,
    pub deleted_at: DateTime<Utc>,
    /// The $R… item itself. Empty from [`read_record`], which reads only the record.
    pub data_path: String,
    /// The $I… record.
    pub info_path: String,
}

impl RecycledItem {
    pub fn is_folder(&self) -> bool {
        is_directory(&self.data_path)
    }
}

/// Items that came from `original_path`, most recently deleted first.
pub fn find_deleted_from(original_path: &str, sid: &str) -> Vec<RecycledItem> {
    let Some(normalized) = path_rules::normalize(original_path) else {
        return Vec::new();
    };
    let Some(root) = win::path_root(&normalized).filter(|r| !r.is_empty()) else {
        return Vec::new();
    };

    let bin = win::join(&win::join(&root, "$Recycle.Bin"), sid);
    if !is_directory(&bin) {
        return Vec::new();
    }

    let mut found = Vec::new();

    // Anything that cannot be read ends the search with what was found so far.
    if let Ok(entries) = fs::read_dir(&bin) {
        for entry in entries {
            let Ok(entry) = entry else { break };
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
                continue;
            }

            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(suffix) = strip_prefix_ic(&name, "$I") else { continue };

            let info = win::join(&bin, &name);
            let Some(record) = read_record(&info) else { continue };
            if !path_rules::same_path(&record.original_path, &normalized) {
                continue;
            }

            let data = win::join(&bin, &format!("$R{suffix}"));
            if exists(&data) {
                found.push(RecycledItem { data_path: data, ..record });
            }
        }
    }

    // A stable sort, as LINQ's OrderByDescending is.
    found.sort_by_key(|item| std::cmp::Reverse(item.deleted_at));
    found
}

/// Reads a $I record. Version 1 (Windows Vista to 8) holds a fixed 260-character path; version 2
/// (Windows 10 onwards) a length-prefixed one.
pub fn read_record(info_path: &str) -> Option<RecycledItem> {
    let bytes = fs::read(info_path).ok()?;
    if bytes.len() < 24 {
        return None;
    }

    let version = i64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let deleted = from_file_time(i64::from_le_bytes(bytes[16..24].try_into().ok()?))?;

    let path = if version == 1 {
        utf16(&bytes[24..24 + 520.min(bytes.len() - 24)])
    } else if version == 2 && bytes.len() >= 28 {
        let chars = i32::from_le_bytes(bytes[24..28].try_into().ok()?);
        if chars <= 0 || 28 + i64::from(chars) * 2 > bytes.len() as i64 {
            return None;
        }
        utf16(&bytes[28..28 + chars as usize * 2])
    } else {
        return None;
    };

    let path = match path.find('\0') {
        Some(end) => path[..end].to_string(),
        None => path,
    };

    if path.is_empty() {
        return None;
    }
    Some(RecycledItem {
        original_path: path,
        deleted_at: deleted,
        data_path: String::new(),
        info_path: info_path.into(),
    })
}

/// Moves an item back where it came from. Refuses to overwrite anything already there, and
/// removes the record only once the item itself is back.
pub fn restore(item: &RecycledItem) -> Result<(), String> {
    if exists(&item.original_path) {
        return Err(format!("Something is already at {}.", item.original_path));
    }

    if let Some(parent) = win::parent(&item.original_path) {
        fs::create_dir_all(parent).map_err(|e| format!("Could not create {parent}: {e}"))?;
    }

    // A folder is renamed, never copied, so it has to stay on its own drive.
    if is_directory(&item.data_path) {
        let same_root = match (win::path_root(&item.data_path), win::path_root(&item.original_path)) {
            (Some(a), Some(b)) => eq_ic(&a, &b),
            _ => false,
        };
        if !same_root {
            return Err(format!(
                "{} cannot be moved back to {}: a folder cannot be moved to another drive.",
                item.data_path, item.original_path
            ));
        }
    }

    let source = win::wide(&extended(&item.data_path));
    let destination = win::wide(&extended(&item.original_path));
    unsafe { MoveFileExW(PCWSTR(source.as_ptr()), PCWSTR(destination.as_ptr()), MOVEFILE_COPY_ALLOWED) }
        .map_err(|e| format!("Could not move {} back to {}: {}", item.data_path, item.original_path, e.message()))?;

    let _ = fs::remove_file(&item.info_path);
    Ok(())
}

/// What sending something to the Recycle Bin did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecycleResult {
    /// The shell reports it went to the Recycle Bin. Check it is gone before saying so: the shell
    /// can report success for an item it left in place.
    Recycled,
    /// The shell warned it would be deleted permanently, and the person said no.
    Declined,
    Failed,
    /// A junction or symbolic link to a folder, which is never handed to the shell: whatever it
    /// points at was not what the scan judged, and may not be removable. Nothing was done; the
    /// link has to be removed as the link itself.
    Link,
}

/// Sends a file or folder to the Recycle Bin. If the item is too large for the bin the shell
/// warns rather than deleting it silently, and a "no" there is reported as declined.
///
/// Only a fully qualified path that exists reaches the shell, which reads anything else relative
/// to the current folder, or as a wildcard.
pub fn send(path: &str) -> RecycleResult {
    if !win::is_fully_qualified(path) {
        return RecycleResult::Failed;
    }

    let Ok(metadata) = fs::symlink_metadata(path) else {
        return RecycleResult::Failed;
    };
    let attributes = metadata.file_attributes();
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return RecycleResult::Link;
    }

    // A list of paths, each null-terminated, ending with an empty one.
    let from: Vec<u16> = path.encode_utf16().chain([0, 0]).collect();
    let flags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI | FOF_WANTNUKEWARNING;
    let mut operation = SHFILEOPSTRUCTW {
        wFunc: FO_DELETE,
        pFrom: PCWSTR(from.as_ptr()),
        fFlags: flags.0 as u16,
        ..Default::default()
    };

    let result = unsafe { SHFileOperationW(&mut operation) };

    if operation.fAnyOperationsAborted.as_bool() {
        return RecycleResult::Declined;
    }
    if result == 0 { RecycleResult::Recycled } else { RecycleResult::Failed }
}

/// True when something — a file, a folder or a link, even a broken one — is at `path`, as .NET's
/// File.Exists or Directory.Exists would say.
fn exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// True for a folder, or a link to one, as .NET's Directory.Exists says: by the entry's own
/// attributes, without following it.
fn is_directory(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
}

/// A file time — 100-nanosecond ticks since 1601 — as a point in time. None outside the range
/// .NET's DateTimeOffset.FromFileTime accepts.
fn from_file_time(file_time: i64) -> Option<DateTime<Utc>> {
    // DateTime.MaxValue, 9999-12-31 23:59:59.9999999, as a file time.
    const MAX_FILE_TIME: i64 = 2_650_467_743_999_999_999;
    const UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;

    if !(0..=MAX_FILE_TIME).contains(&file_time) {
        return None;
    }
    let seconds = file_time / 10_000_000 - UNIX_EPOCH_SECONDS;
    let nanos = (file_time % 10_000_000) * 100;
    DateTime::from_timestamp(seconds, nanos as u32)
}

/// Little-endian UTF-16, decoded as .NET's Encoding.Unicode decodes it: anything invalid,
/// including an odd last byte, becomes U+FFFD.
fn utf16(bytes: &[u8]) -> String {
    let (pairs, odd) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    let mut text = String::from_utf16_lossy(&units);
    if !odd.is_empty() {
        text.push('\u{fffd}');
    }
    text
}

/// A path with the \\?\ prefix when Win32 would otherwise shorten or alter it, as .NET adds one
/// before moving a file: when it is too long for MAX_PATH, or ends with a period or space.
fn extended(path: &str) -> String {
    if path.starts_with(r"\\?\") || path.starts_with(r"\??\") || path.starts_with(r"\\.\") {
        return path.to_string();
    }
    let needs = path.encode_utf16().count() >= 260 || path.ends_with('.') || path.ends_with(' ');
    if !needs {
        return path.to_string();
    }
    match path.strip_prefix(r"\\") {
        Some(unc) => format!(r"\\?\UNC\{unc}"),
        None => format!(r"\\?\{path}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elevation;
    use std::path::{Path, PathBuf};

    /// A folder of its own in the temp folder, deleted when dropped.
    struct TempFolder(PathBuf);

    impl TempFolder {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!("uproot-recycle-{:x}{nanos:x}{n:x}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_string()
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn to_file_time(at: DateTime<Utc>) -> i64 {
        (at.timestamp() + 11_644_473_600) * 10_000_000 + i64::from(at.timestamp_subsec_nanos()) / 100
    }

    fn record(version: i64, deleted: i64, path_part: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(version.to_le_bytes());
        bytes.extend(4096i64.to_le_bytes());
        bytes.extend(deleted.to_le_bytes());
        bytes.extend(path_part);
        bytes
    }

    fn utf16_bytes(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_recycle_bin_record_says_where_the_item_came_from_and_when() {
        let original = r"C:\Users\tester\AppData\Roaming\Contoso Widget";
        let deleted = DateTime::parse_from_rfc3339("2026-09-24T10:55:05Z").unwrap().with_timezone(&Utc);

        let chars = original.encode_utf16().count() as i32 + 1;
        let mut path_part = chars.to_le_bytes().to_vec();
        path_part.extend(utf16_bytes(original));
        path_part.extend([0, 0]);

        let folder = TempFolder::new();
        let file = folder.path("$Iwgu0123456789");
        fs::write(&file, record(2, to_file_time(deleted), &path_part)).unwrap();

        let record = read_record(&file).unwrap();
        assert_eq!(record.original_path, original);
        assert_eq!(record.deleted_at, deleted);
        assert_eq!(record.info_path, file);
        assert_eq!(record.data_path, "");
    }

    #[test]
    fn older_and_malformed_records_are_read_or_refused() {
        let folder = TempFolder::new();
        let file = folder.path("$Itest");
        let deleted = to_file_time(DateTime::parse_from_rfc3339("2015-01-02T03:04:05Z").unwrap().with_timezone(&Utc));

        // Version 1: a fixed 260-character field, padded with nulls.
        let mut fixed = utf16_bytes(r"C:\Old\Thing.txt");
        fixed.resize(520, 0);
        fs::write(&file, record(1, deleted, &fixed)).unwrap();
        assert_eq!(read_record(&file).unwrap().original_path, r"C:\Old\Thing.txt");

        let refused = |bytes: Vec<u8>| {
            fs::write(&file, bytes).unwrap();
            read_record(&file).is_none()
        };
        assert!(refused(vec![0; 23]));
        assert!(refused(record(3, deleted, &fixed)));
        assert!(refused(record(1, -1, &fixed)));
        assert!(refused(record(1, deleted, &[0; 520])));
        assert!(refused(record(2, deleted, &[])));
        assert!(refused(record(2, deleted, &0i32.to_le_bytes())));
        assert!(refused(record(2, deleted, &[&5i32.to_le_bytes()[..], &utf16_bytes("C:\\")].concat())));
        assert!(read_record(&folder.path("missing")).is_none());
    }

    #[test]
    fn restoring_puts_an_item_back_and_never_overwrites() {
        let folder = TempFolder::new();
        let bin = folder.path("bin");
        fs::create_dir_all(&bin).unwrap();

        let data = win::join(&bin, "$Rabc.txt");
        let info = win::join(&bin, "$Iabc.txt");
        fs::write(&data, "contents").unwrap();
        fs::write(&info, "record").unwrap();

        let item = RecycledItem {
            original_path: folder.path(r"Contoso\Widget\settings.txt"),
            deleted_at: Utc::now(),
            data_path: data.clone(),
            info_path: info.clone(),
        };
        assert!(!item.is_folder());

        // Something already there stays, and so does the item in the bin.
        fs::create_dir_all(folder.path("Contoso\\Widget")).unwrap();
        fs::write(&item.original_path, "newer").unwrap();
        assert!(restore(&item).is_err());
        assert_eq!(fs::read_to_string(&item.original_path).unwrap(), "newer");
        assert!(Path::new(&data).exists() && Path::new(&info).exists());

        fs::remove_dir_all(folder.path("Contoso")).unwrap();
        restore(&item).unwrap();
        assert_eq!(fs::read_to_string(&item.original_path).unwrap(), "contents");
        assert!(!Path::new(&data).exists());
        assert!(!Path::new(&info).exists());

        // A folder comes back whole.
        let data = win::join(&bin, "$Rdef");
        fs::create_dir_all(win::join(&data, "inner")).unwrap();
        fs::write(win::join(&data, r"inner\a.txt"), "a").unwrap();
        let item = RecycledItem {
            original_path: folder.path("Gadget"),
            deleted_at: Utc::now(),
            data_path: data,
            info_path: win::join(&bin, "$Idef"),
        };
        assert!(item.is_folder());
        restore(&item).unwrap();
        assert_eq!(fs::read_to_string(folder.path(r"Gadget\inner\a.txt")).unwrap(), "a");
    }

    #[test]
    fn a_file_goes_to_the_recycle_bin_and_comes_back() {
        let folder = TempFolder::new();
        let file = folder.path("Contoso Widget.txt");
        fs::write(&file, "keep me").unwrap();
        let sid = elevation::current_user_sid().unwrap();

        assert_eq!(send(&file), RecycleResult::Recycled);
        assert!(!Path::new(&file).exists());

        let found = find_deleted_from(&file, &sid);
        assert_eq!(found.len(), 1);
        let item = &found[0];
        assert!(path_rules::same_path(&item.original_path, &file));
        assert!((Utc::now() - item.deleted_at).num_minutes().abs() < 30);
        assert!(!item.is_folder());

        restore(item).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "keep me");
        assert!(!Path::new(&item.info_path).exists());
        assert!(find_deleted_from(&file, &sid).is_empty());
    }

    #[test]
    fn a_junction_is_never_handed_to_the_shell() {
        let folder = TempFolder::new();
        let target = folder.path("Precious");
        fs::create_dir_all(&target).unwrap();
        fs::write(win::join(&target, "keep.txt"), "keep").unwrap();

        let link = folder.path("Contoso Widget Link");
        let cmd = win::join(&win::system_directory(), "cmd.exe");
        let made = std::process::Command::new(cmd).args(["/d", "/c", "mklink", "/J", &link, &target]).output().unwrap();
        assert!(made.status.success());

        assert_eq!(send(&link), RecycleResult::Link);
        assert!(Path::new(&link).exists());
        assert_eq!(fs::read_to_string(win::join(&target, "keep.txt")).unwrap(), "keep");

        fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn only_a_full_path_to_something_real_reaches_the_shell() {
        let folder = TempFolder::new();
        assert_eq!(send("relative.txt"), RecycleResult::Failed);
        assert_eq!(send(&folder.path("missing.txt")), RecycleResult::Failed);
        assert_eq!(send(&folder.path("*")), RecycleResult::Failed);
        assert!(find_deleted_from("relative.txt", "S-1-5-21-0").is_empty());
        assert!(find_deleted_from(&folder.path("x"), "S-1-5-21-0-no-such-account").is_empty());
    }

    #[test]
    fn long_and_odd_paths_get_the_extended_prefix() {
        assert_eq!(extended(r"C:\a\b"), r"C:\a\b");
        assert_eq!(extended(r"C:\a\b."), r"\\?\C:\a\b.");
        assert_eq!(extended(&format!(r"C:\{}", "x".repeat(300))), format!(r"\\?\C:\{}", "x".repeat(300)));
        assert_eq!(extended(r"\\server\share\x "), r"\\?\UNC\server\share\x ");
        assert_eq!(extended(r"\\?\C:\a."), r"\\?\C:\a.");
    }
}
