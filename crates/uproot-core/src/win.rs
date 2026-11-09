//! Thin wrappers over the Win32 calls the engine needs everywhere: strings, environment
//! variables, path names and the standard folders.

use windows::Win32::Storage::FileSystem::{GetFullPathNameW, GetLongPathNameW};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows::Win32::UI::Shell::{KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath};
use windows::core::{GUID, PCWSTR};

/// A null-terminated UTF-16 copy of `s`, for passing to Win32.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 up to the first null, as a String. Unpaired surrogates become U+FFFD.
pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// Calls a Win32 function that fills a buffer and returns the length it needs, growing the
/// buffer until it fits. Returns None when the call fails (returns 0).
fn fill(mut call: impl FnMut(&mut [u16]) -> u32) -> Option<String> {
    let mut buffer = vec![0u16; 260];
    loop {
        let length = call(&mut buffer) as usize;
        if length == 0 {
            return None;
        }
        if length < buffer.len() {
            return Some(from_wide(&buffer[..length]));
        }
        buffer.resize(length + 1, 0);
    }
}

/// `%NAME%` references replaced by their values, as the shell does. Unknown names stay as written.
pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let source = wide(s);
    fill(|buffer| unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), Some(buffer)) })
        .map(|expanded| expanded.trim_end_matches('\0').to_string())
        .unwrap_or_else(|| s.to_string())
}

/// The absolute form of a path, with `.` and `..` resolved. Does not touch the disk.
pub fn full_path(s: &str) -> Option<String> {
    let source = wide(s);
    fill(|buffer| unsafe { GetFullPathNameW(PCWSTR(source.as_ptr()), Some(buffer), None) })
}

/// The long form of a path that exists, with 8.3 short names expanded. None when it does not exist.
pub fn long_path(s: &str) -> Option<String> {
    let source = wide(s);
    fill(|buffer| unsafe { GetLongPathNameW(PCWSTR(source.as_ptr()), Some(buffer)) })
}

/// C:\Windows\System32.
pub fn system_directory() -> String {
    fill(|buffer| unsafe { GetSystemDirectoryW(Some(buffer)) }).unwrap_or_else(|| r"C:\Windows\System32".to_string())
}

/// C:\Windows.
pub fn windows_directory() -> String {
    fill(|buffer| unsafe { GetWindowsDirectoryW(Some(buffer)) }).unwrap_or_else(|| r"C:\Windows".to_string())
}

/// The standard folders the engine refers to, by what .NET called them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Folder {
    ProgramFiles,
    ProgramFilesX86,
    CommonProgramFiles,
    CommonProgramFilesX86,
    CommonApplicationData,
    LocalApplicationData,
    ApplicationData,
    UserProfile,
    CommonPrograms,
    CommonStartMenu,
    CommonDesktop,
    CommonDocuments,
    Programs,
    Desktop,
    Public,
}

impl Folder {
    fn id(self) -> GUID {
        use windows::Win32::UI::Shell as s;
        match self {
            Folder::ProgramFiles => s::FOLDERID_ProgramFiles,
            Folder::ProgramFilesX86 => s::FOLDERID_ProgramFilesX86,
            Folder::CommonProgramFiles => s::FOLDERID_ProgramFilesCommon,
            Folder::CommonProgramFilesX86 => s::FOLDERID_ProgramFilesCommonX86,
            Folder::CommonApplicationData => s::FOLDERID_ProgramData,
            Folder::LocalApplicationData => s::FOLDERID_LocalAppData,
            Folder::ApplicationData => s::FOLDERID_RoamingAppData,
            Folder::UserProfile => s::FOLDERID_Profile,
            Folder::CommonPrograms => s::FOLDERID_CommonPrograms,
            Folder::CommonStartMenu => s::FOLDERID_CommonStartMenu,
            Folder::CommonDesktop => s::FOLDERID_PublicDesktop,
            Folder::CommonDocuments => s::FOLDERID_PublicDocuments,
            Folder::Programs => s::FOLDERID_Programs,
            Folder::Desktop => s::FOLDERID_Desktop,
            Folder::Public => s::FOLDERID_Public,
        }
    }
}

/// The path of a standard folder for the account this process runs as. Empty when Windows
/// cannot say, as .NET's Environment.GetFolderPath returns.
pub fn folder(which: Folder) -> String {
    let id = which.id();
    unsafe {
        match SHGetKnownFolderPath(&id, KF_FLAG_DONT_VERIFY, None) {
            Ok(path) => {
                let text = path.to_string().unwrap_or_default();
                CoTaskMemFree(Some(path.0 as _));
                text
            }
            Err(_) => String::new(),
        }
    }
}

/// The root of every drive Windows has a letter for: "C:\", "D:\".
pub fn drive_roots() -> Vec<String> {
    let mask = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
    (0..26u8).filter(|i| mask & (1 << i) != 0).map(|i| format!("{}:\\", (b'A' + i) as char)).collect()
}

/// The folder this program's executable is in, as .NET's AppContext.BaseDirectory.
pub fn app_base_directory() -> String {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned())).unwrap_or_default()
}

/// An environment variable, or None when it is unset or empty.
pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Joins path parts with backslashes, without doubling one that is already there.
pub fn join(base: &str, rest: &str) -> String {
    if base.is_empty() {
        return rest.to_string();
    }
    if rest.is_empty() {
        return base.to_string();
    }
    let base = base.trim_end_matches(['\\', '/']);
    let rest = rest.trim_start_matches(['\\', '/']);
    format!("{base}\\{rest}")
}

/// Joins several parts.
pub fn join_all(parts: &[&str]) -> String {
    parts.iter().fold(String::new(), |acc, part| join(&acc, part))
}

/// The last part of a path: "C:\a\b.exe" → "b.exe".
pub fn file_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['\\', '/']);
    match trimmed.rfind(['\\', '/']) {
        Some(i) => &trimmed[i + 1..],
        None => trimmed,
    }
}

/// Everything before the last part: "C:\a\b.exe" → "C:\a". None for a root or a bare name.
pub fn parent(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let i = trimmed.rfind(['\\', '/'])?;
    let parent = &trimmed[..i];
    if parent.is_empty() {
        return None;
    }
    // "C:" on its own is the drive root, written "C:\".
    if parent.len() == 2 && parent.ends_with(':') {
        return Some(&path[..3.min(path.len())]);
    }
    Some(parent)
}

/// A file name without its extension: "setup.exe" → "setup".
pub fn file_stem(path: &str) -> &str {
    let name = file_name(path);
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// The extension with its dot, lower-cased: "A.EXE" → ".exe". Empty when there is none.
pub fn extension(path: &str) -> String {
    let name = file_name(path);
    match name.rfind('.') {
        Some(i) if i > 0 => name[i..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// "C:\" for "C:\Windows", "\\server\share\" for a UNC path. None for a relative path.
pub fn path_root(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some(format!("{}:\\", path[..1].to_ascii_uppercase()));
    }
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{}:\\", path[..1].to_ascii_uppercase()));
    }
    if let Some(rest) = path.strip_prefix(r"\\") {
        let mut parts = rest.splitn(3, '\\');
        let server = parts.next().filter(|s| !s.is_empty())?;
        let share = parts.next().filter(|s| !s.is_empty())?;
        return Some(format!(r"\\{server}\{share}"));
    }
    None
}

/// True for "C:\..." and "\\server\share\...": a path that names one place whatever the
/// current directory is.
pub fn is_fully_qualified(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || path.starts_with(r"\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_pieces() {
        assert_eq!(file_name(r"C:\a\b.exe"), "b.exe");
        assert_eq!(parent(r"C:\a\b.exe"), Some(r"C:\a"));
        assert_eq!(parent(r"C:\a"), Some(r"C:\"));
        assert_eq!(parent(r"C:\"), None);
        assert_eq!(file_stem("Setup.EXE"), "Setup");
        assert_eq!(extension("Setup.EXE"), ".exe");
        assert_eq!(join(r"C:\a\", r"\b"), r"C:\a\b");
        assert_eq!(path_root(r"c:\Windows").as_deref(), Some(r"C:\"));
        assert_eq!(path_root(r"\\server\share\x").as_deref(), Some(r"\\server\share"));
        assert!(is_fully_qualified(r"C:\x"));
        assert!(!is_fully_qualified(r"C:x"));
        assert!(!is_fully_qualified(r"relative\x"));
    }

    #[test]
    fn standard_folders_are_found() {
        assert!(folder(Folder::ProgramFiles).ends_with("Program Files"));
        assert!(!folder(Folder::LocalApplicationData).is_empty());
        assert!(system_directory().to_ascii_lowercase().ends_with(r"\system32"));
        assert_eq!(expand_env("%SystemRoot%").to_ascii_lowercase(), windows_directory().to_ascii_lowercase());
    }
}
