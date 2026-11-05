//! Path comparisons that treat "C:\Foo" and "C:\Foo\" as the same folder, and "C:\FooBar" as a
//! different one.

use crate::text::{eq_ic, find_ic, starts_with_ic, strip_prefix_ic};
use crate::uninstall_command::UninstallCommand;
use crate::win;

/// A full, trimmed path with environment variables expanded, device prefixes and 8.3 short names
/// resolved, and no trailing separator. None for anything that is not an absolute path.
///
/// Every containment check goes through this, so every spelling of one place has to come out the
/// same: "\\?\C:\Windows" and "C:\WINDOW~1" left as they are would sail past a rule that protects
/// C:\Windows.
pub fn normalize(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }

    let expanded = strip_device_prefix(&win::expand_env(trimmed));
    if expanded.is_empty() || !win::is_fully_qualified(&expanded) {
        return None;
    }

    let full = long_name(&win::full_path(&expanded)?);
    let root = win::path_root(&full);

    // Keep a drive root recognisable as one: "C:\" rather than "C:".
    if let Some(root) = root
        && full.trim_end_matches('\\').len() + 1 <= root.len()
    {
        return Some(root);
    }

    Some(trim_ending_separator(&full))
}

/// Normalizes an optional path.
pub fn normalize_opt(path: Option<&str>) -> Option<String> {
    normalize(path?)
}

fn trim_ending_separator(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    if trimmed.len() == 2 && trimmed.ends_with(':') { format!("{trimmed}\\") } else { trimmed.to_string() }
}

/// True for a UNC or other network path, which a leftover never legitimately is.
pub fn is_network_path(path: &str) -> bool {
    normalize(path).is_some_and(|n| n.starts_with(r"\\"))
}

/// "\\?\C:\x", "\??\C:\x" and "\\.\C:\x" all mean C:\x; "\\?\UNC\server\share" means \\server\share.
fn strip_device_prefix(path: &str) -> String {
    if let Some(rest) = strip_prefix_ic(path, r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    for prefix in [r"\\?\", r"\??\", r"\\.\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    path.to_string()
}

/// Expands 8.3 short names, so "C:\PROGRA~1\Foo" and "C:\Program Files\Foo" are compared as the
/// same place. Only a path that exists can be expanded; the rest is returned as it was, with its
/// existing prefix expanded where possible.
fn long_name(path: &str) -> String {
    if !path.contains('~') {
        return path.to_string();
    }
    if let Some(long) = win::long_path(path) {
        return long;
    }
    match win::parent(path) {
        Some(parent) if parent != path => win::join(&long_name(parent), win::file_name(path)),
        _ => path.to_string(),
    }
}

pub fn same_path(a: &str, b: &str) -> bool {
    match (normalize(a), normalize(b)) {
        (Some(a), Some(b)) => eq_ic(&a, &b),
        _ => false,
    }
}

/// True when `path` is `root` or anything inside it.
pub fn is_within(path: &str, root: &str) -> bool {
    let (Some(p), Some(r)) = (normalize(path), normalize(root)) else {
        return false;
    };
    is_within_normalized(&p, &r)
}

/// [`is_within`] for paths already normalized, for hot loops.
pub fn is_within_normalized(p: &str, r: &str) -> bool {
    if eq_ic(p, r) {
        return true;
    }
    if r.ends_with('\\') { starts_with_ic(p, r) } else { starts_with_ic(p, &format!("{r}\\")) }
}

/// True when `path` is inside `root` but not the folder itself.
pub fn is_strictly_within(path: &str, root: &str) -> bool {
    is_within(path, root) && !same_path(path, root)
}

/// True when a command line, service image path or registry value mentions a path inside `folder`.
///
/// The match has to be followed by a separator, a closing quote or a list separator. A space does
/// not count: folder names contain spaces, and "C:\Program Files\Microsoft VS Code" is the start
/// of "C:\Program Files\Microsoft VS Code Insiders\Code - Insiders.exe" — a different program
/// entirely.
pub fn references(text: &str, folder: &str) -> bool {
    if text.is_empty() || folder.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(index) = find_ic(text, folder, start) {
        let end = index + folder.len();
        match text[end..].chars().next() {
            None | Some('\\') | Some('"') | Some(';') => return true,
            Some(_) => {}
        }
        start = index + text[index..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The executable a command line starts, quoted or not. None when there is none.
pub fn command_executable(command: Option<&str>) -> Option<String> {
    UninstallCommand::parse(command).and_then(|c| normalize(&c.file_name))
}

/// The file a service's ImagePath runs, in the forms the service manager accepts: quoted or not,
/// with arguments, "\??\"-prefixed, "\SystemRoot\"-rooted, or relative to the Windows folder
/// ("system32\drivers\x.sys").
pub fn service_image(image_path: Option<&str>) -> Option<String> {
    let text = image_path?.trim();
    if text.is_empty() {
        return None;
    }

    let windows = win::windows_directory();
    let text = if let Some(rest) = strip_prefix_ic(text, r"\SystemRoot\") {
        win::join(&windows, rest)
    } else if starts_with_ic(text, r"system32\") || starts_with_ic(text, r"SysWOW64\") {
        win::join(&windows, text)
    } else {
        text.to_string()
    };

    let file = UninstallCommand::parse(Some(&strip_device_prefix(&text)))?.file_name;
    normalize(&file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_one_place_normalize_the_same() {
        let windows = win::windows_directory();
        assert_eq!(normalize(&format!(r"\\?\{windows}")).unwrap().to_lowercase(), windows.to_lowercase());
        assert_eq!(normalize("%SystemRoot%\\").unwrap().to_lowercase(), windows.to_lowercase());
        assert_eq!(normalize(r"C:\").as_deref(), Some(r"C:\"));
        assert_eq!(normalize(r"C:\a\..\b\").as_deref(), Some(r"C:\b"));
        assert!(normalize("relative").is_none());
        assert!(normalize(r"C:relative").is_none());
        assert!(normalize("   ").is_none());
    }

    #[test]
    fn short_names_expand() {
        let program_files = win::folder(win::Folder::ProgramFiles);
        if let Some(short) = short_name(&program_files) {
            assert!(same_path(&short, &program_files));
        }
    }

    fn short_name(path: &str) -> Option<String> {
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;
        use windows::core::PCWSTR;
        let source = win::wide(path);
        let mut buffer = vec![0u16; 1024];
        let n = unsafe { GetShortPathNameW(PCWSTR(source.as_ptr()), Some(&mut buffer)) } as usize;
        (n > 0 && n < buffer.len()).then(|| win::from_wide(&buffer[..n])).filter(|s| s.contains('~'))
    }

    #[test]
    fn within_means_the_folder_or_below() {
        assert!(is_within(r"C:\Program Files\App\x.exe", r"C:\Program Files\App"));
        assert!(is_within(r"C:\Program Files\App", r"C:\Program Files\App\"));
        assert!(!is_within(r"C:\Program Files\AppBeta", r"C:\Program Files\App"));
        assert!(is_strictly_within(r"C:\a\b", r"C:\a"));
        assert!(!is_strictly_within(r"C:\a", r"C:\a"));
        assert!(is_within(r"C:\anything", r"C:\"));
    }

    #[test]
    fn references_need_a_boundary() {
        let folder = r"C:\Program Files\Microsoft VS Code";
        assert!(references(r#""C:\Program Files\Microsoft VS Code\Code.exe" --x"#, folder));
        assert!(references(r"C:\Program Files\Microsoft VS Code", folder));
        assert!(references(r"c:\program files\microsoft vs code", folder));
        assert!(references(r"C:\X;C:\Program Files\Microsoft VS Code;C:\Y", folder));
        assert!(!references(r"C:\Program Files\Microsoft VS Code Insiders\Code - Insiders.exe", folder));
    }

    #[test]
    fn service_images_in_every_form() {
        let windows = win::windows_directory().to_lowercase();
        assert_eq!(
            service_image(Some(r"\SystemRoot\System32\drivers\x.sys")).unwrap().to_lowercase(),
            format!(r"{windows}\system32\drivers\x.sys")
        );
        assert_eq!(
            service_image(Some(r"system32\drivers\y.sys")).unwrap().to_lowercase(),
            format!(r"{windows}\system32\drivers\y.sys")
        );
        assert_eq!(service_image(Some(r#""C:\Svc\a b.exe" -k"#)).as_deref(), Some(r"C:\Svc\a b.exe"));
        assert_eq!(service_image(Some(r"\??\C:\Svc\d.sys")).as_deref(), Some(r"C:\Svc\d.sys"));
        assert!(same_path(
            &service_image(Some(r"%SystemRoot%\System32\svchost.exe -k netsvcs -p")).unwrap(),
            &win::join(&win::windows_directory(), r"System32\svchost.exe")
        ));
        assert!(is_within(
            &format!(r"\??\{}\System32\drivers\x.sys", win::windows_directory()),
            &win::windows_directory()
        ));
    }

    #[test]
    fn network_paths_are_spotted() {
        assert!(is_network_path(r"\\server\share\x"));
        assert!(is_network_path(r"\\?\UNC\server\share\x"));
        assert!(is_network_path(r"\\localhost\C$\Windows"));
        assert!(!is_network_path(r"C:\x"));
    }
}
