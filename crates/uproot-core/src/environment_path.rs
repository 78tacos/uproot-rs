//! Reading and editing a PATH value one entry at a time. PATH belongs to everyone, so an entry is
//! taken out — or put back — without touching any other, their order, or the value's type.

use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows::core::PCWSTR;

use crate::text::eq_ic;
use crate::win;

/// The entries in a PATH value, trimmed, empty ones left out.
pub fn split(value: &str) -> Vec<String> {
    value.split(';').map(str::trim).filter(|e| !e.is_empty()).map(str::to_string).collect()
}

/// True when two entries are the same text, give or take quotes, surrounding spaces, a trailing
/// backslash and case. Never by expanding variables: "%JAVA_HOME%\bin" is a different entry from
/// the folder it happens to mean today, kept on purpose by someone who unticked it — and in
/// another account's PATH it would be expanded in the wrong account's environment anyway.
pub fn same_entry(a: &str, b: &str) -> bool {
    eq_ic(canonical(a), canonical(b))
}

fn canonical(entry: &str) -> &str {
    entry.trim().trim_matches('"').trim().trim_end_matches('\\')
}

/// The value with every occurrence of `entry` taken out and everything else — other entries,
/// their order, even stray empty ones — exactly as it was. Returns the new value and how many
/// were removed.
pub fn without(value: &str, entry: &str) -> (String, usize) {
    let parts: Vec<&str> = value.split(';').collect();
    let kept: Vec<&str> = parts.iter().copied().filter(|p| p.trim().is_empty() || !same_entry(p, entry)).collect();
    let removed = parts.len() - kept.len();
    (kept.join(";"), removed)
}

/// The value with `entry` added at the end, unless it is already there.
pub fn with(value: Option<&str>, entry: &str) -> String {
    let current = value.unwrap_or("");
    if split(current).iter().any(|e| same_entry(e, entry)) {
        return current.to_string();
    }
    if current.is_empty() || current.ends_with(';') {
        format!("{current}{entry}")
    } else {
        format!("{current};{entry}")
    }
}

/// Tells running programs the environment changed, as the System Properties dialog does, so a
/// console opened afterwards sees the new PATH without signing out.
pub fn broadcast() {
    let text = win::wide("Environment");
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND(HWND_BROADCAST.0),
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(PCWSTR(text.as_ptr()).0 as isize),
            SMTO_ABORTIFHUNG,
            3000,
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_match_by_text_not_meaning() {
        assert!(same_entry(r#""C:\Tools\bin\" "#, r"c:\tools\bin"));
        assert!(!same_entry(r"%JAVA_HOME%\bin", r"C:\Java\bin"));
    }

    #[test]
    fn removing_leaves_everything_else_alone() {
        let (value, removed) = without(r"C:\A;;C:\Tools\bin;C:\B;c:\tools\bin\", r"C:\Tools\bin");
        assert_eq!(value, r"C:\A;;C:\B");
        assert_eq!(removed, 2);
    }

    #[test]
    fn adding_appends_once() {
        assert_eq!(with(Some(r"C:\A"), r"C:\B"), r"C:\A;C:\B");
        assert_eq!(with(Some(r"C:\A;"), r"C:\B"), r"C:\A;C:\B");
        assert_eq!(with(Some(r"C:\A;C:\B\"), r"C:\B"), r"C:\A;C:\B\");
        assert_eq!(with(None, r"C:\B"), r"C:\B");
    }
}
