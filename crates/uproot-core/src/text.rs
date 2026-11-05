//! Case-insensitive text, compared the way Windows compares paths and registry names.
//!
//! Each character is upper-cased on its own, one character to one, as .NET's ordinal
//! ignore-case comparison does. A character whose upper case is more than one character (ß)
//! stays as it is, so lengths and positions never shift.

/// One character, upper-cased when that gives exactly one character.
pub fn fold_char(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_uppercase();
    }
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// A key for case-insensitive maps and sets.
pub fn fold(s: &str) -> String {
    s.chars().map(fold_char).collect()
}

pub fn eq_ic(a: &str, b: &str) -> bool {
    a.chars().map(fold_char).eq(b.chars().map(fold_char))
}

pub fn starts_with_ic(s: &str, prefix: &str) -> bool {
    let mut chars = s.chars();
    for p in prefix.chars() {
        match chars.next() {
            Some(c) if fold_char(c) == fold_char(p) => {}
            _ => return false,
        }
    }
    true
}

pub fn ends_with_ic(s: &str, suffix: &str) -> bool {
    let mut chars = s.chars().rev();
    for p in suffix.chars().rev() {
        match chars.next() {
            Some(c) if fold_char(c) == fold_char(p) => {}
            _ => return false,
        }
    }
    true
}

/// The byte index of the first match of `needle` in `hay` at or after byte `from`.
pub fn find_ic(hay: &str, needle: &str, from: usize) -> Option<usize> {
    if needle.is_empty() {
        return (from <= hay.len()).then_some(from);
    }
    let mut start = from;
    while start <= hay.len() {
        if !hay.is_char_boundary(start) {
            start += 1;
            continue;
        }
        if starts_with_ic(&hay[start..], needle) {
            return Some(start);
        }
        match hay[start..].chars().next() {
            Some(c) => start += c.len_utf8(),
            None => return None,
        }
    }
    None
}

pub fn contains_ic(hay: &str, needle: &str) -> bool {
    find_ic(hay, needle, 0).is_some()
}

/// `s` with the prefix removed, when it starts with it ignoring case.
pub fn strip_prefix_ic<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if !starts_with_ic(s, prefix) {
        return None;
    }
    let len: usize = s.chars().take(prefix.chars().count()).map(char::len_utf8).sum();
    Some(&s[len..])
}

/// The byte index of the last occurrence of `c`.
pub fn last_index_of(s: &str, c: char) -> Option<usize> {
    s.rfind(c)
}

/// Trims every leading and trailing `c`.
pub fn trim_char(s: &str, c: char) -> &str {
    s.trim_matches(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_without_case() {
        assert!(eq_ic(r"C:\Program Files", r"c:\PROGRAM FILES"));
        assert!(!eq_ic("abc", "abcd"));
        assert!(starts_with_ic(r"HKEY_LOCAL_MACHINE\SOFTWARE", "hkey_local"));
        assert!(ends_with_ic("Setup.EXE", ".exe"));
        assert_eq!(find_ic("Hello World", "WORLD", 0), Some(6));
        assert_eq!(find_ic("aXaX", "x", 2), Some(3));
        assert_eq!(strip_prefix_ic(r"\\?\C:\x", r"\\?\"), Some(r"C:\x"));
    }

    #[test]
    fn non_ascii_letters_fold_too() {
        assert!(eq_ic("Ärger", "ärger"));
        assert_eq!(fold("straße"), "STRAßE");
    }
}
