//! Finds registry symbolic links, which an account can create in its own hive and which Windows
//! follows when a key is opened by path. Deleting a key tree or setting a value through one would
//! act wherever the link points rather than where the path says, so a key on the way to an item,
//! or anywhere inside a key being deleted, that is a link stops the removal or restore — except
//! for Windows' own built-in system links verified to point to their expected system targets.

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_LINK, REG_OPTION_OPEN_LINK,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::elevation;
use crate::registry_location::{Hive, RegistryLocation};
use crate::text::{eq_ic, starts_with_ic};

/// A tree bigger than this is not checked to the end, and counts as containing a link.
const MAX_KEYS: usize = 50_000;
const MAX_LINK_TARGET_BYTES: u32 = 32_768;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProbeKind {
    NotFound,
    RegularKey,
    SymbolicLink(Option<String>),
    AccessDenied,
    Error,
}

/// A key opened as itself rather than through it, closed when dropped.
struct LinkKey(HKEY);

impl Drop for LinkKey {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// The hive's root handle. HKCR is a merged view that no removal names, so it has none here,
/// and anything in it counts as a link.
fn root(hive: Hive) -> Option<HKEY> {
    match hive {
        Hive::LocalMachine => Some(HKEY_LOCAL_MACHINE),
        Hive::CurrentUser => Some(HKEY_CURRENT_USER),
        Hive::Users => Some(HKEY_USERS),
        Hive::ClassesRoot => None,
    }
}

/// Opens a key through the 64-bit view without following it if it is a link. The path is
/// UTF-16 without a terminator, so names enumerated from the registry go back unchanged even
/// when they are not valid Unicode.
fn open_link(root: HKEY, sub_key: &[u16]) -> Result<LinkKey, WIN32_ERROR> {
    let name: Vec<u16> = sub_key.iter().copied().chain([0]).collect();
    let mut handle = HKEY(std::ptr::null_mut());
    let result = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(name.as_ptr()),
            Some(REG_OPTION_OPEN_LINK.0),
            KEY_READ | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if result == ERROR_SUCCESS { Ok(LinkKey(handle)) } else { Err(result) }
}

fn can_open_normally(root: HKEY, sub_key: &str) -> bool {
    let name: Vec<u16> = sub_key.encode_utf16().chain([0]).collect();
    let mut handle = HKEY(std::ptr::null_mut());
    let result = unsafe { RegOpenKeyExW(root, PCWSTR(name.as_ptr()), Some(0), KEY_READ | KEY_WOW64_64KEY, &mut handle) };
    if result == ERROR_SUCCESS {
        let _ = LinkKey(handle);
        true
    } else {
        false
    }
}

/// True when the key holds a SymbolicLinkValue of type REG_LINK: it is a link.
/// None when the key could not be queried (treat as a link).
fn query_link_value(key: &LinkKey) -> Option<Option<String>> {
    let name: Vec<u16> = "SymbolicLinkValue".encode_utf16().chain([0]).collect();
    let mut kind = REG_VALUE_TYPE(0);
    let mut size = 0u32;
    let result =
        unsafe { RegQueryValueExW(key.0, PCWSTR(name.as_ptr()), None, Some(&mut kind), None, Some(&mut size)) };
    if result == ERROR_FILE_NOT_FOUND {
        return Some(None);
    }
    if result != ERROR_SUCCESS {
        return None;
    }
    if kind != REG_LINK {
        return Some(None);
    }

    if size == 0 || size > MAX_LINK_TARGET_BYTES || (size & 1) != 0 {
        return Some(Some(String::new()));
    }

    let mut buffer = vec![0u8; size as usize];
    let mut read_size = size;
    let read = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR(name.as_ptr()),
            None,
            Some(&mut kind),
            Some(buffer.as_mut_ptr()),
            Some(&mut read_size),
        )
    };
    if read != ERROR_SUCCESS || kind != REG_LINK || read_size == 0 || (read_size & 1) != 0 {
        return Some(Some(String::new()));
    }

    let slice = &buffer[..(read_size as usize).min(buffer.len())];
    let units: Vec<u16> = slice.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let target = String::from_utf16_lossy(&units).trim_end_matches('\0').to_string();
    Some(Some(target))
}

/// True when any key from the hive root down to `key` is a link (other than Windows' built-in
/// system links verified to point to their expected targets), or, with `include_subtree`, any
/// key beneath it. A key that does not exist is no link.
pub fn has_link(key: &RegistryLocation, include_subtree: bool) -> bool {
    let Some(root) = root(key.hive) else {
        return true;
    };

    let (disallowed, exists) = has_disallowed_ancestor_link(
        key,
        |_, sub_key| probe_key(root, sub_key),
        |_, sub_key| can_open_normally(root, sub_key),
        elevation::current_user_sid,
    );
    if disallowed {
        return true;
    }
    if !exists || !include_subtree {
        return false;
    }

    let mut count = 0;
    subtree_has_link(root, &key.sub_key.encode_utf16().collect::<Vec<_>>(), &mut count)
}

fn has_disallowed_ancestor_link(
    key: &RegistryLocation,
    probe: impl Fn(Hive, &str) -> ProbeKind,
    can_open: impl Fn(Hive, &str) -> bool,
    get_current_user_sid: impl Fn() -> Option<String>,
) -> (bool, bool) {
    let mut path = String::new();
    for segment in key.sub_key.split('\\').filter(|s| !s.is_empty()) {
        if !path.is_empty() {
            path.push('\\');
        }
        path.push_str(segment);

        match probe(key.hive, &path) {
            ProbeKind::NotFound => return (false, false), // the rest of the path does not exist
            ProbeKind::RegularKey => {}
            ProbeKind::SymbolicLink(target) => {
                let sid = if key.hive == Hive::CurrentUser && eq_ic(&path, r"Software\Classes") {
                    get_current_user_sid()
                } else {
                    None
                };
                if !is_allowed_system_link_target(key.hive, &path, target.as_deref(), sid.as_deref()) {
                    return (true, true);
                }
            }
            ProbeKind::AccessDenied => {
                // Windows' per-user Software\Classes is a kernel link that refuses REG_OPTION_OPEN_LINK
                // with ERROR_ACCESS_DENIED while still opening normally for KEY_READ.
                if !is_built_in_classes_link(key.hive, &path) || !can_open(key.hive, &path) {
                    return (true, true);
                }
            }
            ProbeKind::Error => return (true, true),
        }
    }

    (false, true)
}

fn is_allowed_system_link_target(hive: Hive, sub_key: &str, target: Option<&str>, current_user_sid: Option<&str>) -> bool {
    let Some(target) = target.filter(|t| !t.is_empty()) else {
        return false;
    };

    match hive {
        Hive::LocalMachine => {
            if eq_ic(sub_key, r"SYSTEM\CurrentControlSet") {
                return is_control_set_target(target);
            }
            if eq_ic(sub_key, r"SOFTWARE\WOW6432Node\Classes") {
                return eq_ic(target, r"\Registry\Machine\SOFTWARE\Classes")
                    || eq_ic(target, r"\Registry\Machine\SOFTWARE\Classes\WOW6432Node");
            }
            false
        }
        Hive::CurrentUser => {
            eq_ic(sub_key, r"Software\Classes")
                && current_user_sid
                    .filter(|s| !s.is_empty())
                    .is_some_and(|sid| eq_ic(target, &format!(r"\Registry\User\{sid}_Classes")))
        }
        Hive::Users => users_classes_sid(sub_key)
            .is_some_and(|sid| eq_ic(target, &format!(r"\Registry\User\{sid}_Classes"))),
        Hive::ClassesRoot => false,
    }
}

fn is_built_in_classes_link(hive: Hive, sub_key: &str) -> bool {
    (hive == Hive::CurrentUser && eq_ic(sub_key, r"Software\Classes"))
        || (hive == Hive::Users && users_classes_sid(sub_key).is_some())
}

fn is_control_set_target(target: &str) -> bool {
    const PREFIX: &str = r"\Registry\Machine\SYSTEM\ControlSet";
    target.len() == PREFIX.len() + 3
        && starts_with_ic(target, PREFIX)
        && target[PREFIX.len()..].bytes().all(|b| b.is_ascii_digit())
}

fn users_classes_sid(sub_key: &str) -> Option<&str> {
    let (candidate, rest) = sub_key.split_once('\\')?;
    if !eq_ic(rest, r"Software\Classes") || !is_valid_sid(candidate) {
        return None;
    }
    Some(candidate)
}

fn is_valid_sid(value: &str) -> bool {
    if value.len() < 5 || !starts_with_ic(value, "S-1-") {
        return false;
    }
    let mut previous_was_dash = true;
    for b in value[4..].bytes() {
        if b.is_ascii_digit() {
            previous_was_dash = false;
        } else if b == b'-' && !previous_was_dash {
            previous_was_dash = true;
        } else {
            return false;
        }
    }
    !previous_was_dash
}

fn probe_key(root: HKEY, sub_key: &str) -> ProbeKind {
    match open_link(root, &sub_key.encode_utf16().collect::<Vec<_>>()) {
        Ok(key) => match query_link_value(&key) {
            Some(None) => ProbeKind::RegularKey,
            Some(Some(target)) => ProbeKind::SymbolicLink(Some(target)),
            None => ProbeKind::Error,
        },
        Err(result) if result == ERROR_FILE_NOT_FOUND => ProbeKind::NotFound,
        Err(result) if result == ERROR_ACCESS_DENIED => ProbeKind::AccessDenied,
        Err(_) => ProbeKind::Error,
    }
}

fn subtree_has_link(root: HKEY, sub_key: &[u16], count: &mut usize) -> bool {
    let children = {
        let key = match open_link(root, sub_key) {
            Ok(key) => key,
            Err(result) => return result != ERROR_FILE_NOT_FOUND,
        };

        if !matches!(query_link_value(&key), Some(None)) {
            return true;
        }

        let mut children: Vec<Vec<u16>> = Vec::new();
        for index in 0u32.. {
            let mut name = [0u16; 256];
            let mut length = name.len() as u32;
            let enumerated = unsafe {
                RegEnumKeyExW(key.0, index, Some(PWSTR(name.as_mut_ptr())), &mut length, None, None, None, None)
            };

            if enumerated == ERROR_NO_MORE_ITEMS {
                break;
            }
            if enumerated != ERROR_SUCCESS {
                return true;
            }

            children.push(name[..(length as usize).min(name.len())].to_vec());
            *count += 1;
            if *count > MAX_KEYS {
                return true;
            }
        }
        children
    };

    children.iter().any(|child| {
        let mut path = sub_key.to_vec();
        path.push(u16::from(b'\\'));
        path.extend_from_slice(child);
        subtree_has_link(root, &path, count)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use windows::Win32::Foundation::{HANDLE, NTSTATUS};
    use windows::Win32::System::Registry::{
        KEY_ALL_ACCESS, KEY_CREATE_LINK, KEY_SET_VALUE, REG_OPTION_CREATE_LINK, REG_OPTION_VOLATILE, REG_SAM_FLAGS,
        RegCreateKeyExW, RegSetValueExW,
    };

    use crate::elevation;
    use crate::win;

    #[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
    unsafe extern "system" {
        fn NtDeleteKey(key: HANDLE) -> NTSTATUS;
    }

    /// DELETE, the standard right to delete an object.
    const DELETE: REG_SAM_FLAGS = REG_SAM_FLAGS(0x0001_0000);

    /// A key of its own under HKCU\Software\Uproot.Tests, deleted with everything in it when
    /// dropped.
    pub(crate) struct TestKey(pub(crate) String);

    impl TestKey {
        pub(crate) fn new() -> Self {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            Self(format!(r"Software\Uproot.Tests\{:x}{nanos:x}{n:x}", std::process::id()))
        }
    }

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = Hive::CurrentUser.predef().delete_subkey_all(&self.0);
        }
    }

    /// Creates a registry symbolic link inside the test key, and deletes it when dropped. The link
    /// is volatile, so even if a test is killed part-way it is gone at the next sign-in. Dropping
    /// it deletes the link itself, never what it points at.
    pub(crate) struct TestRegistryLink(RegistryLocation);

    impl TestRegistryLink {
        pub(crate) fn create(link: &RegistryLocation, target: &RegistryLocation) -> Self {
            let parent = link.parent().unwrap();
            Hive::CurrentUser.predef().create_subkey(&parent.sub_key).unwrap();

            let name = win::wide(&link.sub_key);
            let mut handle = HKEY(std::ptr::null_mut());
            let result = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(name.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK,
                    KEY_ALL_ACCESS | KEY_CREATE_LINK,
                    None,
                    &mut handle,
                    None,
                )
            };
            assert_eq!(result, ERROR_SUCCESS);
            let created = Self(link.clone());
            let key = LinkKey(handle);

            let sid = elevation::current_user_sid().unwrap();
            let destination: Vec<u8> =
                format!(r"\REGISTRY\USER\{sid}\{}", target.sub_key).encode_utf16().flat_map(u16::to_le_bytes).collect();
            let value = win::wide("SymbolicLinkValue");
            let set = unsafe { RegSetValueExW(key.0, PCWSTR(value.as_ptr()), None, REG_LINK, Some(&destination)) };
            assert_eq!(set, ERROR_SUCCESS);

            created
        }
    }

    impl Drop for TestRegistryLink {
        fn drop(&mut self) {
            let name = win::wide(&self.0.sub_key);
            let mut handle = HKEY(std::ptr::null_mut());
            let result = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(name.as_ptr()),
                    Some(REG_OPTION_OPEN_LINK.0),
                    DELETE | KEY_SET_VALUE,
                    &mut handle,
                )
            };
            if result != ERROR_SUCCESS {
                return;
            }
            let key = LinkKey(handle);
            unsafe {
                let _ = NtDeleteKey(HANDLE(key.0.0));
            }
        }
    }

    #[test]
    fn a_key_holding_a_registry_link_is_found() {
        let root = TestKey::new();
        let user = RegistryLocation::current_user(&format!(r"{}\HKCU\Software", root.0));

        let target = user.child("Link Target");
        let (open, _) = Hive::CurrentUser.predef().create_subkey(&target.sub_key).unwrap();
        open.set_value("Precious", &"keep").unwrap();

        let container = user.child("Contoso Widget");
        let link = container.child("Shortcut");
        let _link = TestRegistryLink::create(&link, &target);

        assert!(has_link(&link, false));
        assert!(has_link(&container, true));
        assert!(!has_link(&container, false));

        // A path that runs through the link is as bad as the link itself.
        assert!(has_link(&link.child("Deeper"), false));

        // Looking never touches what the link points at.
        assert_eq!(target.open().unwrap().get_value::<String, _>("Precious").unwrap(), "keep");
    }

    #[test]
    fn ordinary_and_missing_keys_are_no_links() {
        let root = TestKey::new();
        let key = RegistryLocation::current_user(&format!(r"{}\Plain\Child", root.0));
        Hive::CurrentUser.predef().create_subkey(&key.sub_key).unwrap();

        assert!(!has_link(&key, false));
        assert!(!has_link(&key.parent().unwrap(), true));
        assert!(!has_link(&key.child("Missing"), true));
        assert!(!has_link(&RegistryLocation::current_user(&format!(r"{}\Missing\Deeper", root.0)), true));
    }

    #[test]
    fn built_in_windows_system_symlinks_are_allowlisted_only_for_expected_targets() {
        assert!(is_allowed_system_link_target(
            Hive::LocalMachine,
            r"SYSTEM\CurrentControlSet",
            Some(r"\Registry\Machine\SYSTEM\ControlSet001"),
            None
        ));
        assert!(!is_allowed_system_link_target(
            Hive::LocalMachine,
            r"SYSTEM\CurrentControlSet",
            Some(r"\Registry\Machine\SOFTWARE\Evil"),
            None
        ));
        assert!(is_allowed_system_link_target(
            Hive::LocalMachine,
            r"SOFTWARE\WOW6432Node\Classes",
            Some(r"\Registry\Machine\SOFTWARE\Classes"),
            None
        ));
        assert!(is_allowed_system_link_target(
            Hive::LocalMachine,
            r"SOFTWARE\WOW6432Node\Classes",
            Some(r"\Registry\Machine\SOFTWARE\Classes\WOW6432Node"),
            None
        ));
        assert!(is_allowed_system_link_target(
            Hive::CurrentUser,
            r"Software\Classes",
            Some(r"\Registry\User\S-1-5-21-1-2-3-1001_Classes"),
            Some("S-1-5-21-1-2-3-1001")
        ));
        assert!(!is_allowed_system_link_target(
            Hive::CurrentUser,
            r"Software\Classes",
            Some(r"\Registry\User\S-1-5-21-9-9-9-9999_Classes"),
            Some("S-1-5-21-1-2-3-1001")
        ));
        assert!(is_allowed_system_link_target(
            Hive::Users,
            r"S-1-5-21-1-2-3-1001\Software\Classes",
            Some(r"\Registry\User\S-1-5-21-1-2-3-1001_Classes"),
            None
        ));
        assert!(!is_allowed_system_link_target(
            Hive::Users,
            r"S-1-5-21-1-2-3-1001\Software\Classes",
            Some(r"\Registry\User\S-1-5-21-9-9-9-9999_Classes"),
            None
        ));
        assert!(is_built_in_classes_link(Hive::CurrentUser, r"Software\Classes"));
        assert!(is_built_in_classes_link(Hive::Users, r"S-1-5-21-1-2-3-1001\Software\Classes"));
        assert!(!is_built_in_classes_link(Hive::Users, r"not-a-sid\Software\Classes"));
    }

    #[test]
    fn access_denied_on_built_in_classes_is_allowed_only_when_normal_open_succeeds() {
        let key = RegistryLocation::current_user(r"Software\Classes\Contoso");
        let (disallowed_ok, exists_ok) = has_disallowed_ancestor_link(
            &key,
            |_, sub_key| {
                if eq_ic(sub_key, r"Software\Classes") {
                    ProbeKind::AccessDenied
                } else {
                    ProbeKind::RegularKey
                }
            },
            |_, sub_key| eq_ic(sub_key, r"Software\Classes"),
            || Some("S-1-5-21-1-2-3-1001".into()),
        );
        assert!(!disallowed_ok);
        assert!(exists_ok);

        let (disallowed_fail, _) = has_disallowed_ancestor_link(
            &key,
            |_, sub_key| {
                if eq_ic(sub_key, r"Software\Classes") {
                    ProbeKind::AccessDenied
                } else {
                    ProbeKind::RegularKey
                }
            },
            |_, _| false,
            || Some("S-1-5-21-1-2-3-1001".into()),
        );
        assert!(disallowed_fail);
    }
}
