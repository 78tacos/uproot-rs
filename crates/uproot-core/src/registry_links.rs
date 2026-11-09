//! Finds registry symbolic links, which an account can create in its own hive and which Windows
//! follows when a key is opened by path. Deleting a key tree or setting a value through one would
//! act wherever the link points rather than where the path says, so a key on the way to an item,
//! or anywhere inside a key being deleted, that is a link stops the removal or restore.

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_LINK, REG_OPTION_OPEN_LINK,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::registry_location::{Hive, RegistryLocation};

/// A tree bigger than this is not checked to the end, and counts as containing a link.
const MAX_KEYS: usize = 50_000;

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

/// True when the key holds a SymbolicLinkValue of type REG_LINK: it is a link.
fn holds_link_value(key: &LinkKey) -> bool {
    let name: Vec<u16> = "SymbolicLinkValue".encode_utf16().chain([0]).collect();
    let mut kind = REG_VALUE_TYPE(0);
    let mut size = 0u32;
    let result =
        unsafe { RegQueryValueExW(key.0, PCWSTR(name.as_ptr()), None, Some(&mut kind), None, Some(&mut size)) };
    result == ERROR_SUCCESS && kind == REG_LINK
}

/// True when any key from the hive root down to `key` is a link, or, with `include_subtree`, any
/// key beneath it. A key that does not exist is no link.
pub fn has_link(key: &RegistryLocation, include_subtree: bool) -> bool {
    let Some(root) = root(key.hive) else {
        return true;
    };

    let mut path = String::new();
    for segment in key.sub_key.split('\\').filter(|s| !s.is_empty()) {
        if !path.is_empty() {
            path.push('\\');
        }
        path.push_str(segment);

        match is_link(root, &path) {
            Some(true) => return true,
            None => return false, // the rest of the path does not exist
            Some(false) => {}
        }
    }

    if !include_subtree {
        return false;
    }

    let mut count = 0;
    subtree_has_link(root, &key.sub_key.encode_utf16().collect::<Vec<_>>(), &mut count)
}

/// True for a link, false for an ordinary key, None when the key does not exist.
fn is_link(root: HKEY, sub_key: &str) -> Option<bool> {
    match open_link(root, &sub_key.encode_utf16().collect::<Vec<_>>()) {
        Ok(key) => Some(holds_link_value(&key)),
        Err(result) if result == ERROR_FILE_NOT_FOUND => None,
        // Unopenable: treat as a link.
        Err(_) => Some(true),
    }
}

fn subtree_has_link(root: HKEY, sub_key: &[u16], count: &mut usize) -> bool {
    let children = {
        let key = match open_link(root, sub_key) {
            Ok(key) => key,
            Err(result) => return result != ERROR_FILE_NOT_FOUND,
        };

        if holds_link_value(&key) {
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
}
