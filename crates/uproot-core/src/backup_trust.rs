//! The tree under ProgramData where removals made as administrator keep their backups, locked
//! against change by standard accounts, and telling whether a folder in it still is.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;

use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce,
    GetAclInformation, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsValidSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::elevation;
use crate::path_rules;
use crate::text::eq_ic;
use crate::user_profiles;
use crate::win;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// TrustedInstaller, which owns much of Windows and may appear as an owner.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete,
/// DeleteSubdirectoriesAndFiles, ChangePermissions and TakeOwnership.
const WRITE_RIGHTS: u32 = 0x2 | 0x4 | 0x10 | 0x100 | 0x1_0000 | 0x40 | 0x4_0000 | 0x8_0000;

/// GENERIC_WRITE and GENERIC_ALL. Generic rights are stored unmapped on inheritable entries, and
/// grant writing just as surely as the specific bits.
const GENERIC_WRITE_OR_ALL: u32 = 0x4000_0000 | 0x1000_0000;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
const ACCESS_DENIED_ACE_TYPE: u8 = 0x1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x6;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 0x9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 0xA;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0xC;

/// A folder of its own in ProgramData, which any account can create folders in. If a standard
/// account made it first, [`try_ensure_admin_folder`] takes it back and locks it, and what that
/// account put in it stays untrusted.
pub fn admin_root() -> String {
    win::join(&win::folder(win::Folder::CommonApplicationData), "Uproot Backups")
}

/// The tree WGUpdater used, when the uninstaller was part of it. Its backups are trusted on the
/// same terms as Uproot's own; nothing new is written there.
pub fn legacy_admin_root() -> String {
    win::join(&win::folder(win::Folder::CommonApplicationData), "WGUpdater Uninstall Backups")
}

fn admin_roots() -> [String; 2] {
    [admin_root(), legacy_admin_root()]
}

/// The account's own folder in the admin tree.
pub fn admin_folder_for(sid: &str) -> String {
    win::join(&admin_root(), sid)
}

/// The account's folder in WGUpdater's admin tree.
pub fn legacy_admin_folder_for(sid: &str) -> String {
    win::join(&legacy_admin_root(), sid)
}

/// The account's folder in the admin tree, created or taken back and locked, every level from
/// the root down. None when that cannot be done, and the caller falls back to the profile. Must
/// be called elevated.
pub fn try_ensure_admin_folder() -> Option<String> {
    let sid = elevation::current_user_sid()?;

    secure(&admin_root(), None).ok()?;

    let folder = admin_folder_for(&sid);
    secure(&folder, Some(&sid)).ok()?;
    Some(folder)
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Opens `path` without following symlinks/junctions and verifies the open handle is a real
/// directory, never a reparse point, eliminating TOCTOU races before mutating its security
/// descriptor.
fn open_directory_no_follow(path: &str, access: u32) -> io::Result<OwnedHandle> {
    let name = win::wide(path);
    let handle = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    let owned = OwnedHandle(handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(owned.0, &mut info) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;

    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{path} is not a folder.")));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(format!("{path} is a link.")));
    }
    Ok(owned)
}

/// Makes one level of the tree locked: creates it locked, or, when it exists already — made
/// first by someone else, say — takes ownership and replaces its permissions. A link is never
/// accepted. What such a folder already holds stays untrusted, since its entries keep their own
/// owners and fail [`is_trusted`].
fn secure(path: &str, reader: Option<&str>) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => create_locked(path, reader)?,
        Err(e) => return Err(e),
        Ok(metadata) => {
            let attributes = metadata.file_attributes();
            if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{path} is not a folder.")));
            }
            if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other(format!("{path} is a link.")));
            }

            if !own_acl_is_locked(OsStr::new(path)) {
                if !user_profiles::enable_privilege("SeTakeOwnershipPrivilege") {
                    return Err(io::Error::other("The take-ownership privilege is not held."));
                }
                let descriptor = LockedDescriptor::new(reader)?;
                // Open with WRITE_OWNER first so taking ownership works even when the current DACL
                // denies WRITE_DAC to administrators; then re-open with WRITE_DAC on a verified
                // non-reparse handle to apply the locked DACL.
                let owner_handle = open_directory_no_follow(path, WRITE_OWNER.0)?;
                take_ownership(owner_handle.0, &descriptor)?;
                drop(owner_handle);
                let dacl_handle = open_directory_no_follow(path, WRITE_OWNER.0 | WRITE_DAC.0 | READ_CONTROL.0)?;
                descriptor.apply_handle(dacl_handle.0)?;
            }
        }
    }

    let relocked = fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        && own_acl_is_locked(OsStr::new(path));
    if !relocked {
        return Err(io::Error::other(format!("{path} could not be locked.")));
    }
    Ok(())
}

/// Ownership first, in its own write, so the new permissions are ours to set. Needs the
/// take-ownership privilege, which .NET's SetAccessControl enabled for an owner.
fn take_ownership(handle: HANDLE, descriptor: &LockedDescriptor) -> io::Result<()> {
    let result = unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(descriptor.owner()?),
            None,
            None,
            None,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result.0 as i32));
    }
    Ok(())
}

/// True for a folder inside an admin tree, Uproot's or WGUpdater's.
pub fn is_admin_location(folder: &str) -> bool {
    admin_roots().iter().any(|root| path_rules::is_strictly_within(folder, root) || path_rules::same_path(folder, root))
}

/// A backup folder whose contents can be trusted as written by an administrator: inside an
/// admin tree, locked itself along with everything in it, and with every folder above it up to
/// that tree's root locked too, so nothing can have been renamed or swapped in along the way.
pub fn is_trusted(folder: &str) -> bool {
    let Some(normalized) = path_rules::normalize(folder) else {
        return false;
    };

    let roots = admin_roots();
    let Some(root) = roots.iter().find(|r| path_rules::is_strictly_within(&normalized, r)) else {
        return false;
    };
    if !is_locked(&normalized) {
        return false;
    }

    let mut parent = win::parent(&normalized);
    while let Some(folder) = parent {
        let Ok(metadata) = fs::symlink_metadata(folder) else {
            return false;
        };
        let attributes = metadata.file_attributes();
        if attributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || !own_acl_is_locked(OsStr::new(folder))
        {
            return false;
        }
        if path_rules::same_path(folder, root) {
            return true;
        }

        let next = win::parent(folder);
        if next == Some(folder) {
            break;
        }
        parent = next;
    }

    false
}

/// Creates a folder that administrators and SYSTEM control and `reader`, when given, can only
/// read. Missing folders above it are created the same way. A folder already there is left as it
/// is, as .NET's DirectorySecurity.CreateDirectory leaves it: whoever relies on the result checks
/// it afterwards. Must be called elevated.
pub fn create_locked(path: &str, reader: Option<&str>) -> io::Result<()> {
    let descriptor = LockedDescriptor::new(reader)?;
    let full = win::full_path(path).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Not a valid path."))?;

    let mut missing = Vec::new();
    let mut current = full.trim_end_matches('\\').to_string();
    while !current.is_empty() && !directory_exists(&current) {
        missing.push(current.clone());
        match win::parent(&current) {
            Some(parent) if parent != current => current = parent.to_string(),
            _ => break,
        }
    }

    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0.0,
        bInheritHandle: BOOL(0),
    };

    for folder in missing.iter().rev() {
        let name = win::wide(folder);
        if let Err(e) = unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes)) } {
            // One that appeared meanwhile is fine; a file in its place is not.
            let already = e.code() == ERROR_ALREADY_EXISTS.to_hresult();
            if !already || !directory_exists(folder) {
                return Err(io::Error::from_raw_os_error(e.code().0 & 0xFFFF));
            }
        }
    }

    Ok(())
}

/// True when the folder and everything in it can be changed only by administrators, SYSTEM or
/// TrustedInstaller: owned by one of them, and granting nobody else any right to write, delete,
/// re-permission or take ownership. A link is never trusted.
pub fn is_locked(folder: &str) -> bool {
    let Ok(metadata) = fs::symlink_metadata(folder) else {
        return false;
    };
    let attributes = metadata.file_attributes();
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return false;
    }

    own_acl_is_locked(OsStr::new(folder)) && contents_are_locked(Path::new(folder))
}

/// Every entry below `folder`, hidden and system ones included, locked and none of them a link.
fn contents_are_locked(folder: &Path) -> bool {
    let Ok(entries) = fs::read_dir(folder) else {
        return false;
    };

    for entry in entries {
        // Read without following links: a link's own attributes say it is one.
        let Ok(entry) = entry else { return false };
        let Ok(metadata) = entry.metadata() else { return false };
        let attributes = metadata.file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }

        let path = entry.path();
        if !own_acl_is_locked(path.as_os_str()) {
            return false;
        }
        if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && !contents_are_locked(&path) {
            return false;
        }
    }

    true
}

/// The entry's own owner and permissions, without looking inside it.
fn own_acl_is_locked(path: &OsStr) -> bool {
    let name: Vec<u16> = path.encode_wide().chain([0]).collect();
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();

    let result = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(name.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            &mut descriptor,
        )
    };
    if result != ERROR_SUCCESS {
        return false;
    }

    let locked = descriptor_is_locked(descriptor);
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    locked
}

/// Owned by a trusted principal, and nobody else allowed to write. No DACL at all, or a null
/// one, lets everyone do everything, as .NET reads it.
fn descriptor_is_locked(descriptor: PSECURITY_DESCRIPTOR) -> bool {
    unsafe {
        let mut owner = PSID::default();
        let mut defaulted = BOOL(0);
        if GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted).is_err() || !is_trusted_principal(owner) {
            return false;
        }

        let mut present = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted).is_err()
            || !present.as_bool()
            || dacl.is_null()
        {
            return false;
        }

        acl_is_locked(dacl)
    }
}

/// No entry granting anyone untrusted a right to change the object. Deny entries take nothing
/// away from that; an entry of a kind this does not read counts against it.
///
/// # Safety
/// `acl` must point at a valid ACL.
unsafe fn acl_is_locked(acl: *const ACL) -> bool {
    unsafe {
        let mut info = ACL_SIZE_INFORMATION::default();
        if GetAclInformation(
            acl,
            &mut info as *mut _ as *mut core::ffi::c_void,
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
        .is_err()
        {
            return false;
        }

        for index in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            if GetAce(acl, index, &mut ace).is_err() || ace.is_null() {
                return false;
            }

            let header = &*(ace as *const ACE_HEADER);
            match header.AceType {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                    let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                    let sid = PSID(&allowed.SidStart as *const u32 as *mut core::ffi::c_void);
                    if is_trusted_principal(sid) {
                        continue;
                    }
                    if allowed.Mask & WRITE_RIGHTS != 0 || allowed.Mask & GENERIC_WRITE_OR_ALL != 0 {
                        return false;
                    }
                }
                ACCESS_DENIED_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_ACE_TYPE
                | ACCESS_DENIED_OBJECT_ACE_TYPE
                | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {}
                _ => return false,
            }
        }

        true
    }
}

fn is_trusted_principal(sid: PSID) -> bool {
    sid_string(sid).is_some_and(|s| eq_ic(&s, SYSTEM) || eq_ic(&s, ADMINISTRATORS) || eq_ic(&s, TRUSTED_INSTALLER))
}

fn sid_string(sid: PSID) -> Option<String> {
    unsafe {
        if sid.0.is_null() || !IsValidSid(sid).as_bool() {
            return None;
        }
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text).ok()?;
        let value = text.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(text.0 as _)));
        value
    }
}

/// A SID in its canonical "S-1-…" form, checked by Windows rather than trusted as text, so
/// nothing can be slipped into the descriptor it is written into.
fn canonical_sid(sid: &str) -> io::Result<String> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, format!("{sid} is not a SID."));
    if sid.is_empty() || !sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(invalid());
    }

    let text = win::wide(sid);
    let mut psid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut psid) }.map_err(|_| invalid())?;
    let canonical = sid_string(psid);
    unsafe {
        let _ = LocalFree(Some(HLOCAL(psid.0)));
    }
    canonical.ok_or_else(invalid)
}

/// What a locked folder is made with: owned by Administrators, inheriting nothing, with full
/// control for SYSTEM and Administrators and, for the reader, reading only — each inherited by
/// everything inside.
struct LockedDescriptor(PSECURITY_DESCRIPTOR);

impl LockedDescriptor {
    fn new(reader: Option<&str>) -> io::Result<LockedDescriptor> {
        // FullControl (FA) for SYSTEM and Administrators; ReadAndExecute | Synchronize for the reader.
        let reader_ace = match reader {
            Some(sid) => format!("(A;OICI;0x1200a9;;;{})", canonical_sid(sid)?),
            None => String::new(),
        };
        let sddl = win::wide(&format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){reader_ace}"));

        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|e| io::Error::other(e.message()))?;
        Ok(LockedDescriptor(descriptor))
    }

    fn owner(&self) -> io::Result<PSID> {
        let mut owner = PSID::default();
        let mut defaulted = BOOL(0);
        unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) }
            .map_err(|e| io::Error::other(e.message()))?;
        Ok(owner)
    }

    fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }
            .map_err(|e| io::Error::other(e.message()))?;
        Ok(dacl)
    }

    /// Replaces an existing folder's owner and permissions on the open handle, protected from
    /// inheriting anything from above.
    fn apply_handle(&self, handle: HANDLE) -> io::Result<()> {
        let result = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(self.owner()?),
                None,
                Some(self.dacl()?),
                None,
            )
        };
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result.0 as i32));
        }
        Ok(())
    }
}

impl Drop for LockedDescriptor {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

/// A folder, or a link to one, as .NET's Directory.Exists says: by the entry's own attributes.
fn directory_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::removal_backup;

    /// Whether a descriptor written in SDDL counts as locked.
    fn locked(sddl: &str) -> bool {
        let text = win::wide(sddl);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(text.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .unwrap();
        let result = descriptor_is_locked(descriptor);
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        result
    }

    const USER: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn only_administrators_system_and_trustedinstaller_may_change_a_locked_folder() {
        let base = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        assert!(locked(&format!("O:BA{base}(A;OICI;0x1200a9;;;{USER})")));
        assert!(locked(&format!("O:SY{base}")));
        assert!(locked(&format!("O:{TRUSTED_INSTALLER}{base}")));

        // Owned by anyone else, it could be re-permissioned at will.
        assert!(!locked(&format!("O:{USER}{base}")));

        // Any right to change it, even only for what is created inside.
        assert!(!locked(&format!("O:BA{base}(A;OICI;FA;;;{USER})")));
        assert!(!locked(&format!("O:BA{base}(A;OICIIO;GW;;;{USER})")));
        assert!(!locked(&format!("O:BA{base}(A;;GA;;;WD)")));
        assert!(!locked(&format!("O:BA{base}(A;;0x40;;;{USER})"))); // DeleteSubdirectoriesAndFiles
        assert!(!locked(&format!("O:BA{base}(A;;WO;;;{USER})")));

        // Reading is fine, and so is a denial.
        assert!(locked(&format!("O:BA{base}(A;;FR;;;WD)(A;;GR;;;{USER})")));
        assert!(locked(&format!("O:BAD:P(D;;FA;;;{USER})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")));

        // No permissions at all keeps everyone out; no DACL lets everyone in.
        assert!(locked("O:BAD:P"));
        assert!(!locked("O:BAD:NO_ACCESS_CONTROL"));
        assert!(!locked("O:BA"));
    }

    #[test]
    fn a_folder_anyone_can_change_is_not_locked() {
        let folder = std::env::temp_dir().join(format!("uproot-trust-{}", std::process::id()));
        fs::create_dir_all(folder.join("inner")).unwrap();
        let path = folder.to_str().unwrap();

        assert!(!is_locked(path));
        assert!(!is_locked(&format!(r"{path}\missing")));
        assert!(!is_trusted(path));

        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_locked_folder_is_made_locked() {
        // Owning a folder as Administrators needs administrator rights.
        if !elevation::is_current_process_elevated() {
            return;
        }

        let folder = std::env::temp_dir().join(format!("uproot-locked-{}", std::process::id()));
        let path = folder.to_str().unwrap().to_string();
        let _ = fs::remove_dir_all(&folder);

        create_locked(&path, elevation::current_user_sid().as_deref()).unwrap();
        assert!(is_locked(&path));

        // Created again over itself, nothing changes and nothing fails.
        create_locked(&path, None).unwrap();
        assert!(is_locked(&path));

        // Not in an admin tree, so still never trusted.
        assert!(!is_trusted(&path));

        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_reader_must_be_a_real_sid() {
        assert_eq!(canonical_sid(USER).unwrap(), USER);
        assert!(LockedDescriptor::new(Some("S-1-5-21-1)(A;OICI;FA;;;WD")).is_err());
        assert!(LockedDescriptor::new(Some("not a sid")).is_err());
        assert!(LockedDescriptor::new(Some("")).is_err());
        assert!(LockedDescriptor::new(Some(USER)).is_ok());
        assert!(LockedDescriptor::new(None).is_ok());
    }

    // ---- From OwnDataTests ---------------------------------------------------------------

    #[test]
    fn backups_go_to_uproots_folders_and_wgupdaters_are_read() {
        let local = win::folder(win::Folder::LocalApplicationData);
        let program_data = win::folder(win::Folder::CommonApplicationData);

        assert_eq!(removal_backup::default_root(), win::join_all(&[&local, "Uproot", "Backups"]));
        assert_eq!(removal_backup::legacy_default_root(), win::join_all(&[&local, "WGUpdater", "Uninstall backups"]));
        assert_eq!(admin_root(), win::join(&program_data, "Uproot Backups"));

        assert!(is_admin_location(&win::join_all(&[&admin_root(), "S-1-5-21-1", "x"])));
        assert!(is_admin_location(&win::join_all(&[&legacy_admin_root(), "S-1-5-21-1", "x"])));
        assert!(!is_admin_location(&win::join(&program_data, "Uproot Backups Extra")));
    }

    #[test]
    fn a_backup_outside_both_admin_trees_is_never_trusted() {
        assert!(!is_trusted(&win::join(&removal_backup::default_root(), "2026-10-18 101500 Contoso")));
        assert!(!is_trusted(&win::join(&removal_backup::legacy_default_root(), "2026-09-24 171500 Contoso")));
    }
}
