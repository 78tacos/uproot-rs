//! Finds the profiles on this machine and gives the scanner access to their registry hives.
//!
//! A signed-in account's hive is already loaded under HKEY_USERS. Anyone else's lives in their
//! NTUSER.DAT and has to be loaded to be read, which needs administrator rights and the backup and
//! restore privileges. A loaded hive is unloaded again as soon as the work is done: a user who
//! signs in while their hive is held by another process gets a temporary profile.

use std::path::Path;
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, GetLastError, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Registry::{HKEY_USERS, RegLoadKeyW, RegUnLoadKeyW};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Favorites, FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Videos,
    KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath,
};
use windows::core::{GUID, PCWSTR};

use crate::elevation;
use crate::path_rules;
use crate::reg_value;
use crate::registry_location::{Hive, RegistryLocation};
use crate::text::{eq_ic, fold, starts_with_ic};
use crate::win;

const PROFILE_LIST_PATH: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// The prefix for hives this app loads, so they are recognisable in HKEY_USERS.
pub const MOUNT_PREFIX: &str = "Uproot_";

/// The prefix WGUpdater used. A removal it made from a loaded hive names keys under it, so
/// restoring one loads the hive under that name again.
pub const LEGACY_MOUNT_PREFIX: &str = "WGU_";

/// An account's profile on this machine: its folder, and where its registry hive can be reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserProfile {
    pub sid: String,
    pub profile_path: String,
    pub account_name: String,
    /// The person signed in at the keyboard, which is not always the account this process runs as.
    pub is_current: bool,
    /// The hive, as a root to build registry locations on: HKCU for this process's own account,
    /// HKU\<sid> for a signed-in account, and HKU\<mount> once loaded from NTUSER.DAT. None when
    /// the hive is not loaded.
    pub hive: Option<RegistryLocation>,
    /// Where the account's per-user classes are, when loaded.
    pub classes_hive: Option<RegistryLocation>,
}

impl UserProfile {
    pub fn roaming_app_data(&self) -> String {
        win::join_all(&[&self.profile_path, "AppData", "Roaming"])
    }

    pub fn local_app_data(&self) -> String {
        win::join_all(&[&self.profile_path, "AppData", "Local"])
    }

    pub fn local_low_app_data(&self) -> String {
        win::join_all(&[&self.profile_path, "AppData", "LocalLow"])
    }

    pub fn start_menu_programs(&self) -> String {
        win::join_all(&[&self.roaming_app_data(), "Microsoft", "Windows", "Start Menu", "Programs"])
    }
}

impl std::fmt::Display for UserProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.account_name)
    }
}

/// True for "Uproot_<sid>" or WGUpdater's "WGU_<sid>": a hive loaded by name, not a signed-in one.
pub fn is_mount_name(name: &str) -> bool {
    starts_with_ic(name, MOUNT_PREFIX) || starts_with_ic(name, LEGACY_MOUNT_PREFIX)
}

fn sid_of_mount(name: &str) -> &str {
    if starts_with_ic(name, MOUNT_PREFIX) { &name[MOUNT_PREFIX.len()..] } else { &name[LEGACY_MOUNT_PREFIX.len()..] }
}

/// Real people's profiles: local accounts (S-1-5-21-…) and Microsoft Entra ones (S-1-12-1-…).
/// Service accounts and the default profile are left out.
pub fn list() -> Vec<UserProfile> {
    let current = elevation::interactive_user_sid().or_else(elevation::current_user_sid);
    let process_sid = elevation::current_user_sid();
    let mut profiles = Vec::new();

    let Some(list) = RegistryLocation::machine(PROFILE_LIST_PATH).open() else { return profiles };

    for sid in reg_value::subkey_names(&list) {
        if !starts_with_ic(&sid, "S-1-5-21-") && !starts_with_ic(&sid, "S-1-12-1-") {
            continue;
        }

        // A ".bak" key is a profile Windows could not load and set aside.
        if crate::text::ends_with_ic(&sid, ".bak") {
            continue;
        }

        let Some(path) =
            list.open_subkey(&sid).ok().and_then(|entry| reg_value::get_string(&entry, "ProfileImagePath"))
        else {
            continue;
        };

        let Some(path) = path_rules::normalize(&path) else { continue };
        if !Path::new(&path).is_dir() {
            continue;
        }

        let is_process_user = process_sid.as_deref().is_some_and(|p| eq_ic(&sid, p));
        let classes = format!("{sid}_Classes");

        profiles.push(UserProfile {
            account_name: account_name(&sid).unwrap_or_else(|| win::file_name(&path).to_string()),
            is_current: current.as_deref().is_some_and(|c| eq_ic(&sid, c)),
            hive: if is_process_user {
                Some(RegistryLocation::current_user(""))
            } else if is_loaded(&sid) {
                Some(RegistryLocation::users(&sid))
            } else {
                None
            },
            classes_hive: is_loaded(&classes).then(|| RegistryLocation::users(&classes)),
            profile_path: path,
            sid,
        });
    }

    profiles.sort_by(|a, b| {
        b.is_current.cmp(&a.is_current).then_with(|| fold(&a.account_name).cmp(&fold(&b.account_name)))
    });
    profiles
}

/// The profile of the person at the keyboard.
pub fn current() -> Option<UserProfile> {
    list().into_iter().find(|p| p.is_current)
}

/// The account's own folders wherever they have been moved to — Documents, Desktop, Pictures and
/// the rest of its User Shell Folders, often redirected into OneDrive — and its OneDrive folders
/// themselves. Read from the account's hive when it is loaded; for the account this process runs
/// as, from Windows directly as well.
pub fn known_folders(profile: &UserProfile) -> Vec<String> {
    let mut folders: Vec<String> = Vec::new();

    let mut add = |path: Option<String>| {
        if let Some(normalized) = path.as_deref().and_then(path_rules::normalize)
            && !folders.iter().any(|f| eq_ic(f, &normalized))
        {
            folders.push(normalized);
        }
    };

    let expand = |raw: &str| win::expand_env(&replace_ic(raw, "%USERPROFILE%", &profile.profile_path));

    if let Some(hive) = &profile.hive {
        if let Some(shell) = hive.child(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders").open()
        {
            for name in reg_value::value_names(&shell) {
                if let Some(raw) = reg_value::get_raw_string(&shell, &name) {
                    add(Some(expand(&raw)));
                }
            }
        }

        let accounts = hive.child(r"Software\Microsoft\OneDrive\Accounts");
        if let Some(accounts_key) = accounts.open() {
            for account in reg_value::subkey_names(&accounts_key) {
                if let Some(key) = accounts.child(&account).open() {
                    add(reg_value::get_string(&key, "UserFolder"));
                }
            }
        }
    }

    if profile.hive.as_ref().is_some_and(|h| h.hive == Hive::CurrentUser) {
        for id in [
            FOLDERID_Documents,
            FOLDERID_Desktop,
            FOLDERID_Pictures,
            FOLDERID_Music,
            FOLDERID_Videos,
            FOLDERID_Favorites,
        ] {
            add(known_folder(&id));
        }

        for variable in ["OneDrive", "OneDriveCommercial", "OneDriveConsumer"] {
            add(win::env(variable));
        }
    }

    folders
}

fn known_folder(id: &GUID) -> Option<String> {
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None).ok()?;
        let text = path.to_string().ok();
        windows::Win32::System::Com::CoTaskMemFree(Some(path.0 as _));
        text.filter(|t| !t.is_empty())
    }
}

/// Replaces every occurrence of `from` in `text`, ignoring case.
pub(crate) fn replace_ic(text: &str, from: &str, to: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = crate::text::find_ic(rest, from, 0) {
        out.push_str(&rest[..index]);
        out.push_str(to);
        let len: usize = rest[index..].chars().take(from.chars().count()).map(char::len_utf8).sum();
        rest = &rest[index + len..];
    }
    out.push_str(rest);
    out
}

fn is_loaded(hive_name: &str) -> bool {
    Hive::Users.predef().open_subkey(hive_name).is_ok()
}

fn account_name(sid: &str) -> Option<String> {
    let name = elevation::account_name_for_sid(sid)?;
    Some(match name.find('\\') {
        Some(slash) => name[slash + 1..].to_string(),
        None => name,
    })
}

// ---- Loading hives ------------------------------------------------------------------------

fn enable_hive_privileges(enable: impl Fn(&str) -> bool) -> bool {
    enable("SeBackupPrivilege") && enable("SeRestorePrivilege")
}

/// Hives loaded for a piece of work, unloaded again when this is dropped.
#[derive(Default)]
pub struct HiveMounts {
    loaded: Vec<String>,
    pub profiles: Vec<UserProfile>,
}

impl HiveMounts {
    pub fn loaded(&self) -> &[String] {
        &self.loaded
    }

    /// Takes responsibility for unloading a hive something else left mounted.
    fn adopt(&mut self, mount_name: &str) {
        self.adopt_with(mount_name, elevation::is_current_process_elevated, enable_privilege);
    }

    fn adopt_with(
        &mut self,
        mount_name: &str,
        is_elevated: impl FnOnce() -> bool,
        enable: impl Fn(&str) -> bool,
    ) {
        if !is_elevated() || self.loaded.iter().any(|l| eq_ic(l, mount_name)) {
            return;
        }
        // RegUnLoadKeyW requires both privileges in the process token even when another run
        // loaded the hive originally.
        if !enable_hive_privileges(enable) {
            return;
        }
        self.loaded.push(mount_name.to_string());
    }

    fn try_load(&mut self, mount_name: &str, hive_file: &str) -> bool {
        if !enable_hive_privileges(enable_privilege) {
            return false;
        }

        let name = win::wide(mount_name);
        let file = win::wide(hive_file);
        let result = unsafe { RegLoadKeyW(HKEY_USERS, PCWSTR(name.as_ptr()), PCWSTR(file.as_ptr())) };
        if result != ERROR_SUCCESS {
            return false;
        }

        self.loaded.push(mount_name.to_string());
        true
    }

    /// Re-asserts privileges and attempts to unload all tracked hives, keeping any that remain
    /// loaded so a later call can retry.
    fn unload_all_with(
        &mut self,
        enable: impl Fn(&str) -> bool,
        unload_key: impl Fn(&str) -> bool,
        still_loaded: impl Fn(&str) -> bool,
        retry_delay: impl Fn(),
    ) {
        if self.loaded.is_empty() {
            return;
        }

        // Re-assert both privileges before unloading in case any adopted or previously loaded
        // hive needs them enabled in the current process token. Even if re-asserting fails,
        // attempt once in case the token already holds the privileges, and keep any hive that
        // stays loaded so a later unload attempt can retry.
        let privileges_enabled = enable_hive_privileges(enable);
        let max_attempts = if privileges_enabled { 5 } else { 1 };

        let mut i = self.loaded.len();
        while i > 0 {
            i -= 1;
            let mount_name = self.loaded[i].clone();
            let mut unloaded = !still_loaded(&mount_name);

            for attempt in 0..max_attempts {
                if unloaded {
                    break;
                }
                if unload_key(&mount_name) || !still_loaded(&mount_name) {
                    unloaded = true;
                    break;
                }
                if attempt + 1 < max_attempts {
                    retry_delay();
                }
                unloaded = !still_loaded(&mount_name);
            }

            if unloaded {
                self.loaded.remove(i);
            }
        }
    }
}

impl Drop for HiveMounts {
    fn drop(&mut self) {
        self.unload_all_with(
            enable_privilege,
            |mount_name| {
                let name = win::wide(mount_name);
                unsafe { RegUnLoadKeyW(HKEY_USERS, PCWSTR(name.as_ptr())) == ERROR_SUCCESS }
            },
            is_loaded,
            || thread::sleep(Duration::from_millis(200)),
        );
    }
}

/// Loads the hives of profiles that are not signed in, for as long as the returned value is
/// alive. Profiles that cannot be loaded are returned unchanged, still without a hive.
pub fn mount_missing(profiles: impl IntoIterator<Item = UserProfile>) -> HiveMounts {
    let mut mounts = HiveMounts::default();

    for profile in profiles {
        if profile.hive.is_some() {
            mounts.profiles.push(profile);
            continue;
        }

        let mount_name = format!("{MOUNT_PREFIX}{}", profile.sid);

        // Left behind by a run that crashed before it could unload: reuse it, and take ownership
        // so it is unloaded this time — while it stays mounted, that person gets a temporary
        // profile when they sign in.
        if is_loaded(&mount_name) {
            mounts.adopt(&mount_name);
            mounts.profiles.push(UserProfile { hive: Some(RegistryLocation::users(&mount_name)), ..profile });
            continue;
        }

        let hive_file = win::join(&profile.profile_path, "NTUSER.DAT");

        if elevation::is_current_process_elevated()
            && Path::new(&hive_file).is_file()
            && mounts.try_load(&mount_name, &hive_file)
        {
            mounts.profiles.push(UserProfile { hive: Some(RegistryLocation::users(&mount_name)), ..profile });
        } else {
            mounts.profiles.push(profile);
        }
    }

    mounts
}

/// Loads the named hives again, for removing items a scan found in them.
pub fn mount_by_name<'a>(mount_names: impl IntoIterator<Item = &'a str>) -> HiveMounts {
    let mut mounts = HiveMounts::default();
    let profiles = list();
    let mut seen: Vec<String> = Vec::new();

    for mount_name in mount_names {
        if seen.iter().any(|s| eq_ic(s, mount_name)) {
            continue;
        }
        seen.push(mount_name.to_string());

        if !is_mount_name(mount_name) {
            continue;
        }

        // Only this app (and WGUpdater before it) uses the prefix, so one already mounted is ours
        // to unload afterwards.
        if is_loaded(mount_name) {
            mounts.adopt(mount_name);
            continue;
        }

        let sid = sid_of_mount(mount_name);
        let Some(profile) = profiles.iter().find(|p| eq_ic(&p.sid, sid)) else { continue };

        let hive_file = win::join(&profile.profile_path, "NTUSER.DAT");
        if Path::new(&hive_file).is_file() {
            mounts.try_load(mount_name, &hive_file);
        }
    }

    mounts
}

pub(crate) fn enable_privilege(name: &str) -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
            return false;
        }

        let mut luid = LUID::default();
        let privilege = win::wide(name);
        let ok = LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(privilege.as_ptr()), &mut luid).is_ok() && {
            let state = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            // AdjustTokenPrivileges "succeeds" without granting anything the token lacks.
            AdjustTokenPrivileges(token, false, Some(&state), 0, None, None).is_ok() && GetLastError() == ERROR_SUCCESS
        };

        let _ = CloseHandle(token);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_names_are_recognised_with_either_prefix() {
        for (name, mounted) in [
            ("Uproot_S-1-5-21-1-2-3-1001", true),
            ("WGU_S-1-5-21-1-2-3-1001", true),
            ("S-1-5-21-1-2-3-1001", false),
            ("S-1-5-21-1-2-3-1001_Classes", false),
        ] {
            assert_eq!(is_mount_name(name), mounted, "{name}");
        }
        assert_eq!(sid_of_mount("uproot_S-1-5-21-9"), "S-1-5-21-9");
        assert_eq!(sid_of_mount("WGU_S-1-5-21-9"), "S-1-5-21-9");
    }

    #[test]
    fn this_account_is_listed_with_its_own_hive() {
        let profiles = list();
        let me = elevation::current_user_sid().unwrap();
        let mine = profiles.iter().find(|p| eq_ic(&p.sid, &me)).expect("the current account has a profile");
        assert_eq!(mine.hive, Some(RegistryLocation::current_user("")));
        assert!(Path::new(&mine.profile_path).is_dir());
    }

    #[test]
    fn known_folders_include_documents() {
        let me = elevation::current_user_sid().unwrap();
        let mine = list().into_iter().find(|p| eq_ic(&p.sid, &me)).unwrap();
        let folders = known_folders(&mine);
        let documents = known_folder(&FOLDERID_Documents).unwrap();
        assert!(folders.iter().any(|f| path_rules::same_path(f, &documents)));
    }

    #[test]
    fn user_profile_replacement_ignores_case() {
        assert_eq!(replace_ic(r"%userprofile%\Docs", "%USERPROFILE%", r"C:\Users\x"), r"C:\Users\x\Docs");
    }

    #[test]
    fn adopt_requires_backup_and_restore_privileges() {
        let mut mounts = HiveMounts::default();
        mounts.adopt_with("Uproot_S-1-5-21-1-2-3-1001", || true, |name| name == "SeBackupPrivilege");
        assert!(mounts.loaded().is_empty());

        mounts.adopt_with("Uproot_S-1-5-21-1-2-3-1001", || true, |_| true);
        assert_eq!(mounts.loaded(), &["Uproot_S-1-5-21-1-2-3-1001".to_string()]);
        mounts.loaded.clear();
    }

    #[test]
    fn unload_all_retries_once_without_privileges_and_retains_loaded_hives() {
        let mut mounts = HiveMounts { loaded: vec!["Uproot_S-1-5-21-1-2-3-1001".into()], profiles: Vec::new() };
        let attempts = std::cell::Cell::new(0);

        mounts.unload_all_with(
            |_| false,
            |_| {
                attempts.set(attempts.get() + 1);
                false
            },
            |_| true,
            || {},
        );
        assert_eq!(attempts.get(), 1);
        assert_eq!(mounts.loaded(), &["Uproot_S-1-5-21-1-2-3-1001".to_string()]);

        mounts.unload_all_with(|_| true, |_| true, |_| false, || {});
        assert!(mounts.loaded().is_empty());
    }
}
