//! Where the leftover scanner looks. [`LeftoverScanContext::for_this_machine`] builds the real
//! thing; tests build one pointing at temporary folders and a throwaway registry key, so running
//! them cannot touch anything real.

use std::sync::Arc;

use crate::elevation;
use crate::firewall::{Firewall, WindowsFirewall};
use crate::leftover_safety::{self, MACHINE_TRACE_KEYS, USER_TRACE_KEYS};
use crate::path_rules;
use crate::reg_value;
use crate::registry_location::{Hive, RegistryLocation};
use crate::shared_dlls::SharedDllCounts;
use crate::text::{eq_ic, strip_prefix_ic};
use crate::user_profiles::{self, HiveMounts, UserProfile};
use crate::win;

/// One profile's places to search: its folders, shortcuts and registry.
#[derive(Clone, Debug, Default)]
pub struct ProfileScope {
    /// Account name shown against per-user items. None for machine-wide locations.
    pub owner: Option<String>,
    /// The profile folder itself, for attributing files found by other means. None for
    /// machine-wide locations.
    pub profile_root: Option<String>,
    /// Folders programs keep their own things in: AppData\Roaming, Local, LocalLow, Local\Programs.
    pub data_folders: Vec<String>,
    /// Start menu Programs folders, searched for shortcuts and for folders named after the program.
    pub start_menu_folders: Vec<String>,
    /// Desktop and Quick Launch folders, searched for shortcuts only (never for folders by name).
    pub shortcut_folders: Vec<String>,
    /// Temp folders, searched only in Expert mode.
    pub temp_folders: Vec<String>,
    /// Documents, searched only in Expert mode and never pre-selected: it holds people's own files.
    pub document_folders: Vec<String>,
    /// Software roots: HKCU\Software, and its WOW6432Node where present.
    pub software_keys: Vec<RegistryLocation>,
    /// Run and RunOnce keys.
    pub run_keys: Vec<RegistryLocation>,
    /// Software\Classes roots, for COM and file-type registrations.
    pub classes_keys: Vec<RegistryLocation>,
    /// The Environment key whose PATH is checked for entries pointing into the program.
    pub environment_key: Option<RegistryLocation>,
    /// Keys where Windows keeps one value per program, named by its path: the names Explorer
    /// caches, compatibility settings and records, Windows Installer's folder list.
    pub trace_keys: Vec<RegistryLocation>,
}

#[derive(Clone, Default)]
pub struct LeftoverScanContext {
    /// Machine-wide locations, expressed as a profile with no owner.
    pub machine: ProfileScope,
    pub profiles: Vec<ProfileScope>,
    /// App Paths keys, where programs register their executables by name.
    pub app_paths_keys: Vec<RegistryLocation>,
    /// HKLM\SYSTEM\CurrentControlSet\Services. None to skip services.
    pub services_key: Option<RegistryLocation>,
    /// HKLM\SYSTEM\CurrentControlSet\Services\EventLog. None to skip event log sources.
    pub event_log_key: Option<RegistryLocation>,
    /// SharedDLLs keys, where Windows counts the programs using each shared file.
    pub shared_dlls_keys: Vec<RegistryLocation>,
    /// Optional pre-loaded SharedDLLs reference counts for tests; None reads from the registry.
    pub(crate) shared_dll_counts: Option<SharedDllCounts>,
    /// The firewall to check for rules. None to skip it.
    pub firewall: Option<Arc<dyn Firewall>>,
    pub include_scheduled_tasks: bool,
    /// Profile folders, for the safety policy's list of standard folders.
    pub profile_roots: Vec<String>,
}

impl LeftoverScanContext {
    /// The machine-wide scope first, then each profile's.
    pub fn all_scopes(&self) -> impl Iterator<Item = &ProfileScope> {
        std::iter::once(&self.machine).chain(self.profiles.iter())
    }

    /// The real machine. With `include_all_profiles`, other accounts' hives are loaded for as long
    /// as the returned mounts are alive, so drop them promptly. `owner_sid` names the profile a
    /// per-user program belongs to when that is not the signed-in person's: its leftovers are
    /// there, and the signed-in person's profile, with their own copy of it perhaps, is left alone.
    pub fn for_this_machine(include_all_profiles: bool, owner_sid: Option<&str>) -> (LeftoverScanContext, HiveMounts) {
        use win::Folder;
        let folder = win::folder;

        let program_files = win::env("ProgramW6432").unwrap_or_else(|| folder(Folder::ProgramFiles));
        let program_files_x86 = folder(Folder::ProgramFilesX86);
        let program_data = folder(Folder::CommonApplicationData);

        let machine = ProfileScope {
            data_folders: vec![
                program_files.clone(),
                program_files_x86.clone(),
                win::join(&program_files, "Common Files"),
                win::join(&program_files_x86, "Common Files"),
                program_data,
            ],
            start_menu_folders: vec![folder(Folder::CommonPrograms)],
            shortcut_folders: vec![folder(Folder::CommonDesktop)],
            temp_folders: vec![win::join(&win::windows_directory(), "Temp")],
            software_keys: vec![
                RegistryLocation::machine("SOFTWARE"),
                RegistryLocation::machine(r"SOFTWARE\WOW6432Node"),
            ],
            run_keys: vec![
                RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
                RegistryLocation::machine(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
                RegistryLocation::machine(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
            ],
            classes_keys: vec![
                RegistryLocation::machine(r"SOFTWARE\Classes"),
                RegistryLocation::machine(r"SOFTWARE\Classes\WOW6432Node"),
            ],
            environment_key: Some(leftover_safety::machine_environment_key()),
            trace_keys: MACHINE_TRACE_KEYS.iter().map(|k| RegistryLocation::machine(k)).collect(),
            ..Default::default()
        };

        let all = user_profiles::list();
        let chosen = choose_profiles(&all, include_all_profiles && elevation::is_current_process_elevated(), owner_sid);
        let mounts = user_profiles::mount_missing(chosen);

        let profiles = mounts.profiles.iter().map(for_profile).collect();

        let mut app_paths_keys = vec![
            RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
            RegistryLocation::machine(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths"),
        ];
        app_paths_keys.extend(
            mounts
                .profiles
                .iter()
                .filter_map(|p| p.hive.as_ref())
                .map(|h| h.child(r"Software\Microsoft\Windows\CurrentVersion\App Paths")),
        );

        let context = LeftoverScanContext {
            machine,
            profiles,
            app_paths_keys,
            services_key: Some(RegistryLocation::machine(r"SYSTEM\CurrentControlSet\Services")),
            event_log_key: Some(RegistryLocation::machine(r"SYSTEM\CurrentControlSet\Services\EventLog")),
            shared_dlls_keys: vec![
                RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs"),
                RegistryLocation::machine(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs"),
            ],
            shared_dll_counts: None,
            firewall: Some(Arc::new(WindowsFirewall)),
            include_scheduled_tasks: true,
            profile_roots: all.iter().map(|p| p.profile_path.clone()).collect(),
        };

        (context, mounts)
    }
}

/// Which profiles to search: all of them when asked; else the owner's, for a per-user program of
/// another account; else the signed-in person's. The first is the one the program's own entry is
/// attributed to.
pub fn choose_profiles(all: &[UserProfile], every_profile: bool, owner_sid: Option<&str>) -> Vec<UserProfile> {
    let owner = owner_sid.and_then(|sid| all.iter().find(|p| eq_ic(&p.sid, sid)));

    if every_profile {
        return match owner {
            None => all.to_vec(),
            Some(owner) => {
                let mut ordered = vec![owner.clone()];
                ordered.extend(all.iter().filter(|p| *p != owner).cloned());
                ordered
            }
        };
    }

    match owner {
        Some(owner) => vec![owner.clone()],
        None => all.iter().filter(|p| p.is_current).cloned().collect(),
    }
}

fn for_profile(profile: &UserProfile) -> ProfileScope {
    let software = profile.hive.as_ref().map(|h| h.child("Software"));

    // HKCU\Software\Classes already is the per-user classes hive for this process's own account;
    // anyone else's is reached through HKU\<sid>_Classes when it is loaded.
    let classes = software.as_ref().map(|software| {
        let is_hkcu = profile.hive.as_ref().is_some_and(|h| h.hive == Hive::CurrentUser);
        match (&profile.classes_hive, is_hkcu) {
            (Some(classes_hive), false) => classes_hive.clone(),
            _ => software.child("Classes"),
        }
    });

    // The trace keys are listed as HKCU paths; the MuiCache one lives in the classes hive.
    let mut traces = Vec::new();
    for path in USER_TRACE_KEYS {
        if let Some(rest) = strip_prefix_ic(path, r"Software\Classes\") {
            if let Some(classes) = &classes {
                traces.push(classes.child(rest));
            }
        } else if let Some(hive) = &profile.hive {
            traces.push(hive.child(path));
        }
    }

    ProfileScope {
        owner: Some(profile.account_name.clone()),
        profile_root: Some(profile.profile_path.clone()),
        data_folders: vec![
            profile.roaming_app_data(),
            profile.local_app_data(),
            profile.local_low_app_data(),
            win::join(&profile.local_app_data(), "Programs"),
        ],
        start_menu_folders: vec![profile.start_menu_programs()],
        shortcut_folders: vec![
            shell_folder(profile, "Desktop").unwrap_or_else(|| win::join(&profile.profile_path, "Desktop")),
            win::join_all(&[&profile.roaming_app_data(), "Microsoft", "Internet Explorer", "Quick Launch"]),
        ],
        temp_folders: vec![win::join(&profile.local_app_data(), "Temp")],
        document_folders: vec![
            shell_folder(profile, "Personal").unwrap_or_else(|| win::join(&profile.profile_path, "Documents")),
        ],
        software_keys: software.iter().flat_map(|s| [s.clone(), s.child("WOW6432Node")]).collect(),
        run_keys: software
            .iter()
            .flat_map(|s| {
                [s.child(r"Microsoft\Windows\CurrentVersion\Run"), s.child(r"Microsoft\Windows\CurrentVersion\RunOnce")]
            })
            .collect(),
        classes_keys: classes.into_iter().collect(),
        environment_key: profile.hive.as_ref().map(|h| h.child("Environment")),
        trace_keys: traces,
    }
}

/// A known folder as the account has it set, which may be redirected to OneDrive. Read from the
/// account's own hive, because this process may be running as someone else.
fn shell_folder(profile: &UserProfile, name: &str) -> Option<String> {
    let key = profile
        .hive
        .as_ref()?
        .child(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
        .open()?;
    let raw = reg_value::get_raw_string(&key, name)?;
    let expanded = user_profiles::replace_ic(&raw, "%USERPROFILE%", &profile.profile_path);
    path_rules::normalize(&expanded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(sid: &str, name: &str, current: bool) -> UserProfile {
        UserProfile {
            sid: sid.into(),
            profile_path: format!(r"C:\Users\{name}"),
            account_name: name.into(),
            is_current: current,
            hive: None,
            classes_hive: None,
        }
    }

    fn profiles() -> Vec<UserProfile> {
        vec![
            profile("S-1-5-21-1-2-3-1001", "joseph.ogle", true),
            profile("S-1-5-21-1-2-3-500", "LFND_Admin", false),
            profile("S-1-5-21-1-2-3-1002", "someone.else", false),
        ]
    }

    fn names(chosen: &[UserProfile]) -> Vec<&str> {
        chosen.iter().map(|p| p.account_name.as_str()).collect()
    }

    #[test]
    fn another_accounts_program_is_searched_for_in_that_profile_alone() {
        let chosen = choose_profiles(&profiles(), false, Some("S-1-5-21-1-2-3-500"));
        // Not the signed-in person's: they may have a copy of their own, whose data is not a leftover.
        assert_eq!(names(&chosen), vec!["LFND_Admin"]);
    }

    #[test]
    fn every_profile_still_puts_the_owner_first() {
        let chosen = choose_profiles(&profiles(), true, Some("S-1-5-21-1-2-3-500"));
        assert_eq!(chosen.len(), 3);
        assert_eq!(chosen[0].account_name, "LFND_Admin");
    }

    #[test]
    fn without_an_owner_it_is_the_signed_in_person() {
        assert_eq!(names(&choose_profiles(&profiles(), false, None)), vec!["joseph.ogle"]);
        assert_eq!(names(&choose_profiles(&profiles(), false, Some("S-1-5-21-9-9-9-9"))), vec!["joseph.ogle"]);
    }

    #[test]
    fn the_real_machine_has_a_scope_for_this_account() {
        let (context, _mounts) = LeftoverScanContext::for_this_machine(false, None);
        assert!(!context.profiles.is_empty());
        assert!(context.profiles[0].software_keys.iter().any(|k| k.hive == Hive::CurrentUser));
        assert!(context.all_scopes().count() >= 2);
    }
}
