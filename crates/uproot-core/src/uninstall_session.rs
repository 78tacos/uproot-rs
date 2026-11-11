//! One program's uninstall, from analysis to clean-up. The window and the command line both drive
//! this, so they behave the same.
//!
//! The order matters. Everything about the program is captured by [`UninstallSession::prepare`]
//! before its uninstaller runs, because afterwards the entry, the Windows Installer record and the
//! executables are gone. What other programs claim is worked out at scan time instead, after the
//! uninstaller, because only then is it certain which of them are still installed.

use std::collections::HashSet;
use std::path::Path;

use crate::cancel::{Cancel, Cancelled};
use crate::installed_program::{InstalledProgram, ProgramScope};
use crate::leftover_item::{LeftoverItem, LeftoverScanOptions, LeftoverScanResult};
use crate::leftover_remover::{LeftoverRemover, RemovalOptions, RemovalReport};
use crate::leftover_safety::{LeftoverSafety, is_shared_executable_location};
use crate::leftover_scan_context::LeftoverScanContext;
use crate::leftover_scanner::LeftoverScanner;
use crate::msi;
use crate::path_rules;
use crate::program_inventory::{self, InventoryRoot};
use crate::registry_location::{Hive, RegistryLocation};
use crate::removal_backup::ManifestItem;
use crate::removal_restorer::{RemovalRecord, RemovalRestorer, RestoreReport};
use crate::store_apps;
use crate::text::starts_with_ic;
use crate::uninstall_target::UninstallTarget;
use crate::uninstaller_analyzer::{self, UninstallerProfile};
use crate::uninstaller_runner::{self, UninstallerRunResult};
use crate::user_profiles::{self, HiveMounts, UserProfile};
use crate::win;

pub struct UninstallSession {
    pub analysis: UninstallerProfile,
    pub target: UninstallTarget,
    pub run_result: Option<UninstallerRunResult>,
}

impl UninstallSession {
    /// Analyses the program and captures everything the scan will need. Can take a few seconds.
    pub fn prepare(program: &InstalledProgram, cancel: &Cancel) -> Result<UninstallSession, Cancelled> {
        Ok(Self::from_analysis(uninstaller_analyzer::analyze(program, cancel)?))
    }

    pub fn from_analysis(analysis: UninstallerProfile) -> UninstallSession {
        let target = UninstallTarget::from_analysis(analysis.clone());
        UninstallSession { analysis, target, run_result: None }
    }

    pub fn program(&self) -> &InstalledProgram {
        &self.analysis.program
    }

    /// Runs the program's own uninstaller, interactively or unattended.
    pub fn run_uninstaller(
        &mut self,
        quiet: bool,
        progress: Option<&dyn Fn(&str)>,
        stop_waiting: &Cancel,
    ) -> UninstallerRunResult {
        let analysis = &self.analysis;
        let command = if quiet {
            analysis.quiet_command.as_ref().or(analysis.interactive_command.as_ref())
        } else {
            analysis.interactive_command.as_ref()
        };

        let result = match command {
            None => UninstallerRunResult {
                message: "There is no uninstaller to run. Scan for leftovers instead.".into(),
                ..Default::default()
            },
            Some(_) if analysis.uninstaller_missing => UninstallerRunResult {
                message: "There is no uninstaller to run. Scan for leftovers instead.".into(),
                ..Default::default()
            },
            Some(_) if analysis.program.is_store_app() => {
                store_apps::uninstall(&analysis.program, progress, stop_waiting)
            }
            Some(command) => {
                if let Some(progress) = progress {
                    progress(&format!("Starting {}…", win::file_name(&command.file_name)));
                }
                uninstaller_runner::run(command, progress, stop_waiting)
            }
        };

        self.run_result = Some(result.clone());
        result
    }

    /// Whether the program still looks installed: its entry is still there, or Windows Installer
    /// still has the product. A packaged app's repository key goes when Windows removes it.
    pub fn is_still_installed(&self) -> bool {
        let program = self.program();
        if program.is_store_app() {
            return program.key.exists();
        }
        if let Some(product_code) = program.product_code()
            && msi::is_product_installed(&product_code)
        {
            return true;
        }
        program_inventory::read(&program.key, program.scope, program.is_32bit).is_some()
    }

    /// Scans the real machine for leftovers.
    pub fn scan(
        &self,
        options: &LeftoverScanOptions,
        progress: Option<&dyn Fn(&str)>,
        cancel: &Cancel,
    ) -> Result<LeftoverScanResult, Cancelled> {
        if let Some(progress) = progress {
            progress("Preparing the scan");
        }

        let program = self.program();
        let owner_sid = if program.scope == ProgramScope::User { program.owner_sid.as_deref() } else { None };
        let (context, mounts) = LeftoverScanContext::for_this_machine(options.include_all_profiles, owner_sid);

        let safety = create_safety(std::slice::from_ref(&program.key), &context.profile_roots, &mounts.profiles);
        let result = LeftoverScanner::new(&context, &safety).scan(&self.target, options, progress, cancel);

        // The hives stay loaded until the scan has finished with them.
        drop(context);
        drop(mounts);
        result
    }

    /// Removes the chosen leftovers, re-checking each against the safety policy first.
    pub fn remove(
        &self,
        items: &[LeftoverItem],
        options: &RemovalOptions,
        progress: Option<&dyn Fn(&str)>,
        cancel: &Cancel,
    ) -> Result<RemovalReport, Cancelled> {
        remove_together(&[self], items, options, progress, cancel)
    }
}

/// Removes the leftovers of several programs uninstalled together, in one pass: none of them
/// claims anything against the others, and a folder they shared goes once all of their things in
/// it have gone.
pub fn remove_together(
    sessions: &[&UninstallSession],
    items: &[LeftoverItem],
    options: &RemovalOptions,
    progress: Option<&dyn Fn(&str)>,
    cancel: &Cancel,
) -> Result<RemovalReport, Cancelled> {
    let profiles = user_profiles::list();

    // Removing from another account's profile needs that account's programs known too, which means
    // its hive loaded for the duration — but only then.
    let mine = profiles.iter().find(|p| p.is_current).map(|p| p.sid.clone()).unwrap_or_else(|| "\0".into());
    let touches_others = items.iter().any(|item| {
        profiles.iter().filter(|p| !p.is_current).any(|p| path_rules::is_within(&item.path, &p.profile_path))
            || item.registry_key.as_ref().is_some_and(|key| {
                key.hive == Hive::Users
                    && !starts_with_ic(&key.sub_key, &format!(r"{mine}\"))
                    && !starts_with_ic(&key.sub_key, &format!("{mine}_Classes"))
            })
    });

    let profile_roots: Vec<String> = profiles.iter().map(|p| p.profile_path.clone()).collect();
    let mounts = if touches_others { user_profiles::mount_missing(profiles.clone()) } else { HiveMounts::default() };
    let with_hives: &[UserProfile] = if touches_others { &mounts.profiles } else { &profiles };

    // Of several programs, one whose uninstaller was cancelled or failed is still installed and
    // still claims its things against the others'. A single program is always the one being
    // removed — still installed means a forced removal, chosen as such.
    let removing: Vec<RegistryLocation> = if sessions.len() == 1 {
        vec![sessions[0].program().key.clone()]
    } else {
        sessions.iter().filter(|s| !s.is_still_installed()).map(|s| s.program().key.clone()).collect()
    };

    let safety = create_safety(&removing, &profile_roots, with_hives);
    let remover = LeftoverRemover::new(&safety);

    let name = if sessions.len() == 1 {
        sessions[0].program().display_name.clone()
    } else {
        format!("{} programs", sessions.len())
    };
    let options = RemovalOptions { program_name: Some(name), ..options.clone() };
    let report = remover.remove(items, &options, progress, cancel);

    drop(mounts);
    report
}

/// The safety policy as of now: every other registered program, including the hidden ones and
/// those installed just for another account whose profile is loaded, claims its folders and names.
/// The programs being removed are excluded by their keys, so a second entry for the same product —
/// a program installed for two accounts has one per hive — still counts as someone else.
fn create_safety(
    removing: &[RegistryLocation],
    profile_roots: &[String],
    profiles_with_hives: &[UserProfile],
) -> LeftoverSafety {
    let excluded: HashSet<&RegistryLocation> = removing.iter().collect();

    let mut roots = program_inventory::default_roots();
    roots.extend(profiles_with_hives.iter().filter_map(|p| {
        let hive = p.hive.as_ref().filter(|h| h.hive != Hive::CurrentUser)?;
        Some(InventoryRoot {
            root: hive.child(program_inventory::UNINSTALL_PATH),
            scope: ProgramScope::User,
            is_32bit: false,
        })
    }));

    let mut seen = HashSet::new();
    let others: Vec<InstalledProgram> = program_inventory::read_all_from(&roots)
        .into_iter()
        .filter(|p| seen.insert(p.key.clone()))
        .filter(|p| !excluded.contains(&p.key))
        .collect();

    let known: Vec<String> = profiles_with_hives.iter().flat_map(user_profiles::known_folders).collect();
    LeftoverSafety::for_this_machine(&others, profile_roots, &known)
}

/// Why a folder someone names as a removed program's install folder cannot be treated as one, or
/// None when it can. It is offered for removal and everything pointing into it is taken as the
/// program's, so it has to be a folder the safety policy would let go at all: not a standard folder
/// or anything holding one, not a known folder wherever it has been moved, not part of Windows, and
/// not another installed program's.
pub fn check_install_folder(folder: Option<&str>) -> Option<String> {
    let Some(normalized) = path_rules::normalize_opt(folder).filter(|f| Path::new(f).is_dir()) else {
        return Some("That folder does not exist.".into());
    };

    if uninstaller_analyzer::is_too_broad(&normalized) || is_shared_executable_location(&format!(r"{normalized}\x")) {
        return Some("That folder is not one program's: it holds far more, or belongs to Windows or Temp.".into());
    }

    let profiles = user_profiles::list();
    let roots: Vec<String> = profiles.iter().map(|p| p.profile_path.clone()).collect();
    let safety = create_safety(&[], &roots, &profiles);

    safety
        .judge_path(&normalized)
        .map(|verdict| format!("That folder cannot be treated as one program's install folder. {}", verdict.reason))
}

/// Puts back what a past removal took. Only the policy's absolute rules apply here — whose folder
/// something is does not matter when putting it back where it was.
pub fn restore(
    record: &RemovalRecord,
    items: &[ManifestItem],
    progress: Option<&dyn Fn(&str)>,
    cancel: &Cancel,
) -> Result<RestoreReport, Cancelled> {
    let profiles = user_profiles::list();
    let roots: Vec<String> = profiles.iter().map(|p| p.profile_path.clone()).collect();
    let known: Vec<String> = profiles.iter().flat_map(user_profiles::known_folders).collect();
    let safety = LeftoverSafety::for_this_machine(&[], &roots, &known);
    RemovalRestorer::new(&safety).restore(record, items, progress, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_standard_folder_is_not_an_install_folder() {
        assert_eq!(
            check_install_folder(Some(r"C:\Definitely\Not\There")).as_deref(),
            Some("That folder does not exist.")
        );
        assert!(check_install_folder(None).is_some());

        let program_files = win::folder(win::Folder::ProgramFiles);
        assert!(check_install_folder(Some(&program_files)).unwrap().contains("not one program's"));
        assert!(check_install_folder(Some(&win::windows_directory())).is_some());
    }

    #[test]
    fn nothing_to_run_is_said_rather_than_attempted() {
        let program = InstalledProgram::for_name("Contoso Widget", None, None);
        let mut session = UninstallSession::from_analysis(UninstallerProfile::bare(program));
        let result = session.run_uninstaller(false, None, &Cancel::none());
        assert!(!result.started);
        assert_eq!(result.message, "There is no uninstaller to run. Scan for leftovers instead.");
        assert!(session.run_result.is_some());
    }
}
