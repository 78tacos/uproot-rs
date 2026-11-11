//! uproot self-install and self-uninstall, from a shell.

use super::command_line::{CommandLineOptions, exit_codes};
use crate::build_info::BuildInfo;
use crate::elevation;
use crate::installation::{self, InstallOutcome};
use crate::win;

pub fn self_install(options: &CommandLineOptions) -> i32 {
    let talk = !options.quiet;
    let source = win::app_base_directory();
    let installed = installation::find_installed();

    // Run from the installed folder, this only puts the entry, shortcut and PATH right again.
    let repairing = installation::is_running_installed();

    if !repairing && let Some(problem) = installation::problem_with_folder(&source) {
        eprintln!("{problem}");
        return exit_codes::USAGE_ERROR;
    }

    if talk
        && !repairing
        && let Some(installed) = &installed
    {
        let what = installed.build.as_ref().map(BuildInfo::display).unwrap_or_else(|| "the installed copy".into());
        eprintln!("Replacing {what} with {}.", BuildInfo::current().display());
    }

    let outcome = if elevation::is_elevated() {
        let files = if repairing { Vec::new() } else { installation::from_folder(&source) };
        installation::install_for_everyone(&files)
    } else {
        let Some(app) = installation::current_app_path() else {
            eprintln!(
                "{} is not beside this program, so there is nothing to run as administrator.",
                installation::APP_FILE
            );
            return exit_codes::USAGE_ERROR;
        };
        if talk {
            eprintln!("Asking for administrator rights…");
        }
        installation::run_elevated(true, &app, options.quiet, false)
    };

    report(&outcome, talk)
}

pub fn self_uninstall(options: &CommandLineOptions) -> i32 {
    let talk = !options.quiet;

    let Some(installed) = installation::find_installed() else {
        if talk {
            println!("Uproot is not installed for everyone on this PC, so there is nothing to remove.");
        }
        return exit_codes::SUCCESS;
    };

    let outcome = if elevation::is_elevated() {
        installation::uninstall_for_everyone()
    } else {
        // The installed copy does the removal, not this one: it is the copy only administrators
        // can change.
        if talk {
            eprintln!("Asking for administrator rights…");
        }
        installation::run_elevated(false, &installed.executable_path, options.quiet, false)
    };

    report(&outcome, talk)
}

fn report(outcome: &InstallOutcome, talk: bool) -> i32 {
    if talk {
        if outcome.succeeded {
            println!("{}", outcome.message);
        } else {
            eprintln!("{}", outcome.message);
        }
        for note in &outcome.notes {
            eprintln!("note: {note}");
        }
    }
    if outcome.succeeded { exit_codes::SUCCESS } else { exit_codes::FAILED }
}
