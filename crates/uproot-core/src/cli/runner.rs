//! Runs Uproot without a window.
//!
//! Progress goes to stderr and results to stdout, so `--json` can be redirected into a file without
//! progress chatter contaminating it.

use std::sync::OnceLock;

use windows::Win32::Foundation::{FALSE, TRUE};
use windows::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::core::BOOL;

use super::command_line::{CliVerb, CommandLineOptions, USAGE, exit_codes};
use super::{program_commands, setup_commands};
use crate::build_info::BuildInfo;
use crate::cancel::Cancel;
use crate::installation;
use crate::text::eq_ic;
use crate::win;

static INTERRUPT: OnceLock<Cancel> = OnceLock::new();

/// The first Ctrl+C cancels the command cleanly; a second is left to Windows, which ends the
/// process at once.
unsafe extern "system" fn on_control(kind: u32) -> BOOL {
    if kind != CTRL_C_EVENT {
        return FALSE;
    }
    let Some(interrupt) = INTERRUPT.get() else { return FALSE };
    if interrupt.is_cancelled() {
        return FALSE;
    }
    interrupt.cancel();
    eprintln!();
    eprintln!("Stopping… press Ctrl+C again to exit immediately.");
    TRUE
}

/// Runs one command. The first Ctrl+C cancels it cleanly — for an uninstall that means stopping the
/// wait for the uninstaller, which keeps running on its own. A second Ctrl+C is left to terminate
/// the process at once.
pub fn run(options: &CommandLineOptions) -> i32 {
    let interrupt = INTERRUPT.get_or_init(Cancel::new).clone();
    let _ = unsafe { SetConsoleCtrlHandler(Some(on_control), true) };

    let code = run_core(options, &interrupt);

    let _ = unsafe { SetConsoleCtrlHandler(Some(on_control), false) };
    code
}

fn run_core(options: &CommandLineOptions, cancel: &Cancel) -> i32 {
    let result = match options.verb {
        CliVerb::Help => {
            if let Some(error) = &options.error {
                eprintln!("{error}");
                eprintln!();
                eprintln!("{USAGE}");
                return exit_codes::USAGE_ERROR;
            }
            println!("Uproot {}", BuildInfo::current().display_with_commit());
            println!();
            println!("{USAGE}");
            return exit_codes::SUCCESS;
        }

        CliVerb::Version => {
            println!("{}", version());
            return exit_codes::SUCCESS;
        }

        CliVerb::Programs => program_commands::list(options, cancel),
        CliVerb::Analyze => program_commands::analyze(options, cancel),
        CliVerb::Backups => program_commands::backups(options),
        CliVerb::Restore => program_commands::restore(options, cancel),
        CliVerb::Leftovers => program_commands::leftovers(options, cancel),
        CliVerb::Uninstall => program_commands::uninstall(options, cancel),
        CliVerb::SelfInstall => return setup_commands::self_install(options),
        CliVerb::SelfUninstall => return setup_commands::self_uninstall(options),

        CliVerb::Gui => {
            eprintln!("{USAGE}");
            return exit_codes::USAGE_ERROR;
        }
    };

    result.unwrap_or(exit_codes::INTERRUPTED)
}

/// "Uproot 0.9.0 (build 3, abc1234)". When uproot.com sits beside an Uproot.exe of a different
/// build — a half-copied folder — that is said too.
fn version() -> String {
    let current = BuildInfo::current();
    let mut line = format!("Uproot {}", current.display_with_commit());

    let process = std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned());
    if let Some(process) = process
        && let Some(folder) = win::parent(&process)
    {
        let app = win::join(folder, installation::APP_FILE);
        if !eq_ic(&app, &process)
            && let Some(app_build) = BuildInfo::from_file(&app)
            && !app_build.is_same_build(current)
        {
            line.push_str(&format!("\r\nwarning: {app} is {}", app_build.display_with_commit()));
        }
    }

    line
}
