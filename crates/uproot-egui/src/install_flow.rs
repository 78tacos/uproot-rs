//! Installing Uproot for everyone from the window, restarting as administrator through the
//! installed copy, and the dialogs Apps & Features gets when it runs Uproot.exe self-uninstall.

use rfd::{MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use uproot_core::build_info::BuildInfo;
use uproot_core::elevation::{self, RelaunchOutcome};
use uproot_core::installation::{self, InstallOutcome, exit_codes};
use uproot_core::win;
use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows::Win32::System::Threading::{CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
use windows::core::PCWSTR;

const CAPTION: &str = "Uproot";

/// The same name the C# build used, so one build's window keeps the other from opening a second.
pub const SINGLE_INSTANCE_MUTEX: &str = r"Local\Uproot.SingleInstance";

fn ask(text: &str, buttons: MessageButtons, level: MessageLevel) -> MessageDialogResult {
    MessageDialog::new().set_title(CAPTION).set_description(text).set_buttons(buttons).set_level(level).show()
}

fn show(text: &str, level: MessageLevel) {
    ask(text, MessageButtons::Ok, level);
}

fn outcome_text(outcome: &InstallOutcome) -> String {
    std::iter::once(outcome.message.as_str())
        .chain(outcome.notes.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn level_of(outcome: &InstallOutcome) -> MessageLevel {
    if outcome.succeeded { MessageLevel::Info } else { MessageLevel::Warning }
}

// ---- The elevated half ----------------------------------------------------------

/// The elevated half of installing or removing Uproot: no window, no console, no mutex.
pub fn run_elevated_step(args: &[String]) -> i32 {
    let install = uproot_core::text::eq_ic(&args[0], installation::INSTALL_ELEVATED_SWITCH);
    let mut rest: Vec<String> = args[1..].iter().map(|a| a.to_lowercase()).collect();
    let quiet = remove(&mut rest, "--quiet");
    let then_restart = remove(&mut rest, installation::THEN_RESTART_SWITCH);
    if !rest.is_empty() {
        return exit_codes::BAD_SOURCE;
    }
    if !elevation::is_elevated() {
        return exit_codes::NOT_ELEVATED;
    }

    let outcome = if install {
        let source = win::app_base_directory();
        let repairing = installation::is_running_installed();
        if !repairing && let Some(problem) = installation::problem_with_folder(&source) {
            if !quiet {
                show(&problem, MessageLevel::Warning);
            }
            return exit_codes::BAD_SOURCE;
        }
        let files = if repairing { Vec::new() } else { installation::from_folder(&source) };
        let outcome = installation::install_for_everyone(&files);
        let line = format!(
            "{} {} {}",
            if outcome.succeeded { "OK  " } else { "FAIL" },
            outcome.message,
            outcome.notes.join(" ")
        );
        installation::log(line.trim_end());
        outcome
    } else {
        installation::uninstall_for_everyone()
    };

    if !quiet && (!outcome.succeeded || !outcome.notes.is_empty()) {
        show(&outcome_text(&outcome), level_of(&outcome));
    }

    // One administrator prompt, not two: this process already has the rights, so the copy it just
    // installed starts with them.
    if install && outcome.succeeded && then_restart {
        installation::start_installed();
    }
    outcome.exit_code()
}

fn remove(list: &mut Vec<String>, item: &str) -> bool {
    let before = list.len();
    list.retain(|a| a != item);
    list.len() != before
}

// ---- Installing from the window -----------------------------------------------------

fn install_question() -> String {
    let head = match installation::find_installed() {
        None => format!("Install Uproot {} for everyone on this PC?", BuildInfo::current().display()),
        Some(installed) => format!(
            "Replace the installed Uproot {} with {}?",
            installed.build.as_ref().map(BuildInfo::display).unwrap_or_default(),
            BuildInfo::current().display()
        )
        .replace("  ", " "),
    };
    format!(
        "{head}\n\nIt goes in {}, which only administrators can change, with a Start menu shortcut, an Apps & Features \
         entry, and the folder on PATH so \"uproot\" works in any shell. From then on, restarting as administrator uses \
         that copy.\n\nWindows will ask for administrator rights.",
        installation::folder()
    )
}

/// Installs this copy for everyone. True when it was installed.
pub fn install(ask_first: bool, then_restart: bool) -> bool {
    let source = win::app_base_directory();
    if let Some(problem) = installation::problem_with_folder(&source) {
        show(&problem, MessageLevel::Warning);
        return false;
    }

    if ask_first && ask(&install_question(), MessageButtons::YesNo, MessageLevel::Info) != MessageDialogResult::Yes {
        return false;
    }

    let outcome = if elevation::is_elevated() {
        let outcome = installation::install_for_everyone(&installation::from_folder(&source));
        if outcome.succeeded && then_restart {
            installation::start_installed();
        }
        outcome
    } else if let Some(app) = installation::current_app_path() {
        installation::run_elevated(true, &app, false, then_restart)
    } else {
        InstallOutcome::new(false, format!("{} is not in {source}.", installation::APP_FILE))
    };

    if !outcome.succeeded {
        show(&outcome.message, MessageLevel::Warning);
        return false;
    }
    true
}

/// After installing from the window: offers to carry on from the installed copy, the one the
/// Start menu opens and the one restarted as administrator. True when it was started.
pub fn offer_installed_copy() -> bool {
    let question = format!(
        "Uproot is installed in {}, with a Start menu shortcut, and \"uproot\" works in any new shell.\n\nOpen the \
         installed copy now? This one closes.",
        installation::folder()
    );
    ask(&question, MessageButtons::YesNo, MessageLevel::Info) == MessageDialogResult::Yes
        && installation::start_installed()
}

/// Offered from a copy that is not the installed one, when installing it would change something:
/// there is no install yet, or this build is newer than the installed one.
pub struct InstallOffer {
    pub label: String,
    pub tooltip: String,
}

pub fn install_offer() -> Option<InstallOffer> {
    if installation::is_running_installed() {
        return None;
    }
    let installed = installation::find_installed();
    let newer = match &installed {
        None => true,
        Some(copy) => copy.build.as_ref().is_none_or(|b| BuildInfo::current().compare_to(b).is_gt()),
    };
    if !newer {
        return None;
    }

    let folder = installation::folder();
    Some(match installed {
        None => InstallOffer {
            label: "Install for everyone…".into(),
            tooltip: format!(
                "Install this copy in {folder}, which only administrators can change, with a Start menu shortcut, an \
                 Apps & Features entry and \"uproot\" on PATH. Restarting as administrator then uses that copy."
            ),
        },
        Some(copy) => InstallOffer {
            label: "Update the installed copy…".into(),
            tooltip: format!(
                "Replace the installed {} in {folder} with this build, {}.",
                copy.build.as_ref().map(BuildInfo::display).unwrap_or_else(|| "copy".into()),
                BuildInfo::current().display()
            ),
        },
    })
}

/// What Restart as admin will do, beyond restarting: which copy it opens.
pub fn restart_tooltip_suffix() -> String {
    if installation::is_running_installed() {
        String::new()
    } else if installation::find_installed().is_some() {
        format!(" It opens the copy installed in {}, which only administrators can change.", installation::folder())
    } else {
        " This copy is not installed, so it asks first whether to install it for everyone.".into()
    }
}

// ---- Restarting as administrator ---------------------------------------------------

fn outcome(started: bool, message: impl Into<String>, cancelled: bool) -> RelaunchOutcome {
    RelaunchOutcome { started, message: message.into(), cancelled }
}

/// Restarts with administrator rights, always through the installed copy when there is one, since
/// only administrators can change it. A copy anywhere else could have been replaced by any program
/// running as you before you answer the prompt.
pub fn restart_as_administrator() -> RelaunchOutcome {
    if elevation::is_elevated() {
        return outcome(false, "Uproot is already running as administrator.", false);
    }
    if installation::is_running_installed() {
        return elevation::relaunch_as_administrator(None);
    }
    if let Some(installed) = installation::find_installed() {
        let mut relaunched = elevation::relaunch_as_administrator(Some(&installed.executable_path));
        if relaunched.started {
            relaunched.message =
                format!("Restarting the copy installed in {} with administrator rights…", installation::folder());
        }
        return relaunched;
    }

    let folder = std::env::current_exe().ok().and_then(|p| p.parent().map(|f| f.to_string_lossy().into_owned()));
    let Some(folder) = folder.filter(|f| installation::is_writable_by_you(f)) else {
        return elevation::relaunch_as_administrator(None);
    };

    let question = format!(
        "This copy of Uproot is in {folder}, which programs running as you can change. Restarting it as administrator \
         would run whatever is in that folder with full rights.\n\nInstall Uproot for everyone first? It goes in {}, \
         which only administrators can change, and from then on that copy is the one restarted as administrator.\n\n\
         Yes: install, then restart from there (one administrator prompt).\nNo: restart this copy anyway.\nCancel: do \
         neither.",
        installation::folder()
    );

    match ask(&question, MessageButtons::YesNoCancel, MessageLevel::Warning) {
        MessageDialogResult::No => elevation::relaunch_as_administrator(None),
        MessageDialogResult::Yes => {
            if install(false, true) {
                outcome(
                    true,
                    format!(
                        "Installed in {}; restarting from there with administrator rights…",
                        installation::folder()
                    ),
                    false,
                )
            } else {
                outcome(false, "Uproot was not installed, so it was not restarted.", false)
            }
        }
        _ => outcome(false, "Not restarted.", true),
    }
}

// ---- From Apps & Features, or a shortcut ----------------------------------------------

pub fn self_uninstall(quiet: bool) -> i32 {
    let Some(installed) = installation::find_installed() else {
        if !quiet {
            show("Uproot is not installed for everyone on this PC, so there is nothing to remove.", MessageLevel::Info);
        }
        return exit_codes::DONE;
    };

    if !quiet {
        while window_is_open() {
            if ask(
                "Uproot is open. Close it, then press OK to carry on removing it.",
                MessageButtons::OkCancel,
                MessageLevel::Info,
            ) != MessageDialogResult::Ok
            {
                return exit_codes::FAILED;
            }
        }

        let question = format!(
            "Remove Uproot from this PC?\n\nThis deletes {}, the Start menu shortcut, the PATH entry and the Apps & \
             Features entry. Backups of past removals are kept, in %LOCALAPPDATA%\\Uproot\\Backups and \
             %ProgramData%\\Uproot Backups.",
            installation::folder()
        );
        if ask(&question, MessageButtons::YesNo, MessageLevel::Info) != MessageDialogResult::Yes {
            return exit_codes::FAILED;
        }
    }

    let outcome = if elevation::is_elevated() {
        installation::uninstall_for_everyone()
    } else {
        installation::run_elevated(false, &installed.executable_path, quiet, false)
    };

    if !quiet {
        show(&outcome_text(&outcome), level_of(&outcome));
    }
    outcome.exit_code()
}

pub fn self_install(quiet: bool) -> i32 {
    let source = win::app_base_directory();
    let repairing = installation::is_running_installed();
    if !repairing && let Some(problem) = installation::problem_with_folder(&source) {
        if !quiet {
            show(&problem, MessageLevel::Warning);
        }
        return exit_codes::BAD_SOURCE;
    }

    if !quiet && ask(&install_question(), MessageButtons::YesNo, MessageLevel::Info) != MessageDialogResult::Yes {
        return exit_codes::FAILED;
    }

    let outcome = if elevation::is_elevated() {
        let files = if repairing { Vec::new() } else { installation::from_folder(&source) };
        installation::install_for_everyone(&files)
    } else if let Some(app) = installation::current_app_path() {
        installation::run_elevated(true, &app, quiet, false)
    } else {
        InstallOutcome::new(false, format!("{} is not in {source}.", installation::APP_FILE))
    };

    if !quiet {
        show(&outcome_text(&outcome), level_of(&outcome));
    }
    outcome.exit_code()
}

// ---- One window at a time ---------------------------------------------------------------

/// Whether an Uproot window is open, this build's or the C# build's.
fn window_is_open() -> bool {
    let name = win::wide(SINGLE_INSTANCE_MUTEX);
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr())) } {
        Ok(handle) => {
            let _ = unsafe { CloseHandle(handle) };
            true
        }
        // A copy running as administrator or another account owns it, and this one may not open it.
        Err(error) => error.code() == ERROR_ACCESS_DENIED.to_hresult(),
    }
}

/// Holds the single-instance mutex for as long as it lives.
pub struct SingleInstance(HANDLE);

impl Drop for SingleInstance {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

// The handle is only ever closed, from whichever thread drops it.
unsafe impl Send for SingleInstance {}

pub enum InstanceCheck {
    Acquired(SingleInstance),
    AlreadyRunning { elevated: bool },
}

/// Takes the single-instance mutex. Restarting as administrator starts the new process before the
/// old one has released it, so a restarted copy waits for its predecessor rather than declaring
/// itself a duplicate.
pub fn acquire_single_instance(wait_for_predecessor: bool) -> InstanceCheck {
    let name = win::wide(SINGLE_INSTANCE_MUTEX);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if wait_for_predecessor { 8 } else { 0 });
    let mut elevated = false;

    loop {
        match unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) } {
            Ok(handle) => {
                if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
                    return InstanceCheck::Acquired(SingleInstance(handle));
                }
                let _ = unsafe { CloseHandle(handle) };
            }
            // A copy running as administrator, or as another account, owns the mutex, and this
            // process may not open it. That is "already running", not a reason to crash.
            Err(_) => elevated = true,
        }

        if std::time::Instant::now() >= deadline {
            return InstanceCheck::AlreadyRunning { elevated };
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}
