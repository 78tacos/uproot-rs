//! Runs a program's own uninstaller and waits until it has really finished.
//!
//! Waiting for the process that was started is not enough. NSIS and Inno Setup uninstallers copy
//! themselves to Temp, relaunch from there so they can delete their own folder, and exit at once;
//! a scan started then would race the actual uninstall. So the whole tree of processes descended
//! from the one started is followed, by parent process id, until every one has exited — and then,
//! because msiexec hands the real work to the Windows Installer service, until no installation is
//! in progress either.
//!
//! Browsers and Explorer are not followed: plenty of uninstallers open a "sorry to see you go"
//! page on the way out, and waiting for the person to close their browser would be absurd.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    CloseHandle, E_UNEXPECTED, ERROR_ACCESS_DENIED, ERROR_BAD_EXE_FORMAT, ERROR_CANCELLED, ERROR_DDE_FAIL,
    ERROR_DLL_NOT_FOUND, ERROR_EXE_MACHINE_TYPE_MISMATCH, ERROR_FILE_NOT_FOUND, ERROR_NO_ASSOCIATION,
    ERROR_NOT_ENOUGH_MEMORY, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, FILETIME, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessId, GetProcessTimes, OpenMutexW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{SHOW_WINDOW_CMD, SW_HIDE, SW_SHOWNORMAL};
use windows::core::{HRESULT, PCWSTR};

use crate::cancel::{Cancel, Cancelled};
use crate::text::{ends_with_ic, eq_ic};
use crate::uninstall_command::UninstallCommand;
use crate::win;

/// What running an uninstaller came to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallerRunResult {
    pub started: bool,
    pub exit_code: Option<i32>,
    /// The person stopped waiting before the uninstaller's processes had all exited.
    pub stopped_waiting: bool,
    /// The administrator prompt was declined.
    pub cancelled: bool,
    pub message: String,
}

impl UninstallerRunResult {
    pub fn restart_required(&self) -> bool {
        matches!(self.exit_code, Some(3010) | Some(1641))
    }
}

/// Processes an uninstaller may start that are not waited for.
const NOT_FOLLOWED: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "iexplore.exe",
    "explorer.exe",
    "msedgewebview2.exe",
    "WerFault.exe",
    "OneDrive.exe",
];

const POLL_INTERVAL: Duration = Duration::from_millis(300);
const INSTALLER_SERVICE_GRACE: Duration = Duration::from_secs(3 * 60);

/// The machine-wide lock Windows Installer holds while a transaction runs.
const MSI_EXECUTE_MUTEX: &str = r"Global\_MSIExecute";

/// Runs the command and waits. Setting `stop_waiting` stops the waiting, not the uninstaller:
/// killing an uninstaller part-way leaves a program half removed, which is worse than either
/// state.
pub fn run(command: &UninstallCommand, progress: Option<&dyn Fn(&str)>, stop_waiting: &Cancel) -> UninstallerRunResult {
    run_with(command, progress, stop_waiting, false)
}

/// [`run`], with `hide_window` for tests, so they do not flash consoles.
pub(crate) fn run_with(
    command: &UninstallCommand,
    progress: Option<&dyn Fn(&str)>,
    stop_waiting: &Cancel,
    hide_window: bool,
) -> UninstallerRunResult {
    // Shell execution, so an uninstaller whose manifest requires administrator rights raises the
    // UAC prompt instead of failing with "requires elevation".
    let show = if hide_window { SW_HIDE } else { SW_SHOWNORMAL };
    let started = shell_execute(&command.file_name, &command.arguments, None, &working_directory_for(command), show);

    let process = match started {
        Ok(Some(process)) => process,
        Ok(None) => {
            return UninstallerRunResult {
                started: true,
                message: "The uninstaller was handed to Windows but could not be followed. Scan for leftovers once it has finished.".into(),
                ..Default::default()
            };
        }
        Err(error) if error.is_cancelled() => {
            return UninstallerRunResult {
                cancelled: true,
                message: "The administrator prompt was declined, so nothing was uninstalled.".into(),
                ..Default::default()
            };
        }
        Err(error) => {
            return UninstallerRunResult {
                message: format!("The uninstaller could not be started: {}", error.message),
                ..Default::default()
            };
        }
    };

    let mut watcher = ProcessTree::new(&process);
    let report = |text: &str| {
        if let Some(progress) = progress {
            progress(text);
        }
    };

    let waited = (|| -> Result<(), Cancelled> {
        loop {
            stop_waiting.check()?;

            let alive = watcher.refresh();
            if alive.is_empty() {
                break;
            }

            if alive.len() == 1 {
                report(&format!("Waiting for {} to finish…", alive[0]));
            } else {
                report(&format!("Waiting for the uninstaller ({} processes) to finish…", alive.len()));
            }

            pause(POLL_INTERVAL, stop_waiting)?;
        }

        // msiexec returns once the service has the job, but the service may still be
        // committing. Give it a bounded while: another installation entirely could be what
        // holds the lock, and that is no reason to wait forever.
        let grace = Instant::now();
        while is_installation_in_progress() && grace.elapsed() < INSTALLER_SERVICE_GRACE {
            report("Waiting for Windows Installer to finish…");
            pause(POLL_INTERVAL, stop_waiting)?;
        }

        Ok(())
    })();

    if waited.is_err() {
        return UninstallerRunResult {
            started: true,
            stopped_waiting: true,
            message: "Stopped waiting. The uninstaller may still be running; results can change if it is.".into(),
            ..Default::default()
        };
    }

    let exit_code = process.exit_code();
    UninstallerRunResult { started: true, exit_code, message: finished_message(exit_code), ..Default::default() }
}

/// What an uninstaller's exit code means, for the person who ran it.
fn finished_message(exit_code: Option<i32>) -> String {
    match exit_code {
        Some(0) | None => "The uninstaller finished.".into(),
        Some(3010) | Some(1641) => "The uninstaller finished. Windows needs to restart to complete it.".into(),
        Some(1602) => "The uninstall was cancelled in its own window.".into(),
        Some(1605) => "Windows Installer says this product is not installed.".into(),
        Some(code) => format!("The uninstaller finished with exit code {code}."),
    }
}

/// Always the system folder, never the program's own. Child processes inherit the working
/// directory, and Windows will not delete a folder that is some process's current directory —
/// so starting an uninstaller inside its install folder stops the copy it relaunches from Temp
/// from ever removing that folder.
fn working_directory_for(_command: &UninstallCommand) -> String {
    win::system_directory()
}

/// True while any Windows Installer transaction holds the machine-wide lock.
pub fn is_installation_in_progress() -> bool {
    mutex_exists(MSI_EXECUTE_MUTEX)
}

/// Whether a mutex by this name exists. One this process may not open exists.
fn mutex_exists(name: &str) -> bool {
    let name = win::wide(name);
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(name.as_ptr())) } {
        Ok(handle) => {
            let _ = unsafe { CloseHandle(handle) };
            true
        }
        Err(error) => error.code() == ERROR_ACCESS_DENIED.to_hresult(),
    }
}

/// Waits `duration`, as Task.Delay with a cancellation token does: returns at once, with
/// `Cancelled`, when `cancel` is set before or during the wait.
fn pause(duration: Duration, cancel: &Cancel) -> Result<(), Cancelled> {
    let deadline = Instant::now() + duration;
    loop {
        cancel.check()?;
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(25)));
    }
}

// ---- Starting a program through the shell -------------------------------------------------

/// A process started through the shell, held open so its id stays reserved and its exit code
/// stays readable after it has exited.
pub(crate) struct StartedProcess(HANDLE);

impl StartedProcess {
    pub(crate) fn id(&self) -> u32 {
        unsafe { GetProcessId(self.0) }
    }

    /// Waits up to `timeout`. True once the process has exited.
    pub(crate) fn wait(&self, timeout: Duration) -> bool {
        let milliseconds = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        unsafe { WaitForSingleObject(self.0, milliseconds) == WAIT_OBJECT_0 }
    }

    /// The exit code, once the process has exited; None while it runs or when it cannot be read.
    pub(crate) fn exit_code(&self) -> Option<i32> {
        if !self.wait(Duration::ZERO) {
            return None;
        }
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.0, &mut code) }.ok()?;
        Some(code as i32)
    }

    fn creation_time(&self) -> Option<u64> {
        creation_time_of(self.0)
    }
}

impl Drop for StartedProcess {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Why a program could not be started.
#[derive(Clone, Debug)]
pub(crate) struct StartError {
    pub(crate) code: HRESULT,
    /// Worded as .NET's Process.Start words it, so both builds say the same.
    pub(crate) message: String,
}

impl StartError {
    fn new(code: HRESULT, file: &str, directory: &str) -> Self {
        let native =
            if code == ERROR_BAD_EXE_FORMAT.to_hresult() || code == ERROR_EXE_MACHINE_TYPE_MISMATCH.to_hresult() {
                "The specified executable is not a valid application for this OS platform.".to_string()
            } else {
                code.message().trim_end().to_string()
            };
        let message = format!(
            "An error occurred trying to start process '{file}' with working directory '{directory}'. {native}"
        );
        Self { code, message }
    }

    /// The person dismissed the administrator prompt.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.code == ERROR_CANCELLED.to_hresult()
    }
}

/// Starts `file` the way Explorer would, as .NET's Process.Start does with UseShellExecute: an
/// executable that needs administrator rights raises the prompt, and `verb` "runas" asks for it
/// outright. Ok(None) when the shell handed the file to something already running and there is
/// no process to follow. No error dialogs: failures come back as errors.
pub(crate) fn shell_execute(
    file: &str,
    parameters: &str,
    verb: Option<&str>,
    directory: &str,
    show: SHOW_WINDOW_CMD,
) -> Result<Option<StartedProcess>, StartError> {
    let file_text = win::wide(file);
    let parameters_text = win::wide(parameters);
    let verb_text = verb.map(win::wide);
    let directory_text = win::wide(directory);

    // On a thread of its own in a single-threaded apartment, as .NET does: the shell may hand the
    // file to an extension, and those expect one. The handle crosses back as a number.
    let outcome = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let initialized =
                    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }.is_ok();

                let mut info = SHELLEXECUTEINFOW {
                    cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                    fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
                    lpVerb: verb_text.as_ref().map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr())),
                    lpFile: PCWSTR(file_text.as_ptr()),
                    lpParameters: PCWSTR(parameters_text.as_ptr()),
                    lpDirectory: PCWSTR(directory_text.as_ptr()),
                    nShow: show.0,
                    ..Default::default()
                };

                let result = match unsafe { ShellExecuteExW(&mut info) } {
                    Ok(()) => Ok(info.hProcess.0 as usize),
                    Err(error) if error.code().is_err() => Err(error.code()),
                    // No error recorded: the reason is in hInstApp, as ShellExecute returns it.
                    Err(_) => Err(shell_error(info.hInstApp.0 as usize)),
                };

                if initialized {
                    unsafe { CoUninitialize() };
                }
                result
            })
            .join()
            .unwrap_or(Err(E_UNEXPECTED))
    });

    match outcome {
        Ok(0) => Ok(None),
        Ok(handle) => Ok(Some(StartedProcess(HANDLE(handle as _)))),
        Err(code) => Err(StartError::new(code, file, directory)),
    }
}

/// The error a ShellExecute SE_ERR_ code stands for, as .NET maps it.
fn shell_error(code: usize) -> HRESULT {
    let error = match code {
        2 => ERROR_FILE_NOT_FOUND,
        3 => ERROR_PATH_NOT_FOUND,
        5 => ERROR_ACCESS_DENIED,
        8 => ERROR_NOT_ENOUGH_MEMORY,
        26 => ERROR_SHARING_VIOLATION,
        27 | 31 => ERROR_NO_ASSOCIATION,
        28..=30 => ERROR_DDE_FAIL,
        32 => ERROR_DLL_NOT_FOUND,
        other => return HRESULT::from_win32(other as u32),
    };
    error.to_hresult()
}

// ---- Following the tree ---------------------------------------------------------------------

/// FILETIME ticks in a second.
const SECOND: u64 = 10_000_000;

/// One process in a snapshot of every process running.
#[derive(Clone, Debug)]
struct ProcessEntry {
    id: u32,
    parent_id: u32,
    name: String,
}

#[derive(Clone, Debug)]
struct Tracked {
    /// When the process started, in FILETIME ticks.
    created: u64,
    name: String,
}

/// A started process and every process descended from it.
struct ProcessTree {
    tracked: HashMap<u32, Tracked>,
}

impl ProcessTree {
    fn new(root: &StartedProcess) -> Self {
        let id = root.id();
        let created = root.creation_time().unwrap_or_else(|| now().saturating_sub(5 * SECOND));
        let name = snapshot()
            .into_iter()
            .find(|entry| entry.id == id)
            .map(|entry| exe_name(&entry.name))
            .unwrap_or_else(|| "the uninstaller".into());
        Self::with_root(id, created, name)
    }

    fn with_root(id: u32, created: u64, name: String) -> Self {
        Self { tracked: HashMap::from([(id, Tracked { created, name })]) }
    }

    /// Picks up new descendants and returns the names of the tracked processes still running.
    fn refresh(&mut self) -> Vec<String> {
        self.refresh_from(&snapshot(), &creation_time, now())
    }

    /// [`refresh`](Self::refresh) against a given snapshot and clock, so it can be tested.
    fn refresh_from(
        &mut self,
        snapshot: &[ProcessEntry],
        creation_time: &dyn Fn(u32) -> Option<u64>,
        now: u64,
    ) -> Vec<String> {
        // A parent's children are recognised by parent id even after the parent has exited,
        // which is exactly the relaunch-from-Temp case. The creation-time check stops a
        // recycled process id adopting an unrelated process.
        let mut added = true;
        while added {
            added = false;

            for entry in snapshot {
                if self.tracked.contains_key(&entry.id) {
                    continue;
                }
                let Some(parent_created) = self.tracked.get(&entry.parent_id).map(|parent| parent.created) else {
                    continue;
                };
                if NOT_FOLLOWED.iter().any(|name| eq_ic(name, &entry.name)) {
                    continue;
                }

                let created = creation_time(entry.id);
                if created.is_some_and(|time| time < parent_created) {
                    continue;
                }

                self.tracked.insert(entry.id, Tracked { created: created.unwrap_or(now), name: entry.name.clone() });
                added = true;
            }
        }

        let mut alive = Vec::new();
        for entry in snapshot {
            let Some(tracked) = self.tracked.get(&entry.id) else {
                continue;
            };

            // Same id, but a different process now: the one we followed has gone.
            if creation_time(entry.id).is_some_and(|created| created.abs_diff(tracked.created) > 2 * SECOND) {
                continue;
            }

            alive.push(tracked.name.clone());
        }

        alive
    }
}

/// "name.exe" for a process image name, as .NET's ProcessName plus ".exe" gives it.
fn exe_name(image: &str) -> String {
    let stem = if ends_with_ic(image, ".exe") { &image[..image.len() - 4] } else { image };
    format!("{stem}.exe")
}

/// Every process running now.
fn snapshot() -> Vec<ProcessEntry> {
    let mut entries = Vec::new();
    let Ok(handle) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return entries;
    };

    let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    if unsafe { Process32FirstW(handle, &mut entry) }.is_ok() {
        loop {
            entries.push(ProcessEntry {
                id: entry.th32ProcessID,
                parent_id: entry.th32ParentProcessID,
                name: win::from_wide(&entry.szExeFile),
            });
            if unsafe { Process32NextW(handle, &mut entry) }.is_err() {
                break;
            }
        }
    }

    let _ = unsafe { CloseHandle(handle) };
    entries
}

/// When a process started, in FILETIME ticks. None when it cannot be opened.
fn creation_time(process_id: u32) -> Option<u64> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process_id) }.ok()?;
    let created = creation_time_of(handle);
    let _ = unsafe { CloseHandle(handle) };
    created
}

fn creation_time_of(handle: HANDLE) -> Option<u64> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }.ok()?;
    Some(ticks(created))
}

fn now() -> u64 {
    ticks(unsafe { GetSystemTimeAsFileTime() })
}

fn ticks(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::thread;

    use windows::Win32::System::Threading::CreateMutexW;

    use super::*;

    fn system(name: &str) -> String {
        win::join(&win::system_directory(), name)
    }

    fn entry(id: u32, parent_id: u32, name: &str) -> ProcessEntry {
        ProcessEntry { id, parent_id, name: name.into() }
    }

    #[test]
    fn it_waits_for_an_uninstaller_that_relaunches_itself_and_exits() {
        // cmd starts ping and exits at once, as an NSIS uninstaller hands over to its copy in
        // Temp. Waiting only for cmd would return immediately; ping runs for about two seconds.
        let command = UninstallCommand::new(system("cmd.exe"), r#"/c start "" /b ping -n 3 127.0.0.1"#);

        let stopwatch = Instant::now();
        let result = run_with(&command, None, &Cancel::none(), true);

        assert!(result.started, "{}", result.message);
        assert!(!result.stopped_waiting);
        assert!(
            stopwatch.elapsed() >= Duration::from_millis(1500),
            "Returned after {:.1}s, before the child finished.",
            stopwatch.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn stopping_the_wait_leaves_the_uninstaller_alone_and_says_so() {
        let command = UninstallCommand::new(system("ping.exe"), "-n 6 127.0.0.1");
        let stop = Cancel::new();
        let stopper = {
            let stop = stop.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(700));
                stop.cancel();
            })
        };

        let result = run_with(&command, None, &stop, true);
        stopper.join().unwrap();

        assert!(result.started);
        assert!(result.stopped_waiting);
        assert_eq!(result.exit_code, None);
        assert!(result.message.contains("may still be running"), "{}", result.message);
    }

    #[test]
    fn a_missing_uninstaller_is_reported_rather_than_thrown() {
        let result =
            run_with(&UninstallCommand::new(r"C:\Definitely\Not\There\unins000.exe", ""), None, &Cancel::none(), true);

        assert!(!result.started);
        assert!(!result.cancelled);
        assert!(result.message.contains("could not be started"), "{}", result.message);
        assert!(result.message.contains(r"'C:\Definitely\Not\There\unins000.exe'"), "{}", result.message);
    }

    #[test]
    fn the_exit_code_is_kept_and_a_restart_noticed() {
        let command = UninstallCommand::new(system("cmd.exe"), "/d /c exit 3010");

        let result = run_with(&command, None, &Cancel::none(), true);

        assert!(result.started, "{}", result.message);
        assert_eq!(result.exit_code, Some(3010));
        assert!(result.restart_required());
        assert_eq!(result.message, "The uninstaller finished. Windows needs to restart to complete it.");

        let failed = run_with(&UninstallCommand::new(system("cmd.exe"), "/d /c exit 3"), None, &Cancel::none(), true);
        assert_eq!(failed.exit_code, Some(3));
        assert!(!failed.restart_required());
        assert_eq!(failed.message, "The uninstaller finished with exit code 3.");
    }

    #[test]
    fn exit_codes_are_explained() {
        assert_eq!(finished_message(Some(0)), "The uninstaller finished.");
        assert_eq!(finished_message(None), "The uninstaller finished.");
        assert_eq!(finished_message(Some(1641)), "The uninstaller finished. Windows needs to restart to complete it.");
        assert_eq!(finished_message(Some(1602)), "The uninstall was cancelled in its own window.");
        assert_eq!(finished_message(Some(1605)), "Windows Installer says this product is not installed.");
        assert_eq!(finished_message(Some(-1)), "The uninstaller finished with exit code -1.");
    }

    #[test]
    fn progress_names_what_is_being_waited_for() {
        let seen = Mutex::new(Vec::<String>::new());
        let progress = |text: &str| seen.lock().unwrap().push(text.to_string());
        let command = UninstallCommand::new(system("ping.exe"), "-n 2 127.0.0.1");

        let result = run_with(&command, Some(&progress), &Cancel::none(), true);

        assert_eq!(result.exit_code, Some(0), "{}", result.message);

        // A console program started without a console gets a conhost.exe of its own, which is
        // its child and is followed with it, and may outlast it by a moment. Something else on the PC may be installing through
        // Windows Installer meanwhile, and that is waited for too.
        let seen = seen.into_inner().unwrap();
        assert!(!seen.is_empty());
        assert!(
            seen.iter().all(|t| eq_ic(t, "Waiting for ping.exe to finish…")
                || t == "Waiting for the uninstaller (2 processes) to finish…"
                || eq_ic(t, "Waiting for conhost.exe to finish…")
                || t == "Waiting for Windows Installer to finish…"),
            "{seen:?}"
        );
    }

    #[test]
    fn descendants_are_followed_after_their_parent_has_gone() {
        let mut tree = ProcessTree::with_root(100, 1_000 * SECOND, "unins000.exe".into());
        let times = |id: u32| match id {
            200 => Some(1_001 * SECOND),
            300 => Some(1_002 * SECOND),
            _ => Some(10 * SECOND),
        };

        // The root copied itself to Temp, started that copy and exited; the copy started a helper.
        let running = [entry(4, 0, "System"), entry(200, 100, "Au_.exe"), entry(300, 200, "helper.exe")];
        assert_eq!(tree.refresh_from(&running, &times, 2_000 * SECOND), ["Au_.exe", "helper.exe"]);

        // The copy has gone; its helper is still followed.
        let later = [entry(4, 0, "System"), entry(300, 200, "helper.exe")];
        assert_eq!(tree.refresh_from(&later, &times, 2_001 * SECOND), ["helper.exe"]);

        assert!(tree.refresh_from(&[entry(4, 0, "System")], &times, 2_002 * SECOND).is_empty());
    }

    #[test]
    fn browsers_and_explorer_are_not_waited_for() {
        let mut tree = ProcessTree::with_root(100, 1_000 * SECOND, "uninstall.exe".into());
        let running = [
            entry(100, 1, "uninstall.exe"),
            entry(200, 100, "msedge.exe"),
            entry(201, 200, "msedge.exe"),
            entry(300, 100, "EXPLORER.EXE"),
            entry(400, 100, "cleanup.exe"),
        ];

        let alive = tree.refresh_from(&running, &|_| Some(1_001 * SECOND), 2_000 * SECOND);

        assert_eq!(alive, ["uninstall.exe", "cleanup.exe"]);
    }

    #[test]
    fn a_recycled_process_id_is_not_followed() {
        let mut tree = ProcessTree::with_root(100, 1_000 * SECOND, "uninstall.exe".into());

        // Its parent id names the root, but it started before the root did: whatever once had
        // that id was its parent, not the uninstaller.
        let older = [entry(200, 100, "service.exe")];
        assert!(tree.refresh_from(&older, &|_| Some(500 * SECOND), 2_000 * SECOND).is_empty());

        // A tracked id that now belongs to a process started much later is not the one followed.
        let mut tree = ProcessTree::with_root(100, 1_000 * SECOND, "uninstall.exe".into());
        let reused = [entry(100, 1, "notepad.exe")];
        assert!(tree.refresh_from(&reused, &|_| Some(1_500 * SECOND), 2_000 * SECOND).is_empty());

        // Within two seconds is the same process: creation times read twice can differ a little.
        let same = [entry(100, 1, "uninstall.exe")];
        assert_eq!(tree.refresh_from(&same, &|_| Some(1_001 * SECOND), 2_000 * SECOND), ["uninstall.exe"]);
    }

    #[test]
    fn a_process_whose_start_cannot_be_read_is_still_followed() {
        let mut tree = ProcessTree::with_root(100, 1_000 * SECOND, "uninstall.exe".into());
        let running = [entry(200, 100, "elevated.exe")];

        assert_eq!(tree.refresh_from(&running, &|_| None, 2_000 * SECOND), ["elevated.exe"]);
        assert_eq!(tree.tracked[&200].created, 2_000 * SECOND);
    }

    #[test]
    fn image_names_end_in_exe_once() {
        assert_eq!(exe_name("PING.EXE"), "PING.exe");
        assert_eq!(exe_name("msiexec.exe"), "msiexec.exe");
        assert_eq!(exe_name("uproot.com"), "uproot.com.exe");
    }

    #[test]
    fn a_mutex_is_seen_while_it_exists() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let name = format!(r"Local\Uproot.Tests.{:x}.{nanos:x}", std::process::id());
        assert!(!mutex_exists(&name));

        let text = win::wide(&name);
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(text.as_ptr())) }.unwrap();
        assert!(mutex_exists(&name));

        let _ = unsafe { CloseHandle(handle) };
        assert!(!mutex_exists(&name));
    }

    #[test]
    fn waiting_stops_as_soon_as_it_is_asked_to() {
        let cancel = Cancel::new();
        assert_eq!(pause(Duration::from_millis(10), &cancel), Ok(()));

        cancel.cancel();
        let started = Instant::now();
        assert_eq!(pause(Duration::from_secs(30), &cancel), Err(Cancelled));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
