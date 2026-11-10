//! Installing Uproot for everyone, and removing it again.
//!
//! There is one install: Program Files, for every account. The reason to install at all is that
//! Uproot often restarts itself with administrator rights, and a copy in Downloads or on the
//! Desktop is a file any program running as you could replace before you answer the prompt.
//! Program Files can only be changed by administrators, so the copy there is the one that runs
//! elevated. A per-user install would sit in a folder you can change, and solve nothing.
//!
//! The install adds four things, and removing it takes away exactly those four: the folder with
//! Uproot.exe and uproot.com, an Apps & Features entry, a Start menu shortcut for all users, and
//! the folder on the machine PATH, so "uproot" works in any shell. Backups of past removals are
//! not part of the install and are never touched by it.
//!
//! Each of those is written exactly as the C# build writes it — the folder, the file names, the
//! registry values, the log — so either build can upgrade, repair or remove the other's install.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_DELETE_ON_CLOSE, MOVE_FILE_FLAGS,
    MOVEFILE_COPY_ALLOWED, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, MoveFileExW,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{Interface, PCWSTR};
use winreg::RegKey;
use winreg::RegValue;
use winreg::enums::{KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, RegType};

use crate::build_info::BuildInfo;
use crate::installed_program::InstalledProgram;
use crate::process_runner::CREATE_NO_WINDOW;
use crate::registry_location::Hive;
use crate::text::{contains_ic, eq_ic};
use crate::{com, elevation, environment_path, path_rules, reg_value, store_apps, uninstaller_runner, win};

pub const APP_FILE: &str = "Uproot.exe";
pub const CLI_FILE: &str = "uproot.com";
pub const LOG_FILE: &str = "setup.log";

/// Uproot's own Apps & Features entry, under HKLM.
pub const UNINSTALL_KEY_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Uproot";

/// The machine-wide environment, whose PATH the install adds its folder to.
const ENVIRONMENT_KEY_PATH: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// The internal switches the elevated half of an install or removal runs with.
pub const INSTALL_ELEVATED_SWITCH: &str = "--install-elevated";
pub const UNINSTALL_ELEVATED_SWITCH: &str = "--uninstall-elevated";
pub const THEN_RESTART_SWITCH: &str = "--then-restart";

/// How long the elevated half is given before it is reported as stuck.
const ELEVATED_STEP_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// What the elevated half reports through its exit code. It has no other way back to the process
/// that started it, which may be running as a different account.
pub mod exit_codes {
    pub const DONE: i32 = 0;
    pub const DONE_WITH_NOTES: i32 = 1;
    pub const NOT_ELEVATED: i32 = 2;
    pub const BAD_SOURCE: i32 = 64;
    pub const FAILED: i32 = 70;

    /// What an exit code from the elevated half of an install (or, with `install` false, a
    /// removal) means.
    pub fn describe(code: i32, install: bool) -> String {
        let folder = super::folder();
        match code {
            DONE if install => format!("Uproot is installed for everyone in {folder}."),
            DONE => "Uproot was removed.".into(),
            DONE_WITH_NOTES if install => format!(
                "Uproot is installed in {folder}, but the Start menu shortcut or the PATH entry could not be added."
            ),
            DONE_WITH_NOTES => {
                "Uproot was removed, but part of it could not be: see Apps & Features and the Start menu.".into()
            }
            NOT_ELEVATED => "The elevated step did not get administrator rights.".into(),
            BAD_SOURCE => "This copy of Uproot cannot be installed: it is not a complete published build.".into(),
            _ if install => "Installing Uproot failed.".into(),
            _ => "Removing Uproot failed.".into(),
        }
    }
}

/// Opens a file an install copies in.
pub type OpenSource = Box<dyn Fn() -> io::Result<Box<dyn Read>> + Send + Sync>;

/// One file an install copies in, by name, with a way to read it: from a folder, or from the
/// setup program's own payload.
pub struct InstallSource {
    pub name: String,
    pub open: OpenSource,
}

impl InstallSource {
    pub fn new(name: impl Into<String>, open: impl Fn() -> io::Result<Box<dyn Read>> + Send + Sync + 'static) -> Self {
        Self { name: name.into(), open: Box::new(open) }
    }
}

impl fmt::Debug for InstallSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallSource").field("name", &self.name).finish_non_exhaustive()
    }
}

/// What an install or removal did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallOutcome {
    pub succeeded: bool,
    pub message: String,
    /// What did not work in a run that otherwise did: the shortcut, the PATH entry.
    pub notes: Vec<String>,
}

impl InstallOutcome {
    pub fn new(succeeded: bool, message: impl Into<String>) -> Self {
        Self { succeeded, message: message.into(), notes: Vec::new() }
    }

    pub fn with_notes(mut self, notes: Vec<String>) -> Self {
        self.notes = notes;
        self
    }

    /// The exit code the elevated half reports this with.
    pub fn exit_code(&self) -> i32 {
        if !self.succeeded {
            exit_codes::FAILED
        } else if !self.notes.is_empty() {
            exit_codes::DONE_WITH_NOTES
        } else {
            exit_codes::DONE
        }
    }
}

fn fail(message: impl Into<String>) -> InstallOutcome {
    InstallOutcome::new(false, message)
}

/// The copy installed for everyone, as found on this PC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledCopy {
    pub executable_path: String,
    pub build: Option<BuildInfo>,
}

/// Where an install puts each of its parts. [`InstallLayout::for_this_machine`] is the real one;
/// tests supply a temporary folder and keys under HKCU, so everything but the administrator check
/// can be run without rights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallLayout {
    pub folder: String,
    pub shortcut_path: String,
    pub uninstall_hive: Hive,
    pub uninstall_key_path: String,
    pub environment_hive: Hive,
    pub environment_key_path: String,
    /// Tell running programs PATH changed. Off in tests: the broadcast can wait on hung windows.
    pub broadcast: bool,
}

impl InstallLayout {
    /// Program Files, the all-users Start menu and HKLM.
    pub fn for_this_machine() -> &'static InstallLayout {
        static LAYOUT: OnceLock<InstallLayout> = OnceLock::new();
        LAYOUT.get_or_init(|| InstallLayout {
            folder: folder(),
            shortcut_path: win::join(&win::folder(win::Folder::CommonPrograms), "Uproot.lnk"),
            uninstall_hive: Hive::LocalMachine,
            uninstall_key_path: UNINSTALL_KEY_PATH.into(),
            environment_hive: Hive::LocalMachine,
            environment_key_path: ENVIRONMENT_KEY_PATH.into(),
            broadcast: true,
        })
    }

    pub fn app_path(&self) -> String {
        win::join(&self.folder, APP_FILE)
    }

    pub fn cli_path(&self) -> String {
        win::join(&self.folder, CLI_FILE)
    }
}

/// C:\Program Files\Uproot.
pub fn folder() -> String {
    win::join(&win::folder(win::Folder::ProgramFiles), "Uproot")
}

// ---- What is there ------------------------------------------------------------------------

/// The copy installed for everyone, or None when there is none.
pub fn find_installed() -> Option<InstalledCopy> {
    find_installed_in(InstallLayout::for_this_machine())
}

pub(crate) fn find_installed_in(layout: &InstallLayout) -> Option<InstalledCopy> {
    let key = open_key(layout.uninstall_hive, &layout.uninstall_key_path, KEY_READ).ok()?;
    let name = reg_value::get_string(&key, "DisplayName")?;
    if name.trim().is_empty() {
        return None;
    }

    let app = layout.app_path();
    if !Path::new(&app).is_file() {
        return None;
    }
    Some(InstalledCopy { build: BuildInfo::from_file(&app), executable_path: app })
}

/// The Uproot.exe this process belongs to: itself, or the one beside uproot.com.
pub fn current_app_path() -> Option<String> {
    if let Some(process) = elevation::current_executable()
        && eq_ic(win::file_name(&process), APP_FILE)
    {
        return Some(process);
    }

    let beside = win::join(&win::app_base_directory(), APP_FILE);
    Path::new(&beside).is_file().then_some(beside)
}

/// True when this process runs from the installed folder.
pub fn is_running_installed() -> bool {
    elevation::current_executable().is_some_and(|process| {
        win::parent(&process).is_some_and(|directory| path_rules::same_path(directory, &folder()))
    })
}

/// Whether `program` is Uproot's own Apps & Features entry.
pub fn is_this_program(program: &InstalledProgram) -> bool {
    program.key.hive == Hive::LocalMachine && eq_ic(&program.key.sub_key, UNINSTALL_KEY_PATH)
}

/// Why the files in `folder` cannot be installed, or None when they can: both executables there,
/// published as single files, and the same build.
pub fn problem_with_folder(folder: &str) -> Option<String> {
    let folder = folder.trim_end_matches('\\');

    for name in [APP_FILE, CLI_FILE] {
        let path = win::join(folder, name);
        if !Path::new(&path).is_file() {
            return Some(format!(
                "{name} is not in {folder}. Install from a folder holding both {APP_FILE} and {CLI_FILE}, as the release zip does."
            ));
        }
        if is_link(&path) {
            return Some(format!("{path} is a link, not a file."));
        }
    }

    // A build run from Visual Studio or dotnet build is an apphost and a pile of DLLs beside it;
    // copying the two executables alone would install something that cannot start.
    if ["Uproot.dll", "uproot-cli.dll"].iter().any(|dll| Path::new(&win::join(folder, dll)).is_file()) {
        return Some(
            "This is a development build. Install from a published build (publish.ps1, or a release zip).".into(),
        );
    }

    problem_with_builds(&win::join(folder, APP_FILE), &win::join(folder, CLI_FILE))
}

fn problem_with_builds(app: &str, cli: &str) -> Option<String> {
    let (Some(app_build), Some(cli_build)) = (BuildInfo::from_file(app), BuildInfo::from_file(cli)) else {
        return Some("The version of Uproot.exe or uproot.com could not be read.".into());
    };

    if !app_build.is_same_build(&cli_build) {
        return Some(format!(
            "Uproot.exe is {} but uproot.com is {}; a half-copied folder is not installed.",
            app_build.display(),
            cli_build.display()
        ));
    }
    None
}

/// The two executables in `folder`, to install from.
pub fn from_folder(folder: &str) -> Vec<InstallSource> {
    [APP_FILE, CLI_FILE]
        .into_iter()
        .map(|name| {
            let path = win::join(folder, name);
            InstallSource::new(name, move || Ok(Box::new(File::open(&path)?) as Box<dyn Read>))
        })
        .collect()
}

// ---- Installing ---------------------------------------------------------------------------

/// Installs for everyone. Must run elevated.
pub fn install_for_everyone(files: &[InstallSource]) -> InstallOutcome {
    if !elevation::is_current_process_elevated() {
        return fail("Installing for everyone needs administrator rights.");
    }
    install(files, InstallLayout::for_this_machine())
}

/// Copies the files in and registers them. With no files — run from the installed folder itself —
/// it only puts the registration, shortcut and PATH entry right again.
pub(crate) fn install(files: &[InstallSource], layout: &InstallLayout) -> InstallOutcome {
    let folder = &layout.folder;

    let copied = (|| -> io::Result<Option<String>> {
        if Path::new(folder).is_dir() && is_link(folder) {
            return Ok(Some(format!("{folder} is a link, so nothing was installed into it.")));
        }

        fs::create_dir_all(folder)?;
        remove_replaced(folder);

        if files.is_empty() { Ok(None) } else { stage(files, folder) }
    })();

    match copied {
        Ok(None) => {}
        Ok(Some(problem)) => return fail(problem),
        Err(error) => return fail(format!("Could not write to {folder}: {error}")),
    }

    let app = layout.app_path();
    if !Path::new(&app).is_file() {
        return fail(format!("{app} is missing, so there is nothing to register."));
    }

    let build = BuildInfo::from_file(&app);

    if let Some(problem) = register(layout, build.as_ref()) {
        return fail(problem);
    }

    let notes: Vec<String> = [create_shortcut(layout), add_to_path(layout)].into_iter().flatten().collect();

    let display = build.map(|b| b.display()).unwrap_or_else(|| "Uproot".into());
    InstallOutcome::new(true, format!("Installed {display} for everyone in {folder}.")).with_notes(notes)
}

/// Writes each file beside its target as .new, checks the two are one build, then moves them into
/// place. A file in use — the installed copy, still open — is renamed aside first, which Windows
/// allows for a running program, and deleted at the next restart.
fn stage(files: &[InstallSource], folder: &str) -> io::Result<Option<String>> {
    let mut staged = Vec::new();
    let result = stage_into(files, folder, &mut staged);

    // What was staged and not moved in, after a problem or an error, is not left behind.
    for (next, _) in &staged {
        let _ = fs::remove_file(next);
    }
    result
}

fn stage_into(files: &[InstallSource], folder: &str, staged: &mut Vec<(String, String)>) -> io::Result<Option<String>> {
    for file in files {
        let target = win::join(folder, &file.name);
        let next = format!("{target}.new");

        let mut input = (file.open)()?;
        let mut output = OpenOptions::new().write(true).create(true).truncate(true).share_mode(0).open(&next)?;
        staged.push((next, target));
        io::copy(&mut input, &mut output)?;
    }

    let find = |name: &str| staged.iter().find(|(_, target)| eq_ic(win::file_name(target), name)).cloned();
    let (Some((app, _)), Some((cli, _))) = (find(APP_FILE), find(CLI_FILE)) else {
        return Ok(Some(format!("An install needs both {APP_FILE} and {CLI_FILE}.")));
    };

    if let Some(mismatch) = problem_with_builds(&app, &cli) {
        return Ok(Some(mismatch));
    }

    for (next, target) in staged.iter() {
        move_in(next, target)?;
    }
    staged.clear();
    Ok(None)
}

fn move_in(next: &str, target: &str) -> io::Result<()> {
    if move_file(next, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED).is_ok() {
        return Ok(());
    }

    let aside = format!("{target}.replaced-{}", utc_ticks());
    move_file(target, &aside, MOVEFILE_COPY_ALLOWED)?;
    move_file(next, target, MOVEFILE_COPY_ALLOWED)?;
    delete_at_restart(&aside);
    Ok(())
}

/// Files an earlier update renamed aside, now that nothing should be running from them.
fn remove_replaced(folder: &str) {
    for file in replaced_files(folder) {
        let _ = fs::remove_file(file);
    }
}

/// The files in `folder` an update renamed aside: *.replaced-*.
fn replaced_files(folder: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };

    entries
        .flatten()
        .filter(|entry| entry.metadata().is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY.0 == 0))
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .filter(|name| contains_ic(name, ".replaced-"))
        .map(|name| win::join(folder, &name))
        .collect()
}

/// Writes the Apps & Features entry, value for value as the C# build writes it.
pub(crate) fn register(layout: &InstallLayout, build: Option<&BuildInfo>) -> Option<String> {
    let write = || -> io::Result<()> {
        let key = create_key(layout.uninstall_hive, &layout.uninstall_key_path)?;
        let app_path = layout.app_path();
        let app = quote(&app_path);

        key.set_value("DisplayName", &"Uproot")?;
        key.set_value("Publisher", &"Uproot")?;
        key.set_value("DisplayVersion", &build.unwrap_or(BuildInfo::current()).dotted_version())?;
        key.set_value("InstallLocation", &layout.folder)?;
        key.set_value("DisplayIcon", &format!("{app_path},0"))?;
        key.set_value("UninstallString", &format!("{app} self-uninstall"))?;
        key.set_value("QuietUninstallString", &format!("{app} self-uninstall --quiet"))?;
        key.set_value("InstallDate", &chrono::Local::now().format("%Y%m%d").to_string())?;

        // Modify and Repair would need an installer to run; reinstalling is the repair.
        key.set_value("NoModify", &1u32)?;
        key.set_value("NoRepair", &1u32)?;

        let bytes: u64 = [app_path, layout.cli_path()]
            .iter()
            .filter_map(|file| fs::metadata(file).ok())
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len())
            .sum();
        key.set_value("EstimatedSize", &((bytes / 1024) as u32))?;

        Ok(())
    };

    write().err().map(|error| format!("Could not add Uproot to Apps & Features: {error}"))
}

fn create_shortcut(layout: &InstallLayout) -> Option<String> {
    if let Some(parent) = win::parent(&layout.shortcut_path)
        && let Err(error) = fs::create_dir_all(parent)
    {
        return Some(format!("Could not add the Start menu shortcut: {error}"));
    }

    let _com = com::initialize();
    let save = || -> windows::core::Result<()> {
        let app = win::wide(&layout.app_path());
        let folder = win::wide(&layout.folder);
        let description = win::wide("Uninstall programs, then remove what their uninstallers leave behind");
        let path = win::wide(&layout.shortcut_path);

        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(PCWSTR(app.as_ptr()))?;
            link.SetWorkingDirectory(PCWSTR(folder.as_ptr()))?;
            link.SetDescription(PCWSTR(description.as_ptr()))?;
            link.SetIconLocation(PCWSTR(app.as_ptr()), 0)?;
            link.cast::<IPersistFile>()?.Save(PCWSTR(path.as_ptr()), true)
        }
    };

    save().err().map(|error| format!("Could not add the Start menu shortcut: {}", error.message()))
}

/// Adds the folder to the end of PATH, unless it is there already, keeping the value's type.
fn add_to_path(layout: &InstallLayout) -> Option<String> {
    let update = || -> io::Result<()> {
        let key = create_key(layout.environment_hive, &layout.environment_key_path)?;
        let current = reg_value::get_raw_string(&key, "Path");
        let kind = match current {
            None => RegType::REG_EXPAND_SZ,
            Some(_) => key.get_raw_value("Path")?.vtype,
        };

        let updated = environment_path::with(current.as_deref(), &layout.folder);
        if current.as_deref() == Some(updated.as_str()) {
            return Ok(());
        }

        set_string(&key, "Path", &updated, kind)?;
        if layout.broadcast {
            environment_path::broadcast();
        }
        Ok(())
    };

    update().err().map(|error| format!("Could not add {} to PATH: {error}", layout.folder))
}

// ---- Removing -----------------------------------------------------------------------------

/// Removes the install for everyone. Must run elevated.
pub fn uninstall_for_everyone() -> InstallOutcome {
    if !elevation::is_current_process_elevated() {
        return fail("Removing Uproot needs administrator rights.");
    }
    uninstall(InstallLayout::for_this_machine(), true)
}

/// Takes away what [`install`] added, and nothing else: the entry, the shortcut, the PATH entry,
/// and the folder's own files. Files still in use — this process, when it runs from there — are
/// deleted once it exits, by a PowerShell loop started for the purpose.
pub(crate) fn uninstall(layout: &InstallLayout, clean_up_after_exit: bool) -> InstallOutcome {
    let mut notes = Vec::new();

    if let Err(error) = delete_key_tree(layout.uninstall_hive, &layout.uninstall_key_path) {
        return fail(format!("Could not remove the Apps & Features entry: {error}"));
    }

    if Path::new(&layout.shortcut_path).is_file()
        && let Err(error) = fs::remove_file(&layout.shortcut_path)
    {
        notes.push(format!("Could not remove the Start menu shortcut: {error}"));
    }

    notes.extend(remove_from_path(layout));

    let folder = &layout.folder;
    let mut waiting = false;

    if Path::new(folder).is_dir() && !is_link(folder) {
        let left = delete_own_files(folder);

        if !left.is_empty() {
            if clean_up_after_exit {
                waiting = start_cleanup_after_exit(folder);
            }
            if !waiting {
                let names: Vec<&str> = left.iter().map(|file| win::file_name(file)).collect();
                notes.push(format!("{} could not be deleted from {folder}.", names.join(", ")));
            }
        }
    }

    let message = if waiting {
        format!("Uproot was removed. Its files in {folder} go as soon as Uproot closes.")
    } else {
        "Uproot was removed.".into()
    };

    InstallOutcome::new(true, format!("{message} Backups of past removals were kept.")).with_notes(notes)
}

fn remove_from_path(layout: &InstallLayout) -> Option<String> {
    let update = || -> io::Result<()> {
        let key = match open_key(layout.environment_hive, &layout.environment_key_path, KEY_READ | KEY_WRITE) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            opened => opened?,
        };
        let Some(current) = reg_value::get_raw_string(&key, "Path") else {
            return Ok(());
        };

        let (updated, removed) = environment_path::without(&current, &layout.folder);
        if removed == 0 {
            return Ok(());
        }

        let kind = key.get_raw_value("Path")?.vtype;
        set_string(&key, "Path", &updated, kind)?;
        if layout.broadcast {
            environment_path::broadcast();
        }
        Ok(())
    };

    update().err().map(|error| format!("Could not take {} out of PATH: {error}", layout.folder))
}

/// The files an install puts in its folder, by name, and any it renamed aside.
fn own_files(folder: &str) -> Vec<String> {
    let mut files: Vec<String> =
        [APP_FILE.to_string(), CLI_FILE.into(), LOG_FILE.into(), format!("{APP_FILE}.new"), format!("{CLI_FILE}.new")]
            .iter()
            .map(|name| win::join(folder, name))
            .collect();
    files.extend(replaced_files(folder));
    files
}

/// Deletes the folder's own files, and the folder once nothing else is in it. Returns what is left
/// of them.
fn delete_own_files(folder: &str) -> Vec<String> {
    let left: Vec<String> = own_files(folder)
        .into_iter()
        .filter(|file| Path::new(file).is_file() && fs::remove_file(file).is_err())
        .collect();

    if left.is_empty() && fs::read_dir(folder).is_ok_and(|mut entries| entries.next().is_none()) {
        let _ = fs::remove_dir(folder);
    }

    left
}

/// The loop [`start_cleanup_after_exit`] runs, with the folder and names filled in.
const CLEANUP_SCRIPT: &str = r#"$dir = @DIR@
$names = @('@APP@', '@CLI@', '@LOG@', '@APP@.new', '@CLI@.new')
for ($i = 0; $i -lt 600; $i++) {
    $left = 0
    foreach ($n in $names) {
        $p = Join-Path $dir $n
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; if (Test-Path -LiteralPath $p) { $left++ } }
    }
    Get-ChildItem -LiteralPath $dir -Filter '*.replaced-*' -File -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $_.FullName) { $left++ }
    }
    if ($left -eq 0) {
        if (-not (Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue }
        break
    }
    Start-Sleep -Seconds 1
}
"#;

/// Starts Windows PowerShell, hidden, to delete the folder's own files once nothing is running
/// from them, trying each second for ten minutes. Cmdlets only, so it works under constrained
/// language mode too. The folder is Program Files\Uproot, not anything passed in.
fn start_cleanup_after_exit(folder: &str) -> bool {
    // Windows PowerShell's Remove-Item cannot find a path spelled with 8.3 short names.
    let folder = win::long_path(folder).unwrap_or_else(|| folder.to_string());
    let literal = format!("'{}'", folder.replace('\'', "''"));
    let script = CLEANUP_SCRIPT
        .replace("@DIR@", &literal)
        .replace("@APP@", APP_FILE)
        .replace("@CLI@", CLI_FILE)
        .replace("@LOG@", LOG_FILE);

    let powershell = win::join(&win::system_directory(), r"WindowsPowerShell\v1.0\powershell.exe");
    if !Path::new(&powershell).is_file() {
        return false;
    }

    // Nothing it says reaches the console of whoever ran the removal: it outlives that, and
    // would write into a shell that has moved on.
    Command::new(&powershell)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden"])
        .args(["-EncodedCommand", &store_apps::encode_command(&script)])
        .current_dir(win::system_directory())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .is_ok()
}

// ---- The elevated half --------------------------------------------------------------------

/// Runs the elevated half and waits for it: `executable` started through the administrator prompt
/// with [`INSTALL_ELEVATED_SWITCH`] or [`UNINSTALL_ELEVATED_SWITCH`]. For an install that is this
/// copy, since it is the one being installed; for a removal it is the installed copy, which only
/// administrators can change, never a copy somewhere a standard account can.
///
/// With `then_restart`, after installing, the elevated half starts the installed copy, which
/// inherits its rights: restarting as administrator by way of an install then takes one prompt,
/// not two.
pub fn run_elevated(install: bool, executable: &str, quiet: bool, then_restart: bool) -> InstallOutcome {
    let mut arguments = vec![if install { INSTALL_ELEVATED_SWITCH } else { UNINSTALL_ELEVATED_SWITCH }];
    if quiet {
        arguments.push("--quiet");
    }
    if install && then_restart {
        arguments.push(THEN_RESTART_SWITCH);
    }

    let started = uninstaller_runner::shell_execute(
        executable,
        &elevation::join_arguments(&arguments),
        Some("runas"),
        &win::system_directory(),
        SW_SHOWNORMAL,
    );

    let process = match started {
        Ok(Some(process)) => process,
        Ok(None) => return fail("The elevated step did not start."),
        Err(error) if error.is_cancelled() => {
            return fail("The administrator prompt was cancelled, so nothing changed.");
        }
        Err(error) => return fail(format!("Could not start the elevated step: {}", error.message)),
    };

    if !process.wait(ELEVATED_STEP_TIMEOUT) {
        return fail("The elevated step did not finish within five minutes.");
    }

    let code = process.exit_code().unwrap_or(exit_codes::FAILED);
    InstallOutcome::new(
        code == exit_codes::DONE || code == exit_codes::DONE_WITH_NOTES,
        exit_codes::describe(code, install),
    )
}

/// Starts the installed copy: as administrator when this process is, otherwise as you. What the
/// elevated half does after an install with [`THEN_RESTART_SWITCH`]. False when there is no
/// installed copy or it could not be started.
pub fn start_installed() -> bool {
    let Some(installed) = find_installed() else {
        return false;
    };
    uninstaller_runner::shell_execute(&installed.executable_path, "--restarted", None, &folder(), SW_SHOWNORMAL).is_ok()
}

/// Whether this process can create a file in `folder`. If it can, so can anything else running
/// as you — so a copy of Uproot there is not one to restart as administrator. The probe deletes
/// itself as it closes.
pub fn is_writable_by_you(folder: &str) -> bool {
    let probe = win::join(folder, &format!(".uproot-write-check-{}.tmp", unique_hex()));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE.0)
        .open(probe)
        .is_ok()
}

// ---- The setup log ------------------------------------------------------------------------

/// Appends a line to setup.log in the installed folder, which only administrators can write to.
pub fn log(line: &str) {
    log_in(&folder(), line);
}

/// [`log`] into `folder`, so it can be tested.
pub(crate) fn log_in(folder: &str, line: &str) {
    if !Path::new(folder).is_dir() || is_link(folder) {
        return;
    }

    let entry = format!("{}  {line}\r\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(win::join(folder, LOG_FILE)) {
        let _ = file.write_all(entry.as_bytes());
    }
}

// ---- Pieces -------------------------------------------------------------------------------

fn quote(value: &str) -> String {
    format!("\"{value}\"")
}

/// True when the path itself is a symbolic link or junction, not what it points at.
fn is_link(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
}

/// Opens a key through the 64-bit view, where the C# build, a 64-bit process, writes.
fn open_key(hive: Hive, path: &str, access: u32) -> io::Result<RegKey> {
    hive.predef().open_subkey_with_flags(path, access | KEY_WOW64_64KEY)
}

fn create_key(hive: Hive, path: &str) -> io::Result<RegKey> {
    hive.predef().create_subkey_with_flags(path, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY).map(|(key, _)| key)
}

/// Deletes a key and everything in it. A key that is not there is no error.
fn delete_key_tree(hive: Hive, path: &str) -> io::Result<()> {
    let (parent, leaf) = match path.rfind('\\') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    };

    // The rights that matter are on the key being deleted, which RegDeleteTree opens itself; the
    // parent only has to be readable, so a key that is not there is no error for anyone.
    let deleted = open_key(hive, parent, KEY_READ).and_then(|key| key.delete_subkey_all(leaf));
    match deleted {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Sets a string value of the given type: REG_SZ or REG_EXPAND_SZ.
fn set_string(key: &RegKey, name: &str, value: &str, kind: RegType) -> io::Result<()> {
    let bytes: Vec<u8> = value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    key.set_raw_value(name, &RegValue { bytes: bytes.into(), vtype: kind })
}

fn move_file(from: &str, to: &str, flags: MOVE_FILE_FLAGS) -> io::Result<()> {
    let from = win::wide(from);
    let to = win::wide(to);
    unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), flags) }.map_err(|error| {
        // A Win32 error code is in the low word of the HRESULT it was turned into.
        let code = error.code().0 as u32;
        if code & 0xFFFF_0000 == 0x8007_0000 {
            io::Error::from_raw_os_error((code & 0xFFFF) as i32)
        } else {
            io::Error::other(error.message())
        }
    })
}

/// Only for the uniquely named files renamed aside: a pending delete of Uproot.exe itself would
/// also delete a copy installed again before the restart.
fn delete_at_restart(path: &str) {
    // Tests rename files aside in a temporary folder, and never queue anything for the restart.
    if cfg!(test) {
        return;
    }
    let path = win::wide(path);
    let _ = unsafe { MoveFileExW(PCWSTR(path.as_ptr()), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

/// Now as .NET's DateTime.UtcNow.Ticks: 100-nanosecond intervals since 1 January 0001.
fn utc_ticks() -> u64 {
    const UNIX_EPOCH_TICKS: u64 = 621_355_968_000_000_000;
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    UNIX_EPOCH_TICKS + (since.as_nanos() / 100) as u64
}

/// 32 hex digits that differ on every call, as Guid.ToString("N") gives for a probe's name.
fn unique_hex() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
    format!("{nanos:016x}{:08x}{:08x}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst))
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;

    use super::*;
    use crate::installed_program::ProgramScope;
    use crate::leftover_safety::SafetyRules;
    use crate::registry_links::tests::TestKey;
    use crate::registry_location::RegistryLocation;
    use crate::{program_owner, shortcut_file};

    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn BeginUpdateResourceW(file: *const u16, delete_existing: i32) -> *mut c_void;
        fn UpdateResourceW(
            update: *mut c_void,
            kind: *const u16,
            name: *const u16,
            language: u16,
            data: *const c_void,
            size: u32,
        ) -> i32;
        fn EndUpdateResourceW(update: *mut c_void, discard: i32) -> i32;
        fn LoadLibraryExW(file: *const u16, reserved: *mut c_void, flags: u32) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }

    const BUILD: &str = "0.1.0+57.abc1234";
    const NEWER_BUILD: &str = "0.1.0+58.def5678";

    /// A VS_VERSIONINFO resource whose FileVersion and ProductVersion strings are `version`.
    fn version_resource(version: &str) -> Vec<u8> {
        fn text(value: &str) -> Vec<u8> {
            value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
        }
        fn pad(out: &mut Vec<u8>) {
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        }
        fn block(key: &str, value: &[u8], value_length: u16, is_text: bool, children: &[Vec<u8>]) -> Vec<u8> {
            let mut out = vec![0u8; 6];
            out[2..4].copy_from_slice(&value_length.to_le_bytes());
            out[4..6].copy_from_slice(&u16::from(is_text).to_le_bytes());
            out.extend(text(key));
            pad(&mut out);
            out.extend_from_slice(value);
            for child in children {
                pad(&mut out);
                out.extend_from_slice(child);
            }
            let length = out.len() as u16;
            out[0..2].copy_from_slice(&length.to_le_bytes());
            out
        }

        let string = |name: &str| {
            let value = text(version);
            block(name, &value, (value.len() / 2) as u16, true, &[])
        };
        let table = block("040904B0", &[], 0, true, &[string("FileVersion"), string("ProductVersion")]);
        let strings = block("StringFileInfo", &[], 0, true, &[table]);
        let translation = block("Translation", &[0x09, 0x04, 0xB0, 0x04], 4, false, &[]);
        let variables = block("VarFileInfo", &[], 0, true, &[translation]);

        // VS_FIXEDFILEINFO: signature, structure version, then versions, flags and type left plain.
        let fixed: Vec<u8> = [0xFEEF_04BDu32, 0x0001_0000, 0, 0, 0, 0, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        block("VS_VERSION_INFO", &fixed, 52, false, &[strings, variables])
    }

    /// Writes a small Windows program at `path` with its resources replaced by a version resource
    /// naming `build`. Two files of one build stand in for Uproot.exe and uproot.com: the install
    /// checks versions, not what the files do.
    fn stamp(path: &str, build: &str) {
        fs::copy(win::join(&win::system_directory(), "whoami.exe"), path).unwrap();
        let data = version_resource(build);
        let name = win::wide(path);
        unsafe {
            let update = BeginUpdateResourceW(name.as_ptr(), 1);
            assert!(!update.is_null(), "{}", io::Error::last_os_error());
            let updated = UpdateResourceW(
                update,
                std::ptr::without_provenance(16), // RT_VERSION
                std::ptr::without_provenance(1),
                0x0409,
                data.as_ptr().cast(),
                data.len() as u32,
            );
            assert_ne!(updated, 0, "{}", io::Error::last_os_error());
            assert_ne!(EndUpdateResourceW(update, 0), 0, "{}", io::Error::last_os_error());
        }
        assert_eq!(BuildInfo::from_file(path).map(|b| b.identity()).as_deref(), Some(build));
    }

    /// A file mapped as a program image, as Windows maps one that is running: it can be renamed,
    /// but not replaced or deleted, until it is unmapped on drop.
    struct Running(*mut c_void);

    impl Running {
        fn map(path: &str) -> Self {
            const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x20;
            let name = win::wide(path);
            let module = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_AS_IMAGE_RESOURCE) };
            assert!(!module.is_null(), "{}", io::Error::last_os_error());
            Self(module)
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            unsafe { FreeLibrary(self.0) };
        }
    }

    /// A temporary Program Files, Start menu and Downloads, and keys under HKCU standing in for
    /// HKLM's, all deleted when dropped.
    struct Fixture {
        root: String,
        _key: TestKey,
        layout: InstallLayout,
        source: String,
    }

    impl Fixture {
        fn new() -> Self {
            // The long form of Temp, as Program Files always is: %TEMP% can be spelled with 8.3
            // short names.
            let temp = std::env::temp_dir().to_string_lossy().into_owned();
            let temp = win::long_path(&temp).unwrap_or(temp);
            let root = win::join_all(&[&temp, "uproot-install-tests", &unique_hex()]);
            let key = TestKey::new();

            let layout = InstallLayout {
                folder: win::join_all(&[&root, "Program Files", "Uproot"]),
                shortcut_path: win::join_all(&[&root, "Start Menu", "Programs", "Uproot.lnk"]),
                uninstall_hive: Hive::CurrentUser,
                uninstall_key_path: format!(r"{}\Uninstall\Uproot", key.0),
                environment_hive: Hive::CurrentUser,
                environment_key_path: format!(r"{}\Environment", key.0),
                broadcast: false,
            };

            let source = win::join_all(&[&root, "Downloads", "Uproot"]);
            fs::create_dir_all(&source).unwrap();
            stamp(&win::join(&source, APP_FILE), BUILD);
            fs::copy(win::join(&source, APP_FILE), win::join(&source, CLI_FILE)).unwrap();

            Self { root, _key: key, layout, source }
        }

        fn sources(&self) -> Vec<InstallSource> {
            from_folder(&self.source)
        }

        fn uninstall_key(&self) -> Option<RegKey> {
            open_key(self.layout.uninstall_hive, &self.layout.uninstall_key_path, KEY_READ).ok()
        }

        fn set_path(&self, value: &str, kind: RegType) {
            let key = create_key(Hive::CurrentUser, &self.layout.environment_key_path).unwrap();
            set_string(&key, "Path", value, kind).unwrap();
        }

        fn read_path(&self) -> Option<String> {
            let key = open_key(Hive::CurrentUser, &self.layout.environment_key_path, KEY_READ).ok()?;
            reg_value::get_raw_string(&key, "Path")
        }

        fn path_kind(&self) -> RegType {
            let key = open_key(Hive::CurrentUser, &self.layout.environment_key_path, KEY_READ).unwrap();
            key.get_raw_value("Path").unwrap().vtype
        }

        fn installed_files(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(&self.layout.folder)
                .map(|entries| entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            names.sort();
            names
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn exists(path: &str) -> bool {
        Path::new(path).exists()
    }

    #[test]
    fn installing_adds_the_files_an_entry_a_shortcut_and_path() {
        let f = Fixture::new();
        f.set_path(r"%SystemRoot%\system32;C:\Tools", RegType::REG_EXPAND_SZ);

        let outcome = install(&f.sources(), &f.layout);

        assert!(outcome.succeeded, "{}", outcome.message);
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
        assert_eq!(outcome.message, format!("Installed 0.1.0 (build 57) for everyone in {}.", f.layout.folder));
        assert_eq!(outcome.exit_code(), exit_codes::DONE);
        assert_eq!(f.installed_files(), [APP_FILE, CLI_FILE]);

        let target = shortcut_file::read_target(&f.layout.shortcut_path).expect("a shortcut");
        assert!(path_rules::same_path(&target, &f.layout.app_path()), "{target}");

        let key = f.uninstall_key().unwrap();
        let text = |name: &str| reg_value::get_string(&key, name);
        let app = f.layout.app_path();
        assert_eq!(text("DisplayName").as_deref(), Some("Uproot"));
        assert_eq!(text("Publisher").as_deref(), Some("Uproot"));
        assert_eq!(text("DisplayVersion").as_deref(), Some("0.1.0.57"));
        assert_eq!(text("InstallLocation"), Some(f.layout.folder.clone()));
        assert_eq!(text("DisplayIcon"), Some(format!("{app},0")));
        assert_eq!(text("UninstallString"), Some(format!("\"{app}\" self-uninstall")));
        assert_eq!(text("QuietUninstallString"), Some(format!("\"{app}\" self-uninstall --quiet")));
        let date = text("InstallDate").unwrap();
        assert!(date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()), "{date}");
        assert_eq!(key.get_raw_value("DisplayName").unwrap().vtype, RegType::REG_SZ);
        assert_eq!(reg_value::get_dword(&key, "NoModify"), Some(1));
        assert_eq!(reg_value::get_dword(&key, "NoRepair"), Some(1));
        let bytes = fs::metadata(&app).unwrap().len() + fs::metadata(f.layout.cli_path()).unwrap().len();
        assert_eq!(reg_value::get_dword(&key, "EstimatedSize"), Some((bytes / 1024) as u32));

        assert_eq!(f.read_path(), Some(format!(r"%SystemRoot%\system32;C:\Tools;{}", f.layout.folder)));
        assert_eq!(f.path_kind(), RegType::REG_EXPAND_SZ);
    }

    #[test]
    fn installing_again_adds_path_once_and_finds_the_installed_copy() {
        let f = Fixture::new();
        f.set_path(r"C:\Tools", RegType::REG_SZ);

        assert!(install(&f.sources(), &f.layout).succeeded);
        assert!(install(&f.sources(), &f.layout).succeeded);

        assert_eq!(f.read_path(), Some(format!(r"C:\Tools;{}", f.layout.folder)));
        assert_eq!(f.path_kind(), RegType::REG_SZ);

        let installed = find_installed_in(&f.layout).unwrap();
        assert_eq!(installed.executable_path, f.layout.app_path());
        assert_eq!(installed.build.map(|b| b.identity()).as_deref(), Some(BUILD));
    }

    #[test]
    fn a_new_path_value_is_expandable() {
        let f = Fixture::new();

        assert!(install(&f.sources(), &f.layout).succeeded);

        assert_eq!(f.read_path(), Some(f.layout.folder.clone()));
        assert_eq!(f.path_kind(), RegType::REG_EXPAND_SZ);
    }

    #[test]
    fn repairing_from_the_installed_folder_copies_nothing_and_puts_the_rest_back() {
        let f = Fixture::new();
        assert!(install(&f.sources(), &f.layout).succeeded);
        fs::remove_file(&f.layout.shortcut_path).unwrap();
        delete_key_tree(f.layout.uninstall_hive, &f.layout.uninstall_key_path).unwrap();

        let outcome = install(&[], &f.layout);

        assert!(outcome.succeeded, "{}", outcome.message);
        assert!(exists(&f.layout.shortcut_path));
        assert!(find_installed_in(&f.layout).is_some());
    }

    #[test]
    fn repairing_with_nothing_installed_says_so() {
        let f = Fixture::new();

        let outcome = install(&[], &f.layout);

        assert!(!outcome.succeeded);
        assert_eq!(outcome.message, format!("{} is missing, so there is nothing to register.", f.layout.app_path()));
        assert!(f.uninstall_key().is_none());
    }

    #[test]
    fn two_different_builds_are_not_installed_and_leave_nothing_behind() {
        let f = Fixture::new();
        // A different build: a half-copied folder.
        stamp(&win::join(&f.source, CLI_FILE), NEWER_BUILD);

        let outcome = install(&f.sources(), &f.layout);

        assert!(!outcome.succeeded);
        assert_eq!(
            outcome.message,
            "Uproot.exe is 0.1.0 (build 57) but uproot.com is 0.1.0 (build 58); a half-copied folder is not installed."
        );
        assert!(f.installed_files().is_empty(), "{:?}", f.installed_files());
        assert!(f.uninstall_key().is_none());
        assert!(find_installed_in(&f.layout).is_none());
    }

    #[test]
    fn an_install_needs_both_files() {
        let f = Fixture::new();
        let mut sources = f.sources();
        sources.truncate(1);

        let outcome = install(&sources, &f.layout);

        assert!(!outcome.succeeded);
        assert_eq!(outcome.message, "An install needs both Uproot.exe and uproot.com.");
        assert!(f.installed_files().is_empty(), "{:?}", f.installed_files());
    }

    #[test]
    fn a_source_that_cannot_be_read_installs_nothing() {
        let f = Fixture::new();
        let mut sources = f.sources();
        sources[1] = InstallSource::new(CLI_FILE, || Err(io::Error::other("the payload is damaged")));

        let outcome = install(&sources, &f.layout);

        assert!(!outcome.succeeded);
        assert_eq!(outcome.message, format!("Could not write to {}: the payload is damaged", f.layout.folder));
        assert!(f.installed_files().is_empty(), "{:?}", f.installed_files());
        assert!(f.uninstall_key().is_none());
    }

    #[test]
    fn a_running_copy_is_renamed_aside_and_cleared_away_next_time() {
        let f = Fixture::new();
        assert!(install(&f.sources(), &f.layout).succeeded);
        stamp(&win::join(&f.source, APP_FILE), NEWER_BUILD);
        stamp(&win::join(&f.source, CLI_FILE), NEWER_BUILD);

        let running = Running::map(&f.layout.app_path());
        let outcome = install(&f.sources(), &f.layout);

        assert!(outcome.succeeded, "{}", outcome.message);
        let installed = find_installed_in(&f.layout).unwrap();
        assert_eq!(installed.build.map(|b| b.identity()).as_deref(), Some(NEWER_BUILD));
        let replaced = replaced_files(&f.layout.folder);
        assert_eq!(replaced.len(), 1, "{:?}", f.installed_files());
        assert!(win::file_name(&replaced[0]).starts_with("Uproot.exe.replaced-"), "{replaced:?}");

        drop(running);
        assert!(install(&f.sources(), &f.layout).succeeded);
        assert_eq!(f.installed_files(), [APP_FILE, CLI_FILE]);
    }

    #[test]
    fn removing_takes_away_exactly_what_installing_added() {
        let f = Fixture::new();
        f.set_path(r"C:\Tools;C:\Other", RegType::REG_EXPAND_SZ);
        assert!(install(&f.sources(), &f.layout).succeeded);

        let outcome = uninstall(&f.layout, false);

        assert!(outcome.succeeded, "{}", outcome.message);
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
        assert_eq!(outcome.message, "Uproot was removed. Backups of past removals were kept.");
        assert!(f.uninstall_key().is_none());
        assert!(!exists(&f.layout.shortcut_path));
        assert!(!exists(&f.layout.folder));
        assert_eq!(f.read_path().as_deref(), Some(r"C:\Tools;C:\Other"));
        assert_eq!(f.path_kind(), RegType::REG_EXPAND_SZ);
        assert!(find_installed_in(&f.layout).is_none());
    }

    #[test]
    fn removing_leaves_files_it_did_not_put_there() {
        let f = Fixture::new();
        assert!(install(&f.sources(), &f.layout).succeeded);
        let stranger = win::join(&f.layout.folder, "notes.txt");
        fs::write(&stranger, "someone else's").unwrap();
        log_in(&f.layout.folder, "OK   Installed");

        assert!(uninstall(&f.layout, false).succeeded);

        assert!(exists(&stranger));
        assert_eq!(f.installed_files(), ["notes.txt"]);
    }

    #[test]
    fn the_entry_is_removed_with_anything_beneath_it() {
        let f = Fixture::new();
        assert!(install(&f.sources(), &f.layout).succeeded);
        create_key(f.layout.uninstall_hive, &format!(r"{}\Extra", f.layout.uninstall_key_path)).unwrap();

        assert!(uninstall(&f.layout, false).succeeded);

        assert!(f.uninstall_key().is_none());
    }

    #[test]
    fn removing_when_nothing_is_installed_is_not_an_error() {
        let f = Fixture::new();

        let outcome = uninstall(&f.layout, false);

        assert!(outcome.succeeded, "{}", outcome.message);
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
    }

    #[test]
    fn removing_a_running_copy_leaves_it_and_says_so() {
        let f = Fixture::new();
        assert!(install(&f.sources(), &f.layout).succeeded);
        let running = Running::map(&f.layout.app_path());

        let outcome = uninstall(&f.layout, false);
        drop(running);

        assert!(outcome.succeeded, "{}", outcome.message);
        assert_eq!(outcome.notes, [format!("Uproot.exe could not be deleted from {}.", f.layout.folder)]);
        assert_eq!(outcome.exit_code(), exit_codes::DONE_WITH_NOTES);
        assert!(f.uninstall_key().is_none());
        assert_eq!(f.installed_files(), [APP_FILE]);
    }

    #[test]
    fn a_running_copy_is_deleted_once_it_closes() {
        let f = Fixture::new();
        assert!(install(&f.sources(), &f.layout).succeeded);
        let running = Running::map(&f.layout.app_path());

        let outcome = uninstall(&f.layout, true);

        assert!(outcome.succeeded, "{}", outcome.message);
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
        assert_eq!(
            outcome.message,
            format!(
                "Uproot was removed. Its files in {} go as soon as Uproot closes. Backups of past removals were kept.",
                f.layout.folder
            )
        );

        drop(running);
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while exists(&f.layout.folder) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(250));
        }
        assert!(!exists(&f.layout.folder), "{:?}", f.installed_files());
    }

    #[test]
    fn nothing_is_installed_or_logged_through_a_linked_folder() {
        let f = Fixture::new();
        let elsewhere = win::join(&f.root, "Elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::create_dir_all(win::parent(&f.layout.folder).unwrap()).unwrap();
        let made = Command::new(win::join(&win::system_directory(), "cmd.exe"))
            .args(["/d", "/c", "mklink", "/J", &f.layout.folder, &elsewhere])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stdout));

        let outcome = install(&f.sources(), &f.layout);
        log_in(&f.layout.folder, "OK   Installed");

        assert!(!outcome.succeeded);
        assert_eq!(outcome.message, format!("{} is a link, so nothing was installed into it.", f.layout.folder));
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        assert!(f.uninstall_key().is_none());
    }

    #[test]
    fn a_folder_without_both_files_is_not_installable() {
        let f = Fixture::new();
        fs::remove_file(win::join(&f.source, CLI_FILE)).unwrap();

        let expected = format!(
            "uproot.com is not in {}. Install from a folder holding both Uproot.exe and uproot.com, as the release zip does.",
            f.source
        );
        assert_eq!(problem_with_folder(&f.source), Some(expected.clone()));
        assert_eq!(problem_with_folder(&format!(r"{}\", f.source)), Some(expected));
    }

    #[test]
    fn a_development_build_is_not_installable() {
        let f = Fixture::new();
        fs::write(win::join(&f.source, "Uproot.dll"), "").unwrap();

        assert!(problem_with_folder(&f.source).is_some_and(|p| p.contains("development build")));
    }

    #[test]
    fn files_without_a_version_are_not_installable() {
        let f = Fixture::new();
        fs::write(win::join(&f.source, CLI_FILE), "not a program").unwrap();

        assert_eq!(
            problem_with_folder(&f.source).as_deref(),
            Some("The version of Uproot.exe or uproot.com could not be read.")
        );
    }

    #[test]
    fn a_published_folder_is_installable() {
        let f = Fixture::new();

        assert_eq!(problem_with_folder(&f.source), None);
    }

    #[test]
    fn exit_codes_say_how_far_it_got() {
        assert_eq!(InstallOutcome::new(true, "").exit_code(), exit_codes::DONE);
        assert_eq!(
            InstallOutcome::new(true, "").with_notes(vec!["no shortcut".into()]).exit_code(),
            exit_codes::DONE_WITH_NOTES
        );
        assert_eq!(InstallOutcome::new(false, "").exit_code(), exit_codes::FAILED);

        for install in [true, false] {
            let mut messages: Vec<String> =
                [0, 1, 2, 64, 70].iter().map(|&c| exit_codes::describe(c, install)).collect();
            messages.sort();
            messages.dedup();
            assert_eq!(messages.len(), 5);
        }
        assert_eq!(exit_codes::describe(0, true), format!("Uproot is installed for everyone in {}.", folder()));
        assert_eq!(exit_codes::describe(99, false), "Removing Uproot failed.");
    }

    #[test]
    fn uproot_knows_its_own_entry() {
        for (key, itself) in [
            (RegistryLocation::machine(UNINSTALL_KEY_PATH), true),
            (RegistryLocation::current_user(UNINSTALL_KEY_PATH), false),
            (RegistryLocation::machine(&format!("{UNINSTALL_KEY_PATH} Tools")), false),
        ] {
            let scope = if key.hive == Hive::LocalMachine { ProgramScope::Machine } else { ProgramScope::User };
            let program = InstalledProgram { key, display_name: "Uproot".into(), scope, ..Default::default() };

            assert_eq!(is_this_program(&program), itself, "{}", program.key);
            assert_eq!(
                program_owner::why_not_here(&program).is_some_and(|why| why.contains("Uproot itself")),
                itself,
                "{}",
                program.key
            );
        }
    }

    #[test]
    fn the_install_folder_is_never_a_leftover() {
        let rules = SafetyRules::for_this_machine(&[], &[]);

        assert!(rules.own_trees.iter().any(|tree| eq_ic(tree, &folder())), "{:?}", rules.own_trees);
    }

    #[test]
    fn the_real_layout_is_program_files_and_hklm() {
        let layout = InstallLayout::for_this_machine();

        assert_eq!(layout.folder, folder());
        assert!(layout.folder.ends_with(r"Program Files\Uproot"), "{}", layout.folder);
        assert!(layout.shortcut_path.ends_with(r"\Start Menu\Programs\Uproot.lnk"), "{}", layout.shortcut_path);
        assert_eq!(layout.uninstall_hive, Hive::LocalMachine);
        assert_eq!(layout.uninstall_key_path, UNINSTALL_KEY_PATH);
        assert_eq!(layout.environment_hive, Hive::LocalMachine);
        assert_eq!(layout.environment_key_path, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
        assert!(layout.broadcast);
    }

    #[test]
    fn installing_or_removing_for_everyone_needs_administrator_rights() {
        // Only asked when not elevated: elevated, these would act on the real Program Files.
        if elevation::is_current_process_elevated() {
            return;
        }
        assert_eq!(install_for_everyone(&[]).message, "Installing for everyone needs administrator rights.");
        assert_eq!(uninstall_for_everyone().message, "Removing Uproot needs administrator rights.");
    }

    #[test]
    fn the_setup_log_gets_a_dated_line() {
        let f = Fixture::new();
        fs::create_dir_all(&f.layout.folder).unwrap();

        log_in(&f.layout.folder, "OK   Installed 0.1.0 (build 57)");
        log_in(&f.layout.folder, "FAIL Could not write");

        let text = fs::read_to_string(win::join(&f.layout.folder, LOG_FILE)).unwrap();
        let lines: Vec<&str> = text.split_terminator("\r\n").collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert!(lines[0].ends_with("  OK   Installed 0.1.0 (build 57)"), "{text:?}");
        assert!(lines[1].ends_with("  FAIL Could not write"), "{text:?}");
        let stamp = &lines[0][..19];
        assert!(chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S").is_ok(), "{stamp}");

        // No folder, no log: it is never created just to hold one.
        let missing = win::join(&f.root, "Missing");
        log_in(&missing, "OK");
        assert!(!exists(&missing));
    }

    #[test]
    fn a_folder_you_can_change_is_writable_by_you() {
        let f = Fixture::new();

        assert!(is_writable_by_you(&f.source));
        assert_eq!(fs::read_dir(&f.source).unwrap().count(), 2, "the probe deletes itself");
        assert!(!is_writable_by_you(&win::join(&f.root, "Missing")));
    }

    #[test]
    fn files_renamed_aside_are_recognised_by_name() {
        let f = Fixture::new();
        fs::write(win::join(&f.source, "Uproot.exe.replaced-638000000000000000"), "").unwrap();
        fs::write(win::join(&f.source, "uproot.com.REPLACED-1"), "").unwrap();
        fs::create_dir(win::join(&f.source, "folder.replaced-1")).unwrap();

        let mut names: Vec<String> = replaced_files(&f.source).iter().map(|p| win::file_name(p).to_string()).collect();
        names.sort();

        assert_eq!(names, ["Uproot.exe.replaced-638000000000000000", "uproot.com.REPLACED-1"]);
        assert!(utc_ticks() > 638_000_000_000_000_000);
    }
}
