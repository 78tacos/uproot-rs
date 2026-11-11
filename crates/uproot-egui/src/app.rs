//! The application: its state, the work it does in the background, and what each action does.

use std::sync::mpsc::{Receiver, Sender, channel};

use eframe::egui;
use uproot_core::cancel::Cancel;
use uproot_core::elevation;
use uproot_core::installed_program::InstalledProgram;
use uproot_core::program_inventory;
use uproot_core::program_owner;
use uproot_core::registry_location::{Hive, RegistryLocation};
use uproot_core::store_apps;
use uproot_core::uninstaller_analyzer::{self, UninstallerProfile};

use crate::main_window;
use crate::programs::Programs;
use crate::theme;

/// What background work reports back.
pub enum Message {
    Programs(Vec<InstalledProgram>),
    StoreApps(Result<Vec<InstalledProgram>, String>, Option<String>),
    Analysis(String, Box<UninstallerProfile>),
    AnalysisFailed(String, String),
    Batch(Result<Vec<UninstallerProfile>, String>),
}

/// What the window asked for; done after drawing, when nothing is borrowed.
pub enum Action {
    Refresh,
    RestartAsAdmin,
    OpenInstallFolder,
    Uninstall { leftovers_only: bool },
    UninstallSelected,
    OpenRegistryEntry,
    CopyName,
    Export,
    Restore,
    FindLeftovers,
    Install,
}

pub struct UprootApp {
    pub programs: Programs,
    pub status: String,
    pub loading: bool,
    /// The program whose analysis is being read, by id.
    pub analyzing: Option<String>,
    analysis_cancel: Cancel,
    pub preparing_batch: bool,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    ctx: egui::Context,
}

impl UprootApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let (tx, rx) = channel();
        let mut app = UprootApp {
            programs: Programs::default(),
            status: "Loading installed programs…".into(),
            loading: false,
            analyzing: None,
            analysis_cancel: Cancel::new(),
            preparing_batch: false,
            tx,
            rx,
            ctx: cc.egui_ctx.clone(),
        };
        app.load();
        app
    }

    /// Runs `work` on its own thread and hands what it returns to the window.
    fn spawn(&self, work: impl FnOnce() -> Message + Send + 'static) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            ctx.request_repaint();
        });
    }

    pub fn is_elevated(&self) -> bool {
        elevation::is_elevated()
    }

    // ---- Loading -------------------------------------------------------------

    pub fn load(&mut self) {
        if self.loading {
            return;
        }
        self.loading = true;
        self.status = "Loading installed programs…".into();
        self.spawn(|| Message::Programs(program_inventory::read_all()));
    }

    fn handle(&mut self, message: Message) {
        match message {
            Message::Programs(programs) => {
                let previous = self.programs.selected_id();
                self.programs.replace(programs);
                self.loading = false;
                self.status = if self.is_elevated() {
                    "Running as administrator: leftovers anywhere on the PC can be removed.".into()
                } else {
                    "Select a program to see how its uninstaller works. Ctrl-click or Shift-click to select several."
                        .into()
                };

                // Store apps come from PowerShell and take a second or two, so they join the list
                // when ready.
                self.programs.loading_store_apps = true;
                self.spawn(move || Message::StoreApps(store_apps::read_all(&Cancel::none()), previous));
            }

            Message::StoreApps(result, previous) => {
                self.programs.loading_store_apps = false;
                match result {
                    Ok(apps) => self.programs.add_store_apps(apps, previous.as_deref()),
                    Err(error) => self.status = format!("Could not list Microsoft Store apps: {error}"),
                }
            }

            Message::Analysis(id, analysis) => {
                if self.analyzing.as_deref() == Some(id.as_str()) {
                    self.analyzing = None;
                }
                if let Some(row) = self.programs.rows.iter_mut().find(|r| r.id() == id) {
                    row.apply_analysis(&analysis);
                }
                self.programs.analyses.insert(id, *analysis);
            }

            Message::AnalysisFailed(id, error) => {
                if self.analyzing.as_deref() == Some(id.as_str()) {
                    self.analyzing = None;
                    self.status = error;
                }
            }

            Message::Batch(result) => {
                self.preparing_batch = false;
                match result {
                    Ok(analyses) => {
                        self.status.clear();
                        for analysis in &analyses {
                            let id = uproot_core::text::fold(&analysis.program.id());
                            if let Some(row) = self.programs.rows.iter_mut().find(|r| r.id() == id) {
                                row.apply_analysis(analysis);
                            }
                            self.programs.analyses.insert(id, analysis.clone());
                        }
                        self.open_session(analyses, false);
                    }
                    Err(error) => self.status = format!("Could not examine them all: {error}"),
                }
            }
        }
    }

    /// Analyses whichever program is selected, unless it already has been.
    fn analyze_selected(&mut self) {
        let Some(row) = self.programs.selected_row() else { return };
        let id = row.id().to_string();
        if self.programs.analyses.contains_key(&id) || self.analyzing.as_deref() == Some(id.as_str()) {
            return;
        }

        self.analysis_cancel.cancel();
        self.analysis_cancel = Cancel::new();
        let cancel = self.analysis_cancel.clone();
        let program = row.program.clone();
        let name = program.display_name.clone();
        self.analyzing = Some(id.clone());

        self.spawn(move || match uninstaller_analyzer::analyze(&program, &cancel) {
            Ok(analysis) => Message::Analysis(id, Box::new(analysis)),
            Err(_) => Message::AnalysisFailed(id, format!("Stopped analysing {name}.")),
        });
    }

    // ---- Actions ---------------------------------------------------------------

    fn act(&mut self, action: Action) {
        match action {
            Action::Refresh => self.load(),
            Action::RestartAsAdmin => self.restart_as_admin(),
            Action::OpenInstallFolder => self.open_install_folder(),
            Action::Uninstall { leftovers_only } => self.request_session(leftovers_only),
            Action::UninstallSelected => self.uninstall_selected(),
            Action::OpenRegistryEntry => self.open_registry_entry(),
            Action::CopyName => self.copy_name(),
            Action::Export => self.export(),
            Action::Restore | Action::FindLeftovers | Action::Install => {
                self.status = "Not in this build yet.".into();
            }
        }
    }

    fn request_session(&mut self, leftovers_only: bool) {
        let Some(analysis) = self.programs.analysis_of_selected().cloned() else { return };

        // Elevated as an account other than the person signed in, the signed-in person's own
        // per-user programs would be uninstalled as the wrong account, so they are refused here.
        if let Some(reason) = program_owner::why_not_here(&analysis.program) {
            self.status = reason;
            return;
        }

        self.open_session(vec![analysis], leftovers_only);
    }

    /// Analyses every selected program, then opens one session that uninstalls them in turn.
    fn uninstall_selected(&mut self) {
        if self.programs.selected.len() < 2 || self.preparing_batch {
            return;
        }

        let programs: Vec<InstalledProgram> =
            self.programs.selected.iter().map(|&i| self.programs.rows[i].program.clone()).collect();

        if let Some(blocked) = programs.iter().find_map(program_owner::why_not_here) {
            self.status = format!("Nothing was started. {blocked}");
            return;
        }

        self.preparing_batch = true;
        self.status = format!("Examining {} uninstallers…", programs.len());
        let cached: Vec<Option<UninstallerProfile>> =
            programs.iter().map(|p| self.programs.analyses.get(&uproot_core::text::fold(&p.id())).cloned()).collect();

        self.spawn(move || {
            let mut analyses = Vec::new();
            for (program, cached) in programs.iter().zip(cached) {
                match cached {
                    Some(analysis) => analyses.push(analysis),
                    None => match uninstaller_analyzer::analyze(program, &Cancel::none()) {
                        Ok(analysis) => analyses.push(analysis),
                        Err(_) => return Message::Batch(Err("stopped".into())),
                    },
                }
            }
            Message::Batch(Ok(analyses))
        });
    }

    fn open_session(&mut self, analyses: Vec<UninstallerProfile>, leftovers_only: bool) {
        let names: Vec<&str> = analyses.iter().map(|a| a.program.display_name.as_str()).collect();
        let what = if leftovers_only { "leftover scan" } else { "uninstall" };
        self.status = format!("The {what} window is not in this build yet ({}).", names.join(", "));
    }

    fn restart_as_admin(&mut self) {
        let outcome = elevation::relaunch_as_administrator(None);
        self.status = outcome.message;
        if outcome.started {
            self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn open_install_folder(&mut self) {
        let Some(folder) = self.programs.analysis_of_selected().and_then(|a| a.install_location.clone()) else {
            return;
        };
        if !std::path::Path::new(&folder).is_dir() {
            return;
        }
        if let Err(error) = std::process::Command::new("explorer.exe").arg(&folder).spawn() {
            self.status = format!("Could not open {folder}: {error}");
        }
    }

    /// Registry Editor opens wherever it was last closed, which it remembers in LastKey, so
    /// setting that first is the documented-by-convention way to point it somewhere. It only takes
    /// effect if Registry Editor is not already open.
    fn open_registry_entry(&mut self) {
        let Some(row) = self.programs.selected_row() else { return };
        if row.program.is_store_app() {
            return;
        }
        open_registry_editor_at(&row.program.key);
    }

    fn copy_name(&mut self) {
        let Some(row) = self.programs.selected_row() else { return };
        let text = match &row.program.display_version {
            Some(version) => format!("{} {version}", row.name()),
            None => row.name().to_string(),
        };
        self.status = format!("Copied \"{}\".", row.name());
        self.ctx.copy_text(text);
    }

    fn export(&mut self) {
        let today = chrono_like_today();
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export the program list")
            .set_file_name(format!("Installed programs {today}.csv"))
            .add_filter("CSV file (*.csv)", &["csv"])
            .save_file()
        else {
            return;
        };

        // UTF-8 with a byte order mark, so Excel opens names with accents correctly.
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(self.programs.export_csv().as_bytes());
        match std::fs::write(&path, bytes) {
            Ok(()) => self.status = format!("Exported {} programs to {}.", self.programs.visible.len(), path.display()),
            Err(error) => {
                rfd::MessageDialog::new()
                    .set_title("Export the program list")
                    .set_description(format!("Could not save the list: {error}"))
                    .set_level(rfd::MessageLevel::Warning)
                    .show();
            }
        }
    }
}

/// Today as yyyy-MM-dd, in local time.
fn chrono_like_today() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

pub fn open_registry_editor_at(key: &RegistryLocation) {
    let hive = match key.hive {
        Hive::LocalMachine => "HKEY_LOCAL_MACHINE",
        Hive::CurrentUser => "HKEY_CURRENT_USER",
        Hive::Users => "HKEY_USERS",
        Hive::ClassesRoot => "HKEY_CLASSES_ROOT",
    };

    let applet = RegistryLocation::current_user(r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit");
    if let Ok((key_handle, _)) = Hive::CurrentUser.predef().create_subkey(&applet.sub_key) {
        let _ = key_handle.set_value("LastKey", &format!(r"Computer\{hive}\{}", key.sub_key));
    }
    // Declining the administrator prompt lands in the error; nothing to report.
    let _ = elevation::start_elevated("regedit.exe", &["-m"], None);
}

impl eframe::App for UprootApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(message) = self.rx.try_recv() {
            self.handle(message);
        }

        let actions = main_window::show(self, ui);
        for action in actions {
            self.act(action);
        }

        self.analyze_selected();
    }
}
