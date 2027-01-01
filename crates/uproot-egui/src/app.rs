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
use crate::restore::{self, RestoreState};
use crate::search_dialog::{self, SearchDialog};
use crate::session::{SessionState, Step};
use crate::session_window;
use crate::theme;

/// What background work reports back.
pub enum Message {
    Programs(Vec<InstalledProgram>),
    StoreApps(Result<Vec<InstalledProgram>, String>, Option<String>),
    Analysis(String, Box<UninstallerProfile>),
    AnalysisFailed(String, String),
    Batch(Result<Vec<UninstallerProfile>, String>),
    /// A program that is no longer listed, analysed for a leftover scan.
    Search(Box<UninstallerProfile>),
}

/// What the window asked for; done after drawing, when nothing is borrowed.
pub enum Action {
    Refresh,
    RestartAsAdmin,
    OpenInstallFolder,
    Uninstall { leftovers_only: bool },
    UninstallSelected,
    ToggleCart(String),
    AddSelectedToCart,
    RemoveFromCart(String),
    ClearCart,
    ToggleCartPanel,
    InspectCartItem(String),
    UninstallCart,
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
    /// Whether the expanded uninstall cart drawer is open.
    pub cart_open: bool,
    /// The program whose analysis is being read, by id.
    pub analyzing: Option<String>,
    analysis_cancel: Cancel,
    pub preparing_batch: bool,
    /// The uninstall window, while one is open.
    session: Option<OpenSession>,
    /// Restore removed items, while it is open.
    restore: Option<RestoreState>,
    /// Find leftovers of a removed program, while it is open.
    search: Option<SearchDialog>,
    /// Installing this copy for everyone, when that would change anything.
    pub install_offer: Option<crate::install_flow::InstallOffer>,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    ctx: egui::Context,
}

struct OpenSession {
    state: SessionState,
    /// The window title last set, so it is only sent when it changes.
    title: String,
}

impl UprootApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let (tx, rx) = channel();
        let mut app = UprootApp {
            programs: Programs::default(),
            status: "Loading installed programs…".into(),
            loading: false,
            cart_open: false,
            analyzing: None,
            analysis_cancel: Cancel::new(),
            preparing_batch: false,
            session: None,
            restore: None,
            search: None,
            install_offer: crate::install_flow::install_offer(),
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
                    Ok(apps) => {
                        self.programs.add_store_apps(apps, previous.as_deref());
                        self.programs.prune_cart();
                        if self.programs.cart_rows().is_empty() {
                            self.cart_open = false;
                        }
                    }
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

            Message::Search(analysis) => {
                self.preparing_batch = false;
                self.status.clear();
                self.open_session(vec![*analysis], true);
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
            Action::ToggleCart(id) => self.toggle_cart(&id),
            Action::AddSelectedToCart => self.add_selected_to_cart(),
            Action::RemoveFromCart(id) => self.remove_from_cart(&id),
            Action::ClearCart => {
                self.programs.cart_clear();
                self.cart_open = false;
                self.status = "Cleared the uninstall cart.".into();
            }
            Action::ToggleCartPanel => self.cart_open = !self.cart_open,
            Action::InspectCartItem(id) => {
                self.programs.reveal_and_select(&id);
            }
            Action::UninstallCart => self.uninstall_cart(),
            Action::OpenRegistryEntry => self.open_registry_entry(),
            Action::CopyName => self.copy_name(),
            Action::Export => self.export(),
            Action::Restore => self.restore = Some(RestoreState::new(&self.ctx)),
            Action::FindLeftovers => self.search = Some(SearchDialog::default()),
            Action::Install => {
                // Installs this copy for everyone, then offers to carry on from the installed one:
                // that is the copy the Start menu opens, and the one that restarts as administrator.
                if crate::install_flow::install(true, false) && crate::install_flow::offer_installed_copy() {
                    self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                self.install_offer = crate::install_flow::install_offer();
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
        self.uninstall_programs(programs);
    }

    fn toggle_cart(&mut self, id: &str) {
        let name = self.programs.rows.iter().find(|r| r.id() == id).map(|r| r.name().to_string());
        let added = self.programs.cart_toggle(id);
        if self.programs.cart_rows().is_empty() {
            self.cart_open = false;
        }
        if let Some(name) = name {
            self.status = if added {
                format!("Added \"{name}\" to the uninstall cart.")
            } else {
                format!("Removed \"{name}\" from the uninstall cart.")
            };
        }
    }

    fn add_selected_to_cart(&mut self) {
        let added = self.programs.cart_add_selected();
        self.status = if added == 0 {
            "Everything selected is already in the uninstall cart.".into()
        } else if added == 1 {
            "Added 1 program to the uninstall cart.".into()
        } else {
            format!("Added {added} programs to the uninstall cart.")
        };
    }

    fn remove_from_cart(&mut self, id: &str) {
        let name = self.programs.rows.iter().find(|r| r.id() == id).map(|r| r.name().to_string());
        if self.programs.cart_remove(id)
            && let Some(name) = name
        {
            self.status = format!("Removed \"{name}\" from the uninstall cart.");
        }
        if self.programs.cart_rows().is_empty() {
            self.cart_open = false;
        }
    }

    fn uninstall_cart(&mut self) {
        if self.preparing_batch {
            return;
        }
        let programs = self.programs.cart_programs();
        if programs.is_empty() {
            return;
        }
        self.uninstall_programs(programs);
    }

    /// Analyses each program, then opens one session that uninstalls them in turn.
    fn uninstall_programs(&mut self, programs: Vec<InstalledProgram>) {
        if programs.is_empty() || self.preparing_batch {
            return;
        }

        if let Some(blocked) = programs.iter().find_map(program_owner::why_not_here) {
            self.status = format!("Nothing was started. {blocked}");
            return;
        }

        self.preparing_batch = true;
        self.status = if programs.len() == 1 {
            format!("Examining {}…", programs[0].display_name)
        } else {
            format!("Examining {} uninstallers…", programs.len())
        };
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

    /// Opens the uninstall flow for one program or several. It takes over the window until it is
    /// closed, as the WPF version's modal dialog did: the program list behind it goes stale the
    /// moment an uninstaller runs, and is reloaded when the session closes.
    ///
    /// It is a page of the main window rather than a window of its own because eframe gives only
    /// its main window to screen readers; a second window would be invisible to them.
    fn open_session(&mut self, analyses: Vec<UninstallerProfile>, leftovers_only: bool) {
        self.status.clear();
        self.session =
            Some(OpenSession { state: SessionState::new(&self.ctx, analyses, leftovers_only), title: String::new() });
    }

    /// Draws the uninstall session, and closes it when asked — after confirming, when it is busy.
    fn show_session(&mut self, ui: &mut egui::Ui) {
        let Some(open) = &mut self.session else { return };
        open.state.poll();

        let title = open.state.title();
        if title != open.title {
            self.ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            open.title = title;
        }

        let requests = session_window::show(&mut open.state, ui);
        let state = &mut open.state;
        if state.is_busy() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
        }

        // The window's own close button quits Uproot; while work is under way, only once that is
        // confirmed. Close in the session goes back to the list.
        let quitting = ui.input(|i| i.viewport().close_requested());
        if !quitting && !requests.close && !state.exit_requested {
            return;
        }

        // Stopping mid-way is allowed but not silently: the uninstaller carries on regardless, and
        // a removal stopped part-way leaves some items gone and others not.
        if state.is_busy() && !state.exit_requested {
            let message = if state.step == Step::Running {
                "The uninstaller is still running and will carry on without Uproot. Close anyway? Leftovers will not                  be scanned for."
            } else {
                "Stop and close? Anything already removed stays removed."
            };
            if !session_window::confirm(&state.title(), message, rfd::MessageLevel::Info) {
                if quitting {
                    self.ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                }
                return;
            }
            state.stop_waiting();
            state.cancel_work();
        }

        let exit = state.exit_requested;
        let changed = state.changed_anything;
        self.session = None;
        self.ctx.send_viewport_cmd(egui::ViewportCommand::Title("Uproot".into()));

        if exit {
            self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if changed && !quitting {
            self.load();
        }
    }

    fn restart_as_admin(&mut self) {
        let outcome = crate::install_flow::restart_as_administrator();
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

impl UprootApp {
    /// Starts a leftover search for a program that is no longer listed.
    fn search_by_name(&mut self, name: String, publisher: Option<String>, folder: Option<String>) {
        self.preparing_batch = true;
        self.status = format!("Examining {name}…");
        self.spawn(move || {
            let program = InstalledProgram::for_name(&name, publisher.as_deref(), folder.as_deref());
            match uninstaller_analyzer::analyze(&program, &Cancel::none()) {
                Ok(analysis) => Message::Search(Box::new(analysis)),
                Err(_) => Message::Batch(Err("stopped".into())),
            }
        });
    }

    fn show_restore(&mut self, ui: &mut egui::Ui) {
        let Some(state) = &mut self.restore else { return };
        let close = restore::show(state, ui);
        let exit = state.exit_requested;
        if close || exit {
            self.restore = None;
            if exit {
                self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                // Putting things back can put programs back in the list.
                self.load();
            }
        }
    }
}

impl eframe::App for UprootApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(message) = self.rx.try_recv() {
            self.handle(message);
        }

        if self.session.is_some() {
            self.show_session(ui);
        } else if self.restore.is_some() {
            self.show_restore(ui);
        } else {
            let actions = main_window::show(self, ui);
            for action in actions {
                self.act(action);
            }

            if let Some(dialog) = &mut self.search {
                match dialog.show(ui) {
                    search_dialog::Outcome::Open => {}
                    search_dialog::Outcome::Cancel => self.search = None,
                    search_dialog::Outcome::Search { name, publisher, folder } => {
                        self.search = None;
                        self.search_by_name(name, publisher, folder);
                    }
                }
            }
        }

        self.analyze_selected();
    }
}
