//! One uninstall, start to finish — or several in a row: choose how hard to look, run each
//! program's own uninstaller, review what they left, remove what is chosen, and undo it if need
//! be. The state and the work; `session_window` draws it.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use eframe::egui;
use uproot_core::cancel::Cancel;
use uproot_core::elevation::{self, AccountContext};
use uproot_core::installed_program::{InstalledProgram, ProgramScope, short_account};
use uproot_core::leftover_item::{self, LeftoverConfidence, LeftoverItem, LeftoverScanOptions, ScanMode};
use uproot_core::leftover_remover::{RemovalOptions, RemovalReport, RemovalStatus};
use uproot_core::removal_restorer::{RemovalHistory, RestoreReport, RestoreStatus};
use uproot_core::restore_point;
use uproot_core::sizes;
use uproot_core::uninstall_session::{self, UninstallSession};
use uproot_core::uninstaller_analyzer::{AnalysisFinding, FindingTone, UninstallerProfile};

use crate::programs::Chip;
use crate::theme::Tone;

pub const PROTECTED_GROUP: &str = "Protected — found but kept";

/// Groups larger than this start collapsed.
const SMALL_GROUP: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Options,
    Running,
    Scanning,
    Results,
    Removing,
    Done,
}

/// One leftover in the review list.
pub struct LeftoverRow {
    pub item: LeftoverItem,
    /// The program it was found for, when several are being removed together.
    pub program: Option<String>,
    /// Its program is still installed, so it is not pre-selected.
    pub still_installed: bool,
    pub selected: bool,
}

impl LeftoverRow {
    pub fn can_select(&self, allow_protected: bool) -> bool {
        !self.item.is_protected() || (allow_protected && self.item.can_override())
    }

    pub fn group(&self) -> &str {
        if self.item.is_protected() { PROTECTED_GROUP } else { self.item.category_name() }
    }

    pub fn chips(&self, allow_protected: bool, elevated: bool) -> Vec<Chip> {
        let item = &self.item;
        let because = item.protected_because.clone().unwrap_or_default();
        let mut chips = Vec::new();

        if item.kept_always {
            chips.push(Chip::new(
                "Always kept",
                Tone::Neutral,
                "Part of Windows, a standard folder, or holding something that must stay. It cannot be removed, even with \
                 protection off.",
            ));
        } else if item.is_protected() {
            chips.push(if allow_protected {
                Chip::new("Protected", Tone::Danger, format!("Protection is off: you can select this. {because}"))
            } else {
                Chip::new("Protected", Tone::Neutral, format!("Kept unless you turn protection off. {because}"))
            });
        } else {
            chips.push(match item.confidence {
                LeftoverConfidence::Certain => Chip::new(
                    "Certain",
                    Tone::Success,
                    "Recorded by the installer, or points into the program's own folder.",
                ),
                LeftoverConfidence::Likely => Chip::new(
                    "Likely",
                    Tone::Info,
                    "Named after the program, in a place programs keep their own things.",
                ),
                LeftoverConfidence::Possible => {
                    Chip::new("Possible", Tone::Warning, "A partial match. Look at it before removing it.")
                }
            });
        }

        if let Some(program) = &self.program {
            chips.push(Chip::new(program.clone(), Tone::Info, "Found for this program."));
        }
        if self.still_installed && !item.is_protected() {
            chips.push(Chip::new(
                "Still installed",
                Tone::Warning,
                "Its program is still installed: removing this breaks it rather than uninstalling it.",
            ));
        }
        if let Some(size) = item.size_bytes.filter(|&s| s > 0) {
            chips.push(Chip::new(sizes::format(size), Tone::Neutral, "Disk space it takes."));
        }
        if let Some(owner) = &item.owner {
            chips.push(Chip::new(owner.clone(), Tone::Neutral, format!("In {owner}'s profile.")));
        }
        if item.only_if_empty {
            chips.push(Chip::new(
                "If empty",
                Tone::Neutral,
                "Removed only if nothing else is left in it when its turn comes.",
            ));
        }
        if item.needs_elevation && !elevated && self.can_select(allow_protected) {
            chips.push(Chip::new("Needs admin", Tone::Warning, "Removing this needs Uproot to run as administrator."));
        }

        chips
    }
}

/// One line in the results of a removal or a restore.
pub struct OutcomeRow {
    pub path: String,
    pub message: String,
    pub status: Chip,
}

/// What the background work reports back.
enum Message {
    Step(Step),
    Progress(String),
    Header(Option<String>),
    Note(String),
    StillInstalled(usize),
    Changed,
    /// Nothing was started: back to the options, saying why.
    BackToOptions(String),
    Scanned(Option<Scan>, ScanMode),
    Removed(Option<RemovalReport>),
    Undone(RestoreReport),
}

struct Scan {
    rows: Vec<LeftoverRow>,
    notes: Vec<String>,
    elapsed: Duration,
}

pub struct SessionState {
    pub analyses: Vec<UninstallerProfile>,
    sessions: Arc<Mutex<Vec<UninstallSession>>>,
    pub leftovers_only: bool,
    pub elevated: bool,

    pub step: Step,
    pub mode: ScanMode,
    pub include_all_profiles: bool,
    pub create_restore_point: bool,
    pub run_unattended: bool,
    pub allow_protected: bool,

    pub status: String,
    pub progress_text: String,
    pub progress_header: Option<String>,
    pub notes: Vec<String>,

    pub rows: Vec<LeftoverRow>,
    pub collapsed: HashSet<String>,
    found_count: usize,
    protected_count: usize,
    elapsed: Duration,
    scanned: bool,
    scanned_mode: ScanMode,

    report: Option<RemovalReport>,
    undo: Option<RestoreReport>,
    pub outcomes: Vec<OutcomeRow>,

    /// True once anything on the machine has changed, so the program list should be reloaded.
    pub changed_anything: bool,
    /// The app should close so an elevated copy can take over.
    pub exit_requested: bool,

    still_installed: HashSet<usize>,
    stop_waiting: Cancel,
    work: Cancel,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    ctx: egui::Context,
}

impl SessionState {
    pub fn new(ctx: &egui::Context, analyses: Vec<UninstallerProfile>, leftovers_only: bool) -> SessionState {
        let elevated = elevation::is_elevated();
        let sessions: Vec<UninstallSession> = analyses.iter().cloned().map(UninstallSession::from_analysis).collect();
        let create_restore_point = elevated
            && !leftovers_only
            && analyses.iter().any(|a| a.program.scope == ProgramScope::Machine && !a.program.is_store_app());
        let (tx, rx) = channel();

        let mut state = SessionState {
            analyses,
            sessions: Arc::new(Mutex::new(sessions)),
            leftovers_only,
            elevated,
            step: Step::Options,
            mode: ScanMode::Moderate,
            include_all_profiles: false,
            create_restore_point,
            run_unattended: false,
            allow_protected: false,
            status: String::new(),
            progress_text: String::new(),
            progress_header: None,
            notes: Vec::new(),
            rows: Vec::new(),
            collapsed: HashSet::new(),
            found_count: 0,
            protected_count: 0,
            elapsed: Duration::ZERO,
            scanned: false,
            scanned_mode: ScanMode::Moderate,
            report: None,
            undo: None,
            outcomes: Vec::new(),
            changed_anything: false,
            exit_requested: false,
            still_installed: HashSet::new(),
            stop_waiting: Cancel::new(),
            work: Cancel::new(),
            tx,
            rx,
            ctx: ctx.clone(),
        };
        state.reset_still_installed();
        state
    }

    // ---- Facts about the programs ------------------------------------------------

    pub fn program(&self) -> &InstalledProgram {
        &self.analyses[0].program
    }

    pub fn is_batch(&self) -> bool {
        self.analyses.len() > 1
    }

    pub fn title(&self) -> String {
        if self.leftovers_only {
            format!("Remove leftovers of {}", self.program().display_name)
        } else if self.is_batch() {
            format!("Uninstall {} programs", self.analyses.len())
        } else {
            format!("Uninstall {}", self.program().display_name)
        }
    }

    pub fn subtitle(&self) -> &'static str {
        match self.step {
            Step::Options if self.leftovers_only => {
                "Choose how hard to look. Nothing is removed until you have reviewed what was found."
            }
            Step::Options if self.is_batch() => {
                "The programs' own uninstallers run one after another, then one scan covers what they all left. Nothing \
                 else is removed until you have reviewed it."
            }
            Step::Options => {
                "Choose how hard to look afterwards. The program's own uninstaller runs first; nothing else is removed \
                 until you have reviewed it."
            }
            Step::Running if self.is_batch() => {
                "The programs' own uninstallers are running in turn. Answer their questions in their windows."
            }
            Step::Running => "The program's own uninstaller is running. Answer its questions in its window.",
            Step::Scanning => "Looking for what was left behind.",
            Step::Results => "Review what was found. Pre-selected items are the ones the scan is confident about.",
            Step::Removing => "Removing the selected items.",
            Step::Done => "Finished.",
        }
    }

    pub fn is_busy(&self) -> bool {
        matches!(self.step, Step::Running | Step::Scanning | Step::Removing)
    }

    /// For one program, what its analysis found; for several, a line on each.
    pub fn findings(&self) -> Vec<AnalysisFinding> {
        if !self.is_batch() {
            return self.analyses[0].findings.clone();
        }
        self.analyses
            .iter()
            .map(|a| {
                let can = a.can_uninstall();
                AnalysisFinding::new(
                    if can { FindingTone::Info } else { FindingTone::Warning },
                    a.program.display_name.clone(),
                    if can {
                        format!(
                            "{}. {}",
                            a.technology_name(),
                            if a.quiet_command.is_none() {
                                "Its own dialogs will ask the questions."
                            } else {
                                "Can run unattended."
                            }
                        )
                    } else {
                        "Its uninstaller is missing, so only its leftovers will be looked for.".into()
                    },
                )
            })
            .collect()
    }

    pub fn findings_heading(&self) -> &'static str {
        if self.is_batch() { "THE PROGRAMS" } else { "WHAT THE ANALYSIS FOUND" }
    }

    pub fn start_button_text(&self) -> String {
        if self.leftovers_only {
            "Scan for leftovers".into()
        } else if self.is_batch() {
            format!("Uninstall {}", self.analyses.len())
        } else {
            "Uninstall".into()
        }
    }

    /// Whose profile is searched without "every profile": a per-user program's own account's when
    /// that is not yours, and otherwise yours.
    fn searched_profiles(&self) -> Vec<String> {
        let yours = match AccountContext::current() {
            AccountContext { as_another_account: true, signed_in_account: Some(you), .. } => {
                format!("yours ({})", short_account(you))
            }
            _ => "mine".into(),
        };
        let mut searched: Vec<String> = Vec::new();
        for analysis in &self.analyses {
            let name = match (&analysis.program.scope, &analysis.program.owner) {
                (ProgramScope::User, Some(owner)) => format!("{}'s", short_account(owner)),
                _ => yours.clone(),
            };
            if !searched.contains(&name) {
                searched.push(name);
            }
        }
        searched
    }

    pub fn all_profiles_label(&self) -> String {
        let searched = self.searched_profiles();
        if searched.len() == 1 {
            format!("Every user profile on this PC, not just {}", searched[0])
        } else {
            "Every user profile on this PC, not just the ones these programs are installed in".into()
        }
    }

    pub fn all_profiles_note(&self) -> String {
        let mut owners: Vec<String> = Vec::new();
        for program in self.analyses.iter().map(|a| &a.program) {
            if program.scope == ProgramScope::User
                && let Some(owner) = &program.owner
            {
                let short = short_account(owner);
                if !owners.contains(&short) {
                    owners.push(short);
                }
            }
        }

        let whose = if owners.is_empty() {
            String::new()
        } else {
            format!(
                "{}'s profile is searched, where {} installed. Yours is not, in case you have a copy of your own. ",
                owners.join(" and "),
                if self.is_batch() { "those are" } else { "it is" }
            )
        };

        whose
            + if self.elevated {
                "Every profile loads each account's registry hive for the scan and unloads it straight after."
            } else {
                "Every profile needs administrator rights: other people's profiles are not readable from a standard \
                 account."
            }
    }

    pub fn restore_point_note(&self) -> &'static str {
        if self.elevated {
            "Windows allows one restore point a day; if one was made recently it declines, and the result says so."
        } else {
            "Needs administrator rights."
        }
    }

    pub fn can_run_unattended(&self) -> bool {
        !self.leftovers_only && self.analyses.iter().any(|a| a.quiet_command.is_some())
    }

    pub fn unattended_note(&self) -> String {
        if self.is_batch() {
            let quiet = self.analyses.iter().filter(|a| a.quiet_command.is_some()).count();
            return if quiet == self.analyses.len() {
                "All of them can run without their dialogs.".into()
            } else {
                format!(
                    "{quiet} of {} can run without their dialogs; the rest will still show theirs.",
                    self.analyses.len()
                )
            };
        }
        match &self.analyses[0].quiet_command {
            Some(command) => command.display(),
            None => "This uninstaller has no known unattended mode.".into(),
        }
    }

    /// Shown before a machine-wide uninstall from a standard account. The uninstaller will ask for
    /// rights itself, but the leftovers afterwards could not be removed — and once the program is
    /// gone there is no entry left to restart and come back to.
    pub fn show_elevation_warning(&self) -> bool {
        !self.elevated && self.analyses.iter().any(|a| a.program.scope == ProgramScope::Machine)
    }

    pub fn elevation_warning(&self) -> &'static str {
        if self.leftovers_only {
            "Uproot is running as a standard user, so leftovers in Program Files, ProgramData and the machine-wide \
             registry can be found but not removed."
        } else {
            "Uproot is running as a standard user. Uninstallers will ask for administrator rights themselves, but \
             leftovers in Program Files, ProgramData and the machine-wide registry could then be found and not removed. \
             Restart as administrator first to clean up fully."
        }
    }

    pub fn show_still_installed_warning(&self) -> bool {
        self.leftovers_only && self.program().is_registered
    }

    // ---- Results ------------------------------------------------------------------

    pub fn selected_count(&self) -> usize {
        self.rows.iter().filter(|r| r.selected).count()
    }

    pub fn selected_summary(&self) -> String {
        let selected: Vec<&LeftoverItem> = self.rows.iter().filter(|r| r.selected).map(|r| &r.item).collect();
        let bytes = leftover_item::total_bytes(selected.iter().copied());
        let protected = selected.iter().filter(|i| i.is_protected()).count();
        let text = if bytes > 0 {
            format!("{} selected, {}", selected.len(), sizes::format(bytes))
        } else {
            format!("{} selected", selected.len())
        };
        if protected > 0 { format!("{text} ({protected} protected)") } else { text }
    }

    pub fn result_summary(&self) -> String {
        if !self.scanned {
            return String::new();
        }
        if self.found_count == 0 {
            return if self.protected_count == 0 {
                "Nothing was left behind.".into()
            } else {
                format!(
                    "Nothing removable was left behind; {} item(s) were found but are protected.",
                    self.protected_count
                )
            };
        }
        let mut line = format!(
            "{} leftover{} found by a {} scan in {:.1}s",
            self.found_count,
            if self.found_count == 1 { "" } else { "s" },
            self.scanned_mode.to_string().to_lowercase(),
            self.elapsed.as_secs_f64()
        );
        if self.protected_count > 0 {
            line.push_str(&format!(", plus {} protected", self.protected_count));
        }
        line + "."
    }

    pub fn needs_admin_for_selection(&self) -> bool {
        !self.elevated && self.rows.iter().any(|r| r.selected && r.item.needs_elevation)
    }

    pub fn overridable_count(&self) -> usize {
        self.rows.iter().filter(|r| r.item.can_override()).count()
    }

    pub fn override_warning(&self) -> String {
        format!(
            "{} item(s) are protected because they belong to another installed program, are shared with one, or could \
             not be tied to this program for certain.\n\n\
             Turning protection off lets you select them. Nothing is selected for you, and anything that is part of \
             Windows or a standard folder stays protected regardless.\n\n\
             Removing the wrong one can break another program. Registry items are backed up and files go to the Recycle \
             Bin, so a removal can be undone from Restore removed items.\n\n\
             Turn protection off for this list?",
            self.overridable_count()
        )
    }

    /// Lets protected items be selected, after the window has had the warning confirmed. Nothing
    /// protected is ever selected by this alone, and items protected absolutely stay out of reach.
    pub fn set_allow_protected(&mut self, allow: bool) {
        self.allow_protected = allow;
        if !allow {
            for row in &mut self.rows {
                if !row.can_select(false) {
                    row.selected = false;
                }
            }
        }
    }

    pub fn select(&mut self, predicate: impl Fn(&LeftoverRow, bool) -> bool) {
        let batch = self.is_batch();
        let allow = self.allow_protected;
        for row in self.rows.iter_mut().filter(|r| r.can_select(allow)) {
            row.selected = predicate(row, batch);
        }
    }

    pub fn select_recommended(&mut self) {
        self.select(|r, _| r.item.recommended() && !r.still_installed);
    }

    /// Of several programs, "Select all" leaves out the things of any still installed: removing
    /// those is a forced removal, and has to be chosen item by item or by its own group.
    pub fn select_all(&mut self) {
        self.select(|r, batch| !r.item.is_protected() && !(batch && r.still_installed));
    }

    /// A group's own "Select all". Only the protected group's link can select protected items, and
    /// only once protection is off: that is the one deliberate way to choose them in bulk.
    pub fn select_group(&mut self, group: &str, selected: bool) {
        let allow = self.allow_protected;
        for row in self.rows.iter_mut().filter(|r| r.can_select(allow) && r.group() == group) {
            row.selected = selected;
        }
    }

    /// The groups in the order their first item appears, with their rows.
    pub fn groups(&self) -> Vec<(String, Vec<usize>)> {
        let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, row) in self.rows.iter().enumerate() {
            match groups.iter_mut().find(|(g, _)| g == row.group()) {
                Some((_, rows)) => rows.push(i),
                None => groups.push((row.group().to_string(), vec![i])),
            }
        }
        groups
    }

    pub fn rescan_needed(&self) -> bool {
        self.scanned && self.mode != self.scanned_mode
    }

    // ---- Done ---------------------------------------------------------------------

    pub fn done_summary(&self) -> String {
        if let Some(undo) = &self.undo {
            let restart = if undo.needs_restart() > 0 { " Restart Windows to finish." } else { "" };
            return format!("Undone: {}.{restart}", undo.summary());
        }
        match &self.report {
            None => String::new(),
            Some(report) => {
                let restart = if report.at_restart() > 0 { " Restart Windows to finish." } else { "" };
                format!("{}.{restart}", report.summary())
            }
        }
    }

    pub fn backup_folder(&self) -> Option<&str> {
        self.report.as_ref()?.backup_folder.as_deref()
    }

    pub fn can_undo(&self) -> bool {
        self.step == Step::Done
            && self.undo.is_none()
            && self.report.as_ref().is_some_and(|r| {
                r.backup_folder.is_some()
                    && r.outcomes
                        .iter()
                        .any(|o| matches!(o.status, RemovalStatus::Removed | RemovalStatus::RemovedAtRestart))
            })
    }

    // ---- Flow ---------------------------------------------------------------------

    fn reset_still_installed(&mut self) {
        self.still_installed.clear();
        if self.leftovers_only {
            for (i, analysis) in self.analyses.iter().enumerate() {
                if analysis.program.is_registered {
                    self.still_installed.insert(i);
                }
            }
        }
    }

    fn spawn(&self, work: impl FnOnce(&Sender<Message>) + Send + 'static) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            work(&tx);
            ctx.request_repaint();
        });
    }

    /// Takes what the background work has reported since the last frame.
    pub fn poll(&mut self) {
        while let Ok(message) = self.rx.try_recv() {
            self.handle(message);
        }
    }

    fn handle(&mut self, message: Message) {
        match message {
            Message::Step(step) => self.step = step,
            Message::Progress(text) => self.progress_text = text,
            Message::Header(header) => self.progress_header = header,
            Message::Note(note) => self.notes.push(note),
            Message::StillInstalled(index) => {
                self.still_installed.insert(index);
            }
            Message::Changed => self.changed_anything = true,
            Message::BackToOptions(status) => {
                self.status = status;
                self.progress_header = None;
                self.step = Step::Options;
            }
            Message::Scanned(scan, mode) => self.finish_scan(scan, mode),
            Message::Removed(report) => match report {
                Some(report) => {
                    self.changed_anything = true;
                    let mut outcomes: Vec<_> = report.outcomes.iter().collect();
                    outcomes.sort_by_key(|o| o.status == RemovalStatus::Removed);
                    self.outcomes = outcomes.into_iter().map(removal_row).collect();
                    self.report = Some(report);
                    self.step = Step::Done;
                }
                None => {
                    self.status = "Stopped. Anything already removed stays removed; rescan to see what is left.".into();
                    self.step = Step::Results;
                }
            },
            Message::Undone(report) => {
                let mut outcomes: Vec<_> = report.outcomes.iter().collect();
                outcomes.sort_by_key(|o| o.status == RestoreStatus::Restored);
                self.outcomes = outcomes.into_iter().map(restore_row).collect();
                self.undo = Some(report);
                self.status.clear();
            }
        }
    }

    fn finish_scan(&mut self, scan: Option<Scan>, mode: ScanMode) {
        let Some(scan) = scan else {
            self.status = "Scan cancelled.".into();
            self.step = if self.scanned { Step::Results } else { Step::Options };
            return;
        };

        self.scanned_mode = mode;
        self.scanned = true;
        self.elapsed = scan.elapsed;

        // Protection comes back on with every new list: turning it off was agreed to for the items
        // shown then, not for whatever a rescan finds.
        self.allow_protected = false;

        self.rows = scan.rows;
        for row in &mut self.rows {
            row.selected = row.item.recommended() && !row.still_installed;
        }

        self.found_count = self.rows.iter().filter(|r| !r.item.is_protected()).count();
        self.protected_count = self.rows.len() - self.found_count;
        self.collapsed =
            self.groups().into_iter().filter(|(_, rows)| rows.len() > SMALL_GROUP).map(|(name, _)| name).collect();

        for note in scan.notes {
            if !self.notes.contains(&note) {
                self.notes.push(note);
            }
        }

        self.status.clear();
        self.step = Step::Results;
    }

    pub fn start(&mut self) {
        self.notes.clear();
        self.status.clear();

        // A retry starts from what is true now, not from what the last attempt found.
        self.reset_still_installed();

        self.stop_waiting = Cancel::new();
        self.work = Cancel::new();
        let work = Work {
            sessions: self.sessions.clone(),
            leftovers_only: self.leftovers_only,
            restore_point: self.create_restore_point && self.elevated,
            unattended: self.run_unattended,
            mode: self.mode,
            all_profiles: self.include_all_profiles && self.elevated,
            still_installed: self.still_installed.clone(),
            stop_waiting: self.stop_waiting.clone(),
            cancel: self.work.clone(),
        };

        self.step = if self.leftovers_only { Step::Scanning } else { Step::Running };
        self.progress_text = if self.leftovers_only { "Preparing the scan…".into() } else { String::new() };
        self.spawn(move |tx| {
            let mut work = work;
            if !work.leftovers_only && !work.run_uninstallers(tx) {
                return;
            }
            work.scan(tx);
        });
    }

    pub fn rescan(&mut self) {
        self.work = Cancel::new();
        let work = Work {
            sessions: self.sessions.clone(),
            leftovers_only: self.leftovers_only,
            restore_point: false,
            unattended: false,
            mode: self.mode,
            all_profiles: self.include_all_profiles && self.elevated,
            still_installed: self.still_installed.clone(),
            stop_waiting: Cancel::new(),
            cancel: self.work.clone(),
        };
        self.step = Step::Scanning;
        self.progress_text = "Preparing the scan…".into();
        self.spawn(move |tx| work.scan(tx));
    }

    pub fn stop_waiting(&self) {
        self.stop_waiting.cancel();
    }

    pub fn cancel_work(&self) {
        self.work.cancel();
    }

    /// The question asked before removing; None when nothing is selected.
    pub fn removal_question(&self) -> Option<String> {
        let chosen: Vec<&LeftoverRow> =
            self.rows.iter().filter(|r| r.selected && r.can_select(self.allow_protected)).collect();
        if chosen.is_empty() {
            return None;
        }

        let mut question = format!(
            "Remove {} item(s)?\n\nRegistry keys and values are exported to .reg files first, scheduled tasks and firewall \
             rules are saved, and files and folders go to the Recycle Bin. The removal can be undone afterwards.",
            chosen.len()
        );

        if chosen.iter().any(|r| r.item.confidence == LeftoverConfidence::Possible) {
            question.push_str("\n\nSome of these are only possible matches. Make sure you have looked at each one.");
        }

        let forced = chosen.iter().filter(|r| r.still_installed).count();
        if forced > 0 {
            question.push_str(&format!(
                "\n\n{forced} of them belong to a program that is still installed. Removing them breaks it rather than \
                 uninstalling it."
            ));
        }

        let overridden: Vec<&&LeftoverRow> = chosen.iter().filter(|r| r.item.is_protected()).collect();
        if !overridden.is_empty() {
            let listed: Vec<String> =
                overridden.iter().take(5).map(|r| format!("  • {}", r.item.display_path())).collect();
            let more =
                if overridden.len() > 5 { format!("\n  … and {} more", overridden.len() - 5) } else { String::new() };
            question.push_str(&format!(
                "\n\n{} of them are PROTECTED and you have chosen to remove them anyway:\n{}{more}\nThis can break the \
                 programs they belong to.",
                overridden.len(),
                listed.join("\n")
            ));
        }

        Some(question)
    }

    pub fn remove(&mut self) {
        let chosen: Vec<LeftoverItem> = self
            .rows
            .iter()
            .filter(|r| r.selected && r.can_select(self.allow_protected))
            .map(|r| r.item.clone())
            .collect();
        if chosen.is_empty() {
            return;
        }

        let options = RemovalOptions {
            allow_protected: self.allow_protected && chosen.iter().any(|i| i.is_protected()),
            ..RemovalOptions::default()
        };

        self.step = Step::Removing;
        self.progress_text.clear();
        self.work = Cancel::new();
        let cancel = self.work.clone();
        let sessions = self.sessions.clone();

        self.spawn(move |tx| {
            let progress_tx = tx.clone();
            let progress = move |text: &str| {
                let _ = progress_tx.send(Message::Progress(text.to_string()));
            };
            let sessions = sessions.lock().unwrap();
            let refs: Vec<&UninstallSession> = sessions.iter().collect();
            let report = uninstall_session::remove_together(&refs, &chosen, &options, Some(&progress), &cancel).ok();
            let _ = tx.send(Message::Removed(report));
        });
    }

    /// The question asked before undoing, with what to undo; None when there is nothing.
    pub fn undo_question(&mut self) -> Option<String> {
        let folder = self.backup_folder()?.to_string();
        let record = RemovalHistory::read(&folder)?;
        let items = record.restorable();
        if items.is_empty() {
            self.status = "There is nothing in this removal's backup to put back.".into();
            return None;
        }
        Some(format!(
            "Put back the {} item(s) this removal took?\n\nRegistry items come back from their backups, and files from \
             the Recycle Bin.",
            items.len()
        ))
    }

    /// Puts back everything the removal just took, from its backups and the Recycle Bin.
    pub fn undo(&mut self) {
        let Some(folder) = self.backup_folder().map(str::to_string) else { return };
        let Some(record) = RemovalHistory::read(&folder) else { return };
        let items = record.restorable();
        self.status = "Putting things back…".into();

        self.spawn(move |tx| {
            if let Ok(report) = uninstall_session::restore(&record, &items, None, &Cancel::none()) {
                let _ = tx.send(Message::Undone(report));
            }
        });
    }

    pub fn restart_as_admin(&mut self) {
        let outcome = elevation::relaunch_as_administrator(None);
        self.status = outcome.message;
        if outcome.started {
            self.exit_requested = true;
        }
    }
}

fn removal_row(outcome: &uproot_core::leftover_remover::RemovalOutcome) -> OutcomeRow {
    let message = outcome.message.clone();
    let status = match outcome.status {
        RemovalStatus::Removed => {
            Chip::new("Removed", if outcome.overridden { Tone::Warning } else { Tone::Success }, message.clone())
        }
        RemovalStatus::RemovedAtRestart => Chip::new("At restart", Tone::Info, message.clone()),
        RemovalStatus::Skipped => Chip::new("Skipped", Tone::Neutral, message.clone()),
        RemovalStatus::Refused => Chip::new("Refused", Tone::Warning, message.clone()),
        RemovalStatus::Failed => Chip::new("Failed", Tone::Danger, message.clone()),
    };
    OutcomeRow { path: outcome.item.display_path(), message, status }
}

fn restore_row(outcome: &uproot_core::removal_restorer::RestoreOutcome) -> OutcomeRow {
    let message = outcome.message.clone();
    let status = match outcome.status {
        RestoreStatus::Restored => Chip::new("Restored", Tone::Success, message.clone()),
        RestoreStatus::RestoredNeedsRestart => Chip::new("At restart", Tone::Info, message.clone()),
        RestoreStatus::Skipped => Chip::new("Skipped", Tone::Neutral, message.clone()),
        RestoreStatus::Refused => Chip::new("Refused", Tone::Warning, message.clone()),
        RestoreStatus::Failed => Chip::new("Failed", Tone::Danger, message.clone()),
    };
    let path = outcome.item.display_path.clone().unwrap_or_else(|| outcome.item.path.clone());
    OutcomeRow { path, message, status }
}

/// What one start or rescan needs, moved onto its own thread.
struct Work {
    sessions: Arc<Mutex<Vec<UninstallSession>>>,
    leftovers_only: bool,
    restore_point: bool,
    unattended: bool,
    mode: ScanMode,
    all_profiles: bool,
    still_installed: HashSet<usize>,
    stop_waiting: Cancel,
    cancel: Cancel,
}

impl Work {
    /// Runs each program's uninstaller in turn. False when nothing was started, and the window has
    /// gone back to its options.
    fn run_uninstallers(&mut self, tx: &Sender<Message>) -> bool {
        let shared = self.sessions.clone();
        let mut sessions = shared.lock().unwrap();
        let count = sessions.len();
        let batch = count > 1;
        let send = |m: Message| {
            let _ = tx.send(m);
        };

        if self.restore_point {
            send(Message::Step(Step::Running));
            send(Message::Progress("Creating a System Restore point…".into()));
            let description = if batch {
                format!("Before uninstalling {count} programs")
            } else {
                format!("Before uninstalling {}", sessions[0].program().display_name)
            };
            if let Ok(outcome) = restore_point::create(&description, &Cancel::none()) {
                send(Message::Note(outcome.message));
            }
        }

        send(Message::Step(Step::Running));
        let mut started = 0;

        for i in 0..count {
            let name = sessions[i].program().display_name.clone();
            send(Message::Header(batch.then(|| format!("{} of {count}: {name}", i + 1))));

            if !sessions[i].analysis.can_uninstall() {
                // A missing uninstaller does not make a program uninstalled: its leftovers are a
                // forced removal, and nothing of its is pre-selected.
                if sessions[i].is_still_installed() {
                    self.mark_still_installed(i, tx);
                }
                send(Message::Note(format!(
                    "{name}: its uninstaller is missing, so only its leftovers are looked for, and none are pre-selected."
                )));
                continue;
            }

            let progress_tx = tx.clone();
            let progress = move |text: &str| {
                let _ = progress_tx.send(Message::Progress(text.to_string()));
            };
            let quiet = self.unattended && sessions[i].analysis.quiet_command.is_some();
            let run = sessions[i].run_uninstaller(quiet, Some(&progress), &self.stop_waiting);

            if !run.started || run.cancelled {
                if !batch {
                    send(Message::BackToOptions(run.message));
                    return false;
                }
                self.mark_still_installed(i, tx);
                send(Message::Note(format!("{name}: {}", run.message)));
                continue;
            }

            started += 1;
            send(Message::Changed);
            send(Message::Note(if batch { format!("{name}: {}", run.message) } else { run.message.clone() }));

            if sessions[i].is_still_installed() {
                self.mark_still_installed(i, tx);
                send(Message::Note(format!(
                    "{name} still appears to be installed — its uninstaller may have been cancelled or failed. Nothing of \
                     its is pre-selected, because removing it now would be a forced removal."
                )));
            }

            // Stopped waiting, that uninstaller may still be running; starting the next beside it
            // would collide with it — Windows Installer takes one at a time. The rest wait.
            if run.stopped_waiting && i < count - 1 {
                for rest in i + 1..count {
                    self.mark_still_installed(rest, tx);
                }
                send(Message::Note(format!(
                    "You stopped waiting for {name}, so the remaining {} program(s) were not started. Uninstall them \
                     again once it has finished.",
                    count - i - 1
                )));
                break;
            }
        }

        send(Message::Header(None));

        if batch && started == 0 && sessions.iter().all(|s| s.analysis.can_uninstall()) {
            send(Message::BackToOptions("None of the uninstallers ran.".into()));
            return false;
        }

        drop(sessions);
        true
    }

    fn mark_still_installed(&mut self, index: usize, tx: &Sender<Message>) {
        self.still_installed.insert(index);
        let _ = tx.send(Message::StillInstalled(index));
    }

    fn scan(&self, tx: &Sender<Message>) {
        let _ = tx.send(Message::Step(Step::Scanning));
        let _ = tx.send(Message::Progress("Preparing the scan…".into()));

        let sessions = self.sessions.lock().unwrap();
        let batch = sessions.len() > 1;

        let mut rows: Vec<LeftoverRow> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut notes = Vec::new();
        let mut elapsed = Duration::ZERO;

        for (i, session) in sessions.iter().enumerate() {
            let prefix = if batch { format!("{} of {}: ", i + 1, sessions.len()) } else { String::new() };
            let progress_tx = tx.clone();
            let progress = move |text: &str| {
                let _ = progress_tx.send(Message::Progress(format!("{prefix}{text}…")));
            };
            let still_installed = self.still_installed.contains(&i);
            let options = LeftoverScanOptions {
                mode: self.mode,
                include_all_profiles: self.all_profiles,
                program_still_installed: still_installed,
            };

            let Ok(result) = session.scan(&options, Some(&progress), &self.cancel) else {
                let _ = tx.send(Message::Scanned(None, self.mode));
                return;
            };

            elapsed += result.elapsed;
            let name = &session.program().display_name;
            notes.extend(result.notes.iter().map(|n| if batch { format!("{name}: {n}") } else { n.clone() }));

            for item in result.items {
                // Found for two programs, it is one item: protected if either scan protected it
                // (kept always if either says so), and not pre-selected if either program is still
                // installed.
                let identity = item.identity();
                if let Some(&at) = index.get(&identity) {
                    let existing = &rows[at];
                    let firmer = firmer(&existing.item, &item).clone();
                    rows[at] = LeftoverRow {
                        item: firmer,
                        program: existing.program.clone(),
                        still_installed: existing.still_installed || still_installed,
                        selected: false,
                    };
                    continue;
                }
                index.insert(identity, rows.len());
                rows.push(LeftoverRow { item, program: batch.then(|| name.clone()), still_installed, selected: false });
            }
        }

        let _ = tx.send(Message::Scanned(Some(Scan { rows, notes, elapsed }), self.mode));
    }
}

/// Of the same item found for two programs, the one more firmly protected.
fn firmer<'a>(a: &'a LeftoverItem, b: &'a LeftoverItem) -> &'a LeftoverItem {
    if a.kept_always != b.kept_always {
        return if a.kept_always { a } else { b };
    }
    if a.is_protected() != b.is_protected() {
        return if a.is_protected() { a } else { b };
    }
    a
}
