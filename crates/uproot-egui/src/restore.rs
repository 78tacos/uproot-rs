//! Restore removed items: every removal's backups, and putting any of them back.

use std::sync::mpsc::{Receiver, channel};

use eframe::egui::{self, Align, CornerRadius, Frame, Label, Layout, Margin, Panel, RichText, ScrollArea, Sense, Ui};
use uproot_core::cancel::Cancel;
use uproot_core::elevation;
use uproot_core::leftover_item::LeftoverKind;
use uproot_core::removal_backup::ManifestItem;
use uproot_core::removal_restorer::{RemovalHistory, RemovalRecord, RemovalRestorer, RestoreReport, RestoreStatus};
use uproot_core::uninstall_session;

use crate::programs::Chip;
use crate::session_window::confirm;
use crate::theme::{self, Palette, Tone};
use crate::widgets::{self, Kind};

/// One item of the selected removal.
struct ItemRow {
    item: ManifestItem,
    can_select: bool,
    selected: bool,
    outcome: Option<Chip>,
    message: Option<String>,
}

impl ItemRow {
    fn new(item: ManifestItem, old_format: bool) -> ItemRow {
        let can_select = !old_format && RemovalRestorer::can_try(&item);
        ItemRow { item, can_select, selected: can_select, outcome: None, message: None }
    }

    fn kind_name(&self) -> String {
        match self.item.parsed_kind() {
            Some(LeftoverKind::File) => "File".into(),
            Some(LeftoverKind::Folder) => "Folder".into(),
            Some(LeftoverKind::RegistryKey) => "Registry key".into(),
            Some(LeftoverKind::RegistryValue) => "Registry value".into(),
            Some(LeftoverKind::Service) => "Service".into(),
            Some(LeftoverKind::ScheduledTask) => "Scheduled task".into(),
            Some(LeftoverKind::PathEntry) => "PATH entry".into(),
            Some(LeftoverKind::FirewallRule) => "Firewall rule".into(),
            None => self.item.kind.clone(),
        }
    }

    fn detail(&self, old_format: bool) -> String {
        if let Some(message) = &self.message {
            return message.clone();
        }
        if old_format {
            return "Recorded by an earlier version: put it back by hand from the backup folder or the Recycle Bin."
                .into();
        }
        if self.can_select {
            let reason = self.item.reason.clone().unwrap_or_default();
            return if self.item.overridden { format!("{reason} Removed although it was protected.") } else { reason };
        }
        let file_like = matches!(self.item.parsed_kind(), Some(LeftoverKind::File | LeftoverKind::Folder));
        if self.item.recycled || !file_like {
            "Nothing was backed up for this.".into()
        } else {
            "Deleted outright rather than sent to the Recycle Bin, so it cannot be restored.".into()
        }
    }

    fn apply(&mut self, status: RestoreStatus, message: &str) {
        self.outcome = Some(match status {
            RestoreStatus::Restored => Chip::new("Restored", Tone::Success, message),
            RestoreStatus::RestoredNeedsRestart => Chip::new("At restart", Tone::Info, message),
            RestoreStatus::Skipped => Chip::new("Skipped", Tone::Neutral, message),
            RestoreStatus::Refused => Chip::new("Refused", Tone::Warning, message),
            RestoreStatus::Failed => Chip::new("Failed", Tone::Danger, message),
        });
        self.message = Some(message.to_string());
        if matches!(status, RestoreStatus::Restored | RestoreStatus::RestoredNeedsRestart | RestoreStatus::Skipped) {
            self.selected = false;
            self.can_select = false;
        }
    }
}

pub struct RestoreState {
    removals: Vec<RemovalRecord>,
    selected: Option<usize>,
    items: Vec<ItemRow>,
    report: Option<RestoreReport>,
    restoring: bool,
    status: String,
    elevated: bool,
    rx: Option<Receiver<RestoreReport>>,
    ctx: egui::Context,
    /// The app should close so an elevated copy can take over.
    pub exit_requested: bool,
}

impl RestoreState {
    pub fn new(ctx: &egui::Context) -> RestoreState {
        let mut state = RestoreState {
            removals: Vec::new(),
            selected: None,
            items: Vec::new(),
            report: None,
            restoring: false,
            status: String::new(),
            elevated: elevation::is_elevated(),
            rx: None,
            ctx: ctx.clone(),
            exit_requested: false,
        };
        state.load();
        state
    }

    fn load(&mut self) {
        let previous = self.selected.map(|i| self.removals[i].folder.clone());
        self.removals = RemovalHistory::list(None);
        let index = previous.and_then(|p| self.removals.iter().position(|r| r.folder == p));
        self.select(index.or(if self.removals.is_empty() { None } else { Some(0) }));
    }

    fn select(&mut self, index: Option<usize>) {
        self.selected = index;
        self.report = None;
        self.items = match index {
            Some(i) => {
                let record = &self.removals[i];
                let old = record.is_old_format();
                record.removed().into_iter().map(|item| ItemRow::new(item, old)).collect()
            }
            None => Vec::new(),
        };
    }

    fn record(&self) -> Option<&RemovalRecord> {
        self.selected.map(|i| &self.removals[i])
    }

    fn detail_note(&self) -> Option<&'static str> {
        let record = self.record()?;
        Some(if record.is_old_format() {
            "Made by an earlier version, which did not record which backup belongs to which item. Open the folder and \
             double-click a .reg file to put a key back; files are in the Recycle Bin."
        } else if self.elevated {
            "Registry items, tasks, services and firewall rules come back from their backups. Files are not moved back \
             while Uproot runs as administrator — restore those from the Recycle Bin, or from Uproot without administrator \
             rights."
        } else if record.manifest.elevated {
            "This removal was made as administrator. Files can be put back from here; machine-wide items need Uproot to \
             run as administrator."
        } else {
            "Registry items come back from the .reg files in the backup folder, tasks and firewall rules from their saved \
             copies, and files from the Recycle Bin."
        })
    }

    fn result_summary(&self) -> Option<String> {
        let report = self.report.as_ref()?;
        let restart = if report.needs_restart() > 0 { " Restart Windows to finish." } else { "" };
        Some(format!("{}.{restart}", report.summary()))
    }

    fn selected_summary(&self) -> String {
        format!(
            "{} of {} selected",
            self.items.iter().filter(|i| i.selected).count(),
            self.items.iter().filter(|i| i.can_select).count()
        )
    }

    fn restore(&mut self) {
        let Some(record) = self.record().cloned() else { return };
        let chosen: Vec<ManifestItem> = self.items.iter().filter(|i| i.selected).map(|i| i.item.clone()).collect();
        if chosen.is_empty()
            || !confirm(
                "Restore",
                &format!("Put back {} item(s) from {}?", chosen.len(), record.title()),
                rfd::MessageLevel::Info,
            )
        {
            return;
        }

        self.restoring = true;
        self.status = "Putting things back…".into();
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            if let Ok(report) = uninstall_session::restore(&record, &chosen, None, &Cancel::none()) {
                let _ = tx.send(report);
            }
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        let Ok(report) = rx.try_recv() else { return };
        self.rx = None;
        self.restoring = false;
        self.status.clear();

        let mut used = vec![false; self.items.len()];
        for outcome in &report.outcomes {
            if let Some(at) = self.items.iter().enumerate().position(|(i, row)| !used[i] && row.item == outcome.item) {
                used[at] = true;
                self.items[at].apply(outcome.status, &outcome.message);
            }
        }
        self.report = Some(report);
    }
}

fn open(file: &str, argument: &str) -> std::io::Result<()> {
    std::process::Command::new(file).arg(argument).spawn().map(|_| ())
}

/// Draws the page. True when it should close.
pub fn show(state: &mut RestoreState, ui: &mut Ui) -> bool {
    state.poll();
    if state.restoring {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
    }

    let p = Palette::of(ui);
    let mut close = false;

    Panel::top("restore-header")
        .frame(Frame::new().fill(p.surface_panel).inner_margin(Margin::symmetric(22, 16)))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    widgets::h1(ui, "Restore removed items");
                    ui.add_space(4.0);
                    widgets::body(
                        ui,
                        "Every removal is backed up. Pick one to see what it took and put any of it back.",
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::button(ui, Kind::Ghost, "Refresh", !state.restoring).clicked() {
                        state.load();
                    }
                    if !state.elevated
                        && widgets::ghost(ui, "Restart as admin")
                            .on_hover_text(
                                "Machine-wide items — HKLM keys, services, firewall rules, Program Files — can only be \
                                 put back as administrator.",
                            )
                            .clicked()
                    {
                        let outcome = crate::install_flow::restart_as_administrator();
                        state.status = outcome.message;
                        state.exit_requested = outcome.started;
                    }
                });
            });
        });

    Panel::bottom("restore-footer")
        .frame(Frame::new().fill(p.surface_panel).inner_margin(Margin::symmetric(22, 12)))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.scope(|ui| {
                    ui.set_max_width((ui.available_width() - 560.0).max(160.0));
                    widgets::caption(ui, &state.status);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let any = state.items.iter().any(|i| i.selected);
                    if widgets::button(ui, Kind::Primary, "Restore selected", any && !state.restoring).clicked() {
                        state.restore();
                    }
                    if widgets::ghost(ui, "Close").clicked() {
                        close = true;
                    }
                    if widgets::button(ui, Kind::Ghost, "Open backup folder", state.selected.is_some()).clicked()
                        && let Some(record) = state.record()
                        && std::path::Path::new(&record.folder).is_dir()
                        && let Err(error) = open("explorer.exe", &record.folder)
                    {
                        state.status = format!("Could not open it: {error}");
                    }
                    if widgets::ghost(ui, "Open Recycle Bin").clicked()
                        && let Err(error) = open("explorer.exe", "shell:RecycleBinFolder")
                    {
                        state.status = format!("Could not open it: {error}");
                    }
                });
            });
        });

    if state.removals.is_empty() {
        egui::CentralPanel::default().frame(Frame::new().fill(p.surface)).show(ui, |ui| {
            ui.add_space(((ui.available_height() - 80.0) / 2.0).max(10.0));
            ui.vertical_centered(|ui| {
                widgets::h2(ui, "Nothing has been removed yet");
                ui.add_space(6.0);
                ui.set_max_width(420.0);
                widgets::body(
                    ui,
                    "Each time leftovers are removed, their backups are kept here so the removal can be undone.",
                );
            });
        });
        return close;
    }

    Panel::left("removals")
        .resizable(true)
        .default_size(340.0)
        .size_range(260.0..=520.0)
        .frame(Frame::new().fill(p.surface))
        .show(ui, |ui| {
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.add_space(6.0);
                let mut clicked = None;
                for (i, record) in state.removals.iter().enumerate() {
                    let selected = state.selected == Some(i);
                    Frame::new().outer_margin(Margin { left: 12, right: 10, top: 5, bottom: 0 }).show(ui, |ui| {
                        let response = Frame::new()
                            .fill(if selected { p.row_selected } else { p.surface_row })
                            .stroke(if selected { egui::Stroke::new(1.0, p.accent) } else { egui::Stroke::NONE })
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(12, 9))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                widgets::h2(ui, record.title());
                                let restorable = if record.is_old_format() {
                                    "restore by hand".to_string()
                                } else {
                                    format!("{} can be restored", record.restorable().len())
                                };
                                let when = record
                                    .manifest
                                    .removed_at
                                    .with_timezone(&chrono::Local)
                                    .format("%-m/%-d/%Y %-I:%M %p");
                                widgets::caption(
                                    ui,
                                    &format!("{when}  ·  {} removed  ·  {restorable}", record.removed().len()),
                                );
                                if record.manifest.elevated {
                                    ui.add_space(2.0);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().interact_size.y = 0.0;
                                        widgets::chip(
                                            ui,
                                            "As administrator",
                                            Tone::Neutral,
                                            "Made while Uproot ran as administrator.",
                                        );
                                    });
                                }
                            })
                            .response
                            .interact(Sense::click());
                        response.widget_info(|| {
                            egui::WidgetInfo::selected(egui::Role::ListItem, true, selected, record.title())
                        });
                        if response.clicked() {
                            clicked = Some(i);
                        }
                    });
                }
                if let Some(i) = clicked
                    && !state.restoring
                {
                    state.select(Some(i));
                }
            });
        });

    egui::CentralPanel::default().frame(Frame::new().fill(p.surface_panel)).show(ui, |ui| {
        let old_format = state.record().is_some_and(|r| r.is_old_format());
        Frame::new().inner_margin(Margin::symmetric(18, 14)).show(ui, |ui| {
            if let Some(record) = state.record() {
                let when = record.manifest.removed_at.with_timezone(&chrono::Local).format("%A, %B %-d, %Y %-I:%M %p");
                ui.add(
                    Label::new(
                        RichText::new(format!("{} — removed {when}", record.title()))
                            .size(theme::H2)
                            .family(theme::semibold())
                            .color(p.text_primary),
                    )
                    .wrap(),
                );
            }
            if let Some(note) = state.detail_note() {
                ui.add_space(4.0);
                widgets::caption(ui, note);
            }
            if let Some(summary) = state.result_summary() {
                ui.add_space(8.0);
                widgets::strong(ui, &summary);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::ghost(ui, "Select all").clicked() {
                    for item in state.items.iter_mut().filter(|i| i.can_select) {
                        item.selected = true;
                    }
                }
                if widgets::ghost(ui, "Select none").clicked() {
                    for item in &mut state.items {
                        item.selected = false;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| widgets::body(ui, &state.selected_summary()));
            });
        });

        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for row in &mut state.items {
                Frame::new().outer_margin(Margin { left: 18, right: 14, top: 3, bottom: 0 }).show(ui, |ui| {
                    Frame::new()
                        .fill(p.surface_row)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_top(|ui| {
                                let mut selected = row.selected;
                                if ui.add_enabled(row.can_select, egui::Checkbox::without_text(&mut selected)).changed()
                                {
                                    row.selected = selected && row.can_select;
                                }
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    if let Some(chip) = &row.outcome {
                                        ui.spacing_mut().interact_size.y = 0.0;
                                        widgets::chip(ui, &chip.text, chip.tone, &chip.explanation);
                                    }
                                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                        widgets::caption(ui, &row.kind_name());
                                        widgets::field_value(
                                            ui,
                                            row.item.display_path.as_deref().unwrap_or(&row.item.path),
                                        );
                                        ui.add_space(2.0);
                                        widgets::caption(ui, &row.detail(old_format));
                                    });
                                });
                            });
                        });
                });
            }
            ui.add_space(12.0);
        });
    });

    close
}
