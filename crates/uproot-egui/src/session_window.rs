//! The uninstall session's window: options, progress, the leftovers to review, and what was done.

use std::os::windows::process::CommandExt;

use eframe::egui::{
    self, Align, CornerRadius, Frame, Label, Layout, Margin, Panel, RichText, ScrollArea, Sense, Ui, Vec2,
};
use uproot_core::leftover_item::ScanMode;

use crate::programs::finding_style;
use crate::session::{SessionState, Step};
use crate::theme::{self, Palette, Tone};
use crate::widgets::{self, Kind};

/// What the window wants done once drawing is over.
#[derive(Default)]
pub struct Requests {
    pub close: bool,
}

pub fn show(state: &mut SessionState, ui: &mut Ui) -> Requests {
    let mut requests = Requests::default();
    let p = Palette::of(ui);

    Panel::top("session-header")
        .frame(Frame::new().fill(p.surface_panel).inner_margin(Margin::symmetric(22, 16)))
        .show(ui, |ui| {
            widgets::h1(ui, &state.title());
            ui.add_space(4.0);
            widgets::body(ui, state.subtitle());
        });

    Panel::bottom("session-footer")
        .frame(Frame::new().fill(p.surface_panel).inner_margin(Margin::symmetric(22, 12)))
        .show(ui, |ui| footer(state, ui, &mut requests));

    egui::CentralPanel::default().frame(Frame::new().fill(p.surface)).show(ui, |ui| match state.step {
        Step::Options => options(state, ui),
        Step::Running | Step::Scanning | Step::Removing => working(state, ui),
        Step::Results => results(state, ui),
        Step::Done => done(state, ui),
    });

    requests
}

fn callout(ui: &mut Ui, tone: Tone, add: impl FnOnce(&mut Ui)) {
    let (bg, _) = Palette::of(ui).tone(tone);
    Frame::new().fill(bg).corner_radius(CornerRadius::same(6)).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    ui.add_space(12.0);
}

fn tone_text(ui: &mut Ui, tone: Tone, text: &str) {
    let (_, fg) = Palette::of(ui).tone(tone);
    ui.add(Label::new(RichText::new(text).size(theme::BODY).color(fg)).wrap());
}

/// The note under a choice, indented to line up with its label.
fn choice_note(ui: &mut Ui, text: &str, monospace: bool) {
    let p = Palette::of(ui);
    ui.horizontal(|ui| {
        ui.add_space(24.0);
        let text = RichText::new(text).size(if monospace { 11.0 } else { 12.0 }).color(p.text_secondary);
        let text = if monospace { text.family(egui::FontFamily::Monospace) } else { text };
        ui.add(Label::new(text).wrap());
    });
}

fn choice_label(ui: &Ui, text: &str) -> RichText {
    RichText::new(text).size(13.0).family(theme::semibold()).color(Palette::of(ui).text_primary)
}

fn options(state: &mut SessionState, ui: &mut Ui) {
    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(22, 16)).show(ui, |ui| {
            ui.set_max_width(820.0);

            if state.show_elevation_warning() {
                let warning = state.elevation_warning();
                let mut restart = false;
                callout(ui, Tone::Warning, |ui| {
                    restart = widgets::notice(ui, Tone::Warning, warning, Some("Restart as admin"), "");
                });
                if restart {
                    state.restart_as_admin();
                }
            }

            if state.show_still_installed_warning() {
                callout(ui, Tone::Warning, |ui| {
                    tone_text(
                        ui,
                        Tone::Warning,
                        "This program is still installed. Everything found will still be in use, and removing it is a \
                         forced removal that breaks the program rather than uninstalling it. Nothing will be \
                         pre-selected. Use Uninstall instead unless its uninstaller is missing or broken.",
                    );
                });
            }

            let p = Palette::of(ui);
            ui.label(RichText::new(state.findings_heading()).size(10.5).family(theme::semibold()).color(p.text_muted));
            ui.add_space(6.0);
            for finding in state.findings() {
                let (tone, symbol) = finding_style(finding.tone);
                ui.horizontal_top(|ui| {
                    widgets::marker(ui, tone, symbol);
                    ui.add_space(2.0);
                    let mut job = egui::text::LayoutJob::default();
                    let font = egui::FontId::new(12.0, egui::FontFamily::Proportional);
                    let bold = egui::FontId::new(12.0, theme::semibold());
                    job.append(&finding.title, 0.0, egui::TextFormat::simple(bold, p.text_primary));
                    job.append(" — ", 0.0, egui::TextFormat::simple(font.clone(), p.text_muted));
                    job.append(&finding.detail, 0.0, egui::TextFormat::simple(font, p.text_secondary));
                    ui.add(Label::new(job).wrap());
                });
                ui.add_space(6.0);
            }

            widgets::section(ui, "HOW HARD TO LOOK FOR LEFTOVERS");
            for (mode, label, note) in [
                (
                    ScanMode::Safe,
                    "Safe",
                    "Only what is provably the program's: its install folder, what its installer recorded, its own \
                     Publisher\\Product folders and keys, and anything pointing into its folder — including PATH entries \
                     and firewall rules. Everything found is pre-selected.",
                ),
                (
                    ScanMode::Moderate,
                    "Moderate (recommended)",
                    "Also searches the usual places by name: Program Files, ProgramData, AppData, the Start menu, \
                     services, scheduled tasks, startup entries, and COM and file-type registrations pointing into its \
                     folder. Also the records Windows keeps about programs it has run, event log sources, and PATH \
                     entries and firewall rules for folders named after it.",
                ),
                (
                    ScanMode::Expert,
                    "Expert",
                    "Also partial name matches, publisher folders, Temp and Documents, and a search for the install path \
                     across HKLM\\SOFTWARE and HKCU\\Software. Finds the most and needs the most care: uncertain items \
                     are never pre-selected. Takes up to a minute longer.",
                ),
            ] {
                ui.add_space(6.0);
                ui.radio_value(&mut state.mode, mode, choice_label(ui, label));
                choice_note(ui, note, false);
            }

            widgets::section(ui, "WHERE TO LOOK");
            let label = state.all_profiles_label();
            let elevated = state.elevated;
            ui.add_enabled(elevated, egui::Checkbox::new(&mut state.include_all_profiles, label));
            choice_note(ui, &state.all_profiles_note(), false);

            if !state.leftovers_only {
                widgets::section(ui, "BEFORE UNINSTALLING");
                ui.add_enabled(
                    elevated,
                    egui::Checkbox::new(&mut state.create_restore_point, "Create a System Restore point"),
                );
                choice_note(ui, state.restore_point_note(), false);

                ui.add_space(10.0);
                let can = state.can_run_unattended();
                ui.add_enabled(can, egui::Checkbox::new(&mut state.run_unattended, "Run unattended where possible"));
                choice_note(ui, &state.unattended_note(), true);
            }
        });
    });
}

fn working(state: &mut SessionState, ui: &mut Ui) {
    let p = Palette::of(ui);
    let width = 560.0f32.min(ui.available_width() - 40.0);
    let height = 220.0;
    let top = ((ui.available_height() - height) / 2.0).max(0.0);
    ui.add_space(top);

    ui.vertical_centered(|ui| {
        ui.set_max_width(width);
        if let Some(header) = &state.progress_header {
            ui.label(RichText::new(header.to_uppercase()).size(10.5).family(theme::semibold()).color(p.text_muted));
            ui.add_space(6.0);
        }
        ui.add(
            Label::new(RichText::new(&state.progress_text).size(theme::H2).family(theme::semibold()).color(p.text_primary))
                .wrap(),
        );
        ui.add_space(14.0);
        widgets::busy_line(ui);

        if state.step == Step::Running {
            ui.add_space(18.0);
            ui.add(
                Label::new(
                    RichText::new(
                        "Uproot follows every process the uninstaller starts, including copies it relaunches from Temp, \
                         and waits for Windows Installer to finish before scanning.",
                    )
                    .size(12.0)
                    .color(p.text_secondary),
                )
                .wrap(),
            );
            ui.add_space(12.0);
            if widgets::ghost(ui, "Stop waiting and scan now")
                .on_hover_text(
                    "For an uninstaller that leaves something running afterwards. The uninstaller itself is not \
                     stopped: killing it part-way would leave the program half removed.",
                )
                .clicked()
            {
                state.stop_waiting();
            }
        } else {
            ui.add_space(18.0);
            if widgets::ghost(ui, "Cancel").clicked() {
                state.cancel_work();
            }
        }
    });
}

fn results(state: &mut SessionState, ui: &mut Ui) {
    let p = Palette::of(ui);

    Frame::new().inner_margin(Margin { left: 22, right: 22, top: 14, bottom: 4 }).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.scope(|ui| {
                ui.set_max_width((ui.available_width() - 260.0).max(200.0));
                ui.add(
                    Label::new(
                        RichText::new(state.result_summary()).size(theme::H2).family(theme::semibold()).color(p.text_primary),
                    )
                    .wrap(),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::ghost(ui, "Rescan").on_hover_text("Scan again, in the mode chosen here.").clicked() {
                    state.rescan();
                }
                egui::ComboBox::from_id_salt("rescan-mode").width(120.0).selected_text(state.mode.to_string()).show_ui(
                    ui,
                    |ui| {
                        for mode in [ScanMode::Safe, ScanMode::Moderate, ScanMode::Expert] {
                            ui.selectable_value(&mut state.mode, mode, mode.to_string());
                        }
                    },
                );
                widgets::body(ui, "Mode");
            });
        });

        let (bg, fg) = p.tone(Tone::Info);
        for note in &state.notes {
            ui.add_space(4.0);
            Frame::new().fill(bg).corner_radius(CornerRadius::same(5)).inner_margin(Margin::symmetric(10, 6)).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(Label::new(RichText::new(note).size(12.0).color(fg)).wrap());
                },
            );
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if widgets::ghost(ui, "Select recommended").clicked() {
                state.select_recommended();
            }
            if widgets::ghost(ui, "Select all")
                .on_hover_text(
                    "Everything that is not protected. Protected items are only ever selected one by one, or with their \
                     own group's Select all.",
                )
                .clicked()
            {
                state.select_all();
            }
            if widgets::ghost(ui, "Select none").clicked() {
                state.select(|_, _| false);
            }

            if state.overridable_count() > 0 {
                ui.add_space(10.0);
                let mut allow = state.allow_protected;
                if ui
                    .checkbox(&mut allow, "Allow removing protected items")
                    .on_hover_text(
                        "Lets you select items that belong to or are shared with another program. You will be warned \
                         first. Anything that is part of Windows stays protected regardless.",
                    )
                    .changed()
                {
                    // No is the default: turning protection off has to be a deliberate second choice.
                    if !allow || confirm("Turn protection off?", &state.override_warning(), rfd::MessageLevel::Warning) {
                        state.set_allow_protected(allow);
                    }
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::body(ui, &state.selected_summary());
            });
        });
    });

    if state.rows.is_empty() {
        ui.add_space(((ui.available_height() - 80.0) / 2.0).max(10.0));
        ui.vertical_centered(|ui| {
            widgets::h2(ui, "Nothing left behind");
            ui.add_space(6.0);
            ui.set_max_width(380.0);
            widgets::body(
                ui,
                "The uninstaller cleaned up after itself, as far as this mode looks. Expert mode searches further.",
            );
        });
        return;
    }

    let elevated = state.elevated;
    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        for (group, indexes) in state.groups() {
            let collapsed = state.collapsed.contains(&group);

            Frame::new().inner_margin(Margin { left: 22, right: 22, top: 14, bottom: 4 }).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let chevron = if collapsed { "▸" } else { "▾" };
                    let header = ui.add(
                        Label::new(
                            RichText::new(format!("{chevron}  {group}"))
                                .size(12.0)
                                .family(theme::semibold())
                                .color(p.text_primary),
                        )
                        .sense(Sense::click()),
                    );
                    ui.label(RichText::new(format!("  ({})", indexes.len())).size(12.0).color(p.text_muted));
                    if header.clicked() {
                        if collapsed {
                            state.collapsed.remove(&group);
                        } else {
                            state.collapsed.insert(group.clone());
                        }
                    }
                    if header.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if link(ui, "None").clicked() {
                            state.select_group(&group, false);
                        }
                        if link(ui, "Select all").clicked() {
                            state.select_group(&group, true);
                        }
                    });
                });
            });

            if collapsed {
                continue;
            }

            for index in indexes {
                leftover_row(state, ui, index, elevated);
            }
        }
        ui.add_space(12.0);
    });
}

fn link(ui: &mut Ui, text: &str) -> egui::Response {
    let p = Palette::of(ui);
    let response = ui.add(Label::new(RichText::new(text).size(11.5).color(p.accent)).sense(Sense::click()));
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

fn leftover_row(state: &mut SessionState, ui: &mut Ui, index: usize, elevated: bool) {
    let p = Palette::of(ui);
    let allow = state.allow_protected;

    Frame::new().outer_margin(Margin { left: 22, right: 18, top: 3, bottom: 0 }).show(ui, |ui| {
        let row = &state.rows[index];
        let can_select = row.can_select(allow);
        let chips = row.chips(allow, elevated);
        let mut selected = row.selected;
        let mut show = false;

        let response = Frame::new()
            .fill(p.surface_row)
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_top(|ui| {
                    ui.add_enabled(can_select, egui::Checkbox::without_text(&mut selected));

                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        show = widgets::button(ui, Kind::Ghost, "Show", true)
                            .on_hover_text("Open it where it lives: Explorer for files, Registry Editor for keys.")
                            .clicked();

                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.spacing_mut().interact_size.y = 0.0;
                                ui.label(RichText::new(row.item.kind_name()).size(theme::CAPTION).color(p.text_muted));
                                ui.add_space(3.0);
                                for chip in &chips {
                                    widgets::chip(ui, &chip.text, chip.tone, &chip.explanation);
                                }
                            });
                            ui.add_space(2.0);
                            widgets::field_value(ui, &row.item.display_path());
                            ui.add_space(2.0);
                            widgets::caption(ui, row.item.protected_because.as_deref().unwrap_or(&row.item.reason));
                            if let Some(caution) = &row.item.caution {
                                let (_, fg) = p.tone(Tone::Warning);
                                ui.add(Label::new(RichText::new(caution).size(theme::CAPTION).color(fg)).wrap());
                            }
                        });
                    });
                });
            })
            .response;

        if response.hovered() && !can_select {
            response.on_hover_text(row.item.protected_because.clone().unwrap_or_default());
        }

        if selected != state.rows[index].selected {
            state.rows[index].selected = selected && can_select;
        }
        if show {
            open_location(state, index);
        }
    });
}

/// Shows an item where it lives: Explorer for files, Registry Editor for keys, the right console
/// otherwise.
fn open_location(state: &mut SessionState, index: usize) {
    use uproot_core::leftover_item::LeftoverKind;
    let item = &state.rows[index].item;
    let path = std::path::Path::new(&item.path);

    let result = match item.kind {
        LeftoverKind::Folder if path.is_dir() => {
            std::process::Command::new("explorer.exe").arg(&item.path).spawn().map(|_| ())
        }
        LeftoverKind::File if path.is_file() => reveal_file(&item.path),
        LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::PathEntry => {
            if let Some(key) = &item.registry_key {
                crate::app::open_registry_editor_at(key);
            }
            Ok(())
        }
        LeftoverKind::Service => open_console("services.msc"),
        LeftoverKind::ScheduledTask => open_console("taskschd.msc"),
        LeftoverKind::FirewallRule => open_console("wf.msc"),
        _ => Ok(()),
    };

    if let Err(error) = result {
        state.status = format!("Could not open it: {error}");
    }
}

/// Reveals a file in Explorer using SHOpenFolderAndSelectItems so paths containing spaces, commas,
/// or quotes open reliably; falls back to opening the parent folder.
fn reveal_file(file_path: &str) -> std::io::Result<()> {
    if try_open_folder_and_select_item(file_path) {
        return Ok(());
    }
    if let Some(parent) = std::path::Path::new(file_path).parent().filter(|p| p.is_dir()) {
        std::process::Command::new("explorer.exe").arg(parent).spawn().map(|_| ())?;
    }
    Ok(())
}

fn try_open_folder_and_select_item(path: &str) -> bool {
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize};
    use windows::Win32::UI::Shell::{SHOpenFolderAndSelectItems, SHParseDisplayName};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    unsafe {
        let com_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let mut pidl = std::ptr::null_mut();
        let ok = SHParseDisplayName(PCWSTR(wide.as_ptr()), None, &mut pidl, 0, None).is_ok() && !pidl.is_null() && {
            let selected = SHOpenFolderAndSelectItems(pidl, None, 0).is_ok();
            CoTaskMemFree(Some(pidl as _));
            selected
        };
        if com_init {
            CoUninitialize();
        }
        ok
    }
}

/// A management console, opened through the shell as double-clicking it would.
fn open_console(console: &str) -> std::io::Result<()> {
    std::process::Command::new("cmd.exe")
        .raw_arg(format!("/c start \"\" {console}"))
        .creation_flags(0x0800_0000)
        .spawn()
        .map(|_| ())
}

fn done(state: &mut SessionState, ui: &mut Ui) {
    let p = Palette::of(ui);

    Frame::new().inner_margin(Margin { left: 22, right: 22, top: 16, bottom: 6 }).show(ui, |ui| {
        ui.add(
            Label::new(
                RichText::new(state.done_summary()).size(theme::H2).family(theme::semibold()).color(p.text_primary),
            )
            .wrap(),
        );

        if let Some(folder) = state.backup_folder().map(str::to_string) {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.scope(|ui| {
                    ui.set_max_width((ui.available_width() - 320.0).max(200.0));
                    let mut job = egui::text::LayoutJob::default();
                    let font = egui::FontId::new(theme::CAPTION, egui::FontFamily::Proportional);
                    let mono = egui::FontId::new(theme::CAPTION, egui::FontFamily::Monospace);
                    job.append("Backed up to ", 0.0, egui::TextFormat::simple(font.clone(), p.text_muted));
                    job.append(&folder, 0.0, egui::TextFormat::simple(mono, p.text_muted));
                    job.append(
                        " with files in the Recycle Bin. Undo puts it all back now; Restore removed items in the main \
                         window can do it later.",
                        0.0,
                        egui::TextFormat::simple(font, p.text_muted),
                    );
                    ui.add(Label::new(job).wrap());
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::ghost(ui, "Open backup folder").clicked() && std::path::Path::new(&folder).is_dir() {
                        let _ = std::process::Command::new("explorer.exe").arg(&folder).spawn();
                    }
                    if widgets::button(ui, Kind::Ghost, "Undo this removal", state.can_undo()).clicked()
                        && let Some(question) = state.undo_question()
                        && confirm("Undo the removal", &question, rfd::MessageLevel::Info)
                    {
                        state.undo();
                    }
                });
            });
        }
    });

    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        for outcome in &state.outcomes {
            Frame::new().outer_margin(Margin { left: 22, right: 18, top: 3, bottom: 0 }).show(ui, |ui| {
                Frame::new()
                    .fill(p.surface_row)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_top(|ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(92.0, 20.0),
                                Layout::left_to_right(Align::Min),
                                |ui| {
                                    ui.spacing_mut().interact_size.y = 0.0;
                                    widgets::chip(
                                        ui,
                                        &outcome.status.text,
                                        outcome.status.tone,
                                        &outcome.status.explanation,
                                    );
                                },
                            );
                            ui.vertical(|ui| {
                                widgets::field_value(ui, &outcome.path);
                                widgets::caption(ui, &outcome.message);
                            });
                        });
                    });
            });
        }
        ui.add_space(12.0);
    });
}

fn footer(state: &mut SessionState, ui: &mut Ui, requests: &mut Requests) {
    let p = Palette::of(ui);
    let (_, warning) = p.tone(Tone::Warning);

    ui.horizontal(|ui| {
        ui.scope(|ui| {
            ui.set_max_width((ui.available_width() - 300.0).max(200.0));
            ui.vertical(|ui| {
                if !state.status.is_empty() {
                    ui.add(Label::new(RichText::new(&state.status).size(theme::CAPTION).color(warning)).wrap());
                }
                if state.step == Step::Results && state.needs_admin_for_selection() {
                    ui.add(
                        Label::new(
                            RichText::new(
                                "Some selected items need administrator rights and will fail from this window. Restart \
                                 as admin from the main window to remove them.",
                            )
                            .size(theme::CAPTION)
                            .color(warning),
                        )
                        .wrap(),
                    );
                }
            });
        });

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| match state.step {
            Step::Options => {
                if widgets::button(ui, Kind::Primary, &state.start_button_text(), true).clicked() {
                    state.start();
                }
                if widgets::ghost(ui, "Cancel").clicked() {
                    requests.close = true;
                }
            }
            Step::Results => {
                let label = format!("Remove selected ({})", state.selected_count());
                if widgets::button(ui, Kind::Primary, &label, true).clicked() {
                    match state.removal_question() {
                        None => alert("Remove leftovers", "Nothing is selected."),
                        Some(question) => {
                            if confirm("Remove leftovers", &question, rfd::MessageLevel::Warning) {
                                state.remove();
                            }
                        }
                    }
                }
                if widgets::ghost(ui, "Close").clicked() {
                    requests.close = true;
                }
            }
            Step::Done
                if widgets::button(ui, Kind::Primary, "Close", true).clicked() => {
                    requests.close = true;
                }
            _ => {}
        });
    });
}

/// A Yes/No question in a Windows message box.
pub fn confirm(title: &str, message: &str, level: rfd::MessageLevel) -> bool {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(level)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}

pub fn alert(title: &str, message: &str) {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(rfd::MessageLevel::Info)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}
