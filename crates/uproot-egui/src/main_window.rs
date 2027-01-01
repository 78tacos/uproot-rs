//! The main window: installed programs on the left, how the selected one's uninstaller works on
//! the right.

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Frame, Key, Layout, Margin, Panel, RichText, ScrollArea, Sense,
    Stroke, StrokeKind, TextEdit, Ui, UiBuilder, Vec2,
};
use uproot_core::elevation::AccountContext;
use uproot_core::installed_program::short_account;
use uproot_core::program_owner;
use uproot_core::sizes;

use crate::app::{Action, UprootApp};
use crate::programs::{self, SORTS, finding_style};
use crate::theme::{self, Palette, Tone};
use crate::widgets::{self, Kind};

const ROW_HEIGHT: f32 = 92.0;

pub fn show(app: &mut UprootApp, ui: &mut Ui) -> Vec<Action> {
    let mut actions = Vec::new();
    let p = Palette::of(ui);

    Panel::top("header")
        .frame(Frame::new().fill(p.surface_panel).inner_margin(Margin::symmetric(18, 14)))
        .show(ui, |ui| header(app, ui, &mut actions));

    let account = AccountContext::current();
    if !app.is_elevated() {
        Panel::top("elevation")
            .frame(Frame::new().fill(p.tone(Tone::Warning).0).inner_margin(Margin::symmetric(18, 10)))
            .show(ui, |ui| {
                let tooltip = restart_tooltip(account);
                if widgets::notice(
                    ui,
                    Tone::Warning,
                    "Running as a standard user. Uninstallers still ask for rights themselves, but leftovers in Program \
                     Files, ProgramData, the machine-wide registry and other people's profiles can only be removed as \
                     administrator.",
                    Some("Restart as admin"),
                    &tooltip,
                ) {
                    actions.push(Action::RestartAsAdmin);
                }
            });
    } else if account.as_another_account
        && let Some(notice) = other_account_notice(account)
    {
        Panel::top("other-account")
            .frame(Frame::new().fill(p.tone(Tone::Danger).0).inner_margin(Margin::symmetric(18, 10)))
            .show(ui, |ui| {
                widgets::notice(ui, Tone::Danger, &notice, None, "");
            });
    }

    Panel::top("filters")
        .frame(Frame::new().fill(p.surface).inner_margin(Margin::symmetric(18, 10)))
        .show(ui, |ui| filters(app, ui));

    Panel::bottom("status").frame(Frame::new().fill(p.surface_panel).inner_margin(Margin::symmetric(18, 9))).show(
        ui,
        |ui| {
            ui.add(egui::Label::new(RichText::new(&app.status).size(12.0).color(p.text_secondary)).truncate());
            if app.loading || app.preparing_batch {
                ui.add_space(4.0);
                widgets::busy_line(ui);
            }
        },
    );

    if !app.programs.cart_rows().is_empty() {
        Panel::bottom("cart-bar")
            .frame(
                Frame::new()
                    .fill(p.surface_panel)
                    .stroke(Stroke::new(1.0, p.divider))
                    .inner_margin(Margin::symmetric(18, 10)),
            )
            .show(ui, |ui| cart_bar(app, ui, &mut actions));
    }

    Panel::right("detail")
        .resizable(true)
        .default_size(470.0)
        .size_range(340.0..=760.0)
        .frame(Frame::new().fill(p.surface_panel))
        .show(ui, |ui| detail(app, ui, &mut actions));

    egui::CentralPanel::default().frame(Frame::new().fill(p.surface)).show(ui, |ui| list(app, ui, &mut actions));

    actions
}

fn header(app: &mut UprootApp, ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            widgets::h1(ui, "Uninstall programs");
            ui.add_space(2.0);
            widgets::body(ui, &app.programs.summary_line());
        });

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::ghost(ui, "Refresh").clicked() {
                actions.push(Action::Refresh);
            }
            if widgets::ghost(ui, "Export list…")
                .on_hover_text("Save the programs shown, as filtered and sorted, to a CSV file.")
                .clicked()
            {
                actions.push(Action::Export);
            }
            if widgets::ghost(ui, "Find leftovers of a removed program…")
                .on_hover_text(
                    "For a program that is no longer listed: search by its name, publisher and install folder for the \
                     files, keys, tasks and services it left behind.",
                )
                .clicked()
            {
                actions.push(Action::FindLeftovers);
            }
            if widgets::ghost(ui, "Restore removed items…")
                .on_hover_text(
                    "Every removal is backed up. Put back registry items, tasks, services, PATH entries and firewall \
                     rules from their backups, and files from the Recycle Bin.",
                )
                .clicked()
            {
                actions.push(Action::Restore);
            }
            if let Some(offer) = &app.install_offer
                && widgets::button(ui, Kind::Cta, &offer.label, true).on_hover_text(&offer.tooltip).clicked()
            {
                actions.push(Action::Install);
            }
        });
    });
}

fn filters(app: &mut UprootApp, ui: &mut Ui) {
    let list = &mut app.programs;
    let mut changed = false;

    ui.horizontal(|ui| {
        changed |= ui
            .add(
                TextEdit::singleline(&mut list.search)
                    .hint_text("Search by name, publisher or registry key")
                    .desired_width(320.0)
                    .margin(Margin::symmetric(8, 5)),
            )
            .on_hover_text("Filter by name, publisher or registry key")
            .changed();

        ui.add_space(4.0);
        let options = programs::filters();
        let current = options.iter().find(|(f, _)| *f == list.filter).map(|(_, l)| l.clone()).unwrap_or_default();
        egui::ComboBox::from_id_salt("filter").width(210.0).selected_text(current).show_ui(ui, |ui| {
            for (filter, label) in &options {
                changed |= ui.selectable_value(&mut list.filter, *filter, label.as_str()).changed();
            }
        });

        ui.add_space(6.0);
        widgets::body(ui, "Sort");
        let current = SORTS.iter().find(|(s, _)| *s == list.sort).map(|(_, l)| *l).unwrap_or_default();
        egui::ComboBox::from_id_salt("sort").width(140.0).selected_text(current).show_ui(ui, |ui| {
            for (sort, label) in SORTS {
                changed |= ui.selectable_value(&mut list.sort, sort, label).changed();
            }
        });

        ui.add_space(6.0);
        changed |= ui
            .checkbox(&mut list.show_hidden, "Show hidden entries")
            .on_hover_text("Also list what Apps & Features hides: system components, updates and the parts of bundles.")
            .changed();
    });

    if changed {
        list.refresh();
    }
}

fn list(app: &mut UprootApp, ui: &mut Ui, actions: &mut Vec<Action>) {
    let p = Palette::of(ui);

    // The arrow keys move the selection when nothing else is taking keystrokes.
    if !ui.ctx().egui_wants_keyboard_input() {
        let (up, down) = ui.input(|i| (i.key_pressed(Key::ArrowUp), i.key_pressed(Key::ArrowDown)));
        if up {
            app.programs.step(-1);
        }
        if down {
            app.programs.step(1);
        }
    }

    if app.programs.visible.is_empty() {
        ui.centered_and_justified(|ui| {
            widgets::body(ui, if app.loading { "Loading installed programs…" } else { "No programs match." });
        });
        return;
    }

    let count = app.programs.visible.len();
    ScrollArea::vertical().auto_shrink(false).show_rows(ui, ROW_HEIGHT, count, |ui, range| {
        ui.add_space(5.0);
        for visible_index in range {
            let row_index = app.programs.visible[visible_index];
            let selected = app.programs.selected.contains(&row_index);
            let row_id = app.programs.rows[row_index].id().to_string();
            let in_cart = app.programs.cart_contains(&row_id);

            let width = ui.available_width();
            let (outer, _) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::hover());
            let card = egui::Rect::from_min_max(outer.min + Vec2::new(12.0, 0.0), outer.max - Vec2::new(10.0, 5.0));

            let id = ui.make_persistent_id(("program-row", row_index));
            let response = ui.interact(card, id, Sense::click());
            let name = app.programs.rows[row_index].name().to_string();
            response.widget_info(|| egui::WidgetInfo::selected(egui::Role::ListItem, true, selected, &name));

            let fill = if selected {
                p.row_selected
            } else if response.hovered() {
                p.row_hover
            } else {
                p.surface_row
            };
            let stroke = if selected {
                Stroke::new(1.0, p.accent)
            } else if in_cart {
                Stroke::new(1.0, p.accent.gamma_multiply(0.45))
            } else {
                Stroke::NONE
            };
            ui.painter().rect(card, CornerRadius::same(7), fill, stroke, StrokeKind::Inside);

            let inner = card.shrink2(Vec2::new(12.0, 9.0));
            let cart_width = if in_cart { 82.0 } else { 66.0 };
            let cart_rect = egui::Rect::from_min_max(
                egui::pos2(inner.right() - cart_width, inner.top()),
                egui::pos2(inner.right(), inner.top() + 24.0),
            );
            let cart_resp = ui.interact(cart_rect, ui.make_persistent_id(("program-cart", row_index)), Sense::click());
            let cart_label = if in_cart { "✓ In cart" } else { "+ Cart" };
            let cart_tip = if in_cart {
                "Remove from the uninstall cart."
            } else {
                "Add to the uninstall cart without changing your selection or filters."
            };
            cart_resp.widget_info(|| {
                let text = if in_cart { format!("Remove {name} from cart") } else { format!("Add {name} to cart") };
                egui::WidgetInfo::labeled(egui::Role::Button, true, text)
            });

            let (cart_fill, cart_stroke, cart_fg) = if in_cart {
                let (bg, fg) = p.tone(Tone::Info);
                (
                    if cart_resp.hovered() { p.row_selected } else { bg },
                    Stroke::new(1.0, p.accent.gamma_multiply(0.6)),
                    fg,
                )
            } else if cart_resp.hovered() {
                (p.row_action_bg, Stroke::new(1.0, p.accent), p.text_primary)
            } else {
                (Color32::TRANSPARENT, Stroke::new(1.0, p.divider), p.text_secondary)
            };
            let text_area = egui::Rect::from_min_max(inner.min, egui::pos2(cart_rect.left() - 8.0, inner.bottom()));
            let row = &app.programs.rows[row_index];
            ui.scope_builder(UiBuilder::new().max_rect(text_area).layout(Layout::top_down(Align::Min)), |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                widgets::h2(ui, row.name());
                ui.add(
                    egui::Label::new(RichText::new(&row.summary).size(theme::CAPTION).color(p.text_muted)).truncate(),
                );
            });
            let chips_area = egui::Rect::from_min_max(egui::pos2(inner.left(), inner.top() + 44.0), inner.max);
            ui.scope_builder(UiBuilder::new().max_rect(chips_area).layout(Layout::top_down(Align::Min)), |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.spacing_mut().interact_size.y = 0.0;
                    for chip in &row.chips {
                        widgets::chip(ui, &chip.text, chip.tone, &chip.explanation);
                    }
                });
            });

            ui.painter().rect(cart_rect, CornerRadius::same(5), cart_fill, cart_stroke, StrokeKind::Inside);
            ui.painter().text(
                cart_rect.center(),
                egui::Align2::CENTER_CENTER,
                cart_label,
                egui::FontId::new(11.5, theme::semibold()),
                cart_fg,
            );
            if cart_resp.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            let cart_clicked = cart_resp.on_hover_text(cart_tip).clicked();
            if cart_clicked {
                actions.push(Action::ToggleCart(row_id.clone()));
            }

            if response.clicked() && !cart_clicked {
                let modifiers = ui.input(|i| i.modifiers);
                app.programs.click(visible_index, modifiers.command, modifiers.shift);
            }
            if response.secondary_clicked() && !selected {
                app.programs.click(visible_index, false, false);
            }

            let multi = app.programs.is_multi_select();
            let count = app.programs.selected.len();
            response.context_menu(|ui| {
                // With several programs selected only the action on all of them is offered: the
                // others would act on whichever one happens to be first.
                if multi {
                    if ui.button(format!("Uninstall {count} selected…")).clicked() {
                        actions.push(Action::UninstallSelected);
                        ui.close();
                    }
                    if ui.button(format!("Add {count} selected to cart")).clicked() {
                        actions.push(Action::AddSelectedToCart);
                        ui.close();
                    }
                    return;
                }
                let analysed = app.programs.analysis_of_selected().is_some();
                let can_uninstall = app.programs.analysis_of_selected().is_some_and(|a| a.can_uninstall());
                if ui.add_enabled(can_uninstall, egui::Button::new("Uninstall…")).clicked() {
                    actions.push(Action::Uninstall { leftovers_only: false });
                    ui.close();
                }
                if ui.add_enabled(analysed, egui::Button::new("Remove leftovers only…")).clicked() {
                    actions.push(Action::Uninstall { leftovers_only: true });
                    ui.close();
                }
                let toggle_label = if in_cart { "Remove from cart" } else { "Add to cart" };
                if ui.button(toggle_label).clicked() {
                    actions.push(Action::ToggleCart(row_id.clone()));
                    ui.close();
                }
                ui.separator();
                if ui.button("Open install folder").clicked() {
                    actions.push(Action::OpenInstallFolder);
                    ui.close();
                }
                if ui.button("Open its registry entry").clicked() {
                    actions.push(Action::OpenRegistryEntry);
                    ui.close();
                }
                if ui.button("Copy name and version").clicked() {
                    actions.push(Action::CopyName);
                    ui.close();
                }
            });
        }
    });
}

fn detail(app: &mut UprootApp, ui: &mut Ui, actions: &mut Vec<Action>) {
    let Some(row) = app.programs.selected_row() else {
        ui.centered_and_justified(|ui| {
            widgets::body(ui, "Select a program to see how its uninstaller works.");
        });
        return;
    };

    let p = Palette::of(ui);
    let analysis = app.programs.analysis_of_selected();
    let analyzing = app.analyzing.as_deref() == Some(row.id());

    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        Frame::new().inner_margin(Margin::symmetric(18, 14)).show(ui, |ui| {
            ui.set_width(ui.available_width());

            if app.programs.is_multi_select() {
                let (bg, fg) = p.tone(Tone::Info);
                Frame::new()
                    .fill(bg)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Several programs are selected. Their uninstallers run one after another, then a \
                                     single scan covers what they all left.",
                                )
                                .size(theme::BODY)
                                .color(fg),
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            let count = app.programs.selected.len();
                            let label = format!("Uninstall {count} selected…");
                            if widgets::button(ui, Kind::Primary, &label, !app.preparing_batch).clicked() {
                                actions.push(Action::UninstallSelected);
                            }
                            let all_in_cart = app
                                .programs
                                .selected
                                .iter()
                                .all(|&i| app.programs.cart_contains(app.programs.rows[i].id()));
                            let cart_label = if all_in_cart {
                                format!("All {count} in cart")
                            } else {
                                format!("Add {count} to cart")
                            };
                            if widgets::button(ui, Kind::Ghost, &cart_label, !all_in_cart)
                                .on_hover_text("Queue these programs in the uninstall cart so you can keep browsing.")
                                .clicked()
                            {
                                actions.push(Action::AddSelectedToCart);
                            }
                        });
                    });
                ui.add_space(14.0);
            }

            widgets::h1(ui, row.name());
            ui.add_space(2.0);
            widgets::caption(ui, &row.summary);
            ui.add_space(12.0);

            let row_id = row.id().to_string();
            let in_cart = app.programs.cart_contains(&row_id);
            ui.horizontal_wrapped(|ui| {
                let can_uninstall = analysis.is_some_and(|a| a.can_uninstall()) && !analyzing;
                if widgets::button(ui, Kind::Primary, "Uninstall…", can_uninstall)
                    .on_hover_text(
                        "Runs the program's own uninstaller, waits for it to finish properly, then scans for what it \
                         left behind. Nothing else is removed until you have reviewed it.",
                    )
                    .clicked()
                {
                    actions.push(Action::Uninstall { leftovers_only: false });
                }

                let cart_text = if in_cart { "In cart ✓" } else { "Add to cart" };
                let cart_tip = if in_cart {
                    "Remove this program from the uninstall cart."
                } else {
                    "Queue this program in the uninstall cart so you can keep searching and uninstall several together."
                };
                if widgets::ghost(ui, cart_text).on_hover_text(cart_tip).clicked() {
                    actions.push(Action::ToggleCart(row_id));
                }

                let can_scan = analysis.is_some_and(|a| a.program.is_registered) && !analyzing;
                if widgets::button(ui, Kind::Ghost, "Remove leftovers only…", can_scan)
                    .on_hover_text(
                        "Skips the uninstaller and scans straight away. For a program whose uninstaller is missing or \
                         broken, or that was already uninstalled but is still listed.",
                    )
                    .clicked()
                {
                    actions.push(Action::Uninstall { leftovers_only: true });
                }

                let has_folder = analysis.is_some_and(|a| a.install_location.is_some());
                if widgets::button(ui, Kind::Ghost, "Open folder", has_folder).clicked() {
                    actions.push(Action::OpenInstallFolder);
                }
            });

            widgets::section(ui, "ENTRY");
            widgets::field_value(ui, &row.program.id());

            widgets::section(ui, "INSTALLED AT");
            let location = analysis.and_then(|a| a.install_location.as_deref()).unwrap_or("Not recorded");
            widgets::field_value(ui, location);

            widgets::section(ui, "UNINSTALLER");
            if analyzing {
                widgets::caption(ui, "Examining the uninstaller…");
            } else if let Some(analysis) = analysis {
                widgets::caption(ui, &format!("Analysed with {}.", analysis.technology_name()));
            }

            if let Some(analysis) = analysis {
                widgets::field_label(ui, "Registered command");
                let registered = match &analysis.registered_command {
                    Some(command) => command.display(),
                    None if analysis.program.is_store_app() => "None — Windows removes packaged apps itself.".into(),
                    None => String::new(),
                };
                widgets::field_value(ui, &registered);

                if let Some(run) = &analysis.interactive_command
                    && Some(run) != analysis.registered_command.as_ref()
                {
                    widgets::field_label(ui, "What Uproot will run instead");
                    widgets::field_value(ui, &run.display());
                }

                widgets::field_label(ui, "Unattended");
                let quiet = match &analysis.quiet_command {
                    Some(command) => command.display(),
                    None => "Not available — its own dialogs will ask the questions.".into(),
                };
                widgets::field_value(ui, &quiet);

                if !analysis.findings.is_empty() {
                    widgets::section(ui, "WHAT THE ANALYSIS FOUND");
                    for finding in &analysis.findings {
                        let (tone, symbol) = finding_style(finding.tone);
                        ui.horizontal_top(|ui| {
                            ui.add_space(0.0);
                            widgets::marker(ui, tone, symbol);
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                widgets::strong(ui, &finding.title);
                                ui.add(
                                    egui::Label::new(RichText::new(&finding.detail).size(12.0).color(p.text_secondary))
                                        .wrap(),
                                );
                            });
                        });
                        ui.add_space(8.0);
                    }
                }
            }
            ui.add_space(16.0);
        });
    });
}

fn cart_bar(app: &UprootApp, ui: &mut Ui, actions: &mut Vec<Action>) {
    let p = Palette::of(ui);
    let rows = app.programs.cart_rows();
    let count = rows.len();

    if app.cart_open {
        ui.horizontal(|ui| {
            ui.label(RichText::new("UNINSTALL CART").size(10.5).family(theme::semibold()).color(p.text_muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                widgets::caption(ui, "Programs run in the order listed, then one leftover scan covers them all.");
            });
        });
        ui.add_space(6.0);

        ScrollArea::vertical().id_salt("cart-items").max_height(210.0).auto_shrink([false, true]).show(ui, |ui| {
            for row in &rows {
                let id = row.id().to_string();
                let blocked = program_owner::why_not_here(&row.program);
                Frame::new()
                    .fill(p.surface_row)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::ghost(ui, "Remove")
                                    .on_hover_text("Take this program out of the cart.")
                                    .clicked()
                                {
                                    actions.push(Action::RemoveFromCart(id.clone()));
                                }
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    if ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(row.name())
                                                    .size(theme::BODY)
                                                    .family(theme::semibold())
                                                    .color(p.text_primary),
                                            )
                                            .sense(Sense::click()),
                                        )
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .on_hover_text("Show this program in the list and inspect its uninstaller.")
                                        .clicked()
                                    {
                                        actions.push(Action::InspectCartItem(id));
                                    }
                                    if let Some(reason) = blocked {
                                        widgets::chip(ui, "Other account", Tone::Danger, &reason);
                                    } else if row.uninstaller_missing {
                                        widgets::chip(
                                            ui,
                                            "Uninstaller missing",
                                            Tone::Warning,
                                            "Only its leftovers will be scanned for, with nothing pre-selected.",
                                        );
                                    }
                                    if let Some(kb) = row
                                        .program
                                        .estimated_size_kb
                                        .and_then(|kb| u64::try_from(kb).ok())
                                        .filter(|&kb| kb > 0)
                                    {
                                        widgets::chip(
                                            ui,
                                            &sizes::format(kb.saturating_mul(1024)),
                                            Tone::Neutral,
                                            "Estimated disk size.",
                                        );
                                    }
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&row.summary).size(theme::CAPTION).color(p.text_muted),
                                        )
                                        .truncate(),
                                    );
                                });
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        });
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
    }

    ui.horizontal(|ui| {
        widgets::strong(ui, &app.programs.cart_summary());

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let uninstall_label = format!("Uninstall {count}…");
            if widgets::button(ui, Kind::Primary, &uninstall_label, !app.preparing_batch)
                .on_hover_text(
                    "Examines every program in the cart, then opens one session to uninstall them in turn and scan for \
                     leftovers.",
                )
                .clicked()
            {
                actions.push(Action::UninstallCart);
            }
            if widgets::ghost(ui, "Clear").clicked() {
                actions.push(Action::ClearCart);
            }
            let toggle = if app.cart_open { "Hide cart" } else { "Review cart" };
            if widgets::ghost(ui, toggle).clicked() {
                actions.push(Action::ToggleCartPanel);
            }
        });
    });
}

/// What Restart as admin will do: for a standard user, it switches to the administrator account.
fn restart_tooltip(account: &AccountContext) -> String {
    restart_tooltip_base(account) + &crate::install_flow::restart_tooltip_suffix()
}

fn restart_tooltip_base(account: &AccountContext) -> String {
    if account.can_elevate_as_self {
        "Closes Uproot and opens it again with administrator rights.".into()
    } else {
        "Your account is a standard user, so this opens Uproot as the administrator account you sign in with. \
         Programs installed for everyone, and that account's own, can be removed there; ones installed just for you \
         cannot."
            .into()
    }
}

fn other_account_notice(account: &AccountContext) -> Option<String> {
    let who = account.describe_other_account()?;
    let short = program_owner::other_account().map(short_account).unwrap_or_else(|| "that account".into());
    Some(format!(
        "{who} Programs installed for everyone can be uninstalled here, and so can {short}'s own, which are labelled \
         \"{short} only\". Ones installed just for you cannot. Files removed here go to {short}'s Recycle Bin, so \
         restore them from there."
    ))
}
