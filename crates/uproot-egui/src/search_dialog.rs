//! Find leftovers of a removed program: a name, perhaps a publisher and an install folder, for a
//! program that is no longer listed.

use eframe::egui::{self, Align, Label, Layout, Margin, RichText, TextEdit, Ui};
use uproot_core::path_rules;
use uproot_core::program_names;
use uproot_core::uninstall_session;
use uproot_core::uninstaller_analyzer;

use crate::theme::{Palette, Tone};
use crate::widgets::{self, Kind};

const FOLDER_HINT: &str = "Where it was installed, if you know. The folder is offered for removal, and anything still \
                           pointing into it — shortcuts, startup entries, services, tasks, firewall rules, PATH entries \
                           — is found for certain.";

#[derive(Default)]
pub struct SearchDialog {
    pub name: String,
    pub publisher: String,
    pub folder: String,
    /// Set when the full check of the folder found a problem the quick one could not.
    checked_problem: Option<String>,
    focused: bool,
}

/// What the person chose.
pub enum Outcome {
    Open,
    Cancel,
    Search { name: String, publisher: Option<String>, folder: Option<String> },
}

impl SearchDialog {
    fn install_folder(&self) -> Option<String> {
        path_rules::normalize(&self.folder)
    }

    /// A folder that is not there, or holds far more than one program, cannot be anyone's install
    /// folder.
    fn folder_problem(&self) -> Option<String> {
        if self.folder.trim().is_empty() {
            return None;
        }
        let folder = self.install_folder().filter(|f| std::path::Path::new(f).is_dir());
        match folder {
            None => Some("That folder does not exist.".into()),
            Some(f) if uninstaller_analyzer::is_too_broad(&f) => Some(
                "That folder holds far more than one program, so it cannot be one program's install folder.".into(),
            ),
            Some(_) => self.checked_problem.clone(),
        }
    }

    /// A name too generic to match anything would only produce an empty scan.
    fn name_ok(&self) -> bool {
        !program_names::is_generic(Some(&program_names::clean_display_name(Some(self.name.trim()))))
    }

    pub fn show(&mut self, ui: &mut Ui) -> Outcome {
        let mut outcome = Outcome::Open;
        let p = Palette::of(ui);

        let modal = egui::Modal::new(egui::Id::unique("find-leftovers")).frame(
            egui::Frame::new()
                .fill(p.surface_panel)
                .corner_radius(8)
                .stroke(egui::Stroke::new(1.0, p.divider))
                .inner_margin(Margin::symmetric(22, 18)),
        );

        let response = modal.show(ui.ctx(), |ui| {
            ui.set_width(500.0);
            widgets::h1(ui, "Find leftovers of a removed program");
            ui.add_space(4.0);
            widgets::body(
                ui,
                "For a program that is no longer in the list — uninstalled some other way, or never listed. The scan \
                 works from its name and publisher: folders and keys named after it, and scheduled tasks, services and \
                 startup entries left pointing at files that are gone.",
            );

            widgets::section(ui, "PROGRAM NAME");
            let name = ui
                .add(TextEdit::singleline(&mut self.name).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 5)));
            if !self.focused {
                name.request_focus();
                self.focused = true;
            }
            widgets::caption(
                ui,
                "As it was listed, for example \"Adobe Creative Cloud\". A shorter, distinctive name finds more.",
            );

            widgets::section(ui, "PUBLISHER (OPTIONAL)");
            ui.add(
                TextEdit::singleline(&mut self.publisher).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 5)),
            );
            widgets::caption(
                ui,
                "Lets the scan look inside the publisher's own folders and keys, such as ProgramData\\Adobe.",
            );

            widgets::section(ui, "INSTALL FOLDER (OPTIONAL)");
            ui.horizontal(|ui| {
                let changed = ui
                    .add(
                        TextEdit::singleline(&mut self.folder)
                            .desired_width(ui.available_width() - 100.0)
                            .margin(Margin::symmetric(8, 5)),
                    )
                    .changed();
                if changed {
                    self.checked_problem = None;
                }
                if widgets::ghost(ui, "Browse…").clicked() {
                    let mut dialog = rfd::FileDialog::new().set_title("Where was the program installed?");
                    if let Some(current) = self.install_folder().filter(|f| std::path::Path::new(f).is_dir()) {
                        dialog = dialog.set_directory(current);
                    }
                    if let Some(folder) = dialog.pick_folder() {
                        self.folder = folder.to_string_lossy().into_owned();
                        self.checked_problem = None;
                    }
                }
            });
            let problem = self.folder_problem();
            match &problem {
                Some(problem) => {
                    let (_, fg) = p.tone(Tone::Warning);
                    ui.add(Label::new(RichText::new(problem).size(crate::theme::CAPTION).color(fg)).wrap());
                }
                None => {
                    widgets::caption(ui, FOLDER_HINT);
                }
            }

            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let can = self.name_ok() && problem.is_none();
                let enter = can && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if widgets::button(ui, Kind::Primary, "Continue", can).clicked() || enter {
                    outcome = self.search();
                }
                if widgets::ghost(ui, "Cancel").clicked() {
                    outcome = Outcome::Cancel;
                }
            });
        });

        if response.should_close() && matches!(outcome, Outcome::Open) {
            outcome = Outcome::Cancel;
        }
        outcome
    }

    /// A named folder is checked against the whole safety policy before going on — every installed
    /// program, standard and known folders wherever they have been moved — since it will be offered
    /// for removal along with everything pointing into it. Too slow to run on every keystroke.
    fn search(&mut self) -> Outcome {
        if !self.folder.trim().is_empty()
            && let Some(problem) = uninstall_session::check_install_folder(Some(&self.folder))
        {
            self.checked_problem = Some(problem);
            return Outcome::Open;
        }
        let publisher = self.publisher.trim();
        Outcome::Search {
            name: self.name.trim().to_string(),
            publisher: (!publisher.is_empty()).then(|| publisher.to_string()),
            folder: self.install_folder(),
        }
    }
}
