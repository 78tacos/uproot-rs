//! The installed-programs list: what is shown, in what order, and which program is selected. No
//! drawing here; `main_window` draws it.

use std::cmp::Ordering;
use std::collections::HashMap;

use uproot_core::installed_program::{InstalledProgram, InstallerTechnology, ProgramScope, short_account};
use uproot_core::program_owner;
use uproot_core::sizes;
use uproot_core::text::{contains_ic, fold};
use uproot_core::uninstall_command::UninstallCommand;
use uproot_core::uninstaller_analyzer::{self, FindingTone, UninstallerProfile};

use crate::theme::Tone;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    All,
    Everyone,
    JustMe,
    /// Per-user programs of the account Uproot runs as, when that is not the person signed in.
    OtherAccount,
    StoreApps,
    UninstallerMissing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    Name,
    Publisher,
    Newest,
    Largest,
}

/// Elevated as another account, that account's own per-user programs get a filter of their own,
/// named for it, beside "just for me".
pub fn filters() -> Vec<(Filter, String)> {
    let mut filters = vec![
        (Filter::All, "All programs".to_string()),
        (Filter::Everyone, "Installed for everyone".into()),
        (Filter::JustMe, "Installed just for me".into()),
    ];
    if let Some(other) = program_owner::other_account() {
        filters.push((Filter::OtherAccount, format!("Installed just for {}", short_account(other))));
    }
    filters.push((Filter::StoreApps, "Microsoft Store apps".into()));
    filters.push((Filter::UninstallerMissing, "Uninstaller missing".into()));
    filters
}

pub const SORTS: [(Sort, &str); 4] = [
    (Sort::Name, "Name"),
    (Sort::Publisher, "Publisher"),
    (Sort::Newest, "Newest first"),
    (Sort::Largest, "Largest first"),
];

/// A small coloured label.
#[derive(Clone, Debug)]
pub struct Chip {
    pub text: String,
    pub tone: Tone,
    pub explanation: String,
}

impl Chip {
    pub fn new(text: impl Into<String>, tone: Tone, explanation: impl Into<String>) -> Chip {
        Chip { text: text.into(), tone, explanation: explanation.into() }
    }
}

/// One program in the list.
pub struct Row {
    pub program: InstalledProgram,
    pub technology: InstallerTechnology,
    pub uninstaller_missing: bool,
    pub chips: Vec<Chip>,
    pub summary: String,
    id: String,
}

impl Row {
    pub fn new(program: InstalledProgram) -> Row {
        let technology = uninstaller_analyzer::quick_detect(&program);
        let command = UninstallCommand::parse(program.uninstall_string.as_deref());
        let uninstaller_missing =
            !program.is_store_app() && command.is_none_or(|c| !c.is_msi_exec() && !c.file_exists());
        let summary = program.summary();
        let id = fold(&program.id());
        let mut row = Row { program, technology, uninstaller_missing, chips: Vec::new(), summary, id };
        row.chips = row.make_chips();
        row
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.program.display_name
    }

    pub fn technology_name(&self) -> &'static str {
        uninstaller_analyzer::describe(self.technology)
    }

    /// The full analysis can identify what the registry alone could not.
    pub fn apply_analysis(&mut self, analysis: &UninstallerProfile) {
        self.technology = analysis.technology;
        self.uninstaller_missing = analysis.uninstaller_missing;
        self.chips = self.make_chips();
    }

    fn make_chips(&self) -> Vec<Chip> {
        let program = &self.program;
        let mut chips = Vec::new();

        if program.is_store_app() {
            chips.push(Chip::new(
                "Store app",
                Tone::Info,
                match &program.owner {
                    Some(owner) => format!(
                        "A Microsoft Store (MSIX) app of {owner}'s, the account Uproot is running as. Windows removes it itself."
                    ),
                    None => "A Microsoft Store (MSIX) app, installed for your account. Windows removes it itself.".into(),
                },
            ));
            if program.owner.is_some() {
                chips.push(self.owner_chip());
            }
        } else {
            chips.push(if program.scope == ProgramScope::Machine {
                Chip::new(
                    program.installed_for(),
                    Tone::Neutral,
                    "Installed for everyone. Removing its leftovers needs administrator rights.",
                )
            } else if program.owner.is_some() {
                self.owner_chip()
            } else {
                Chip::new(program.installed_for(), Tone::Neutral, "Installed for your account only.")
            });
            chips.push(Chip::new(
                self.technology_name(),
                Tone::Info,
                "The installer framework behind its uninstaller.",
            ));
        }

        if program.is_32bit {
            chips.push(Chip::new("32-bit", Tone::Neutral, "Registered by a 32-bit installer."));
        }
        if self.uninstaller_missing {
            chips.push(Chip::new(
                "Uninstaller missing",
                Tone::Warning,
                "Its uninstaller is gone. Remove its leftovers instead.",
            ));
        }
        if program.is_system_component || program.is_update_or_component {
            chips.push(Chip::new(
                "Hidden",
                Tone::Neutral,
                "Apps & Features does not list this: it is a system component, an update or part of a bundle.",
            ));
        }

        chips
    }

    /// Another account's program, in that account's name, so it never reads as yours.
    fn owner_chip(&self) -> Chip {
        let owner = self.program.owner.as_deref().unwrap_or_default();
        Chip::new(
            self.program.installed_for(),
            Tone::Warning,
            format!(
                "Installed just for {owner}, the account Uproot is running as — not for you. Uninstalling it removes \
                 it from {owner}, and its leftovers are looked for in that account's profile."
            ),
        )
    }
}

pub fn finding_style(tone: FindingTone) -> (Tone, &'static str) {
    match tone {
        FindingTone::Good => (Tone::Success, "✓"),
        FindingTone::Warning => (Tone::Warning, "!"),
        FindingTone::Info => (Tone::Info, "i"),
    }
}

pub struct Programs {
    pub rows: Vec<Row>,
    /// Indexes into `rows`, filtered and sorted.
    pub visible: Vec<usize>,
    pub search: String,
    pub filter: Filter,
    pub sort: Sort,
    pub show_hidden: bool,
    /// Indexes into `rows`, in the order they were selected. The first is the one the detail pane
    /// shows.
    pub selected: Vec<usize>,
    /// Folded IDs of programs queued in the uninstall cart, in the order they were added.
    pub cart: Vec<String>,
    /// Where a Shift-click range starts, as an index into `visible`.
    anchor: Option<usize>,
    pub analyses: HashMap<String, UninstallerProfile>,
    pub loading_store_apps: bool,
}

impl Default for Programs {
    fn default() -> Self {
        Programs {
            rows: Vec::new(),
            visible: Vec::new(),
            search: String::new(),
            filter: Filter::All,
            sort: Sort::Name,
            show_hidden: false,
            selected: Vec::new(),
            cart: Vec::new(),
            anchor: None,
            analyses: HashMap::new(),
            loading_store_apps: false,
        }
    }
}

impl Programs {
    pub fn selected_row(&self) -> Option<&Row> {
        self.selected.first().map(|&i| &self.rows[i])
    }

    pub fn selected_id(&self) -> Option<String> {
        self.selected_row().map(|r| r.id.clone())
    }

    pub fn is_multi_select(&self) -> bool {
        self.selected.len() > 1
    }

    pub fn analysis_of_selected(&self) -> Option<&UninstallerProfile> {
        self.analyses.get(self.selected_row()?.id())
    }

    // ---- Uninstall cart ------------------------------------------------------

    pub fn cart_contains(&self, id: &str) -> bool {
        self.cart.iter().any(|queued| queued == id)
    }

    pub fn cart_add(&mut self, id: &str) -> bool {
        if self.cart_contains(id) || !self.rows.iter().any(|r| r.id == id) {
            return false;
        }
        self.cart.push(id.to_string());
        true
    }

    pub fn cart_remove(&mut self, id: &str) -> bool {
        let Some(pos) = self.cart.iter().position(|queued| queued == id) else { return false };
        self.cart.remove(pos);
        true
    }

    /// Adds or removes a program from the cart. Returns `true` if it is now in the cart.
    pub fn cart_toggle(&mut self, id: &str) -> bool {
        if self.cart_remove(id) { false } else { self.cart_add(id) }
    }

    /// Adds every selected program not yet in the cart. Returns how many were newly added.
    pub fn cart_add_selected(&mut self) -> usize {
        let ids: Vec<String> = self.selected.iter().map(|&i| self.rows[i].id.clone()).collect();
        let mut added = 0;
        for id in ids {
            if self.cart_add(&id) {
                added += 1;
            }
        }
        added
    }

    pub fn cart_clear(&mut self) {
        self.cart.clear();
    }

    /// Queued rows that exist in the current inventory, in the order they were added.
    pub fn cart_rows(&self) -> Vec<&Row> {
        self.cart.iter().filter_map(|id| self.rows.iter().find(|r| &r.id == id)).collect()
    }

    pub fn cart_programs(&self) -> Vec<InstalledProgram> {
        self.cart_rows().into_iter().map(|r| r.program.clone()).collect()
    }

    pub fn cart_total_bytes(&self) -> u64 {
        self.cart_rows()
            .into_iter()
            .filter_map(|r| r.program.estimated_size_kb)
            .filter_map(|kb| u64::try_from(kb).ok())
            .fold(0u64, |total, kb| total.saturating_add(kb.saturating_mul(1024)))
    }

    pub fn cart_summary(&self) -> String {
        let rows = self.cart_rows();
        let count = rows.len();
        let label = if count == 1 { "1 program in cart".to_string() } else { format!("{count} programs in cart") };
        let bytes = self.cart_total_bytes();
        if bytes > 0 { format!("{label}  ·  {}", sizes::format(bytes)) } else { label }
    }

    /// Drops queued IDs that are no longer installed. Call once Store apps have joined the list so
    /// a queued Store app is not dropped while it is still loading.
    pub fn prune_cart(&mut self) {
        self.cart.retain(|id| self.rows.iter().any(|r| &r.id == id));
    }

    /// Selects a program by ID, clearing search or filter only if it is currently hidden by them.
    pub fn reveal_and_select(&mut self, id: &str) -> bool {
        let Some(row_index) = self.rows.iter().position(|r| r.id == id) else { return false };
        if !self.visible.contains(&row_index) {
            let p = &self.rows[row_index].program;
            if p.is_system_component || p.is_update_or_component {
                self.show_hidden = true;
            }
            self.search.clear();
            self.filter = Filter::All;
            self.refresh();
        }
        if self.visible.contains(&row_index) {
            self.selected = vec![row_index];
            self.anchor = self.visible.iter().position(|&i| i == row_index);
            true
        } else {
            false
        }
    }

    /// Replaces the list, keeping the selection on the same program when it is still shown.
    pub fn replace(&mut self, programs: Vec<InstalledProgram>) {
        let previous = self.selected_id();
        self.rows = programs.into_iter().map(Row::new).collect();
        self.analyses.clear();
        self.selected.clear();
        self.anchor = None;
        self.refresh();
        self.select_id_or_first(previous.as_deref());
    }

    /// Store apps join the list when PowerShell has listed them.
    pub fn add_store_apps(&mut self, apps: Vec<InstalledProgram>, previous: Option<&str>) {
        for app in apps {
            let id = fold(&app.id());
            if self.rows.iter().any(|r| r.id == id) {
                continue;
            }
            self.rows.push(Row::new(app));
        }
        self.refresh();

        if let Some(previous) = previous
            && self.selected_id().as_deref() != Some(previous)
            && let Some(at) = self.visible.iter().copied().find(|&i| self.rows[i].id == previous)
        {
            self.selected = vec![at];
        }
    }

    fn select_id_or_first(&mut self, id: Option<&str>) {
        let found = id.and_then(|id| self.visible.iter().copied().find(|&i| self.rows[i].id == id));
        self.selected = found.or_else(|| self.visible.first().copied()).into_iter().collect();
    }

    /// Re-filters and re-sorts, and moves the selection if the filter hid it. Otherwise the detail
    /// pane — and its Uninstall button — would go on acting for a program no longer on screen.
    pub fn refresh(&mut self) {
        let mut visible: Vec<usize> = (0..self.rows.len()).filter(|&i| self.passes(&self.rows[i])).collect();
        let sort = self.sort;
        visible.sort_by(|&a, &b| compare(&self.rows[a], &self.rows[b], sort));
        self.visible = visible;

        self.selected.retain(|i| self.visible.contains(i));
        if self.selected.is_empty() {
            self.selected = self.visible.first().copied().into_iter().collect();
        }
        self.anchor = None;
    }

    fn passes(&self, row: &Row) -> bool {
        let program = &row.program;

        if !self.show_hidden && (program.is_system_component || program.is_update_or_component) {
            return false;
        }

        let user_program = program.scope == ProgramScope::User && !program.is_store_app();
        let shown = match self.filter {
            Filter::All => true,
            Filter::Everyone => program.scope == ProgramScope::Machine,
            Filter::JustMe => user_program && program.owner.is_none(),
            Filter::OtherAccount => user_program && program.owner.is_some(),
            Filter::StoreApps => program.is_store_app(),
            Filter::UninstallerMissing => row.uninstaller_missing,
        };
        if !shown {
            return false;
        }

        let needle = self.search.trim();
        needle.is_empty()
            || contains_ic(&program.display_name, needle)
            || program.publisher.as_deref().is_some_and(|p| contains_ic(p, needle))
            || contains_ic(program.key_name(), needle)
    }

    /// A click on a row: plain selects it alone, Ctrl adds or removes it, Shift selects the range
    /// from the last plain or Ctrl click.
    pub fn click(&mut self, visible_index: usize, ctrl: bool, shift: bool) {
        let Some(&row) = self.visible.get(visible_index) else { return };

        if shift && let Some(anchor) = self.anchor {
            let (from, to) = if anchor <= visible_index { (anchor, visible_index) } else { (visible_index, anchor) };
            let anchor_row = self.visible[anchor];
            let mut range: Vec<usize> = self.visible[from..=to].to_vec();
            // The anchor stays first, so the detail pane keeps showing what it showed.
            range.retain(|&r| r != anchor_row);
            range.insert(0, anchor_row);
            self.selected = range;
            return;
        }

        if ctrl {
            if let Some(at) = self.selected.iter().position(|&r| r == row) {
                if self.selected.len() > 1 {
                    self.selected.remove(at);
                }
            } else {
                self.selected.push(row);
            }
        } else {
            self.selected = vec![row];
        }
        self.anchor = Some(visible_index);
    }

    /// Moves the selection up or down the list, as the arrow keys do.
    pub fn step(&mut self, by: isize) {
        let current = self.selected.first().and_then(|r| self.visible.iter().position(|v| v == r));
        let next = match current {
            None => 0,
            Some(at) => (at as isize + by).clamp(0, self.visible.len() as isize - 1) as usize,
        };
        if let Some(&row) = self.visible.get(next) {
            self.selected = vec![row];
            self.anchor = Some(next);
        }
    }

    pub fn summary_line(&self) -> String {
        let shown = |p: &InstalledProgram| !p.is_system_component && !p.is_update_or_component && !p.is_store_app();
        let visible = self.rows.iter().filter(|r| shown(&r.program)).count();
        let per_user: Vec<&InstalledProgram> = self
            .rows
            .iter()
            .map(|r| &r.program)
            .filter(|p| p.scope == ProgramScope::User && !p.is_system_component && !p.is_store_app())
            .collect();
        let mine = per_user.iter().filter(|p| p.owner.is_none()).count();
        let store = self.rows.iter().filter(|r| r.program.is_store_app()).count();
        let missing = self.rows.iter().filter(|r| r.uninstaller_missing && !r.program.is_system_component).count();

        let mut parts = vec![format!("{visible} programs")];
        if mine > 0 {
            parts.push(format!("{mine} installed just for you"));
        }

        let mut owners: Vec<(String, usize)> = Vec::new();
        for owner in per_user.iter().filter_map(|p| p.owner.as_deref()) {
            match owners.iter_mut().find(|(o, _)| o == owner) {
                Some((_, count)) => *count += 1,
                None => owners.push((owner.to_string(), 1)),
            }
        }
        for (owner, count) in owners {
            parts.push(format!("{count} just for {}", short_account(&owner)));
        }

        if store > 0 {
            parts.push(format!("{store} Store apps"));
        } else if self.loading_store_apps {
            parts.push("looking for Store apps…".into());
        }
        if missing > 0 {
            parts.push(format!("{missing} with a missing uninstaller"));
        }
        parts.join("  ·  ")
    }

    /// The programs the list is showing, as filtered and sorted, as CSV.
    pub fn export_csv(&self) -> String {
        let mut out = String::from(
            "Name,Version,Publisher,Installed for,Type,Installer,Install date,Size (MB),Install location,Uninstall command,Registry entry\r\n",
        );

        for &i in &self.visible {
            let row = &self.rows[i];
            let p = &row.program;
            let fields = [
                p.display_name.clone(),
                p.display_version.clone().unwrap_or_default(),
                p.publisher.clone().unwrap_or_default(),
                if p.is_store_app() { format!("{} (Store app)", p.installed_for()) } else { p.installed_for() },
                if p.is_32bit { "32-bit".into() } else { String::new() },
                row.technology_name().into(),
                p.install_date.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
                p.estimated_size_kb.map(|kb| format!("{:.1}", kb as f64 / 1024.0)).unwrap_or_default(),
                p.install_location.clone().unwrap_or_default(),
                p.uninstall_string.clone().unwrap_or_default(),
                if p.is_store_app() { String::new() } else { p.id() },
            ];
            out.push_str(&fields.iter().map(|f| csv(f)).collect::<Vec<_>>().join(","));
            out.push_str("\r\n");
        }
        out
    }
}

fn compare(a: &Row, b: &Row, sort: Sort) -> Ordering {
    let by_name = fold(&a.program.display_name).cmp(&fold(&b.program.display_name));
    let primary = match sort {
        Sort::Name => Ordering::Equal,
        Sort::Publisher => {
            let publisher = |r: &Row| r.program.publisher.as_deref().map(fold).unwrap_or_else(|| "\u{FFFF}".into());
            publisher(a).cmp(&publisher(b))
        }
        Sort::Newest => b.program.install_date.cmp(&a.program.install_date),
        Sort::Largest => b.program.estimated_size_kb.cmp(&a.program.estimated_size_kb),
    };
    primary.then(by_name)
}

/// A CSV field, quoted when it needs to be. A leading =, +, - or @ is prefixed with an apostrophe
/// so a spreadsheet shows a program's name rather than running it as a formula.
fn csv(value: &str) -> String {
    let mut value = value.to_string();
    if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        value.insert(0, '\'');
    }
    if value.contains([',', '"', '\n', '\r']) { format!("\"{}\"", value.replace('"', "\"\"")) } else { value }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(name: &str, publisher: Option<&str>) -> InstalledProgram {
        InstalledProgram {
            key: uproot_core::RegistryLocation::machine(&format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{name}"
            )),
            display_name: name.into(),
            publisher: publisher.map(str::to_string),
            ..Default::default()
        }
    }

    fn programs() -> Programs {
        let mut list = Programs::default();
        list.replace(vec![
            program("Zebra", Some("Acme")),
            program("apple", None),
            program("Mango", Some("Fabrikam")),
            program("Banana", Some("Acme")),
        ]);
        list
    }

    fn names(list: &Programs) -> Vec<&str> {
        list.visible.iter().map(|&i| list.rows[i].name()).collect()
    }

    #[test]
    fn names_sort_ignoring_case_and_publishers_put_the_unknown_last() {
        let mut list = programs();
        assert_eq!(names(&list), ["apple", "Banana", "Mango", "Zebra"]);
        list.sort = Sort::Publisher;
        list.refresh();
        assert_eq!(names(&list), ["Banana", "Zebra", "Mango", "apple"]);
    }

    #[test]
    fn searching_matches_name_publisher_and_key() {
        let mut list = programs();
        list.search = "acme".into();
        list.refresh();
        assert_eq!(names(&list), ["Banana", "Zebra"]);
        assert_eq!(list.selected_row().unwrap().name(), "Banana");
    }

    #[test]
    fn ctrl_and_shift_select_several() {
        let mut list = programs();
        list.click(0, false, false);
        list.click(2, false, true);
        assert_eq!(list.selected.len(), 3);
        assert_eq!(list.selected_row().unwrap().name(), "apple");
        list.click(1, true, false);
        assert_eq!(list.selected.len(), 2);
        assert!(list.is_multi_select());
    }

    #[test]
    fn csv_fields_are_quoted_and_formulas_defused() {
        assert_eq!(csv("plain"), "plain");
        assert_eq!(csv("a, b"), "\"a, b\"");
        assert_eq!(csv("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv("=cmd"), "'=cmd");
    }

    #[test]
    fn cart_survives_filtering_and_prunes_uninstalled_programs() {
        let mut list = programs();
        let apple_id = list.rows.iter().find(|r| r.name() == "apple").unwrap().id().to_string();
        let zebra_id = list.rows.iter().find(|r| r.name() == "Zebra").unwrap().id().to_string();

        assert!(list.cart_toggle(&apple_id));
        assert!(list.cart_add(&zebra_id));
        assert!(!list.cart_add(&zebra_id));
        assert!(!list.cart_add("nonexistent"));
        assert_eq!(list.cart_rows().len(), 2);

        // Filtering hides Zebra from view, but it stays in the cart.
        list.search = "apple".into();
        list.refresh();
        assert_eq!(names(&list), ["apple"]);
        assert_eq!(list.cart_rows().len(), 2);
        assert!(list.reveal_and_select(&zebra_id));
        assert_eq!(list.selected_row().unwrap().name(), "Zebra");

        // Replacing the list keeps queued items until prune_cart runs, so async Store apps survive.
        let mut remaining = vec![program("apple", None)];
        remaining[0].estimated_size_kb = Some(2048);
        list.replace(remaining);
        assert_eq!(list.cart.len(), 2);
        assert_eq!(list.cart_rows().len(), 1);
        assert_eq!(list.cart_total_bytes(), 2048 * 1024);
        assert_eq!(list.cart_summary(), "1 program in cart  ·  2 MB");

        // A queued Store app arriving later stays after pruning, while uninstalled Zebra is dropped.
        let mut store_app = program("Zebra", Some("Acme"));
        store_app.key = uproot_core::RegistryLocation::current_user(r"SOFTWARE\Packages\Zebra");
        let store_id = fold(&store_app.id());
        list.cart.push(store_id.clone());
        list.add_store_apps(vec![store_app], None);
        list.prune_cart();
        assert!(list.cart_contains(&apple_id));
        assert!(list.cart_contains(&store_id));
        assert!(!list.cart_contains(&zebra_id));

        assert!(!list.cart_toggle(&apple_id));
        assert_eq!(list.cart.len(), 1);
        list.cart_clear();
        assert!(list.cart.is_empty());
    }

    #[test]
    fn cart_add_selected_deduplicates() {
        let mut list = programs();
        list.click(0, false, false);
        list.click(1, false, true);
        assert_eq!(list.cart_add_selected(), 2);
        assert_eq!(list.cart_add_selected(), 0);
        assert_eq!(list.cart_rows().len(), 2);
        assert_eq!(list.cart_summary(), "2 programs in cart");
    }
}
