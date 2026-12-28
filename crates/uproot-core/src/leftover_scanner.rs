//! Finds what a program left behind.
//!
//! Evidence is gathered strongest first. What the installer itself recorded, and anything that
//! points into the program's own folder, is certain. A folder or key named after the program in a
//! place programs keep their own things is likely. A partial match, or a mention somewhere in the
//! registry, is possible and left for a person to judge. The mode decides how far down that list
//! the scan goes; it never changes how an item is judged, so the same folder gets the same
//! confidence whichever mode found it.
//!
//! Every candidate then goes through [`LeftoverSafety`]. Items it refuses are kept in the results,
//! marked protected with the reason, so nothing is skipped without saying so.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::cancel::{Cancel, Cancelled};
use crate::environment_path;
use crate::firewall::FirewallRuleInfo;
use crate::installed_program::ProgramScope;
use crate::leftover_item::{
    LeftoverConfidence, LeftoverItem, LeftoverKind, LeftoverScanOptions, LeftoverScanResult, ScanMode,
};
use crate::leftover_safety::{self, LeftoverSafety, SafetyVerdict};
use crate::leftover_scan_context::{LeftoverScanContext, ProfileScope};
use crate::path_rules;
use crate::program_names::{self, NameMatch};
use crate::reg_value;
use crate::registry_location::{Hive, RegistryLocation};
use crate::scheduled_tasks::{self, ScheduledTaskInfo};
use crate::shared_dlls;
use crate::shortcut_file;
use crate::sizes;
use crate::text::{contains_ic, ends_with_ic, eq_ic, fold};
use crate::uninstall_target::UninstallTarget;
use crate::user_profiles;
use crate::win;

const DEEP_SEARCH_BUDGET: Duration = Duration::from_secs(60);
const MAX_FOLDER_ENTRIES: usize = 20_000;

pub struct LeftoverScanner<'a> {
    context: &'a LeftoverScanContext,
    safety: &'a LeftoverSafety,
}

impl<'a> LeftoverScanner<'a> {
    pub fn new(context: &'a LeftoverScanContext, safety: &'a LeftoverSafety) -> Self {
        LeftoverScanner { context, safety }
    }

    pub fn scan(
        &self,
        target: &UninstallTarget,
        options: &LeftoverScanOptions,
        progress: Option<&dyn Fn(&str)>,
        cancel: &Cancel,
    ) -> Result<LeftoverScanResult, Cancelled> {
        let started = Instant::now();
        let target = self.without_protected_folder(target);
        let mut run = Run::new(&target, options, self.context, self.safety, progress, cancel);

        run.step("Checking the Apps & Features entry", Run::uninstall_entry)?;
        run.step("Checking the install folder", Run::install_folders)?;
        run.step("Checking what the installer recorded", Run::msi_footprint)?;
        run.step("Checking the setup log", Run::inno_log)?;
        run.step("Searching program folders", Run::folder_names)?;
        run.step("Searching the registry", Run::registry_names)?;
        run.step("Checking shortcuts", Run::shortcuts)?;
        run.step("Checking startup entries", Run::run_entries)?;
        run.step("Checking App Paths", Run::app_paths)?;
        run.step("Checking services", Run::services)?;
        run.step("Checking scheduled tasks", Run::scheduled_tasks)?;
        run.step("Checking COM and file-type registrations", Run::classes)?;
        run.step("Checking shell extensions and Default Apps", Run::shell_registrations)?;
        run.step("Checking PATH", Run::path_entries)?;
        run.step("Checking firewall rules", Run::firewall_rules)?;
        run.step("Checking what Windows recorded about it", Run::windows_records)?;
        run.step("Searching Temp and Documents", Run::temp_and_documents)?;
        run.step("Searching the registry for the install path", Run::deep_registry)?;

        // Not a step: a failure here must fail the scan, not pass for a clean result.
        if let Some(progress) = progress {
            progress("Reviewing what was found");
        }
        let reviewing = Instant::now();
        let items = run.finish()?;
        run.timings.push(("Reviewing what was found".into(), reviewing.elapsed()));

        Ok(LeftoverScanResult { items, notes: run.notes, elapsed: started.elapsed(), timings: run.timings })
    }

    /// A target with nothing taken from an install folder the policy protects outright — a
    /// profile, Documents, Program Files — whether an entry recorded it or a person named it. Such
    /// a folder is not one program's: everything points into it, its name ("tester", "Documents")
    /// would match folders that have nothing to do with the program, and neither would the folder
    /// above it or the executables inside it.
    fn without_protected_folder(&self, target: &UninstallTarget) -> UninstallTarget {
        let Some(folder) = target.install_location.as_deref() else { return target.clone() };
        if !self.safety.judge_path(folder).is_some_and(|v| v.absolute) {
            return target.clone();
        }

        let folder_name =
            program_names::normalize(&program_names::install_folder_name(Some(folder)).unwrap_or_default());
        let display_name =
            program_names::normalize(&program_names::clean_display_name(Some(&target.program.display_name)));
        let from_folder = |name: &String| {
            let n = program_names::normalize(name);
            n == folder_name && n != display_name
        };

        let publisher = target
            .program
            .publisher
            .clone()
            .or_else(|| target.analysis.as_ref().and_then(|a| a.msi.as_ref()).and_then(|m| m.manufacturer.clone()));

        UninstallTarget {
            install_location: None,
            reference_folders: target
                .reference_folders
                .iter()
                .filter(|f| !self.safety.judge_path(f).is_some_and(|v| v.absolute))
                .cloned()
                .collect(),
            product_names: target.product_names.iter().filter(|n| !from_folder(n)).cloned().collect(),
            primary_names: target.primary_names.iter().filter(|n| !from_folder(n)).cloned().collect(),
            publisher_names: program_names::publisher_names(publisher.as_deref(), None),
            executable_names: Vec::new(),
            ..target.clone()
        }
    }
}

/// A set of strings compared ignoring case, as a HashSet with OrdinalIgnoreCase, that remembers
/// the order things were added in.
#[derive(Default)]
struct IcSet {
    keys: HashSet<String>,
    items: Vec<String>,
}

impl IcSet {
    fn insert(&mut self, value: &str) -> bool {
        let added = self.keys.insert(fold(value));
        if added {
            self.items.push(value.to_string());
        }
        added
    }

    fn contains(&self, value: &str) -> bool {
        self.keys.contains(&fold(value))
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn clear(&mut self) {
        self.keys.clear();
        self.items.clear();
    }

    fn iter(&self) -> impl Iterator<Item = &String> {
        self.items.iter()
    }

    /// Removes what `remove` picks and says how many went.
    fn remove_where(&mut self, remove: impl Fn(&str) -> bool) -> usize {
        let before = self.items.len();
        let keys = &mut self.keys;
        self.items.retain(|item| {
            let gone = remove(item);
            if gone {
                keys.remove(&fold(item));
            }
            !gone
        });
        before - self.items.len()
    }
}

fn best(name: &str, names: &[String]) -> NameMatch {
    program_names::best(Some(name), names.iter().map(String::as_str)).0
}

fn owner_of(key: &RegistryLocation, scope: &ProfileScope) -> Option<String> {
    if key.hive == Hive::LocalMachine { None } else { scope.owner.clone() }
}

fn rank(item: &LeftoverItem) -> i32 {
    item.confidence as i32 * 4 + if item.only_if_empty { 0 } else { 2 } + if item.caution.is_none() { 1 } else { 0 }
}

/// "{12345678-1234-1234-1234-123456789ABC}", as Guid.TryParse reads a 38-character name.
fn is_braced_guid(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}' {
        return false;
    }
    bytes[1..37].iter().enumerate().all(|(i, &b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

/// One scan's state, so the scanner itself stays reusable.
struct Run<'a> {
    target: &'a UninstallTarget,
    options: &'a LeftoverScanOptions,
    context: &'a LeftoverScanContext,
    safety: &'a LeftoverSafety,
    progress: Option<&'a dyn Fn(&str)>,
    cancel: &'a Cancel,

    items: Vec<LeftoverItem>,
    index: HashMap<String, usize>,
    leftover_clsids: IcSet,
    leftover_prog_ids: IcSet,
    /// The program's COM classes that are registered nowhere else for anything else.
    exclusive_clsids: IcSet,
    windows_items_skipped: usize,
    shared_dlls_kept: usize,
    notes: Vec<String>,
    timings: Vec<(String, Duration)>,

    /// The program's own folders, as far as anything pointing into them can be trusted to be its:
    /// a folder another installed program also claims is left out, since a verb or task pointing
    /// there could be either's; and so is a folder the policy protects outright — a profile,
    /// Documents, Program Files — which everything points into, and which an entry or a person
    /// naming it as the install folder cannot make one program's.
    references: Vec<String>,
    /// Other programs installed inside this one's folder, whose own things must not be taken for its.
    nested_claims: Vec<String>,
    product_code: Option<String>,
}

type StepResult = Result<(), Cancelled>;

impl<'a> Run<'a> {
    fn new(
        target: &'a UninstallTarget,
        options: &'a LeftoverScanOptions,
        context: &'a LeftoverScanContext,
        safety: &'a LeftoverSafety,
        progress: Option<&'a dyn Fn(&str)>,
        cancel: &'a Cancel,
    ) -> Self {
        let others = safety.other_programs();
        let references = target
            .reference_folders
            .iter()
            .filter(|folder| !others.iter().any(|o| o.folders.iter().any(|claim| path_rules::is_within(folder, claim))))
            .filter(|folder| !safety.judge_path(folder).is_some_and(|v| v.absolute))
            .cloned()
            .collect();
        let nested_claims = others
            .iter()
            .flat_map(|o| o.folders.iter())
            .filter(|claim| target.reference_folders.iter().any(|folder| path_rules::is_strictly_within(claim, folder)))
            .cloned()
            .collect();

        Run {
            target,
            options,
            context,
            safety,
            progress,
            cancel,
            items: Vec::new(),
            index: HashMap::new(),
            leftover_clsids: IcSet::default(),
            leftover_prog_ids: IcSet::default(),
            exclusive_clsids: IcSet::default(),
            windows_items_skipped: 0,
            shared_dlls_kept: 0,
            notes: Vec::new(),
            timings: Vec::new(),
            references,
            nested_claims,
            product_code: target.program.product_code(),
        }
    }

    fn program_name(&self) -> &str {
        &self.target.program.display_name
    }

    fn wants(&self, mode: ScanMode) -> bool {
        self.options.mode >= mode
    }

    /// One part of the scan. Nothing in a part fails the way an exception did in C#: each source
    /// that cannot be read is skipped where it is read, so only cancelling stops the scan.
    fn step(&mut self, stage: &str, action: fn(&mut Self) -> StepResult) -> StepResult {
        self.cancel.check()?;
        if let Some(progress) = self.progress {
            progress(stage);
        }

        let watch = Instant::now();
        let result = action(self);
        self.timings.push((stage.to_string(), watch.elapsed()));
        result
    }

    // ---- Recording candidates ------------------------------------------------

    fn add(&mut self, item: LeftoverItem) {
        if !self.wants(item.mode) {
            return;
        }

        let identity = item.identity();
        if let Some(&at) = self.index.get(&identity) {
            // The same thing found twice keeps its strongest evidence.
            let existing = &self.items[at];
            let mode = existing.mode.min(item.mode);
            let mut better = if rank(&item) > rank(existing) { item } else { existing.clone() };
            better.mode = mode;
            self.items[at] = better;
            return;
        }

        self.index.insert(identity, self.items.len());
        self.items.push(item);
    }

    #[allow(clippy::too_many_arguments)]
    fn add_folder(
        &mut self,
        path: &str,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        owner: Option<String>,
        only_if_empty: bool,
        caution: Option<String>,
    ) {
        let mut item = LeftoverItem::new(LeftoverKind::Folder, path, confidence, reason);
        item.mode = mode;
        item.owner = owner;
        item.only_if_empty = only_if_empty;
        item.caution = caution;
        self.add(item);
    }

    fn add_file(
        &mut self,
        path: &str,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        owner: Option<String>,
    ) {
        let mut item = LeftoverItem::new(LeftoverKind::File, path, confidence, reason);
        item.mode = mode;
        item.owner = owner;
        self.add(item);
    }

    #[allow(clippy::too_many_arguments)]
    fn add_key(
        &mut self,
        key: &RegistryLocation,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        owner: Option<String>,
        only_if_empty: bool,
        caution: Option<String>,
    ) {
        let mut item = LeftoverItem::new(LeftoverKind::RegistryKey, key.display_path(), confidence, reason);
        item.registry_key = Some(key.clone());
        item.mode = mode;
        item.owner = owner;
        item.only_if_empty = only_if_empty;
        item.caution = caution;
        self.add(item);
    }

    fn add_value(
        &mut self,
        key: &RegistryLocation,
        value_name: &str,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        owner: Option<String>,
    ) {
        let mut item = LeftoverItem::new(LeftoverKind::RegistryValue, key.display_path(), confidence, reason);
        item.registry_key = Some(key.clone());
        item.value_name = Some(value_name.to_string());
        item.mode = mode;
        item.owner = owner;
        self.add(item);
    }

    /// True when a path, command or value mentions one of the program's own folders.
    fn points_into_program(&self, text: Option<&str>) -> bool {
        let Some(text) = text.filter(|t| !t.is_empty()) else { return false };
        self.references.iter().any(|f| path_rules::references(text, f))
            && !self.nested_claims.iter().any(|n| path_rules::references(text, n))
    }

    fn points(&self, text: &str) -> bool {
        self.points_into_program(Some(text))
    }

    fn current_owner(&self) -> Option<String> {
        self.context.profiles.first().and_then(|p| p.owner.clone())
    }

    fn owner_for_path(&self, path: &str) -> Option<String> {
        self.context
            .profiles
            .iter()
            .find(|p| p.profile_root.as_deref().is_some_and(|root| path_rules::is_within(path, root)))
            .and_then(|p| p.owner.clone())
    }

    // ---- The Apps & Features entry -------------------------------------------

    fn uninstall_entry(&mut self) -> StepResult {
        let program = &self.target.program;
        if !program.is_registered || !program.key.exists() {
            return Ok(());
        }

        let reason = if self.options.program_still_installed {
            "The program's Apps & Features entry. Removing it takes the program off the list; it does not uninstall it."
        } else {
            "The Apps & Features entry is still there after the uninstaller ran."
        };
        let owner = if program.scope == ProgramScope::User {
            program.owner.clone().or_else(|| self.current_owner())
        } else {
            None
        };
        let key = program.key.clone();
        self.add_key(&key, LeftoverConfidence::Certain, ScanMode::Safe, reason, owner, false, None);
        Ok(())
    }

    // ---- Install folders -----------------------------------------------------

    fn install_folders(&mut self) -> StepResult {
        for folder in &self.target.reference_folders {
            if !Path::new(folder).is_dir() {
                continue;
            }

            let reason = if !self.target.program.is_registered {
                "The folder you named as the program's install folder."
            } else if self.options.program_still_installed {
                "The program's install folder. It is still installed, so this is a forced removal."
            } else {
                "The program's install folder, still there after the uninstaller ran."
            };
            let owner = self.owner_for_path(folder);
            self.add_folder(folder, LeftoverConfidence::Certain, ScanMode::Safe, reason, owner, false, None);
        }
        Ok(())
    }

    // ---- Windows Installer record ---------------------------------------------

    fn msi_footprint(&mut self) -> StepResult {
        let Some(msi) = self.target.analysis.as_ref().and_then(|a| a.msi.as_ref()) else { return Ok(()) };

        let product = msi.product_name.clone().unwrap_or_else(|| self.program_name().to_string());
        let reason = format!("Installed by {product}, according to Windows Installer's own record.");

        // Files and folders: remaining, unshared items, collapsed to the highest folder that holds
        // nothing but this product's files. A file SharedDLLs still counts for another program was
        // kept by Windows Installer on purpose, and is kept here too.
        let shared_dlls = self.context.shared_dll_counts.clone().unwrap_or_else(shared_dlls::read);
        let own_uses = if self.options.program_still_installed { 1 } else { 0 };

        let mut files = IcSet::default();
        for file in msi.files.iter().filter(|f| !f.shared && Path::new(&f.path).is_file()) {
            files.insert(&file.path);
        }
        self.shared_dlls_kept += files.remove_where(|f| shared_dlls.is_in_use_by_others(f, own_uses));

        let mut folders = IcSet::default();
        for folder in msi.folders.iter().filter(|f| !f.shared && Path::new(&f.path).is_dir()) {
            folders.insert(&folder.path);
        }

        self.windows_items_skipped += msi.files.iter().filter(|f| f.shared && Path::new(&f.path).is_file()).count();

        // The folders between the package's own and the first protected one are judged too: a
        // dictionary folder holding only per-language component folders contains no component
        // itself, but is still nothing but this product's.
        let mut evaluate = IcSet::default();
        for folder in folders.iter() {
            evaluate.insert(folder);
        }
        for folder in folders.iter() {
            let mut parent = win::parent(folder).map(str::to_string);
            while let Some(current) = parent
                && self.safety.check_path(&current).is_none()
                && evaluate.insert(&current)
            {
                parent = win::parent(&current).map(str::to_string);
            }
        }

        let mut order: Vec<&String> = evaluate.iter().collect();
        order.sort_by_key(|f| std::cmp::Reverse(f.chars().count()));

        let mut ours: Vec<(String, bool)> = Vec::new();
        let mut ours_lookup: HashMap<String, bool> = HashMap::new();
        for folder in order {
            self.cancel.check()?;
            let holds = holds_only(folder, &files, &ours_lookup);
            ours.push((folder.clone(), holds));
            ours_lookup.insert(fold(folder), holds);
        }
        let is_ours = |path: &str| ours_lookup.get(&fold(path)).copied().unwrap_or(false);

        let chosen: Vec<String> = ours
            .iter()
            .filter(|(_, holds)| *holds)
            .map(|(folder, _)| folder.clone())
            .filter(|folder| !win::parent(folder).is_some_and(is_ours))
            .collect();

        for folder in &chosen {
            let owner = self.owner_for_path(folder);
            let reason = format!("{reason} Nothing else is in it.");
            self.add_folder(folder, LeftoverConfidence::Certain, ScanMode::Safe, reason, owner, false, None);
        }

        for file in files.iter() {
            if chosen.iter().any(|c| path_rules::is_within(file, c)) {
                continue;
            }
            let owner = self.owner_for_path(file);
            self.add_file(file, LeftoverConfidence::Certain, ScanMode::Safe, reason.clone(), owner);
        }

        // Folders that also hold something else go only if they end up empty.
        for folder in folders.iter() {
            if is_ours(folder) || chosen.iter().any(|c| path_rules::is_within(folder, c)) {
                continue;
            }
            let owner = self.owner_for_path(folder);
            let reason = format!("{reason} It also holds other files, so it is removed only if it ends up empty.");
            self.add_folder(folder, LeftoverConfidence::Certain, ScanMode::Safe, reason, owner, true, None);
        }

        for shortcut in msi.shortcuts.iter().filter(|s| Path::new(s).is_file()) {
            let owner = self.owner_for_path(shortcut);
            let reason = format!("Shortcut created by {product}'s installer.");
            self.add_file(shortcut, LeftoverConfidence::Certain, ScanMode::Safe, reason, owner);
        }

        // Registry: grouped by key, so a key is only offered whole when the product wrote
        // everything in it.
        let entries: Vec<_> = msi.registry.iter().filter(|r| !r.shared).collect();
        let recorded_keys: HashSet<RegistryLocation> = entries.iter().map(|r| r.key.clone()).collect();

        let mut groups: Vec<(RegistryLocation, Vec<Option<String>>)> = Vec::new();
        let mut group_index: HashMap<RegistryLocation, usize> = HashMap::new();
        for entry in &entries {
            match group_index.get(&entry.key) {
                Some(&at) => groups[at].1.push(entry.value_name.clone()),
                None => {
                    group_index.insert(entry.key.clone(), groups.len());
                    groups.push((entry.key.clone(), vec![entry.value_name.clone()]));
                }
            }
        }

        for (key, value_names) in &groups {
            self.cancel.check()?;
            self.recorded_key(key, value_names, &recorded_keys, &reason, LeftoverConfidence::Certain, ScanMode::Safe);
        }

        if let Some(services) = self.context.services_key.clone() {
            for name in &msi.services {
                let Some(key) = services.child(name).open() else { continue };
                let image = reg_value::get_string(&key, "ImagePath");
                self.add_service(
                    name,
                    image.as_deref(),
                    LeftoverConfidence::Certain,
                    ScanMode::Safe,
                    format!("Service installed by {product}'s installer."),
                );
            }
        }

        Ok(())
    }

    /// Turns a key the installer recorded into the right thing to offer. A key named after the
    /// product is offered whole; a COM class or ProgID is offered whole; a key the product only
    /// added values to — someone else's key — is offered value by value, so nothing it did not
    /// write goes with it.
    fn recorded_key(
        &mut self,
        key: &RegistryLocation,
        value_names: &[Option<String>],
        recorded_keys: &HashSet<RegistryLocation>,
        reason: &str,
        confidence: LeftoverConfidence,
        mode: ScanMode,
    ) {
        let Some(open) = key.open() else { return };
        let owner = if key.hive == Hive::LocalMachine { None } else { self.current_owner() };

        if let Some(promoted) = self.promote_key(key, recorded_keys) {
            self.add_key(&promoted, confidence, mode, reason, owner, false, None);
            return;
        }

        let mut recorded = IcSet::default();
        for name in value_names.iter().flatten() {
            recorded.insert(name);
        }
        let records_default = value_names.iter().any(Option::is_none);

        let present = reg_value::value_names(&open);
        let sub_keys = reg_value::subkey_names(&open);

        // Everything in it was recorded: its values, and any subkeys, which are then handled on
        // their own and go first, being deeper.
        let only_ours = present.iter().all(|v| recorded.contains(v) || (v.is_empty() && records_default))
            && sub_keys.iter().all(|s| recorded_keys.contains(&key.child(s)))
            && self.safety.check_registry_key(key).is_none();

        // Whole only when the key's own name ties it to the program, or it is a GUID
        // registration. Office\14.0\Word holding nothing but Acrobat's add-in values is still
        // Word's key, and goes value by value.
        if only_ours && sub_keys.is_empty() && !is_well_known_shared_key(key) && self.named_for_program(key.leaf_name())
        {
            self.add_key(key, confidence, mode, reason, owner, false, None);
            return;
        }

        // Values the installer wrote into a key it does not own. Windows Installer removes those
        // itself, so one still present afterwards may have been rewritten by something else since
        // — likely, not certain.
        let value_confidence =
            if self.options.program_still_installed { confidence } else { confidence.min(LeftoverConfidence::Likely) };

        for value in present.iter().filter(|v| recorded.contains(v)) {
            self.add_value(key, value, value_confidence, mode, reason, owner.clone());
        }

        // And the key itself, if taking those values leaves it empty.
        if only_ours {
            let reason = format!("{reason} Removed only if nothing else is left in it.");
            self.add_key(key, confidence, mode, reason, owner, true, None);
        }
    }

    /// A key name that is a GUID, or contains one of the program's names.
    fn named_for_program(&self, name: &str) -> bool {
        is_braced_guid(name) || best(name, &self.target.product_names) != NameMatch::None
    }

    /// A broader key to offer in place of a recorded one, or None to leave the recorded key to be
    /// judged on its contents.
    ///
    /// Under Classes the walk goes from the top down and takes the first key that is provably this
    /// program's own: a COM registration under CLSID, TypeLib, Interface or AppID; a key the
    /// installer itself recorded writing to; or one named exactly after the program. So a verb an
    /// editor added to jpegfile yields jpegfile\shell\FooEdit — never jpegfile, which every image
    /// viewer shares. Outside Classes only an exact product name counts, and only when no other
    /// installed program matches it as well.
    fn promote_key(
        &self,
        key: &RegistryLocation,
        recorded_keys: &HashSet<RegistryLocation>,
    ) -> Option<RegistryLocation> {
        const REGISTRATION_CONTAINERS: [&str; 4] = ["CLSID", "TypeLib", "Interface", "AppID"];

        let segments: Vec<&str> = key.sub_key.split('\\').collect();
        let candidate = |i: usize| RegistryLocation::new(key.hive, &segments[..=i].join("\\"));
        let classes_index = segments.iter().position(|s| eq_ic(s, "Classes"));
        let user_classes = key.hive == Hive::Users && ends_with_ic(segments[0], "_Classes");

        if classes_index.is_some() || user_classes {
            let first = if user_classes { 1 } else { classes_index.unwrap() + 1 };

            // Ancestors only: the recorded key itself is judged by what is in it.
            for i in first..segments.len().saturating_sub(1) {
                let segment = segments[i];
                if eq_ic(segment, "WOW6432Node") {
                    continue;
                }

                let candidate = candidate(i);

                // A generic name is never one program's: Adobe writes under HKCR\SOFTWARE\…, and
                // "Classes\SOFTWARE" must never be what gets offered.
                if program_names::is_generic(Some(segment)) || self.safety.check_registry_key(&candidate).is_some() {
                    continue;
                }

                let is_registration = i > first && REGISTRATION_CONTAINERS.iter().any(|c| eq_ic(c, segments[i - 1]));
                if is_registration || recorded_keys.contains(&candidate) || self.is_named_exactly(segment) {
                    return Some(candidate);
                }
            }

            return None;
        }

        let software_index = segments.iter().position(|s| eq_ic(s, "Software"))?;

        for (i, segment) in segments.iter().enumerate().skip(software_index + 1) {
            if eq_ic(segment, "WOW6432Node") {
                continue;
            }

            let is_product_code = self.product_code.as_deref().is_some_and(|code| eq_ic(segment, code));
            if !is_product_code && !self.is_named_exactly(segment) {
                continue;
            }

            let candidate = candidate(i);
            if self.safety.check_registry_key(&candidate).is_none() {
                return Some(candidate);
            }
        }

        None
    }

    /// Named exactly after the program, and not just as well after another installed one.
    fn is_named_exactly(&self, name: &str) -> bool {
        if best(name, &self.target.product_names) != NameMatch::Exact {
            return false;
        }
        let verdict = self.safety.check_name(name, NameMatch::Exact);
        !verdict.blocked && verdict.note.is_none()
    }

    // ---- Inno Setup log ------------------------------------------------------

    fn inno_log(&mut self) -> StepResult {
        let Some(log) = self.target.analysis.as_ref().and_then(|a| a.inno.as_ref()) else { return Ok(()) };

        let shared_dlls = self.context.shared_dll_counts.clone().unwrap_or_else(shared_dlls::read);
        let own_uses = if self.options.program_still_installed { 1 } else { 0 };

        let (confidence, mode, reason) = if log.parsed_records {
            (
                LeftoverConfidence::Certain,
                ScanMode::Safe,
                "Recorded in the program's Inno Setup log as installed by it.",
            )
        } else {
            (
                LeftoverConfidence::Possible,
                ScanMode::Moderate,
                "Mentioned in the program's Inno Setup log, whose record types could not be decoded. Check that it belongs to the program before removing it.",
            )
        };

        for path in &log.files {
            if let Some(install) = self.target.install_location.as_deref()
                && path_rules::is_within(path, install)
            {
                continue;
            }

            let owner = self.owner_for_path(path);
            if Path::new(path).is_file() {
                if shared_dlls.is_in_use_by_others(path, own_uses) {
                    self.shared_dlls_kept += 1;
                    continue;
                }
                self.add_file(path, confidence, mode, reason, owner);
            } else if Path::new(path).is_dir() {
                let reason = format!("{reason} Removed only if empty.");
                self.add_folder(path, confidence, mode, reason, owner, true, None);
            }
        }

        if log.registry_keys.is_empty() {
            return Ok(());
        }

        // The log does not say which hive a key was in, so try the one the program was registered
        // in. Its flags are not visible either — the key may have been a place it only added a
        // value to — so these are likely rather than certain.
        let hive_root = if self.target.program.scope == ProgramScope::User {
            self.context.profiles.first().and_then(|p| p.software_keys.first()).and_then(RegistryLocation::parent)
        } else {
            Some(RegistryLocation::machine(""))
        };
        let Some(hive_root) = hive_root else { return Ok(()) };

        let mut logged: Vec<RegistryLocation> = Vec::new();
        let mut logged_set: HashSet<RegistryLocation> = HashSet::new();
        for path in &log.registry_keys {
            let key = if !log.is_64bit && hive_root.hive == Hive::LocalMachine {
                hive_root.child(path).as_32bit_write()
            } else {
                hive_root.child(path)
            };
            if logged_set.insert(key.clone()) {
                logged.push(key);
            }
        }

        let scope = self.context.profiles.first().unwrap_or(&self.context.machine);
        for key in logged.iter().filter(|k| k.exists()) {
            // With no values to judge by, the logged key itself goes only when its own name ties it
            // to the program or it is a class of its own; otherwise it may be a key the setup
            // merely added a value to.
            let offered =
                self.promote_key(key, &logged_set).or_else(|| self.is_logged_key_its_own(key).then(|| key.clone()));
            let Some(offered) = offered else { continue };

            let owner = owner_of(&offered, scope);
            self.add_key(
                &offered,
                LeftoverConfidence::Likely,
                ScanMode::Moderate,
                "Recorded in the program's Inno Setup log.",
                owner,
                false,
                None,
            );
        }

        Ok(())
    }

    fn is_logged_key_its_own(&self, key: &RegistryLocation) -> bool {
        if self.safety.check_registry_key(key).is_some()
            || is_well_known_shared_key(key)
            || program_names::is_generic(Some(key.leaf_name()))
        {
            return false;
        }

        let segments: Vec<&str> = key.sub_key.split('\\').collect();
        let directly_under_classes = segments.len() >= 2
            && (eq_ic(segments[segments.len() - 2], "Classes")
                || (segments.len() == 2 && ends_with_ic(segments[0], "_Classes")));

        directly_under_classes || self.named_for_program(key.leaf_name())
    }

    // ---- Folders by name -------------------------------------------------------

    fn folder_names(&mut self) -> StepResult {
        for scope in self.context.all_scopes() {
            for root in &scope.data_folders {
                self.cancel.check()?;
                for child in directories(root) {
                    self.name_matched_folder(&child, root, scope.owner.clone());
                }
            }
        }
        Ok(())
    }

    fn name_matched_folder(&mut self, folder: &str, root: &str, owner: Option<String>) {
        let name = win::file_name(folder);
        let target = self.target;

        // Directly in a shared root only the strong names count; the publisher-stripped one
        // ("Notes" from "Fabrikam Notes") is too ordinary a word to trust there.
        match best(name, &target.primary_names) {
            NameMatch::Exact => {
                let reason = format!("Named after the program, directly in {root}.");
                self.named_folder(
                    folder,
                    name,
                    NameMatch::Exact,
                    LeftoverConfidence::Likely,
                    ScanMode::Moderate,
                    reason,
                    owner,
                );
                return;
            }
            product @ (NameMatch::Prefix | NameMatch::Contains) => {
                let reason = "Its name includes the program's name.";
                self.named_folder(folder, name, product, LeftoverConfidence::Possible, ScanMode::Expert, reason, owner);
                return;
            }
            NameMatch::None => {}
        }

        if best(name, &target.product_names) == NameMatch::Exact {
            let reason =
                "Has the program's short name, but directly in a shared folder rather than under its publisher's.";
            self.named_folder(
                folder,
                name,
                NameMatch::Exact,
                LeftoverConfidence::Possible,
                ScanMode::Expert,
                reason,
                owner,
            );
            return;
        }

        if best(name, &target.publisher_names) != NameMatch::Exact {
            return;
        }

        // A publisher's folder: look inside for the product.
        let mut found = false;
        let mut matched_any = false;

        for inner in directories(folder) {
            let inner_name = win::file_name(&inner);
            let matched = best(inner_name, &target.product_names);
            matched_any |= matched != NameMatch::None;

            let o = owner.clone();
            found |= match matched {
                NameMatch::Exact => self.named_folder(
                    &inner,
                    inner_name,
                    matched,
                    LeftoverConfidence::Likely,
                    ScanMode::Safe,
                    format!("The program's own folder under its publisher's, {name}."),
                    o,
                ),
                NameMatch::Prefix => self.named_folder(
                    &inner,
                    inner_name,
                    matched,
                    LeftoverConfidence::Likely,
                    ScanMode::Moderate,
                    "Under the publisher's folder, named like the program.",
                    o,
                ),
                NameMatch::Contains => self.named_folder(
                    &inner,
                    inner_name,
                    matched,
                    LeftoverConfidence::Possible,
                    ScanMode::Expert,
                    "Under the publisher's folder, and its name includes the program's.",
                    o,
                ),
                NameMatch::None => false,
            };
        }

        if found && !program_names::is_generic(Some(name)) {
            self.add_folder(
                folder,
                LeftoverConfidence::Likely,
                ScanMode::Moderate,
                "The publisher's folder. Removed only if nothing else is left in it.",
                owner,
                true,
                None,
            );
        }
        // The whole folder only when nothing inside matched at all. If something matched but was
        // refused — another program's folder by name — offering its parent would offer it.
        else if !matched_any && self.wants(ScanMode::Expert) && !program_names::is_generic(Some(name)) {
            self.add_folder(
                folder,
                LeftoverConfidence::Possible,
                ScanMode::Expert,
                "The publisher's folder. Nothing inside was matched to this program, so it may belong to their other products.",
                owner,
                false,
                Some("May hold files for the publisher's other products.".into()),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn named_folder(
        &mut self,
        folder: &str,
        name: &str,
        matched: NameMatch,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        owner: Option<String>,
    ) -> bool {
        if !self.wants(mode) {
            return false;
        }

        let verdict = self.safety.check_name(name, matched);
        let mut item = LeftoverItem::new(LeftoverKind::Folder, folder, confidence, reason);
        item.mode = mode;
        item.owner = owner;
        if verdict.blocked {
            item.protected_because = verdict.note;
        } else {
            item.caution = verdict.note;
        }
        self.add(item);

        !verdict.blocked
    }

    // ---- Registry by name ------------------------------------------------------

    fn registry_names(&mut self) -> StepResult {
        const SKIPPED_SOFTWARE_KEYS: [&str; 5] =
            ["Classes", "WOW6432Node", "Policies", "RegisteredApplications", "Clients"];

        for scope in self.context.all_scopes() {
            for root in &scope.software_keys {
                self.cancel.check()?;

                for name in subkey_names_of(root) {
                    if SKIPPED_SOFTWARE_KEYS.iter().any(|s| eq_ic(s, &name)) {
                        continue;
                    }
                    self.name_matched_key(root, &name, scope);
                }
            }
        }
        Ok(())
    }

    fn name_matched_key(&mut self, root: &RegistryLocation, name: &str, scope: &ProfileScope) {
        let key = root.child(name);
        let owner = owner_of(&key, scope);
        let target = self.target;

        match best(name, &target.primary_names) {
            NameMatch::Exact => {
                let reason = "Settings key named after the program.";
                self.named_key(
                    &key,
                    name,
                    NameMatch::Exact,
                    LeftoverConfidence::Likely,
                    ScanMode::Moderate,
                    reason,
                    owner,
                );
                return;
            }
            product @ (NameMatch::Prefix | NameMatch::Contains) => {
                let reason = "Its name includes the program's name.";
                self.named_key(&key, name, product, LeftoverConfidence::Possible, ScanMode::Expert, reason, owner);
                return;
            }
            NameMatch::None => {}
        }

        if best(name, &target.product_names) == NameMatch::Exact {
            let reason =
                "Has the program's short name, but directly under Software rather than under its publisher's key.";
            self.named_key(&key, name, NameMatch::Exact, LeftoverConfidence::Possible, ScanMode::Expert, reason, owner);
            return;
        }

        if best(name, &target.publisher_names) != NameMatch::Exact {
            return;
        }

        let mut found = false;

        for inner_name in subkey_names_of(&key) {
            let inner = key.child(&inner_name);
            let matched = best(&inner_name, &target.product_names);
            let o = owner.clone();

            found |= match matched {
                NameMatch::Exact => self.named_key(
                    &inner,
                    &inner_name,
                    matched,
                    LeftoverConfidence::Likely,
                    ScanMode::Safe,
                    format!("The program's own settings key under its publisher's, {name}."),
                    o,
                ),
                NameMatch::Prefix => self.named_key(
                    &inner,
                    &inner_name,
                    matched,
                    LeftoverConfidence::Likely,
                    ScanMode::Moderate,
                    "Under the publisher's key, named like the program.",
                    o,
                ),
                NameMatch::Contains => self.named_key(
                    &inner,
                    &inner_name,
                    matched,
                    LeftoverConfidence::Possible,
                    ScanMode::Expert,
                    "Under the publisher's key, and its name includes the program's.",
                    o,
                ),
                NameMatch::None => false,
            };
        }

        if found && !program_names::is_generic(Some(name)) {
            self.add_key(
                &key,
                LeftoverConfidence::Likely,
                ScanMode::Moderate,
                "The publisher's key. Removed only if nothing else is left in it.",
                owner,
                true,
                None,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn named_key(
        &mut self,
        key: &RegistryLocation,
        name: &str,
        matched: NameMatch,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        owner: Option<String>,
    ) -> bool {
        if !self.wants(mode) {
            return false;
        }

        let verdict = self.safety.check_name(name, matched);
        let mut item = LeftoverItem::new(LeftoverKind::RegistryKey, key.display_path(), confidence, reason);
        item.registry_key = Some(key.clone());
        item.mode = mode;
        item.owner = owner;
        if verdict.blocked {
            item.protected_because = verdict.note;
        } else {
            item.caution = verdict.note;
        }
        self.add(item);

        !verdict.blocked
    }

    // ---- Shortcuts -------------------------------------------------------------

    fn shortcuts(&mut self) -> StepResult {
        let target = self.target;
        let icon_group = valid_icon_group(target.program.value("Inno Setup: Icon Group")).map(str::to_string);

        for scope in self.context.all_scopes() {
            let mut shortcut_roots = IcSet::default();
            for root in scope.start_menu_folders.iter().chain(scope.shortcut_folders.iter()) {
                if !shortcut_roots.insert(root) {
                    continue;
                }
                if !Path::new(root).is_dir() {
                    continue;
                }
                self.cancel.check()?;

                for shortcut in files_matching(root, ".lnk", 3) {
                    let shortcut_target = shortcut_file::read_target(&shortcut);
                    let name = win::file_stem(&shortcut);

                    if let Some(points_at) = shortcut_target.as_deref()
                        && self.points(points_at)
                    {
                        let reason = format!("Shortcut to {points_at}.");
                        self.add_file(
                            &shortcut,
                            LeftoverConfidence::Certain,
                            ScanMode::Safe,
                            reason,
                            scope.owner.clone(),
                        );
                        continue;
                    }

                    let matched = best(name, &target.product_names);
                    if matched < NameMatch::Prefix {
                        continue;
                    }

                    let dead = shortcut_target.as_deref().is_none_or(|t| !Path::new(t).exists());
                    if !dead {
                        continue;
                    }

                    let verdict = self.safety.check_name(name, matched);
                    let reason = match &shortcut_target {
                        None => "Shortcut named after the program, with no target of its own.".to_string(),
                        Some(t) => {
                            format!("Shortcut named after the program, pointing at {t}, which no longer exists.")
                        }
                    };
                    let mut item = LeftoverItem::new(LeftoverKind::File, &shortcut, LeftoverConfidence::Likely, reason);
                    item.mode = ScanMode::Moderate;
                    item.owner = scope.owner.clone();
                    if verdict.blocked {
                        item.protected_because = verdict.note;
                    } else {
                        item.caution = verdict.note;
                    }
                    self.add(item);
                }
            }

            // Start menu folders named after the program or its publisher — never Desktop or Quick Launch.
            for root in &scope.start_menu_folders {
                if !Path::new(root).is_dir() {
                    continue;
                }
                self.cancel.check()?;

                for folder in directories(root) {
                    let name = win::file_name(&folder);
                    let owner = scope.owner.clone();

                    if icon_group.as_deref().is_some_and(|g| eq_ic(name, g)) {
                        let reason = "The Start menu folder the program's setup created.";
                        self.add_folder(
                            &folder,
                            LeftoverConfidence::Certain,
                            ScanMode::Safe,
                            reason,
                            owner,
                            false,
                            None,
                        );
                        continue;
                    }

                    let matched = best(name, &target.primary_names);
                    let any_name = best(name, &target.product_names);

                    if matched == NameMatch::Exact {
                        let reason = "Start menu folder named after the program.";
                        self.named_folder(
                            &folder,
                            name,
                            matched,
                            LeftoverConfidence::Likely,
                            ScanMode::Moderate,
                            reason,
                            owner,
                        );
                    } else if matched == NameMatch::Prefix || any_name == NameMatch::Exact {
                        let reason = "Start menu folder named like the program.";
                        self.named_folder(
                            &folder,
                            name,
                            NameMatch::Prefix,
                            LeftoverConfidence::Possible,
                            ScanMode::Expert,
                            reason,
                            owner,
                        );
                    } else if best(name, &target.publisher_names) == NameMatch::Exact
                        && !program_names::is_generic(Some(name))
                    {
                        let reason = "The publisher's Start menu folder. Removed only if nothing else is left in it.";
                        self.add_folder(
                            &folder,
                            LeftoverConfidence::Likely,
                            ScanMode::Moderate,
                            reason,
                            owner,
                            true,
                            None,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    // ---- Startup entries -------------------------------------------------------

    fn run_entries(&mut self) -> StepResult {
        for scope in self.context.all_scopes() {
            for run_key in &scope.run_keys {
                let Some(key) = run_key.open() else { continue };

                for value_name in reg_value::value_names(&key) {
                    let data = reg_value::get_string(&key, &value_name);
                    let owner = owner_of(run_key, scope);

                    if self.points_into_program(data.as_deref()) {
                        let reason =
                            format!("Starts {} at sign-in, from the program's folder.", data.unwrap_or_default());
                        self.add_value(
                            run_key,
                            &value_name,
                            LeftoverConfidence::Certain,
                            ScanMode::Safe,
                            reason,
                            owner,
                        );
                        continue;
                    }

                    let matched = best(&value_name, &self.target.product_names);
                    let Some(exe) = path_rules::command_executable(data.as_deref()) else { continue };
                    if Path::new(&exe).is_file() {
                        continue;
                    }

                    if matched >= NameMatch::Prefix {
                        let reason =
                            format!("A startup entry named after the program, for {exe}, which no longer exists.");
                        self.add_value(
                            run_key,
                            &value_name,
                            LeftoverConfidence::Likely,
                            ScanMode::Moderate,
                            reason,
                            owner,
                        );
                    } else if self.folder_match(&exe) != NameMatch::None {
                        let reason =
                            format!("Starts {exe}, from a folder named after the program, which no longer exists.");
                        self.add_value(
                            run_key,
                            &value_name,
                            LeftoverConfidence::Likely,
                            ScanMode::Moderate,
                            reason,
                            owner,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    // ---- App Paths -------------------------------------------------------------

    fn app_paths(&mut self) -> StepResult {
        for root in &self.context.app_paths_keys {
            for name in subkey_names_of(root) {
                let location = root.child(&name);
                let Some(key) = location.open() else { continue };

                let registered = reg_value::get_string(&key, "");
                let path = reg_value::get_string(&key, "Path");
                let owner = if location.hive == Hive::LocalMachine { None } else { self.current_owner() };

                if self.points_into_program(registered.as_deref()) || self.points_into_program(path.as_deref()) {
                    let reason = format!("Registers {name} to run from the program's folder.");
                    self.add_key(&location, LeftoverConfidence::Certain, ScanMode::Safe, reason, owner, false, None);
                } else if self.target.executable_names.iter().any(|e| eq_ic(e, &name))
                    && let Some(exe) = path_rules::command_executable(registered.as_deref())
                    && !Path::new(&exe).is_file()
                {
                    let reason =
                        format!("Registers {name}, one of the program's executables, at a path that no longer exists.");
                    self.add_key(&location, LeftoverConfidence::Likely, ScanMode::Moderate, reason, owner, false, None);
                }
            }
        }
        Ok(())
    }

    // ---- Services --------------------------------------------------------------

    fn services(&mut self) -> StepResult {
        let Some(root) = self.context.services_key.clone() else { return Ok(()) };

        for name in subkey_names_of(&root) {
            let Some(key) = root.child(&name).open() else { continue };

            // Only real services: Win32 own/shared process types, not drivers.
            let Some(service_type) = reg_value::get_dword(&key, "Type") else { continue };
            if service_type & 0x30 == 0 {
                continue;
            }

            let image = reg_value::get_string(&key, "ImagePath");

            if self.points_into_program(image.as_deref()) {
                let reason = "A service that runs from the program's folder.";
                self.add_service(&name, image.as_deref(), LeftoverConfidence::Certain, ScanMode::Safe, reason);
                continue;
            }

            let display = reg_value::get_string(&key, "DisplayName").filter(|d| !d.starts_with('@'));

            let exe = path_rules::command_executable(image.as_deref());
            let missing = exe.as_deref().is_some_and(|e| !Path::new(e).is_file());

            // A missing executable is evidence enough for any of the names; a live one needs a
            // strong name.
            let names = if missing { &self.target.product_names } else { &self.target.primary_names };
            let matched = [Some(name.as_str()), display.as_deref()]
                .into_iter()
                .flatten()
                .map(|n| best(n, names))
                .max()
                .unwrap_or(NameMatch::None);

            if matched < NameMatch::Prefix {
                if missing
                    && let Some(exe) = exe.as_deref()
                    && self.folder_match(exe) != NameMatch::None
                {
                    let reason =
                        format!("A service for {exe}, in a folder named after the program, which no longer exists.");
                    self.add_service(&name, image.as_deref(), LeftoverConfidence::Likely, ScanMode::Moderate, reason);
                }
                continue;
            }

            if missing {
                let reason = format!(
                    "A service named after the program, for {}, which no longer exists.",
                    exe.unwrap_or_default()
                );
                self.add_service(&name, image.as_deref(), LeftoverConfidence::Likely, ScanMode::Moderate, reason);
            } else {
                let reason =
                    "A service named after the program. Its program is still present, so check before removing it.";
                self.add_service(&name, image.as_deref(), LeftoverConfidence::Possible, ScanMode::Expert, reason);
            }
        }
        Ok(())
    }

    fn add_service(
        &mut self,
        name: &str,
        image_path: Option<&str>,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
    ) {
        let verdict = self.safety.judge_service(name, image_path);
        let mut item = LeftoverItem::new(LeftoverKind::Service, name, confidence, reason);
        item.registry_key = self.context.services_key.as_ref().map(|s| s.child(name));
        item.mode = mode;
        item.kept_always = verdict.as_ref().is_some_and(|v| v.absolute);
        item.protected_because = verdict.map(|v| v.reason);
        item.needs_elevation = true;
        self.add(item);
    }

    // ---- Scheduled tasks -------------------------------------------------------

    fn scheduled_tasks(&mut self) -> StepResult {
        if !self.context.include_scheduled_tasks {
            return Ok(());
        }

        let target = self.target;
        for task in scheduled_tasks::read_all(self.cancel)? {
            if self.safety.check_task(&task.path, &[]).is_some() {
                continue;
            }

            if let Some(command) = task.commands.iter().find(|c| self.points(c)) {
                let reason = format!("Runs {command}, from the program's folder.");
                self.add_task(&task, LeftoverConfidence::Certain, ScanMode::Safe, reason);
                continue;
            }

            let matched = best(&task.name, &target.primary_names);
            let any_name = best(&task.name, &target.product_names);
            let executables: Vec<String> =
                task.commands.iter().filter_map(|c| path_rules::command_executable(Some(c))).collect();
            let missing = executables.iter().find(|e| !Path::new(e).is_file()).cloned();
            let folder_match = executables.iter().map(|e| self.folder_match(e)).max().unwrap_or(NameMatch::None);

            if matches!(matched, NameMatch::Exact | NameMatch::Prefix)
                || (missing.is_some() && any_name >= NameMatch::Prefix)
            {
                let reason = match &missing {
                    Some(missing) => {
                        format!("A scheduled task named after the program, for {missing}, which no longer exists.")
                    }
                    None => "A scheduled task named after the program.".to_string(),
                };
                self.add_task(&task, LeftoverConfidence::Likely, ScanMode::Moderate, reason);
            } else if let Some(missing) = missing.as_deref()
                && folder_match != NameMatch::None
            {
                let reason = format!("Runs {missing}, from a folder named after the program, which no longer exists.");
                self.add_task(&task, LeftoverConfidence::Likely, ScanMode::Moderate, reason);
            } else if matched == NameMatch::Contains
                || any_name >= NameMatch::Prefix
                || folder_match >= NameMatch::Prefix
            {
                let reason = "A scheduled task whose name or program path includes the program's name.";
                self.add_task(&task, LeftoverConfidence::Possible, ScanMode::Expert, reason);
            }
        }
        Ok(())
    }

    /// How well the folders an executable sits in match the program: a task left pointing at
    /// "…\Adobe Creative Cloud Experience\CCXProcess.exe" belongs to Creative Cloud even though its
    /// own name says nothing.
    fn folder_match(&self, executable: &str) -> NameMatch {
        let mut best_match = NameMatch::None;
        let mut folder = win::parent(executable);

        while let Some(current) = folder.filter(|f| !f.is_empty() && win::path_root(f).as_deref() != Some(*f)) {
            let segment = win::file_name(current);

            // Any name may match a folder exactly; only a strong one may match part of it.
            let mut matched = best(segment, &self.target.primary_names);
            if best(segment, &self.target.product_names) == NameMatch::Exact {
                matched = NameMatch::Exact;
            }

            best_match = best_match.max(matched);
            folder = win::parent(current);
        }

        best_match
    }

    fn add_task(
        &mut self,
        task: &ScheduledTaskInfo,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
    ) {
        // Found by name, it may still run another installed program; then it is theirs.
        let verdict = self.safety.judge_task(&task.path, &task.commands);
        let mut item = LeftoverItem::new(LeftoverKind::ScheduledTask, &task.path, confidence, reason);
        item.mode = mode;
        item.kept_always = verdict.as_ref().is_some_and(|v| v.absolute);
        item.protected_because = verdict.map(|v| v.reason);
        // A task the account created for itself it can also delete.
        item.needs_elevation = !task.runs_as_current_user;
        self.add(item);
    }

    // ---- COM classes and file types -------------------------------------------

    fn classes(&mut self) -> StepResult {
        const SHARED_VERB_CONTAINERS: [&str; 6] =
            ["*", "Directory", r"Directory\Background", "Drive", "Folder", "AllFilesystemObjects"];

        if !self.wants(ScanMode::Moderate) || self.references.is_empty() {
            return Ok(());
        }

        // Every root's COM classes first, so that what refers to a class by its CLSID is judged
        // knowing every registration of it, in every hive and both registry views.
        for scope in self.context.all_scopes() {
            for classes in &scope.classes_keys {
                self.cancel.check()?;
                self.com_classes(&classes.child("CLSID"), owner_of(classes, scope));
            }
        }

        self.find_shared_clsids();

        for scope in self.context.all_scopes() {
            for classes in &scope.classes_keys {
                self.cancel.check()?;
                let owner = owner_of(classes, scope);

                self.type_libraries(&classes.child("TypeLib"), owner.clone());

                // The WOW6432Node view only redirects CLSIDs; its other keys are shared.
                if eq_ic(classes.leaf_name(), "WOW6432Node") {
                    continue;
                }

                self.prog_ids(classes, owner.clone());

                for container in SHARED_VERB_CONTAINERS {
                    self.verbs(&classes.child(container), owner.clone());
                }
            }
        }
        Ok(())
    }

    /// A CLSID can be registered in several places: 7-Zip's 32-bit and 64-bit builds use the same
    /// one, and so do a per-user and a machine-wide copy. The registration pointing into this
    /// program is its leftover, but a context-menu handler, shell-extension approval or ProgID
    /// naming that CLSID serves the other copy too, and stays while any registration of it points
    /// somewhere else.
    fn find_shared_clsids(&mut self) {
        let mut exclusive = IcSet::default();

        for clsid in self.leftover_clsids.iter() {
            let elsewhere = self.context.all_scopes().flat_map(|s| s.classes_keys.iter()).any(|classes| {
                ["InprocServer32", "LocalServer32"].iter().any(|server| {
                    classes
                        .child(&format!(r"CLSID\{clsid}\{server}"))
                        .open()
                        .and_then(|key| reg_value::get_string(&key, ""))
                        .is_some_and(|server| !server.trim().is_empty() && !self.points(&server))
                })
            });

            if !elsewhere {
                exclusive.insert(clsid);
            }
        }

        self.exclusive_clsids.clear();
        self.exclusive_clsids = exclusive;
    }

    fn com_classes(&mut self, clsid_root: &RegistryLocation, owner: Option<String>) {
        for clsid in subkey_names_of(clsid_root) {
            let location = clsid_root.child(&clsid);

            for server in ["InprocServer32", "LocalServer32"] {
                let value = location.child(server).open().and_then(|key| reg_value::get_string(&key, ""));
                if !self.points_into_program(value.as_deref()) {
                    continue;
                }

                self.leftover_clsids.insert(&clsid);
                let reason = "A COM class served from the program's folder.";
                self.add_key(
                    &location,
                    LeftoverConfidence::Certain,
                    ScanMode::Moderate,
                    reason,
                    owner.clone(),
                    false,
                    None,
                );
                break;
            }
        }
    }

    fn type_libraries(&mut self, type_lib_root: &RegistryLocation, owner: Option<String>) {
        for library in subkey_names_of(type_lib_root) {
            let location = type_lib_root.child(&library);
            let mut versions = Vec::new();

            for version_name in subkey_names_of(&location) {
                let version_key = location.child(&version_name);
                let mut locales = Vec::new();

                for locale_name in subkey_names_of(&version_key) {
                    // FLAGS and HELPDIR are version-level metadata, not locale containers.
                    if eq_ic(&locale_name, "FLAGS") || eq_ic(&locale_name, "HELPDIR") {
                        continue;
                    }

                    let locale_key = version_key.child(&locale_name);
                    let mut platforms = Vec::new();

                    for platform_name in subkey_names_of(&locale_key) {
                        let path =
                            locale_key.child(&platform_name).open().and_then(|key| reg_value::get_string(&key, ""));
                        platforms.push(TypeLibPlatform { name: platform_name, path });
                    }

                    locales.push(TypeLibLocale { name: locale_name, platforms });
                }

                versions.push(TypeLibVersion { name: version_name, locales });
            }

            let removals = select_type_library_removals(&location, &versions, |p| self.points_into_program(p));
            for removal in removals {
                let reason = "A type library registered from the program's folder.";
                self.add_key(
                    &removal,
                    LeftoverConfidence::Certain,
                    ScanMode::Moderate,
                    reason,
                    owner.clone(),
                    false,
                    None,
                );
            }
        }
    }

    fn prog_ids(&mut self, classes: &RegistryLocation, owner: Option<String>) {
        let names = subkey_names_of(classes);

        for name in &names {
            if name.starts_with('.') || eq_ic(name, "CLSID") {
                continue;
            }

            let location = classes.child(name);

            let clsid = location.child("CLSID").open().and_then(|key| reg_value::get_string(&key, ""));
            if let Some(id) = clsid
                && self.exclusive_clsids.contains(&id)
            {
                self.leftover_prog_ids.insert(name);
                let reason = format!("Names the COM class {id}, which is being removed.");
                self.add_key(
                    &location,
                    LeftoverConfidence::Certain,
                    ScanMode::Moderate,
                    reason,
                    owner.clone(),
                    false,
                    None,
                );
                continue;
            }

            self.prog_id_verbs(&location, owner.clone());
        }

        // File extensions keep their keys, but lose the parts that name what is being removed.
        for extension in names.iter().filter(|n| n.starts_with('.')) {
            let location = classes.child(extension);

            if let Some(prog_id) = location.open().and_then(|key| reg_value::get_string(&key, ""))
                && self.leftover_prog_ids.contains(&prog_id)
            {
                let reason = format!("Makes {extension} files open with {prog_id}, which is being removed.");
                self.add_value(&location, "", LeftoverConfidence::Likely, ScanMode::Moderate, reason, owner.clone());
            }

            let open_with_location = location.child("OpenWithProgids");
            let Some(open_with) = open_with_location.open() else { continue };

            for value in reg_value::value_names(&open_with) {
                if !self.leftover_prog_ids.contains(&value) {
                    continue;
                }
                let reason = format!("Lists {value}, which is being removed, in {extension}'s Open with menu.");
                self.add_value(
                    &open_with_location,
                    &value,
                    LeftoverConfidence::Certain,
                    ScanMode::Moderate,
                    reason,
                    owner.clone(),
                );
            }
        }
    }

    fn verbs(&mut self, container: &RegistryLocation, owner: Option<String>) {
        let shell = container.child("shell");

        for verb in subkey_names_of(&shell) {
            let command = shell.child(&verb).child("command").open().and_then(|key| reg_value::get_string(&key, ""));
            if self.points_into_program(command.as_deref()) {
                let reason = "A right-click menu entry that runs the program.";
                let location = shell.child(&verb);
                self.add_key(
                    &location,
                    LeftoverConfidence::Certain,
                    ScanMode::Moderate,
                    reason,
                    owner.clone(),
                    false,
                    None,
                );
            }
        }

        let handlers = container.child(r"shellex\ContextMenuHandlers");

        for handler in subkey_names_of(&handlers) {
            let clsid = handlers.child(&handler).open().and_then(|key| reg_value::get_string(&key, ""));

            if self.exclusive_clsids.contains(&handler)
                || clsid.as_deref().is_some_and(|c| self.exclusive_clsids.contains(c))
            {
                let reason = "A right-click menu handler whose COM class is being removed.";
                let location = handlers.child(&handler);
                self.add_key(
                    &location,
                    LeftoverConfidence::Certain,
                    ScanMode::Moderate,
                    reason,
                    owner.clone(),
                    false,
                    None,
                );
            }
        }
    }

    /// A ProgID is the program's own only when everything it does points at the program: every
    /// verb, and its icon if it has one. Then it goes whole. Otherwise the program has only added
    /// to someone else's file type — "Edit with Notepad++" on VBSFile — and just the verbs and icon
    /// that point at it go, leaving VBSFile itself alone.
    fn prog_id_verbs(&mut self, prog_id: &RegistryLocation, owner: Option<String>) {
        let shell = prog_id.child("shell");
        let verbs = subkey_names_of(&shell);
        let ours: Vec<&String> = verbs
            .iter()
            .filter(|verb| {
                let command = shell.child(verb).child("command").open().and_then(|key| reg_value::get_string(&key, ""));
                self.points_into_program(command.as_deref())
            })
            .collect();

        let icon_key = prog_id.child("DefaultIcon").open();
        let has_icon = icon_key.is_some();
        let icon = icon_key.and_then(|key| reg_value::get_string(&key, ""));
        let icon_ours = self.points_into_program(icon.as_deref());

        if ours.is_empty() && !icon_ours {
            return;
        }

        let leaf = prog_id.leaf_name().to_string();

        if ours.len() == verbs.len() && (icon_ours || !has_icon) && !ours.is_empty() {
            self.leftover_prog_ids.insert(&leaf);
            let reason = "A file type that only opens with the program.";
            self.add_key(prog_id, LeftoverConfidence::Certain, ScanMode::Moderate, reason, owner, false, None);
            return;
        }

        for verb in ours {
            let reason = format!("An action the program added to {leaf}, which runs it.");
            let location = shell.child(verb);
            self.add_key(
                &location,
                LeftoverConfidence::Certain,
                ScanMode::Moderate,
                reason,
                owner.clone(),
                false,
                None,
            );
        }

        if icon_ours {
            let reason = format!("Gives {leaf} files an icon from the program's folder.");
            let location = prog_id.child("DefaultIcon");
            self.add_value(&location, "", LeftoverConfidence::Likely, ScanMode::Moderate, reason, owner);
        }
    }

    // ---- Shell extensions and Default Apps ------------------------------------

    fn shell_registrations(&mut self) -> StepResult {
        if !self.wants(ScanMode::Moderate) {
            return Ok(());
        }

        for scope in self.context.all_scopes() {
            for software in &scope.software_keys {
                self.cancel.check()?;
                if self.exclusive_clsids.is_empty() {
                    break;
                }

                let owner = owner_of(software, scope);
                let current_version = software.child(r"Microsoft\Windows\CurrentVersion");

                // Explorer loads only the shell extensions it has approved, and the approval
                // outlives the class it names.
                let approved = current_version.child(r"Shell Extensions\Approved");
                if let Some(key) = approved.open() {
                    for value in reg_value::value_names(&key) {
                        if !self.exclusive_clsids.contains(&value) {
                            continue;
                        }
                        let reason = format!("Approves the shell extension {value}, whose COM class is being removed.");
                        self.add_value(
                            &approved,
                            &value,
                            LeftoverConfidence::Certain,
                            ScanMode::Moderate,
                            reason,
                            owner.clone(),
                        );
                    }
                }

                for (container, what) in [
                    (r"Explorer\ShellIconOverlayIdentifiers", "An Explorer icon overlay"),
                    (r"Explorer\Browser Helper Objects", "An Internet Explorer add-on"),
                ] {
                    let root = current_version.child(container);

                    for name in subkey_names_of(&root) {
                        let clsid = root.child(&name).open().and_then(|key| reg_value::get_string(&key, ""));

                        if self.exclusive_clsids.contains(name.trim())
                            || clsid.as_deref().is_some_and(|c| self.exclusive_clsids.contains(c))
                        {
                            let reason = format!("{what} whose COM class is being removed.");
                            let location = root.child(&name);
                            self.add_key(
                                &location,
                                LeftoverConfidence::Certain,
                                ScanMode::Moderate,
                                reason,
                                owner.clone(),
                                false,
                                None,
                            );
                        }
                    }
                }
            }

            self.default_apps(scope);
        }
        Ok(())
    }

    /// A program's line in Default Apps: a RegisteredApplications value naming its capabilities
    /// key. Offered when that key is already gone, or is itself being removed. The list is shared
    /// by both registry views, so only the first Software key is read.
    fn default_apps(&mut self, scope: &ProfileScope) {
        let Some(software) = scope.software_keys.first() else { return };
        let Some(hive_root) = software.parent() else { return };

        let registered = software.child("RegisteredApplications");
        let Some(key) = registered.open() else { return };

        for name in reg_value::value_names(&key) {
            let Some(capabilities) = reg_value::get_string(&key, &name) else { continue };
            let capabilities = capabilities.trim_matches('\\');
            if capabilities.is_empty() {
                continue;
            }
            if best(&name, &self.target.primary_names) != NameMatch::Exact {
                continue;
            }

            let capabilities_key = hive_root.child(capabilities);
            let gone = !capabilities_key.exists();
            let going = !self.options.program_still_installed
                && self.items.iter().any(|i| {
                    i.kind == LeftoverKind::RegistryKey
                        && !i.only_if_empty
                        && i.recommended()
                        && i.registry_key.as_ref().is_some_and(|k| capabilities_key.is_within(k))
                });

            if !gone && !going {
                continue;
            }

            let reason = if gone {
                format!("Lists {name} in Default Apps, pointing at settings that no longer exist.")
            } else {
                format!("Lists {name} in Default Apps, pointing at settings that are being removed.")
            };
            let owner = owner_of(&registered, scope);
            self.add_value(&registered, &name, LeftoverConfidence::Likely, ScanMode::Moderate, reason, owner);
        }
    }

    // ---- PATH --------------------------------------------------------------------

    fn path_entries(&mut self) -> StepResult {
        for scope in self.context.all_scopes() {
            let Some(environment) = scope.environment_key.as_ref() else { continue };
            let Some(raw) = environment.open().and_then(|key| reg_value::get_raw_string(&key, "Path")) else {
                continue;
            };

            for entry in environment_path::split(&raw) {
                let Some(expanded) = expand_for(&entry, scope) else { continue };

                if self.points(&expanded) {
                    let reason = format!("Adds {expanded} to PATH, inside the program's folder.");
                    self.add_path_entry(
                        environment,
                        &entry,
                        &expanded,
                        LeftoverConfidence::Certain,
                        ScanMode::Safe,
                        reason,
                        scope,
                    );
                    continue;
                }

                // A folder named after the program that no longer exists: the classic entry an
                // uninstaller forgets, which every console window then searches in vain.
                if !Path::new(&expanded).is_dir() && self.folder_match(&win::join(&expanded, "x")) != NameMatch::None {
                    let reason =
                        format!("Adds {expanded} to PATH: a folder named after the program, which no longer exists.");
                    self.add_path_entry(
                        environment,
                        &entry,
                        &expanded,
                        LeftoverConfidence::Likely,
                        ScanMode::Moderate,
                        reason,
                        scope,
                    );
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn add_path_entry(
        &mut self,
        environment: &RegistryLocation,
        entry: &str,
        expanded: &str,
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
        scope: &ProfileScope,
    ) {
        let verdict = self.safety.judge_path_entry(environment, Some("Path"), expanded);
        let mut item = LeftoverItem::new(LeftoverKind::PathEntry, entry, confidence, reason);
        item.registry_key = Some(environment.clone());
        item.value_name = Some("Path".into());
        item.mode = mode;
        item.owner = owner_of(environment, scope);
        item.kept_always = verdict.as_ref().is_some_and(|v| v.absolute);
        item.protected_because = verdict.map(|v| v.reason);
        self.add(item);
    }

    // ---- Firewall ------------------------------------------------------------------

    fn firewall_rules(&mut self) -> StepResult {
        let Some(firewall) = self.context.firewall.clone() else { return Ok(()) };

        let mut groups: Vec<(String, Vec<FirewallRuleInfo>)> = Vec::new();
        let mut group_index: HashMap<String, usize> = HashMap::new();
        for rule in firewall.read_summaries(self.cancel) {
            match group_index.get(&fold(&rule.name)) {
                Some(&at) => groups[at].1.push(rule),
                None => {
                    group_index.insert(fold(&rule.name), groups.len());
                    groups.push((rule.name.clone(), vec![rule]));
                }
            }
        }

        for (name, rules) in groups {
            let apps: Vec<Option<String>> =
                rules.iter().map(|r| path_rules::normalize_opt(r.application_name.as_deref())).collect();

            // Rules are removed by name, so a name shared with a rule for anything else — or for
            // nothing in particular — is not the program's to remove.
            if apps.iter().any(Option::is_none) {
                continue;
            }

            let mut programs = IcSet::default();
            for app in apps.iter().flatten() {
                programs.insert(app);
            }
            let first = programs.iter().next().cloned().unwrap_or_default();
            let count = if rules.len() > 1 { format!(" ({} rules)", rules.len()) } else { String::new() };

            if programs.iter().all(|p| self.points(p)) {
                let reason = format!("Lets {first} through Windows Firewall{count}.");
                self.add_firewall(&name, &rules, LeftoverConfidence::Certain, ScanMode::Safe, reason);
            } else if programs.iter().all(|p| !Path::new(p).is_file() && self.folder_match(p) != NameMatch::None) {
                let reason = format!(
                    "Lets {first} through Windows Firewall{count}. It no longer exists, and its folder is named after the program."
                );
                self.add_firewall(&name, &rules, LeftoverConfidence::Likely, ScanMode::Moderate, reason);
            }
        }
        Ok(())
    }

    fn add_firewall(
        &mut self,
        name: &str,
        rules: &[FirewallRuleInfo],
        confidence: LeftoverConfidence,
        mode: ScanMode,
        reason: impl Into<String>,
    ) {
        let verdict = self.safety.judge_firewall_rules(rules);
        let mut item = LeftoverItem::new(LeftoverKind::FirewallRule, name, confidence, reason);
        item.mode = mode;
        item.kept_always = verdict.as_ref().is_some_and(|v| v.absolute);
        item.protected_because = verdict.map(|v| v.reason);
        item.needs_elevation = true;
        self.add(item);
    }

    // ---- Windows' own records ------------------------------------------------------

    fn windows_records(&mut self) -> StepResult {
        if !self.wants(ScanMode::Moderate) {
            return Ok(());
        }

        for scope in self.context.all_scopes() {
            for trace_key in &scope.trace_keys {
                self.cancel.check()?;

                // Windows Installer's folder list is its own bookkeeping while a product is
                // installed; only once the product is gone is an entry for its folder stale.
                let installer_folders = ends_with_ic(&trace_key.sub_key, r"\Installer\Folders");
                if installer_folders && self.options.program_still_installed {
                    continue;
                }

                let Some(key) = trace_key.open() else { continue };

                for name in reg_value::value_names(&key) {
                    let Some(traced) = leftover_safety::traced_path(Some(&name)) else { continue };
                    if !self.points(traced) {
                        continue;
                    }

                    let reason = trace_reason(trace_key, traced);
                    let owner = owner_of(trace_key, scope);
                    self.add_value(trace_key, &name, LeftoverConfidence::Likely, ScanMode::Moderate, reason, owner);
                }
            }
        }

        // A shared-file count for a file that no longer exists counts nothing.
        for shared_key in &self.context.shared_dlls_keys {
            let Some(key) = shared_key.open() else { continue };

            for name in reg_value::value_names(&key) {
                if !self.points(&name) || Path::new(&name).is_file() {
                    continue;
                }

                let reason = format!("Windows' count of the programs sharing {name}, which no longer exists.");
                self.add_value(shared_key, &name, LeftoverConfidence::Likely, ScanMode::Moderate, reason, None);
            }
        }

        self.event_log_sources()
    }

    fn event_log_sources(&mut self) -> StepResult {
        let Some(event_log) = self.context.event_log_key.clone() else { return Ok(()) };

        for log in subkey_names_of(&event_log) {
            let log_key = event_log.child(&log);
            for source in subkey_names_of(&log_key) {
                self.cancel.check()?;
                if eq_ic(&source, &log) {
                    continue;
                }

                let location = log_key.child(&source);
                let Some(key) = location.open() else { continue };

                let files: Vec<String> = ["EventMessageFile", "CategoryMessageFile", "ParameterMessageFile"]
                    .iter()
                    .filter_map(|v| reg_value::get_string(&key, v))
                    .flat_map(|v| {
                        v.split(';').map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect::<Vec<_>>()
                    })
                    .filter_map(|f| path_rules::normalize(&f))
                    .collect();

                if files.is_empty() {
                    continue;
                }

                // .NET's shared message file says nothing about whose a source is; such a source
                // is matched by its name instead.
                let specific: Vec<&String> =
                    files.iter().filter(|f| !leftover_safety::is_generic_message_file(f)).collect();

                if !specific.is_empty() && specific.iter().all(|f| self.points(f)) {
                    let reason = format!(
                        "Registers \"{source}\" in the {log} event log, with its messages in the program's folder."
                    );
                    self.add_key(&location, LeftoverConfidence::Likely, ScanMode::Moderate, reason, None, false, None);
                } else if specific.is_empty() && best(&source, &self.target.primary_names) == NameMatch::Exact {
                    let verdict = self.safety.check_name(&source, NameMatch::Exact);
                    if verdict.blocked {
                        continue;
                    }

                    // Only the name ties it to the program — Windows' own sources use the shared
                    // file too — so it is offered but never pre-selected.
                    let reason = format!("Registers \"{source}\", named after the program, in the {log} event log.");
                    let caution = verdict.note.unwrap_or_else(|| {
                        "Its messages come from .NET's shared file, so only its name ties it to the program.".into()
                    });
                    self.add_key(
                        &location,
                        LeftoverConfidence::Likely,
                        ScanMode::Moderate,
                        reason,
                        None,
                        false,
                        Some(caution),
                    );
                }
            }
        }
        Ok(())
    }

    // ---- Expert: Temp, Documents, deep registry --------------------------------

    fn temp_and_documents(&mut self) -> StepResult {
        if !self.wants(ScanMode::Expert) {
            return Ok(());
        }

        for scope in self.context.all_scopes() {
            for root in &scope.temp_folders {
                for child in directories(root) {
                    let name = win::file_name(&child);
                    let matched = best(name, &self.target.primary_names);
                    if matched >= NameMatch::Prefix {
                        let reason = "A temporary folder named after the program.";
                        self.named_folder(
                            &child,
                            name,
                            matched,
                            LeftoverConfidence::Possible,
                            ScanMode::Expert,
                            reason,
                            scope.owner.clone(),
                        );
                    }
                }
            }

            for root in &scope.document_folders {
                for child in directories(root) {
                    let name = win::file_name(&child);
                    if best(name, &self.target.primary_names) != NameMatch::Exact {
                        continue;
                    }

                    let mut item = LeftoverItem::new(
                        LeftoverKind::Folder,
                        &child,
                        LeftoverConfidence::Possible,
                        "A folder in Documents named after the program.",
                    );
                    item.mode = ScanMode::Expert;
                    item.owner = scope.owner.clone();
                    item.caution = Some("Documents holds your own files. Look inside before removing this.".into());
                    self.add(item);
                }
            }
        }
        Ok(())
    }

    fn deep_registry(&mut self) -> StepResult {
        if !self.wants(ScanMode::Expert) || self.references.is_empty() {
            return Ok(());
        }

        let deadline = Instant::now();
        let mut truncated = false;

        for scope in self.context.all_scopes() {
            for root in &scope.software_keys {
                if !self.walk(root, 0, scope, deadline)? {
                    truncated = true;
                }
                if deadline.elapsed() > DEEP_SEARCH_BUDGET {
                    break;
                }
            }
        }

        if truncated {
            self.notes.push(format!(
                "The registry search for the install path stopped after {} seconds, so it may not be complete.",
                DEEP_SEARCH_BUDGET.as_secs()
            ));
        }
        Ok(())
    }

    fn walk(
        &mut self,
        location: &RegistryLocation,
        depth: usize,
        scope: &ProfileScope,
        deadline: Instant,
    ) -> Result<bool, Cancelled> {
        if deadline.elapsed() > DEEP_SEARCH_BUDGET {
            return Ok(false);
        }
        self.cancel.check()?;

        if depth > 0 && skip_in_deep_search(location) {
            return Ok(true);
        }

        let Some(key) = location.open() else { return Ok(true) };

        for value_name in reg_value::value_names(&key) {
            let text = match reg_value::get_raw_string(&key, &value_name) {
                Some(s) => Some(win::expand_env(&s)),
                None => reg_value::get_multi_string(&key, &value_name).map(|lines| lines.join("\n")),
            };

            if self.points_into_program(text.as_deref()) {
                let owner = owner_of(location, scope);
                let reason = "Mentions the program's install folder.";
                self.add_value(location, &value_name, LeftoverConfidence::Possible, ScanMode::Expert, reason, owner);
            }
        }

        if depth >= 6 {
            return Ok(true);
        }

        let names = reg_value::subkey_names(&key);
        drop(key);

        for name in names {
            if !self.walk(&location.child(&name), depth + 1, scope, deadline)? {
                return Ok(false);
            }
        }

        Ok(true)
    }

    // ---- Finishing -------------------------------------------------------------

    fn finish(&mut self) -> Result<Vec<LeftoverItem>, Cancelled> {
        let process_profile = win::folder(win::Folder::UserProfile);
        let mut reviewed: Vec<LeftoverItem> = Vec::new();

        // Everything refused, including what is not listed, so no folder or key that contains one
        // of them can be offered whole.
        let mut refused: Vec<LeftoverItem> = Vec::new();

        for item in std::mem::take(&mut self.items) {
            self.cancel.check()?;

            // Whatever flagged it when it was found, and the policy's view of where it is; the
            // firmer of the two stands, so an absolute rule is never softened by a milder one.
            let found = item.protected_because.as_ref().map(|reason| SafetyVerdict {
                reason: reason.clone(),
                absolute: item.kept_always,
                claimants: Vec::new(),
            });
            let verdict = SafetyVerdict::firmest(found, self.judge_where(&item));

            if let Some(verdict) = &verdict {
                let mut refusal = item.clone();
                refusal.protected_because = Some(verdict.reason.clone());
                refusal.kept_always = verdict.absolute;
                refused.push(refusal);
            }

            // Windows' own files and keys that an installer happened to record are noise, not
            // news: count them rather than list them.
            if verdict.as_ref().is_some_and(|v| v.absolute && v.reason.starts_with("Part of Windows")) {
                self.windows_items_skipped += 1;
                continue;
            }

            // A protected "only if empty" folder or key was never going to be touched; listing it
            // would only explain a non-event.
            if verdict.is_some() && item.only_if_empty {
                continue;
            }

            // Services and firewall rules always need rights; a task was judged by whose it is when
            // it was found.
            let needs_elevation = match item.kind {
                LeftoverKind::File | LeftoverKind::Folder => !path_rules::is_within(&item.path, &process_profile),
                LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::PathEntry => {
                    item.registry_key.as_ref().is_none_or(|k| k.hive != Hive::CurrentUser)
                }
                LeftoverKind::ScheduledTask => item.needs_elevation,
                _ => true,
            };

            let mut reviewed_item = item;
            reviewed_item.caution = if verdict.is_none() { reviewed_item.caution } else { None };
            reviewed_item.kept_always = verdict.as_ref().is_some_and(|v| v.absolute);
            reviewed_item.protected_because = verdict.map(|v| v.reason);
            reviewed_item.needs_elevation = needs_elevation;
            reviewed.push(reviewed_item);
        }

        // A folder or key holding something that must be kept cannot go whole: removing it would
        // take the protected item with it. Found by one route and refused by another — a publisher
        // folder whose product subfolder turned out to be another program's — is exactly how that
        // would otherwise slip through. It inherits the child's firmness: a folder holding
        // something Windows needs is kept whatever anyone chooses.
        for parent in reviewed.iter_mut() {
            if parent.only_if_empty
                || parent.kept_always
                || !matches!(parent.kind, LeftoverKind::Folder | LeftoverKind::RegistryKey)
            {
                continue;
            }

            let covered: Vec<&LeftoverItem> = refused.iter().filter(|child| covers(parent, child)).collect();
            let kept = covered.iter().find(|c| c.kept_always).or_else(|| covered.first());
            let Some(kept) = kept else { continue };
            if parent.is_protected() && !kept.kept_always {
                continue;
            }

            parent.protected_because = Some(format!(
                "Contains {}, which must be kept: {}",
                kept.display_path(),
                kept.protected_because.as_deref().unwrap_or_default()
            ));
            parent.kept_always = kept.kept_always;
            parent.caution = None;
        }

        let collapsed = collapse(reviewed);

        // Only-if-empty folders are not sized: whatever is in them is either listed on its own or
        // is not being removed, and counting it would inflate the total.
        let mut sized: Vec<LeftoverItem> = collapsed
            .into_iter()
            .map(|mut item| {
                match item.kind {
                    LeftoverKind::Folder if !item.is_protected() && !item.only_if_empty => {
                        item.size_bytes = folder_size(&item.path, self.cancel);
                    }
                    LeftoverKind::File => item.size_bytes = file_size(&item.path),
                    _ => {}
                }
                item
            })
            .collect();

        sized.sort_by(|a, b| {
            a.category()
                .cmp(&b.category())
                .then(a.is_protected().cmp(&b.is_protected()))
                .then(b.confidence.cmp(&a.confidence))
                .then_with(|| fold(&a.display_path()).cmp(&fold(&b.display_path())))
        });

        if self.windows_items_skipped > 0 {
            self.notes.push(format!(
                "{} item(s) inside Windows' own folders or configuration were left alone, \
                 including shared components the installer recorded.",
                sizes::count(self.windows_items_skipped)
            ));
        }

        if self.shared_dlls_kept > 0 {
            self.notes.push(format!(
                "{} file(s) the installer recorded are still counted as in use by other programs \
                 (SharedDLLs), so Windows kept them on purpose and they were left alone.",
                sizes::count(self.shared_dlls_kept)
            ));
        }

        if self.options.program_still_installed {
            self.notes.push(format!(
                "{} is still installed. Removing these items breaks it rather than uninstalling it \
                 cleanly — only do that if its own uninstaller will not work.",
                self.program_name()
            ));
        }

        Ok(sized)
    }

    /// The policy's view of where an item is. Services and firewall rules were judged when they
    /// were found, by what they run, which the item itself does not record.
    fn judge_where(&self, item: &LeftoverItem) -> Option<SafetyVerdict> {
        match item.kind {
            LeftoverKind::File | LeftoverKind::Folder => self.safety.judge_path(&item.path),
            LeftoverKind::RegistryKey => self.safety.judge_registry_key(item.registry_key.as_ref()?),
            LeftoverKind::RegistryValue => {
                self.safety.judge_registry_value(item.registry_key.as_ref()?, item.value_name.as_deref())
            }
            LeftoverKind::ScheduledTask => self.safety.judge_task(&item.path, &[]),
            LeftoverKind::PathEntry => {
                self.safety.judge_path_entry(item.registry_key.as_ref()?, item.value_name.as_deref(), &item.path)
            }
            _ => None,
        }
    }
}

/// True when a folder contains nothing but files from `files` and subfolders already found to be
/// the same.
fn holds_only(folder: &str, files: &IcSet, ours: &HashMap<String, bool>) -> bool {
    let Ok(entries) = std::fs::read_dir(folder) else { return false };

    for (count, entry) in entries.enumerate() {
        if count + 1 > MAX_FOLDER_ENTRIES {
            return false;
        }
        let Ok(entry) = entry else { return false };

        let path = win::join(folder, &entry.file_name().to_string_lossy());
        let is_ours = if Path::new(&path).is_dir() {
            ours.get(&fold(&path)).copied().unwrap_or(false)
        } else {
            files.contains(&path)
        };

        if !is_ours {
            return false;
        }
    }

    true
}

/// Keys other programs are known to add values to, never offered whole.
fn is_well_known_shared_key(key: &RegistryLocation) -> bool {
    let path = &key.sub_key;
    contains_ic(path, r"\Internet Explorer")
        || contains_ic(path, r"\CurrentVersion\Explorer")
        || contains_ic(path, r"\SharedDLLs")
        || contains_ic(path, r"\Windows\CurrentVersion")
}

/// A PATH entry as it applies to the profile it belongs to. Another account's %USERPROFILE% is
/// their folder, not this process's.
fn expand_for(entry: &str, scope: &ProfileScope) -> Option<String> {
    let mut text = entry.trim().trim_matches('"').to_string();

    if let Some(root) = scope.profile_root.as_deref() {
        text = user_profiles::replace_ic(&text, "%USERPROFILE%", root);
        text = user_profiles::replace_ic(&text, "%LOCALAPPDATA%", &win::join_all(&[root, "AppData", "Local"]));
        text = user_profiles::replace_ic(&text, "%APPDATA%", &win::join_all(&[root, "AppData", "Roaming"]));
    }

    path_rules::normalize(&text)
}

fn trace_reason(key: &RegistryLocation, traced: &str) -> String {
    let k = &key.sub_key;
    if ends_with_ic(k, r"\MuiCache") {
        format!("The name Explorer cached for {traced}, to show in menus.")
    } else if ends_with_ic(k, r"\Store") {
        format!("Windows' compatibility record for {traced}.")
    } else if ends_with_ic(k, r"\Layers") {
        format!("Compatibility settings chosen for {traced}.")
    } else if ends_with_ic(k, r"\Folders") {
        format!("Windows Installer's record of the folder {traced}.")
    } else {
        format!("Windows' record of {traced}.")
    }
}

fn skip_in_deep_search(location: &RegistryLocation) -> bool {
    let path = &location.sub_key;
    ends_with_ic(path, r"\Classes")
        || (ends_with_ic(path, r"\WOW6432Node") && location.depth() <= 3)
        || contains_ic(path, r"\CurrentVersion\Installer")
        || contains_ic(path, r"\CurrentVersion\Uninstall")
        || ends_with_ic(path, r"\Policies")
        || contains_ic(path, r"\Windows\CurrentVersion\Explorer\")
        || contains_ic(path, r"\Windows\CurrentVersion\UFH")
        || contains_ic(path, r"\Windows\CurrentVersion\Search")
        || contains_ic(path, r"\Windows NT\CurrentVersion\AppCompatFlags")
}

/// Drops items already covered by a folder or key being removed whole, as long as that covering
/// item is at least as certain. A certain file inside a merely possible folder stays listed, so
/// selecting the certain things never depends on accepting a guess.
fn collapse(items: Vec<LeftoverItem>) -> Vec<LeftoverItem> {
    let covering: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, i)| {
            !i.is_protected() && !i.only_if_empty && matches!(i.kind, LeftoverKind::Folder | LeftoverKind::RegistryKey)
        })
        .map(|(at, _)| at)
        .collect();

    // A protected item is never folded away: it is the explanation for what is kept.
    let keep: Vec<bool> = items
        .iter()
        .enumerate()
        .map(|(at, item)| {
            item.is_protected()
                || !covering.iter().any(|&p| {
                    let parent = &items[p];
                    p != at && parent.confidence >= item.confidence && covers(parent, item)
                })
        })
        .collect();

    items.into_iter().zip(keep).filter(|(_, keep)| *keep).map(|(item, _)| item).collect()
}

fn covers(parent: &LeftoverItem, item: &LeftoverItem) -> bool {
    if parent.kind == LeftoverKind::Folder && matches!(item.kind, LeftoverKind::File | LeftoverKind::Folder) {
        return path_rules::is_strictly_within(&item.path, &parent.path);
    }

    if parent.kind == LeftoverKind::RegistryKey
        && let (Some(key), Some(parent_key)) = (&item.registry_key, &parent.registry_key)
        && matches!(item.kind, LeftoverKind::RegistryKey | LeftoverKind::RegistryValue)
    {
        return if item.kind == LeftoverKind::RegistryValue {
            key.is_within(parent_key)
        } else {
            key.is_within(parent_key) && key != parent_key
        };
    }

    false
}

// ---- Safe enumeration ------------------------------------------------------

fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// The folders directly in `root`, skipping links and anything unreadable.
fn directories(root: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };

    entries
        .flatten()
        .filter(|entry| entry.metadata().is_ok_and(|m| m.is_dir() && !is_reparse_point(&m)))
        .map(|entry| win::join(root, &entry.file_name().to_string_lossy()))
        .collect()
}

/// Files ending in `extension` in `root` and up to `depth` folders below it, breadth first as .NET
/// enumerates them, skipping links and anything unreadable, and stopping at 5,000.
fn files_matching(root: &str, extension: &str, depth: usize) -> Vec<String> {
    let mut found = Vec::new();
    let mut queue = VecDeque::from([(root.to_string(), 0usize)]);

    while let Some((folder, level)) = queue.pop_front() {
        let Ok(entries) = std::fs::read_dir(&folder) else { continue };

        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else { continue };
            if is_reparse_point(&metadata) {
                continue;
            }

            let name = entry.file_name().to_string_lossy().into_owned();
            let path = win::join(&folder, &name);

            if metadata.is_dir() {
                if level < depth {
                    queue.push_back((path, level + 1));
                }
            } else if ends_with_ic(&name, extension) {
                found.push(path);
                if found.len() >= 5000 {
                    return found;
                }
            }
        }
    }

    found
}

fn subkey_names_of(location: &RegistryLocation) -> Vec<String> {
    location.open().map(|key| reg_value::subkey_names(&key)).unwrap_or_default()
}

/// Validates an "Inno Setup: Icon Group" folder name before matching it inside Start Menu
/// Programs. Rejects empty values, path separators, and generic names so an installer's Icon Group
/// cannot claim standard or unrelated folders.
pub(crate) fn valid_icon_group(value: Option<&str>) -> Option<&str> {
    let trimmed = value?.trim();
    if trimmed.is_empty() || trimmed.contains(['\\', '/']) || program_names::is_generic(Some(trimmed)) {
        return None;
    }
    Some(trimmed)
}

#[derive(Clone, Debug)]
pub(crate) struct TypeLibPlatform {
    pub(crate) name: String,
    pub(crate) path: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct TypeLibLocale {
    pub(crate) name: String,
    pub(crate) platforms: Vec<TypeLibPlatform>,
}

#[derive(Clone, Debug)]
pub(crate) struct TypeLibVersion {
    pub(crate) name: String,
    pub(crate) locales: Vec<TypeLibLocale>,
}

/// Chooses which registry keys under a `TypeLib\{GUID}` tree belong to the program.
/// Offers the entire `TypeLib\{GUID}` key only when every version, locale and platform subkey
/// beneath it points into the program; otherwise narrows removal to the specific version, locale
/// or platform (`win32`/`win64`) subkeys that belong to it.
pub(crate) fn select_type_library_removals(
    library_key: &RegistryLocation,
    versions: &[TypeLibVersion],
    points_into_program: impl Fn(Option<&str>) -> bool,
) -> Vec<RegistryLocation> {
    fn is_platform_key(name: &str) -> bool {
        eq_ic(name, "win32") || eq_ic(name, "win64")
    }

    if versions.is_empty() {
        return Vec::new();
    }

    let mut version_states = Vec::with_capacity(versions.len());
    for version in versions {
        let mut locale_states = Vec::with_capacity(version.locales.len());
        for locale in &version.locales {
            let mut any_ours = false;
            let mut all_ours = !locale.platforms.is_empty();

            for platform in &locale.platforms {
                if is_platform_key(&platform.name) && points_into_program(platform.path.as_deref()) {
                    any_ours = true;
                } else {
                    all_ours = false;
                }
            }

            locale_states.push((locale, all_ours, any_ours));
        }

        let version_any_ours = locale_states.iter().any(|(_, _, any)| *any);
        let version_all_ours = !locale_states.is_empty() && locale_states.iter().all(|(_, all, _)| *all);
        version_states.push((version, version_all_ours, version_any_ours, locale_states));
    }

    if !version_states.iter().any(|(_, _, any, _)| *any) {
        return Vec::new();
    }
    if version_states.iter().all(|(_, all, _, _)| *all) {
        return vec![library_key.clone()];
    }

    let mut removals = Vec::new();
    for (version, version_all_ours, version_any_ours, locale_states) in version_states {
        if !version_any_ours {
            continue;
        }
        let version_key = library_key.child(&version.name);
        if version_all_ours {
            removals.push(version_key);
            continue;
        }

        for (locale, locale_all_ours, locale_any_ours) in locale_states {
            if !locale_any_ours {
                continue;
            }
            let locale_key = version_key.child(&locale.name);
            if locale_all_ours {
                removals.push(locale_key);
                continue;
            }

            for platform in &locale.platforms {
                if is_platform_key(&platform.name) && points_into_program(platform.path.as_deref()) {
                    removals.push(locale_key.child(&platform.name));
                }
            }
        }
    }

    removals
}

fn file_size(path: &str) -> Option<u64> {
    std::fs::metadata(path).ok().filter(|m| m.is_file()).map(|m| m.len())
}

/// A folder's size, without following links and giving up past a sensible limit.
fn folder_size(path: &str, cancel: &Cancel) -> Option<u64> {
    let first = std::fs::read_dir(path).ok()?;

    let mut total = 0u64;
    let mut count = 0usize;
    let watch = Instant::now();
    let mut pending = vec![first];

    while let Some(entries) = pending.pop() {
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else { continue };
            if is_reparse_point(&metadata) {
                continue;
            }

            if metadata.is_dir() {
                if let Ok(inner) = std::fs::read_dir(entry.path()) {
                    pending.push(inner);
                }
                continue;
            }

            total += metadata.len();
            count += 1;
            if count.is_multiple_of(1000) && (watch.elapsed() > Duration::from_secs(3) || cancel.is_cancelled()) {
                return Some(total);
            }
        }
    }

    Some(total)
}

#[cfg(test)]
mod tests;
