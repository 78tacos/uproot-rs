//! The scanner against a pretend machine: temporary folders stand in for Program Files,
//! ProgramData and a profile, and a throwaway key under HKCU stands in for the registry roots.
//! Nothing outside those is read as a candidate or touched.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use winreg::enums::RegType;
use winreg::{RegKey, RegValue};

use super::*;
use crate::firewall::Firewall;
use crate::installed_program::InstalledProgram;
use crate::leftover_item::LeftoverCategory;
use crate::leftover_safety::{ProgramClaim, SafetyRules};
use crate::msi::{FootprintRegistryEntry, MsiFootprint};
use crate::registry_links::tests::TestKey;
use crate::shortcut_file::tests::shortcut;
use crate::uninstaller_analyzer::UninstallerProfile;

/// A firewall held in a list, so tests never touch the real one.
#[derive(Default)]
pub(crate) struct FakeFirewall {
    pub(crate) rules: Mutex<Vec<FirewallRuleInfo>>,
}

impl Firewall for FakeFirewall {
    fn read_all(&self, _cancel: &Cancel) -> Result<Vec<FirewallRuleInfo>, String> {
        Ok(self.rules.lock().unwrap().clone())
    }

    fn remove_all(&self, name: &str) -> Result<bool, String> {
        self.rules.lock().unwrap().retain(|r| r.name != name);
        Ok(true)
    }

    fn add(&self, rule: &FirewallRuleInfo) -> Result<(), String> {
        self.rules.lock().unwrap().push(rule.clone());
        Ok(())
    }
}

pub(crate) struct Fixture {
    pub(crate) root: String,
    pub(crate) key: TestKey,
    pub(crate) firewall: Arc<FakeFirewall>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub(crate) fn touch(parts: &[&str]) {
    let path = win::join_all(parts);
    std::fs::create_dir_all(win::parent(&path).unwrap()).unwrap();
    std::fs::write(&path, "leftover").unwrap();
}

pub(crate) fn key(location: &RegistryLocation) -> RegKey {
    Hive::CurrentUser.predef().create_subkey(&location.sub_key).unwrap().0
}

pub(crate) fn set(location: &RegistryLocation, name: &str, value: &str) {
    key(location).set_value(name, &value.to_string()).unwrap();
}

pub(crate) fn set_expandable(location: &RegistryLocation, name: &str, value: &str) {
    let bytes: Vec<u8> = value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    key(location).set_raw_value(name, &RegValue { vtype: RegType::REG_EXPAND_SZ, bytes: Cow::Owned(bytes) }).unwrap();
}

impl Fixture {
    pub(crate) fn new() -> Fixture {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);

        let temp = std::env::temp_dir().to_string_lossy().into_owned();
        let temp = win::long_path(&temp).unwrap_or(temp);
        let unique = format!("{:x}-{:x}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
        let fixture = Fixture {
            root: win::join_all(&[&temp, "uproot-tests", &unique]),
            key: TestKey::new(),
            firewall: Arc::new(FakeFirewall::default()),
        };
        let _ = std::fs::remove_dir_all(&fixture.root);

        for folder in [fixture.install_folder(), fixture.gadget_folder(), fixture.temp(), fixture.start_menu()] {
            std::fs::create_dir_all(folder).unwrap();
        }

        std::fs::write(fixture.widget_exe(), "stand-in").unwrap();
        std::fs::write(win::join(&fixture.gadget_folder(), "Gadget.exe"), "stand-in").unwrap();

        // What an uninstaller typically leaves.
        touch(&[&fixture.program_data(), "Contoso", "Widget", "settings.ini"]); // Publisher\Product
        touch(&[&fixture.program_data(), "Contoso", "Gadget", "settings.ini"]); // someone else's
        touch(&[&fixture.roaming(), "Contoso Widget", "config.json"]); // product name at the root
        touch(&[&fixture.local(), "Contoso", "Widget Cache", "blob.bin"]); // publisher\product-prefix
        touch(&[&fixture.temp(), "Contoso Widget", "crash.dmp"]); // Expert only
        touch(&[&fixture.roaming(), "Unrelated", "keep.txt"]); // nothing to do with it
        std::fs::write(win::join(&fixture.start_menu(), "Contoso Widget.lnk"), shortcut(&fixture.widget_exe()))
            .unwrap();

        set(&fixture.machine().child(r"Contoso\Widget"), "Version", "1.0");
        set(&fixture.machine().child(r"Contoso\Gadget"), "Version", "2.0");
        set(&fixture.user().child("Contoso Widget"), "LastOpened", "today");
        set(&fixture.run_key(), "ContosoWidgetTray", &format!("\"{}\" --tray", fixture.widget_exe()));
        set(&fixture.run_key(), "SomethingElse", r#""C:\Elsewhere\thing.exe""#);
        set(&fixture.entry(), "DisplayName", "Contoso Widget");

        fixture
    }

    pub(crate) fn program_files(&self) -> String {
        win::join(&self.root, "Program Files")
    }
    pub(crate) fn program_data(&self) -> String {
        win::join(&self.root, "ProgramData")
    }
    pub(crate) fn profile(&self) -> String {
        win::join_all(&[&self.root, "Users", "tester"])
    }
    pub(crate) fn roaming(&self) -> String {
        win::join_all(&[&self.profile(), "AppData", "Roaming"])
    }
    pub(crate) fn local(&self) -> String {
        win::join_all(&[&self.profile(), "AppData", "Local"])
    }
    pub(crate) fn temp(&self) -> String {
        win::join(&self.local(), "Temp")
    }
    pub(crate) fn start_menu(&self) -> String {
        win::join_all(&[&self.roaming(), "Microsoft", "Windows", "Start Menu", "Programs"])
    }
    pub(crate) fn install_folder(&self) -> String {
        win::join_all(&[&self.program_files(), "Contoso", "Widget"])
    }
    pub(crate) fn gadget_folder(&self) -> String {
        win::join_all(&[&self.program_files(), "Contoso", "Gadget"])
    }
    pub(crate) fn widget_exe(&self) -> String {
        win::join(&self.install_folder(), "Widget.exe")
    }

    pub(crate) fn machine(&self) -> RegistryLocation {
        RegistryLocation::current_user(&format!(r"{}\HKLM\SOFTWARE", self.key.0))
    }
    pub(crate) fn user(&self) -> RegistryLocation {
        RegistryLocation::current_user(&format!(r"{}\HKCU\Software", self.key.0))
    }
    pub(crate) fn run_key(&self) -> RegistryLocation {
        self.user().child(r"Microsoft\Windows\CurrentVersion\Run")
    }
    pub(crate) fn entry(&self) -> RegistryLocation {
        RegistryLocation::current_user(&format!(r"{}\Uninstall\ContosoWidget", self.key.0))
    }
    pub(crate) fn environment_key(&self) -> RegistryLocation {
        RegistryLocation::current_user(&format!(r"{}\HKCU\Environment", self.key.0))
    }
    pub(crate) fn mui_cache(&self) -> RegistryLocation {
        self.user().child(r"Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache")
    }
    pub(crate) fn classes(&self) -> RegistryLocation {
        self.user().child("Classes")
    }

    pub(crate) fn context(&self) -> LeftoverScanContext {
        let firewall: Arc<dyn Firewall> = self.firewall.clone();
        LeftoverScanContext {
            machine: ProfileScope {
                data_folders: vec![self.program_files(), self.program_data()],
                software_keys: vec![self.machine()],
                ..Default::default()
            },
            profiles: vec![ProfileScope {
                owner: Some("tester".into()),
                profile_root: Some(self.profile()),
                data_folders: vec![self.roaming(), self.local()],
                start_menu_folders: vec![self.start_menu()],
                temp_folders: vec![self.temp()],
                software_keys: vec![self.user()],
                run_keys: vec![self.run_key()],
                environment_key: Some(self.environment_key()),
                trace_keys: vec![self.mui_cache()],
                ..Default::default()
            }],
            firewall: Some(firewall),
            ..Default::default()
        }
    }

    pub(crate) fn context_with_classes(&self) -> LeftoverScanContext {
        let mut context = self.context();
        context.profiles[0].classes_keys = vec![self.classes()];
        context
    }

    pub(crate) fn rules(&self) -> SafetyRules {
        SafetyRules {
            protected_folders: vec![
                self.program_files(),
                self.program_data(),
                self.profile(),
                self.roaming(),
                self.local(),
                self.temp(),
                self.start_menu(),
            ],
            protected_trees: vec![win::join(&self.root, "Windows")],
            environment_keys: vec![self.environment_key()],
            ..Default::default()
        }
    }

    pub(crate) fn safety(&self) -> LeftoverSafety {
        LeftoverSafety::new(
            self.rules(),
            [ProgramClaim::new(
                "Contoso Gadget",
                vec![self.gadget_folder()],
                vec!["Contoso Gadget".into(), "Gadget".into()],
            )],
        )
    }

    pub(crate) fn program(&self) -> InstalledProgram {
        InstalledProgram {
            key: self.entry(),
            display_name: "Contoso Widget".into(),
            publisher: Some("Contoso Ltd".into()),
            install_location: Some(self.install_folder()),
            scope: ProgramScope::User,
            ..Default::default()
        }
    }

    pub(crate) fn target(&self) -> UninstallTarget {
        let analysis = UninstallerProfile {
            install_location: Some(self.install_folder()),
            ..UninstallerProfile::bare(self.program())
        };
        UninstallTarget::from_analysis(analysis)
    }

    pub(crate) fn scan_with(
        &self,
        context: &LeftoverScanContext,
        safety: &LeftoverSafety,
        target: &UninstallTarget,
        mode: ScanMode,
    ) -> LeftoverScanResult {
        let options = LeftoverScanOptions { mode, ..Default::default() };
        LeftoverScanner::new(context, safety).scan(target, &options, None, &Cancel::none()).unwrap()
    }

    pub(crate) fn scan(&self, mode: ScanMode) -> LeftoverScanResult {
        self.scan_with(&self.context(), &self.safety(), &self.target(), mode)
    }
}

pub(crate) fn find<'r>(result: &'r LeftoverScanResult, path: &str) -> Option<&'r LeftoverItem> {
    result.items.iter().find(|i| eq_ic(&i.display_path(), path))
}

pub(crate) fn value_path(key: &RegistryLocation, value: &str) -> String {
    format!(r"{}\{}", key.display_path(), value)
}

// ---- Scanning ------------------------------------------------------------

#[test]
fn safe_mode_finds_only_what_is_provably_the_programs() {
    let f = Fixture::new();
    let result = f.scan(ScanMode::Safe);
    let certain = Some(LeftoverConfidence::Certain);

    assert_eq!(find(&result, &f.install_folder()).map(|i| i.confidence), certain);
    assert_eq!(find(&result, &f.entry().display_path()).map(|i| i.confidence), certain);
    assert_eq!(find(&result, &win::join(&f.start_menu(), "Contoso Widget.lnk")).map(|i| i.confidence), certain);
    assert_eq!(find(&result, &value_path(&f.run_key(), "ContosoWidgetTray")).map(|i| i.confidence), certain);

    // Publisher\Product is a strong enough pattern for Safe.
    assert!(find(&result, &win::join_all(&[&f.program_data(), "Contoso", "Widget"])).is_some());
    assert!(find(&result, &f.machine().child(r"Contoso\Widget").display_path()).is_some());

    // A bare product-name folder needs Moderate.
    assert!(find(&result, &win::join(&f.roaming(), "Contoso Widget")).is_none());
    assert!(result.items.iter().all(|i| i.mode == ScanMode::Safe));
}

#[test]
fn moderate_mode_adds_name_matches_in_the_usual_places() {
    let f = Fixture::new();
    let result = f.scan(ScanMode::Moderate);

    let roaming = find(&result, &win::join(&f.roaming(), "Contoso Widget")).expect("Roaming folder");
    assert_eq!(roaming.confidence, LeftoverConfidence::Likely);
    assert_eq!(roaming.owner.as_deref(), Some("tester"));

    assert!(find(&result, &win::join_all(&[&f.local(), "Contoso", "Widget Cache"])).is_some());
    assert!(find(&result, &f.user().child("Contoso Widget").display_path()).is_some());

    // Nothing in Temp until Expert.
    assert!(find(&result, &win::join(&f.temp(), "Contoso Widget")).is_none());
}

#[test]
fn expert_mode_adds_temp_and_never_preselects_it() {
    let f = Fixture::new();
    let result = f.scan(ScanMode::Expert);
    let temp = find(&result, &win::join(&f.temp(), "Contoso Widget")).expect("Temp folder");

    assert_eq!(temp.confidence, LeftoverConfidence::Possible);
    assert!(!temp.recommended());
}

#[test]
fn another_programs_files_and_keys_are_never_offered() {
    let f = Fixture::new();
    let result = f.scan(ScanMode::Expert);

    assert!(!result.items.iter().any(|i| !i.is_protected() && contains_ic(&i.path, "Gadget")));
    assert!(!result.items.iter().any(|i| contains_ic(&i.path, "Unrelated")));
    assert!(!result.items.iter().any(|i| i.value_name.as_deref() == Some("SomethingElse")));
}

#[test]
fn the_shared_publisher_folder_is_offered_only_if_it_ends_up_empty() {
    let f = Fixture::new();
    let result = f.scan(ScanMode::Moderate);

    // ProgramData\Contoso also holds Gadget's folder: offered only-if-empty, never whole.
    let publisher = find(&result, &win::join(&f.program_data(), "Contoso")).expect("publisher folder");
    assert!(publisher.only_if_empty);

    // Program Files\Contoso contains Gadget, which is still installed, so it is not even listed.
    let program_files_contoso = win::join(&f.program_files(), "Contoso");
    assert!(!result.items.iter().any(|i| !i.is_protected() && path_rules::same_path(&i.path, &program_files_contoso)));
}

#[test]
fn standard_folders_are_never_offered() {
    let f = Fixture::new();
    let result = f.scan(ScanMode::Expert);

    for standard in [f.program_files(), f.program_data(), f.roaming(), f.local(), f.temp(), f.start_menu(), f.profile()]
    {
        assert!(
            !result.items.iter().any(|i| !i.is_protected() && path_rules::same_path(&i.path, &standard)),
            "{standard} was offered"
        );
    }
}

#[test]
fn a_program_known_only_by_name_is_found_without_an_entry() {
    let f = Fixture::new();
    std::fs::remove_dir_all(f.install_folder()).unwrap();

    let program = InstalledProgram::for_name("Contoso Widget", Some("Contoso Ltd"), None);
    let target = UninstallTarget::from_analysis(UninstallerProfile::bare(program));
    let result = f.scan_with(&f.context(), &f.safety(), &target, ScanMode::Moderate);

    assert!(find(&result, &win::join(&f.roaming(), "Contoso Widget")).is_some());
    assert!(find(&result, &win::join_all(&[&f.program_data(), "Contoso", "Widget"])).is_some());
    assert!(!result.items.iter().any(|i| i.kind == LeftoverKind::RegistryKey && i.path.contains("Uninstall")));
}

#[test]
fn a_short_name_is_trusted_under_its_publisher_but_not_on_its_own() {
    // "Fabrikam Notes" yields "Notes", which is right for Fabrikam\Notes and says nothing about a
    // folder called Notes that some other program keeps in AppData.
    let f = Fixture::new();
    touch(&[&f.roaming(), "Notes", "someone-elses.txt"]);
    touch(&[&f.roaming(), "Fabrikam", "Notes", "settings.json"]);

    let program = InstalledProgram {
        key: f.entry(),
        display_name: "Fabrikam Notes".into(),
        publisher: Some("Fabrikam Inc".into()),
        scope: ProgramScope::User,
        ..Default::default()
    };
    let target = UninstallTarget::from_analysis(UninstallerProfile::bare(program));

    assert!(target.product_names.iter().any(|n| n == "Notes"));
    assert!(!target.primary_names.iter().any(|n| n == "Notes"));

    let (context, safety) = (f.context(), f.safety());
    let moderate = f.scan_with(&context, &safety, &target, ScanMode::Moderate);
    let expert = f.scan_with(&context, &safety, &target, ScanMode::Expert);

    assert!(find(&moderate, &win::join_all(&[&f.roaming(), "Fabrikam", "Notes"])).is_some());
    assert!(find(&moderate, &win::join(&f.roaming(), "Notes")).is_none());

    let loose = find(&expert, &win::join(&f.roaming(), "Notes")).expect("the loose match");
    assert_eq!(loose.confidence, LeftoverConfidence::Possible);
    assert!(!loose.recommended());
}

#[test]
fn a_verb_added_to_someone_elses_file_type_goes_without_the_file_type() {
    let f = Fixture::new();
    let widget = format!("\"{}\" \"%1\"", f.widget_exe());
    let classes = f.classes();

    // An image type every viewer shares, with one extra verb the program added.
    set(&classes.child(r"jpegfile\shell\open\command"), "", r#"C:\Windows\System32\mspaint.exe "%1""#);
    set(&classes.child(r"jpegfile\shell\ContosoEdit\command"), "", &widget);

    // The program's own file type: everything in it points at the program.
    set(&classes.child(r"ContosoWidget.Document\shell\open\command"), "", &widget);

    let result = f.scan_with(&f.context_with_classes(), &f.safety(), &f.target(), ScanMode::Moderate);

    assert!(find(&result, &classes.child("jpegfile").display_path()).is_none());
    assert!(find(&result, &classes.child(r"jpegfile\shell\ContosoEdit").display_path()).is_some());
    assert!(find(&result, &classes.child("ContosoWidget.Document").display_path()).is_some());
}

#[test]
fn a_recorded_key_under_someone_elses_progid_is_not_widened_to_it() {
    let f = Fixture::new();
    let classes = f.classes();
    set(&classes.child(r"jpegfile\shell\open\command"), "", r#"C:\Windows\System32\mspaint.exe "%1""#);
    set(&classes.child(r"jpegfile\shell\ContosoEdit"), "MUIVerb", "Edit with Widget");
    set(&classes.child(r"jpegfile\shell\ContosoEdit\command"), "", "widget.exe");

    // Outside Classes: a key named only like the program ("Widget Tools") is not promoted to.
    set(&f.machine().child(r"Contoso\Widget Tools\Settings"), "Level", "1");

    let entry = |key: RegistryLocation, value: Option<&str>| FootprintRegistryEntry {
        key,
        value_name: value.map(str::to_string),
        shared: false,
    };
    let footprint = MsiFootprint {
        product_code: "{11111111-2222-3333-4444-555555555555}".into(),
        registry: vec![
            entry(classes.child(r"jpegfile\shell\ContosoEdit"), Some("MUIVerb")),
            entry(classes.child(r"jpegfile\shell\ContosoEdit\command"), None),
            entry(f.machine().child(r"Contoso\Widget Tools\Settings"), Some("Level")),
        ],
        ..Default::default()
    };

    let analysis = UninstallerProfile {
        install_location: Some(f.install_folder()),
        msi: Some(footprint),
        ..UninstallerProfile::bare(f.program())
    };
    let target = UninstallTarget::from_analysis(analysis);
    let result = f.scan_with(&f.context(), &f.safety(), &target, ScanMode::Safe);

    assert!(find(&result, &classes.child("jpegfile").display_path()).is_none());
    assert!(find(&result, &classes.child(r"jpegfile\shell\ContosoEdit").display_path()).is_some());
    assert!(find(&result, &f.machine().child(r"Contoso\Widget Tools").display_path()).is_none());
    assert!(find(&result, &value_path(&f.machine().child(r"Contoso\Widget Tools\Settings"), "Level")).is_some());
}

#[test]
fn a_folder_refused_as_another_programs_stays_listed_and_its_parent_is_never_offered_whole() {
    let f = Fixture::new();
    touch(&[&f.program_data(), "Contoso", "Widget Pro", "data.bin"]);

    let rules = SafetyRules {
        protected_folders: vec![
            f.program_files(),
            f.program_data(),
            f.profile(),
            f.roaming(),
            f.local(),
            f.temp(),
            f.start_menu(),
        ],
        ..Default::default()
    };
    let safety = LeftoverSafety::new(
        rules,
        [ProgramClaim::new("Contoso Widget Pro", vec![], vec!["Contoso Widget Pro".into(), "Widget Pro".into()])],
    );

    let result = f.scan_with(&f.context(), &safety, &f.target(), ScanMode::Expert);

    let pro = find(&result, &win::join_all(&[&f.program_data(), "Contoso", "Widget Pro"])).expect("Widget Pro");
    assert!(pro.is_protected());

    let publisher = find(&result, &win::join(&f.program_data(), "Contoso"));
    assert!(publisher.is_none_or(|p| p.only_if_empty || p.is_protected()));
}

#[test]
fn sizes_are_not_counted_twice() {
    let item = |kind, path: &str, size| {
        let mut item = LeftoverItem::new(kind, path, LeftoverConfidence::Likely, "");
        item.size_bytes = Some(size);
        item
    };
    let folder = item(LeftoverKind::Folder, r"C:\A", 100);
    let inside = item(LeftoverKind::File, r"C:\A\b.txt", 40);
    let elsewhere = item(LeftoverKind::File, r"C:\C\d.txt", 5);

    assert_eq!(crate::leftover_item::total_bytes([&folder, &inside, &elsewhere]), 105);
}

// ---- PATH, firewall and Windows' records ------------------------------------

#[test]
fn a_path_entry_into_the_program_is_found() {
    let f = Fixture::new();
    let bin = win::join(&f.install_folder(), "bin");
    set_expandable(&f.environment_key(), "Path", &format!(r"C:\Keep\One;{bin};%SystemRoot%\Keep"));

    let result = f.scan(ScanMode::Safe);
    let entries: Vec<_> = result.items.iter().filter(|i| i.kind == LeftoverKind::PathEntry).collect();
    assert_eq!(entries.len(), 1);
    let entry = entries[0];

    assert_eq!(entry.path, bin);
    assert_eq!(entry.confidence, LeftoverConfidence::Certain);
    assert_eq!(entry.category(), LeftoverCategory::Environment);
    assert!(entry.recommended());
}

#[test]
fn firewall_rules_are_offered_by_name_only_when_every_rule_of_that_name_is_the_programs() {
    let f = Fixture::new();
    let rule = |name: &str, app: &str, protocol: i32, grouping: Option<&str>| FirewallRuleInfo {
        name: name.into(),
        application_name: Some(app.into()),
        protocol,
        grouping: grouping.map(str::to_string),
        ..Default::default()
    };
    let gadget = win::join(&f.gadget_folder(), "Gadget.exe");
    f.firewall.rules.lock().unwrap().extend([
        rule("Contoso Widget", &f.widget_exe(), 6, None),
        rule("Contoso Widget", &f.widget_exe(), 17, None),
        rule("Contoso Gadget", &gadget, 256, None),
        rule("Shared name", &f.widget_exe(), 256, None),
        rule("Shared name", r"C:\Elsewhere\other.exe", 256, None),
        rule("Widget via Windows", &f.widget_exe(), 256, Some("@FirewallAPI.dll,-28502")),
    ]);

    let result = f.scan(ScanMode::Safe);

    let rules: Vec<_> =
        result.items.iter().filter(|i| i.kind == LeftoverKind::FirewallRule && i.path == "Contoso Widget").collect();
    assert_eq!(rules.len(), 1);
    assert!(rules[0].recommended());
    assert!(!result.items.iter().any(|i| i.path == "Contoso Gadget" || i.path == "Shared name"));

    // A rule in one of Windows' groups is shown, and kept whatever anyone chooses.
    let windows: Vec<_> = result.items.iter().filter(|i| i.path == "Widget via Windows").collect();
    assert_eq!(windows.len(), 1);
    assert!(windows[0].kept_always);
}

#[test]
fn what_windows_recorded_about_the_program_is_found_in_moderate_mode() {
    let f = Fixture::new();
    let mui_cache = f.mui_cache();
    set(&mui_cache, &format!("{}.FriendlyAppName", f.widget_exe()), "Widget");
    set(&mui_cache, r"C:\Elsewhere\other.exe.FriendlyAppName", "Other");

    let in_mui_cache = |i: &&LeftoverItem| i.registry_key.as_ref() == Some(&mui_cache);
    assert!(!f.scan(ScanMode::Safe).items.iter().any(|i| in_mui_cache(&i)));

    let moderate = f.scan(ScanMode::Moderate);
    let traces: Vec<_> = moderate.items.iter().filter(in_mui_cache).collect();
    assert_eq!(traces.len(), 1);
    let trace = traces[0];

    assert_eq!(trace.value_name.as_deref(), Some(format!("{}.FriendlyAppName", f.widget_exe()).as_str()));
    assert_eq!(trace.category(), LeftoverCategory::WindowsRecords);
    assert!(trace.recommended());
}

// ---- A program known only by its folder ---------------------------------------------

#[test]
fn a_program_known_by_its_folder_has_that_folder_and_what_points_into_it_found() {
    // The analyzer would set this from the folder given; it declines folders under Temp, as these
    // test folders are, since uninstallers run from there.
    let f = Fixture::new();
    let program = InstalledProgram::for_name("Contoso Widget", Some("Contoso Ltd"), Some(&f.install_folder()));
    let analysis =
        UninstallerProfile { install_location: program.install_location.clone(), ..UninstallerProfile::bare(program) };

    let result = f.scan_with(&f.context(), &f.safety(), &UninstallTarget::from_analysis(analysis), ScanMode::Safe);

    assert_eq!(find(&result, &f.install_folder()).map(|i| i.confidence), Some(LeftoverConfidence::Certain));
    assert_eq!(
        find(&result, &value_path(&f.run_key(), "ContosoWidgetTray")).map(|i| i.confidence),
        Some(LeftoverConfidence::Certain)
    );
}

#[test]
fn a_shell_extension_shared_with_another_copy_of_the_program_stays() {
    // The 32-bit build's class points into this folder; the 64-bit build registered the same CLSID
    // elsewhere, and the context-menu handler serves both.
    let f = Fixture::new();
    const CLSID: &str = "{23170F69-40C1-278A-1000-000100020000}";
    let classes = f.classes();
    let machine_classes = f.machine().child("Classes");

    set(&classes.child(&format!(r"CLSID\{CLSID}\InprocServer32")), "", &win::join(&f.install_folder(), "7-zip32.dll"));
    set(&machine_classes.child(&format!(r"CLSID\{CLSID}\InprocServer32")), "", r"C:\Program Files\7-Zip\7-zip.dll");
    set(&classes.child(r"*\shellex\ContextMenuHandlers\7-Zip"), "", CLSID);

    let mut context = f.context_with_classes();
    context.machine.classes_keys = vec![machine_classes.clone()];
    let handler = classes.child(r"*\shellex\ContextMenuHandlers\7-Zip").display_path();

    let result = f.scan_with(&context, &f.safety(), &f.target(), ScanMode::Moderate);
    assert!(find(&result, &classes.child(&format!(r"CLSID\{CLSID}")).display_path()).is_some());
    assert!(find(&result, &handler).is_none());

    // With the other registration gone, the handler is this program's alone.
    Hive::CurrentUser.predef().delete_subkey_all(&machine_classes.child(&format!(r"CLSID\{CLSID}")).sub_key).unwrap();
    let result = f.scan_with(&context, &f.safety(), &f.target(), ScanMode::Moderate);
    assert!(find(&result, &handler).is_some());
}

#[test]
fn a_protected_folder_named_as_the_install_folder_makes_nothing_the_programs() {
    // Named at the whole profile: everything in it would otherwise "point into the program".
    let f = Fixture::new();
    set(&f.run_key(), "SomeoneElsesTray", &format!("\"{}\"", win::join_all(&[&f.roaming(), "Unrelated", "tray.exe"])));

    let program = InstalledProgram::for_name("Zqxv Tool", None, Some(&f.profile()));
    let analysis =
        UninstallerProfile { install_location: program.install_location.clone(), ..UninstallerProfile::bare(program) };

    let result = f.scan_with(&f.context(), &f.safety(), &UninstallTarget::from_analysis(analysis), ScanMode::Moderate);

    assert!(find(&result, &value_path(&f.run_key(), "SomeoneElsesTray")).is_none());
    assert!(find(&result, &value_path(&f.run_key(), "ContosoWidgetTray")).is_none());

    // The folder itself is shown, and kept whatever anyone chooses.
    assert!(find(&result, &f.profile()).is_none_or(|folder| folder.kept_always));
    assert!(!result.items.iter().any(|i| i.recommended()));
}

#[test]
fn cancelling_stops_the_scan() {
    let f = Fixture::new();
    let cancel = Cancel::new();
    cancel.cancel();
    let options = LeftoverScanOptions { mode: ScanMode::Moderate, ..Default::default() };
    let (context, safety) = (f.context(), f.safety());
    assert!(LeftoverScanner::new(&context, &safety).scan(&f.target(), &options, None, &cancel).is_err());
}

#[test]
fn progress_names_each_stage() {
    let f = Fixture::new();
    let stages = Mutex::new(Vec::new());
    let report = |stage: &str| stages.lock().unwrap().push(stage.to_string());
    let options = LeftoverScanOptions { mode: ScanMode::Safe, ..Default::default() };
    let (context, safety) = (f.context(), f.safety());
    let result =
        LeftoverScanner::new(&context, &safety).scan(&f.target(), &options, Some(&report), &Cancel::none()).unwrap();

    let stages = stages.into_inner().unwrap();
    assert_eq!(stages.first().map(String::as_str), Some("Checking the Apps & Features entry"));
    assert_eq!(stages.last().map(String::as_str), Some("Reviewing what was found"));
    assert_eq!(result.timings.len(), stages.len());
}

#[test]
fn guids_are_recognised_as_registrations() {
    assert!(is_braced_guid("{23170F69-40C1-278A-1000-000100020000}"));
    assert!(!is_braced_guid("{23170F69-40C1-278A-1000-00010002000}"));
    assert!(!is_braced_guid("23170F69-40C1-278A-1000-000100020000xx"));
    assert!(!is_braced_guid("{23170F69x40C1-278A-1000-000100020000}"));
}

#[test]
fn valid_icon_group_rejects_empty_separators_and_generic_names() {
    assert_eq!(valid_icon_group(None), None);
    assert_eq!(valid_icon_group(Some("   ")), None);
    assert_eq!(valid_icon_group(Some(r"Foo\Bar")), None);
    assert_eq!(valid_icon_group(Some("Foo/Bar")), None);
    assert_eq!(valid_icon_group(Some("Tools")), None);
    assert_eq!(valid_icon_group(Some("  Contoso Widget  ")), Some("Contoso Widget"));
}

#[test]
fn select_type_library_removals_narrows_shared_typelibs() {
    let lib = RegistryLocation::machine(r"SOFTWARE\Classes\TypeLib\{11111111-1111-1111-1111-111111111111}");
    let versions = vec![
        TypeLibVersion {
            name: "1.0".into(),
            locales: vec![TypeLibLocale {
                name: "0".into(),
                platforms: vec![
                    TypeLibPlatform { name: "win32".into(), path: Some(r"C:\Ours\a.tlb".into()) },
                    TypeLibPlatform { name: "win64".into(), path: Some(r"C:\Other\b.tlb".into()) },
                ],
            }],
        },
        TypeLibVersion {
            name: "2.0".into(),
            locales: vec![TypeLibLocale {
                name: "0".into(),
                platforms: vec![TypeLibPlatform { name: "win64".into(), path: Some(r"C:\Ours\v2.tlb".into()) }],
            }],
        },
    ];

    let removals =
        select_type_library_removals(&lib, &versions, |p| p.is_some_and(|s| crate::text::starts_with_ic(s, r"C:\Ours\")));
    assert_eq!(removals, vec![lib.child(r"1.0\0\win32"), lib.child("2.0")]);
}

#[test]
fn desktop_folder_named_after_program_is_not_offered_as_start_menu_folder() {
    let fixture = Fixture::new();
    let desktop = win::join(&fixture.profile(), "Desktop");
    let desktop_folder = win::join(&desktop, "Contoso Widget");
    std::fs::create_dir_all(&desktop_folder).unwrap();

    let mut context = fixture.context();
    context.profiles[0].shortcut_folders.push(desktop);

    let result = fixture.scan_with(&context, &fixture.safety(), &fixture.target(), ScanMode::Expert);
    assert!(result.items.iter().all(|i| !eq_ic(&i.path, &desktop_folder)));
}

#[test]
fn inno_log_respects_shared_dlls_and_downgrades_unparsed_records() {
    let fixture = Fixture::new();
    let shared_file = win::join(&fixture.roaming(), "shared.dll");
    let own_file = win::join(&fixture.roaming(), "own.dll");
    std::fs::create_dir_all(fixture.roaming()).unwrap();
    std::fs::write(&shared_file, b"shared").unwrap();
    std::fs::write(&own_file, b"own").unwrap();

    let mut context = fixture.context();
    context.shared_dll_counts =
        Some(crate::shared_dlls::SharedDllCounts::from_pairs([(shared_file.clone(), 1)]));

    let mut analysis = UninstallerProfile::bare(fixture.program());
    analysis.install_location = Some(fixture.install_folder());
    analysis.inno = Some(crate::inno_setup_log::InnoSetupLog {
        parsed_records: false,
        files: vec![shared_file.clone(), own_file.clone()],
        ..Default::default()
    });
    let target = UninstallTarget::from_analysis(analysis);

    let result = fixture.scan_with(&context, &fixture.safety(), &target, ScanMode::Moderate);

    assert!(result.items.iter().all(|i| !eq_ic(&i.path, &shared_file)));
    let own = result.items.iter().find(|i| eq_ic(&i.path, &own_file)).expect("own file should be offered");
    assert_eq!(own.confidence, LeftoverConfidence::Possible);
    assert_eq!(own.mode, ScanMode::Moderate);
}
