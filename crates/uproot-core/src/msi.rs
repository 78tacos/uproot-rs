//! Windows Installer: what msi.dll knows about a product, and what its cached package says it
//! installed (MsiInterop and MsiFootprint).
//!
//! The first half is the slice of msi.dll the uninstaller needs: product state, component paths
//! and clients, and read-only queries against a package's cached database. Everything there
//! reads. Nothing opens a database for writing or asks Windows Installer to act, so it is safe to
//! call on any product, installed or not, from an unelevated process.
//!
//! The second half, [`MsiFootprint`], uses it to list what a package recorded installing.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::path::Path;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    MSIDBOPEN_READONLY, MSIHANDLE, MsiCloseHandle, MsiDatabaseOpenViewW, MsiEnumClientsW, MsiEnumPatchesW,
    MsiEnumRelatedProductsW, MsiGetComponentPathW, MsiGetProductInfoW, MsiOpenDatabaseW, MsiQueryProductStateW,
    MsiRecordGetInteger, MsiRecordGetStringW, MsiViewExecute, MsiViewFetch,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::cancel::{Cancel, Cancelled};
use crate::path_rules;
use crate::registry_location::{Hive, RegistryLocation};
use crate::shared_dlls;
use crate::text::{eq_ic, fold};
use crate::win;

// ---- msi.dll -----------------------------------------------------------------

pub const INSTALL_STATE_LOCAL: i32 = 3;
pub const INSTALL_STATE_SOURCE: i32 = 4;
pub const INSTALL_STATE_DEFAULT: i32 = 5;
pub const INSTALL_STATE_ADVERTISED: i32 = 1;
pub const INSTALL_STATE_MORE_DATA: i32 = -3;

const ERROR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;
const MSI_NULL_INTEGER: i32 = i32::MIN;

/// INSTALLSTATE for a product: 5 (default) when installed, -1 when unknown to Windows.
pub fn query_product_state(product_code: &str) -> i32 {
    let product = win::wide(product_code);
    unsafe { MsiQueryProductStateW(PCWSTR(product.as_ptr())) }.0
}

pub fn is_product_installed(product_code: &str) -> bool {
    query_product_state(product_code) == INSTALL_STATE_DEFAULT
}

/// A product property ("LocalPackage", "InstallLocation", "AssignmentType"…). None when the
/// product or property is unknown, or the value is blank.
pub fn product_info(product_code: &str, property: &str) -> Option<String> {
    let product = win::wide(product_code);
    let property = win::wide(property);

    let mut length: u32 = 0;
    let result =
        unsafe { MsiGetProductInfoW(PCWSTR(product.as_ptr()), PCWSTR(property.as_ptr()), None, Some(&raw mut length)) };
    if result != ERROR_SUCCESS && result != ERROR_MORE_DATA {
        return None;
    }

    length = length.saturating_add(1);
    let mut buffer = vec![0u16; length as usize];
    let result = unsafe {
        MsiGetProductInfoW(
            PCWSTR(product.as_ptr()),
            PCWSTR(property.as_ptr()),
            Some(PWSTR(buffer.as_mut_ptr())),
            Some(&raw mut length),
        )
    };
    if result == ERROR_SUCCESS { null_if_blank(win::from_wide(&buffer)) } else { None }
}

/// Where a component's key path is installed for a product, and in what state (an INSTALLSTATE).
/// A registry key path comes back encoded as "02:\SOFTWARE\...", which [`msi_registry_path`]
/// decodes.
pub fn component_path(product_code: &str, component_id: &str) -> (i32, Option<String>) {
    let product = win::wide(product_code);
    let component = win::wide(component_id);

    let mut length: u32 = 512;
    let mut buffer = vec![0u16; length as usize];
    let mut state = unsafe {
        MsiGetComponentPathW(
            PCWSTR(product.as_ptr()),
            PCWSTR(component.as_ptr()),
            Some(PWSTR(buffer.as_mut_ptr())),
            Some(&raw mut length),
        )
    }
    .0;

    if state == INSTALL_STATE_MORE_DATA {
        length = length.saturating_add(1);
        buffer = vec![0u16; length as usize];
        state = unsafe {
            MsiGetComponentPathW(
                PCWSTR(product.as_ptr()),
                PCWSTR(component.as_ptr()),
                Some(PWSTR(buffer.as_mut_ptr())),
                Some(&raw mut length),
            )
        }
        .0;
    }

    (state, null_if_blank(win::from_wide(&buffer)))
}

/// Every product that has this component installed, up to 64.
pub fn enum_clients(component_id: &str) -> Vec<String> {
    let component = win::wide(component_id);
    let mut clients = Vec::new();

    for i in 0..64 {
        let mut buffer = [0u16; 39];
        if unsafe { MsiEnumClientsW(PCWSTR(component.as_ptr()), i, PWSTR(buffer.as_mut_ptr())) } != ERROR_SUCCESS {
            break;
        }
        clients.push(win::from_wide(&buffer));
    }

    clients
}

/// The patches applied to a product, counted up to 256.
pub fn count_patches(product_code: &str) -> usize {
    let product = win::wide(product_code);
    let mut count = 0;

    for i in 0..256 {
        let mut patch = [0u16; 39];
        let mut transforms_length: u32 = 1024;
        let mut transforms = vec![0u16; transforms_length as usize];

        let result = unsafe {
            MsiEnumPatchesW(
                PCWSTR(product.as_ptr()),
                i,
                PWSTR(patch.as_mut_ptr()),
                PWSTR(transforms.as_mut_ptr()),
                &raw mut transforms_length,
            )
        };
        if result != ERROR_SUCCESS {
            break;
        }
        count += 1;
    }

    count
}

/// The installed products sharing an upgrade code, up to 64.
pub fn enum_related_products(upgrade_code: &str) -> Vec<String> {
    let upgrade = win::wide(upgrade_code);
    let mut products = Vec::new();

    for i in 0..64 {
        let mut buffer = [0u16; 39];
        if unsafe { MsiEnumRelatedProductsW(PCWSTR(upgrade.as_ptr()), None, i, PWSTR(buffer.as_mut_ptr())) }
            != ERROR_SUCCESS
        {
            break;
        }
        products.push(win::from_wide(&buffer));
    }

    products
}

fn null_if_blank(value: String) -> Option<String> {
    if value.trim().is_empty() { None } else { Some(value) }
}

/// An msi.dll handle, closed when dropped.
struct Handle(MSIHANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0.0 != 0 {
            unsafe { MsiCloseHandle(self.0) };
        }
    }
}

// ---- Database ------------------------------------------------------------------

/// A package database opened read-only, closed when dropped.
pub struct Database {
    handle: Handle,
    /// Used from one thread at a time; it can move between threads but not be shared.
    _not_sync: PhantomData<Cell<()>>,
}

impl Database {
    /// Opens read-only (MSIDBOPEN_READONLY). None when the file cannot be opened.
    pub fn open(path: &str) -> Option<Database> {
        let path = win::wide(path);
        let mut raw = MSIHANDLE(0);
        let result = unsafe { MsiOpenDatabaseW(PCWSTR(path.as_ptr()), MSIDBOPEN_READONLY, &raw mut raw) };
        let handle = Handle(raw);
        (result == ERROR_SUCCESS).then_some(Database { handle, _not_sync: PhantomData })
    }

    /// Runs a query and returns each row as `columns` fields. Integer columns come back as their
    /// decimal text, and a null field as empty text; a query against a table the package does not
    /// have returns nothing.
    pub fn query(&self, sql: &str, columns: u32) -> Vec<Vec<Option<String>>> {
        let mut rows = Vec::new();
        let sql = win::wide(sql);

        let mut raw = MSIHANDLE(0);
        let result = unsafe { MsiDatabaseOpenViewW(self.handle.0, PCWSTR(sql.as_ptr()), &raw mut raw) };
        let view = Handle(raw);
        if result != ERROR_SUCCESS {
            return rows;
        }

        if unsafe { MsiViewExecute(view.0, MSIHANDLE(0)) } != ERROR_SUCCESS {
            return rows;
        }

        loop {
            let mut raw = MSIHANDLE(0);
            let result = unsafe { MsiViewFetch(view.0, &raw mut raw) };
            let record = Handle(raw);
            if result != ERROR_SUCCESS {
                break;
            }
            rows.push((1..=columns).map(|field| read_string(&record, field)).collect());
        }

        rows
    }

    pub fn has_table(&self, table: &str) -> bool {
        !self.query(&format!("SELECT `Name` FROM `_Tables` WHERE `Name`='{table}'"), 1).is_empty()
    }
}

fn read_string(record: &Handle, field: u32) -> Option<String> {
    let mut probe = [0u16; 2];
    let mut length: u32 = 0;
    let result =
        unsafe { MsiRecordGetStringW(record.0, field, Some(PWSTR(probe.as_mut_ptr())), Some(&raw mut length)) };

    if result == ERROR_MORE_DATA || length > 0 {
        length = length.saturating_add(1);
        let mut buffer = vec![0u16; length as usize];
        let result =
            unsafe { MsiRecordGetStringW(record.0, field, Some(PWSTR(buffer.as_mut_ptr())), Some(&raw mut length)) };
        return (result == ERROR_SUCCESS).then(|| win::from_wide(&buffer));
    }

    if result == ERROR_SUCCESS {
        return Some(String::new());
    }

    let number = unsafe { MsiRecordGetInteger(record.0, field) };
    (number != MSI_NULL_INTEGER).then(|| number.to_string())
}

// ---- Registry key paths ----------------------------------------------------------

/// A component key path that names a registry key, decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsiRegistryPath {
    pub hive: Hive,
    pub is_64bit: bool,
    pub sub_key: String,
}

/// Decodes a component key path that names a registry key: "02:\SOFTWARE\X" is HKLM, and adding
/// 20 to the root ("22:") marks the 64-bit view. None for anything else.
pub fn msi_registry_path(key_path: Option<&str>) -> Option<MsiRegistryPath> {
    let key_path = key_path?;
    let b = key_path.as_bytes();
    if b.len() < 4 || b[2] != b':' || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }

    let code = (b[0] - b'0') * 10 + (b[1] - b'0');
    let is_64bit = code >= 20;

    let hive = match code % 20 {
        0 => Hive::ClassesRoot,
        1 => Hive::CurrentUser,
        2 => Hive::LocalMachine,
        3 => Hive::Users,
        _ => return None,
    };

    Some(MsiRegistryPath { hive, is_64bit, sub_key: key_path[3..].trim_matches('\\').to_string() })
}

// ---- Footprint -------------------------------------------------------------------

/// A registry value or key a package recorded writing. No value name means the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FootprintRegistryEntry {
    pub key: RegistryLocation,
    pub value_name: Option<String>,
    pub shared: bool,
}

/// A file or folder a package recorded installing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FootprintPath {
    pub path: String,
    pub shared: bool,
}

/// What a Windows Installer package says it installed on this machine, read from its cached
/// database before it is uninstalled.
///
/// This is the strongest evidence available: every item here was put in place by this product,
/// and Windows Installer knows it. After the uninstaller runs, anything in this list still on
/// disk is a leftover beyond reasonable doubt — except the items marked shared, which Windows
/// Installer deliberately left because another product uses them too, or because the package
/// declared them permanent. Acrobat's package includes the Visual C++ runtime in System32;
/// deleting that because Acrobat "left it behind" would break half the machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MsiFootprint {
    pub product_code: String,
    pub product_name: Option<String>,
    pub manufacturer: Option<String>,
    pub upgrade_code: Option<String>,
    pub local_package: Option<String>,
    pub install_location: Option<String>,
    pub per_machine: bool,

    pub component_count: usize,
    pub installed_component_count: usize,
    pub shared_component_count: usize,
    pub custom_action_count: usize,
    pub patch_count: usize,

    pub files: Vec<FootprintPath>,
    pub folders: Vec<FootprintPath>,
    pub registry: Vec<FootprintRegistryEntry>,
    pub services: Vec<String>,
    pub shortcuts: Vec<String>,

    /// Other installed products sharing the upgrade code: language packs, older versions.
    pub related_products: Vec<String>,

    /// Shared items that sit under the Windows folder, for the analysis to point out.
    pub shared_system_file_count: usize,
}

const ATTRIBUTE_PERMANENT: i32 = 0x10;
const ATTRIBUTE_64BIT: i32 = 0x100;

static FORMATTED_PROPERTY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([^\[\]]+)\]").unwrap());

/// One row of the Component table, with what Windows Installer says about it on this machine.
struct ComponentInfo {
    component_id: Option<String>,
    directory: Option<String>,
    attributes: i32,
    installed: bool,
    shared: bool,
    key_path: Option<String>,
}

impl MsiFootprint {
    /// Reads the footprint of an installed product. None when the product or its cached package
    /// cannot be found — a broken registration, or a package cache someone cleaned.
    pub fn read(product_code: &str, cancel: &Cancel) -> Result<Option<MsiFootprint>, Cancelled> {
        let Some(local_package) = product_info(product_code, "LocalPackage") else { return Ok(None) };
        if !Path::new(&local_package).is_file() {
            return Ok(None);
        }

        let Some(db) = Database::open(&local_package) else { return Ok(None) };

        // The first row for each property wins; a null value reads as empty.
        let mut properties: HashMap<String, String> = HashMap::new();
        for row in db.query("SELECT `Property`, `Value` FROM `Property`", 2) {
            let [Some(name), value] = fields::<2>(row) else { continue };
            properties.entry(name).or_insert_with(|| value.unwrap_or_default());
        }

        properties.insert("ProductCode".to_string(), product_code.to_string());

        let per_machine = product_info(product_code, "AssignmentType").as_deref() == Some("1");

        // ---- Components: which are installed here, where, and whether anyone else uses them.
        let mut components: Ordered<ComponentInfo> = Ordered::new();
        let shared_dlls = shared_dlls::read();
        let mut shared_count = 0;

        for row in db.query("SELECT `Component`, `ComponentId`, `Directory_`, `Attributes` FROM `Component`", 4) {
            cancel.check()?;
            let [name, component_id, directory, attributes] = fields::<4>(row);
            let Some(name) = name else { continue };

            let attributes = parse_int(attributes.as_deref()).unwrap_or(0);
            let mut info =
                ComponentInfo { component_id, directory, attributes, installed: false, shared: false, key_path: None };

            if let Some(id) = info.component_id.as_deref().filter(|id| !id.is_empty()) {
                let (state, path) = component_path(product_code, id);
                info.installed = state == INSTALL_STATE_LOCAL;

                if info.installed {
                    let other_clients = enum_clients(id).iter().filter(|c| !eq_ic(c, product_code)).count();

                    // Shared if permanent, installed by another MSI product too, or counted in
                    // SharedDLLs by more than this product's own single reference.
                    info.shared = (attributes & ATTRIBUTE_PERMANENT) != 0
                        || other_clients > 0
                        || path.as_deref().is_some_and(|p| {
                            msi_registry_path(Some(p)).is_none() && shared_dlls.is_in_use_by_others(p, 1)
                        });
                    if info.shared {
                        shared_count += 1;
                    }
                }

                info.key_path = path;
            }

            components.insert(name, info);
        }

        let directories = resolve_directories(&db, &components, per_machine);

        // ---- Files.
        let mut files = Vec::new();
        for row in db.query("SELECT `Component_`, `FileName` FROM `File`", 2) {
            let [component, file_name] = fields::<2>(row);
            let Some(component) = component.and_then(|c| components.get(&c)).filter(|c| c.installed) else {
                continue;
            };
            let Some(folder) = component.directory.as_ref().and_then(|d| directories.get(d)) else { continue };

            files.push(FootprintPath {
                path: combine(folder, long_name(file_name.as_deref())),
                shared: component.shared,
            });
        }

        // ---- Folders: every directory an installed component lives in or creates.
        let mut folder_set: Ordered<(String, bool)> = Ordered::new();

        let mut add_folder = |directory_key: Option<&str>, shared: bool| {
            let Some(path) = directory_key.and_then(|k| directories.get(k)) else { return };
            match folder_set.get_mut(&fold(path)) {
                Some(existing) => existing.1 = existing.1 || shared,
                None => folder_set.insert(fold(path), (path.clone(), shared)),
            }
        };

        for component in components.values().filter(|c| c.installed) {
            add_folder(component.directory.as_deref(), component.shared);
        }

        for row in db.query("SELECT `Directory_`, `Component_` FROM `CreateFolder`", 2) {
            let [directory, component] = fields::<2>(row);
            if let Some(component) = component.and_then(|c| components.get(&c)).filter(|c| c.installed) {
                add_folder(directory.as_deref(), component.shared);
            }
        }

        // ---- Registry.
        let mut registry = Vec::new();
        for row in db.query("SELECT `Root`, `Key`, `Name`, `Component_` FROM `Registry`", 4) {
            let [root, key, name, component] = fields::<4>(row);
            let Some(component) = component.and_then(|c| components.get(&c)).filter(|c| c.installed) else {
                continue;
            };
            let Some(root) = parse_int(root.as_deref()) else { continue };
            let Some(key) = format(key.as_deref(), &properties) else { continue };
            let Some(mut location) = registry_root(root, &key, per_machine) else { continue };

            if (component.attributes & ATTRIBUTE_64BIT) == 0 {
                location = location.as_32bit_write();
            }

            // "+", "-" and "*" as a name are instructions about the key itself, not values.
            let value_name = match name.as_deref() {
                None | Some("" | "+" | "-" | "*") => None,
                Some(name) => format(Some(name), &properties),
            };

            registry.push(FootprintRegistryEntry { key: location, value_name, shared: component.shared });
        }

        // Components whose key path is itself a registry key contribute that key too.
        for component in components.values().filter(|c| c.installed) {
            let Some(decoded) = msi_registry_path(component.key_path.as_deref()) else { continue };

            let location = match decoded.hive {
                Hive::ClassesRoot if per_machine => {
                    RegistryLocation::machine(&format!(r"SOFTWARE\Classes\{}", decoded.sub_key))
                }
                Hive::ClassesRoot => RegistryLocation::current_user(&format!(r"Software\Classes\{}", decoded.sub_key)),
                Hive::LocalMachine => RegistryLocation::machine(&decoded.sub_key),
                Hive::CurrentUser => RegistryLocation::current_user(&decoded.sub_key),
                Hive::Users => continue,
            };
            let location = if decoded.is_64bit { location } else { location.as_32bit_write() };

            registry.push(FootprintRegistryEntry { key: location, value_name: None, shared: component.shared });
        }

        // ---- Services and shortcuts.
        let services = distinct_ignoring_case(
            db.query("SELECT `Name`, `Component_` FROM `ServiceInstall`", 2)
                .into_iter()
                .map(fields::<2>)
                .filter(|[_, component]| is_installed(&components, component.as_deref()))
                .filter_map(|[name, _]| format(name.as_deref(), &properties)),
        );

        let shortcuts = distinct_ignoring_case(
            db.query("SELECT `Directory_`, `Name`, `Component_` FROM `Shortcut`", 3)
                .into_iter()
                .map(fields::<3>)
                .filter(|[_, _, component]| is_installed(&components, component.as_deref()))
                .filter_map(|[directory, name, _]| {
                    let folder = directories.get(directory.as_deref()?)?;
                    Some(combine(folder, &format!("{}.lnk", long_name(name.as_deref()))))
                }),
        );

        let custom_actions = db.query("SELECT `Action` FROM `CustomAction`", 1).len();

        let upgrade_code = properties.get("UpgradeCode").cloned();
        let related = match &upgrade_code {
            None => Vec::new(),
            Some(code) => enum_related_products(code).into_iter().filter(|p| !eq_ic(p, product_code)).collect(),
        };

        let windows = special_folder(&windows::Win32::UI::Shell::FOLDERID_Windows, Some("windir"));
        let shared_system_file_count =
            files.iter().filter(|f| f.shared && path_rules::is_within(&f.path, &windows)).count();

        let mut seen_files = HashSet::new();
        let files: Vec<FootprintPath> = files.into_iter().filter(|f| seen_files.insert(fold(&f.path))).collect();

        let mut seen_registry = HashSet::new();
        let registry: Vec<FootprintRegistryEntry> = registry
            .into_iter()
            .filter(|r| seen_registry.insert((r.key.clone(), r.value_name.as_deref().map(fold))))
            .collect();

        let installed_component_count = components.values().filter(|c| c.installed).count();

        Ok(Some(MsiFootprint {
            product_code: product_code.to_string(),
            product_name: properties.get("ProductName").cloned(),
            manufacturer: properties.get("Manufacturer").cloned(),
            upgrade_code,
            local_package: Some(local_package),
            install_location: product_info(product_code, "InstallLocation"),
            per_machine,
            component_count: components.len(),
            installed_component_count,
            shared_component_count: shared_count,
            custom_action_count: custom_actions,
            patch_count: count_patches(product_code),
            files,
            folders: folder_set.into_values().map(|(path, shared)| FootprintPath { path, shared }).collect(),
            registry,
            services,
            shortcuts,
            related_products: related,
            shared_system_file_count,
        }))
    }
}

/// A row's fields as a fixed-size array, missing ones as None.
fn fields<const N: usize>(row: Vec<Option<String>>) -> [Option<String>; N] {
    let mut fields = row.into_iter();
    std::array::from_fn(|_| fields.next().flatten())
}

fn is_installed(components: &Ordered<ComponentInfo>, name: Option<&str>) -> bool {
    name.and_then(|n| components.get(n)).is_some_and(|c| c.installed)
}

/// The first spelling of each value, ignoring case, in the order found.
fn distinct_ignoring_case(values: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values.filter(|v| seen.insert(fold(v))).collect()
}

/// int.TryParse with NumberStyles.Integer: optional surrounding ASCII white space and a sign.
fn parse_int(value: Option<&str>) -> Option<i32> {
    value?.trim_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']).parse().ok()
}

/// A map that enumerates in insertion order, as a .NET Dictionary does when nothing is removed.
/// The order decides which component seeds a directory first, and the order folders and registry
/// entries are listed in.
struct Ordered<V> {
    index: HashMap<String, usize>,
    entries: Vec<V>,
}

impl<V> Ordered<V> {
    fn new() -> Self {
        Self { index: HashMap::new(), entries: Vec::new() }
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.index.get(key).map(|&i| &self.entries[i])
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.index.get(key).map(|&i| &mut self.entries[i])
    }

    /// Adds or replaces in place, as the indexer does.
    fn insert(&mut self, key: String, value: V) {
        match self.index.get(&key) {
            Some(&i) => self.entries[i] = value,
            None => {
                self.index.insert(key, self.entries.len());
                self.entries.push(value);
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter()
    }

    fn into_values(self) -> impl Iterator<Item = V> {
        self.entries.into_iter()
    }
}

// ---- Directory resolution --------------------------------------------------------

/// A Directory table row: its parent's key, and the target name it adds (None for "the parent
/// itself").
struct DirectoryEntry {
    key: String,
    parent: Option<String>,
    name: Option<String>,
}

/// Works out where each directory in the package actually ended up.
///
/// The Directory table only holds names and parents; the real locations were decided at install
/// time from properties that are long gone. The installed components' key paths are the ground
/// truth, so those seed the map, parents are inferred upwards from them, and anything left is
/// resolved downwards from the standard system folders.
fn resolve_directories(
    db: &Database,
    components: &Ordered<ComponentInfo>,
    per_machine: bool,
) -> HashMap<String, String> {
    let mut table: Ordered<DirectoryEntry> = Ordered::new();
    for row in db.query("SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`", 3) {
        let [key, parent, default_dir] = fields::<3>(row);
        let Some(key) = key else { continue };
        if table.get(&key).is_none() {
            let entry = DirectoryEntry {
                key: key.clone(),
                parent: parent.filter(|p| !p.is_empty()),
                name: target_name(default_dir.as_deref()),
            };
            table.insert(key, entry);
        }
    }

    let mut resolved: HashMap<String, String> = HashMap::new();

    // Seeds: a component's key path file sits in the component's directory.
    for component in components.values() {
        let (true, Some(directory), Some(key_path)) =
            (component.installed, component.directory.as_ref(), component.key_path.as_deref())
        else {
            continue;
        };
        if msi_registry_path(Some(key_path)).is_some() {
            continue;
        }

        let path = if key_path.ends_with('\\') {
            Some(key_path.trim_end_matches('\\').to_string())
        } else {
            directory_name(key_path)
        };

        if let Some(path) = path.filter(|p| !p.is_empty()) {
            resolved.entry(directory.clone()).or_insert(path);
        }
    }

    // Upwards: a resolved child named as the table says tells us its parent.
    for _ in 0..8 {
        let mut added = false;

        for entry in table.values() {
            let Some(parent) = &entry.parent else { continue };
            if resolved.contains_key(parent) {
                continue;
            }
            let Some(path) = resolved.get(&entry.key) else { continue };

            let parent_path = match &entry.name {
                None => Some(path.clone()),
                Some(name) if eq_ic(file_name(path), name) => directory_name(path),
                Some(_) => continue,
            };

            let Some(parent_path) = parent_path.filter(|p| !p.is_empty()) else { continue };

            resolved.insert(parent.clone(), parent_path);
            added = true;
        }

        if !added {
            break;
        }
    }

    // Downwards: standard folders, then children of anything resolved.
    for (key, known) in standard_folders(per_machine) {
        resolved.entry(key.to_string()).or_insert(known);
    }

    for entry in table.values() {
        resolve(&entry.key, 0, &table, &mut resolved);
    }

    resolved
}

fn resolve(
    key: &str,
    depth: u32,
    table: &Ordered<DirectoryEntry>,
    resolved: &mut HashMap<String, String>,
) -> Option<String> {
    if let Some(path) = resolved.get(key) {
        return Some(path.clone());
    }
    if depth > 32 {
        return None;
    }
    let entry = table.get(key)?;
    let parent = entry.parent.as_deref()?;

    let parent_path = resolve(parent, depth + 1, table, resolved)?;

    let path = match &entry.name {
        None => parent_path,
        Some(name) => combine(&parent_path, name),
    };
    resolved.insert(key.to_string(), path.clone());
    Some(path)
}

/// The target long name from a DefaultDir value such as "ACROBA~1|Acrobat DC:SourceDir". None
/// for "." and SourceDir, which mean "the parent itself".
fn target_name(default_dir: Option<&str>) -> Option<String> {
    let default_dir = default_dir.filter(|d| !d.is_empty())?;

    let target = default_dir.split(':').next().unwrap_or_default();
    let name = match target.find('|') {
        Some(i) => &target[i + 1..],
        None => target,
    };

    if matches!(name, "." | "SourceDir" | "") { None } else { Some(name.to_string()) }
}

/// The long name from a "SHORT~1|Long name" file name.
fn long_name(file_name: Option<&str>) -> &str {
    match file_name {
        None | Some("") => "",
        Some(name) => match name.find('|') {
            Some(i) => &name[i + 1..],
            None => name,
        },
    }
}

fn standard_folders(per_machine: bool) -> Vec<(&'static str, String)> {
    use windows::Win32::UI::Shell as shell;

    let folder = |id: &GUID| special_folder(id, None);
    let either = |machine: &GUID, user: &GUID| special_folder(if per_machine { machine } else { user }, None);

    let program_files_64 = std::env::var("ProgramW6432")
        .ok()
        .unwrap_or_else(|| special_folder(&shell::FOLDERID_ProgramFiles, Some("ProgramFiles")));
    let program_files_32 = special_folder(&shell::FOLDERID_ProgramFilesX86, Some("ProgramFiles(x86)"));
    let windows = special_folder(&shell::FOLDERID_Windows, Some("windir"));

    vec![
        ("ProgramFiles64Folder", program_files_64.clone()),
        ("ProgramFilesFolder", program_files_32.clone()),
        ("CommonFiles64Folder", combine(&program_files_64, "Common Files")),
        ("CommonFilesFolder", combine(&program_files_32, "Common Files")),
        ("System64Folder", combine(&windows, "System32")),
        ("SystemFolder", combine(&windows, if is_64bit_operating_system() { "SysWOW64" } else { "System32" })),
        ("WindowsFolder", windows.clone()),
        ("WindowsVolume", path_root(&windows).unwrap_or_else(|| r"C:\".to_string())),
        ("FontsFolder", folder(&shell::FOLDERID_Fonts)),
        ("TempFolder", temp_path().trim_end_matches('\\').to_string()),
        ("CommonAppDataFolder", special_folder(&shell::FOLDERID_ProgramData, Some("ProgramData"))),
        ("AppDataFolder", special_folder(&shell::FOLDERID_RoamingAppData, Some("APPDATA"))),
        ("LocalAppDataFolder", special_folder(&shell::FOLDERID_LocalAppData, Some("LOCALAPPDATA"))),
        ("PersonalFolder", folder(&shell::FOLDERID_Documents)),
        ("ProgramMenuFolder", either(&shell::FOLDERID_CommonPrograms, &shell::FOLDERID_Programs)),
        ("StartMenuFolder", either(&shell::FOLDERID_CommonStartMenu, &shell::FOLDERID_StartMenu)),
        ("StartupFolder", either(&shell::FOLDERID_CommonStartup, &shell::FOLDERID_Startup)),
        ("DesktopFolder", either(&shell::FOLDERID_PublicDesktop, &shell::FOLDERID_Desktop)),
        ("AdminToolsFolder", either(&shell::FOLDERID_CommonAdminTools, &shell::FOLDERID_AdminTools)),
    ]
}

/// A known folder the way .NET's Environment.GetFolderPath finds it: verified to exist, empty
/// when Windows cannot say, with the environment variable .NET falls back to where it has one.
fn special_folder(id: &GUID, fallback_variable: Option<&str>) -> String {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};

    unsafe {
        match SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) {
            Ok(path) => {
                let text = path.to_string().unwrap_or_default();
                CoTaskMemFree(Some(path.0 as _));
                text
            }
            Err(_) => fallback_variable.and_then(|name| std::env::var(name).ok()).unwrap_or_default(),
        }
    }
}

/// .NET's Path.GetTempPath: the temporary folder, absolute and with 8.3 short names expanded.
fn temp_path() -> String {
    let temp = std::env::temp_dir().to_string_lossy().into_owned();
    let full = win::full_path(&temp).unwrap_or(temp);
    if full.contains('~') { win::long_path(&full).unwrap_or(full) } else { full }
}

/// .NET's Environment.Is64BitOperatingSystem.
fn is_64bit_operating_system() -> bool {
    use windows::Win32::System::Threading::{GetCurrentProcess, IsWow64Process};

    if cfg!(target_pointer_width = "64") {
        return true;
    }
    let mut wow64 = windows::core::BOOL(0);
    unsafe { IsWow64Process(GetCurrentProcess(), &raw mut wow64) }.is_ok() && wow64.as_bool()
}

// ---- Paths, as .NET's Path class splits and joins them ------------------------------
//
// The directory map is built from these, so they keep .NET's exact rules (roots, doubled
// separators, rooted second parts) rather than the crate's own simpler path helpers.

fn is_separator(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// "\\?\" or "\??\".
fn is_extended(p: &[u8]) -> bool {
    p.len() >= 4 && p[0] == b'\\' && (p[1] == b'\\' || p[1] == b'?') && p[2] == b'?' && p[3] == b'\\'
}

/// "\\?\", "\??\" or "\\.\".
fn is_device(p: &[u8]) -> bool {
    is_extended(p)
        || (p.len() >= 4
            && is_separator(p[0])
            && is_separator(p[1])
            && (p[2] == b'.' || p[2] == b'?')
            && is_separator(p[3]))
}

/// "\\?\UNC\".
fn is_device_unc(p: &[u8]) -> bool {
    p.len() >= 8 && is_device(p) && is_separator(p[7]) && p[4] == b'U' && p[5] == b'N' && p[6] == b'C'
}

/// .NET's PathInternal.GetRootLength: how much of a path is its root ("C:\", "\\server\share",
/// "\\?\C:\", "\").
fn root_length(path: &str) -> usize {
    let p = path.as_bytes();
    let length = p.len();
    let device = is_device(p);
    let device_unc = device && is_device_unc(p);

    if (!device || device_unc) && length > 0 && is_separator(p[0]) {
        if device_unc || (length > 1 && is_separator(p[1])) {
            // UNC ("\\?\UNC\" or "\\"): scan past server\share, stopping at the second separator.
            let mut i = if device_unc { 8 } else { 2 };
            let mut separators = 2;
            while i < length {
                if is_separator(p[i]) {
                    separators -= 1;
                    if separators == 0 {
                        break;
                    }
                }
                i += 1;
            }
            i
        } else {
            // Rooted on the current drive ("\foo").
            1
        }
    } else if device {
        // A device path ("\\?\C:\", "\\.\pipe\"): the prefix and the next segment, with its
        // separator when it had at least one character.
        let mut i = 4;
        while i < length && !is_separator(p[i]) {
            i += 1;
        }
        if i < length && i > 4 && is_separator(p[i]) {
            i += 1;
        }
        i
    } else if length >= 2 && p[1] == b':' && p[0].is_ascii_alphabetic() {
        if length > 2 && is_separator(p[2]) { 3 } else { 2 }
    } else {
        0
    }
}

/// Empty or nothing but spaces, as .NET's PathInternal.IsEffectivelyEmpty.
fn is_effectively_empty(path: &str) -> bool {
    path.bytes().all(|b| b == b' ')
}

/// Backslashes for slashes and single separators for runs of them, keeping a leading one.
fn normalize_separators(path: &str) -> String {
    let mut result = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    if let Some(&first) = chars.peek()
        && (first == '\\' || first == '/')
    {
        result.push('\\');
        chars.next();
    }
    while let Some(c) = chars.next() {
        if c == '\\' || c == '/' {
            if matches!(chars.peek(), Some('\\' | '/')) {
                continue;
            }
            result.push('\\');
        } else {
            result.push(c);
        }
    }
    result
}

/// .NET's Path.GetDirectoryName: everything before the last part, None for a root or a bare name.
fn directory_name(path: &str) -> Option<String> {
    if is_effectively_empty(path) {
        return None;
    }

    let p = path.as_bytes();
    let root = root_length(path);
    let mut end = p.len();
    if end <= root {
        return None;
    }
    while end > root {
        end -= 1;
        if is_separator(p[end]) {
            break;
        }
    }
    // Trim any remaining separators, for "C:\foo\\bar".
    while end > root && is_separator(p[end - 1]) {
        end -= 1;
    }

    Some(normalize_separators(&path[..end]))
}

/// .NET's Path.GetFileName: the part after the last separator, empty for "C:\" or "C:\foo\".
fn file_name(path: &str) -> &str {
    let root = if is_effectively_empty(path) { 0 } else { root_length(path) };
    match path.rfind(['\\', '/']) {
        Some(i) if i >= root => &path[i + 1..],
        _ => &path[root..],
    }
}

/// .NET's Path.GetPathRoot. None for an empty path.
fn path_root(path: &str) -> Option<String> {
    if is_effectively_empty(path) {
        return None;
    }
    Some(normalize_separators(&path[..root_length(path)]))
}

/// .NET's Path.IsPathRooted: "\x", "/x" or "C:...".
fn is_path_rooted(path: &str) -> bool {
    let b = path.as_bytes();
    (!b.is_empty() && is_separator(b[0])) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

/// .NET's Path.Combine: the second part on its own when it is rooted, otherwise the two joined
/// with one separator unless either side already has one.
fn combine(first: &str, second: &str) -> String {
    if first.is_empty() {
        return second.to_string();
    }
    if second.is_empty() {
        return first.to_string();
    }
    if is_path_rooted(second) {
        return second.to_string();
    }
    if is_separator(first.as_bytes()[first.len() - 1]) || is_separator(second.as_bytes()[0]) {
        format!("{first}{second}")
    } else {
        format!("{first}\\{second}")
    }
}

// ---- Formatted strings and registry roots --------------------------------------------

/// Expands [Property] references from the package's Property table. None when anything is left
/// unresolved: a key built from a property set at install time cannot be known now, and guessing
/// would point the scanner at the wrong key.
fn format(value: Option<&str>, properties: &HashMap<String, String>) -> Option<String> {
    let value = value.filter(|v| !v.is_empty())?;
    if !value.contains('[') {
        return Some(value.to_string());
    }

    let mut unresolved = false;

    let expanded = FORMATTED_PROPERTY.replace_all(value, |caps: &Captures<'_>| match properties.get(&caps[1]) {
        Some(replacement) => replacement.clone(),
        None => {
            unresolved = true;
            caps[0].to_string()
        }
    });

    if unresolved || expanded.trim().is_empty() { None } else { Some(expanded.trim_matches('\\').to_string()) }
}

/// The Registry table's Root column: -1 means HKLM for a per-machine install and HKCU for a
/// per-user one, and HKCR resolves the same way to the matching Software\Classes.
fn registry_root(root: i32, key: &str, per_machine: bool) -> Option<RegistryLocation> {
    match root {
        -1 if per_machine => Some(RegistryLocation::machine(key)),
        -1 => Some(RegistryLocation::current_user(key)),
        0 if per_machine => Some(RegistryLocation::machine(&format!(r"SOFTWARE\Classes\{key}"))),
        0 => Some(RegistryLocation::current_user(&format!(r"Software\Classes\{key}"))),
        1 => Some(RegistryLocation::current_user(key)),
        2 => Some(RegistryLocation::machine(key)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNKNOWN_PRODUCT: &str = "{00000000-0000-0000-0000-000000000000}";

    #[test]
    fn msi_registry_key_paths_decode() {
        let cases = [
            (r"02:\SOFTWARE\Adobe\", Hive::LocalMachine, false, r"SOFTWARE\Adobe"),
            (r"22:\SOFTWARE\Adobe", Hive::LocalMachine, true, r"SOFTWARE\Adobe"),
            (r"20:\CLSID\{X}\", Hive::ClassesRoot, true, r"CLSID\{X}"),
            (r"01:\Software\X", Hive::CurrentUser, false, r"Software\X"),
        ];

        for (key_path, hive, is_64bit, sub_key) in cases {
            let decoded = msi_registry_path(Some(key_path)).unwrap_or_else(|| panic!("{key_path} decodes"));
            assert_eq!(decoded, MsiRegistryPath { hive, is_64bit, sub_key: sub_key.to_string() }, "{key_path}");
        }
    }

    #[test]
    fn only_registry_key_paths_decode() {
        for key_path in [Some(r"C:\Program Files\App\app.exe"), Some(r"C:\Windows\"), None] {
            assert_eq!(msi_registry_path(key_path), None, "{key_path:?}");
        }
        // A root past HKU, and too short to name a key.
        assert_eq!(msi_registry_path(Some(r"04:\X")), None);
        assert_eq!(msi_registry_path(Some("02:")), None);
    }

    #[test]
    fn an_unknown_product_has_nothing_to_read() {
        assert_eq!(query_product_state(UNKNOWN_PRODUCT), -1);
        assert!(!is_product_installed(UNKNOWN_PRODUCT));
        assert_eq!(product_info(UNKNOWN_PRODUCT, "LocalPackage"), None);
        assert_eq!(MsiFootprint::read(UNKNOWN_PRODUCT, &Cancel::none()), Ok(None));
        assert!(enum_clients(UNKNOWN_PRODUCT).is_empty());
        assert!(enum_related_products(UNKNOWN_PRODUCT).is_empty());
        assert_eq!(count_patches(UNKNOWN_PRODUCT), 0);
        assert_eq!(Database::open(r"C:\does\not\exist.msi").map(|_| ()), None);
    }

    /// A package database built with msi.dll, deleted when dropped.
    struct Fixture {
        folder: std::path::PathBuf,
        path: String,
    }

    impl Fixture {
        fn new(name: &str, statements: &[&str]) -> Fixture {
            use windows::Win32::System::ApplicationInstallationAndServicing::{MSIDBOPEN_CREATE, MsiDatabaseCommit};

            let folder = std::env::temp_dir().join(format!("uproot-tests-{}-msi-{name}", std::process::id()));
            std::fs::create_dir_all(&folder).unwrap();
            let path = folder.join("fixture.msi").to_string_lossy().into_owned();

            let wide = win::wide(&path);
            let mut raw = MSIHANDLE(0);
            assert_eq!(unsafe { MsiOpenDatabaseW(PCWSTR(wide.as_ptr()), MSIDBOPEN_CREATE, &raw mut raw) }, 0);
            let db = Handle(raw);

            for sql in statements {
                let text = win::wide(sql);
                let mut raw = MSIHANDLE(0);
                assert_eq!(unsafe { MsiDatabaseOpenViewW(db.0, PCWSTR(text.as_ptr()), &raw mut raw) }, 0, "{sql}");
                let view = Handle(raw);
                assert_eq!(unsafe { MsiViewExecute(view.0, MSIHANDLE(0)) }, 0, "{sql}");
            }

            assert_eq!(unsafe { MsiDatabaseCommit(db.0) }, 0);
            Fixture { folder, path }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    #[test]
    fn a_database_answers_queries_read_only() {
        let fixture = Fixture::new(
            "query",
            &[
                "CREATE TABLE `Numbers` (`Name` CHAR(32) NOT NULL, `Count` SHORT, `Note` CHAR(32) PRIMARY KEY `Name`)",
                "INSERT INTO `Numbers` (`Name`, `Count`, `Note`) VALUES ('a', 5, 'five')",
                "INSERT INTO `Numbers` (`Name`, `Count`) VALUES ('b', -3)",
                "INSERT INTO `Numbers` (`Name`) VALUES ('c')",
            ],
        );

        let db = Database::open(&fixture.path).expect("the fixture opens");
        let rows = db.query("SELECT `Name`, `Count`, `Note` FROM `Numbers` ORDER BY `Name`", 3);
        let text = |s: &str| Some(s.to_string());

        assert_eq!(
            rows,
            vec![
                vec![text("a"), text("5"), text("five")],
                vec![text("b"), text("-3"), text("")],
                vec![text("c"), text(""), text("")],
            ]
        );
        assert!(db.has_table("Numbers"));
        assert!(!db.has_table("File"));
        assert!(db.query("SELECT `FileName` FROM `File`", 1).is_empty());
    }

    fn component(directory: &str, installed: bool, key_path: Option<&str>) -> ComponentInfo {
        ComponentInfo {
            component_id: Some("{11111111-2222-3333-4444-555555555555}".to_string()),
            directory: Some(directory.to_string()),
            attributes: 0,
            installed,
            shared: false,
            key_path: key_path.map(str::to_string),
        }
    }

    #[test]
    fn directories_resolve_up_from_key_paths_and_down_from_standard_folders() {
        let fixture = Fixture::new(
            "directories",
            &[
                "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), \
                 `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
                "INSERT INTO `Directory` (`Directory`, `DefaultDir`) VALUES ('TARGETDIR', 'SourceDir')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('ProgramFilesFolder', 'TARGETDIR', '.')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('CONTOSO', 'ProgramFilesFolder', 'CONTOSO|Contoso')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('INSTALLDIR', 'CONTOSO', 'WIDGET~1|Widget Tools:SRC')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('BIN', 'INSTALLDIR', 'bin')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('LOGS', 'INSTALLDIR', 'Logs')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('OTHER', 'CONTOSO', 'Other')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('GHOST', 'CONTOSO', 'Ghost')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('LOOSE', 'NOWHERE', 'Loose')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('CommonFilesFolder', 'TARGETDIR', '.')",
                "INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) \
                 VALUES ('SHARED', 'CommonFilesFolder', 'CONTOS~1|Contoso Shared')",
            ],
        );
        let db = Database::open(&fixture.path).unwrap();

        let mut components = Ordered::new();
        components.insert("Main".to_string(), component("BIN", true, Some(r"D:\Apps\Contoso\Widget Tools\bin\w.exe")));
        components.insert("Logs".to_string(), component("LOGS", true, Some(r"D:\Apps\Contoso\Widget Tools\Logs\")));
        // A key path in a folder named differently from the table says nothing about its parent.
        components.insert("Other".to_string(), component("OTHER", true, Some(r"E:\Elsewhere\Renamed\o.exe")));
        // Neither does one that is not installed, nor a registry key path.
        components.insert("Ghost".to_string(), component("GHOST", false, Some(r"Z:\Ghost\g.exe")));
        components.insert("Reg".to_string(), component("LOOSE", true, Some(r"02:\SOFTWARE\Contoso\")));

        let resolved = resolve_directories(&db, &components, true);
        let get = |key: &str| resolved.get(key).map(String::as_str);

        assert_eq!(get("BIN"), Some(r"D:\Apps\Contoso\Widget Tools\bin"));
        assert_eq!(get("LOGS"), Some(r"D:\Apps\Contoso\Widget Tools\Logs"));
        assert_eq!(get("INSTALLDIR"), Some(r"D:\Apps\Contoso\Widget Tools"));
        assert_eq!(get("CONTOSO"), Some(r"D:\Apps\Contoso"));
        assert_eq!(get("ProgramFilesFolder"), Some(r"D:\Apps"));
        assert_eq!(get("TARGETDIR"), Some(r"D:\Apps"));
        assert_eq!(get("OTHER"), Some(r"E:\Elsewhere\Renamed"));
        assert_eq!(get("GHOST"), Some(r"D:\Apps\Contoso\Ghost"));
        assert_eq!(get("LOOSE"), None);
        // A standard folder the package names is where Windows keeps it, not under the inferred root.
        let shared = get("SHARED").unwrap_or_default().to_lowercase();
        assert!(shared.ends_with(r"\common files\contoso shared") && !shared.starts_with(r"d:\apps"), "{shared}");
        let system64 = get("System64Folder").unwrap_or_default().to_lowercase();
        assert!(system64.ends_with(r"\system32"), "{system64}");
    }

    #[test]
    fn formatted_strings_expand_only_when_every_property_is_known() {
        let properties: HashMap<String, String> = [("ProductName", "Widget"), ("Empty", "")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let f = |value: Option<&str>| format(value, &properties);

        assert_eq!(f(None), None);
        assert_eq!(f(Some("")), None);
        assert_eq!(f(Some(r"\SOFTWARE\Contoso\")).as_deref(), Some(r"\SOFTWARE\Contoso\"));
        assert_eq!(f(Some(r"SOFTWARE\Contoso\[ProductName]")).as_deref(), Some(r"SOFTWARE\Contoso\Widget"));
        assert_eq!(f(Some(r"\[ProductName]\")).as_deref(), Some("Widget"));
        assert_eq!(f(Some(r"SOFTWARE\[INSTALLDIR]\x")), None);
        assert_eq!(f(Some("[ProductName][~]")), None);
        assert_eq!(f(Some("[Empty]")), None);
    }

    #[test]
    fn registry_roots_follow_the_install_scope() {
        let key = |root, per_machine| registry_root(root, r"Contoso\Widget", per_machine).map(|l| l.display_path());

        assert_eq!(key(-1, true).as_deref(), Some(r"HKLM\Contoso\Widget"));
        assert_eq!(key(-1, false).as_deref(), Some(r"HKCU\Contoso\Widget"));
        assert_eq!(key(0, true).as_deref(), Some(r"HKLM\SOFTWARE\Classes\Contoso\Widget"));
        assert_eq!(key(0, false).as_deref(), Some(r"HKCU\Software\Classes\Contoso\Widget"));
        assert_eq!(key(1, true).as_deref(), Some(r"HKCU\Contoso\Widget"));
        assert_eq!(key(2, false).as_deref(), Some(r"HKLM\Contoso\Widget"));
        assert_eq!(key(3, true), None);
    }

    #[test]
    fn package_names_and_numbers_read_as_windows_installer_writes_them() {
        assert_eq!(target_name(Some("ACROBA~1|Acrobat DC:SourceDir")).as_deref(), Some("Acrobat DC"));
        assert_eq!(target_name(Some("bin")).as_deref(), Some("bin"));
        assert_eq!(target_name(Some(".")), None);
        assert_eq!(target_name(Some("SourceDir")), None);
        assert_eq!(target_name(Some(".:SRC")), None);
        assert_eq!(target_name(Some("A|")), None);
        assert_eq!(target_name(None), None);
        assert_eq!(long_name(Some("WIDGET~1.EXE|widget.exe")), "widget.exe");
        assert_eq!(long_name(Some("w.exe")), "w.exe");
        assert_eq!(long_name(None), "");
        assert_eq!(parse_int(Some(" 42 ")), Some(42));
        assert_eq!(parse_int(Some("-1")), Some(-1));
        assert_eq!(parse_int(Some("+7")), Some(7));
        assert_eq!(parse_int(Some("x")), None);
        assert_eq!(parse_int(None), None);
    }

    #[test]
    fn paths_split_and_join_as_dotnet_does() {
        assert_eq!(directory_name(r"C:\a\b.exe").as_deref(), Some(r"C:\a"));
        assert_eq!(directory_name(r"C:\b.exe").as_deref(), Some(r"C:\"));
        assert_eq!(directory_name(r"C:\"), None);
        assert_eq!(directory_name(r"C:\a\\b").as_deref(), Some(r"C:\a"));
        assert_eq!(directory_name("a/b//c").as_deref(), Some(r"a\b"));
        assert_eq!(directory_name(r"\\server\share\x").as_deref(), Some(r"\\server\share"));
        assert_eq!(directory_name(r"\\server\share"), None);
        assert_eq!(directory_name(r"\\?\C:\a\b").as_deref(), Some(r"\\?\C:\a"));
        assert_eq!(directory_name("  "), None);
        assert_eq!(file_name(r"C:\a\b"), "b");
        assert_eq!(file_name(r"C:\a\"), "");
        assert_eq!(file_name(r"C:\"), "");
        assert_eq!(file_name("C:foo"), "foo");
        assert_eq!(path_root(r"C:\Windows").as_deref(), Some(r"C:\"));
        assert_eq!(combine(r"C:\a", "b"), r"C:\a\b");
        assert_eq!(combine(r"C:\a\", "b"), r"C:\a\b");
        assert_eq!(combine(r"C:\a", r"D:\b"), r"D:\b");
        assert_eq!(combine("", "b"), "b");
        assert_eq!(combine("a", ""), "a");
    }

    /// The installed MSI product with the smallest cached package, if this machine has any.
    fn smallest_installed_product() -> Option<String> {
        let uninstall_keys = [
            RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            RegistryLocation::machine(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            RegistryLocation::current_user(r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        ];

        let mut best: Option<(u64, String)> = None;
        for location in uninstall_keys {
            let Some(key) = location.open() else { continue };
            for name in key.enum_keys().filter_map(Result::ok) {
                if !(name.starts_with('{') && name.ends_with('}')) || !is_product_installed(&name) {
                    continue;
                }
                let Some(size) =
                    product_info(&name, "LocalPackage").and_then(|p| std::fs::metadata(p).ok()).map(|m| m.len())
                else {
                    continue;
                };
                if best.as_ref().is_none_or(|(smallest, _)| size < *smallest) {
                    best = Some((size, name));
                }
            }
        }
        best.map(|(_, name)| name)
    }

    #[test]
    fn an_installed_products_footprint_reads() {
        // Depends on the machine: skipped where no MSI product is installed.
        let Some(code) = smallest_installed_product() else { return };

        let footprint = MsiFootprint::read(&code, &Cancel::none()).unwrap().expect("an installed product reads");
        assert_eq!(footprint.product_code, code);
        assert!(footprint.local_package.is_some());
        assert!(footprint.component_count > 0);
        assert!(footprint.installed_component_count <= footprint.component_count);
        assert!(footprint.shared_component_count <= footprint.installed_component_count);

        let cancel = Cancel::new();
        cancel.cancel();
        assert_eq!(MsiFootprint::read(&code, &cancel), Err(Cancelled));
    }
}
