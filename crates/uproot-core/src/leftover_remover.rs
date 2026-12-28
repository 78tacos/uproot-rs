//! Removes leftovers, safely and recoverably.
//!
//! Each item is checked against the safety policy again immediately before it is touched, so a
//! list that was edited, stale or tampered with still cannot reach a protected location. Registry
//! keys and values are exported to .reg files first, scheduled tasks to XML and firewall rules to
//! JSON, into a dated backup folder; files go to the Recycle Bin. Services and tasks go first,
//! because they hold files open; empty-only folders and keys go last, deepest first, once their
//! contents have gone.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use chrono::{DateTime, FixedOffset};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, SetFileAttributesW,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, PCWSTR};
use winreg::RegValue;
use winreg::enums::RegType;

use crate::cancel::{Cancel, Cancelled};
use crate::com;
use crate::elevation;
use crate::environment_path;
use crate::firewall::{Firewall, FirewallRuleInfo, WindowsFirewall};
use crate::leftover_item::{LeftoverItem, LeftoverKind};
use crate::leftover_safety::{LeftoverSafety, SafetyVerdict};
use crate::process_runner::{self, ProcessResult};
use crate::recycle_bin::{self, RecycleResult};
use crate::reg_value;
use crate::registry_links;
use crate::registry_location::{Hive, RegistryLocation};
use crate::removal_backup::{self, RemovalBackup, directory_exists, file_exists};
use crate::scheduled_tasks;
use crate::text::{contains_ic, eq_ic};
use crate::user_profiles;
use crate::win;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;

/// sc.exe's exit code when a service is already marked for deletion.
const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RemovalStatus {
    Removed,
    /// In use; Windows will delete it during the next restart.
    RemovedAtRestart,
    /// Already gone, or a folder/key that was not empty when its turn came.
    Skipped,
    /// The safety policy refused it at the last moment.
    Refused,
    Failed,
}

impl RemovalStatus {
    /// The name the C# version used, which manifests store.
    pub fn as_str(self) -> &'static str {
        match self {
            RemovalStatus::Removed => "Removed",
            RemovalStatus::RemovedAtRestart => "RemovedAtRestart",
            RemovalStatus::Skipped => "Skipped",
            RemovalStatus::Refused => "Refused",
            RemovalStatus::Failed => "Failed",
        }
    }

    pub fn parse(name: &str) -> Option<RemovalStatus> {
        Some(match name {
            "Removed" => RemovalStatus::Removed,
            "RemovedAtRestart" => RemovalStatus::RemovedAtRestart,
            "Skipped" => RemovalStatus::Skipped,
            "Refused" => RemovalStatus::Refused,
            "Failed" => RemovalStatus::Failed,
            _ => return None,
        })
    }

    /// The number of the status in the C# enum, which manifests store beside the name.
    pub(crate) fn number(self) -> i32 {
        match self {
            RemovalStatus::Removed => 0,
            RemovalStatus::RemovedAtRestart => 1,
            RemovalStatus::Skipped => 2,
            RemovalStatus::Refused => 3,
            RemovalStatus::Failed => 4,
        }
    }
}

impl std::fmt::Display for RemovalStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What happened to one item.
#[derive(Clone, Debug)]
pub struct RemovalOutcome {
    pub item: LeftoverItem,
    pub status: RemovalStatus,
    pub message: String,
    /// The file in the backup folder that puts this back: a .reg export, task XML or firewall rules.
    pub backup_file: Option<String>,
    /// Removed although it was protected, because the person turned protection off.
    pub overridden: bool,
    /// Went to the Recycle Bin, from where it can be restored.
    pub recycled: bool,
    pub at: DateTime<FixedOffset>,
}

impl RemovalOutcome {
    /// An outcome as of now, with no backup.
    pub fn new(item: LeftoverItem, status: RemovalStatus, message: impl Into<String>) -> RemovalOutcome {
        RemovalOutcome {
            item,
            status,
            message: message.into(),
            backup_file: None,
            overridden: false,
            recycled: false,
            at: removal_backup::now(),
        }
    }

    fn backed_up(mut self, file: String) -> RemovalOutcome {
        self.backup_file = Some(file);
        self
    }
}

/// Everything one removal did, and where its backups went.
#[derive(Clone, Debug, Default)]
pub struct RemovalReport {
    pub outcomes: Vec<RemovalOutcome>,
    pub backup_folder: Option<String>,
}

impl RemovalReport {
    fn count(&self, statuses: &[RemovalStatus]) -> usize {
        self.outcomes.iter().filter(|o| statuses.contains(&o.status)).count()
    }

    pub fn removed(&self) -> usize {
        self.count(&[RemovalStatus::Removed])
    }

    pub fn at_restart(&self) -> usize {
        self.count(&[RemovalStatus::RemovedAtRestart])
    }

    pub fn failed(&self) -> usize {
        self.count(&[RemovalStatus::Failed, RemovalStatus::Refused])
    }

    pub fn skipped(&self) -> usize {
        self.count(&[RemovalStatus::Skipped])
    }

    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} removed", self.removed())];
        if self.at_restart() > 0 {
            parts.push(format!("{} at next restart", self.at_restart()));
        }
        if self.skipped() > 0 {
            parts.push(format!("{} skipped", self.skipped()));
        }
        if self.failed() > 0 {
            parts.push(format!("{} could not be removed", self.failed()));
        }
        parts.join(", ")
    }
}

#[derive(Clone, Debug)]
pub struct RemovalOptions {
    /// Send files and folders to the Recycle Bin rather than deleting them outright.
    pub use_recycle_bin: bool,
    /// Where registry and task backups go. None for the default under LocalAppData.
    pub backup_root: Option<String>,
    /// Used to name the backup folder.
    pub program_name: Option<String>,
    /// Remove items the scan marked protected, where protection can be overridden, because the
    /// person chose to after being warned. Items protected absolutely are refused regardless, and
    /// so is anything that has become protected since the scan: nobody has seen why.
    pub allow_protected: bool,
}

impl Default for RemovalOptions {
    fn default() -> Self {
        RemovalOptions { use_recycle_bin: true, backup_root: None, program_name: None, allow_protected: false }
    }
}

/// Removes leftovers, re-judging each one immediately before it goes and backing up whatever
/// the Recycle Bin cannot hold.
pub struct LeftoverRemover<'a> {
    safety: &'a LeftoverSafety,
    firewall: &'a dyn Firewall,
}

impl<'a> LeftoverRemover<'a> {
    /// A remover working on the real Windows Firewall.
    pub fn new(safety: &'a LeftoverSafety) -> LeftoverRemover<'a> {
        LeftoverRemover { safety, firewall: WindowsFirewall::instance() }
    }

    pub fn with_firewall(safety: &'a LeftoverSafety, firewall: &'a dyn Firewall) -> LeftoverRemover<'a> {
        LeftoverRemover { safety, firewall }
    }

    /// Removes the items, in an order that lets each go: services and tasks first, folders and
    /// keys that go only if empty last. Stopped part-way, it still writes the manifest of what
    /// went, and returns `Cancelled`.
    pub fn remove(
        &self,
        items: &[LeftoverItem],
        options: &RemovalOptions,
        progress: Option<&dyn Fn(&str)>,
        cancel: &Cancel,
    ) -> Result<RemovalReport, Cancelled> {
        let mut backup = RemovalBackup::new(options.clone());
        let mut outcomes = Vec::new();

        let mut ordered: Vec<&LeftoverItem> = items.iter().collect();
        ordered.sort_by_key(|i| (i.only_if_empty, order(i.kind), Reverse(i.display_path().encode_utf16().count())));

        // Hives of other accounts the scan loaded have to be loaded again to remove from them.
        let mount_names: Vec<&str> = items
            .iter()
            .filter_map(|i| i.registry_key.as_ref())
            .filter(|k| k.hive == Hive::Users && user_profiles::is_mount_name(&k.sub_key))
            .map(|k| k.sub_key.split('\\').next().unwrap_or_default())
            .collect();
        let _mounts = (!mount_names.is_empty()).then(|| user_profiles::mount_by_name(mount_names));

        let mut stopped = false;
        for item in ordered {
            if cancel.is_cancelled() {
                stopped = true;
                break;
            }
            if let Some(progress) = progress {
                progress(&format!("Removing {}", item.display_path()));
            }

            // One item failing — reg.exe timing out, a task the scheduler will not hand over —
            // must not stop the rest, or leave the run without a manifest.
            let outcome = self
                .remove_one(item, options, &mut backup)
                .unwrap_or_else(|e| RemovalOutcome::new(item.clone(), RemovalStatus::Failed, friendly(&e)));
            outcomes.push(outcome);
        }

        // Written even when stopped part-way, so there is always a record of what went.
        backup.write_manifest(&outcomes);

        if stopped {
            return Err(Cancelled);
        }
        Ok(RemovalReport { outcomes, backup_folder: backup.folder().map(str::to_string) })
    }

    fn remove_one(
        &self,
        item: &LeftoverItem,
        options: &RemovalOptions,
        backup: &mut RemovalBackup,
    ) -> io::Result<RemovalOutcome> {
        let refuse = |message: String| -> io::Result<RemovalOutcome> {
            Ok(RemovalOutcome::new(item.clone(), RemovalStatus::Refused, message))
        };

        // What the scan said, first. An absolute protection is never lifted, and a protected item
        // is only ever removed because the person turned protection off.
        if item.is_protected() && (item.kept_always || !options.allow_protected) {
            return refuse(item.protected_because.clone().unwrap_or_default());
        }

        // Then the policy's view now, from what is there now: what a task or service runs, and
        // which firewall rules share the name, read fresh rather than taken from the list.
        let mut rules = Vec::new();
        if item.kind == LeftoverKind::FirewallRule {
            rules = self
                .firewall
                .read_all(&Cancel::none())
                .map_err(io::Error::other)?
                .into_iter()
                .filter(|r| eq_ic(&r.name, &item.path))
                .collect();
        }

        let safety = self.safety;
        let verdict = match item.kind {
            LeftoverKind::File | LeftoverKind::Folder => safety.judge_path(&item.path),
            LeftoverKind::RegistryKey => match &item.registry_key {
                Some(key) => safety.judge_registry_key(key),
                None => Some(SafetyVerdict::always("No registry key.")),
            },
            LeftoverKind::RegistryValue => match &item.registry_key {
                Some(key) => safety.judge_registry_value(key, item.value_name.as_deref()),
                None => Some(SafetyVerdict::always("No registry key.")),
            },
            LeftoverKind::Service => safety.judge_service(&item.path, service_image_path(&item.path).as_deref()),
            LeftoverKind::ScheduledTask => safety.judge_task(&item.path, &task_commands(&item.path)),
            LeftoverKind::PathEntry => match &item.registry_key {
                Some(key) => safety.judge_path_entry(key, item.value_name.as_deref(), &item.path),
                None => Some(SafetyVerdict::always("No environment key.")),
            },
            LeftoverKind::FirewallRule => safety.judge_firewall_rules(&rules),
        };

        if let Some(verdict) = &verdict {
            // Newly protected since the scan counts as not overridden: the person never saw why.
            if verdict.absolute || !options.allow_protected || !item.is_protected() {
                return refuse(verdict.reason.clone());
            }

            // Nor does protection by a program the person was not shown — one installed since, or
            // one the reason they saw did not name.
            let seen = item.protected_because.as_deref().unwrap_or_default();
            if let Some(unseen) = verdict.claimants.iter().find(|c| !contains_ic(seen, c)) {
                return refuse(format!(
                    "{} {unseen} was not named when you chose to remove it, so it was left alone.",
                    verdict.reason
                ));
            }
        }

        let outcome = match item.kind {
            LeftoverKind::File => remove_file(item, options)?,
            LeftoverKind::Folder => remove_folder(item, options)?,
            LeftoverKind::RegistryKey => remove_key(item, backup)?,
            LeftoverKind::RegistryValue => remove_value(item, backup)?,
            LeftoverKind::Service => remove_service(item, backup)?,
            LeftoverKind::ScheduledTask => remove_task(item, backup)?,
            LeftoverKind::PathEntry => remove_path_entry(item, backup)?,
            LeftoverKind::FirewallRule => self.remove_firewall_rules(item, &rules, backup)?,
        };

        let removed = matches!(outcome.status, RemovalStatus::Removed | RemovalStatus::RemovedAtRestart);
        Ok(if item.is_protected() && removed {
            let message = format!(
                "{} It was protected ({}); you chose to remove it.",
                outcome.message,
                item.protected_because.as_deref().unwrap_or_default()
            );
            RemovalOutcome { overridden: true, message, ..outcome }
        } else {
            outcome
        })
    }

    fn remove_firewall_rules(
        &self,
        item: &LeftoverItem,
        rules: &[FirewallRuleInfo],
        backup: &mut RemovalBackup,
    ) -> io::Result<RemovalOutcome> {
        if rules.is_empty() {
            return Ok(skipped(item, "Already gone."));
        }
        let Some(file) = backup.save_firewall_rules(&item.path, rules) else {
            return Ok(could_not_back_up(item));
        };

        // Names are compared exactly by the firewall; the scan grouped them regardless of case.
        let mut names: Vec<&str> = Vec::new();
        for rule in rules {
            if !names.contains(&rule.name.as_str()) {
                names.push(&rule.name);
            }
        }

        let mut gone = true;
        for name in names {
            if !self.firewall.remove_all(name).map_err(io::Error::other)? {
                gone = false;
                break;
            }
        }

        Ok(if gone {
            let what = if rules.len() == 1 { "the rule".to_string() } else { format!("{} rules", rules.len()) };
            removed(item, format!("Removed {what} (saved first).")).backed_up(file)
        } else {
            RemovalOutcome::new(item.clone(), RemovalStatus::Failed, "Windows Firewall kept some of the rules.")
                .backed_up(file)
        })
    }
}

fn order(kind: LeftoverKind) -> u8 {
    match kind {
        LeftoverKind::Service => 0,
        LeftoverKind::ScheduledTask => 1,
        LeftoverKind::FirewallRule => 2,
        LeftoverKind::PathEntry => 3,
        LeftoverKind::RegistryValue => 4,
        LeftoverKind::RegistryKey => 5,
        LeftoverKind::File => 6,
        LeftoverKind::Folder => 7,
    }
}

fn removed(item: &LeftoverItem, message: impl Into<String>) -> RemovalOutcome {
    RemovalOutcome::new(item.clone(), RemovalStatus::Removed, message)
}

fn skipped(item: &LeftoverItem, message: impl Into<String>) -> RemovalOutcome {
    RemovalOutcome::new(item.clone(), RemovalStatus::Skipped, message)
}

fn failed(item: &LeftoverItem, message: impl Into<String>) -> RemovalOutcome {
    RemovalOutcome::new(item.clone(), RemovalStatus::Failed, message)
}

fn could_not_back_up(item: &LeftoverItem) -> RemovalOutcome {
    failed(item, "Could not back it up first, so it was left alone.")
}

fn link_refused(item: &LeftoverItem) -> RemovalOutcome {
    RemovalOutcome::new(
        item.clone(),
        RemovalStatus::Refused,
        "A registry link is on the way to it or inside it, which could lead somewhere else entirely, so it was left alone.",
    )
}

// ---- Files ------------------------------------------------------------------------------------

fn is_reparse_point(path: &str) -> io::Result<bool> {
    Ok(fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

fn remove_file(item: &LeftoverItem, options: &RemovalOptions) -> io::Result<RemovalOutcome> {
    if !file_exists(&item.path) {
        return Ok(skipped(item, "Already gone."));
    }

    Ok(dispose(item, options, false))
}

fn remove_folder(item: &LeftoverItem, options: &RemovalOptions) -> io::Result<RemovalOutcome> {
    if !directory_exists(&item.path) {
        return Ok(skipped(item, "Already gone."));
    }

    // A junction or symbolic link is removed as the link itself, and never handed to the shell:
    // whatever it points at was not what the scan judged, and may not be removable.
    if is_reparse_point(&item.path)? {
        fs::remove_dir(&item.path)?;
        return Ok(removed(item, "Removed the link; what it pointed to was left alone."));
    }

    if item.only_if_empty {
        match fs::read_dir(&item.path)?.next() {
            Some(Err(e)) => return Err(e),
            Some(Ok(_)) => return Ok(skipped(item, "Kept: something else is still in it.")),
            None => {}
        }

        fs::remove_dir(&item.path)?;
        return Ok(removed(item, "Removed the empty folder."));
    }

    Ok(dispose(item, options, true))
}

fn dispose(item: &LeftoverItem, options: &RemovalOptions, is_folder: bool) -> RemovalOutcome {
    // Asked for the Recycle Bin, it is the Recycle Bin or nothing. Falling back to a permanent
    // delete would override the person who just declined the shell's "delete permanently?"
    // warning, and surprise anyone on a drive that has no Recycle Bin.
    if options.use_recycle_bin {
        return match recycle_bin::send(&item.path) {
            RecycleResult::Recycled if !file_exists(&item.path) && !directory_exists(&item.path) => {
                RemovalOutcome { recycled: true, ..removed(item, "Moved to the Recycle Bin.") }
            }
            RecycleResult::Declined => skipped(item, "Left in place: you chose not to delete it permanently."),
            _ => failed(
                item,
                "Could not move it to the Recycle Bin — it may be in use, or on a drive without one. Nothing was deleted.",
            ),
        };
    }

    // Deleting a folder removes a junction or symbolic link inside it as the link, never what it
    // points at, so a link planted inside a leftover folder cannot redirect the deletion.
    // For a file symlink, skip SetFileAttributesW (which follows symlinks to the target) and
    // unlink the symlink itself.
    let deleted = if is_folder {
        fs::remove_dir_all(&item.path)
    } else if is_reparse_point(&item.path).unwrap_or(false) {
        fs::remove_file(&item.path)
    } else {
        set_attributes_normal(&item.path).and_then(|_| fs::remove_file(&item.path))
    };

    match deleted {
        Ok(()) => removed(item, "Deleted."),
        Err(_) if schedule_for_restart(item, is_folder) => RemovalOutcome::new(
            item.clone(),
            RemovalStatus::RemovedAtRestart,
            "In use; it will be deleted when Windows next restarts.",
        ),
        Err(e) => failed(item, friendly(&e)),
    }
}

fn set_attributes_normal(path: &str) -> io::Result<()> {
    let name = win::wide(path);
    unsafe { SetFileAttributesW(PCWSTR(name.as_ptr()), FILE_ATTRIBUTE_NORMAL) }.map_err(com_error)
}

/// Queues a file, or a folder and everything in it, for deletion at the next restart. Needs
/// administrator rights; Windows processes the queue in order, so contents go before folders.
fn schedule_for_restart(item: &LeftoverItem, is_folder: bool) -> bool {
    if !elevation::is_current_process_elevated() {
        return false;
    }

    if !is_folder {
        return delete_at_restart(&item.path);
    }

    // Links inside the folder are skipped, not followed; a folder that is itself a junction to
    // another drive must queue the link, never everything behind it.
    match is_reparse_point(&item.path) {
        Ok(true) => return delete_at_restart(&item.path),
        Ok(false) => {}
        Err(_) => return false,
    }

    let mut files = Vec::new();
    let mut folders = Vec::new();
    collect_contents(Path::new(&item.path), &mut files, &mut folders);

    for file in &files {
        delete_at_restart(file);
    }

    folders.sort_by_key(|f| Reverse(f.encode_utf16().count()));
    for folder in &folders {
        delete_at_restart(folder);
    }

    delete_at_restart(&item.path)
}

/// Every file and folder inside `folder`, leaving out links and anything inside them, and
/// passing over whatever cannot be read.
fn collect_contents(folder: &Path, files: &mut Vec<String>, folders: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(folder) else { return };
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else { continue };
        let attributes = metadata.file_attributes();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }

        let path = entry.path();
        let text = path.to_string_lossy().into_owned();
        if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            folders.push(text);
            collect_contents(&path, files, folders);
        } else {
            files.push(text);
        }
    }
}

fn delete_at_restart(path: &str) -> bool {
    let name = win::wide(path);
    unsafe { MoveFileExW(PCWSTR(name.as_ptr()), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }.is_ok()
}

// ---- Registry ---------------------------------------------------------------------------------

fn remove_key(item: &LeftoverItem, backup: &mut RemovalBackup) -> io::Result<RemovalOutcome> {
    let Some(key) = &item.registry_key else {
        return Ok(failed(item, "No registry key."));
    };
    if !key.exists() {
        return Ok(skipped(item, "Already gone."));
    }

    // Deleting a tree through a registry link would delete wherever the link points.
    if registry_links::has_link(key, true) {
        return Ok(link_refused(item));
    }

    if item.only_if_empty
        && let Some(open) = key.open()
    {
        let info = open.query_info()?;
        if info.sub_keys > 0 || info.values > 0 {
            return Ok(skipped(item, "Kept: something else is still in it."));
        }
    }

    let Some(file) = backup.export_key(key)? else {
        return Ok(could_not_back_up(item));
    };

    let leaf = key.leaf_name();
    let Some(parent) = key.parent().and_then(|p| p.open_writable()).filter(|_| !leaf.is_empty()) else {
        return Ok(failed(item, "Access is denied."));
    };

    match parent.delete_subkey_all(leaf) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {}
        Err(e) => return Err(e),
    }
    Ok(removed(item, "Removed (backed up first).").backed_up(file))
}

fn remove_value(item: &LeftoverItem, backup: &mut RemovalBackup) -> io::Result<RemovalOutcome> {
    let Some(location) = &item.registry_key else {
        return Ok(failed(item, "No registry key."));
    };
    let name = item.value_name.as_deref().unwrap_or_default();

    if registry_links::has_link(location, false) {
        return Ok(link_refused(item));
    }

    let Some(key) = location.open_writable() else {
        return Ok(if location.exists() { failed(item, "Access is denied.") } else { skipped(item, "Already gone.") });
    };

    if !reg_value::value_names(&key).iter().any(|n| eq_ic(n, name)) {
        return Ok(skipped(item, "Already gone."));
    }

    let Some(file) = backup.export_key(location)? else {
        return Ok(could_not_back_up(item));
    };

    match key.delete_value(name) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {}
        Err(e) => return Err(e),
    }
    Ok(removed(item, "Removed (its key was backed up first).").backed_up(file))
}

/// Takes one entry out of PATH, leaving every other entry, their order and the value's type as
/// they were, then tells running programs the environment changed.
fn remove_path_entry(item: &LeftoverItem, backup: &mut RemovalBackup) -> io::Result<RemovalOutcome> {
    let Some(location) = &item.registry_key else {
        return Ok(failed(item, "No environment key."));
    };
    if registry_links::has_link(location, false) {
        return Ok(link_refused(item));
    }

    let Some(key) = location.open_writable() else {
        return Ok(if location.exists() { failed(item, "Access is denied.") } else { skipped(item, "Already gone.") });
    };

    let Some((value, kind)) = path_value(&key) else {
        return Ok(skipped(item, "Already gone."));
    };

    let (remaining, removed_count) = environment_path::without(&value, &item.path);
    if removed_count == 0 {
        return Ok(skipped(item, "Already gone."));
    }

    let Some(file) = backup.export_key(location)? else {
        return Ok(could_not_back_up(item));
    };

    key.set_raw_value("Path", &text_value(&remaining, kind))?;
    environment_path::broadcast();

    Ok(removed(
        item,
        "Taken out of PATH; the other entries are unchanged. Programs already running keep the old PATH until restarted.",
    )
    .backed_up(file))
}

/// The key's Path value as written, variables unexpanded, with its type: None when it is
/// missing or not text.
pub(crate) fn path_value(key: &winreg::RegKey) -> Option<(String, RegType)> {
    let value = key.get_raw_value("Path").ok()?;
    match value.vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => Some((reg_value::string(&value.bytes), value.vtype)),
        _ => None,
    }
}

/// Text to write as a REG_SZ or REG_EXPAND_SZ, null-terminated as .NET's SetValue wrote it.
pub(crate) fn text_value(text: &str, kind: RegType) -> RegValue<'static> {
    let bytes: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    RegValue { bytes: Cow::Owned(bytes), vtype: kind }
}

// ---- Services, tasks and firewall rules -------------------------------------------------------

/// The key of the service named by the item. Always derived from the name, because the name is
/// what sc.exe deletes: checking one key and deleting another would check nothing.
fn service_key(name: &str) -> RegistryLocation {
    RegistryLocation::machine(&format!(r"SYSTEM\CurrentControlSet\Services\{name}"))
}

fn service_image_path(name: &str) -> Option<String> {
    if name.contains('\\') || name.contains('/') {
        return None;
    }

    let key = service_key(name).open()?;
    reg_value::get_raw_string(&key, "ImagePath")
}

/// What a task runs now, read fresh so the safety check sees the task as it is.
fn task_commands(task_path: &str) -> Vec<String> {
    scheduled_tasks::commands_of(task_path, &Cancel::none()).unwrap_or_default()
}

pub(crate) fn is_valid_service_name(name: &str) -> bool {
    !name.trim().is_empty()
        && !name.starts_with('-')
        && !name.contains(['\\', '/'])
        && !name.chars().any(char::is_control)
}

fn remove_service(item: &LeftoverItem, backup: &mut RemovalBackup) -> io::Result<RemovalOutcome> {
    let name = item.path.as_str();
    if !is_valid_service_name(name) {
        return Ok(RemovalOutcome::new(item.clone(), RemovalStatus::Refused, "Not a valid service name."));
    }
    let location = service_key(name);

    if !location.exists() {
        return Ok(skipped(item, "Already gone."));
    }
    if registry_links::has_link(&location, true) {
        return Ok(link_refused(item));
    }
    let Some(file) = backup.export_key(&location)? else {
        return Ok(could_not_back_up(item));
    };

    let sc = win::join(&win::system_directory(), "sc.exe");
    run(&sc, &["stop", name])?;

    // A service takes a moment to stop; deleting a running one only marks it for deletion.
    for _ in 0..20 {
        if !contains_ic(&run(&sc, &["query", name])?.stdout, "RUNNING") {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    let result = run(&sc, &["delete", name])?;

    Ok(if result.success() {
        removed(item, "Stopped and removed (backed up first).").backed_up(file)
    } else if result.exit_code == ERROR_SERVICE_MARKED_FOR_DELETE {
        RemovalOutcome::new(
            item.clone(),
            RemovalStatus::RemovedAtRestart,
            "Marked for deletion; it goes when Windows next restarts.",
        )
        .backed_up(file)
    } else {
        failed(item, result.combined().trim())
    })
}

fn run(file: &str, arguments: &[&str]) -> io::Result<ProcessResult> {
    process_runner::run(file, arguments, Duration::from_secs(30), &Cancel::none())
        .map_err(|e| io::Error::other(e.to_string()))
}

/// The folder and name of a task's path: "\Contoso\Updater" is "Updater" in "\Contoso".
pub(crate) fn split_task_path(path: &str) -> (&str, &str) {
    match path.rfind('\\') {
        Some(slash) if slash > 0 => (&path[..slash], &path[slash + 1..]),
        Some(slash) => (r"\", &path[slash + 1..]),
        None => (r"\", path),
    }
}

/// The Task Scheduler, connected, or None when it is not there to connect to.
pub(crate) fn task_service() -> io::Result<Option<ITaskService>> {
    let Ok(service) = (unsafe { CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_INPROC_SERVER) })
    else {
        return Ok(None);
    };

    let none = VARIANT::default();
    unsafe { service.Connect(&none, &none, &none, &none) }.map_err(com_error)?;
    Ok(Some(service))
}

/// True for the errors the Task Scheduler gives for a task or folder that is not there.
pub(crate) fn is_not_found(error: &windows::core::Error) -> bool {
    matches!(error.code().0 as u32, 0x8007_0002 | 0x8007_0003)
}

fn remove_task(item: &LeftoverItem, backup: &mut RemovalBackup) -> io::Result<RemovalOutcome> {
    let _com = com::initialize();
    let Some(service) = task_service()? else {
        return Ok(failed(item, "The Task Scheduler is unavailable."));
    };

    let (folder_path, name) = split_task_path(&item.path);

    let found: windows::core::Result<(ITaskFolder, String)> = unsafe {
        service.GetFolder(&BSTR::from(folder_path)).and_then(|folder| {
            let task = folder.GetTask(&BSTR::from(name))?;
            Ok((folder, task.Xml()?.to_string()))
        })
    };

    let (folder, xml) = match found {
        Ok(found) => found,
        Err(e) if is_not_found(&e) => return Ok(skipped(item, "Already gone.")),
        Err(e) => return Err(com_error(e)),
    };

    let Some(file) = backup.save_task(name, &xml) else {
        return Ok(could_not_back_up(item));
    };

    unsafe { folder.DeleteTask(&BSTR::from(name), 0) }.map_err(com_error)?;
    Ok(removed(item, "Removed (its definition was saved first).").backed_up(file))
}

// ---- Errors -----------------------------------------------------------------------------------

/// A COM or Win32 error as an I/O error: Win32 errors by their code, so access denied reads as
/// access denied, and anything else by its message.
pub(crate) fn com_error(error: windows::core::Error) -> io::Error {
    let code = error.code().0 as u32;
    if code & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((code & 0xFFFF) as i32)
    } else {
        io::Error::other(error.message())
    }
}

/// An error's own words, without the "(os error 5)" Rust adds to Windows' text.
pub(crate) fn error_message(error: &io::Error) -> String {
    let text = error.to_string();
    match error.raw_os_error() {
        Some(code) => text.strip_suffix(&format!(" (os error {code})")).unwrap_or(&text).trim().to_string(),
        None => text,
    }
}

/// True when the error is access being denied, which .NET raised as UnauthorizedAccessException.
pub(crate) fn is_access_denied(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_ACCESS_DENIED)
}

/// What a person is told about an item the remover could not handle.
fn friendly(error: &io::Error) -> String {
    if is_access_denied(error) {
        "Access is denied. Restart Uproot as administrator to remove this.".into()
    } else if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
        "In use by another program.".into()
    } else {
        error_message(error)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use winreg::RegKey;
    use winreg::enums::{KEY_READ, KEY_WOW64_64KEY, KEY_WRITE};

    use super::*;
    use crate::leftover_item::LeftoverConfidence;
    use crate::leftover_safety::{ProgramClaim, SafetyRules};
    use crate::registry_links::tests::{TestKey, TestRegistryLink};
    use crate::removal_restorer::{RemovalHistory, RemovalRestorer, RestoreReport};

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

    /// A pretend machine, as the C# scanner tests set one up: temporary folders stand in for
    /// Program Files, ProgramData and a profile, and a throwaway key under HKCU stands in for the
    /// registry roots. Nothing outside those is touched.
    pub(crate) struct Fixture {
        pub(crate) root: String,
        pub(crate) registry: TestKey,
        pub(crate) firewall: FakeFirewall,
    }

    impl Fixture {
        pub(crate) fn new() -> Fixture {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let unique = format!("{:x}{nanos:x}{:x}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
            let root = win::join_all(&[&std::env::temp_dir().to_string_lossy(), "uproot-tests", &unique]);

            let f = Fixture { root, registry: TestKey::new(), firewall: FakeFirewall::default() };

            for folder in [f.install_folder(), f.gadget_folder(), f.temp(), f.start_menu()] {
                fs::create_dir_all(folder).unwrap();
            }
            fs::write(f.widget_exe(), "stand-in").unwrap();
            fs::write(win::join(&f.gadget_folder(), "Gadget.exe"), "stand-in").unwrap();

            // What an uninstaller typically leaves.
            touch(&[&f.program_data(), "Contoso", "Widget", "settings.ini"]);
            touch(&[&f.program_data(), "Contoso", "Gadget", "settings.ini"]);
            touch(&[&f.roaming(), "Contoso Widget", "config.json"]);
            touch(&[&f.local(), "Contoso", "Widget Cache", "blob.bin"]);
            touch(&[&f.roaming(), "Unrelated", "keep.txt"]);

            f.key(&f.machine().child(r"Contoso\Widget")).set_value("Version", &"1.0").unwrap();
            f.key(&f.machine().child(r"Contoso\Gadget")).set_value("Version", &"2.0").unwrap();
            f.key(&f.user().child("Contoso Widget")).set_value("LastOpened", &"today").unwrap();
            let tray = format!("\"{}\" --tray", f.widget_exe());
            f.key(&f.run_key()).set_value("ContosoWidgetTray", &tray).unwrap();
            f.key(&f.run_key()).set_value("SomethingElse", &r#""C:\Elsewhere\thing.exe""#).unwrap();
            f.key(&f.entry()).set_value("DisplayName", &"Contoso Widget").unwrap();

            f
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
            RegistryLocation::current_user(&format!(r"{}\HKLM\SOFTWARE", self.registry.0))
        }
        pub(crate) fn user(&self) -> RegistryLocation {
            RegistryLocation::current_user(&format!(r"{}\HKCU\Software", self.registry.0))
        }
        pub(crate) fn run_key(&self) -> RegistryLocation {
            self.user().child(r"Microsoft\Windows\CurrentVersion\Run")
        }
        pub(crate) fn entry(&self) -> RegistryLocation {
            RegistryLocation::current_user(&format!(r"{}\Uninstall\ContosoWidget", self.registry.0))
        }
        pub(crate) fn environment_key(&self) -> RegistryLocation {
            RegistryLocation::current_user(&format!(r"{}\HKCU\Environment", self.registry.0))
        }

        pub(crate) fn key(&self, location: &RegistryLocation) -> RegKey {
            Hive::CurrentUser
                .predef()
                .create_subkey_with_flags(&location.sub_key, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
                .unwrap()
                .0
        }

        pub(crate) fn backups(&self) -> String {
            win::join(&self.root, "Backups")
        }

        pub(crate) fn safety(&self) -> LeftoverSafety {
            LeftoverSafety::new(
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
                },
                [ProgramClaim::new(
                    "Contoso Gadget",
                    vec![self.gadget_folder()],
                    vec!["Contoso Gadget".into(), "Gadget".into()],
                )],
            )
        }

        pub(crate) fn options(&self, allow_protected: bool) -> RemovalOptions {
            RemovalOptions {
                use_recycle_bin: false,
                backup_root: Some(self.backups()),
                program_name: Some("Contoso Widget".into()),
                allow_protected,
            }
        }

        pub(crate) fn remove(&self, items: &[LeftoverItem], allow_protected: bool) -> RemovalReport {
            self.remove_with(&self.safety(), items, allow_protected)
        }

        pub(crate) fn remove_with(
            &self,
            safety: &LeftoverSafety,
            items: &[LeftoverItem],
            allow_protected: bool,
        ) -> RemovalReport {
            LeftoverRemover::with_firewall(safety, &self.firewall)
                .remove(items, &self.options(allow_protected), None, &Cancel::none())
                .unwrap()
        }

        pub(crate) fn restore(&self, report: &RemovalReport) -> RestoreReport {
            let record = RemovalHistory::read(report.backup_folder.as_deref().unwrap()).unwrap();
            let safety = self.safety();
            RemovalRestorer::with_firewall(&safety, &self.firewall)
                .restore(&record, &record.restorable(), None, &Cancel::none())
                .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn touch(parts: &[&str]) {
        let path = win::join_all(parts);
        fs::create_dir_all(win::parent(&path).unwrap()).unwrap();
        fs::write(&path, "leftover").unwrap();
    }

    pub(crate) fn item(kind: LeftoverKind, path: &str) -> LeftoverItem {
        LeftoverItem::new(kind, path, LeftoverConfidence::Certain, "test")
    }

    pub(crate) fn key_item(key: &RegistryLocation) -> LeftoverItem {
        LeftoverItem { registry_key: Some(key.clone()), ..item(LeftoverKind::RegistryKey, &key.display_path()) }
    }

    pub(crate) fn value_item(key: &RegistryLocation, name: &str) -> LeftoverItem {
        LeftoverItem {
            registry_key: Some(key.clone()),
            value_name: Some(name.into()),
            ..item(LeftoverKind::RegistryValue, &key.display_path())
        }
    }

    fn status_of(report: &RemovalReport, path: &str) -> RemovalStatus {
        report.outcomes.iter().find(|o| eq_ic(&o.item.path, path)).unwrap().status
    }

    fn value_names(location: &RegistryLocation) -> Vec<String> {
        reg_value::value_names(&location.open().unwrap())
    }

    fn exists(path: &str) -> bool {
        Path::new(path).exists()
    }

    // ---- From LeftoverScannerTests: removing --------------------------------------------------

    #[test]
    fn a_service_is_checked_by_the_name_that_gets_deleted() {
        // The key says one thing, the name another: the check must follow the name, which is
        // what sc.exe deletes. Winmgmt runs svchost from System32 and must be refused.
        let f = Fixture::new();
        let forged = LeftoverItem {
            registry_key: Some(f.machine().child(r"Contoso\Widget")),
            ..item(LeftoverKind::Service, "Winmgmt")
        };

        let report = f.remove(&[forged], false);

        assert_eq!(report.outcomes[0].status, RemovalStatus::Refused);
        assert!(report.backup_folder.is_none());
    }

    #[test]
    fn removing_takes_the_selected_items_and_backs_up_registry_keys_first() {
        // The scan is not ported yet: these are the items it recommends in Moderate mode.
        let f = Fixture::new();
        let items = [
            item(LeftoverKind::Folder, &f.install_folder()),
            item(LeftoverKind::Folder, &win::join(&f.roaming(), "Contoso Widget")),
            key_item(&f.machine().child(r"Contoso\Widget")),
            key_item(&f.entry()),
            value_item(&f.run_key(), "ContosoWidgetTray"),
        ];

        let report = f.remove(&items, false);

        assert_eq!(report.failed(), 0, "{:?}", report.outcomes);
        assert_eq!(report.removed(), 5);
        assert!(!exists(&f.install_folder()));
        assert!(!exists(&win::join(&f.roaming(), "Contoso Widget")));
        assert!(!f.machine().child(r"Contoso\Widget").exists());
        assert!(!f.entry().exists());

        let run = value_names(&f.run_key());
        assert!(!run.iter().any(|n| n == "ContosoWidgetTray"));
        assert!(run.iter().any(|n| n == "SomethingElse")); // its neighbour stays

        // Someone else's things are untouched.
        assert!(exists(&f.gadget_folder()));
        assert!(exists(&win::join_all(&[&f.program_data(), "Contoso", "Gadget", "settings.ini"])));
        assert!(f.machine().child(r"Contoso\Gadget").exists());

        // Every registry removal left a .reg file that puts it back.
        let folder = report.backup_folder.clone().unwrap();
        let reg_files: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "reg"))
            .collect();
        assert_eq!(reg_files.len(), 3);
        assert!(exists(&win::join(&folder, "manifest.json")));
        assert_eq!(report.summary(), "5 removed");
    }

    #[test]
    fn a_publisher_folder_goes_only_once_it_is_empty() {
        let f = Fixture::new();
        let publisher_path = win::join(&f.program_data(), "Contoso");
        let publisher = LeftoverItem { only_if_empty: true, ..item(LeftoverKind::Folder, &publisher_path) };
        let widget = item(LeftoverKind::Folder, &win::join(&publisher_path, "Widget"));

        let report = f.remove(&[publisher.clone(), widget], false);

        // Gadget's folder is still in there, so the publisher folder stays.
        assert_eq!(status_of(&report, &publisher_path), RemovalStatus::Skipped);
        assert_eq!(report.summary(), "1 removed, 1 skipped");
        assert!(exists(&publisher_path));

        fs::remove_dir_all(win::join(&publisher_path, "Gadget")).unwrap();
        f.remove(&[publisher], false);

        assert!(!exists(&publisher_path));
    }

    #[test]
    fn a_tampered_list_still_cannot_reach_a_protected_location() {
        // Items that never came from a scan: the remover re-checks everything itself.
        let f = Fixture::new();
        let forged = [item(LeftoverKind::Folder, &f.program_data()), item(LeftoverKind::Folder, &f.gadget_folder())];

        let report = f.remove(&forged, false);

        assert!(report.outcomes.iter().all(|o| o.status == RemovalStatus::Refused));
        assert!(exists(&f.program_data()));
        assert!(exists(&f.gadget_folder()));
        assert_eq!(report.summary(), "0 removed, 2 could not be removed");
    }

    #[test]
    fn a_junction_is_removed_as_a_link_and_its_target_survives() {
        let f = Fixture::new();
        let target = win::join(&f.root, "Precious");
        touch(&[&target, "keep.txt"]);

        let link = win::join(&f.roaming(), "Contoso Widget Link");
        let cmd = win::join(&win::system_directory(), "cmd.exe");
        let made = std::process::Command::new(cmd).args(["/d", "/c", "mklink", "/J", &link, &target]).output().unwrap();
        assert!(made.status.success());
        assert!(directory_exists(&link));

        let item = LeftoverItem { confidence: LeftoverConfidence::Likely, ..item(LeftoverKind::Folder, &link) };

        // Even with the Recycle Bin allowed, a link is never handed to the shell.
        let safety = f.safety();
        let options = RemovalOptions { use_recycle_bin: true, backup_root: Some(f.backups()), ..Default::default() };
        let report = LeftoverRemover::new(&safety).remove(&[item], &options, None, &Cancel::none()).unwrap();

        assert_eq!(report.outcomes[0].status, RemovalStatus::Removed);
        assert_eq!(report.outcomes[0].message, "Removed the link; what it pointed to was left alone.");
        assert!(!directory_exists(&link));
        assert!(exists(&win::join(&target, "keep.txt")));
    }

    #[test]
    fn already_removed_items_are_skipped_not_failed() {
        let f = Fixture::new();
        let gone = item(LeftoverKind::Folder, &win::join(&f.roaming(), "Never Existed"));
        let gone_key = key_item(&f.user().child("Never Existed"));
        let gone_value = value_item(&f.run_key(), "NeverExisted");

        let report = f.remove(&[gone, gone_key, gone_value], false);

        assert!(report.outcomes.iter().all(|o| o.status == RemovalStatus::Skipped && o.message == "Already gone."));
        assert!(report.backup_folder.is_none());
    }

    #[test]
    fn a_protected_item_goes_only_once_protection_is_turned_off() {
        let f = Fixture::new();
        let folder = win::join_all(&[&f.program_data(), "Contoso", "Gadget"]);
        let item = LeftoverItem {
            confidence: LeftoverConfidence::Likely,
            protected_because: Some("Matches Contoso Gadget, which is still installed, more closely.".into()),
            ..item(LeftoverKind::Folder, &folder)
        };

        assert_eq!(f.remove(std::slice::from_ref(&item), false).outcomes[0].status, RemovalStatus::Refused);
        assert!(exists(&folder));

        let outcome = &f.remove(&[item], true).outcomes[0];

        assert_eq!(outcome.status, RemovalStatus::Removed);
        assert!(outcome.overridden);
        assert_eq!(
            outcome.message,
            "Deleted. It was protected (Matches Contoso Gadget, which is still installed, more closely.); you chose to remove it."
        );
        assert!(!exists(&folder));
    }

    #[test]
    fn turning_protection_off_never_reaches_what_is_kept_always_or_newly_protected() {
        let f = Fixture::new();
        let always = LeftoverItem {
            protected_because: Some("forged".into()),
            kept_always: true,
            ..item(LeftoverKind::Folder, &win::join_all(&[&f.program_data(), "Contoso", "Widget"]))
        };

        // Not protected when the list was made, protected now: nobody has seen why.
        let newly = item(LeftoverKind::Folder, &f.gadget_folder());

        // A standard folder is absolute however the item is marked.
        let standard = LeftoverItem {
            protected_because: Some("forged as overridable".into()),
            ..item(LeftoverKind::Folder, &f.program_data())
        };

        let report = f.remove(&[always, newly, standard], true);

        assert!(report.outcomes.iter().all(|o| o.status == RemovalStatus::Refused));
        assert!(exists(&win::join_all(&[&f.program_data(), "Contoso", "Widget"])));
        assert!(exists(&f.gadget_folder()));
        assert!(exists(&f.program_data()));
    }

    #[test]
    fn another_programs_folder_can_be_removed_on_purpose_with_protection_off() {
        let f = Fixture::new();

        // Gadget's folder is protected, but by a judgement a person may overrule.
        let verdict = f.safety().judge_path(&f.gadget_folder()).unwrap();
        assert!(!verdict.absolute);

        let gadget = LeftoverItem {
            confidence: LeftoverConfidence::Likely,
            protected_because: Some(verdict.reason),
            ..item(LeftoverKind::Folder, &f.gadget_folder())
        };

        assert!(gadget.can_override());
        assert_eq!(f.remove(&[gadget], true).outcomes[0].status, RemovalStatus::Removed);
        assert!(!exists(&f.gadget_folder()));
    }

    #[test]
    fn overriding_protection_never_takes_a_program_that_was_not_named() {
        let f = Fixture::new();
        let parent = win::join(&f.program_files(), "Contoso");
        let safety = LeftoverSafety::new(
            SafetyRules { protected_folders: vec![f.program_files(), f.program_data()], ..Default::default() },
            [
                ProgramClaim::new("Contoso Gadget", vec![f.gadget_folder()], vec!["Contoso Gadget".into()]),
                ProgramClaim::new("Contoso Widget", vec![f.install_folder()], vec!["Contoso Widget".into()]),
            ],
        );

        let verdict = safety.judge_path(&parent).unwrap();
        assert!(verdict.reason.contains("Contoso Gadget"));
        assert!(verdict.reason.contains("Contoso Widget"));

        // Shown as holding only Gadget — say Widget was installed after the scan.
        let item = LeftoverItem {
            confidence: LeftoverConfidence::Possible,
            protected_because: Some("Contains Contoso Gadget, which is still installed.".into()),
            ..item(LeftoverKind::Folder, &parent)
        };

        let outcome = &f.remove_with(&safety, &[item], true).outcomes[0];

        assert_eq!(outcome.status, RemovalStatus::Refused);
        assert!(outcome.message.contains("Contoso Widget"), "{}", outcome.message);
        assert!(outcome.message.ends_with("was not named when you chose to remove it, so it was left alone."));
        assert!(exists(&f.install_folder()));
    }

    #[test]
    fn a_path_entry_is_matched_by_its_text_not_by_what_it_expands_to() {
        // %TMP% or %TEMP% already leads to the test's folders, so the second entry can name the
        // same folder through a variable without this test setting one: changing the process
        // environment while other tests read it can crash the test run.
        let f = Fixture::new();
        let bin = win::join(&f.install_folder(), "bin");
        let temp = std::env::temp_dir().to_string_lossy().trim_end_matches('\\').to_string();
        let Some(variable) = ["TMP", "TEMP"]
            .into_iter()
            .find(|v| std::env::var(v).is_ok_and(|value| crate::path_rules::same_path(&value, &temp)))
        else {
            panic!("neither TMP nor TEMP leads to {temp}");
        };
        let rest = crate::text::strip_prefix_ic(&f.install_folder(), &temp).map(str::to_string).unwrap();
        let through_variable = format!(r"%{variable}%{rest}\bin");

        let environment = f.key(&f.environment_key());
        let value = format!(r"{bin};{through_variable}");
        environment.set_raw_value("Path", &text_value(&value, RegType::REG_EXPAND_SZ)).unwrap();

        let literal = LeftoverItem {
            registry_key: Some(f.environment_key()),
            value_name: Some("Path".into()),
            ..item(LeftoverKind::PathEntry, &bin)
        };

        let status = f.remove(&[literal], false).outcomes[0].status;

        assert_eq!(status, RemovalStatus::Removed);
        let (left, kind) = path_value(&f.environment_key().open().unwrap()).unwrap();
        assert_eq!(left, through_variable);
        assert_eq!(kind, RegType::REG_EXPAND_SZ);
    }

    #[test]
    fn a_key_holding_a_registry_link_is_never_deleted_or_written_through() {
        let f = Fixture::new();
        let target = f.user().child("Link Target");
        f.key(&target).set_value("Precious", &"keep").unwrap();

        let container = f.user().child("Contoso Widget");
        let link = container.child("Shortcut");
        let _link = TestRegistryLink::create(&link, &target);

        assert!(registry_links::has_link(&link, false));
        assert!(registry_links::has_link(&container, true));
        assert!(!registry_links::has_link(&container, false));

        let key = LeftoverItem { confidence: LeftoverConfidence::Likely, ..key_item(&container) };
        let value = LeftoverItem { confidence: LeftoverConfidence::Likely, ..value_item(&link, "Precious") };

        let report = f.remove(&[key, value], false);

        assert!(report.outcomes.iter().all(|o| o.status == RemovalStatus::Refused));
        assert!(report.outcomes[0].message.starts_with("A registry link is on the way to it or inside it"));
        assert_eq!(target.open().unwrap().get_value::<String, _>("Precious").unwrap(), "keep");
    }

    // ---- Beyond the C# tests ------------------------------------------------------------------

    #[test]
    fn a_key_that_goes_only_if_empty_waits_for_its_contents() {
        let f = Fixture::new();
        let contoso = f.machine().child("Contoso");
        let publisher = LeftoverItem { only_if_empty: true, ..key_item(&contoso) };
        let widget = key_item(&contoso.child("Widget"));

        let report = f.remove(&[publisher.clone(), widget], false);

        // Deepest and only-if-empty last: Widget went, Gadget is still in there.
        assert_eq!(report.outcomes[0].item.registry_key.as_ref(), Some(&contoso.child("Widget")));
        assert_eq!(report.outcomes[1].status, RemovalStatus::Skipped);
        assert!(contoso.exists());

        Hive::CurrentUser.predef().delete_subkey_all(&contoso.child("Gadget").sub_key).unwrap();
        assert_eq!(f.remove(&[publisher], false).outcomes[0].status, RemovalStatus::Removed);
        assert!(!contoso.exists());
    }

    #[test]
    fn a_deleted_file_goes_outright_and_read_only_is_no_obstacle() {
        let f = Fixture::new();
        let file = win::join_all(&[&f.roaming(), "Contoso Widget", "config.json"]);
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();

        let outcome = &f.remove(&[item(LeftoverKind::File, &file)], false).outcomes[0];

        assert_eq!(outcome.status, RemovalStatus::Removed);
        assert_eq!(outcome.message, "Deleted.");
        assert!(!outcome.recycled);
        assert!(!exists(&file));
    }

    #[test]
    fn firewall_rules_that_are_gone_or_shared_are_left() {
        let f = Fixture::new();
        f.firewall.rules.lock().unwrap().extend([
            FirewallRuleInfo {
                name: "Shared name".into(),
                application_name: Some(f.widget_exe()),
                ..Default::default()
            },
            // Removal goes by name, and this one is tied to no program at all.
            FirewallRuleInfo { name: "Shared name".into(), ..Default::default() },
        ]);

        let report = f
            .remove(&[item(LeftoverKind::FirewallRule, "Shared name"), item(LeftoverKind::FirewallRule, "Gone")], true);

        assert_eq!(report.outcomes[0].status, RemovalStatus::Refused);
        assert_eq!(report.outcomes[1].status, RemovalStatus::Skipped);
        assert_eq!(f.firewall.rules.lock().unwrap().len(), 2);
    }

    #[test]
    fn stopping_writes_what_went_and_says_so() {
        let f = Fixture::new();
        let cancel = Cancel::new();
        let items = [
            item(LeftoverKind::Folder, &f.install_folder()),
            item(LeftoverKind::Folder, &win::join(&f.roaming(), "Contoso Widget")),
        ];

        let progress = |message: &str| {
            if message.starts_with("Removing") {
                cancel.cancel();
            }
        };
        let result = LeftoverRemover::with_firewall(&f.safety(), &f.firewall).remove(
            &items,
            &f.options(false),
            Some(&progress),
            &cancel,
        );

        assert_eq!(result.unwrap_err(), Cancelled);

        // The first went, and is on record; the second was never touched.
        let backups: Vec<_> = fs::read_dir(f.backups()).unwrap().flatten().collect();
        assert_eq!(backups.len(), 1);
        let record = RemovalHistory::read(backups[0].path().to_str().unwrap()).unwrap();
        assert_eq!(record.manifest.items.len(), 1);
        assert_eq!(record.manifest.items[0].status, "Removed");
        assert_ne!(exists(&f.install_folder()), exists(&win::join(&f.roaming(), "Contoso Widget")));
    }

    #[test]
    fn task_paths_split_into_folder_and_name() {
        assert_eq!(split_task_path(r"\Contoso\Updater"), (r"\Contoso", "Updater"));
        assert_eq!(split_task_path(r"\Updater"), (r"\", "Updater"));
        assert_eq!(split_task_path("Updater"), (r"\", "Updater"));
        assert_eq!(split_task_path(r"\A\B\C"), (r"\A\B", "C"));
    }

    #[test]
    fn errors_read_as_the_csharp_version_worded_them() {
        assert_eq!(
            friendly(&io::Error::from_raw_os_error(5)),
            "Access is denied. Restart Uproot as administrator to remove this."
        );
        assert_eq!(friendly(&io::Error::from_raw_os_error(32)), "In use by another program.");
        assert_eq!(
            friendly(&io::Error::other("Could not create a backup folder.")),
            "Could not create a backup folder."
        );
        assert!(!friendly(&io::Error::from_raw_os_error(145)).contains("os error"));

        let denied = windows::core::Error::from_hresult(windows::core::HRESULT(0x8007_0005_u32 as i32));
        assert!(is_access_denied(&com_error(denied)));
    }

    #[test]
    fn invalid_service_names_are_rejected() {
        assert!(is_valid_service_name("MyService"));
        assert!(!is_valid_service_name(""));
        assert!(!is_valid_service_name("   "));
        assert!(!is_valid_service_name("-delete"));
        assert!(!is_valid_service_name(r"Foo\Bar"));
        assert!(!is_valid_service_name("Foo/Bar"));
        assert!(!is_valid_service_name("Foo\nBar"));
    }
}
