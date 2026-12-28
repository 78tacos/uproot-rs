//! Puts back what a removal took, from its backup folder and the Recycle Bin.
//!
//! A backup made without administrator rights lives in the account's own profile, where a
//! program running without those rights could have changed it. That does not matter for the
//! account's own things, which it could change anyway. It matters for machine-wide ones: an
//! elevated restore writes into HKLM and re-creates services, firewall rules and tasks. Those are
//! restored while elevated only from a backup in the admin tree under ProgramData, where every
//! folder from the root down is still locked against standard accounts.
//!
//! Backups are read once, checked, and applied from what was checked: registry data is written
//! through the registry API from the parsed file, never by handing the file to reg.exe, which
//! would read it again. Files are never moved back while elevated at all — the Recycle Bin and the
//! path they return to are both the account's to change, so a move run as administrator could be
//! steered anywhere; a restore without administrator rights, or Explorer's own Restore, puts them
//! back instead. And every item must pass the same safety checks a removal would have applied: a
//! backup is never a way to write what a removal could not have touched.

use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;

use chrono::{TimeDelta, Utc};
use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TASK_LOGON_TYPE};
use windows::Win32::System::Variant::VARIANT;
use windows::core::BSTR;
use winreg::RegKey;
use winreg::enums::{KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, RegType};

use crate::backup_trust;
use crate::cancel::{Cancel, Cancelled};
use crate::com;
use crate::elevation;
use crate::environment_path;
use crate::firewall::{Firewall, FirewallRuleInfo, WindowsFirewall};
use crate::leftover_item::LeftoverKind;
use crate::leftover_remover::{
    RemovalStatus, com_error, error_message, is_access_denied, is_not_found, is_valid_service_name, path_value,
    split_task_path, task_service, text_value,
};
use crate::leftover_safety::{self, LeftoverSafety};
use crate::path_rules;
use crate::recycle_bin::{self, RecycledItem};
use crate::reg_file::{self, RegFile, RegFileValue};
use crate::reg_value;
use crate::registry_links;
use crate::registry_location::{Hive, RegistryLocation};
use crate::removal_backup::{self, ManifestItem, RemovalManifest, directory_exists, file_exists};
use crate::text::{eq_ic, starts_with_ic};
use crate::user_profiles;
use crate::win;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// A past removal, as its backup folder records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalRecord {
    pub folder: String,
    pub manifest: RemovalManifest,
}

impl RemovalRecord {
    pub fn new(folder: impl Into<String>, manifest: RemovalManifest) -> RemovalRecord {
        RemovalRecord { folder: folder.into(), manifest }
    }

    /// The backup folder's own name.
    pub fn name(&self) -> &str {
        self.folder.rsplit(['\\', '/']).next().unwrap_or(&self.folder)
    }

    pub fn title(&self) -> &str {
        self.manifest.program.as_deref().unwrap_or(self.name())
    }

    /// The items that went, at once or at the next restart.
    pub fn removed(&self) -> Vec<ManifestItem> {
        self.manifest
            .items
            .iter()
            .filter(|i| matches!(i.parsed_status(), Some(RemovalStatus::Removed | RemovalStatus::RemovedAtRestart)))
            .cloned()
            .collect()
    }

    /// Items there is something to put back from: a backup file, the Recycle Bin, or the PATH
    /// entry itself.
    pub fn restorable(&self) -> Vec<ManifestItem> {
        self.removed().into_iter().filter(RemovalRestorer::can_try).collect()
    }

    /// The first manifests did not record which backup belongs to which item.
    pub fn is_old_format(&self) -> bool {
        self.manifest.format < RemovalManifest::CURRENT_FORMAT
    }
}

/// The removals Uproot, or WGUpdater before it, has backed up, newest first.
pub struct RemovalHistory;

impl RemovalHistory {
    /// Removals backed up in `root`, or by default in every place this account's backups go: its
    /// profile, for removals made without administrator rights, and its folder in the admin tree
    /// under ProgramData, for those made as administrator. Both of WGUpdater's places are read as
    /// well, for removals made before the uninstaller became Uproot.
    pub fn list(root: Option<&str>) -> Vec<RemovalRecord> {
        let roots: Vec<String> = match root {
            Some(root) => vec![root.to_string()],
            None => {
                let sid = elevation::current_user_sid();
                [
                    Some(removal_backup::default_root()),
                    sid.as_deref().map(backup_trust::admin_folder_for),
                    Some(removal_backup::legacy_default_root()),
                    sid.as_deref().map(backup_trust::legacy_admin_folder_for),
                ]
                .into_iter()
                .flatten()
                .collect()
            }
        };

        let mut records = Vec::new();

        for folder_root in roots {
            if !directory_exists(&folder_root) {
                continue;
            }

            let Ok(entries) = fs::read_dir(&folder_root) else { continue };
            for entry in entries {
                // Anything unreadable ends this root with what was found so far.
                let Ok(entry) = entry else { break };
                let Ok(metadata) = entry.metadata() else { continue };

                // Folders only, and never a link to one, hidden or not.
                let attributes = metadata.file_attributes();
                if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    continue;
                }

                if let Some(record) = Self::read(&entry.path().to_string_lossy()) {
                    records.push(record);
                }
            }
        }

        // Newest first; a stable sort, as LINQ's OrderByDescending is.
        records.sort_by_key(|r| std::cmp::Reverse(r.manifest.removed_at));
        records
    }

    /// The removal backed up in `folder`, if its manifest can be read.
    pub fn read(folder: &str) -> Option<RemovalRecord> {
        let full_folder = win::full_path(folder)?;
        if !plain_dir_exists(&full_folder) {
            return None;
        }

        let file = win::join(&full_folder, removal_backup::MANIFEST_NAME);
        if !plain_file_exists(&file) {
            return None;
        }

        let text = reg_file::decode(&fs::read(&file).ok()?);
        let manifest = RemovalManifest::from_json(&text).ok()??;
        Some(RemovalRecord::new(full_folder, manifest))
    }

    /// A record by folder name, "latest", or a unique prefix of the name.
    pub fn find<'r>(records: &'r [RemovalRecord], query: &str) -> Option<&'r RemovalRecord> {
        let query = query.trim();
        if query.is_empty() {
            return None;
        }
        if eq_ic(query, "latest") {
            return records.first();
        }

        if let Some(exact) = records.iter().find(|r| eq_ic(r.name(), query) || eq_ic(&r.folder, query)) {
            return Some(exact);
        }

        let mut matches = records.iter().filter(|r| starts_with_ic(r.name(), query));
        match (matches.next(), matches.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestoreStatus {
    Restored,
    /// Put back, but Windows only picks it up after a restart: a service.
    RestoredNeedsRestart,
    /// Already back, or nothing to restore it from.
    Skipped,
    /// Not restored, on purpose: the backup cannot be trusted for it, or it would breach the
    /// safety policy.
    Refused,
    Failed,
}

impl RestoreStatus {
    /// The name the C# version used.
    pub fn as_str(self) -> &'static str {
        match self {
            RestoreStatus::Restored => "Restored",
            RestoreStatus::RestoredNeedsRestart => "RestoredNeedsRestart",
            RestoreStatus::Skipped => "Skipped",
            RestoreStatus::Refused => "Refused",
            RestoreStatus::Failed => "Failed",
        }
    }
}

impl std::fmt::Display for RestoreStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub item: ManifestItem,
    pub status: RestoreStatus,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub outcomes: Vec<RestoreOutcome>,
}

impl RestoreReport {
    fn count(&self, statuses: &[RestoreStatus]) -> usize {
        self.outcomes.iter().filter(|o| statuses.contains(&o.status)).count()
    }

    pub fn restored(&self) -> usize {
        self.count(&[RestoreStatus::Restored, RestoreStatus::RestoredNeedsRestart])
    }

    pub fn needs_restart(&self) -> usize {
        self.count(&[RestoreStatus::RestoredNeedsRestart])
    }

    pub fn not_restored(&self) -> usize {
        self.count(&[RestoreStatus::Refused, RestoreStatus::Failed])
    }

    pub fn skipped(&self) -> usize {
        self.count(&[RestoreStatus::Skipped])
    }

    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} restored", self.restored())];
        if self.needs_restart() > 0 {
            parts.push(format!("{} after a restart", self.needs_restart()));
        }
        if self.skipped() > 0 {
            parts.push(format!("{} skipped", self.skipped()));
        }
        if self.not_restored() > 0 {
            parts.push(format!("{} not restored", self.not_restored()));
        }
        parts.join(", ")
    }
}

/// Puts back what a removal took, judging every item as a removal would have.
pub struct RemovalRestorer<'a> {
    safety: &'a LeftoverSafety,
    firewall: &'a dyn Firewall,
}

impl<'a> RemovalRestorer<'a> {
    /// A restorer working on the real Windows Firewall.
    pub fn new(safety: &'a LeftoverSafety) -> RemovalRestorer<'a> {
        RemovalRestorer { safety, firewall: WindowsFirewall::instance() }
    }

    pub fn with_firewall(safety: &'a LeftoverSafety, firewall: &'a dyn Firewall) -> RemovalRestorer<'a> {
        RemovalRestorer { safety, firewall }
    }

    /// Whether there is anything to put the item back from.
    pub fn can_try(item: &ManifestItem) -> bool {
        match item.parsed_kind() {
            None => false,
            Some(LeftoverKind::File | LeftoverKind::Folder) => item.recycled,
            Some(LeftoverKind::PathEntry) => item.registry_key.is_some(),
            Some(_) => item.backup.is_some(),
        }
    }

    /// Puts the items back, files first so a service or task comes back to find its program.
    pub fn restore(
        &self,
        record: &RemovalRecord,
        items: &[ManifestItem],
        progress: Option<&dyn Fn(&str)>,
        cancel: &Cancel,
    ) -> Result<RestoreReport, Cancelled> {
        let elevated = elevation::is_current_process_elevated();
        let locked = elevated && backup_trust::is_trusted(&record.folder);
        let mut outcomes = Vec::new();

        // Other accounts' hives are loaded only for a backup that is trusted: for any other, the
        // items in them are refused anyway, and loading a hive gives its owner a temporary
        // profile if they sign in meanwhile.
        let mounted_keys: Vec<RegistryLocation> = if locked {
            items
                .iter()
                .filter_map(|i| i.registry_key.as_deref().and_then(RegistryLocation::parse))
                .filter(|k| k.hive == Hive::Users && user_profiles::is_mount_name(&k.sub_key))
                .collect()
        } else {
            Vec::new()
        };
        let mount_names: Vec<&str> =
            mounted_keys.iter().map(|k| k.sub_key.split('\\').next().unwrap_or_default()).collect();
        let _mounts = (!mount_names.is_empty()).then(|| user_profiles::mount_by_name(mount_names));

        // The reverse of removal: files first, so a service or task comes back to find its program.
        let mut ordered: Vec<&ManifestItem> = items.iter().collect();
        ordered.sort_by_key(|i| order(i.parsed_kind()));

        for item in ordered {
            cancel.check()?;
            if let Some(progress) = progress {
                progress(&format!("Restoring {}", item.display_path.as_deref().unwrap_or(&item.path)));
            }

            let outcome = self.restore_one(record, item, elevated, locked).unwrap_or_else(|e| RestoreOutcome {
                item: item.clone(),
                status: RestoreStatus::Failed,
                message: friendly(&e),
            });
            outcomes.push(outcome);
        }

        Ok(RestoreReport { outcomes })
    }

    fn restore_one(
        &self,
        record: &RemovalRecord,
        item: &ManifestItem,
        elevated: bool,
        locked: bool,
    ) -> io::Result<RestoreOutcome> {
        if !matches!(item.parsed_status(), Some(RemovalStatus::Removed | RemovalStatus::RemovedAtRestart)) {
            return Ok(skip(item, "It was not removed."));
        }

        let Some(kind) = item.parsed_kind() else {
            return Ok(refuse(item, "Not a kind of item this version knows."));
        };
        if !Self::can_try(item) {
            return Ok(skip(item, "There is nothing to restore it from."));
        }

        if elevated && matches!(kind, LeftoverKind::File | LeftoverKind::Folder) {
            return Ok(refuse(item, FILES_WHILE_ELEVATED));
        }

        if elevated && is_machine_wide(item, kind) && !locked {
            return Ok(refuse(item, UNTRUSTED_WHILE_ELEVATED));
        }

        // Writing through a registry link would write wherever the link points.
        let target = match kind {
            LeftoverKind::Service => Some(service_key(&item.path)),
            LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::PathEntry => {
                item.registry_key.as_deref().and_then(RegistryLocation::parse)
            }
            _ => None,
        };
        if let Some(target) = target
            && registry_links::has_link(&target, false)
        {
            return Ok(refuse(
                item,
                "A registry link is on the way to where it would go back, so it was not restored.",
            ));
        }

        match kind {
            LeftoverKind::File | LeftoverKind::Folder => self.restore_recycled(record, item),
            LeftoverKind::RegistryKey => self.restore_key(record, item),
            LeftoverKind::RegistryValue => self.restore_value(record, item),
            LeftoverKind::PathEntry => self.restore_path_entry(item),
            LeftoverKind::Service => self.restore_service(record, item),
            LeftoverKind::ScheduledTask => self.restore_task(record, item),
            LeftoverKind::FirewallRule => self.restore_firewall_rules(record, item),
        }
    }

    // ---- Files --------------------------------------------------------------------------------

    /// Moves a file or folder back from this account's own Recycle Bin. Only ever runs without
    /// administrator rights, so it can do nothing the account could not do itself.
    fn restore_recycled(&self, record: &RemovalRecord, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        if !item.recycled {
            return Ok(skip(item, "It was deleted outright rather than sent to the Recycle Bin."));
        }

        let Some(path) =
            path_rules::normalize(&item.path).filter(|p| !self.safety.judge_path(p).is_some_and(|v| v.absolute))
        else {
            return Ok(refuse(item, "Not somewhere a leftover could have been."));
        };

        if file_exists(&path) || directory_exists(&path) {
            return Ok(skip(item, "Something is already there."));
        }

        // This account's bin, whatever the manifest says: another account's could not be read
        // anyway, and the manifest is not the thing to trust about it.
        let Some(sid) = elevation::current_user_sid() else {
            return Ok(fail(item, "Could not tell whose Recycle Bin to look in."));
        };

        let when = item.at.unwrap_or(record.manifest.removed_at).with_timezone(&Utc);
        let found = recycle_bin::find_deleted_from(&path, &sid)
            .into_iter()
            .map(|r| ((r.deleted_at - when).abs(), r))
            .filter(|(apart, _)| *apart < TimeDelta::minutes(30))
            .min_by_key(|(apart, _)| *apart);

        let Some((_, found)) = found else {
            return Ok(fail(item, "It is no longer in the Recycle Bin; it may have been emptied."));
        };

        recycle_bin::restore(&RecycledItem { original_path: path, ..found }).map_err(io::Error::other)?;
        Ok(restored(item, "Moved back from the Recycle Bin."))
    }

    // ---- Registry -----------------------------------------------------------------------------

    fn restore_key(&self, record: &RemovalRecord, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        let Some(key) = item.registry_key.as_deref().and_then(RegistryLocation::parse) else {
            return Ok(refuse(item, "The backup does not say which key it is."));
        };

        let reg = match read_backup(record, item, &key)? {
            Ok(reg) => reg,
            Err(problem) => return Ok(refuse(item, problem)),
        };

        // An event log source is judged by the message files it would get back, which only the
        // backup can say: the key itself is gone.
        let verdict = match leftover_safety::event_log_source_of(&key) {
            Some((log, name)) => self.safety.judge_event_log_source(&log, &name, &message_files(&reg, &key)),
            None => self.safety.judge_registry_key(&key),
        };

        if let Some(verdict) = verdict.filter(|v| v.absolute) {
            return Ok(refuse(item, verdict.reason));
        }
        if key.exists() {
            return Ok(skip(item, "The key is there already."));
        }

        reg.write_within(&key).map_err(io::Error::other)?;
        Ok(restored(item, "Put back from its backup."))
    }

    fn restore_value(&self, record: &RemovalRecord, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        let Some(key) = item.registry_key.as_deref().and_then(RegistryLocation::parse) else {
            return Ok(refuse(item, "The backup does not say which key it is."));
        };
        if let Some(verdict) = self.safety.judge_registry_value(&key, item.value_name.as_deref()).filter(|v| v.absolute)
        {
            return Ok(refuse(item, verdict.reason));
        }

        let reg = match read_backup(record, item, &key)? {
            Ok(reg) => reg,
            Err(problem) => return Ok(refuse(item, problem)),
        };

        let name = item.value_name.as_deref().unwrap_or_default();
        let Some(value) = reg.find_value(&key, name).filter(|v| v.data.is_some()) else {
            return Ok(fail(item, "The value is not in its backup."));
        };

        let open = open_or_create(&key)?;
        if reg_value::value_names(&open).iter().any(|n| eq_ic(n, name)) {
            return Ok(skip(item, "The value is there already."));
        }

        RegFile::write(&open, &RegFileValue { name: name.to_string(), data: value.data.clone() })
            .map_err(io::Error::other)?;
        Ok(restored(item, "Put back from its backup."))
    }

    fn restore_path_entry(&self, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        let Some(key) = item.registry_key.as_deref().and_then(RegistryLocation::parse) else {
            return Ok(refuse(item, "The backup does not say which variable it was in."));
        };
        let value_name = item.value_name.as_deref().unwrap_or("Path");
        if let Some(verdict) = self.safety.judge_path_entry(&key, Some(value_name), &item.path).filter(|v| v.absolute) {
            return Ok(refuse(item, verdict.reason));
        }

        let open = open_or_create(&key)?;

        let (current, kind) = match open.get_raw_value("Path") {
            Err(_) => (None, RegType::REG_EXPAND_SZ),
            Ok(_) => match path_value(&open) {
                Some((value, kind)) => (Some(value), kind),
                None => return Ok(fail(item, "PATH is not stored as text here.")),
            },
        };

        let updated = environment_path::with(current.as_deref(), &item.path);
        if current.as_deref() == Some(updated.as_str()) {
            return Ok(skip(item, "It is on PATH already."));
        }

        open.set_raw_value("Path", &text_value(&updated, kind))?;
        environment_path::broadcast();
        Ok(restored(item, "Added back to the end of PATH."))
    }

    // ---- Services, tasks, firewall rules ------------------------------------------------------

    /// A service comes back from its key's export, judged like a removal would judge it: by the
    /// program the restored ImagePath would run. Windows loads it at the next restart.
    fn restore_service(&self, record: &RemovalRecord, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        let name = item.path.as_str();
        if !is_valid_service_name(name) {
            return Ok(refuse(item, "Not a valid service name."));
        }

        let key = service_key(name);

        let reg = match read_backup(record, item, &key)? {
            Ok(reg) => reg,
            Err(problem) => return Ok(refuse(item, problem)),
        };

        let image_path = reg.find_value(&key, "ImagePath").and_then(RegFileValue::as_str);
        if let Some(verdict) = self.safety.judge_service(name, image_path).filter(|v| v.absolute) {
            return Ok(refuse(item, verdict.reason));
        }

        if key.exists() {
            return Ok(skip(item, "The service is there already."));
        }

        reg.write_within(&key).map_err(io::Error::other)?;
        Ok(RestoreOutcome {
            item: item.clone(),
            status: RestoreStatus::RestoredNeedsRestart,
            message: "Its registration is back; Windows loads it at the next restart.".into(),
        })
    }

    fn restore_task(&self, record: &RemovalRecord, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        let path = item.path.as_str();
        if !path.starts_with('\\') || path.contains("..") || path.ends_with('\\') {
            return Ok(refuse(item, "Not a valid task path."));
        }

        let Some(file) = backup_file(record, item) else {
            return Ok(fail(item, "Its saved definition is missing."));
        };
        let xml = reg_file::decode(&fs::read(&file)?);
        let definition = TaskDefinition::parse(&xml).map_err(io::Error::other)?;

        // Judged as a removal would judge it: by where it lives and what it runs.
        if let Some(verdict) = self.safety.judge_task(path, &definition.commands).filter(|v| v.absolute) {
            return Ok(refuse(item, verdict.reason));
        }

        // A task that stored a password cannot be recreated without it.
        let Some(logon_type) = definition.logon_type else {
            return Ok(fail(
                item,
                format!(
                    "This task ran with a stored password. Import {} in Task Scheduler to put it back.",
                    win::file_name(&file)
                ),
            ));
        };

        let _com = com::initialize();
        let Some(service) = task_service()? else {
            return Ok(fail(item, "The Task Scheduler is unavailable."));
        };

        let (folder_path, name) = split_task_path(path);
        let folder = ensure_task_folder(&service, folder_path).map_err(com_error)?;

        match unsafe { folder.GetTask(&BSTR::from(name)) } {
            Ok(_) => return Ok(skip(item, "A task by that name is there already.")),
            Err(e) if is_not_found(&e) => {}
            Err(e) => return Err(com_error(e)),
        }

        const TASK_CREATE: i32 = 2;
        let none = VARIANT::default();
        unsafe {
            folder.RegisterTask(
                &BSTR::from(name),
                &BSTR::from(xml.as_str()),
                TASK_CREATE,
                &none,
                &none,
                TASK_LOGON_TYPE(logon_type),
                &none,
            )
        }
        .map_err(com_error)?;
        Ok(restored(item, "Registered again from its saved definition."))
    }

    fn restore_firewall_rules(&self, record: &RemovalRecord, item: &ManifestItem) -> io::Result<RestoreOutcome> {
        let Some(file) = backup_file(record, item) else {
            return Ok(fail(item, "Its saved rules are missing."));
        };

        let text = reg_file::decode(&fs::read(&file)?);
        let rules: Vec<FirewallRuleInfo> = serde_json::from_str::<Option<Vec<FirewallRuleInfo>>>(&text)
            .map_err(|e| io::Error::other(e.to_string()))?
            .unwrap_or_default();

        if rules.is_empty() || rules.iter().any(|r| !eq_ic(&r.name, &item.path)) {
            return Ok(refuse(item, "The saved rules do not match this item."));
        }

        if let Some(verdict) = self.safety.judge_firewall_rules(&rules).filter(|v| v.absolute) {
            return Ok(refuse(item, verdict.reason));
        }

        let existing = self.firewall.read_all(&Cancel::none()).map_err(io::Error::other)?;
        if existing.iter().any(|r| eq_ic(&r.name, &item.path)) {
            return Ok(skip(item, "Rules by that name are there already."));
        }

        for rule in &rules {
            self.firewall.add(rule).map_err(io::Error::other)?;
        }

        let what = if rules.len() == 1 { "the rule".to_string() } else { format!("{} rules", rules.len()) };
        Ok(restored(item, format!("Recreated {what}.")))
    }
}

const FILES_WHILE_ELEVATED: &str = concat!(
    "Files are not put back while Uproot runs as administrator: the Recycle Bin, and the folder ",
    "they go back to, can be changed from a standard account, so a move made with administrator ",
    "rights could be sent somewhere else. Restore it from the Recycle Bin in Explorer, or undo ",
    "the removal from Uproot without administrator rights."
);

const UNTRUSTED_WHILE_ELEVATED: &str = concat!(
    "This backup could have been changed by a program running without administrator rights, ",
    "so machine-wide items are not restored from it while elevated."
);

fn order(kind: Option<LeftoverKind>) -> u8 {
    match kind {
        Some(LeftoverKind::Folder) => 0,
        Some(LeftoverKind::File) => 1,
        Some(LeftoverKind::RegistryKey) => 2,
        Some(LeftoverKind::RegistryValue) => 3,
        Some(LeftoverKind::PathEntry) => 4,
        Some(LeftoverKind::FirewallRule) => 5,
        Some(LeftoverKind::Service) => 6,
        _ => 7,
    }
}

/// Anything outside the account's own profile and hive. Services, firewall rules and tasks
/// always count: a task's definition can name any account to run as.
fn is_machine_wide(item: &ManifestItem, kind: LeftoverKind) -> bool {
    match kind {
        LeftoverKind::File | LeftoverKind::Folder => {
            !path_rules::is_within(&item.path, &win::folder(win::Folder::UserProfile))
        }
        LeftoverKind::RegistryKey | LeftoverKind::RegistryValue | LeftoverKind::PathEntry => {
            let Some(key) = item.registry_key.as_deref().and_then(RegistryLocation::parse) else {
                return true;
            };
            if key.hive == Hive::CurrentUser {
                return false;
            }
            if key.hive != Hive::Users {
                return true;
            }

            let hive = key.sub_key.split('\\').next().unwrap_or_default();
            match elevation::current_user_sid() {
                Some(me) => !(eq_ic(hive, &me) || eq_ic(hive, &format!("{me}_Classes"))),
                None => true,
            }
        }
        _ => true,
    }
}

fn service_key(name: &str) -> RegistryLocation {
    RegistryLocation::machine(&format!(r"SYSTEM\CurrentControlSet\Services\{name}"))
}

/// True for a path .NET's Path.IsPathRooted calls rooted, which Path.Combine takes as it is.
fn is_rooted(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(['\\', '/']) || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// True for a regular (non-directory, non-reparse-point) file.
fn plain_file_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        let a = m.file_attributes();
        a & FILE_ATTRIBUTE_DIRECTORY == 0 && a & FILE_ATTRIBUTE_REPARSE_POINT == 0
    })
}

/// True for a real (non-reparse-point) directory.
fn plain_dir_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        let a = m.file_attributes();
        a & FILE_ATTRIBUTE_DIRECTORY != 0 && a & FILE_ATTRIBUTE_REPARSE_POINT == 0
    })
}

/// The backup file for an item, which must be a real file inside its backup folder with no
/// symbolic links or junctions at the root or anywhere along the relative path.
fn backup_file(record: &RemovalRecord, item: &ManifestItem) -> Option<String> {
    let backup = item.backup.as_deref()?;

    let root = win::full_path(&record.folder)?;
    let root_trimmed = root.trim_end_matches('\\');
    if !plain_dir_exists(root_trimmed) {
        return None;
    }

    let folder = format!("{root_trimmed}\\");
    let combined = if is_rooted(backup) { backup.to_string() } else { format!("{folder}{backup}") };
    let file = win::full_path(&combined)?;

    if !starts_with_ic(&file, &folder) || !plain_file_exists(&file) {
        return None;
    }

    // Refuse any junction or symlink between the backup folder and the file.
    let relative = &file[folder.len()..];
    let mut current = root_trimmed.to_string();
    for segment in relative.split('\\').filter(|s| !s.is_empty()) {
        current = win::join(&current, segment);
        let Ok(meta) = fs::symlink_metadata(&current) else {
            return None;
        };
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
    }

    Some(file)
}

/// Reads an item's .reg backup once and checks it writes nothing outside `key`. The reason, in
/// place of the file, when it cannot be used.
fn read_backup(
    record: &RemovalRecord,
    item: &ManifestItem,
    key: &RegistryLocation,
) -> io::Result<Result<RegFile, &'static str>> {
    let Some(path) = backup_file(record, item) else {
        return Ok(Err("Its backup file is missing."));
    };

    let reg = RegFile::read(&path)?;
    Ok(if reg.only_touches(key) {
        Ok(reg)
    } else {
        Err("Its backup file holds more than that key, or something unexpected, so it was not used.")
    })
}

fn message_files(reg: &RegFile, key: &RegistryLocation) -> Vec<String> {
    ["EventMessageFile", "CategoryMessageFile", "ParameterMessageFile"]
        .iter()
        .filter_map(|name| reg.find_value(key, name).and_then(RegFileValue::as_str))
        .flat_map(|v| v.split(';').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())
        .collect()
}

fn open_or_create(key: &RegistryLocation) -> io::Result<RegKey> {
    let (open, _) = key.hive.predef().create_subkey_with_flags(&key.sub_key, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)?;
    Ok(open)
}

fn ensure_task_folder(service: &ITaskService, folder_path: &str) -> windows::core::Result<ITaskFolder> {
    unsafe {
        match service.GetFolder(&BSTR::from(folder_path)) {
            Err(e) if is_not_found(&e) => {
                let root = service.GetFolder(&BSTR::from(r"\"))?;
                root.CreateFolder(&BSTR::from(folder_path.trim_start_matches('\\')), &VARIANT::default())
            }
            other => other,
        }
    }
}

const TASK_NAMESPACE: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";

/// What a saved task definition runs, and how it signs in.
#[derive(Debug, PartialEq, Eq)]
struct TaskDefinition {
    /// Each action's command line, as the scanner reads a task's.
    commands: Vec<String>,
    /// The logon type to register it with; None for a task that stored a password.
    logon_type: Option<i32>,
}

impl TaskDefinition {
    fn parse(xml: &str) -> Result<TaskDefinition, String> {
        use roxmltree::Node;

        fn is(node: &Node, name: &str) -> bool {
            node.is_element() && node.tag_name().name() == name && node.tag_name().namespace() == Some(TASK_NAMESPACE)
        }

        // An element's text, all of it, as XElement.Value gives it.
        fn value(node: Node) -> String {
            node.descendants().filter(|n| n.is_text()).filter_map(|n| n.text()).collect()
        }

        fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
            node.children().find(|c| is(c, name))
        }

        let document = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;

        let commands = document
            .descendants()
            .filter(|n| is(n, "Exec"))
            .filter_map(|exec| {
                let command = child(exec, "Command").map(value)?;
                if command.trim().is_empty() {
                    return None;
                }
                let arguments = child(exec, "Arguments").map(value).unwrap_or_default();
                Some(format!("\"{}\" {arguments}", command.trim().trim_matches('"')).trim().to_string())
            })
            .collect();

        // The definition names the account it runs as and how it signs in; registration has to
        // be told the same.
        let principal = document.descendants().find(|n| is(n, "Principal"));
        let logon = principal.and_then(|p| child(p, "LogonType")).map(value);
        let group = principal.and_then(|p| child(p, "GroupId")).map(value);

        let logon_type = match logon.as_deref() {
            Some("Password") => None,
            Some("S4U") => Some(2),
            Some("ServiceAccount") => Some(5),
            Some("InteractiveTokenOrPassword") => Some(6),
            _ if group.is_some() => Some(4),
            _ => Some(3),
        };

        Ok(TaskDefinition { commands, logon_type })
    }
}

fn restored(item: &ManifestItem, message: impl Into<String>) -> RestoreOutcome {
    RestoreOutcome { item: item.clone(), status: RestoreStatus::Restored, message: message.into() }
}

fn skip(item: &ManifestItem, message: impl Into<String>) -> RestoreOutcome {
    RestoreOutcome { item: item.clone(), status: RestoreStatus::Skipped, message: message.into() }
}

fn refuse(item: &ManifestItem, message: impl Into<String>) -> RestoreOutcome {
    RestoreOutcome { item: item.clone(), status: RestoreStatus::Refused, message: message.into() }
}

fn fail(item: &ManifestItem, message: impl Into<String>) -> RestoreOutcome {
    RestoreOutcome { item: item.clone(), status: RestoreStatus::Failed, message: message.into() }
}

/// What a person is told about an item the restorer could not handle.
fn friendly(error: &io::Error) -> String {
    if is_access_denied(error) {
        "Access is denied. Restart Uproot as administrator to restore this.".into()
    } else {
        error_message(error)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::leftover_item::LeftoverItem;
    use crate::leftover_remover::tests::{Fixture, item, key_item, value_item};
    use crate::leftover_remover::{LeftoverRemover, RemovalOptions};

    fn elevated() -> bool {
        elevation::is_current_process_elevated()
    }

    fn names(location: &RegistryLocation) -> Vec<String> {
        reg_value::value_names(&location.open().unwrap())
    }

    // ---- From RemovalFeatureTests -------------------------------------------------------------

    #[test]
    fn a_backup_is_found_by_name_prefix_or_latest_and_never_by_guess() {
        let root = win::join(&std::env::temp_dir().to_string_lossy(), "uproot-features");
        let record = |name: &str, day: u32| {
            RemovalRecord::new(
                win::join(&root, name),
                RemovalManifest {
                    format: RemovalManifest::CURRENT_FORMAT,
                    program: Some(name.into()),
                    removed_at: Utc.with_ymd_and_hms(2026, 9, day, 0, 0, 0).unwrap().fixed_offset(),
                    ..Default::default()
                },
            )
        };

        let records = [
            record("2026-09-24 105505 Fabrikam", 24),
            record("2026-09-23 101010 Contoso", 23),
            record("2026-09-23 111111 Contoso", 23),
        ];

        let found = |query: &str| RemovalHistory::find(&records, query).map(RemovalRecord::name);
        assert_eq!(found("latest"), Some("2026-09-24 105505 Fabrikam"));
        assert_eq!(found("LATEST "), Some("2026-09-24 105505 Fabrikam"));
        assert_eq!(found("2026-09-24"), Some("2026-09-24 105505 Fabrikam"));
        assert_eq!(found("2026-09-23"), None);
        assert_eq!(found("nothing"), None);
        assert_eq!(found("  "), None);

        // Exactly, by name or by folder, whatever the case.
        assert_eq!(found("2026-09-23 101010 contoso"), Some("2026-09-23 101010 Contoso"));
        assert_eq!(found(&win::join(&root, "2026-09-23 111111 Contoso")), Some("2026-09-23 111111 Contoso"));
    }

    // ---- From LeftoverScannerTests: undoing a removal ---------------------------------------

    #[test]
    fn a_path_entry_into_the_program_is_taken_out_and_nothing_else_changes() {
        let f = Fixture::new();
        let bin = win::join(&f.install_folder(), "bin");
        let before = format!(r"C:\Keep\One;{bin};%SystemRoot%\Keep");
        f.key(&f.environment_key()).set_raw_value("Path", &text_value(&before, RegType::REG_EXPAND_SZ)).unwrap();

        // What the scan would offer: the entry, in the account's environment.
        let entry = LeftoverItem {
            registry_key: Some(f.environment_key()),
            value_name: Some("Path".into()),
            ..item(LeftoverKind::PathEntry, &bin)
        };
        assert!(entry.recommended());

        let report = f.remove(&[entry], false);
        assert_eq!(report.outcomes[0].status, RemovalStatus::Removed);

        let (value, kind) = path_value(&f.environment_key().open().unwrap()).unwrap();
        assert_eq!(value, r"C:\Keep\One;%SystemRoot%\Keep");
        assert_eq!(kind, RegType::REG_EXPAND_SZ);

        // And it can be put back.
        let restore = f.restore(&report);
        assert_eq!(restore.restored(), 1, "{:?}", restore.outcomes);
        assert_eq!(restore.summary(), "1 restored");

        let (value, kind) = path_value(&f.environment_key().open().unwrap()).unwrap();
        assert!(environment_path::split(&value).contains(&bin));
        assert_eq!(kind, RegType::REG_EXPAND_SZ);

        // Twice is once.
        assert_eq!(f.restore(&report).outcomes[0].message, "It is on PATH already.");
    }

    #[test]
    fn firewall_rules_go_by_name_only_when_every_rule_of_that_name_is_the_programs() {
        let f = Fixture::new();
        let rule = |name: &str, app: Option<String>, protocol: i32, grouping: Option<&str>| FirewallRuleInfo {
            name: name.into(),
            application_name: app,
            protocol,
            grouping: grouping.map(str::to_string),
            ..Default::default()
        };
        f.firewall.rules.lock().unwrap().extend([
            rule("Contoso Widget", Some(f.widget_exe()), 6, None),
            rule("Contoso Widget", Some(f.widget_exe()), 17, None),
            rule("Contoso Gadget", Some(win::join(&f.gadget_folder(), "Gadget.exe")), 256, None),
            rule("Widget via Windows", Some(f.widget_exe()), 256, Some("@FirewallAPI.dll,-28502")),
        ]);

        // What the scan would offer: the program's rule, and the one in Windows' group shown but
        // kept whatever anyone chooses.
        let widget = item(LeftoverKind::FirewallRule, "Contoso Widget");
        let windows = LeftoverItem {
            protected_because: Some("One of Windows' own firewall rules.".into()),
            kept_always: true,
            ..item(LeftoverKind::FirewallRule, "Widget via Windows")
        };

        let report = f.remove(&[widget, windows], true);
        let outcome = |path: &str| report.outcomes.iter().find(|o| o.item.path == path).unwrap();

        assert_eq!(outcome("Contoso Widget").status, RemovalStatus::Removed);
        assert_eq!(outcome("Contoso Widget").message, "Removed 2 rules (saved first).");
        assert_eq!(outcome("Widget via Windows").status, RemovalStatus::Refused);
        {
            let rules = f.firewall.rules.lock().unwrap();
            assert!(!rules.iter().any(|r| r.name == "Contoso Widget"));
            assert!(rules.iter().any(|r| r.name == "Contoso Gadget"));
        }

        // The saved rules are as the C# version saved them.
        let backup = outcome("Contoso Widget").backup_file.as_deref().unwrap();
        assert!(backup.starts_with(r"Firewall rules\"));
        let text = fs::read_to_string(win::join(report.backup_folder.as_deref().unwrap(), backup)).unwrap();
        assert!(text.starts_with("[\r\n  {\r\n    \"name\": \"Contoso Widget\",\r\n"), "{text}");

        let restore = f.restore(&report);
        if elevated() {
            // Machine-wide, from a backup a standard account could have changed.
            assert_eq!(restore.outcomes[0].status, RestoreStatus::Refused);
            return;
        }

        assert_eq!(restore.restored(), 1, "{:?}", restore.outcomes);
        assert_eq!(restore.outcomes[0].message, "Recreated 2 rules.");
        assert_eq!(f.firewall.rules.lock().unwrap().iter().filter(|r| r.name == "Contoso Widget").count(), 2);
        assert_eq!(f.restore(&report).outcomes[0].message, "Rules by that name are there already.");
    }

    #[test]
    fn a_removal_can_be_undone_from_its_backup() {
        let f = Fixture::new();
        let widget = f.machine().child(r"Contoso\Widget");
        let report = f.remove(&[key_item(&widget), value_item(&f.run_key(), "ContosoWidgetTray")], false);
        assert!(!widget.exists());

        let record = RemovalHistory::read(report.backup_folder.as_deref().unwrap()).unwrap();
        assert_eq!(record.manifest.format, RemovalManifest::CURRENT_FORMAT);
        assert!(!record.is_old_format());
        assert_eq!(record.title(), "Contoso Widget");
        assert_eq!(record.removed().len(), 2);
        assert!(record.removed().iter().all(|i| i.backup.is_some()));

        let restore = f.restore(&report);

        assert_eq!(restore.restored(), 2, "{:?}", restore.outcomes);
        assert_eq!(widget.open().unwrap().get_value::<String, _>("Version").unwrap(), "1.0");

        let run = names(&f.run_key());
        assert!(run.iter().any(|n| n == "ContosoWidgetTray"));
        assert!(run.iter().any(|n| n == "SomethingElse"));

        // Doing it twice puts nothing back twice.
        let again = f.restore(&report);
        assert!(again.outcomes.iter().all(|o| o.status == RestoreStatus::Skipped), "{:?}", again.outcomes);
        assert_eq!(again.summary(), "0 restored, 2 skipped");
    }

    #[test]
    fn a_backup_that_reaches_beyond_its_own_key_is_never_imported() {
        let f = Fixture::new();
        let key = f.machine().child(r"Contoso\Widget");
        let report = f.remove(&[key_item(&key)], false);

        let record = RemovalHistory::read(report.backup_folder.as_deref().unwrap()).unwrap();
        let file = win::join(&record.folder, record.removed()[0].backup.as_deref().unwrap());
        let elsewhere = f.user().child("Planted");

        let long = |k: &RegistryLocation| k.display_path().replacen("HKCU", "HKEY_CURRENT_USER", 1);
        fs::write(
            &file,
            format!(
                "Windows Registry Editor Version 5.00\r\n\r\n[{}]\r\n\r\n[{}]\r\n\"Evil\"=\"1\"\r\n",
                long(&key),
                long(&elsewhere)
            ),
        )
        .unwrap();

        let outcome = &f.restore(&report).outcomes[0];

        assert_eq!(outcome.status, RestoreStatus::Refused);
        assert_eq!(
            outcome.message,
            "Its backup file holds more than that key, or something unexpected, so it was not used."
        );
        assert!(!elsewhere.exists());
    }

    #[test]
    fn a_removal_of_files_alone_still_leaves_a_record_to_undo_it_from() {
        let f = Fixture::new();
        let report = f.remove(&[item(LeftoverKind::Folder, &win::join(&f.roaming(), "Contoso Widget"))], false);

        let folder = report.backup_folder.as_deref().unwrap();
        let record = RemovalHistory::read(folder).unwrap();

        // Deleted outright, so there is nothing to put it back from.
        assert_eq!(record.removed().len(), 1);
        assert!(record.restorable().is_empty());
    }

    // ---- Beyond the C# tests ----------------------------------------------------------------

    #[test]
    fn a_file_sent_to_the_recycle_bin_comes_back_from_it() {
        let f = Fixture::new();
        let file = win::join_all(&[&f.roaming(), "Contoso Widget", "config.json"]);
        let safety = f.safety();
        let options = RemovalOptions {
            use_recycle_bin: true,
            backup_root: Some(f.backups()),
            program_name: Some("Contoso Widget".into()),
            allow_protected: false,
        };

        let report = LeftoverRemover::with_firewall(&safety, &f.firewall)
            .remove(&[item(LeftoverKind::File, &file)], &options, None, &Cancel::none())
            .unwrap();
        assert_eq!(report.outcomes[0].message, "Moved to the Recycle Bin.");
        assert!(report.outcomes[0].recycled);
        assert!(!file_exists(&file));

        let record = RemovalHistory::read(report.backup_folder.as_deref().unwrap()).unwrap();
        assert!(record.manifest.recycle_bin);
        assert_eq!(record.restorable().len(), 1);

        let restore = f.restore(&report);
        if elevated() {
            assert_eq!(restore.outcomes[0].status, RestoreStatus::Refused);
            let sid = elevation::current_user_sid().unwrap();
            recycle_bin::restore(&recycle_bin::find_deleted_from(&file, &sid)[0]).unwrap();
            return;
        }

        assert_eq!(restore.outcomes[0].status, RestoreStatus::Restored, "{:?}", restore.outcomes);
        assert_eq!(fs::read_to_string(&file).unwrap(), "leftover");
        assert_eq!(f.restore(&report).outcomes[0].message, "Something is already there.");
    }

    /// A backup folder as the C# version leaves one: its manifest as System.Text.Json wrote it,
    /// the key as reg.exe exported it (UTF-16 with a byte order mark), the rules as JSON.
    #[test]
    fn a_backup_made_by_the_csharp_version_is_restored() {
        let f = Fixture::new();
        let key = f.machine().child(r"Contoso\Widget");
        Hive::CurrentUser.predef().delete_subkey_all(&key.sub_key).unwrap();

        let folder = win::join(&f.backups(), "2026-10-18 101500 Contoso Widget");
        fs::create_dir_all(win::join(&folder, "Firewall rules")).unwrap();

        let long = key.display_path().replacen("HKCU", "HKEY_CURRENT_USER", 1);
        let export = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{long}]\r\n\"Version\"=\"1.0\"\r\n\"Count\"=dword:0000002a\r\n\r\n"
        );
        let bytes: Vec<u8> = [0xFF, 0xFE].into_iter().chain(export.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        fs::write(win::join(&folder, "001 Widget.reg"), bytes).unwrap();

        let rules = to_json_like_csharp(&[FirewallRuleInfo {
            name: "Contoso Widget".into(),
            application_name: Some(f.widget_exe()),
            protocol: 6,
            ..Default::default()
        }]);
        fs::write(win::join_all(&[&folder, "Firewall rules", "002 Contoso Widget.json"]), rules).unwrap();

        let escape = |s: &str| s.replace('\\', "\\\\");
        let manifest = format!(
            concat!(
                "{{\r\n",
                "  \"format\": 2,\r\n",
                "  \"program\": \"Contoso Widget\",\r\n",
                "  \"removedAt\": \"2026-10-18T10:15:00.1234567+01:00\",\r\n",
                "  \"elevated\": false,\r\n",
                "  \"account\": null,\r\n",
                "  \"recycleBin\": true,\r\n",
                "  \"items\": [\r\n",
                "    {{\r\n",
                "      \"kind\": \"RegistryKey\",\r\n",
                "      \"path\": \"{key}\",\r\n",
                "      \"registryKey\": \"{key}\",\r\n",
                "      \"valueName\": null,\r\n",
                "      \"displayPath\": \"{key}\",\r\n",
                "      \"owner\": null,\r\n",
                "      \"status\": \"Removed\",\r\n",
                "      \"message\": \"Removed (backed up first).\",\r\n",
                "      \"reason\": \"Named like the program.\",\r\n",
                "      \"backup\": \"001 Widget.reg\",\r\n",
                "      \"overridden\": false,\r\n",
                "      \"recycled\": false,\r\n",
                "      \"at\": \"2026-10-18T10:15:00.0012+01:00\",\r\n",
                "      \"parsedKind\": 2,\r\n",
                "      \"parsedStatus\": 0\r\n",
                "    }},\r\n",
                "    {{\r\n",
                "      \"kind\": \"FirewallRule\",\r\n",
                "      \"path\": \"Contoso Widget\",\r\n",
                "      \"registryKey\": null,\r\n",
                "      \"valueName\": null,\r\n",
                "      \"displayPath\": \"Firewall rule \\u0022Contoso Widget\\u0022\",\r\n",
                "      \"owner\": null,\r\n",
                "      \"status\": \"Removed\",\r\n",
                "      \"message\": \"Removed the rule (saved first).\",\r\n",
                "      \"reason\": \"Lets the program through.\",\r\n",
                "      \"backup\": \"Firewall rules\\\\002 Contoso Widget.json\",\r\n",
                "      \"overridden\": false,\r\n",
                "      \"recycled\": false,\r\n",
                "      \"at\": \"2026-10-18T10:15:00.5+01:00\",\r\n",
                "      \"parsedKind\": 7,\r\n",
                "      \"parsedStatus\": 0\r\n",
                "    }}\r\n",
                "  ]\r\n",
                "}}"
            ),
            key = escape(&key.display_path())
        );
        fs::write(win::join(&folder, "manifest.json"), &manifest).unwrap();

        let records = RemovalHistory::list(Some(&f.backups()));
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.manifest.to_json(), manifest);
        assert_eq!(record.restorable().len(), 2);

        let safety = f.safety();
        let report = RemovalRestorer::with_firewall(&safety, &f.firewall)
            .restore(record, &record.restorable(), None, &Cancel::none())
            .unwrap();

        assert_eq!(report.outcomes[0].status, RestoreStatus::Restored, "{:?}", report.outcomes);
        let open = key.open().unwrap();
        assert_eq!(open.get_value::<String, _>("Version").unwrap(), "1.0");
        assert_eq!(open.get_value::<u32, _>("Count").unwrap(), 42);

        if !elevated() {
            assert_eq!(report.outcomes[1].status, RestoreStatus::Restored, "{:?}", report.outcomes);
            assert_eq!(f.firewall.rules.lock().unwrap()[0].protocol, 6);
        }
    }

    fn to_json_like_csharp(rules: &[FirewallRuleInfo]) -> String {
        removal_backup::to_indented_json(rules)
    }

    fn manifest_item(kind: &str, status: &str) -> ManifestItem {
        ManifestItem { kind: kind.into(), path: r"C:\x".into(), status: status.into(), ..Default::default() }
    }

    #[test]
    fn only_what_there_is_something_to_restore_from_is_tried() {
        let can = |item: ManifestItem| RemovalRestorer::can_try(&item);

        assert!(!can(manifest_item("File", "Removed")));
        assert!(can(ManifestItem { recycled: true, ..manifest_item("Folder", "Removed") }));
        assert!(!can(ManifestItem { backup: Some("001 x.reg".into()), ..manifest_item("Folder", "Removed") }));
        assert!(can(ManifestItem {
            registry_key: Some(r"HKCU\Environment".into()),
            ..manifest_item("PathEntry", "Removed")
        }));
        assert!(!can(manifest_item("RegistryKey", "Removed")));
        assert!(can(ManifestItem { backup: Some("001 x.reg".into()), ..manifest_item("RegistryKey", "Removed") }));
        assert!(!can(ManifestItem { backup: Some("x".into()), ..manifest_item("Gadget", "Removed") }));

        let record = RemovalRecord::new(
            r"C:\Backups\2026-10-18 101500 Contoso",
            RemovalManifest {
                items: vec![
                    ManifestItem { backup: Some("a".into()), ..manifest_item("Service", "Removed") },
                    ManifestItem { backup: Some("b".into()), ..manifest_item("Service", "RemovedAtRestart") },
                    ManifestItem { backup: Some("c".into()), ..manifest_item("Service", "Failed") },
                    manifest_item("Service", "Removed"),
                ],
                ..Default::default()
            },
        );
        assert_eq!(record.name(), "2026-10-18 101500 Contoso");
        assert_eq!(record.title(), "2026-10-18 101500 Contoso");
        assert!(record.is_old_format());
        assert_eq!(record.removed().len(), 3);
        assert_eq!(record.restorable().len(), 2);
    }

    #[test]
    fn what_was_not_removed_or_is_not_known_is_left_alone() {
        let f = Fixture::new();
        let record = RemovalRecord::new(f.backups(), RemovalManifest::default());
        let items = [
            ManifestItem { backup: Some("x".into()), ..manifest_item("RegistryKey", "Refused") },
            ManifestItem { backup: Some("x".into()), ..manifest_item("Gadget", "Removed") },
            manifest_item("RegistryKey", "Removed"),
            ManifestItem { backup: Some("x".into()), ..manifest_item("RegistryKey", "Removed") },
        ];

        let safety = f.safety();
        let report = RemovalRestorer::with_firewall(&safety, &f.firewall)
            .restore(&record, &items, None, &Cancel::none())
            .unwrap();
        let messages: Vec<&str> = report.outcomes.iter().map(|o| o.message.as_str()).collect();

        assert_eq!(messages[0], "It was not removed.");
        assert_eq!(messages[1], "There is nothing to restore it from.");
        assert_eq!(messages[3], "Not a kind of item this version knows.");
        if !elevated() {
            // Elevated, a key whose hive cannot be told counts as machine-wide, and is refused first.
            assert_eq!(messages[2], "The backup does not say which key it is.");
        }
    }

    #[test]
    fn a_backup_file_must_be_inside_its_own_folder() {
        let f = Fixture::new();
        let folder = win::join(&f.backups(), "2026-10-18 101500 Contoso");
        fs::create_dir_all(win::join(&folder, "Scheduled tasks")).unwrap();
        fs::write(win::join(&folder, "001 Widget.reg"), "x").unwrap();
        fs::write(win::join(&folder, r"Scheduled tasks\002 Updater.xml"), "x").unwrap();
        fs::write(win::join(&f.backups(), "outside.reg"), "x").unwrap();

        let record = RemovalRecord::new(&folder, RemovalManifest::default());
        let file =
            |backup: &str| backup_file(&record, &ManifestItem { backup: Some(backup.into()), ..Default::default() });

        assert_eq!(file("001 Widget.reg"), Some(win::join(&folder, "001 Widget.reg")));
        assert_eq!(
            file(r"Scheduled tasks\002 Updater.xml"),
            Some(win::join(&folder, r"Scheduled tasks\002 Updater.xml"))
        );
        assert_eq!(file(r"..\outside.reg"), None);
        assert_eq!(file(&win::join(&f.backups(), "outside.reg")), None);
        assert_eq!(file("missing.reg"), None);
        assert_eq!(file("Scheduled tasks"), None);
        assert_eq!(backup_file(&record, &ManifestItem::default()), None);
    }

    #[test]
    fn a_saved_task_is_read_for_what_it_runs_and_how_it_signs_in() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <LogonType>ServiceAccount</LogonType>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>"C:\Program Files\Contoso\Widget\updater.exe"</Command>
      <Arguments>--check</Arguments>
    </Exec>
    <Exec>
      <Command>  </Command>
    </Exec>
    <Exec>
      <Command>C:\Tools\<![CDATA[tool]]>.exe</Command>
    </Exec>
  </Actions>
</Task>"#;

        let definition = TaskDefinition::parse(xml).unwrap();
        assert_eq!(
            definition.commands,
            [r#""C:\Program Files\Contoso\Widget\updater.exe" --check"#, r#""C:\Tools\tool.exe""#]
        );
        assert_eq!(definition.logon_type, Some(5));

        let logon = |principal: &str| {
            TaskDefinition::parse(&format!(
                r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal>{principal}</Principal></Principals></Task>"#
            ))
            .unwrap()
            .logon_type
        };
        assert_eq!(logon("<LogonType>Password</LogonType>"), None);
        assert_eq!(logon("<LogonType>S4U</LogonType>"), Some(2));
        assert_eq!(logon("<LogonType>InteractiveTokenOrPassword</LogonType>"), Some(6));
        assert_eq!(logon("<LogonType>InteractiveToken</LogonType>"), Some(3));
        assert_eq!(logon("<GroupId>S-1-5-32-545</GroupId>"), Some(4));
        assert_eq!(logon(""), Some(3));

        // Elements outside the task namespace are not the task's.
        let foreign =
            TaskDefinition::parse(r#"<Task><Actions><Exec><Command>x.exe</Command></Exec></Actions></Task>"#).unwrap();
        assert!(foreign.commands.is_empty());

        assert!(TaskDefinition::parse("<Task>").is_err());
    }

    #[test]
    fn a_task_that_cannot_be_registered_again_says_why_before_touching_the_scheduler() {
        let f = Fixture::new();
        let folder = win::join(&f.backups(), "2026-10-18 101500 Contoso");
        fs::create_dir_all(win::join(&folder, "Scheduled tasks")).unwrap();
        fs::write(
            win::join(&folder, r"Scheduled tasks\001 Updater.xml"),
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal><LogonType>Password</LogonType></Principal></Principals>
  <Actions><Exec><Command>C:\Contoso\updater.exe</Command></Exec></Actions>
</Task>"#,
        )
        .unwrap();

        let record = RemovalRecord::new(&folder, RemovalManifest::default());
        let task = |path: &str| ManifestItem {
            kind: "ScheduledTask".into(),
            path: path.into(),
            status: "Removed".into(),
            backup: Some(r"Scheduled tasks\001 Updater.xml".into()),
            ..Default::default()
        };

        let safety = f.safety();
        let restorer = RemovalRestorer::with_firewall(&safety, &f.firewall);
        let items = [
            task(r"\Contoso Uproot Test\Updater"),
            task(r"Contoso\Updater"),
            task(r"\Contoso\..\Microsoft\Updater"),
            task(r"\Microsoft\Windows\Updater"),
            ManifestItem { backup: Some("missing.xml".into()), ..task(r"\Contoso\Updater") },
        ];
        let report = restorer.restore(&record, &items, None, &Cancel::none()).unwrap();
        let outcomes: Vec<(RestoreStatus, &str)> =
            report.outcomes.iter().map(|o| (o.status, o.message.as_str())).collect();

        if elevated() {
            assert!(outcomes.iter().all(|(s, _)| *s == RestoreStatus::Refused));
            return;
        }
        assert_eq!(
            outcomes,
            [
                (
                    RestoreStatus::Failed,
                    "This task ran with a stored password. Import 001 Updater.xml in Task Scheduler to put it back."
                ),
                (RestoreStatus::Refused, "Not a valid task path."),
                (RestoreStatus::Refused, "Not a valid task path."),
                (RestoreStatus::Refused, "Windows' own scheduled task."),
                (RestoreStatus::Failed, "Its saved definition is missing."),
            ]
        );
    }

    #[test]
    fn a_link_among_the_backups_is_not_followed() {
        let f = Fixture::new();
        let elsewhere = win::join(&f.root, "Elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let manifest = RemovalManifest { program: Some("Planted".into()), ..Default::default() };
        fs::write(win::join(&elsewhere, "manifest.json"), manifest.to_json()).unwrap();
        assert!(RemovalHistory::read(&elsewhere).is_some());

        fs::create_dir_all(f.backups()).unwrap();
        let link = win::join(&f.backups(), "2026-10-18 101500 Planted");
        let cmd = win::join(&win::system_directory(), "cmd.exe");
        let made =
            std::process::Command::new(cmd).args(["/d", "/c", "mklink", "/J", &link, &elsewhere]).output().unwrap();
        assert!(made.status.success());

        assert!(RemovalHistory::list(Some(&f.backups())).is_empty());
        fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn restoring_stops_when_asked() {
        let f = Fixture::new();
        let record = RemovalRecord::new(f.backups(), RemovalManifest::default());
        let cancel = Cancel::new();
        cancel.cancel();

        let safety = f.safety();
        let result = RemovalRestorer::with_firewall(&safety, &f.firewall).restore(
            &record,
            &[manifest_item("File", "Removed")],
            None,
            &cancel,
        );
        assert_eq!(result.unwrap_err(), Cancelled);
    }

    #[test]
    fn an_unreadable_manifest_is_no_record() {
        let f = Fixture::new();
        let folder = win::join(&f.backups(), "broken");
        fs::create_dir_all(&folder).unwrap();
        assert!(RemovalHistory::read(&folder).is_none());

        fs::write(win::join(&folder, "manifest.json"), "{ not json").unwrap();
        assert!(RemovalHistory::read(&folder).is_none());

        fs::write(win::join(&folder, "manifest.json"), "null").unwrap();
        assert!(RemovalHistory::read(&folder).is_none());

        // With a byte order mark, as other tools may write it.
        fs::write(win::join(&folder, "manifest.json"), "\u{feff}{\"program\":\"Contoso\"}").unwrap();
        assert_eq!(RemovalHistory::read(&folder).unwrap().title(), "Contoso");

        assert!(RemovalHistory::list(Some(&win::join(&f.root, "missing"))).is_empty());
    }
}
