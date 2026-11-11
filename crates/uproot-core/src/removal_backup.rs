//! Where removals keep their backups, and writing them: a dated folder holding .reg exports, task
//! definitions, firewall rules and the manifest, created on first use so nothing is written when
//! nothing is removed.
//!
//! Removals made without administrator rights keep their backups in the account's own profile.
//! Removals made as administrator keep them under ProgramData, in a tree only administrators and
//! SYSTEM can change — every folder from the root down — with the account allowed to read its own.
//! A folder in the profile would not do for those: the account controls the folder above it, so
//! it could rename the backup away and put another in its place, however the backup itself was
//! locked. A restore that runs elevated later trusts machine-wide items only from that tree.
//!
//! Every file is written as the C# version wrote it, so either can read the other's backups: the
//! manifest and firewall rules as System.Text.Json wrote them with camelCase names and indenting,
//! task definitions as UTF-8 text, registry keys as reg.exe exports them.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Local, NaiveDate, NaiveTime, TimeZone, Timelike};
use serde::de::Error as _;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::backup_trust;
use crate::cancel::Cancel;
use crate::elevation;
use crate::firewall::FirewallRuleInfo;
use crate::leftover_item::LeftoverKind;
use crate::leftover_remover::{RemovalOptions, RemovalOutcome, RemovalStatus};
use crate::process_runner;
use crate::registry_location::RegistryLocation;
use crate::text::eq_ic;
use crate::win;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// Uproot's own folder in the profile. Nothing is written there until something is removed.
pub fn data_root() -> String {
    win::join(&win::folder(win::Folder::LocalApplicationData), "Uproot")
}

/// Where removals made without administrator rights keep their backups.
pub fn default_root() -> String {
    win::join(&data_root(), "Backups")
}

/// Where WGUpdater kept them, when the uninstaller was part of it. Those removals are listed and
/// restored like Uproot's own; nothing new is written there.
pub fn legacy_default_root() -> String {
    win::join_all(&[&win::folder(win::Folder::LocalApplicationData), "WGUpdater", "Uninstall backups"])
}

pub const MANIFEST_NAME: &str = "manifest.json";

// ---- The manifest ---------------------------------------------------------------------------

/// What one removal did, written beside its backups so it can be reviewed and undone.
///
/// Read and written as the C# version's System.Text.Json did: camelCase names written, any case
/// read, nulls written out, dates in ISO 8601 with their offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalManifest {
    /// 2 since manifests recorded which backup file belongs to which item and when each went.
    /// The first manifests had no format number at all, which reads as 0.
    pub format: i32,
    pub program: Option<String>,
    pub removed_at: DateTime<FixedOffset>,
    /// Whether the removal ran with administrator rights.
    pub elevated: bool,
    /// The account the removal ran as, by SID.
    pub account: Option<String>,
    pub recycle_bin: bool,
    pub items: Vec<ManifestItem>,
}

impl Default for RemovalManifest {
    fn default() -> Self {
        RemovalManifest {
            format: 0,
            program: None,
            removed_at: min_date(),
            elevated: false,
            account: None,
            recycle_bin: false,
            items: Vec::new(),
        }
    }
}

impl RemovalManifest {
    pub const CURRENT_FORMAT: i32 = 2;

    /// The manifest as the C# version wrote it.
    pub fn to_json(&self) -> String {
        to_indented_json(self)
    }

    /// Reads a manifest, None for the JSON `null`. Property names match whatever their case, as
    /// the C# version read them; a property it required that is missing, or a value of the wrong
    /// type, makes the whole manifest unreadable, as it did there.
    pub fn from_json(text: &str) -> Result<Option<RemovalManifest>, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        RemovalManifest::from_value(&value)
    }

    fn from_value(value: &Value) -> Result<Option<RemovalManifest>, String> {
        let map = match value {
            Value::Null => return Ok(None),
            Value::Object(map) => map,
            _ => return Err("The manifest is not an object.".into()),
        };

        let items = match property(map, "items") {
            None | Some(Value::Null) => Vec::new(),
            // An entry of null was read by the C# version as a null item; it holds nothing to restore.
            Some(Value::Array(items)) => {
                items.iter().filter(|i| !i.is_null()).map(ManifestItem::from_value).collect::<Result<_, _>>()?
            }
            Some(_) => return Err("items is not a list.".into()),
        };

        Ok(Some(RemovalManifest {
            format: read_int(map, "format")?,
            program: read_string(map, "program")?,
            removed_at: match property(map, "removedAt") {
                None => min_date(),
                Some(value) => read_date_value(value, "removedAt")?.ok_or("removedAt is null.")?,
            },
            elevated: read_bool(map, "elevated")?,
            account: read_string(map, "account")?,
            recycle_bin: read_bool(map, "recycleBin")?,
            items,
        }))
    }
}

impl Serialize for RemovalManifest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("RemovalManifest", 7)?;
        s.serialize_field("format", &self.format)?;
        s.serialize_field("program", &self.program)?;
        s.serialize_field("removedAt", &JsonDate(&self.removed_at))?;
        s.serialize_field("elevated", &self.elevated)?;
        s.serialize_field("account", &self.account)?;
        s.serialize_field("recycleBin", &self.recycle_bin)?;
        s.serialize_field("items", &self.items)?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for RemovalManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        RemovalManifest::from_value(&value).map_err(D::Error::custom)?.ok_or_else(|| D::Error::custom("null manifest"))
    }
}

/// One item of a removal, as the manifest records it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestItem {
    /// The [`LeftoverKind`] by name.
    pub kind: String,
    pub path: String,
    pub registry_key: Option<String>,
    pub value_name: Option<String>,
    pub display_path: Option<String>,
    pub owner: Option<String>,
    /// The [`RemovalStatus`] by name.
    pub status: String,
    pub message: Option<String>,
    pub reason: Option<String>,
    /// The file in the backup folder holding what is needed to put this back.
    pub backup: Option<String>,
    /// It was protected, and removed because the person turned protection off.
    pub overridden: bool,
    /// A file or folder that went to the Recycle Bin.
    pub recycled: bool,
    pub at: Option<DateTime<FixedOffset>>,
}

impl ManifestItem {
    /// The kind, when it is one this version knows by name.
    pub fn parsed_kind(&self) -> Option<LeftoverKind> {
        LeftoverKind::parse(&self.kind)
    }

    /// The status, when it is one this version knows by name.
    pub fn parsed_status(&self) -> Option<RemovalStatus> {
        RemovalStatus::parse(&self.status)
    }

    /// What the manifest records about one outcome.
    pub fn from_outcome(outcome: &RemovalOutcome) -> ManifestItem {
        let item = &outcome.item;
        ManifestItem {
            kind: item.kind.as_str().to_string(),
            path: item.path.clone(),
            registry_key: item.registry_key.as_ref().map(RegistryLocation::display_path),
            value_name: item.value_name.clone(),
            display_path: Some(item.display_path()),
            owner: item.owner.clone(),
            status: outcome.status.as_str().to_string(),
            message: Some(outcome.message.clone()),
            reason: Some(item.reason.clone()),
            backup: outcome.backup_file.clone(),
            overridden: outcome.overridden,
            recycled: outcome.recycled,
            at: Some(outcome.at),
        }
    }

    fn from_value(value: &Value) -> Result<ManifestItem, String> {
        let Value::Object(map) = value else {
            return Err("An item is not an object.".into());
        };

        Ok(ManifestItem {
            kind: read_required_string(map, "kind")?,
            path: read_required_string(map, "path")?,
            registry_key: read_string(map, "registryKey")?,
            value_name: read_string(map, "valueName")?,
            display_path: read_string(map, "displayPath")?,
            owner: read_string(map, "owner")?,
            status: read_required_string(map, "status")?,
            message: read_string(map, "message")?,
            reason: read_string(map, "reason")?,
            backup: read_string(map, "backup")?,
            overridden: read_bool(map, "overridden")?,
            recycled: read_bool(map, "recycled")?,
            at: match property(map, "at") {
                None => None,
                Some(value) => read_date_value(value, "at")?,
            },
        })
    }
}

/// The C# version wrote ParsedKind and ParsedStatus too, as the enums' numbers; they are written
/// the same way and ignored when read, as they were there.
impl Serialize for ManifestItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("ManifestItem", 15)?;
        s.serialize_field("kind", &self.kind)?;
        s.serialize_field("path", &self.path)?;
        s.serialize_field("registryKey", &self.registry_key)?;
        s.serialize_field("valueName", &self.value_name)?;
        s.serialize_field("displayPath", &self.display_path)?;
        s.serialize_field("owner", &self.owner)?;
        s.serialize_field("status", &self.status)?;
        s.serialize_field("message", &self.message)?;
        s.serialize_field("reason", &self.reason)?;
        s.serialize_field("backup", &self.backup)?;
        s.serialize_field("overridden", &self.overridden)?;
        s.serialize_field("recycled", &self.recycled)?;
        s.serialize_field("at", &self.at.as_ref().map(JsonDate))?;
        s.serialize_field("parsedKind", &self.parsed_kind().map(kind_number))?;
        s.serialize_field("parsedStatus", &self.parsed_status().map(RemovalStatus::number))?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for ManifestItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        ManifestItem::from_value(&value).map_err(D::Error::custom)
    }
}

/// The number of a kind in the C# enum.
fn kind_number(kind: LeftoverKind) -> i32 {
    match kind {
        LeftoverKind::File => 0,
        LeftoverKind::Folder => 1,
        LeftoverKind::RegistryKey => 2,
        LeftoverKind::RegistryValue => 3,
        LeftoverKind::Service => 4,
        LeftoverKind::ScheduledTask => 5,
        LeftoverKind::PathEntry => 6,
        LeftoverKind::FirewallRule => 7,
    }
}

// ---- Reading JSON as System.Text.Json read it --------------------------------------------------

/// A property by name, whatever its case.
fn property<'a>(map: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    map.iter().rev().find(|(key, _)| eq_ic(key, name)).map(|(_, value)| value)
}

fn read_string(map: &Map<String, Value>, name: &str) -> Result<Option<String>, String> {
    match property(map, name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{name} is not text.")),
    }
}

/// A property the C# record marked required: missing makes the manifest unreadable. A null was
/// let through there, and reads as empty here.
fn read_required_string(map: &Map<String, Value>, name: &str) -> Result<String, String> {
    match property(map, name) {
        None => Err(format!("{name} is missing.")),
        Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(format!("{name} is not text.")),
    }
}

fn read_bool(map: &Map<String, Value>, name: &str) -> Result<bool, String> {
    match property(map, name) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("{name} is not true or false.")),
    }
}

fn read_int(map: &Map<String, Value>, name: &str) -> Result<i32, String> {
    match property(map, name) {
        None => Ok(0),
        Some(Value::Number(number)) => {
            number.as_i64().and_then(|n| i32::try_from(n).ok()).ok_or_else(|| format!("{name} is not a whole number."))
        }
        Some(_) => Err(format!("{name} is not a number.")),
    }
}

fn read_date_value(value: &Value, name: &str) -> Result<Option<DateTime<FixedOffset>>, String> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => parse_date(text).map(Some).ok_or_else(|| format!("{name} is not a date.")),
        _ => Err(format!("{name} is not a date.")),
    }
}

// ---- Dates as System.Text.Json wrote them ------------------------------------------------------

/// DateTimeOffset.MinValue, which a manifest without a date reads as.
pub(crate) fn min_date() -> DateTime<FixedOffset> {
    let utc = FixedOffset::east_opt(0).expect("zero is a valid offset");
    let start = NaiveDate::from_ymd_opt(1, 1, 1).expect("valid date").and_time(NaiveTime::MIN);
    utc.from_utc_datetime(&start)
}

/// Now, in local time, to the 100 nanoseconds .NET keeps.
pub(crate) fn now() -> DateTime<FixedOffset> {
    let now = Local::now().fixed_offset();
    let nanos = now.nanosecond() / 100 * 100;
    now.with_nanosecond(nanos).unwrap_or(now)
}

/// "2026-10-18T10:15:00.1234567+01:00", as System.Text.Json writes a DateTimeOffset: the
/// round-trip format with trailing zeros of the fraction trimmed, and no fraction at all when it
/// is zero.
pub(crate) fn format_date(at: &DateTime<FixedOffset>) -> String {
    let mut text = at.format("%Y-%m-%dT%H:%M:%S").to_string();

    let ticks = (at.nanosecond() % 1_000_000_000) / 100;
    if ticks != 0 {
        let fraction = format!("{ticks:07}");
        text.push('.');
        text.push_str(fraction.trim_end_matches('0'));
    }

    let offset = at.offset().local_minus_utc();
    let sign = if offset < 0 { '-' } else { '+' };
    let offset = offset.abs();
    text.push_str(&format!("{sign}{:02}:{:02}", offset / 3600, offset % 3600 / 60));
    text
}

/// A date in the ISO 8601 forms System.Text.Json reads: a date, optionally a time to the minute,
/// second or fraction of a second, and optionally "Z" or an offset. Without an offset it is local
/// time.
pub(crate) fn parse_date(text: &str) -> Option<DateTime<FixedOffset>> {
    let bytes = text.as_bytes();
    let number = |from: usize, to: usize| -> Option<u32> {
        let part = bytes.get(from..to)?;
        if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(part.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
    };

    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let date = NaiveDate::from_ymd_opt(number(0, 4)? as i32, number(5, 7)?, number(8, 10)?)?;

    let mut at = 10;
    let (mut hour, mut minute, mut second, mut nanos) = (0, 0, 0, 0);
    if matches!(bytes.get(at), Some(b'T' | b't')) {
        if bytes.get(at + 3) != Some(&b':') {
            return None;
        }
        hour = number(at + 1, at + 3)?;
        minute = number(at + 4, at + 6)?;
        at += 6;

        if bytes.get(at) == Some(&b':') {
            second = number(at + 1, at + 3)?;
            at += 3;

            if bytes.get(at) == Some(&b'.') {
                let start = at + 1;
                let end = start + bytes[start..].iter().take_while(|b| b.is_ascii_digit()).count();
                if end == start {
                    return None;
                }
                let digits = &text[start..end.min(start + 9)];
                nanos = format!("{digits:0<9}").parse().ok()?;
                at = end;
            }
        }
    }

    let local = date.and_time(NaiveTime::from_hms_nano_opt(hour, minute, second, nanos)?);

    let offset = match &bytes[at..] {
        [] => return Local.from_local_datetime(&local).earliest().map(|d| d.fixed_offset()),
        [b'Z' | b'z'] => FixedOffset::east_opt(0)?,
        [sign @ (b'+' | b'-'), rest @ ..] => {
            let hours = number(at + 1, at + 3)?;
            let minutes = match rest.len() {
                2 => 0,
                5 if rest[2] == b':' => number(at + 4, at + 6)?,
                4 => number(at + 3, at + 5)?,
                _ => return None,
            };
            if hours > 14 || minutes > 59 {
                return None;
            }
            let seconds = (hours * 3600 + minutes * 60) as i32;
            FixedOffset::east_opt(if *sign == b'-' { -seconds } else { seconds })?
        }
        _ => return None,
    };

    offset.from_local_datetime(&local).single()
}

// ---- Writing JSON as System.Text.Json wrote it -------------------------------------------------

thread_local! {
    /// Set while a date is written. System.Text.Json writes a DateTimeOffset as it formats it,
    /// without passing it through the encoder that escapes other strings' "+".
    static WRITING_DATE: Cell<bool> = const { Cell::new(false) };
}

/// A date, written as text the way System.Text.Json writes one.
struct JsonDate<'a>(&'a DateTime<FixedOffset>);

impl Serialize for JsonDate<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let text = format_date(self.0);
        WRITING_DATE.set(true);
        let result = serializer.serialize_str(&text);
        WRITING_DATE.set(false);
        result
    }
}

/// JSON as System.Text.Json writes it with WriteIndented and its default encoder: two-space
/// indents, CRLF line ends, `"name": value`, and everything but printable ASCII — and the
/// HTML-sensitive `"&'+<>` and `` ` `` — escaped as \uXXXX.
pub(crate) fn to_indented_json<T: Serialize + ?Sized>(value: &T) -> String {
    let mut out = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, DotNetFormatter::default());
    value.serialize(&mut serializer).expect("serializing to memory does not fail");
    String::from_utf8(out).expect("the output is ASCII")
}

#[derive(Default)]
struct DotNetFormatter {
    indent: usize,
    has_value: bool,
}

impl DotNetFormatter {
    fn new_line<W: ?Sized + io::Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b"\r\n")?;
        for _ in 0..self.indent {
            writer.write_all(b"  ")?;
        }
        Ok(())
    }
}

/// Printable ASCII the default encoder leaves alone.
fn is_plain(c: char) -> bool {
    matches!(c, ' '..='~') && !matches!(c, '"' | '&' | '\'' | '+' | '<' | '>' | '\\' | '`')
}

impl serde_json::ser::Formatter for DotNetFormatter {
    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.indent += 1;
        self.has_value = false;
        writer.write_all(b"[")
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.indent -= 1;
        if self.has_value {
            self.new_line(writer)?;
        }
        writer.write_all(b"]")
    }

    fn begin_array_value<W: ?Sized + io::Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if !first {
            writer.write_all(b",")?;
        }
        self.new_line(writer)
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }

    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.indent += 1;
        self.has_value = false;
        writer.write_all(b"{")
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.indent -= 1;
        if self.has_value {
            self.new_line(writer)?;
        }
        writer.write_all(b"}")
    }

    fn begin_object_key<W: ?Sized + io::Write>(&mut self, writer: &mut W, first: bool) -> io::Result<()> {
        if !first {
            writer.write_all(b",")?;
        }
        self.new_line(writer)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, _writer: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }

    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()> {
        if WRITING_DATE.get() {
            return writer.write_all(fragment.as_bytes());
        }

        for c in fragment.chars() {
            if is_plain(c) {
                writer.write_all(&[c as u8])?;
            } else {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(writer, "\\u{unit:04X}")?;
                }
            }
        }
        Ok(())
    }

    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        escape: serde_json::ser::CharEscape,
    ) -> io::Result<()> {
        use serde_json::ser::CharEscape;
        let text: &[u8] = match escape {
            CharEscape::Quote => b"\\u0022",
            CharEscape::ReverseSolidus => b"\\\\",
            CharEscape::Solidus => b"/",
            CharEscape::Backspace => b"\\b",
            CharEscape::FormFeed => b"\\f",
            CharEscape::LineFeed => b"\\n",
            CharEscape::CarriageReturn => b"\\r",
            CharEscape::Tab => b"\\t",
            CharEscape::AsciiControl(byte) => return write!(writer, "\\u{byte:04X}"),
        };
        writer.write_all(text)
    }
}

// ---- The backup folder -------------------------------------------------------------------------

/// A dated folder holding .reg exports, task definitions, firewall rules and the manifest,
/// created on first use so nothing is written when nothing is removed.
pub struct RemovalBackup {
    options: RemovalOptions,
    count: u32,
    exported: HashMap<RegistryLocation, String>,
    folder: Option<String>,
}

impl RemovalBackup {
    pub fn new(options: RemovalOptions) -> RemovalBackup {
        RemovalBackup { options, count: 0, exported: HashMap::new(), folder: None }
    }

    /// The backup folder, once something has been written to it.
    pub fn folder(&self) -> Option<&str> {
        self.folder.as_deref()
    }

    fn ensure_folder(&mut self) -> io::Result<String> {
        if let Some(folder) = &self.folder {
            return Ok(folder.clone());
        }

        let elevated = elevation::is_current_process_elevated();
        let root = match &self.options.backup_root {
            Some(root) => root.clone(),
            None => elevated.then(backup_trust::try_ensure_admin_folder).flatten().unwrap_or_else(default_root),
        };
        let locked = elevated && self.options.backup_root.is_none() && backup_trust::is_admin_location(&root);

        if !locked {
            fs::create_dir_all(&root)?;
        }

        let program = self.options.program_name.as_deref().unwrap_or("leftovers");
        let base = format!("{} {}", Local::now().format("%Y-%m-%d %H%M%S"), sanitize(program));

        for attempt in 0..20 {
            let name = if attempt == 0 { base.clone() } else { format!("{base} ({})", attempt + 1) };
            let path = win::join(&root, &name);
            if directory_exists(&path) {
                continue;
            }

            if !locked {
                fs::create_dir_all(&path)?;
                self.folder = Some(path.clone());
                return Ok(path);
            }

            // Created with its permissions in one step, then checked: a folder that appeared
            // first under the same name is not ours, whatever it contains.
            backup_trust::create_locked(&path, elevation::current_user_sid().as_deref())?;
            if backup_trust::is_trusted(&path) && fs::read_dir(&path)?.next().is_none() {
                self.folder = Some(path.clone());
                return Ok(path);
            }
        }

        Err(io::Error::other("Could not create a backup folder."))
    }

    /// Exports a key to a .reg file. The file's name, or None if the export failed; an error when
    /// there was nowhere to put it, or reg.exe could not be run.
    pub fn export_key(&mut self, key: &RegistryLocation) -> io::Result<Option<String>> {
        if let Some(existing) = self.exported.get(key) {
            return Ok(Some(existing.clone()));
        }

        self.count += 1;
        let name = format!("{:03} {}.reg", self.count, sanitize(key.leaf_name()));
        let file = win::join(&self.ensure_folder()?, &name);
        let reg = win::join(&win::system_directory(), "reg.exe");

        let display = key.display_path();
        let result = process_runner::run(
            &reg,
            &["export", &display, &file, "/y", "/reg:64"],
            Duration::from_secs(60),
            &Cancel::none(),
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        if !result.success() || !file_exists(&file) {
            return Ok(None);
        }

        self.exported.insert(key.clone(), name.clone());
        Ok(Some(name))
    }

    /// Saves a scheduled task's definition. The file's name within the backup folder.
    pub fn save_task(&mut self, name: &str, xml: &str) -> Option<String> {
        let folder = win::join(&self.ensure_folder().ok()?, "Scheduled tasks");
        fs::create_dir_all(&folder).ok()?;

        self.count += 1;
        let file_name = format!("{:03} {}.xml", self.count, sanitize(name));
        fs::write(win::join(&folder, &file_name), xml).ok()?;
        Some(win::join("Scheduled tasks", &file_name))
    }

    /// Saves the firewall rules about to be removed, with everything needed to recreate them.
    pub fn save_firewall_rules(&mut self, name: &str, rules: &[FirewallRuleInfo]) -> Option<String> {
        let folder = win::join(&self.ensure_folder().ok()?, "Firewall rules");
        fs::create_dir_all(&folder).ok()?;

        self.count += 1;
        let file_name = format!("{:03} {}.json", self.count, sanitize(name));
        fs::write(win::join(&folder, &file_name), to_indented_json(rules)).ok()?;
        Some(win::join("Firewall rules", &file_name))
    }

    /// Writes the manifest: every item, what happened to it, and the backup that puts it back.
    /// Written whenever anything was removed, including files that went to the Recycle Bin, so
    /// the removal can be found and undone later.
    pub fn write_manifest(&mut self, outcomes: &[RemovalOutcome]) {
        let removed =
            outcomes.iter().any(|o| matches!(o.status, RemovalStatus::Removed | RemovalStatus::RemovedAtRestart));
        if self.folder.is_none() && !removed {
            return;
        }

        let Ok(folder) = self.ensure_folder() else { return };
        let manifest = RemovalManifest {
            format: RemovalManifest::CURRENT_FORMAT,
            program: self.options.program_name.clone(),
            removed_at: now(),
            elevated: elevation::is_current_process_elevated(),
            account: elevation::current_user_sid(),
            recycle_bin: self.options.use_recycle_bin,
            items: outcomes.iter().map(ManifestItem::from_outcome).collect(),
        };

        let _ = fs::write(win::join(&folder, MANIFEST_NAME), manifest.to_json());
    }
}

/// A name made safe for a file: characters Windows refuses in file names become underscores,
/// surrounding spaces and trailing periods go, and it is cut to 60 UTF-16 units — short of a
/// character that would be split.
pub(crate) fn sanitize(name: &str) -> String {
    let replaced: String = name.chars().map(|c| if is_invalid_file_name_char(c) { '_' } else { c }).collect();
    let clean = replaced.trim().trim_end_matches('.');

    let mut units = 0;
    let mut end = clean.len();
    for (index, c) in clean.char_indices() {
        if units + c.len_utf16() > 60 {
            end = index;
            break;
        }
        units += c.len_utf16();
    }
    clean[..end].to_string()
}

/// What .NET's Path.GetInvalidFileNameChars lists on Windows.
fn is_invalid_file_name_char(c: char) -> bool {
    (c as u32) < 32 || matches!(c, '"' | '<' | '>' | '|' | ':' | '*' | '?' | '\\' | '/')
}

/// A file, or a link to one, as .NET's File.Exists says: something there that is not a folder.
pub(crate) fn file_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY == 0)
}

/// A folder, or a link to one, as .NET's Directory.Exists says.
pub(crate) fn directory_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leftover_item::{LeftoverConfidence, LeftoverItem};
    use crate::leftover_safety::{LeftoverSafety, SafetyRules};
    use crate::removal_restorer::RemovalHistory;

    fn date(text: &str) -> DateTime<FixedOffset> {
        DateTime::parse_from_rfc3339(text).unwrap()
    }

    /// A manifest exactly as the C# version writes one: System.Text.Json, WriteIndented,
    /// camelCase, the default encoder, ParsedKind and ParsedStatus included as numbers.
    const CSHARP_MANIFEST: &str = concat!(
        "{\r\n",
        "  \"format\": 2,\r\n",
        "  \"program\": \"Contoso Widget\",\r\n",
        "  \"removedAt\": \"2026-10-18T10:15:00.1234567+01:00\",\r\n",
        "  \"elevated\": false,\r\n",
        "  \"account\": \"S-1-5-21-1-2-3-1001\",\r\n",
        "  \"recycleBin\": true,\r\n",
        "  \"items\": [\r\n",
        "    {\r\n",
        "      \"kind\": \"RegistryValue\",\r\n",
        "      \"path\": \"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\",\r\n",
        "      \"registryKey\": \"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\",\r\n",
        "      \"valueName\": \"ContosoWidgetTray\",\r\n",
        "      \"displayPath\": \"HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\ContosoWidgetTray\",\r\n",
        "      \"owner\": null,\r\n",
        "      \"status\": \"Removed\",\r\n",
        "      \"message\": \"Removed (its key was backed up first).\",\r\n",
        "      \"reason\": \"Runs \\u0022C:\\\\Program Files\\\\Contoso\\\\Widget.exe\\u0022 \\u002B tray \\u0026 more \\u003Cok\\u003E\",\r\n",
        "      \"backup\": \"001 Run.reg\",\r\n",
        "      \"overridden\": false,\r\n",
        "      \"recycled\": false,\r\n",
        "      \"at\": \"2026-10-18T10:15:00+01:00\",\r\n",
        "      \"parsedKind\": 3,\r\n",
        "      \"parsedStatus\": 0\r\n",
        "    },\r\n",
        "    {\r\n",
        "      \"kind\": \"Folder\",\r\n",
        "      \"path\": \"C:\\\\Users\\\\Jos\\u00E9\\\\AppData\\\\Roaming\\\\Contoso Widget\",\r\n",
        "      \"registryKey\": null,\r\n",
        "      \"valueName\": null,\r\n",
        "      \"displayPath\": \"C:\\\\Users\\\\Jos\\u00E9\\\\AppData\\\\Roaming\\\\Contoso Widget\",\r\n",
        "      \"owner\": \"CONTOSO\\\\jos\\u00E9\",\r\n",
        "      \"status\": \"Removed\",\r\n",
        "      \"message\": \"Moved to the Recycle Bin. It was protected (it\\u0027s \\uD83D\\uDE00); you chose to remove it.\\r\\nTab\\there\",\r\n",
        "      \"reason\": \"Matches the program\\u0060s name\",\r\n",
        "      \"backup\": null,\r\n",
        "      \"overridden\": true,\r\n",
        "      \"recycled\": true,\r\n",
        "      \"at\": \"2026-10-18T10:15:00.5-07:30\",\r\n",
        "      \"parsedKind\": 1,\r\n",
        "      \"parsedStatus\": 0\r\n",
        "    },\r\n",
        "    {\r\n",
        "      \"kind\": \"Service\",\r\n",
        "      \"path\": \"ContosoSvc\",\r\n",
        "      \"registryKey\": null,\r\n",
        "      \"valueName\": null,\r\n",
        "      \"displayPath\": \"ContosoSvc\",\r\n",
        "      \"owner\": null,\r\n",
        "      \"status\": \"Refused\",\r\n",
        "      \"message\": \"Runs a program that is part of Windows.\",\r\n",
        "      \"reason\": \"forged\",\r\n",
        "      \"backup\": null,\r\n",
        "      \"overridden\": false,\r\n",
        "      \"recycled\": false,\r\n",
        "      \"at\": \"2026-10-18T09:15:00+00:00\",\r\n",
        "      \"parsedKind\": 4,\r\n",
        "      \"parsedStatus\": 3\r\n",
        "    }\r\n",
        "  ]\r\n",
        "}"
    );

    fn csharp_manifest() -> RemovalManifest {
        RemovalManifest {
            format: 2,
            program: Some("Contoso Widget".into()),
            removed_at: date("2026-10-18T10:15:00.1234567+01:00"),
            elevated: false,
            account: Some("S-1-5-21-1-2-3-1001".into()),
            recycle_bin: true,
            items: vec![
                ManifestItem {
                    kind: "RegistryValue".into(),
                    path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                    registry_key: Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into()),
                    value_name: Some("ContosoWidgetTray".into()),
                    display_path: Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\ContosoWidgetTray".into()),
                    owner: None,
                    status: "Removed".into(),
                    message: Some("Removed (its key was backed up first).".into()),
                    reason: Some(r#"Runs "C:\Program Files\Contoso\Widget.exe" + tray & more <ok>"#.into()),
                    backup: Some("001 Run.reg".into()),
                    overridden: false,
                    recycled: false,
                    at: Some(date("2026-10-18T10:15:00+01:00")),
                },
                ManifestItem {
                    kind: "Folder".into(),
                    path: r"C:\Users\José\AppData\Roaming\Contoso Widget".into(),
                    display_path: Some(r"C:\Users\José\AppData\Roaming\Contoso Widget".into()),
                    owner: Some(r"CONTOSO\josé".into()),
                    status: "Removed".into(),
                    message: Some(
                        "Moved to the Recycle Bin. It was protected (it's \u{1F600}); you chose to remove it.\r\nTab\there"
                            .into(),
                    ),
                    reason: Some("Matches the program`s name".into()),
                    overridden: true,
                    recycled: true,
                    at: Some(date("2026-10-18T10:15:00.5-07:30")),
                    ..Default::default()
                },
                ManifestItem {
                    kind: "Service".into(),
                    path: "ContosoSvc".into(),
                    display_path: Some("ContosoSvc".into()),
                    status: "Refused".into(),
                    message: Some("Runs a program that is part of Windows.".into()),
                    reason: Some("forged".into()),
                    at: Some(date("2026-10-18T09:15:00+00:00")),
                    ..Default::default()
                },
            ],
        }
    }

    #[test]
    fn a_manifest_written_by_the_csharp_version_reads_back_and_is_written_byte_for_byte() {
        let read = RemovalManifest::from_json(CSHARP_MANIFEST).unwrap().unwrap();
        assert_eq!(read, csharp_manifest());
        assert_eq!(read.items[0].parsed_kind(), Some(LeftoverKind::RegistryValue));
        assert_eq!(read.items[2].parsed_status(), Some(RemovalStatus::Refused));

        assert_eq!(csharp_manifest().to_json(), CSHARP_MANIFEST);

        // Through serde too, as the command line's JSON output would use it.
        let via_serde: RemovalManifest = serde_json::from_str(CSHARP_MANIFEST).unwrap();
        assert_eq!(via_serde, read);
    }

    #[test]
    fn property_names_are_read_whatever_their_case() {
        let json = r#"{"Format":2,"PROGRAM":"Contoso","RemovedAt":"2026-10-18T10:15:00Z","Elevated":true,
            "RecycleBin":false,"Items":[{"Kind":"File","Path":"C:\\x","Status":"Removed","Backup":null,"AT":null,
            "ParsedKind":0,"Unknown":{"nested":[1,2]}}]}"#;
        let manifest = RemovalManifest::from_json(json).unwrap().unwrap();

        assert_eq!(manifest.format, 2);
        assert_eq!(manifest.program.as_deref(), Some("Contoso"));
        assert_eq!(manifest.removed_at, date("2026-10-18T10:15:00+00:00"));
        assert!(manifest.elevated);
        assert_eq!(manifest.items.len(), 1);
        assert_eq!(manifest.items[0].path, r"C:\x");
        assert_eq!(manifest.items[0].at, None);
    }

    #[test]
    fn the_first_manifests_had_no_format_and_read_as_format_zero() {
        let json = r#"{
  "program": "Old Tool",
  "removedAt": "2026-08-01T12:00:00.25+02:00",
  "elevated": false,
  "recycleBin": true,
  "items": [
    {
      "kind": "RegistryKey",
      "path": "HKCU\\Software\\Old Tool",
      "registryKey": "HKCU\\Software\\Old Tool",
      "status": "Removed",
      "message": "Removed (backed up first)."
    }
  ]
}"#;
        let manifest = RemovalManifest::from_json(json).unwrap().unwrap();
        assert_eq!(manifest.format, 0);
        assert_eq!(manifest.account, None);
        assert_eq!(manifest.items[0].backup, None);
        assert!(!manifest.items[0].recycled);

        // Nothing at all still reads, with the C# defaults.
        let empty = RemovalManifest::from_json("{}").unwrap().unwrap();
        assert_eq!(empty, RemovalManifest::default());
        assert_eq!(format_date(&empty.removed_at), "0001-01-01T00:00:00+00:00");
        assert_eq!(RemovalManifest::from_json("null").unwrap(), None);
    }

    #[test]
    fn a_manifest_the_csharp_version_could_not_read_is_not_read() {
        for json in [
            r#"{"items":[{"path":"x","status":"Removed"}]}"#,    // kind is required
            r#"{"items":[{"kind":"File","status":"Removed"}]}"#, // so is path
            r#"{"items":[{"kind":"File","path":"x"}]}"#,         // and status
            r#"{"format":"2"}"#,                                 // numbers are numbers
            r#"{"format":2.5}"#,
            r#"{"elevated":"yes"}"#,
            r#"{"elevated":null}"#,
            r#"{"removedAt":null}"#,
            r#"{"removedAt":"yesterday"}"#,
            r#"{"program":5}"#,
            r#"{"items":{}}"#,
            r#"{"format":2,}"#, // no trailing commas
            r#"{"format":2} // comment"#,
            "[]",
        ] {
            assert!(RemovalManifest::from_json(json).is_err(), "{json}");
        }
    }

    #[test]
    fn dates_are_written_and_read_as_system_text_json_does() {
        assert_eq!(format_date(&date("2026-10-18T10:15:00+01:00")), "2026-10-18T10:15:00+01:00");
        assert_eq!(format_date(&date("2026-10-18T10:15:00.1000000-05:00")), "2026-10-18T10:15:00.1-05:00");
        assert_eq!(format_date(&date("2026-10-18T10:15:00.0000001Z")), "2026-10-18T10:15:00.0000001+00:00");
        // Beyond the 100 nanoseconds .NET keeps, the rest is dropped.
        assert_eq!(format_date(&date("2026-10-18T10:15:00.123456789+00:00")), "2026-10-18T10:15:00.1234567+00:00");

        assert_eq!(parse_date("2026-10-18T10:15:00Z"), Some(date("2026-10-18T10:15:00+00:00")));
        assert_eq!(parse_date("2026-10-18T10:15:00.5+0130"), Some(date("2026-10-18T10:15:00.5+01:30")));
        assert_eq!(parse_date("2026-10-18T10:15-02:00"), Some(date("2026-10-18T10:15:00-02:00")));
        assert_eq!(parse_date("2026-10-18T10:15:00.123456789123+00"), Some(date("2026-10-18T10:15:00.123456789Z")));
        assert_eq!(parse_date("0001-01-01T00:00:00+00:00"), Some(min_date()));

        // Without an offset, local time.
        let local = parse_date("2026-10-18T10:15:00").unwrap();
        assert_eq!(local.naive_local(), date("2026-10-18T10:15:00Z").naive_utc());
        assert!(parse_date("2026-10-18").is_some());

        for bad in [
            "",
            "2026-10-18T",
            "2026-13-01T00:00:00Z",
            "2026-10-18T25:00:00Z",
            "2026-10-18T10:15:00.Z",
            "2026-10-18 10:15:00",
            "2026-10-18T10:15:00+1",
        ] {
            assert!(parse_date(bad).is_none(), "{bad}");
        }

        // What is written now reads back exactly.
        let at = now();
        assert_eq!(parse_date(&format_date(&at)), Some(at));
    }

    #[test]
    fn firewall_rules_are_saved_as_the_csharp_version_saved_them() {
        let rules = vec![FirewallRuleInfo {
            name: "Contoso Widget".into(),
            application_name: Some(r"C:\Program Files\Contoso\widget.exe".into()),
            protocol: 6,
            local_ports: Some("80,443".into()),
            ..Default::default()
        }];

        let expected = concat!(
            "[\r\n",
            "  {\r\n",
            "    \"name\": \"Contoso Widget\",\r\n",
            "    \"description\": null,\r\n",
            "    \"applicationName\": \"C:\\\\Program Files\\\\Contoso\\\\widget.exe\",\r\n",
            "    \"serviceName\": null,\r\n",
            "    \"protocol\": 6,\r\n",
            "    \"localPorts\": \"80,443\",\r\n",
            "    \"remotePorts\": null,\r\n",
            "    \"localAddresses\": null,\r\n",
            "    \"remoteAddresses\": null,\r\n",
            "    \"icmpTypesAndCodes\": null,\r\n",
            "    \"direction\": 1,\r\n",
            "    \"action\": 1,\r\n",
            "    \"enabled\": true,\r\n",
            "    \"grouping\": null,\r\n",
            "    \"profiles\": 2147483647,\r\n",
            "    \"edgeTraversal\": false,\r\n",
            "    \"interfaceTypes\": null\r\n",
            "  }\r\n",
            "]"
        );

        assert_eq!(to_indented_json(&rules), expected);
        assert_eq!(serde_json::from_str::<Vec<FirewallRuleInfo>>(expected).unwrap(), rules);
        assert_eq!(to_indented_json(&Vec::<FirewallRuleInfo>::new()), "[]");
    }

    #[test]
    fn names_are_made_safe_for_files() {
        assert_eq!(sanitize(r#"Contoso: "Widget" <x64>/\|?*"#), "Contoso_ _Widget_ _x64______");
        assert_eq!(sanitize("  Widget.. "), "Widget");
        assert_eq!(sanitize("Widget ."), "Widget ");
        assert_eq!(sanitize("a\tb\u{1}"), "a_b_");
        assert_eq!(sanitize(&"x".repeat(80)), "x".repeat(60));
        // Sixty UTF-16 units, never half a character.
        assert_eq!(sanitize(&format!("{}\u{1F600}", "x".repeat(59))), "x".repeat(59));
        assert_eq!(sanitize(&format!("{}\u{1F600}", "x".repeat(58))), format!("{}\u{1F600}", "x".repeat(58)));
    }

    // ---- From OwnDataTests -----------------------------------------------------------------

    #[test]
    fn removals_from_both_programs_are_listed_together_newest_first() {
        let root = std::env::temp_dir().join(format!(
            "uproot-history-{:x}{:x}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let root = root.to_str().unwrap().to_string();

        let write = |name: &str, at: &str| {
            let folder = win::join(&root, name);
            fs::create_dir_all(&folder).unwrap();
            let manifest = RemovalManifest {
                format: RemovalManifest::CURRENT_FORMAT,
                program: Some(name.into()),
                removed_at: date(at),
                ..Default::default()
            };
            fs::write(win::join(&folder, MANIFEST_NAME), manifest.to_json()).unwrap();
        };

        write("2026-09-24 171500 Old", "2026-09-24T17:15:00Z");
        write("2026-10-18 101500 New", "2026-10-18T10:15:00Z");
        fs::create_dir_all(win::join(&root, "not a backup")).unwrap();

        let records = RemovalHistory::list(Some(&root));
        let names: Vec<&str> = records.iter().map(|r| r.name()).collect();
        assert_eq!(names, ["2026-10-18 101500 New", "2026-09-24 171500 Old"]);

        fs::remove_dir_all(&root).unwrap();
    }

    fn own_data_policy(root: &str) -> (LeftoverSafety, String, String) {
        let own = win::join_all(&[root, "AppData", "Local", "Uproot"]);
        let legacy = win::join_all(&[root, "AppData", "Local", "WGUpdater", "Uninstall backups"]);
        let safety = LeftoverSafety::new(
            SafetyRules {
                protected_folders: vec![win::join_all(&[root, "AppData", "Local"])],
                own_trees: vec![own.clone(), legacy.clone()],
                ..Default::default()
            },
            Vec::new(),
        );
        (safety, own, legacy)
    }

    fn own_root() -> String {
        win::join(&std::env::temp_dir().to_string_lossy(), "uproot-own")
    }

    #[test]
    fn nothing_in_its_own_folder_is_a_leftover() {
        let (safety, own, _) = own_data_policy(&own_root());
        let backup = win::join_all(&[&own, "Backups", "2026-10-18 101500 Contoso", "001 Contoso.reg"]);

        let verdict = safety.judge_path(&backup).unwrap();
        assert!(verdict.absolute);
        assert!(verdict.reason.contains("Uproot's own"), "{}", verdict.reason);
        assert!(safety.judge_path(&own).unwrap().absolute);
    }

    #[test]
    fn wgupdaters_backups_are_kept_too_but_the_rest_of_its_folder_is_not() {
        let root = own_root();
        let (safety, _, legacy) = own_data_policy(&root);

        assert!(safety.judge_path(&win::join(&legacy, "2026-09-24 171500 Contoso")).unwrap().absolute);

        // Its folder holds the backups, so it cannot go whole; its other files can.
        let wgupdater = win::join_all(&[&root, "AppData", "Local", "WGUpdater"]);
        assert!(safety.judge_path(&wgupdater).unwrap().reason.contains("backups"));
        assert!(safety.judge_path(&win::join(&wgupdater, "settings.json")).is_none());
    }

    #[test]
    fn a_folder_named_like_its_own_elsewhere_is_judged_normally() {
        let root = own_root();
        let (safety, _, _) = own_data_policy(&root);
        assert!(safety.judge_path(&win::join_all(&[&root, "AppData", "Local", "Uproot Tools"])).is_none());
    }

    #[test]
    fn this_machines_rules_cover_both_programs_folders_in_every_profile() {
        let profile = win::join_all(&[&own_root(), "Users", "someone"]);
        let rules = SafetyRules::for_this_machine(std::slice::from_ref(&profile), &[]);
        let has = |list: &[String], path: &str| list.iter().any(|p| crate::path_rules::same_path(p, path));

        assert!(has(&rules.own_trees, &data_root()));
        assert!(has(&rules.own_trees, &backup_trust::admin_root()));
        assert!(has(&rules.own_trees, &backup_trust::legacy_admin_root()));
        assert!(has(&rules.own_trees, &win::join_all(&[&profile, "AppData", "Local", "Uproot"])));
        assert!(has(
            &rules.own_trees,
            &win::join_all(&[&profile, "AppData", "Local", "WGUpdater", "Uninstall backups"])
        ));
        assert!(has(&rules.protected_folders, &win::app_base_directory()));
    }

    // ---- The backup folder -------------------------------------------------------------------

    #[test]
    fn nothing_is_written_until_something_is_removed() {
        let root = std::env::temp_dir().join(format!("uproot-unwritten-{:x}", std::process::id()));
        let root_text = root.to_str().unwrap().to_string();
        let mut backup = RemovalBackup::new(RemovalOptions {
            backup_root: Some(root_text.clone()),
            program_name: Some("Contoso: Widget".into()),
            ..Default::default()
        });

        let item = LeftoverItem::new(LeftoverKind::Folder, r"C:\Contoso", LeftoverConfidence::Likely, "test");
        backup.write_manifest(&[RemovalOutcome::new(item.clone(), RemovalStatus::Refused, "No.")]);
        assert!(backup.folder().is_none());
        assert!(!root.exists());

        // A removal of files alone still leaves a record.
        let mut removed = RemovalOutcome::new(item, RemovalStatus::Removed, "Moved to the Recycle Bin.");
        removed.recycled = true;
        backup.write_manifest(&[removed]);

        let folder = backup.folder().unwrap().to_string();
        assert!(win::file_name(&folder).ends_with(" Contoso_ Widget"));
        let record = RemovalHistory::read(&folder).unwrap();
        assert_eq!(record.manifest.format, RemovalManifest::CURRENT_FORMAT);
        assert_eq!(record.manifest.program.as_deref(), Some("Contoso: Widget"));
        assert!(record.manifest.items[0].recycled);
        assert_eq!(record.manifest.account, elevation::current_user_sid());

        // A second backup in the same second gets a folder of its own.
        let mut second = RemovalBackup::new(RemovalOptions {
            backup_root: Some(root_text.clone()),
            program_name: Some("Contoso: Widget".into()),
            ..Default::default()
        });
        let task = second.save_task(r"\Contoso\Updater", "<Task/>").unwrap();
        assert_eq!(task, r"Scheduled tasks\001 _Contoso_Updater.xml");
        assert_ne!(second.folder().unwrap(), folder);
        assert_eq!(fs::read_to_string(win::join(second.folder().unwrap(), &task)).unwrap(), "<Task/>");

        fs::remove_dir_all(&root).unwrap();
    }
}
