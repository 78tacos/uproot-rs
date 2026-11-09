//! Where removals keep their backups, and writing them.
//!
//! Only the folder locations are here so far; the backup itself is ported with the remover.

use crate::win;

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
