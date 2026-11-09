//! The tree under ProgramData where removals made as administrator keep their backups, locked
//! against change by standard accounts, and telling whether a folder in it still is.
//!
//! Only the locations are here so far; locking and checking are ported with the remover.

use crate::win;

/// A folder of its own in ProgramData, which any account can create folders in. If a standard
/// account made it first, it is taken back and locked, and what that account put in it stays
/// untrusted.
pub fn admin_root() -> String {
    win::join(&win::folder(win::Folder::CommonApplicationData), "Uproot Backups")
}

/// The tree WGUpdater used, when the uninstaller was part of it. Its backups are trusted on the
/// same terms as Uproot's own; nothing new is written there.
pub fn legacy_admin_root() -> String {
    win::join(&win::folder(win::Folder::CommonApplicationData), "WGUpdater Uninstall Backups")
}

/// The account's own folder in the admin tree.
pub fn admin_folder_for(sid: &str) -> String {
    win::join(&admin_root(), sid)
}

/// The account's folder in WGUpdater's admin tree.
pub fn legacy_admin_folder_for(sid: &str) -> String {
    win::join(&legacy_admin_root(), sid)
}
