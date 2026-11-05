//! Installing Uproot for everyone, and removing it again.
//!
//! There is one install: Program Files, for every account. The reason to install at all is that
//! Uproot often restarts itself with administrator rights, and a copy in Downloads or on the
//! Desktop is a file any program running as you could replace before you answer the prompt.
//! Program Files can only be changed by administrators, so the copy there is the one that runs
//! elevated.
//!
//! Only what the rest of the engine needs is here so far; installing and removing are ported
//! with the command line.

use crate::installed_program::InstalledProgram;
use crate::registry_location::Hive;
use crate::text::eq_ic;
use crate::win;

pub const APP_FILE: &str = "Uproot.exe";
pub const CLI_FILE: &str = "uproot.com";
pub const LOG_FILE: &str = "setup.log";

/// Uproot's own Apps & Features entry, under HKLM.
pub const UNINSTALL_KEY_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Uproot";

/// C:\Program Files\Uproot.
pub fn folder() -> String {
    win::join(&win::folder(win::Folder::ProgramFiles), "Uproot")
}

/// Whether `program` is Uproot's own Apps & Features entry.
pub fn is_this_program(program: &InstalledProgram) -> bool {
    program.key.hive == Hive::LocalMachine && eq_ic(&program.key.sub_key, UNINSTALL_KEY_PATH)
}
