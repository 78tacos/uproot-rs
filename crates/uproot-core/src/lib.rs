//! Uproot's engine: examining a program's uninstaller, running it, finding what it left behind,
//! and removing that with a backup that can be put back.
//!
//! A port of the C# Uproot engine, keeping its file formats so the two can read each other's
//! backups.

#![cfg(windows)]

pub mod backup_trust;
pub mod build_info;
pub mod cancel;
pub mod cli;
pub mod com;
pub mod elevation;
pub mod environment_path;
pub mod file_version;
pub mod firewall;
pub mod inno_setup_log;
pub mod installation;
pub mod installed_program;
pub mod leftover_item;
pub mod leftover_remover;
pub mod leftover_safety;
pub mod leftover_scan_context;
pub mod leftover_scanner;
pub mod msi;
pub mod path_rules;
pub mod process_runner;
pub mod program_inventory;
pub mod program_names;
pub mod program_owner;
pub mod recycle_bin;
pub mod reg_file;
pub mod reg_value;
pub mod registry_links;
pub mod registry_location;
pub mod removal_backup;
pub mod removal_restorer;
pub mod restore_point;
pub mod scheduled_tasks;
pub mod shared_dlls;
pub mod shortcut_file;
pub mod sizes;
pub mod store_apps;
pub mod text;
pub mod uninstall_command;
pub mod uninstall_session;
pub mod uninstall_target;
pub mod uninstaller_analyzer;
pub mod uninstaller_runner;
pub mod user_profiles;
pub mod win;

pub use cancel::{Cancel, Cancelled};
pub use installed_program::{InstalledProgram, InstallerTechnology, ProgramScope};
pub use registry_location::{Hive, RegistryLocation};
pub use uninstall_command::UninstallCommand;
