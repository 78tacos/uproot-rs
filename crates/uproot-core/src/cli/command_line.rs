//! Parsing the command line.

use crate::leftover_item::ScanMode;

/// Exit codes, chosen so a script can branch on the result without parsing output.
pub mod exit_codes {
    pub const SUCCESS: i32 = 0;
    /// A scan found leftovers that could be removed, and nothing was removed.
    pub const LEFTOVERS_FOUND: i32 = 1;
    pub const USAGE_ERROR: i32 = 64;
    pub const FAILED: i32 = 70;
    /// 128 + SIGINT, the shell convention for "interrupted by Ctrl+C".
    pub const INTERRUPTED: i32 = 130;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CliVerb {
    /// No command: start the window.
    #[default]
    Gui,
    Help,
    Version,
    /// List installed programs, as Apps & Features would.
    Programs,
    /// Analyse a program's uninstaller without running it.
    Analyze,
    /// Scan for a program's leftovers without changing anything, unless --clean is given.
    Leftovers,
    /// Run a program's uninstaller, then scan for what it left behind.
    Uninstall,
    /// List past removals that can be undone.
    Backups,
    /// Put back what a past removal took.
    Restore,
    /// Install Uproot itself for everyone, in Program Files.
    SelfInstall,
    /// Remove the install for everyone. What Apps & Features runs.
    SelfUninstall,
}

impl CliVerb {
    fn name(self) -> &'static str {
        match self {
            CliVerb::Gui => "gui",
            CliVerb::Help => "help",
            CliVerb::Version => "version",
            CliVerb::Programs => "programs",
            CliVerb::Analyze => "analyze",
            CliVerb::Leftovers => "leftovers",
            CliVerb::Uninstall => "uninstall",
            CliVerb::Backups => "backups",
            CliVerb::Restore => "restore",
            CliVerb::SelfInstall => "selfinstall",
            CliVerb::SelfUninstall => "selfuninstall",
        }
    }
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandLineOptions {
    pub verb: CliVerb,
    pub json: bool,
    pub quiet: bool,
    /// The program named by analyze, leftovers or uninstall.
    pub program_query: Option<String>,
    /// --mode: how hard the leftover scan looks.
    pub scan_mode: ScanMode,
    /// --all-users: include every profile on the PC in the leftover scan.
    pub all_users: bool,
    /// --unattended: run the program's uninstaller without its dialogs, where it has a way to.
    pub unattended: bool,
    /// --clean: remove the recommended leftovers after scanning. Nothing is removed without it.
    pub clean: bool,
    /// --restore-point: create a System Restore point before uninstalling.
    pub restore_point: bool,
    /// --force: let leftovers --clean remove a program that is still installed.
    pub force: bool,
    /// --publisher: for leftovers of a program no longer listed, the publisher to search by too.
    pub publisher: Option<String>,
    /// --folder: for leftovers of a program no longer listed, the folder it was installed in.
    pub install_folder: Option<String>,
    /// restore: which past removal to undo — a backup folder's name, a unique start of one, or "latest".
    pub restore_query: Option<String>,
    pub error: Option<String>,
}

impl Default for CommandLineOptions {
    fn default() -> Self {
        CommandLineOptions {
            verb: CliVerb::Gui,
            json: false,
            quiet: false,
            program_query: None,
            scan_mode: ScanMode::Moderate,
            all_users: false,
            unattended: false,
            clean: false,
            restore_point: false,
            force: false,
            publisher: None,
            install_folder: None,
            restore_query: None,
            error: None,
        }
    }
}

impl CommandLineOptions {
    fn only(verb: CliVerb) -> Self {
        CommandLineOptions { verb, ..Default::default() }
    }

    fn fail(message: impl Into<String>) -> Self {
        CommandLineOptions { verb: CliVerb::Help, error: Some(message.into()), ..Default::default() }
    }
}

fn command_for(word: &str) -> Option<CliVerb> {
    Some(match word {
        "help" => CliVerb::Help,
        "version" => CliVerb::Version,
        "programs" | "list" | "--programs" => CliVerb::Programs,
        "analyze" | "analyse" | "--analyze" | "--analyse" => CliVerb::Analyze,
        "leftovers" | "--leftovers" => CliVerb::Leftovers,
        "uninstall" | "--uninstall-program" => CliVerb::Uninstall,
        "backups" | "--backups" => CliVerb::Backups,
        "restore" | "--restore" => CliVerb::Restore,
        "self-install" => CliVerb::SelfInstall,
        "self-uninstall" => CliVerb::SelfUninstall,
        _ => return None,
    })
}

/// A scan mode by name, or by its number as Enum.TryParse also took it.
fn parse_mode(text: &str) -> Option<ScanMode> {
    match text.trim() {
        "0" => Some(ScanMode::Safe),
        "1" => Some(ScanMode::Moderate),
        "2" => Some(ScanMode::Expert),
        other => other.parse().ok(),
    }
}

/// Parses the arguments. Anything unrecognised is an error rather than being ignored: a typo in a
/// script should fail loudly, not quietly do something else.
///
/// Commands are plain words (`uproot leftovers "Old Tool"`). The `--programs`, `--leftovers` and
/// similar forms WGUpdater's wgu used are accepted as well.
pub fn parse<S: AsRef<str>>(args: &[S]) -> CommandLineOptions {
    if args.is_empty() {
        return CommandLineOptions::default();
    }

    let mut options = CommandLineOptions::default();
    let mut verb = CliVerb::Gui;
    let takes_value = |i: usize| i + 1 < args.len() && !args[i + 1].as_ref().starts_with('-');

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_ref();
        let word = arg.to_lowercase();

        // A command word only counts as the first argument, so a program called "Backups" can
        // still be named: uproot leftovers Backups.
        if i == 0
            && let Some(command) = command_for(&word)
        {
            match command {
                CliVerb::Help | CliVerb::Version => return CommandLineOptions::only(command),

                CliVerb::Analyze | CliVerb::Leftovers | CliVerb::Uninstall => {
                    if !takes_value(i) {
                        return CommandLineOptions::fail(format!(
                            "{arg} needs a program name, for example: uproot {} \"Adobe Acrobat\"",
                            command.name()
                        ));
                    }
                    i += 1;
                    options.program_query = Some(args[i].as_ref().to_string());
                }

                CliVerb::Restore => {
                    if !takes_value(i) {
                        return CommandLineOptions::fail(
                            "restore needs a backup's name from uproot backups, or \"latest\".",
                        );
                    }
                    i += 1;
                    options.restore_query = Some(args[i].as_ref().to_string());
                }

                _ => {}
            }

            verb = command;
            i += 1;
            continue;
        }

        match word.as_str() {
            "--help" | "-h" | "-?" | "/?" => return CommandLineOptions::only(CliVerb::Help),

            "--version" | "-v" => return CommandLineOptions::only(CliVerb::Version),

            "--mode" => {
                if i + 1 >= args.len() {
                    return CommandLineOptions::fail("--mode needs safe, moderate or expert.");
                }
                i += 1;
                let Some(mode) = parse_mode(args[i].as_ref()) else {
                    return CommandLineOptions::fail(format!(
                        "Unknown scan mode '{}'. Use safe, moderate or expert.",
                        args[i].as_ref()
                    ));
                };
                options.scan_mode = mode;
            }

            "--publisher" => {
                if !takes_value(i) {
                    return CommandLineOptions::fail("--publisher needs a name.");
                }
                i += 1;
                options.publisher = Some(args[i].as_ref().to_string());
            }

            "--folder" => {
                if !takes_value(i) {
                    return CommandLineOptions::fail("--folder needs the folder the program was installed in.");
                }
                i += 1;
                options.install_folder = Some(args[i].as_ref().to_string());
            }

            "--json" => options.json = true,
            "--quiet" | "-q" => options.quiet = true,
            "--all-users" => options.all_users = true,
            "--unattended" => options.unattended = true,
            "--clean" => options.clean = true,
            "--restore-point" => options.restore_point = true,
            "--force" => options.force = true,

            // The window's own switch: restarting as administrator passes it.
            "--restarted" if i == 0 => return CommandLineOptions::default(),

            _ => {
                return CommandLineOptions::fail(if i == 0 {
                    format!("Unknown command '{arg}'. Run uproot help to see what is available.")
                } else {
                    format!("Unrecognised option '{arg}'. Run uproot help to see what is available.")
                });
            }
        }

        i += 1;
    }

    let scans = matches!(verb, CliVerb::Leftovers | CliVerb::Uninstall);

    if verb == CliVerb::Gui {
        return CommandLineOptions::fail("No command given. Run uproot help to see what is available.");
    }
    if options.clean && !scans {
        return CommandLineOptions::fail("--clean only applies to leftovers and uninstall.");
    }
    if options.publisher.is_some() && verb != CliVerb::Leftovers {
        return CommandLineOptions::fail("--publisher only applies to leftovers.");
    }
    if options.install_folder.is_some() && verb != CliVerb::Leftovers {
        return CommandLineOptions::fail("--folder only applies to leftovers.");
    }
    if options.force && !(verb == CliVerb::Leftovers && options.clean) {
        return CommandLineOptions::fail("--force only applies to leftovers --clean.");
    }
    if (options.unattended || options.restore_point) && verb != CliVerb::Uninstall {
        return CommandLineOptions::fail("--unattended and --restore-point only apply to uninstall.");
    }
    if (options.all_users || options.scan_mode != ScanMode::Moderate) && !scans {
        return CommandLineOptions::fail("--mode and --all-users only apply to leftovers and uninstall.");
    }
    if options.json && matches!(verb, CliVerb::SelfInstall | CliVerb::SelfUninstall) {
        return CommandLineOptions::fail("--json does not apply to self-install and self-uninstall.");
    }

    options.verb = verb;
    options
}

pub const USAGE: &str = r#"Uproot — uninstall programs, then remove what their uninstallers leave behind.

USAGE
  Uproot.exe                         Start the window.
  uproot <command> [options]         Run one command and exit.

COMMANDS
  programs [--json]                  List installed programs, as Apps & Features does,
                                     including Microsoft Store apps.
  analyze <name> [--json]            Examine a program's uninstaller without running it:
                                     what built it, what it will run, whether it can run
                                     unattended, and what it recorded installing.
  leftovers <name> [options]         Scan for what a program left behind. Changes nothing
                                     unless --clean is given. Works for a program that is
                                     no longer listed too; add --publisher, and --folder
                                     with the folder it was installed in, to help it.
  uninstall <name> [options]         Run the program's own uninstaller, wait for it to
                                     finish, then scan for leftovers.
  backups [--json]                   List past removals, newest first.
  restore <name>|latest [--json]     Put back what one removal took: registry keys and
                                     values, tasks, services, PATH entries and firewall
                                     rules from its backups, and files from the Recycle Bin.
  help                               Show this text.
  version                            Print the version, build number and commit.

INSTALLING UPROOT
  self-install [--quiet]             Install this copy for everyone: Program Files, a Start
                                     menu shortcut, PATH and Apps & Features. Asks for
                                     administrator rights once. Run it again to repair.
  self-uninstall [--quiet]           Remove that install. Backups of past removals stay.
  Restarting as administrator always uses the installed copy when there is one, since
  only administrators can change it.

SCAN OPTIONS (leftovers and uninstall)
  --mode safe|moderate|expert        How hard to look (default moderate). Safe finds only
                                     what is provably the program's; expert adds partial
                                     matches and a registry-wide search, never pre-selected.
  --all-users                        Include every profile on this PC. Needs an elevated
                                     prompt.
  --clean                            Remove the recommended leftovers: registry keys are
                                     backed up to .reg files, files go to the Recycle Bin.
  --force                            With leftovers --clean, allow it for a program that is
                                     still installed — a forced removal, for when its own
                                     uninstaller is broken.
  --unattended                       uninstall only: run the uninstaller without its
                                     dialogs, where it has a known way to.
  --restore-point                    uninstall only: create a System Restore point first.
                                     Needs an elevated prompt.
  Protected items are never removed from the command line. The window can, after a
  warning, because someone is there to read it.

OUTPUT
  --json                   Emit JSON instead of text, for scripting.
  --quiet, -q              Print nothing; rely on the exit code.

EXIT CODES
  0   The command succeeded; for leftovers, nothing removable was found.
  1   leftovers found something removable and --clean was not given.
  64  Bad usage.
  70  The command failed.
  130 Stopped with Ctrl+C.

EXAMPLES
  uproot programs --json > programs.json
  uproot analyze "Adobe Acrobat"
  uproot leftovers "Adobe Acrobat" --mode expert --json > leftovers.json
  uproot uninstall "Adobe Acrobat" --all-users --clean
  uproot leftovers "Old Tool" --folder "C:\Tools\OldTool"
  uproot restore latest

Uproot writes nothing until something is removed. Removals keep their backups under
%LOCALAPPDATA%\Uproot\Backups, or for an administrator under
%ProgramData%\Uproot Backups. Past removals WGUpdater made are listed and restored too."#;

#[cfg(test)]
mod tests {
    use super::*;

    /// Commands that take a name get one, so each is tested in the form someone would type.
    fn args(command: &str) -> Vec<&str> {
        match command.trim_start_matches('-') {
            "analyze" | "analyse" | "leftovers" | "uninstall" | "uninstall-program" => vec![command, "Adobe Acrobat"],
            "restore" => vec![command, "latest"],
            _ => vec![command],
        }
    }

    #[test]
    fn commands_are_plain_words() {
        for (command, expected) in [
            ("programs", CliVerb::Programs),
            ("list", CliVerb::Programs),
            ("analyze", CliVerb::Analyze),
            ("analyse", CliVerb::Analyze),
            ("leftovers", CliVerb::Leftovers),
            ("uninstall", CliVerb::Uninstall),
            ("backups", CliVerb::Backups),
            ("restore", CliVerb::Restore),
            ("help", CliVerb::Help),
            ("version", CliVerb::Version),
        ] {
            let options = parse(&args(command));
            assert_eq!(options.verb, expected, "{command}");
            assert_eq!(options.error, None, "{command}");
        }
    }

    #[test]
    fn the_forms_wgu_used_still_work() {
        for (command, expected) in [
            ("--programs", CliVerb::Programs),
            ("--analyze", CliVerb::Analyze),
            ("--leftovers", CliVerb::Leftovers),
            ("--uninstall-program", CliVerb::Uninstall),
            ("--backups", CliVerb::Backups),
            ("--restore", CliVerb::Restore),
            ("--help", CliVerb::Help),
            ("--version", CliVerb::Version),
        ] {
            let options = parse(&args(command));
            assert_eq!(options.verb, expected, "{command}");
            assert_eq!(options.error, None, "{command}");
        }
    }

    #[test]
    fn a_program_name_is_required() {
        for command in ["analyze", "leftovers", "uninstall"] {
            let options = parse(&[command]);
            assert_eq!(options.verb, CliVerb::Help);
            assert!(options.error.unwrap().contains("program name"));
        }
    }

    #[test]
    fn restore_needs_a_backup() {
        assert!(parse(&["restore"]).error.is_some());
        assert_eq!(parse(&["restore", "2026-10-01 Contoso"]).restore_query.as_deref(), Some("2026-10-01 Contoso"));
    }

    #[test]
    fn leftover_options_parse() {
        let options = parse(&[
            "leftovers",
            "Creative Cloud",
            "--publisher",
            "Adobe",
            "--mode",
            "EXPERT",
            "--all-users",
            "--clean",
        ]);

        assert_eq!(options.program_query.as_deref(), Some("Creative Cloud"));
        assert_eq!(options.publisher.as_deref(), Some("Adobe"));
        assert_eq!(options.scan_mode, ScanMode::Expert);
        assert!(options.all_users);
        assert!(options.clean);
    }

    #[test]
    fn a_program_can_be_named_like_a_command() {
        // Only the first word is a command; a program called "Backups" is still a name.
        let options = parse(&["leftovers", "backups"]);
        assert_eq!(options.verb, CliVerb::Leftovers);
        assert_eq!(options.program_query.as_deref(), Some("backups"));
    }

    #[test]
    fn the_default_mode_is_moderate_and_nothing_is_removed_unless_asked() {
        let options = parse(&["uninstall", "Contoso"]);
        assert_eq!(options.scan_mode, ScanMode::Moderate);
        assert!(!options.clean);
        assert!(!options.unattended);
    }

    #[test]
    fn an_unknown_mode_is_refused() {
        assert!(parse(&["leftovers", "Contoso", "--mode", "reckless"]).error.is_some());
        assert!(parse(&["leftovers", "Contoso", "--mode", "7"]).error.is_some());
        assert_eq!(parse(&["leftovers", "Contoso", "--mode", "0"]).scan_mode, ScanMode::Safe);
    }

    #[test]
    fn options_only_apply_where_they_mean_something() {
        assert!(parse(&["programs", "--clean"]).error.is_some());
        assert!(parse(&["uninstall", "Contoso", "--publisher", "X"]).error.is_some());
        assert!(parse(&["uninstall", "Contoso", "--folder", r"C:\Tools\Contoso"]).error.is_some());
        assert!(parse(&["leftovers", "Contoso", "--unattended"]).error.is_some());
        assert!(parse(&["backups", "--mode", "expert"]).error.is_some());
        assert!(parse(&["analyze", "Contoso", "--all-users"]).error.is_some());
    }

    #[test]
    fn force_only_goes_with_a_leftover_clean_up() {
        assert!(parse(&["leftovers", "Contoso", "--clean", "--force"]).force);
        assert!(parse(&["leftovers", "Contoso", "--force"]).error.is_some());
        assert!(parse(&["uninstall", "Contoso", "--clean", "--force"]).error.is_some());
    }

    #[test]
    fn nothing_unknown_is_ignored() {
        assert!(parse(&["scan"]).error.unwrap().contains("Unknown command"));
        assert!(parse(&["programs", "--fast"]).error.unwrap().contains("Unrecognised option"));
        assert!(parse(&["Adobe Acrobat"]).error.is_some());
    }

    #[test]
    fn no_arguments_or_a_restart_opens_the_window() {
        let none: [&str; 0] = [];
        assert_eq!(parse(&none).verb, CliVerb::Gui);
        assert_eq!(parse(&["--restarted"]).verb, CliVerb::Gui);
        assert_eq!(parse(&["--restarted"]).error, None);
    }

    #[test]
    fn json_does_not_apply_to_installing() {
        assert!(parse(&["self-install", "--json"]).error.is_some());
        assert_eq!(parse(&["self-uninstall", "--quiet"]).verb, CliVerb::SelfUninstall);
    }
}
