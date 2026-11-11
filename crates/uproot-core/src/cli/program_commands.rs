//! The command-line side of the uninstaller: list, analyse, scan for leftovers, uninstall.
//!
//! Scanning never changes anything. Removal needs --clean, and then takes only what the window
//! would have pre-selected — certain and likely items with no caution against them — because a
//! script has nobody to review the possible ones.

use std::io::Write;

use serde_json::{Value, json};

use super::command_line::{CommandLineOptions, exit_codes};
use crate::cancel::{Cancel, Cancelled};
use crate::elevation;
use crate::installed_program::{InstalledProgram, ProgramScope};
use crate::leftover_item::{LeftoverScanOptions, LeftoverScanResult, ScanMode};
use crate::leftover_remover::{RemovalOptions, RemovalReport, RemovalStatus};
use crate::path_rules;
use crate::program_inventory;
use crate::removal_backup;
use crate::removal_restorer::{RemovalHistory, RestoreStatus};
use crate::restore_point;
use crate::sizes;
use crate::store_apps;
use crate::text::{eq_ic, fold};
use crate::uninstall_session::{self, UninstallSession};
use crate::uninstaller_analyzer::{self, FindingTone, UninstallerProfile};
use crate::uninstaller_runner::UninstallerRunResult;
use crate::win;

type CommandResult = Result<i32, Cancelled>;

fn print_json(value: &Value) {
    println!("{}", serde_json::to_string_pretty(value).unwrap_or_default());
}

/// Progress on one line of stderr, overwritten as it changes.
fn progress_line(text: &str) {
    eprint!("\r{:<76}", truncate(text, 76));
    let _ = std::io::stderr().flush();
}

fn clear_progress_line() {
    eprint!("\r{}\r", " ".repeat(78));
}

fn store_apps_or_note(options: &CommandLineOptions, cancel: &Cancel) -> Vec<InstalledProgram> {
    match store_apps::read_all(cancel) {
        Ok(apps) => apps,
        Err(error) => {
            if !options.quiet {
                eprintln!("note: Microsoft Store apps could not be listed: {error}");
            }
            Vec::new()
        }
    }
}

// ---- programs ----------------------------------------------------------------

pub fn list(options: &CommandLineOptions, cancel: &Cancel) -> CommandResult {
    let store = store_apps_or_note(options, cancel);
    cancel.check()?;

    let mut programs = program_inventory::read_visible();
    programs.extend(store);
    programs.sort_by_key(|p| fold(&p.display_name));

    if options.json {
        let list: Vec<Value> = programs
            .iter()
            .map(|p| {
                json!({
                    "id": p.id(),
                    "name": p.display_name,
                    "version": p.display_version,
                    "publisher": p.publisher,
                    "scope": format!("{:?}", p.scope),
                    "owner": p.owner,
                    "installedFor": p.installed_for(),
                    "is32Bit": p.is_32bit,
                    "technology": format!("{:?}", uninstaller_analyzer::quick_detect(p)),
                    "installLocation": p.install_location,
                    "installDate": p.install_date.map(|d| d.format("%Y-%m-%d").to_string()),
                    "sizeKb": p.estimated_size_kb,
                    "uninstallString": p.uninstall_string,
                    "quietUninstallString": p.quiet_uninstall_string,
                })
            })
            .collect();
        print_json(&Value::Array(list));
        return Ok(exit_codes::SUCCESS);
    }

    if options.quiet {
        return Ok(exit_codes::SUCCESS);
    }

    println!("{} programs", programs.len());
    println!("{}", "─".repeat(30));
    for program in &programs {
        let technology = uninstaller_analyzer::describe(uninstaller_analyzer::quick_detect(program));
        println!(
            "  {:<46}  {:<16}  {:<16}  {technology}",
            truncate(&program.display_name, 46),
            truncate(program.display_version.as_deref().unwrap_or(""), 16),
            truncate(&program.installed_for(), 16)
        );
    }

    Ok(exit_codes::SUCCESS)
}

// ---- analyze -----------------------------------------------------------------

pub fn analyze(options: &CommandLineOptions, cancel: &Cancel) -> CommandResult {
    let Some(program) = resolve(options, false, cancel)? else { return Ok(exit_codes::USAGE_ERROR) };
    let analysis = uninstaller_analyzer::analyze(&program, cancel)?;

    if options.json {
        print_json(&analysis_json(&analysis));
    } else if !options.quiet {
        write_analysis(&analysis);
    }
    Ok(exit_codes::SUCCESS)
}

// ---- leftovers ---------------------------------------------------------------

pub fn leftovers(options: &CommandLineOptions, cancel: &Cancel) -> CommandResult {
    let Some(program) = resolve(options, true, cancel)? else { return Ok(exit_codes::USAGE_ERROR) };

    if options.install_folder.is_some() && program.is_registered {
        eprintln!(
            "--folder is for a program that is no longer listed, and {} is. Its own entry already says where it is \
             installed.",
            program.display_name
        );
        return Ok(exit_codes::USAGE_ERROR);
    }

    let session = UninstallSession::prepare(&program, cancel)?;
    let still_installed = program.is_registered && session.is_still_installed();

    // The window pre-selects nothing for a program that is still installed; a script has to say
    // outright that it means to break one.
    if still_installed && options.clean && !options.force {
        eprintln!(
            "{} is still installed, so --clean would force-remove it rather than uninstall it. Use \
             --uninstall-program, or add --force if its uninstaller is broken.",
            program.display_name
        );
        return Ok(exit_codes::USAGE_ERROR);
    }

    if !options.quiet && !options.json {
        if !program.is_registered {
            eprintln!("No installed program matches \"{}\"; searching by name only.", program.display_name);
        } else if still_installed {
            eprintln!(
                "{} is still installed. This lists what a forced removal would take; use --uninstall-program to \
                 uninstall it properly.",
                program.display_name
            );
        }
    }

    scan_and_maybe_clean(&session, options, still_installed, None, cancel)
}

// ---- uninstall ---------------------------------------------------------------

pub fn uninstall(options: &CommandLineOptions, cancel: &Cancel) -> CommandResult {
    let Some(program) = resolve(options, false, cancel)? else { return Ok(exit_codes::USAGE_ERROR) };

    // Elevated as someone else, your own per-user programs belong to a different account.
    if let Some(not_here) = crate::program_owner::why_not_here(&program) {
        eprintln!("{not_here}");
        return Ok(exit_codes::FAILED);
    }

    let mut session = UninstallSession::prepare(&program, cancel)?;
    let analysis = session.analysis.clone();
    let talk = !options.quiet && !options.json;

    if !analysis.can_uninstall() {
        if analysis.uninstaller_missing {
            eprintln!(
                "{}'s uninstaller is missing. Use --leftovers \"{}\" --clean to remove what is left.",
                program.display_name, program.display_name
            );
        } else {
            eprintln!("{} has no uninstall command.", program.display_name);
        }
        return Ok(exit_codes::FAILED);
    }

    if options.unattended && analysis.quiet_command.is_none() {
        eprintln!(
            "{}'s uninstaller has no known unattended mode; run it without --unattended to answer its questions.",
            program.display_name
        );
        return Ok(exit_codes::USAGE_ERROR);
    }

    if program.scope == ProgramScope::Machine && !elevation::is_elevated() && talk {
        eprintln!(
            "Not elevated: the uninstaller will ask for administrator rights itself, but leftovers in Program Files, \
             ProgramData and HKLM can only be removed from an elevated prompt."
        );
    }

    if options.restore_point {
        if talk {
            eprintln!("Creating a System Restore point…");
        }
        let restore = restore_point::create(&format!("Before uninstalling {}", program.display_name), cancel)?;
        if talk {
            eprintln!("{}", restore.message);
        }
    }

    if talk {
        let command = if options.unattended { &analysis.quiet_command } else { &analysis.interactive_command };
        eprintln!("Running {}", command.as_ref().map(|c| c.display()).unwrap_or_default());
    }

    // Ctrl+C stops the waiting, never the uninstaller: killing it part-way would leave the program
    // half removed.
    let progress = |text: &str| progress_line(text);
    let run = session.run_uninstaller(options.unattended, if talk { Some(&progress) } else { None }, cancel);

    if talk {
        clear_progress_line();
        eprintln!();
        eprintln!("{}", run.message);
    }

    if !run.started || run.cancelled {
        return Ok(exit_codes::FAILED);
    }

    let still_installed = session.is_still_installed();
    if still_installed && talk {
        eprintln!("{} still looks installed, so leftovers will not be removed.", program.display_name);
    }

    let options = CommandLineOptions { clean: options.clean && !still_installed, ..options.clone() };
    scan_and_maybe_clean(&session, &options, still_installed, Some(&run), cancel)
}

// ---- Shared ------------------------------------------------------------------

fn scan_and_maybe_clean(
    session: &UninstallSession,
    options: &CommandLineOptions,
    still_installed: bool,
    run: Option<&UninstallerRunResult>,
    cancel: &Cancel,
) -> CommandResult {
    let talk = !options.quiet && !options.json;
    let elevated = elevation::is_elevated();

    if options.all_users && !elevated && talk {
        eprintln!("--all-users needs an elevated prompt; scanning only your own profile.");
    }

    let progress = |text: &str| progress_line(text);
    let scan_options = LeftoverScanOptions {
        mode: options.scan_mode,
        include_all_profiles: options.all_users,
        program_still_installed: still_installed,
    };
    let result = session.scan(&scan_options, if talk { Some(&progress) } else { None }, cancel)?;

    if talk {
        clear_progress_line();
    }

    // The list goes out before anything is removed, so an interrupted clean-up still shows what it
    // was working through.
    if talk {
        write_leftovers(session.program(), &result, options.scan_mode);
    }

    let mut report: Option<RemovalReport> = None;

    if options.clean {
        let chosen: Vec<_> = result.items.iter().filter(|i| i.recommended()).cloned().collect();
        if !chosen.is_empty() {
            if talk {
                println!();
                eprintln!("Removing the {} recommended item(s)…", chosen.len());
            }
            report = Some(session.remove(&chosen, &RemovalOptions::default(), None, cancel)?);
        }
    }

    if options.json {
        let timings: serde_json::Map<String, Value> = result
            .timings
            .iter()
            .map(|(stage, elapsed)| (stage.clone(), json!(round(elapsed.as_secs_f64(), 2))))
            .collect();
        let items: Vec<Value> = result
            .items
            .iter()
            .map(|i| {
                json!({
                    "kind": i.kind.as_str(),
                    "category": format!("{:?}", i.category()),
                    "path": i.display_path(),
                    "confidence": format!("{:?}", i.confidence),
                    "mode": i.mode.to_string(),
                    "recommended": i.recommended(),
                    "onlyIfEmpty": i.only_if_empty,
                    "owner": i.owner,
                    "sizeBytes": i.size_bytes,
                    "needsElevation": i.needs_elevation,
                    "reason": i.reason,
                    "caution": i.caution,
                    "protectedBecause": i.protected_because,
                })
            })
            .collect();

        print_json(&json!({
            "program": session.program().display_name,
            "registered": session.program().is_registered,
            "stillInstalled": still_installed,
            "mode": options.scan_mode.to_string(),
            "elevated": elevated,
            "uninstaller": run.map(|r| json!({
                "Message": r.message,
                "ExitCode": r.exit_code,
                "RestartRequired": r.restart_required(),
                "StoppedWaiting": r.stopped_waiting,
            })),
            "elapsedSeconds": round(result.elapsed.as_secs_f64(), 1),
            "timings": timings,
            "notes": result.notes,
            "items": items,
            "removal": report.as_ref().map(|r| json!({
                "backupFolder": r.backup_folder,
                "outcomes": r.outcomes.iter().map(|o| json!({
                    "path": o.item.display_path(),
                    "status": o.status.as_str(),
                    "message": o.message,
                })).collect::<Vec<_>>(),
            })),
        }));
    } else if talk && let Some(report) = &report {
        write_report(report);
    }

    if let Some(report) = &report {
        return Ok(if report.failed() > 0 { exit_codes::FAILED } else { exit_codes::SUCCESS });
    }

    // Like a scan: 0 means checked and clean, 1 means something was found.
    Ok(if result.items.iter().any(|i| !i.is_protected()) { exit_codes::LEFTOVERS_FOUND } else { exit_codes::SUCCESS })
}

/// Finds the one program a query means. Ambiguity is an error listing the candidates, never a
/// guess: picking the wrong program to uninstall is not a mistake a script should be able to make.
/// Store apps are asked about unless a desktop program matches exactly, since listing them takes a
/// second or two; then both lists are searched together, so an exact Store app name beats a desktop
/// program that merely contains it ("Microsoft Teams" is not the Teams add-in).
fn resolve(
    options: &CommandLineOptions,
    allow_unregistered: bool,
    cancel: &Cancel,
) -> Result<Option<InstalledProgram>, Cancelled> {
    let query = options.program_query.clone().unwrap_or_default();
    let trimmed = query.trim();
    let desktop = program_inventory::read_visible();

    let mut matches: Vec<InstalledProgram> = program_inventory::find(&desktop, &query).into_iter().cloned().collect();

    let exact = !matches.is_empty()
        && matches
            .iter()
            .all(|m| eq_ic(&m.id(), trimmed) || eq_ic(m.key_name(), trimmed) || eq_ic(&m.display_name, trimmed));

    if !exact {
        let store = store_apps_or_note(options, cancel);
        cancel.check()?;
        let mut all = desktop.clone();
        all.extend(store);
        matches = program_inventory::find(&all, &query).into_iter().cloned().collect();
    }

    if matches.len() == 1 {
        return Ok(matches.pop());
    }

    if matches.len() > 1 {
        eprintln!(
            "\"{query}\" matches {} programs. Use the exact name, or the entry path from --programs --json:",
            matches.len()
        );
        for program in matches.iter().take(15) {
            eprintln!("  {}    {}", program.display_name, program.id());
        }
        return Ok(None);
    }

    if allow_unregistered {
        if let Some(folder) = &options.install_folder {
            if let Some(problem) = uninstall_session::check_install_folder(Some(folder)) {
                eprintln!("--folder {folder}: {problem}");
                return Ok(None);
            }
            let normalized = path_rules::normalize(folder);
            return Ok(Some(InstalledProgram::for_name(&query, options.publisher.as_deref(), normalized.as_deref())));
        }
        return Ok(Some(InstalledProgram::for_name(&query, options.publisher.as_deref(), None)));
    }

    eprintln!("No installed program matches \"{query}\". Run uproot programs to see the list.");
    Ok(None)
}

// ---- backups and restore -------------------------------------------------------

pub fn backups(options: &CommandLineOptions) -> CommandResult {
    let records = RemovalHistory::list(None);

    if options.json {
        let list: Vec<Value> = records
            .iter()
            .map(|r| {
                json!({
                    "name": r.name(),
                    "folder": r.folder,
                    "program": r.manifest.program,
                    "removedAt": removal_backup::format_date(&r.manifest.removed_at),
                    "elevated": r.manifest.elevated,
                    "removed": r.removed().len(),
                    "restorable": r.restorable().len(),
                    "oldFormat": r.is_old_format(),
                })
            })
            .collect();
        print_json(&Value::Array(list));
        return Ok(exit_codes::SUCCESS);
    }

    if options.quiet {
        return Ok(exit_codes::SUCCESS);
    }

    if records.is_empty() {
        println!("No removals have been backed up.");
        return Ok(exit_codes::SUCCESS);
    }

    println!("{} past removal{}, newest first", records.len(), if records.len() == 1 { "" } else { "s" });
    println!("{}", "─".repeat(40));

    for record in &records {
        let restorable = if record.is_old_format() {
            "older format: restore by hand from the folder".to_string()
        } else {
            format!("{} can be restored", record.restorable().len())
        };
        let when = record.manifest.removed_at.with_timezone(&chrono::Local).format("%-m/%-d/%Y %-I:%M %p");
        println!("  {}", record.name());
        println!("      {when}  ·  {} removed  ·  {restorable}", record.removed().len());
    }

    println!();
    println!("Undo one with: uproot restore \"<name>\"   (or uproot restore latest)");
    Ok(exit_codes::SUCCESS)
}

pub fn restore(options: &CommandLineOptions, cancel: &Cancel) -> CommandResult {
    let records = RemovalHistory::list(None);
    let query = options.restore_query.clone().unwrap_or_default();
    let Some(record) = RemovalHistory::find(&records, &query) else {
        eprintln!("No single backup matches \"{query}\". Run uproot backups to see them.");
        return Ok(exit_codes::USAGE_ERROR);
    };

    let items = record.restorable();
    let talk = !options.quiet && !options.json;

    if items.is_empty() {
        if record.is_old_format() {
            eprintln!(
                "{} was made by an earlier version that did not record which backup is which. Its .reg files can be \
                 double-clicked to put keys back: {}",
                record.name(),
                record.folder
            );
        } else {
            eprintln!("Nothing in {} can be restored.", record.name());
        }
        return Ok(exit_codes::FAILED);
    }

    if talk {
        eprintln!("Restoring {} item(s) from {}…", items.len(), record.name());
    }

    let report = uninstall_session::restore(record, &items, None, cancel)?;

    if options.json {
        print_json(&json!({
            "backup": record.name(),
            "elevated": elevation::is_elevated(),
            "outcomes": report.outcomes.iter().map(|o| json!({
                "kind": o.item.kind,
                "path": o.item.display_path.clone().unwrap_or_else(|| o.item.path.clone()),
                "status": o.status.as_str(),
                "message": o.message,
            })).collect::<Vec<_>>(),
        }));
    } else if talk {
        for outcome in &report.outcomes {
            let status = match outcome.status {
                RestoreStatus::Restored => "restored",
                RestoreStatus::RestoredNeedsRestart => "restart ",
                RestoreStatus::Skipped => "skipped ",
                RestoreStatus::Refused => "refused ",
                RestoreStatus::Failed => "failed  ",
            };
            println!("  {status}  {}", outcome.item.display_path.as_deref().unwrap_or(&outcome.item.path));
            if outcome.status != RestoreStatus::Restored {
                for line in wrap(&outcome.message, 66) {
                    println!("{:12}{line}", "");
                }
            }
        }
        println!();
        println!("Restore: {}.", report.summary());
    }

    Ok(if report.not_restored() > 0 { exit_codes::FAILED } else { exit_codes::SUCCESS })
}

// ---- Writing results ---------------------------------------------------------

fn analysis_json(analysis: &UninstallerProfile) -> Value {
    json!({
        "program": analysis.program.display_name,
        "id": analysis.program.id(),
        "technology": format!("{:?}", analysis.technology),
        "registeredCommand": analysis.registered_command.as_ref().map(|c| c.display()),
        "interactiveCommand": analysis.interactive_command.as_ref().map(|c| c.display()),
        "quietCommand": analysis.quiet_command.as_ref().map(|c| c.display()),
        "uninstallerMissing": analysis.uninstaller_missing,
        "uninstallerCompany": analysis.uninstaller_company,
        "installLocation": analysis.install_location,
        "msi": analysis.msi.as_ref().map(|msi| json!({
            "ProductCode": msi.product_code,
            "UpgradeCode": msi.upgrade_code,
            "LocalPackage": msi.local_package,
            "ComponentCount": msi.component_count,
            "InstalledComponentCount": msi.installed_component_count,
            "SharedComponentCount": msi.shared_component_count,
            "CustomActionCount": msi.custom_action_count,
            "PatchCount": msi.patch_count,
            "files": msi.files.len(),
            "registry": msi.registry.len(),
            "Services": msi.services,
            "relatedProducts": msi.related_products,
        })),
        "inno": analysis.inno.as_ref().map(|inno| json!({
            "AppId": inno.app_id,
            "AppName": inno.app_name,
            "files": inno.files.len(),
            "registryKeys": inno.registry_keys.len(),
        })),
        "findings": analysis.findings.iter().map(|f| json!({
            "tone": format!("{:?}", f.tone),
            "Title": f.title,
            "Detail": f.detail,
        })).collect::<Vec<_>>(),
    })
}

fn write_analysis(analysis: &UninstallerProfile) {
    let program = &analysis.program;

    println!("{}", program.display_name);
    println!("{}", "─".repeat(78.min(program.display_name.chars().count() + 4)));
    println!("  Entry:        {}", program.id());
    let summary = program.summary();
    if !summary.trim().is_empty() {
        println!("  Details:      {summary}");
    }
    println!("  Installer:    {}", analysis.technology_name());
    if let Some(registered) = &analysis.registered_command {
        println!("  Registered:   {}", registered.display());
    }
    if let Some(interactive) = &analysis.interactive_command
        && Some(interactive) != analysis.registered_command.as_ref()
    {
        println!("  Will run:     {}", interactive.display());
    }
    println!(
        "  Unattended:   {}",
        analysis.quiet_command.as_ref().map(|c| c.display()).unwrap_or_else(|| "not available".into())
    );
    println!("  Installed at: {}", analysis.install_location.as_deref().unwrap_or("not recorded"));
    println!();

    for finding in &analysis.findings {
        let marker = match finding.tone {
            FindingTone::Good => "+",
            FindingTone::Warning => "!",
            FindingTone::Info => "-",
        };
        println!("  {marker} {}", finding.title);
        for line in wrap(&finding.detail, 72) {
            println!("      {line}");
        }
    }
}

fn write_leftovers(program: &InstalledProgram, result: &LeftoverScanResult, mode: ScanMode) {
    let removable = result.items.iter().filter(|i| !i.is_protected()).count();
    let headline = format!("Leftovers of {} — {mode} scan, {:.1}s", program.display_name, result.elapsed.as_secs_f64());

    println!("{headline}");
    println!("{}", "─".repeat(78.min(headline.chars().count())));

    if result.items.is_empty() {
        println!("Nothing found.");
    } else {
        let bytes = result.recommended_bytes();
        let size = if bytes > 0 { format!(" ({})", sizes::format(bytes)) } else { String::new() };
        println!("{removable} found, {} recommended{size}", result.recommended_count());
        println!();

        let mut category = None;
        for item in &result.items {
            if Some(item.category()) != category {
                category = Some(item.category());
                let count = result.items.iter().filter(|i| Some(i.category()) == category).count();
                println!();
                println!("  {} ({count})", item.category_name().to_uppercase());
            }

            let check = if item.is_protected() {
                "[-]"
            } else if item.recommended() {
                "[x]"
            } else {
                "[ ]"
            };
            let confidence =
                if item.is_protected() { "Protected".to_string() } else { format!("{:?}", item.confidence) };
            let size =
                item.size_bytes.filter(|&b| b > 0).map(|b| format!("  ({})", sizes::format(b))).unwrap_or_default();
            let owner = item.owner.as_ref().map(|o| format!("  [{o}]")).unwrap_or_default();

            println!("  {check} {confidence:<9}  {:<23}  {}{size}{owner}", item.kind_name(), item.display_path());
            for line in wrap(item.protected_because.as_deref().unwrap_or(&item.reason), 64) {
                println!("{:41}{line}", "");
            }
            if let Some(caution) = &item.caution {
                println!("{:41}Caution: {caution}", "");
            }
        }
    }

    for note in &result.notes {
        println!();
        for line in wrap(note, 76) {
            eprintln!("note: {line}");
        }
    }

    if !elevation::is_elevated() && result.items.iter().any(|i| i.needs_elevation && !i.is_protected()) {
        eprintln!("note: some of these need an elevated prompt to remove.");
    }
}

fn write_report(report: &RemovalReport) {
    println!();
    println!("Removal: {}.", report.summary());

    for outcome in report.outcomes.iter().filter(|o| matches!(o.status, RemovalStatus::Failed | RemovalStatus::Refused))
    {
        eprintln!("  could not remove {}: {}", outcome.item.display_path(), outcome.message);
    }

    if let Some(folder) = &report.backup_folder {
        println!("Backups: {folder}");
        println!("Undo with: uproot restore \"{}\"", win::file_name(folder));
    }
}

fn round(value: f64, places: i32) -> f64 {
    let factor = 10f64.powi(places);
    (value * factor).round() / factor
}

/// Words laid out in lines of at most `width` characters.
pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();

    for word in text.split(' ').filter(|w| !w.is_empty()) {
        let length = line.chars().count();
        if length > 0 && length + word.chars().count() + 1 > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }

    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

pub(crate) fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        let mut cut: String = value.chars().take(max - 1).collect();
        cut.push('…');
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_wraps_at_word_boundaries() {
        assert_eq!(wrap("one two three four", 9), vec!["one two", "three", "four"]);
        assert_eq!(wrap("  spaced   out  ", 40), vec!["spaced out"]);
        assert!(wrap("", 10).is_empty());
    }

    #[test]
    fn long_values_are_cut_with_an_ellipsis() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdefghijk", 5), "abcd…");
    }
}
