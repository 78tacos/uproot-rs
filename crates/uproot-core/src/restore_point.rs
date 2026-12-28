//! Creates a System Restore point before uninstalling, the way Revo and Windows Installer do.
//!
//! Goes through Windows PowerShell's Checkpoint-Computer rather than WMI directly so no
//! management package is needed. Windows allows one restore point per 24 hours by default and
//! silently declines the rest, so the count is compared before and after to report what really
//! happened rather than assuming success.

use std::path::Path;
use std::time::Duration;

use crate::cancel::{Cancel, Cancelled};
use crate::elevation;
use crate::process_runner::{self, ProcessResult, RunError, RunOptions};
use crate::win;

/// What asking for a restore point did, in words for the person who asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePointOutcome {
    pub created: bool,
    pub message: String,
}

impl RestorePointOutcome {
    fn new(created: bool, message: impl Into<String>) -> Self {
        Self { created, message: message.into() }
    }
}

/// The environment variable that carries the description to the script.
const DESCRIPTION_VARIABLE: &str = "UPROOT_RESTORE_POINT";

const SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
try {
    $before = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue).Count
    Checkpoint-Computer -Description $env:UPROOT_RESTORE_POINT -RestorePointType APPLICATION_UNINSTALL -WarningVariable warnings -WarningAction SilentlyContinue
    $after = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue).Count
    if ($after -gt $before) { 'CREATED' }
    elseif ($warnings) { 'SKIPPED ' + $warnings[0] }
    else { 'SKIPPED Windows did not create one. System Restore may be turned off for this drive.' }
} catch {
    'FAILED ' + $_.Exception.Message
}"#;

/// How long Windows gets to make the restore point.
const TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Creates a restore point named `description`. Errors only when `cancel` stops it; every other
/// failure is an outcome that says what went wrong.
pub fn create(description: &str, cancel: &Cancel) -> Result<RestorePointOutcome, Cancelled> {
    if !elevation::is_elevated() {
        return Ok(RestorePointOutcome::new(false, "Creating a restore point needs administrator rights."));
    }

    let powershell = powershell_path();
    if !Path::new(&powershell).is_file() {
        return Ok(RestorePointOutcome::new(false, "Windows PowerShell is not available."));
    }

    match run_script(&powershell, SCRIPT, description, cancel) {
        Ok(result) => Ok(interpret(&result.stdout, &result.stderr)),
        Err(RunError::Cancelled) => Err(Cancelled),
        Err(e) => {
            if cancel.is_cancelled() {
                return Err(Cancelled);
            }
            Ok(RestorePointOutcome::new(false, format!("Could not create a restore point: {e}")))
        }
    }
}

/// System32\WindowsPowerShell\v1.0\powershell.exe.
fn powershell_path() -> String {
    win::join_all(&[&win::system_directory(), "WindowsPowerShell", "v1.0", "powershell.exe"])
}

/// Runs a script in Windows PowerShell, with `description` in the environment.
fn run_script(powershell: &str, script: &str, description: &str, cancel: &Cancel) -> Result<ProcessResult, RunError> {
    // The description travels in the environment, never inside the script text, so a program
    // name with quotes in it cannot become PowerShell.
    let options = RunOptions {
        environment: vec![(DESCRIPTION_VARIABLE.to_string(), truncate(description, 250))],
        ..Default::default()
    };

    let encoded = encode_command(script);
    let arguments = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded];
    process_runner::run_with(powershell, &arguments, TIMEOUT, cancel, &options)
}

/// What the script's last line says happened.
fn interpret(output: &str, stderr: &str) -> RestorePointOutcome {
    let line = output.split('\n').map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("");

    if line.starts_with("CREATED") {
        return RestorePointOutcome::new(true, "Created a restore point.");
    }
    if let Some(reason) = line.strip_prefix("SKIPPED ") {
        return RestorePointOutcome::new(false, format!("No restore point: {reason}"));
    }
    if let Some(reason) = line.strip_prefix("FAILED ") {
        return RestorePointOutcome::new(false, format!("Could not create a restore point: {reason}"));
    }
    let trimmed_error = stderr.trim();
    if trimmed_error.is_empty() {
        RestorePointOutcome::new(false, "Could not create a restore point.")
    } else {
        RestorePointOutcome::new(false, format!("Could not create a restore point: {trimmed_error}"))
    }
}

/// At most `max` UTF-16 units of `value`, never splitting a character.
fn truncate(value: &str, max: usize) -> String {
    let mut units = 0;
    value
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= max
        })
        .collect()
}

/// A script as PowerShell's -EncodedCommand takes it: UTF-16LE, in base64.
fn encode_command(script: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);

    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_line_says_what_happened() {
        assert_eq!(
            interpret("noise\r\nCREATED\r\n\r\n", ""),
            RestorePointOutcome::new(true, "Created a restore point.")
        );
        assert_eq!(
            interpret("SKIPPED A new system restore point cannot be created.\n", ""),
            RestorePointOutcome::new(false, "No restore point: A new system restore point cannot be created.")
        );
        assert_eq!(
            interpret("FAILED Access is denied.\n", ""),
            RestorePointOutcome::new(false, "Could not create a restore point: Access is denied.")
        );
        assert_eq!(interpret("", ""), RestorePointOutcome::new(false, "Could not create a restore point."));
        assert_eq!(
            interpret("", "PowerShell crashed.\n"),
            RestorePointOutcome::new(false, "Could not create a restore point: PowerShell crashed.")
        );
        assert_eq!(interpret("SKIPPED \n", ""), RestorePointOutcome::new(false, "Could not create a restore point."));
    }

    #[test]
    fn a_long_description_is_cut_without_splitting_a_character() {
        assert_eq!(truncate("short", 250), "short");
        assert_eq!(truncate(&"a".repeat(300), 250).len(), 250);
        assert_eq!(truncate(&format!("{}😀", "a".repeat(249)), 250), "a".repeat(249));
    }

    #[test]
    fn scripts_are_encoded_as_powershell_reads_them() {
        let base64 = |bytes: &[u8]| {
            // Through encode_command's own alphabet, by building the UTF-16 it would encode.
            let units: Vec<u16> = bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            encode_command(&String::from_utf16(&units).unwrap())
        };
        assert_eq!(encode_command(""), "");
        assert_eq!(encode_command("a"), "YQA=");
        assert_eq!(encode_command("ab"), "YQBiAA==");
        assert_eq!(encode_command("abc"), "YQBiAGMA");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn the_description_reaches_the_script_as_data() {
        let powershell = powershell_path();
        if !Path::new(&powershell).is_file() {
            return;
        }
        let description = r#"Before uninstalling "Contoso" '$(Remove-Item x)'; exit"#;
        let result =
            run_script(&powershell, "'OK ' + $env:UPROOT_RESTORE_POINT", description, &Cancel::none()).unwrap();
        let line = result.stdout.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap();
        assert_eq!(line, format!("OK {description}"));
    }

    #[test]
    fn without_administrator_rights_nothing_is_attempted() {
        // Elevated, this would make a real restore point; only the refusal is tested.
        if elevation::is_elevated() {
            return;
        }
        let outcome = create("Uproot test", &Cancel::none()).unwrap();
        assert_eq!(outcome, RestorePointOutcome::new(false, "Creating a restore point needs administrator rights."));
    }
}
