//! Microsoft Store and other MSIX apps installed for this account, which Apps & Features lists but
//! the Uninstall keys do not.
//!
//! Windows removes a packaged app completely — its install folder and its data folder under
//! AppData\Local\Packages both belong to Windows — so there is no uninstaller to analyse. What is
//! left for the leftover scan is whatever the app wrote outside its package: firewall rules,
//! startup entries, a folder of its own in Documents.

use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use chrono::NaiveDate;
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;
use windows::Win32::UI::Shell::SHLoadIndirectString;
use windows::core::PCWSTR;

use crate::cancel::Cancel;
use crate::installed_program::{InstalledProgram, ProgramScope};
use crate::path_rules;
use crate::process_runner::{self, RunError, RunOptions};
use crate::program_owner;
use crate::registry_location::RegistryLocation;
use crate::text::{eq_ic, fold, starts_with_ic, strip_prefix_ic};
use crate::uninstall_command::UninstallCommand;
use crate::uninstaller_runner::UninstallerRunResult;
use crate::win;

const REPOSITORY_PATH: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

/// Package full names are "Name_Version_Architecture_ResourceId_PublisherId": letters, digits,
/// dots, hyphens, underscores and a tilde for a neutral resource. Anything else is refused before
/// it goes near a command line.
static FULL_NAME_PATTERN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9.\-_~]{3,300}\z").unwrap());

pub fn is_valid_full_name(name: Option<&str>) -> bool {
    name.is_some_and(|n| FULL_NAME_PATTERN.is_match(n))
}

/// Packages Windows and other programs depend on, which Get-AppxPackage lists as removable but
/// which Settings does not offer to uninstall: the Store, winget and its sources, the Windows App
/// SDK runtime, the widgets platform. They are left out of the list.
const INFRASTRUCTURE_PREFIXES: &[&str] = &[
    "Microsoft.WindowsStore",
    "Microsoft.StorePurchaseApp",
    "Microsoft.DesktopAppInstaller",
    "Microsoft.Winget.",
    "Microsoft.WindowsAppRuntime",
    "MicrosoftCorporationII.WinAppRuntime",
    "Microsoft.WidgetsPlatformRuntime",
    "Microsoft.Services.Store.",
    "Microsoft.StoreExperienceHost",
    "Microsoft.NET.",
    "Microsoft.VCLibs",
    "Microsoft.UI.Xaml",
];

pub(crate) fn is_infrastructure(package_name: &str) -> bool {
    INFRASTRUCTURE_PREFIXES.iter().any(|p| starts_with_ic(package_name, p))
}

// One unreadable package must not empty the list, so errors are reported per package rather than
// stopping the script; and setting the output encoding is not allowed in constrained language
// mode, where the list still works without it.
const LIST_SCRIPT: &str = r#"$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
@(Get-AppxPackage -PackageTypeFilter Main -ErrorAction SilentlyContinue |
    Where-Object { -not $_.NonRemovable -and -not $_.IsFramework -and [string]$_.SignatureKind -ne 'System' } |
    ForEach-Object {
        [pscustomobject]@{
            Name = $_.Name
            FullName = $_.PackageFullName
            FamilyName = $_.PackageFamilyName
            Version = [string]$_.Version
            InstallLocation = $_.InstallLocation
            SignatureKind = [string]$_.SignatureKind
        }
    }) | ConvertTo-Json -Compress -Depth 2"#;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PackageRow {
    name: Option<String>,
    full_name: Option<String>,
    family_name: Option<String>,
    version: Option<String>,
    install_location: Option<String>,
    signature_kind: Option<String>,
}

/// The removable apps installed for the account this runs as. Takes a second or two: it asks
/// PowerShell. An error with the reason when the list cannot be read at all, rather than passing
/// an empty list off as "no Store apps".
pub fn read_all(cancel: &Cancel) -> Result<Vec<InstalledProgram>, String> {
    let (exit, output, error) =
        run_powershell(LIST_SCRIPT, Duration::from_secs(60), cancel, &[]).map_err(|e| match e {
            PowerShellError::Cancelled => "stopped".to_string(),
            PowerShellError::Other(message) => message,
        })?;

    let json = output.trim();
    if exit != 0 && json.is_empty() {
        return Err(if error.trim().is_empty() {
            "Windows PowerShell could not list them.".into()
        } else {
            error.trim().into()
        });
    }
    if json.is_empty() {
        return Ok(Vec::new());
    }

    let rows = parse_rows(json)?;

    // Resolving a display name loads the package's resources, which is slow one at a time.
    let pool = rayon::ThreadPoolBuilder::new().num_threads(8).build().map_err(|e| e.to_string())?;
    let mut apps: Vec<InstalledProgram> =
        pool.install(|| rows.par_iter().filter_map(|row| app_from_row(row, cancel)).collect());

    apps.sort_by_key(|a| fold(&a.display_name));
    Ok(apps)
}

/// ConvertTo-Json writes a lone object, not an array, when there is only one.
fn parse_rows(json: &str) -> Result<Vec<PackageRow>, String> {
    let parsed = if json.starts_with('[') {
        serde_json::from_str::<Vec<PackageRow>>(json)
    } else {
        serde_json::from_str::<PackageRow>(json).map(|single| vec![single])
    };
    parsed.map_err(|e| format!("Windows PowerShell's list could not be read: {e}"))
}

fn app_from_row(row: &PackageRow, cancel: &Cancel) -> Option<InstalledProgram> {
    if cancel.is_cancelled() {
        return None;
    }
    let full_name = row.full_name.as_deref().filter(|f| is_valid_full_name(Some(f)))?;
    let name = row.name.as_deref()?;
    if is_infrastructure(name) {
        return None;
    }

    let manifest = read_manifest(row.install_location.as_deref(), full_name, name);

    // A sparse package only lends a desktop program an identity for its shell extensions; Apps &
    // Features does not list it, and removing it would not remove the program.
    if manifest.is_sparse {
        return None;
    }

    let mut values = HashMap::new();
    values.insert(fold("PackageFamilyName"), row.family_name.clone().unwrap_or_default());
    values.insert(fold("SignatureKind"), row.signature_kind.clone().unwrap_or_default());

    // Get-AppxPackage lists this process's account's packages: tagged when that is not the person
    // signed in.
    Some(program_owner::tag(InstalledProgram {
        key: RegistryLocation::current_user(&format!(r"{REPOSITORY_PATH}\{full_name}")),
        package_full_name: Some(full_name.to_string()),
        display_name: manifest.display_name,
        publisher: manifest.publisher,
        display_version: row.version.clone(),
        install_location: row.install_location.clone(),
        install_date: install_date(row.install_location.as_deref()),
        scope: ProgramScope::User,
        values,
        ..Default::default()
    }))
}

/// A packaged app's install folder, when it is where Windows puts packages: a WindowsApps folder
/// on some drive. A package registered from anywhere else — in developer mode, say — gets no
/// install folder, and its leftovers are looked for by name.
pub fn package_folder(app: &InstalledProgram) -> Option<String> {
    let folder = path_rules::normalize(app.install_location.as_deref()?)?;
    let parent = win::parent(&folder).map(win::file_name)?;
    eq_ic(parent, "WindowsApps").then_some(folder)
}

fn install_date(folder: Option<&str>) -> Option<NaiveDate> {
    let metadata = std::fs::metadata(folder?).ok()?;
    if !metadata.is_dir() {
        return None;
    }
    let created: chrono::DateTime<chrono::Local> = metadata.created().ok()?.into();
    Some(created.date_naive())
}

struct ManifestFacts {
    display_name: String,
    publisher: Option<String>,
    is_sparse: bool,
}

/// The name and publisher the app shows, from its manifest, with resource references resolved;
/// and whether it is a sparse package, which only gives a desktop program an identity.
fn read_manifest(install_location: Option<&str>, full_name: &str, package_name: &str) -> ManifestFacts {
    let fallback = || ManifestFacts { display_name: package_name.to_string(), publisher: None, is_sparse: false };

    let Some(location) = install_location else { return fallback() };
    let manifest = win::join(location, "AppxManifest.xml");
    let Ok(xml) = std::fs::read_to_string(&manifest) else { return fallback() };
    let Ok(document) = roxmltree::Document::parse(&xml) else { return fallback() };

    let Some(properties) = document.root_element().children().find(|n| n.tag_name().name() == "Properties") else {
        return fallback();
    };

    let child_text = |name: &str| {
        properties.children().find(|n| n.tag_name().name() == name).and_then(|n| n.text()).map(str::to_string)
    };

    let sparse = properties
        .children()
        .any(|n| n.tag_name().name() == "AllowExternalContent" && n.text().is_some_and(|t| eq_ic(t.trim(), "true")));

    if sparse {
        return ManifestFacts { display_name: package_name.to_string(), publisher: None, is_sparse: true };
    }

    ManifestFacts {
        display_name: resolve(child_text("DisplayName").as_deref(), full_name, package_name)
            .unwrap_or_else(|| package_name.to_string()),
        publisher: resolve(child_text("PublisherDisplayName").as_deref(), full_name, package_name),
        is_sparse: false,
    }
}

/// "ms-resource:AppName" and its variants, looked up in the package's resources the way the Start
/// menu does. Unresolvable references give None rather than the raw reference.
fn resolve(value: Option<&str>, full_name: &str, package_name: &str) -> Option<String> {
    let value = value?.trim();
    if value.is_empty() {
        return None;
    }
    let Some(reference) = strip_prefix_ic(value, "ms-resource:") else { return Some(value.to_string()) };

    let candidates: Vec<String> = if reference.starts_with("//") {
        vec![format!("ms-resource:{reference}")]
    } else if reference.starts_with('/') {
        vec![format!("ms-resource://{package_name}{reference}")]
    } else {
        vec![
            format!("ms-resource://{package_name}/resources/{reference}"),
            format!("ms-resource://{package_name}/{reference}"),
        ]
    };

    for candidate in candidates {
        let source = win::wide(&format!("@{{{full_name}? {candidate}}}"));
        let mut buffer = vec![0u16; 1024];
        if unsafe { SHLoadIndirectString(PCWSTR(source.as_ptr()), &mut buffer, None) }.is_ok() {
            let text = win::from_wide(&buffer);
            if !text.is_empty() {
                return Some(text);
            }
        }
    }

    None
}

fn powershell_path() -> String {
    win::join_all(&[&win::system_directory(), "WindowsPowerShell", "v1.0", "powershell.exe"])
}

/// What removal amounts to, for showing only: [`uninstall`] is what runs, with the name passed in
/// the environment rather than on a command line.
pub fn remove_command(full_name: &str) -> UninstallCommand {
    UninstallCommand::new(powershell_path(), format!("-NoProfile -Command Remove-AppxPackage -Package {full_name}"))
}

/// Removes the app for the account this runs as and waits for Windows to finish. Stopping the wait
/// leaves Windows to carry on, as it does for any other uninstaller.
pub fn uninstall(
    app: &InstalledProgram,
    progress: Option<&dyn Fn(&str)>,
    stop_waiting: &Cancel,
) -> UninstallerRunResult {
    let Some(full_name) = app.package_full_name.as_deref().filter(|f| is_valid_full_name(Some(f))) else {
        return UninstallerRunResult {
            message: "This app's package name could not be read.".into(),
            ..Default::default()
        };
    };

    if let Some(progress) = progress {
        progress(&format!("Removing {}…", app.display_name));
    }

    // The name travels in the environment, not the script, even though it has been validated.
    let script = r#"$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
try { Remove-AppxPackage -Package $env:UPROOT_PACKAGE; 'REMOVED' } catch { 'FAILED ' + $_.Exception.Message }"#;

    let (output, error) =
        match run_powershell(script, Duration::from_secs(600), stop_waiting, &[("UPROOT_PACKAGE", full_name)]) {
            Ok((_, output, error)) => (output, error),
            Err(PowerShellError::Cancelled) => {
                return UninstallerRunResult {
                    started: true,
                    stopped_waiting: true,
                    message: format!("Stopped waiting. Windows may still be removing {}.", app.display_name),
                    ..Default::default()
                };
            }
            Err(PowerShellError::Other(message)) => (String::new(), message),
        };

    let line = output.split('\n').map(str::trim).filter(|l| !l.is_empty()).last().unwrap_or("").to_string();

    if line.starts_with("REMOVED") {
        return UninstallerRunResult {
            started: true,
            exit_code: Some(0),
            message: format!("Windows removed {}.", app.display_name),
            ..Default::default()
        };
    }

    let reason = line.strip_prefix("FAILED ").map(str::to_string).unwrap_or_else(|| error.trim().to_string());
    UninstallerRunResult {
        started: true,
        exit_code: Some(1),
        message: format!(
            "Windows could not remove {}: {}",
            app.display_name,
            if reason.trim().is_empty() { "no reason given." } else { reason.as_str() }
        ),
        ..Default::default()
    }
}

enum PowerShellError {
    Cancelled,
    Other(String),
}

/// Runs a script with Windows PowerShell, passed encoded so nothing in it is reinterpreted.
fn run_powershell(
    script: &str,
    timeout: Duration,
    cancel: &Cancel,
    environment: &[(&str, &str)],
) -> Result<(i32, String, String), PowerShellError> {
    let powershell = powershell_path();
    if !Path::new(&powershell).is_file() {
        return Ok((-1, String::new(), "Windows PowerShell is not available.".into()));
    }

    let encoded = encode_command(script);
    let options = RunOptions {
        environment: environment.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
        ..Default::default()
    };

    match process_runner::run_with(
        &powershell,
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded],
        timeout,
        cancel,
        &options,
    ) {
        Ok(result) => Ok((result.exit_code, result.stdout, result.stderr)),
        Err(RunError::Cancelled) => Err(PowerShellError::Cancelled),
        Err(RunError::Timeout(_)) => Ok((-1, String::new(), "PowerShell did not answer in time.".into())),
        Err(RunError::Start(message)) => Err(PowerShellError::Other(message)),
    }
}

/// A script as PowerShell's -EncodedCommand expects it: UTF-16LE, base64.
pub(crate) fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n =
            (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names_are_checked_before_use() {
        assert!(is_valid_full_name(Some("Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe")));
        assert!(is_valid_full_name(Some("Contoso.App_1.0.0.0_neutral_~_abc123")));
        assert!(!is_valid_full_name(Some("x; Remove-Item C:\\")));
        assert!(!is_valid_full_name(Some("ab")));
        assert!(!is_valid_full_name(None));
    }

    #[test]
    fn the_store_and_its_runtimes_are_left_out() {
        assert!(is_infrastructure("Microsoft.WindowsStore"));
        assert!(is_infrastructure("microsoft.vclibs.140.00"));
        assert!(is_infrastructure("Microsoft.DesktopAppInstaller"));
        // Ordinary Microsoft apps stay: Photos and the rest are what people remove.
        assert!(!is_infrastructure("Microsoft.Windows.Photos"));
        assert!(!is_infrastructure("MSTeams"));
    }

    #[test]
    fn one_package_or_many_parse() {
        let one = parse_rows(r#"{"Name":"A","FullName":"A_1_x64__p","FamilyName":"A_p","Version":"1","InstallLocation":null,"SignatureKind":"Store"}"#).unwrap();
        assert_eq!(one.len(), 1);
        let many = parse_rows(r#"[{"Name":"A"},{"Name":"B"}]"#).unwrap();
        assert_eq!(many.len(), 2);
        assert!(parse_rows("not json").is_err());
    }

    #[test]
    fn only_windowsapps_folders_count_as_package_folders() {
        let app = |location: &str| InstalledProgram { install_location: Some(location.into()), ..Default::default() };
        assert!(package_folder(&app(r"C:\Program Files\WindowsApps\Contoso_1.0_x64__abc")).is_some());
        assert!(package_folder(&app(r"C:\Dev\Contoso")).is_none());
    }

    #[test]
    fn scripts_encode_as_powershell_expects() {
        // "ab" in UTF-16LE is 61 00 62 00.
        assert_eq!(encode_command("ab"), "YQBiAA==");
    }
}
