//! An uninstall command split into the executable and its arguments.
//!
//! Registry uninstall strings are free text written by whoever authored the installer. They are
//! quoted, unquoted with spaces in the path, carry environment variables, or name a bare
//! "MsiExec.exe" that only resolves through the system directory. The arguments are kept as the
//! raw text the vendor wrote rather than re-tokenised, because each installer framework parses
//! its own command line and re-quoting it is how a working uninstaller gets broken.

use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::text::{ends_with_ic, eq_ic};
use crate::win;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallCommand {
    pub file_name: String,
    pub arguments: String,
}

static PRODUCT_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}").unwrap()
});

/// A PROPERTY=value pair, anchored: the caller checks the character before it, which the regex
/// crate cannot (it has no look-behind).
static MSI_PROPERTY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\A[A-Za-z_][A-Za-z0-9_.]*=("[^"]*"|\S+)"#).unwrap());

static MAINTENANCE_MODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(^|\s)[/-][Ii](\s|\{|$)").unwrap());

impl fmt::Display for UninstallCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

impl UninstallCommand {
    pub fn new(file_name: impl Into<String>, arguments: impl Into<String>) -> Self {
        Self { file_name: file_name.into(), arguments: arguments.into() }
    }

    pub fn is_msi_exec(&self) -> bool {
        eq_ic(win::file_stem(&self.file_name), "msiexec")
    }

    pub fn file_exists(&self) -> bool {
        Path::new(&self.file_name).is_file()
    }

    /// The command as it would be typed, for display.
    pub fn display(&self) -> String {
        if self.arguments.is_empty() {
            quote(&self.file_name)
        } else {
            format!("{} {}", quote(&self.file_name), self.arguments)
        }
    }

    /// Parses a registry command line. None when there is nothing usable in it.
    pub fn parse(command_line: Option<&str>) -> Option<UninstallCommand> {
        Self::parse_with(command_line, &|p| Path::new(p).is_file())
    }

    /// As [`parse`](Self::parse), with `file_exists` injectable so tests do not depend on the machine.
    pub fn parse_with(command_line: Option<&str>, file_exists: &dyn Fn(&str) -> bool) -> Option<UninstallCommand> {
        let command_line = command_line?.trim();
        if command_line.is_empty() {
            return None;
        }

        let text = win::expand_env(command_line);
        let (file, arguments) = if let Some(rest) = text.strip_prefix('"') {
            match rest.find('"') {
                None => (text.trim_matches('"').to_string(), String::new()),
                Some(close) => (rest[..close].to_string(), rest[close + 1..].trim().to_string()),
            }
        } else {
            split_unquoted(&text, file_exists)
        };

        let file = file.trim();
        if file.is_empty() {
            return None;
        }

        Some(UninstallCommand::new(resolve_system_executable(file, file_exists), arguments))
    }

    // ---- Windows Installer -------------------------------------------------------

    /// The product code an msiexec command acts on, if it names one.
    pub fn msi_product_code(&self) -> Option<String> {
        if !self.is_msi_exec() {
            return None;
        }
        PRODUCT_CODE.find(&self.arguments).map(|m| m.as_str().to_ascii_uppercase())
    }

    /// True when this msiexec command opens the package's maintenance screens (/I) rather than
    /// removing it (/X). Many vendors register /I — Adobe does — so "Uninstall" in Apps &
    /// Features lands on a Modify / Repair / Remove wizard instead of a removal.
    pub fn is_msi_maintenance_mode(&self) -> bool {
        self.is_msi_exec() && MAINTENANCE_MODE.is_match(&self.arguments)
    }

    /// msiexec /X for the product, keeping any PROPERTY=value pairs the vendor added. With
    /// `quiet` it shows progress but asks nothing, and never restarts on its own: a restart is
    /// reported through exit code 3010 instead.
    pub fn msi_remove(product_code: &str, quiet: bool, original_arguments: Option<&str>) -> UninstallCommand {
        let mut arguments = vec![format!("/X{product_code}")];
        if quiet {
            arguments.push("/qb".into());
            arguments.push("/norestart".into());
        }
        if let Some(original) = original_arguments {
            arguments.extend(msi_properties(original));
        }

        UninstallCommand::new(win::join(&win::system_directory(), "msiexec.exe"), arguments.join(" "))
    }

    /// Appends switches unless they are already present.
    pub fn with_switches(&self, switches: &[&str]) -> UninstallCommand {
        let extra: Vec<&str> = switches
            .iter()
            .copied()
            .filter(|s| {
                let pattern = format!(r"(?i)(^|\s){}(\s|$)", regex::escape(s));
                !Regex::new(&pattern).map(|r| r.is_match(&self.arguments)).unwrap_or(false)
            })
            .collect();

        if extra.is_empty() {
            return self.clone();
        }

        let joined = extra.join(" ");
        let arguments = if self.arguments.is_empty() { joined } else { format!("{} {}", self.arguments, joined) };
        UninstallCommand::new(self.file_name.clone(), arguments)
    }
}

/// Every PROPERTY=value pair in `arguments` that does not follow a word character or a dash.
fn msi_properties(arguments: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut previous: Option<char> = None;
    let mut index = 0;

    while index < arguments.len() {
        let rest = &arguments[index..];
        let c = rest.chars().next().unwrap();
        let after_word = previous.is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '-');

        if !after_word && let Some(m) = MSI_PROPERTY.find(rest) {
            found.push(m.as_str().to_string());
            previous = rest[..m.end()].chars().last();
            index += m.end();
            continue;
        }

        previous = Some(c);
        index += c.len_utf8();
    }

    found
}

/// An unquoted path with spaces is ambiguous: "C:\Program Files\App\uninst.exe /S" could split at
/// any space. The first split that names an existing .exe wins; failing that, the first that
/// merely ends in .exe, which is what a missing uninstaller still needs reported as.
fn split_unquoted(text: &str, file_exists: &dyn Fn(&str) -> bool) -> (String, String) {
    let mut boundaries: Vec<usize> = text.match_indices(' ').map(|(i, _)| i).collect();
    boundaries.push(text.len());

    let mut first_exe: Option<usize> = None;

    for end in boundaries {
        let candidate = &text[..end];
        if !ends_with_ic(candidate, ".exe") {
            continue;
        }
        if file_exists(candidate) {
            return (candidate.to_string(), text[end..].trim().to_string());
        }
        if first_exe.is_none() {
            first_exe = Some(end);
        }
    }

    if let Some(end) = first_exe {
        return (text[..end].to_string(), text[end..].trim().to_string());
    }

    match text.find(' ') {
        None => (text.to_string(), String::new()),
        Some(space) => (text[..space].to_string(), text[space + 1..].trim().to_string()),
    }
}

/// "MsiExec.exe" and "rundll32" mean the copies in the system directory.
fn resolve_system_executable(file: &str, file_exists: &dyn Fn(&str) -> bool) -> String {
    let rooted = file.starts_with('\\') || file.as_bytes().get(1) == Some(&b':');
    if rooted || file.contains('\\') || file.contains('/') {
        return file.to_string();
    }

    let name = if ends_with_ic(file, ".exe") { file.to_string() } else { format!("{file}.exe") };
    let system = win::join(&win::system_directory(), &name);

    if file_exists(&system) { system } else { file.to_string() }
}

fn quote(value: &str) -> String {
    if value.contains(' ') { format!("\"{value}\"") } else { value.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exists_only(paths: &'static [&'static str]) -> impl Fn(&str) -> bool {
        move |p| paths.iter().any(|x| eq_ic(x, p))
    }

    #[test]
    fn quoted_commands_split_at_the_quote() {
        let c = UninstallCommand::parse(Some(r#""C:\Program Files\App\unins000.exe" /SILENT"#)).unwrap();
        assert_eq!(c.file_name, r"C:\Program Files\App\unins000.exe");
        assert_eq!(c.arguments, "/SILENT");
    }

    #[test]
    fn unquoted_paths_with_spaces_find_the_existing_exe() {
        let exists = exists_only(&[r"C:\Program Files\My App\uninstall.exe"]);
        let c = UninstallCommand::parse_with(Some(r"C:\Program Files\My App\uninstall.exe /S"), &exists).unwrap();
        assert_eq!(c.file_name, r"C:\Program Files\My App\uninstall.exe");
        assert_eq!(c.arguments, "/S");
    }

    #[test]
    fn a_missing_exe_is_still_reported_as_the_file() {
        let c = UninstallCommand::parse_with(Some(r"C:\Gone\App\uninstall.exe /S"), &|_| false).unwrap();
        assert_eq!(c.file_name, r"C:\Gone\App\uninstall.exe");
        assert_eq!(c.arguments, "/S");
    }

    #[test]
    fn bare_msiexec_resolves_to_system32() {
        let c = UninstallCommand::parse(Some("MsiExec.exe /X{AC76BA86-1033-FFFF-7760-BC15014EA700}")).unwrap();
        assert!(c.is_msi_exec());
        assert!(c.file_name.to_ascii_lowercase().ends_with(r"system32\msiexec.exe"));
        assert_eq!(c.msi_product_code().as_deref(), Some("{AC76BA86-1033-FFFF-7760-BC15014EA700}"));
        assert!(!c.is_msi_maintenance_mode());
    }

    #[test]
    fn slash_i_is_the_maintenance_wizard() {
        let c = UninstallCommand::parse(Some("MsiExec.exe /I{AC76BA86-1033-FFFF-7760-BC15014EA700}")).unwrap();
        assert!(c.is_msi_maintenance_mode());
    }

    #[test]
    fn msi_removal_keeps_vendor_properties() {
        let c = UninstallCommand::msi_remove(
            "{11111111-2222-3333-4444-555555555555}",
            true,
            Some(r#"/I{11111111-2222-3333-4444-555555555555} REBOOT=ReallySuppress INSTALLDIR="C:\X Y" -A=B=C"#),
        );
        assert_eq!(
            c.arguments,
            r#"/X{11111111-2222-3333-4444-555555555555} /qb /norestart REBOOT=ReallySuppress INSTALLDIR="C:\X Y" B=C"#
        );
    }

    #[test]
    fn switches_are_added_once() {
        let c = UninstallCommand::new(r"C:\a\u.exe", "/S");
        assert_eq!(c.with_switches(&["/S", "/norestart"]).arguments, "/S /norestart");
        assert_eq!(c.with_switches(&["/s"]).arguments, "/S");
    }

    #[test]
    fn a_quoted_path_keeps_its_arguments_verbatim() {
        let c = UninstallCommand::parse_with(
            Some(r#""C:\Program Files\App\setup.exe" --uninstall --system-level"#),
            &|_| false,
        )
        .unwrap();
        assert_eq!(c.file_name, r"C:\Program Files\App\setup.exe");
        assert_eq!(c.arguments, "--uninstall --system-level");
    }

    #[test]
    fn arguments_after_the_existing_exe_are_kept_whole() {
        let exists = exists_only(&[r"C:\Program Files\My App\uninst.exe"]);
        let c = UninstallCommand::parse_with(Some(r"C:\Program Files\My App\uninst.exe /S /D=C:\x"), &exists).unwrap();
        assert_eq!(c.arguments, r"/S /D=C:\x");
    }

    #[test]
    fn maintenance_mode_is_told_apart_from_removal() {
        let msiexec = win::join(&win::system_directory(), "msiexec.exe");
        for (arguments, maintenance) in [
            ("/I{AC76BA86-1033-FFFF-7760-BC15014EA700}", true),
            ("/i {AC76BA86-1033-FFFF-7760-BC15014EA700}", true),
            ("/X{AC76BA86-1033-FFFF-7760-BC15014EA700}", false),
            ("/x {AC76BA86-1033-FFFF-7760-BC15014EA700} /qn", false),
        ] {
            let c = UninstallCommand::new(msiexec.clone(), arguments);
            assert_eq!(c.is_msi_maintenance_mode(), maintenance, "{arguments}");
            assert_eq!(c.msi_product_code().as_deref(), Some("{AC76BA86-1033-FFFF-7760-BC15014EA700}"));
        }
    }

    #[test]
    fn nothing_usable_is_none() {
        assert!(UninstallCommand::parse(None).is_none());
        assert!(UninstallCommand::parse(Some("   ")).is_none());
        assert!(UninstallCommand::parse(Some("\"\"")).is_none());
    }
}
