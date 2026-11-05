//! Turns display names and publishers into the names a program's files and keys are likely to
//! carry, and compares names against them.
//!
//! Everything here errs towards not matching. A false negative leaves a folder behind, which is
//! what the built-in uninstaller already did; a false positive offers someone else's data for
//! deletion.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::text::{find_ic, fold, strip_prefix_ic};
use crate::win;

/// How closely a folder or key name matches a program name. Ordered weakest to strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NameMatch {
    None,
    /// The program name appears as a whole word inside it: "Launch Acrobat Helper".
    Contains,
    /// It starts with the program name and then a separator: "Acrobat Distiller".
    Prefix,
    /// The same name, ignoring case, spacing and punctuation: "AdobeAcrobat".
    Exact,
}

/// Names that say nothing about which product something belongs to. A program whose cleaned name
/// is one of these contributes no name to match on, so an app called "Tools" can never claim
/// every folder called Tools.
const GENERIC: &[&str] = &[
    "microsoft",
    "windows",
    "system",
    "system32",
    "syswow64",
    "common",
    "common files",
    "shared",
    "program",
    "programs",
    "program files",
    "programdata",
    "data",
    "appdata",
    "local",
    "locallow",
    "roaming",
    "temp",
    "tmp",
    "cache",
    "caches",
    "update",
    "updates",
    "updater",
    "setup",
    "install",
    "installer",
    "installers",
    "uninstall",
    "uninstaller",
    "service",
    "services",
    "driver",
    "drivers",
    "runtime",
    "runtimes",
    "tools",
    "tool",
    "bin",
    "lib",
    "app",
    "apps",
    "application",
    "applications",
    "software",
    "plugins",
    "plugin",
    "addins",
    "addin",
    "extensions",
    "extension",
    "packages",
    "package",
    "help",
    "docs",
    "documentation",
    "resources",
    "config",
    "configuration",
    "settings",
    "logs",
    "log",
    "crashdumps",
    "users",
    "user",
    "public",
    "default",
    "desktop",
    "documents",
    "downloads",
    "start menu",
    "x64",
    "x86",
    "amd64",
    "arm64",
    "win32",
    "win64",
    "client",
    "server",
    "agent",
    "helper",
    "core",
    "sdk",
    "components",
    "component",
    "framework",
    "library",
    "manager",
    "launcher",
    "browser",
    "player",
    "viewer",
    "editor",
    "studio",
    "suite",
    "utilities",
    "utility",
    "driver package",
    "the",
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "company",
    "team",
    "network",
    "security",
    "support",
    "internet",
    "games",
    "game",
    "media",
    "fonts",
    "packages cache",
    "package cache",
    "installer cache",
    "office",
    "classes",
    "clsid",
    "wow6432node",
    "policies",
    "vendor",
];

/// Trailing words that name a company's legal form rather than the company.
const PUBLISHER_SUFFIXES: &[&str] = &[
    "inc",
    "incorporated",
    "llc",
    "l.l.c",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "gmbh",
    "ag",
    "sa",
    "s.a",
    "sarl",
    "bv",
    "b.v",
    "pbc",
    "plc",
    "pty",
    "oy",
    "ab",
    "as",
    "kk",
    "technologies",
    "technology",
    "software",
    "systems",
    "solutions",
    "labs",
    "team",
    "community",
    "development",
    "foundation",
    "project",
    "group",
    "studios",
    "international",
    "holdings",
    "srl",
    "s.r.l",
    "s.r.o",
    "spa",
    "s.p.a",
    "ug",
    "e.v",
    "sp. z o.o",
];

static GENERIC_SET: LazyLock<HashSet<String>> = LazyLock::new(|| GENERIC.iter().map(|g| fold(g)).collect());
static SUFFIX_SET: LazyLock<HashSet<String>> = LazyLock::new(|| PUBLISHER_SUFFIXES.iter().map(|s| fold(s)).collect());

static PARENTHETICAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*[\(\[][^\)\]]*[\)\]]").unwrap());
static LANGUAGE_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s+-\s+[a-z]{2}(-[a-z]{2,4})?$").unwrap());
static VERSION_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(\s+-)?\s+v?\d+(\.\d+)+[a-z0-9.\-]*$").unwrap());
static ARCHITECTURE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\s+(x64|x86|amd64|arm64|64-bit|32-bit|64 bit|32 bit|win64|win32)$").unwrap());
static VERSION_LIKE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(v?\d+([._]\d+)*|app-\d+(\.\d+)*)$").unwrap());
static WHITESPACE_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s{2,}").unwrap());

/// A display name with the noise stripped: "(64-bit)", "(x64 en-US)", trailing version numbers,
/// " - en-us". "Adobe Acrobat (64-bit)" becomes "Adobe Acrobat".
pub fn clean_display_name(display_name: Option<&str>) -> String {
    let Some(display_name) = display_name.filter(|d| !d.trim().is_empty()) else { return String::new() };

    let mut name = PARENTHETICAL.replace_all(display_name, "").trim().to_string();

    // Each pass can uncover the next ("Foo 1.2 x64 - en-us"), so repeat until stable.
    for _ in 0..4 {
        let before = name.clone();
        name = LANGUAGE_SUFFIX.replace_all(&name, "").trim().to_string();
        name = ARCHITECTURE_SUFFIX.replace_all(&name, "").trim().to_string();
        name = VERSION_SUFFIX.replace_all(&name, "").trim().to_string();
        name = name.trim_end_matches(['-', ',', ' ']).trim().to_string();
        if name == before {
            break;
        }
    }

    collapse(&name)
}

/// A publisher with its legal form removed: "Adobe Systems Incorporated" is "Adobe", "The Git
/// Development Community" is "Git", "Notepad++ Team" is "Notepad++".
pub fn clean_publisher(publisher: Option<&str>) -> String {
    let Some(publisher) = publisher.filter(|p| !p.trim().is_empty()) else { return String::new() };

    let mut name = PARENTHETICAL.replace_all(publisher, "").trim().trim_matches([',', '.']).trim().to_string();

    if let Some(rest) = strip_prefix_ic(&name, "The ") {
        name = rest.to_string();
    }

    let mut words: Vec<&str> = name.split(' ').filter(|w| !w.is_empty()).collect();

    // Keep at least one word: "Software" on its own is still somebody's name for themselves.
    while words.len() > 1 && SUFFIX_SET.contains(&fold(words[words.len() - 1].trim_matches([',', '.']))) {
        words.pop();
    }

    collapse(words.join(" ").trim_matches([',', '.', ' ']))
}

/// Case, spacing and punctuation removed, keeping the characters that distinguish product names
/// from each other: "Notepad++" stays distinct from "Notepad".
pub fn normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
        } else if c == '+' || c == '#' {
            out.push(c);
        }
    }
    out
}

/// True when a name is too generic to identify anything by.
pub fn is_generic(name: Option<&str>) -> bool {
    let Some(name) = name.filter(|n| !n.trim().is_empty()) else { return true };

    let trimmed = name.trim();
    let normalized = normalize(trimmed);

    normalized.chars().count() < 3
        || normalized.chars().all(char::is_numeric)
        || GENERIC_SET.contains(&fold(trimmed))
        || GENERIC_SET.contains(&fold(&normalized))
        || VERSION_LIKE.is_match(trimmed)
}

/// True for folder names like "1.2.3" or "app-1.0.9003" that a version sits in.
pub fn is_version_like(name: Option<&str>) -> bool {
    name.is_some_and(|n| !n.trim().is_empty() && VERSION_LIKE.is_match(n.trim()))
}

/// How `candidate` (a folder, key, task or service name) relates to one program name. Generic
/// program names never match.
pub fn compare(candidate: Option<&str>, program_name: Option<&str>) -> NameMatch {
    let Some(candidate) = candidate.filter(|c| !c.trim().is_empty()) else { return NameMatch::None };
    if is_generic(program_name) {
        return NameMatch::None;
    }

    let name = candidate.trim();
    let variant = program_name.unwrap_or_default().trim();
    let normalized_variant = normalize(variant);

    if normalize(name) == normalized_variant {
        return NameMatch::Exact;
    }

    // Short names only match exactly. "Git" as a prefix would claim "Git LFS", which is fair, but
    // four letters is where "Acro" stops being a word and starts being a coincidence.
    if normalized_variant.chars().count() < 4 {
        return NameMatch::None;
    }

    if let Some(rest) = strip_prefix_ic(name, variant)
        && let Some(next) = rest.chars().next()
        && !next.is_alphanumeric()
    {
        return NameMatch::Prefix;
    }

    // The name as a whole word: not preceded or followed by a letter or digit.
    let mut start = 0;
    while let Some(index) = find_ic(name, variant, start) {
        let before = name[..index].chars().next_back();
        let matched_len: usize = name[index..].chars().take(variant.chars().count()).map(char::len_utf8).sum();
        let after = name[index + matched_len..].chars().next();

        if !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric) {
            return NameMatch::Contains;
        }

        start = index + name[index..].chars().next().map_or(1, char::len_utf8);
    }

    NameMatch::None
}

/// The strongest match against any of several names, and which name produced it.
pub fn best<'a>(candidate: Option<&str>, names: impl IntoIterator<Item = &'a str>) -> (NameMatch, Option<&'a str>) {
    let mut best = (NameMatch::None, None);

    for name in names {
        let found = compare(candidate, Some(name));
        if found > best.0 {
            best = (found, Some(name));
        }
        if found == NameMatch::Exact {
            break;
        }
    }

    best
}

/// The product names a program's files and keys are likely to be called, strongest first: the
/// cleaned display name, the same without its publisher ("Acrobat"), the install folder's own
/// name ("Acrobat DC"), and any names the installer recorded for itself.
pub fn product_names(
    display_name: Option<&str>,
    publisher: Option<&str>,
    install_location: Option<&str>,
    recorded_names: &[Option<&str>],
) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();

    let mut add = |value: Option<&str>| {
        let clean = clean_display_name(value);
        if is_generic(Some(&clean)) {
            return;
        }
        let normalized = normalize(&clean);
        if names.iter().any(|n| normalize(n) == normalized) {
            return;
        }
        names.push(clean);
    };

    add(Some(&clean_display_name(display_name)));

    // Generic publishers still count here: "Microsoft Visual Studio Code" should yield "Visual
    // Studio Code" even though "Microsoft" identifies nothing on its own.
    add(publisher_stripped_name(display_name, publisher).as_deref());

    for recorded in recorded_names {
        add(*recorded);
    }

    if let Some(folder) = install_folder_name(install_location) {
        add(Some(&folder));
    }

    names
}

/// The product name with its publisher taken off the front — "Acrobat" from "Adobe Acrobat",
/// "Notes" from "Fabrikam Notes". None when the name does not start with the publisher.
///
/// This one is weaker than the others. It is exactly what goes inside a publisher's folder
/// (Adobe\Acrobat), but on its own it is often an ordinary word, and a folder called "Notes"
/// directly in AppData could belong to anything.
pub fn publisher_stripped_name(display_name: Option<&str>, publisher: Option<&str>) -> Option<String> {
    let cleaned = clean_display_name(display_name);
    let clean_publisher = clean_publisher(publisher);
    let publisher_word = clean_publisher.split(' ').find(|w| !w.is_empty()).unwrap_or("").to_string();

    for prefix in [clean_publisher.as_str(), publisher_word.as_str()] {
        if prefix.is_empty() {
            continue;
        }
        if let Some(stripped) = strip_prefix_ic(&cleaned, &format!("{prefix} ")) {
            return if is_generic(Some(stripped)) { None } else { Some(stripped.to_string()) };
        }
    }

    None
}

/// The names a publisher's folders are likely to carry: the cleaned publisher, its first word when
/// that is distinctive ("Brave Software" → "Brave"), and the vendor folder the program was
/// actually installed under ("BraveSoftware").
///
/// Generic publishers such as Microsoft are included, because "Microsoft\Teams" is still a
/// Publisher\Product pattern worth looking inside. Whether a publisher folder may ever be offered
/// on its own is a separate question, answered with [`is_generic`].
pub fn publisher_names(publisher: Option<&str>, vendor_folder: Option<&str>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();

    let mut add = |value: Option<&str>| {
        let Some(value) = value.filter(|v| !v.trim().is_empty()) else { return };
        let normalized = normalize(value);
        if normalized.chars().count() < 2 || names.iter().any(|n| normalize(n) == normalized) {
            return;
        }
        names.push(value.trim().to_string());
    };

    let cleaned = clean_publisher(publisher);
    add(Some(&cleaned));

    if let Some(first) = cleaned.split(' ').find(|w| !w.is_empty())
        && normalize(first).chars().count() >= 4
        && !is_generic(Some(first))
    {
        add(Some(first));
    }

    if !is_version_like(vendor_folder) {
        add(vendor_folder);
    }

    names
}

/// The name of the folder a program lives in, skipping the generic ones: for
/// "…\Brave-Browser\Application" that is "Brave-Browser", not "Application".
pub fn install_folder_name(install_location: Option<&str>) -> Option<String> {
    let location = install_location?.trim().trim_matches('"');
    if location.is_empty() {
        return None;
    }

    let mut path = location.trim_end_matches(['\\', '/']).to_string();
    for _ in 0..3 {
        if path.is_empty() {
            break;
        }
        let leaf = win::file_name(&path);
        if !is_generic(Some(leaf)) {
            return Some(leaf.to_string());
        }
        match win::parent(&path) {
            Some(parent) if parent != path => path = parent.trim_end_matches(['\\', '/']).to_string(),
            _ => break,
        }
    }

    None
}

fn collapse(value: &str) -> String {
    WHITESPACE_RUN.replace_all(value, " ").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names_lose_their_noise() {
        for (display, expected) in [
            ("Adobe Acrobat (64-bit)", "Adobe Acrobat"),
            ("Notepad++ (64-bit x64)", "Notepad++"),
            ("Mozilla Firefox (x64 en-US)", "Mozilla Firefox"),
            ("7-Zip 23.01 (x64)", "7-Zip"),
            ("Microsoft .NET SDK 10.0.112 (x64)", "Microsoft .NET SDK"),
            ("Microsoft 365 Apps for enterprise - en-us", "Microsoft 365 Apps for enterprise"),
            ("PowerToys (Preview) x64", "PowerToys"),
            (
                "Microsoft Visual C++ v14 Redistributable (x64) - 14.51.36247",
                "Microsoft Visual C++ v14 Redistributable",
            ),
            ("Python 3.12.1 (64-bit)", "Python"),
            ("Git", "Git"),
        ] {
            assert_eq!(clean_display_name(Some(display)), expected, "{display}");
        }
    }

    #[test]
    fn publishers_lose_their_legal_form() {
        for (publisher, expected) in [
            ("Adobe Systems Incorporated", "Adobe"),
            ("The Git Development Community", "Git"),
            ("Notepad++ Team", "Notepad++"),
            ("Microsoft Corporation", "Microsoft"),
            ("GitHub, Inc.", "GitHub"),
            ("Brave Software Inc", "Brave"),
            ("Luculent Systems, LLC", "Luculent"),
            ("Anthropic PBC", "Anthropic"),
            ("Software", "Software"),
        ] {
            assert_eq!(clean_publisher(Some(publisher)), expected, "{publisher}");
        }
    }

    #[test]
    fn names_are_compared_by_how_closely_they_match() {
        for (candidate, program, expected) in [
            ("Adobe Acrobat", "Adobe Acrobat", NameMatch::Exact),
            ("AdobeAcrobat", "Adobe Acrobat", NameMatch::Exact),
            ("adobe-acrobat", "Adobe Acrobat", NameMatch::Exact),
            ("Acrobat Distiller", "Acrobat", NameMatch::Prefix),
            ("Adobe Acrobat Update Task", "Adobe Acrobat", NameMatch::Prefix),
            ("Launch Acrobat Helper", "Acrobat", NameMatch::Contains),
            ("com.adobe.acrobat.chrome_webcapture", "Acrobat", NameMatch::Contains),
            ("AcroCef", "Acrobat", NameMatch::None),
            ("Notepad", "Notepad++", NameMatch::None),
        ] {
            assert_eq!(compare(Some(candidate), Some(program)), expected, "{candidate} vs {program}");
        }
    }

    #[test]
    fn a_short_name_only_ever_matches_exactly() {
        // "Git" as a prefix would claim GitHub's folders; as a word it would claim "Git LFS".
        assert_eq!(compare(Some("Git"), Some("Git")), NameMatch::Exact);
        assert_eq!(compare(Some("GitHub"), Some("Git")), NameMatch::None);
        assert_eq!(compare(Some("GitHub Desktop"), Some("Git")), NameMatch::None);
        assert_eq!(compare(Some("Git LFS"), Some("Git")), NameMatch::None);
    }

    #[test]
    fn generic_names_never_match_anything() {
        for generic in ["Tools", "Update", "Common Files", "Microsoft", "x64", "1.2.3", "app-1.0.9003", "12"] {
            assert!(is_generic(Some(generic)), "{generic}");
            assert_eq!(compare(Some(generic), Some(generic)), NameMatch::None, "{generic}");
        }
    }

    #[test]
    fn acrobat_is_known_by_all_the_names_its_leftovers_carry() {
        let names = product_names(
            Some("Adobe Acrobat (64-bit)"),
            Some("Adobe"),
            Some(r"C:\Program Files\Adobe\Acrobat DC\"),
            &[],
        );

        assert!(names.contains(&"Adobe Acrobat".to_string()));
        assert!(names.contains(&"Acrobat".to_string())); // %APPDATA%\Adobe\Acrobat
        assert!(names.contains(&"Acrobat DC".to_string())); // the install folder's own name
        assert_eq!(names[0], "Adobe Acrobat"); // strongest first
    }

    #[test]
    fn a_generic_publisher_is_still_stripped_from_the_product_name() {
        // Microsoft identifies nothing, but "Visual Studio Code" on its own still identifies VS Code.
        let names =
            product_names(Some("Microsoft Visual Studio Code (User)"), Some("Microsoft Corporation"), None, &[]);
        assert!(names.contains(&"Visual Studio Code".to_string()));
    }

    #[test]
    fn the_install_folder_skips_generic_leaves() {
        assert_eq!(
            install_folder_name(Some(r"C:\Program Files\BraveSoftware\Brave-Browser\Application")).as_deref(),
            Some("Brave-Browser")
        );
        assert_eq!(install_folder_name(Some(r"C:\Program Files\Adobe\Acrobat DC\")).as_deref(), Some("Acrobat DC"));
    }

    #[test]
    fn publisher_names_include_the_vendor_folder_and_a_distinctive_first_word() {
        let names = publisher_names(Some("Brave Software Inc"), Some("BraveSoftware"));
        assert!(names.contains(&"Brave".to_string()));
        assert!(names.contains(&"BraveSoftware".to_string()));
    }

    #[test]
    fn generic_publishers_are_kept_as_containers() {
        // Microsoft\Teams is still worth looking inside; offering the Microsoft folder itself is
        // prevented elsewhere.
        assert!(publisher_names(Some("Microsoft Corporation"), None).contains(&"Microsoft".to_string()));
    }

    #[test]
    fn best_finds_the_strongest_match() {
        let names = ["Acrobat", "Adobe Acrobat"];
        assert_eq!(best(Some("Adobe Acrobat"), names), (NameMatch::Exact, Some("Adobe Acrobat")));
        assert_eq!(best(Some("Something Else"), names), (NameMatch::None, None));
    }
}
