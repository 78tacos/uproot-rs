// Shared by every crate's build script with include!(): works out the build number and commit
// and stamps them into the build, as the C# build's Directory.Build.targets did.
//
//   UPROOT_BUILD_NUMBER            57          commits in the history; empty without git
//   UPROOT_COMMIT                  abc1234     abbreviated commit; empty when unknown
//   UPROOT_DIRTY                   true/false  built from uncommitted changes to tracked files
//   UPROOT_INFORMATIONAL_VERSION   0.9.0+57.abc1234, ".dirty" appended when built from
//                                  uncommitted changes, "0.9.0+local" when git is unavailable;
//                                  read back by BuildInfo::parse, and the executables' Product
//                                  version
//
// The build number is the number of commits in the history, so it only ever goes up along a
// branch. CI must clone the full history (fetch-depth: 0): a shallow clone counts one commit.
//
// A build number and commit can be passed in instead, which skips git entirely:
//   UPROOT_BUILD_NUMBER=57 UPROOT_COMMIT=abc1234 cargo build
//
// The script runs again when HEAD moves (a commit, checkout or reset) and when the crate's sources
// change. An edit elsewhere in the workspace marks the build dirty only once one of those happens.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[allow(dead_code)]
struct Stamp {
    version: String,
    number: Option<String>,
    commit: Option<String>,
    dirty: bool,
    informational: String,
}

impl Stamp {
    /// "0.9.0.57": the release version with the build number, for a file's numeric version.
    #[allow(dead_code)]
    fn file_version(&self) -> u64 {
        let mut parts = self.version.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        let (major, minor, patch) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0));
        let build = self.number.as_deref().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0).min(0xFFFF);
        (major << 48) | (minor << 32) | (patch << 16) | build
    }
}

/// Works out the stamp and tells Cargo about it: the environment variables above, and when to
/// run the build script again.
fn stamp() -> Stamp {

    let manifest = env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from).unwrap_or_default();
    let root = manifest.parent().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_else(|| manifest.clone());
    let version = env::var("CARGO_PKG_VERSION").unwrap_or_default();

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=UPROOT_BUILD_NUMBER");
    println!("cargo:rerun-if-env-changed=UPROOT_COMMIT");

    let supplied_number = supplied("UPROOT_BUILD_NUMBER");
    let supplied_commit = supplied("UPROOT_COMMIT");

    let (number, commit, dirty) = match supplied_number {
        Some(number) => (Some(number), supplied_commit, false),
        None => match git(&root, &["rev-list", "--count", "HEAD"]) {
            Some(count) => {
                watch_head(&root);
                let commit = supplied_commit.or_else(|| git(&root, &["rev-parse", "--short=7", "HEAD"]));

                // Tracked files only: build output is ignored, and an untracked scratch file does
                // not change what was built. A status that cannot be read counts as changes.
                let status = git(&root, &["--no-optional-locks", "status", "--porcelain", "--untracked-files=no"]);
                let dirty = status.is_none_or(|s| !s.is_empty());
                (Some(count), commit, dirty)
            }
            None => (None, None, false),
        },
    };

    let meta = match &number {
        None => "local".to_string(),
        Some(number) => match &commit {
            Some(commit) => format!("{number}.{commit}"),
            None => number.clone(),
        },
    };
    let meta = if dirty { format!("{meta}.dirty") } else { meta };

    println!("cargo:rustc-env=UPROOT_BUILD_NUMBER={}", number.clone().unwrap_or_default());
    println!("cargo:rustc-env=UPROOT_COMMIT={}", commit.clone().unwrap_or_default());
    println!("cargo:rustc-env=UPROOT_DIRTY={dirty}");
    let informational = format!("{version}+{meta}");
    println!("cargo:rustc-env=UPROOT_INFORMATIONAL_VERSION={informational}");

    Stamp { version, number, commit, dirty, informational }
}

/// A value passed in through the environment: its first line, trimmed, when there is one.
fn supplied(name: &str) -> Option<String> {
    let value = env::var(name).ok()?;
    let line = value.lines().next().unwrap_or_default().trim();
    (!line.is_empty()).then(|| line.to_string())
}

/// What git prints, trimmed to one line's worth of meaning: None when git is missing or fails.
fn git(root: &Path, arguments: &[&str]) -> Option<String> {
    let output = Command::new("git").args(arguments).current_dir(root).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Reruns this script when HEAD moves: HEAD itself (a checkout), its reflog (every commit,
/// checkout and reset), and the branch it names, loose or packed. Paths come from git, so a
/// linked worktree's files are found too. A path that does not exist is left out, since Cargo
/// would rerun on every build for it.
fn watch_head(root: &Path) {
    let mut names = vec!["HEAD".to_string(), "logs/HEAD".to_string(), "packed-refs".to_string()];
    if let Some(branch) = git(root, &["symbolic-ref", "-q", "HEAD"]) {
        names.push(branch);
    }

    for name in names {
        if let Some(path) = git(root, &["rev-parse", "--git-path", &name]) {
            let path = root.join(path);
            if path.exists() {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
}
