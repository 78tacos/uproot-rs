//! Which build of Uproot a file is: the release version, the build number and the commit.
//!
//! It is read from the informational version, which build.rs writes as `0.9.0+57.abc1234` and
//! which Windows shows as the Product version.

use std::cmp::Ordering;
use std::fmt;
use std::path::Path;
use std::sync::{LazyLock, OnceLock};

use regex::Regex;
use windows::Win32::Storage::FileSystem::{
    FILE_VER_GET_LOCALISED, FILE_VER_GET_NEUTRAL, GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VerQueryValueW,
};
use windows::core::PCWSTR;

use crate::text::eq_ic;
use crate::win;

/// The release version, from Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// This build's informational version, as the C# build stamped it: `<version>+<build>.<commit>`,
/// with `.dirty` on the end when built from uncommitted changes, or `<version>+local` when git
/// could not say. Written by build.rs, for the executables to embed as their Product version.
pub const INFORMATIONAL_VERSION: &str = env!("UPROOT_INFORMATIONAL_VERSION");

/// A release version: major, minor and patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Which build of Uproot something is.
///
/// Deliberately not `Ord`: two builds can compare as neither older nor newer — the same build
/// number on two branches — without being the same build. [`BuildInfo::compare_to`] and
/// [`BuildInfo::relate`] say which.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BuildInfo {
    pub version: Version,
    /// Commits in the history at build time. None for a build that was not numbered.
    pub build_number: Option<u32>,
    /// Abbreviated commit hash, or None when it is not known.
    pub commit: Option<String>,
    /// Built from a checkout with uncommitted changes, so the commit is not the whole story.
    pub dirty: bool,
}

/// How one build stands relative to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BuildRelation {
    /// Either build could not be read.
    Unknown,
    Same,
    Older,
    Newer,
    /// Same version and build number, different build: two branches with the same number of
    /// commits, or one built with uncommitted changes. Neither can be called newer.
    Different,
}

static SHAPE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*v?(?P<version>\d+\.\d+\.\d+)(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+(?P<meta>[0-9A-Za-z.-]+))?\s*$")
        .ok()
});

/// 7 to 40 lower-case hex digits: an abbreviated or full commit hash.
fn is_commit(part: &str) -> bool {
    (7..=40).contains(&part.len()) && part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A non-negative 32-bit signed number in plain digits, as .NET's int.TryParse with
/// NumberStyles.None reads one: no sign, no white space.
fn plain_number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i32>().ok().map(|n| n as u32)
}

impl BuildInfo {
    /// The build this code is running from.
    pub fn current() -> &'static BuildInfo {
        static CURRENT: OnceLock<BuildInfo> = OnceLock::new();
        CURRENT.get_or_init(|| {
            Self::parse(INFORMATIONAL_VERSION).unwrap_or_else(|| BuildInfo {
                version: Version {
                    major: env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap_or(0),
                    minor: env!("CARGO_PKG_VERSION_MINOR").parse().unwrap_or(0),
                    patch: env!("CARGO_PKG_VERSION_PATCH").parse().unwrap_or(0),
                },
                build_number: None,
                commit: None,
                dirty: false,
            })
        })
    }

    /// Parses an informational version. Returns None for anything that is not one, rather than
    /// guessing: a wrong answer here would tell someone an old copy is current.
    pub fn parse(informational_version: &str) -> Option<BuildInfo> {
        if informational_version.trim().is_empty() {
            return None;
        }

        let captures = SHAPE.as_ref()?.captures(informational_version)?;
        let mut numbers =
            captures.name("version")?.as_str().split('.').map(|n| n.parse::<i32>().ok().map(|n| n as u32));
        let version = Version { major: numbers.next()??, minor: numbers.next()??, patch: numbers.next()?? };

        let mut build_number = None;
        let mut commit: Option<String> = None;
        let mut dirty = false;

        if let Some(meta) = captures.name("meta") {
            for part in meta.as_str().split('.') {
                if part.eq_ignore_ascii_case("dirty") {
                    dirty = true;
                } else if let Some(number) = plain_number(part).filter(|_| build_number.is_none() && commit.is_none()) {
                    build_number = Some(number);
                } else if commit.is_none() && is_commit(part) {
                    commit = Some(part[..7].to_string());
                }
            }
        }

        Some(BuildInfo { version, build_number, commit, dirty })
    }

    /// The build of an executable on disk, from its Product version. None if unreadable.
    pub fn from_file(path: &str) -> Option<BuildInfo> {
        if path.trim().is_empty() || !Path::new(path).is_file() {
            return None;
        }
        Self::parse(&product_version(path)?)
    }

    // ---- Presentation ---------------------------------------------------

    /// 1.1.0
    pub fn version_text(&self) -> String {
        self.version.to_string()
    }

    /// 1.1.0 (build 57), for anywhere a person reads it.
    pub fn display(&self) -> String {
        let version = self.version_text();
        match (self.build_number, &self.commit) {
            (Some(number), _) => format!("{version} (build {number}{})", self.modified()),
            (None, Some(commit)) => format!("{version} ({commit})"),
            (None, None) => format!("{version} (unnumbered build)"),
        }
    }

    /// 1.1.0 (build 57, abc1234), for when the commit matters too.
    pub fn display_with_commit(&self) -> String {
        match (self.build_number, &self.commit) {
            (Some(number), Some(commit)) => {
                format!("{} (build {number}, {commit}{})", self.version_text(), self.modified())
            }
            _ => self.display(),
        }
    }

    fn modified(&self) -> &'static str {
        if self.dirty { ", modified" } else { "" }
    }

    /// The exact identity, in the same form it is stored in: 1.1.0+57.abc1234. This is what goes
    /// on an elevated command line, where the administrator approving it can read it.
    pub fn identity(&self) -> String {
        let mut meta = Vec::new();
        if let Some(number) = self.build_number {
            meta.push(number.to_string());
        }
        if let Some(commit) = &self.commit {
            meta.push(commit.clone());
        }
        if self.dirty {
            meta.push("dirty".to_string());
        }

        if meta.is_empty() { self.version_text() } else { format!("{}+{}", self.version_text(), meta.join(".")) }
    }

    /// Orders by version, then by build number. An unnumbered build sorts below a numbered one of
    /// the same version: every unnumbered build predates numbering.
    pub fn compare_to(&self, other: &BuildInfo) -> Ordering {
        self.version.cmp(&other.version).then(self.build_number.cmp(&other.build_number))
    }

    /// True when both name the same build, ignoring nothing that identifies it.
    pub fn is_same_build(&self, other: &BuildInfo) -> bool {
        eq_ic(&self.identity(), &other.identity())
    }

    /// How `build` stands relative to `reference`.
    pub fn relate(build: Option<&BuildInfo>, reference: Option<&BuildInfo>) -> BuildRelation {
        let (Some(build), Some(reference)) = (build, reference) else {
            return BuildRelation::Unknown;
        };
        if build.is_same_build(reference) {
            return BuildRelation::Same;
        }

        match build.compare_to(reference) {
            Ordering::Less => BuildRelation::Older,
            Ordering::Greater => BuildRelation::Newer,
            Ordering::Equal => BuildRelation::Different,
        }
    }

    /// 1.1.0.57: the form Apps & Features and winget expect for DisplayVersion, which compare
    /// dotted numbers and would misread anything else.
    pub fn dotted_version(&self) -> String {
        match self.build_number {
            Some(number) => format!("{}.{number}", self.version_text()),
            None => self.version_text(),
        }
    }
}

impl fmt::Display for BuildInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

/// Code pages tried when a file's own translation has no version strings, as .NET's
/// FileVersionInfo tries them: US English with Unicode, with Windows Latin 1, and with none.
const FALLBACK_LANGUAGE_CODE_PAGES: [u32; 3] = [0x040904B0, 0x040904E4, 0x04090000];

/// A file's ProductVersion string, read as .NET's FileVersionInfo reads it: from the language and
/// code page the file lists first, or, when that has no FileVersion string, from the first of
/// the US English fallbacks that has. None when the file has no version resource.
fn product_version(path: &str) -> Option<String> {
    let name = win::wide(path);
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeExW(FILE_VER_GET_LOCALISED, PCWSTR(name.as_ptr()), &mut handle) };
    if size == 0 {
        return None;
    }

    // Whole DWORDs, so the structures inside are aligned as Windows lays them out.
    let mut block = vec![0u32; (size as usize).div_ceil(4)];
    unsafe {
        GetFileVersionInfoExW(
            FILE_VER_GET_LOCALISED | FILE_VER_GET_NEUTRAL,
            PCWSTR(name.as_ptr()),
            None,
            size,
            block.as_mut_ptr().cast(),
        )
    }
    .ok()?;
    let block = VersionBlock { data: &block, size: size as usize };

    let language = block.translation();
    let mut product = block.string(language, "ProductVersion");
    if block.string(language, "FileVersion").is_empty() {
        // Some files list a translation they hold no strings for; try what Explorer tries.
        for id in FALLBACK_LANGUAGE_CODE_PAGES.into_iter().filter(|&id| id != language) {
            product = block.string(id, "ProductVersion");
            if !block.string(id, "FileVersion").is_empty() {
                break;
            }
        }
    }
    Some(product)
}

/// A version resource read into memory.
struct VersionBlock<'a> {
    data: &'a [u32],
    size: usize,
}

impl VersionBlock<'_> {
    /// The value at `sub_block`, as a pointer into the block and the bytes left after it. None
    /// when it is missing or would point outside the block.
    fn query(&self, sub_block: &str) -> Option<(*const u8, usize)> {
        let name = win::wide(sub_block);
        let mut pointer = std::ptr::null_mut();
        let mut length = 0u32;
        let found =
            unsafe { VerQueryValueW(self.data.as_ptr().cast(), PCWSTR(name.as_ptr()), &mut pointer, &mut length) };
        if !found.as_bool() || pointer.is_null() {
            return None;
        }

        let start = self.data.as_ptr() as usize;
        let offset = (pointer as usize).checked_sub(start)?;
        (offset < self.size).then(|| (pointer as *const u8, self.size - offset))
    }

    /// The first language and code page the file lists, as one number: 0x040904B0 for US
    /// English, Unicode. US English, Windows Latin 1 when it lists none.
    fn translation(&self) -> u32 {
        match self.query(r"\VarFileInfo\Translation") {
            Some((pointer, available)) if available >= 4 => unsafe {
                let language = u32::from(pointer.cast::<u16>().read_unaligned());
                let code_page = u32::from(pointer.add(2).cast::<u16>().read_unaligned());
                (language << 16) + code_page
            },
            _ => 0x040904E4,
        }
    }

    /// A version string, up to its terminating null. Empty when the file does not have it.
    fn string(&self, language_code_page: u32, name: &str) -> String {
        let Some((pointer, available)) = self.query(&format!(r"\StringFileInfo\{language_code_page:08X}\{name}"))
        else {
            return String::new();
        };

        let mut units = Vec::new();
        for i in 0..available / 2 {
            let unit = unsafe { pointer.add(i * 2).cast::<u16>().read_unaligned() };
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        String::from_utf16_lossy(&units)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> BuildInfo {
        BuildInfo::parse(text).unwrap()
    }

    fn version(major: u32, minor: u32, patch: u32) -> Version {
        Version { major, minor, patch }
    }

    #[test]
    fn a_numbered_build_is_read_back() {
        let build = parse("0.1.0+57.abc1234");
        assert_eq!(build.version, version(0, 1, 0));
        assert_eq!(build.build_number, Some(57));
        assert_eq!(build.commit.as_deref(), Some("abc1234"));
        assert!(!build.dirty);
        assert_eq!(build.display(), "0.1.0 (build 57)");
        assert_eq!(build.display_with_commit(), "0.1.0 (build 57, abc1234)");
        assert_eq!(build.identity(), "0.1.0+57.abc1234");
        assert_eq!(build.dotted_version(), "0.1.0.57");
        assert_eq!(build.to_string(), "0.1.0 (build 57)");
    }

    #[test]
    fn a_dirty_build_says_it_was_modified() {
        let build = parse("0.1.0+57.abc1234.dirty");
        assert!(build.dirty);
        assert_eq!(build.display(), "0.1.0 (build 57, modified)");
        assert_eq!(build.display_with_commit(), "0.1.0 (build 57, abc1234, modified)");
        assert_eq!(build.identity(), "0.1.0+57.abc1234.dirty");
        assert!(parse("0.1.0+57.abc1234.DIRTY").dirty);
    }

    #[test]
    fn a_local_build_is_unnumbered() {
        let build = parse("0.1.0+local");
        assert_eq!(build.build_number, None);
        assert_eq!(build.commit, None);
        assert!(!build.dirty);
        assert_eq!(build.display(), "0.1.0 (unnumbered build)");
        assert_eq!(build.display_with_commit(), "0.1.0 (unnumbered build)");
        assert_eq!(build.identity(), "0.1.0");
        assert_eq!(build.dotted_version(), "0.1.0");

        let plain = parse("0.1.0");
        assert_eq!(plain, build);

        // A commit without a number is shown by its commit, and the commit alone is not
        // enough for display_with_commit's longer form.
        let commit_only = parse("1.2.3+abc1234.dirty");
        assert_eq!(commit_only.display(), "1.2.3 (abc1234)");
        assert_eq!(commit_only.display_with_commit(), "1.2.3 (abc1234)");
        assert_eq!(commit_only.identity(), "1.2.3+abc1234.dirty");
    }

    #[test]
    fn the_metadata_is_read_in_order() {
        // The number has to come before the commit.
        let late = parse("1.0.0+abc1234.57");
        assert_eq!((late.build_number, late.commit.as_deref()), (None, Some("abc1234")));

        // A full hash is shortened; an upper-case one is not a commit.
        assert_eq!(parse("1.0.0+9.0123456789abcdef0123456789abcdef01234567").commit.as_deref(), Some("0123456"));
        assert_eq!(parse("1.0.0+5.ABCDEF0").commit, None);

        // A second number, all digits and long enough, is the commit.
        let digits = parse("1.0.0+5.1234567");
        assert_eq!((digits.build_number, digits.commit.as_deref()), (Some(5), Some("1234567")));

        // A number too big for 32 bits is no build number.
        assert_eq!(parse("1.0.0+99999999999").build_number, None);
        assert_eq!(parse("1.0.0+99999999999").commit.as_deref(), Some("9999999"));
        assert_eq!(parse("1.0.0+0057").build_number, Some(57));
    }

    #[test]
    fn version_forms_around_the_core_are_accepted() {
        let build = parse("  v1.2.3.4-beta.1+5.abcdef0 \r\n");
        assert_eq!(build.version, version(1, 2, 3));
        assert_eq!(build.build_number, Some(5));
        assert_eq!(build.commit.as_deref(), Some("abcdef0"));
        assert_eq!(parse("01.002.3").version_text(), "1.2.3");
    }

    #[test]
    fn anything_else_is_not_a_build() {
        for text in ["", "   ", "1.2", "1.2.3+", "1.2.3 extra", "1.2.3.4.5", "x1.2.3", "99999999999.0.0", "1.2.3+a_b"] {
            assert_eq!(BuildInfo::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn builds_order_by_version_then_number() {
        assert_eq!(parse("0.1.0+57").compare_to(&parse("0.2.0+1")), Ordering::Less);
        assert_eq!(parse("0.1.0+5").compare_to(&parse("0.1.0+57")), Ordering::Less);
        assert_eq!(parse("0.1.0+local").compare_to(&parse("0.1.0+0")), Ordering::Less);
        assert_eq!(parse("0.2.0+local").compare_to(&parse("0.1.0+999")), Ordering::Greater);
        assert_eq!(parse("0.1.0+57.abc1234").compare_to(&parse("0.1.0+57.def5678")), Ordering::Equal);
        assert_eq!(parse("1.10.0").compare_to(&parse("1.9.0")), Ordering::Greater);
    }

    #[test]
    fn builds_are_related_by_identity_first() {
        let build = parse("0.1.0+57.abc1234");
        assert!(build.is_same_build(&parse("v0.1.0+57.abc1234")));
        assert!(!build.is_same_build(&parse("0.1.0+57.abc1234.dirty")));

        let relate = |a: &str, b: &str| BuildInfo::relate(Some(&parse(a)), Some(&parse(b)));
        assert_eq!(relate("0.1.0+57.abc1234", "0.1.0+57.abc1234"), BuildRelation::Same);
        assert_eq!(relate("0.1.0+56.abc1234", "0.1.0+57.def5678"), BuildRelation::Older);
        assert_eq!(relate("0.1.1+local", "0.1.0+57.def5678"), BuildRelation::Newer);
        assert_eq!(relate("0.1.0+57.abc1234", "0.1.0+57.def5678"), BuildRelation::Different);
        assert_eq!(relate("0.1.0+57.abc1234", "0.1.0+57.abc1234.dirty"), BuildRelation::Different);
        assert_eq!(BuildInfo::relate(None, Some(&build)), BuildRelation::Unknown);
        assert_eq!(BuildInfo::relate(Some(&build), None), BuildRelation::Unknown);
    }

    #[test]
    fn this_build_is_stamped_at_compile_time() {
        let parts = [env!("UPROOT_BUILD_NUMBER"), env!("UPROOT_COMMIT")];
        let dirty = env!("UPROOT_DIRTY") == "true";
        let expected = match parts {
            ["", _] => format!("{VERSION}+local"),
            [number, ""] => format!("{VERSION}+{number}{}", if dirty { ".dirty" } else { "" }),
            [number, commit] => format!("{VERSION}+{number}.{commit}{}", if dirty { ".dirty" } else { "" }),
        };
        assert_eq!(INFORMATIONAL_VERSION, expected);

        let current = BuildInfo::current();
        assert_eq!(current.version_text(), VERSION);
        assert_eq!(current.dirty, dirty);
        assert_eq!(current.build_number.map(|n| n.to_string()).unwrap_or_default(), parts[0]);
    }

    #[test]
    fn a_files_product_version_is_read() {
        let kernel32 = win::join(&win::system_directory(), "kernel32.dll");
        let build = BuildInfo::from_file(&kernel32).unwrap();
        assert!(build.version.major >= 6, "{build:?}");

        assert_eq!(BuildInfo::from_file(""), None);
        assert_eq!(BuildInfo::from_file("   "), None);
        assert_eq!(BuildInfo::from_file(&win::system_directory()), None);
        assert_eq!(BuildInfo::from_file(r"C:\Definitely\Not\There\Uproot.exe"), None);

        // A file with no version resource at all.
        let path = std::env::temp_dir().join(format!("uproot-build-info-{:x}.exe", std::process::id()));
        std::fs::write(&path, b"MZ").unwrap();
        let none = BuildInfo::from_file(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);
        assert_eq!(none, None);
    }
}
