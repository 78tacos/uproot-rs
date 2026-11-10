//! Everything the leftover scan needs to know about a program, captured before its uninstaller
//! runs. Afterwards the Uninstall entry is gone, Windows Installer has forgotten the product and
//! the executables have been deleted, so none of this could be worked out any more.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::installed_program::InstalledProgram;
use crate::path_rules;
use crate::program_names;
use crate::text::{fold, starts_with_ic};
use crate::uninstaller_analyzer::UninstallerProfile;
use crate::win;

#[derive(Clone, Debug)]
pub struct UninstallTarget {
    pub program: InstalledProgram,
    pub analysis: Option<UninstallerProfile>,
    pub install_location: Option<String>,
    /// Folders that are the program's own: anything pointing into them belongs to it.
    pub reference_folders: Vec<String>,
    /// Every name the program's things may carry, strongest first.
    pub product_names: Vec<String>,
    /// The names strong enough to trust on their own, anywhere: all of `product_names` except the
    /// publisher-stripped one, which is only trusted inside the publisher's folders.
    pub primary_names: Vec<String>,
    pub publisher_names: Vec<String>,
    /// Executable file names from the install folder, for matching App Paths registrations.
    pub executable_names: Vec<String>,
}

impl UninstallTarget {
    /// A target knowing only the program, for tests and callers that fill the rest in.
    pub fn bare(program: InstalledProgram) -> UninstallTarget {
        UninstallTarget {
            program,
            analysis: None,
            install_location: None,
            reference_folders: Vec::new(),
            product_names: Vec::new(),
            primary_names: Vec::new(),
            publisher_names: Vec::new(),
            executable_names: Vec::new(),
        }
    }

    pub fn from_analysis(analysis: UninstallerProfile) -> UninstallTarget {
        let program = analysis.program.clone();
        let install_location = analysis.install_location.clone();
        let msi_name = analysis.msi.as_ref().and_then(|m| m.product_name.as_deref());
        let inno_name = analysis.inno.as_ref().and_then(|i| i.app_name.as_deref());

        let references: Vec<String> = install_location.iter().cloned().collect();

        // The vendor folder the program sits in, when it is not the program folder itself:
        // "BraveSoftware" for "…\BraveSoftware\Brave-Browser". A packaged app's parent is
        // WindowsApps, which is nobody's vendor folder.
        let mut vendor_folder = None;
        if let Some(location) = install_location.as_deref()
            && !program.is_store_app()
            && let Some(parent) = win::parent(location)
        {
            let parent_name = win::file_name(parent);
            if !program_names::is_generic(Some(parent_name)) && !is_standard_root(parent) {
                vendor_folder = Some(parent_name.to_string());
            }
        }

        let names = program_names::product_names(
            Some(&program.display_name),
            program.publisher.as_deref(),
            install_location.as_deref(),
            &[msi_name, inno_name],
        );

        // A recorded or folder name that happens to equal the stripped one stays primary: the
        // installer itself chose it.
        let stripped =
            program_names::publisher_stripped_name(Some(&program.display_name), program.publisher.as_deref());
        let folder_name = program_names::install_folder_name(install_location.as_deref());
        let recorded: Vec<String> = [msi_name, inno_name, folder_name.as_deref()]
            .into_iter()
            .map(|n| program_names::normalize(&program_names::clean_display_name(n)))
            .collect();

        let primary = names
            .iter()
            .filter(|n| match &stripped {
                None => true,
                Some(stripped) => {
                    let name = program_names::normalize(n);
                    name != program_names::normalize(stripped) || recorded.contains(&name)
                }
            })
            .cloned()
            .collect();

        let publisher =
            program.publisher.clone().or_else(|| analysis.msi.as_ref().and_then(|m| m.manufacturer.clone()));
        let publisher_names = program_names::publisher_names(publisher.as_deref(), vendor_folder.as_deref());
        let executable_names = executables_in(install_location.as_deref());

        UninstallTarget {
            program,
            install_location,
            reference_folders: references,
            product_names: names,
            primary_names: primary,
            publisher_names,
            executable_names,
            analysis: Some(analysis),
        }
    }
}

fn is_standard_root(folder: &str) -> bool {
    use win::Folder;
    let local = win::folder(Folder::LocalApplicationData);
    [
        win::env("ProgramW6432").unwrap_or_else(|| win::folder(Folder::ProgramFiles)),
        win::folder(Folder::ProgramFilesX86),
        local.clone(),
        win::join(&local, "Programs"),
        win::folder(Folder::ApplicationData),
        win::folder(Folder::CommonApplicationData),
    ]
    .iter()
    .any(|root| path_rules::same_path(root, folder))
}

/// The .exe names in the install folder and one level down, capped so a huge folder stays quick.
fn executables_in(folder: Option<&str>) -> Vec<String> {
    let Some(folder) = folder.filter(|f| Path::new(f).is_dir()) else { return Vec::new() };

    let mut names = Vec::new();
    let mut seen = HashSet::new();
    let mut subfolders = Vec::new();

    visit(Path::new(folder), Some(&mut subfolders), &mut names, &mut seen);
    for sub in &subfolders {
        visit(sub, None, &mut names, &mut seen);
    }

    names.truncate(200);
    names
}

fn visit(dir: &Path, mut subfolders: Option<&mut Vec<PathBuf>>, names: &mut Vec<String>, seen: &mut HashSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        // Reparse points are skipped, as EnumerationOptions.AttributesToSkip did.
        if is_reparse_point(&entry) {
            continue;
        }
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if let Some(list) = subfolders.as_deref_mut() {
                list.push(entry.path());
            }
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        let is_exe = Path::new(&name).extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if is_exe && !starts_with_ic(&name, "unins") && seen.insert(fold(&name)) {
            names.push(name);
        }
    }
}

fn is_reparse_point(entry: &std::fs::DirEntry) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    entry.metadata().is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::eq_ic;

    fn temp_folder(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("uproot-target-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn executables_are_found_one_level_down_without_uninstallers() {
        let root = temp_folder("exes");
        std::fs::write(root.join("Widget.exe"), b"").unwrap();
        std::fs::write(root.join("unins000.exe"), b"").unwrap();
        std::fs::write(root.join("readme.txt"), b"").unwrap();
        std::fs::create_dir_all(root.join("bin").join("deeper")).unwrap();
        std::fs::write(root.join("bin").join("helper.EXE"), b"").unwrap();
        std::fs::write(root.join("bin").join("widget.exe"), b"").unwrap();
        std::fs::write(root.join("bin").join("deeper").join("too-deep.exe"), b"").unwrap();

        let mut names = executables_in(root.to_str());
        names.sort_by_key(|n| fold(n));
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(eq_ic(&names[0], "helper.exe"));
        assert!(eq_ic(&names[1], "widget.exe"));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_vendor_folder_counts_as_a_publisher_name() {
        let root = temp_folder("vendor");
        let location = root.join("BraveSoftware").join("Brave-Browser");
        std::fs::create_dir_all(&location).unwrap();
        let location = location.to_string_lossy().into_owned();

        let mut program = InstalledProgram::for_name("Brave", Some("Brave Software Inc"), Some(&location));
        program.is_registered = true;
        let analysis =
            UninstallerProfile { install_location: Some(location.clone()), ..UninstallerProfile::bare(program) };
        let target = UninstallTarget::from_analysis(analysis);

        assert_eq!(target.reference_folders, vec![location]);
        assert!(target.publisher_names.iter().any(|n| eq_ic(n, "BraveSoftware")), "{:?}", target.publisher_names);
        assert!(target.product_names.iter().any(|n| eq_ic(n, "Brave")));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_publisher_stripped_name_is_not_primary() {
        let program = InstalledProgram::for_name("Adobe Acrobat", Some("Adobe Inc."), None);
        let target = UninstallTarget::from_analysis(UninstallerProfile::bare(program));
        assert!(target.product_names.iter().any(|n| eq_ic(n, "Acrobat")), "{:?}", target.product_names);
        assert!(!target.primary_names.iter().any(|n| eq_ic(n, "Acrobat")), "{:?}", target.primary_names);
        assert!(target.primary_names.iter().any(|n| eq_ic(n, "Adobe Acrobat")));
    }
}
