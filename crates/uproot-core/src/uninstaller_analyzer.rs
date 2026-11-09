//! Looks at a program's uninstaller before it runs, to uninstall better than Apps & Features would.
//!
//! Only the folder helpers the safety policy needs are here so far; the analysis is ported next.

use crate::path_rules;
use crate::program_names;
use crate::text::eq_ic;
use crate::win;

/// The folder a program's executable belongs to, climbing out of the folders installers put
/// uninstallers and versioned builds in: "…\App\uninst\u.exe" and "…\App\1.2.3\app.exe" both
/// give "…\App". Never climbs into a folder too broad to be one program's.
pub fn program_folder_from_executable(executable: &str) -> Option<String> {
    let mut folder = win::parent(executable).map(str::to_string);

    for _ in 0..4 {
        let Some(current) = folder.clone() else { break };
        let leaf = win::file_name(&current);
        let climb = program_names::is_version_like(Some(leaf))
            || ["uninstall", "uninst", "_uninstall", "uninstaller", "installer", "application"]
                .iter()
                .any(|n| eq_ic(leaf, n));

        if !climb {
            break;
        }

        match win::parent(&current) {
            Some(parent) if !is_too_broad(parent) => folder = Some(parent.to_string()),
            _ => break,
        }
    }

    folder
}

/// A folder too general to be any one program's: a drive root, Program Files, a profile.
pub fn is_too_broad(folder: &str) -> bool {
    let Some(normalized) = path_rules::normalize(folder) else { return true };

    if let Some(root) = win::path_root(&normalized)
        && normalized.trim_end_matches('\\').len() < root.len()
    {
        return true;
    }

    let local = win::folder(win::Folder::LocalApplicationData);
    let broad = [
        win::env("ProgramW6432").unwrap_or_else(|| win::folder(win::Folder::ProgramFiles)),
        win::folder(win::Folder::ProgramFilesX86),
        win::folder(win::Folder::CommonProgramFiles),
        win::folder(win::Folder::CommonProgramFilesX86),
        win::folder(win::Folder::CommonApplicationData),
        win::folder(win::Folder::UserProfile),
        local.clone(),
        win::folder(win::Folder::ApplicationData),
        win::join(&local, "Programs"),
        win::windows_directory(),
    ];

    broad.iter().any(|b| !b.is_empty() && path_rules::same_path(b, &normalized))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstaller_and_version_folders_are_climbed_out_of() {
        assert_eq!(
            program_folder_from_executable(r"C:\Apps\Contoso\uninst\u.exe").as_deref(),
            Some(r"C:\Apps\Contoso")
        );
        assert_eq!(
            program_folder_from_executable(r"C:\Apps\Contoso\1.2.3\app.exe").as_deref(),
            Some(r"C:\Apps\Contoso")
        );
        assert_eq!(program_folder_from_executable(r"C:\Apps\Contoso\app.exe").as_deref(), Some(r"C:\Apps\Contoso"));
    }

    #[test]
    fn never_climbs_into_a_broad_folder() {
        let program_files = win::folder(win::Folder::ProgramFiles);
        let exe = win::join_all(&[&program_files, "uninstall", "u.exe"]);
        assert!(path_rules::same_path(
            &program_folder_from_executable(&exe).unwrap(),
            &win::join(&program_files, "uninstall")
        ));
        assert!(is_too_broad(&program_files));
        assert!(is_too_broad(r"C:\"));
        assert!(!is_too_broad(&win::join(&program_files, "Contoso")));
    }
}
