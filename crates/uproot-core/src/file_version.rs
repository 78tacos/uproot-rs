//! A file's version resource, read the way .NET's FileVersionInfo reads it: the strings come from
//! the language and code page the file lists first, or, when that has no FileVersion string, from
//! the first US English fallback that has.

use windows::Win32::Storage::FileSystem::{
    FILE_VER_GET_LOCALISED, FILE_VER_GET_NEUTRAL, GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VerQueryValueW,
};
use windows::core::PCWSTR;

use crate::win;

/// US English with Unicode, with Windows Latin 1, and with none: what FileVersionInfo tries.
const FALLBACK_LANGUAGE_CODE_PAGES: [u32; 3] = [0x040904B0, 0x040904E4, 0x04090000];

/// A version resource read into memory, with the language its strings are read in.
pub struct FileVersion {
    /// Whole DWORDs, so the structures inside are aligned as Windows lays them out.
    data: Vec<u32>,
    size: usize,
    language: u32,
}

impl FileVersion {
    /// The file's version resource. None when it has none or cannot be read.
    pub fn read(path: &str) -> Option<FileVersion> {
        let name = win::wide(path);
        let mut handle = 0u32;
        let size = unsafe { GetFileVersionInfoSizeExW(FILE_VER_GET_LOCALISED, PCWSTR(name.as_ptr()), &mut handle) };
        if size == 0 {
            return None;
        }

        let mut data = vec![0u32; (size as usize).div_ceil(4)];
        unsafe {
            GetFileVersionInfoExW(
                FILE_VER_GET_LOCALISED | FILE_VER_GET_NEUTRAL,
                PCWSTR(name.as_ptr()),
                None,
                size,
                data.as_mut_ptr().cast(),
            )
        }
        .ok()?;

        let mut version = FileVersion { data, size: size as usize, language: 0 };
        version.language = version.translation();
        if version.string_in(version.language, "FileVersion").is_empty() {
            // Some files list a translation they hold no strings for; try what Explorer tries.
            if let Some(fallback) = FALLBACK_LANGUAGE_CODE_PAGES
                .into_iter()
                .filter(|&id| id != version.language)
                .find(|&id| !version.string_in(id, "FileVersion").is_empty())
            {
                version.language = fallback;
            } else {
                version.language = *FALLBACK_LANGUAGE_CODE_PAGES.last().unwrap();
            }
        }
        Some(version)
    }

    /// A version string such as "CompanyName" or "ProductVersion". Empty when the file does not
    /// have it.
    pub fn string(&self, name: &str) -> String {
        self.string_in(self.language, name)
    }

    /// The string, trimmed, or None when it is blank.
    pub fn non_blank(&self, name: &str) -> Option<String> {
        let value = self.string(name);
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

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

    fn string_in(&self, language_code_page: u32, name: &str) -> String {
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

    #[test]
    fn a_windows_files_company_is_read() {
        let notepad = win::join(&win::windows_directory(), "notepad.exe");
        let fallback = win::join(&win::system_directory(), "notepad.exe");
        let path = if std::path::Path::new(&notepad).is_file() { notepad } else { fallback };
        let version = FileVersion::read(&path).expect("notepad has a version resource");
        assert!(version.string("CompanyName").contains("Microsoft"));
        assert!(version.non_blank("NoSuchString").is_none());
    }

    #[test]
    fn a_file_without_a_resource_has_none() {
        let path = std::env::temp_dir().join("uproot-no-version.txt");
        std::fs::write(&path, "plain text").unwrap();
        assert!(FileVersion::read(path.to_str().unwrap()).is_none());
        let _ = std::fs::remove_file(path);
    }
}
