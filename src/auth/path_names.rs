use std::{io, path::Path};
use unicode_normalization::UnicodeNormalization;

// Some volumes fold case or normalize Unicode, even on Unix. Check the actual
// directory before granting a parent's permission to another spelling.
pub(super) fn matches(parent: &Path, name: &str, rule: &str) -> Option<bool> {
    if name == rule {
        return Some(true);
    }
    let folded = folded_eq(name, rule);
    // An existing Windows entry may also have a DOS short name.
    if !folded && !cfg!(windows) {
        return Some(false);
    }
    let lookup = |part: &str| match entry_id(&parent.join(part)) {
        Ok(id) => Some(Some(id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    };
    match (lookup(name)?, lookup(rule)?) {
        (Some((a, linked_a)), Some((b, linked_b))) if a == b => {
            // Two hard links may have separate rules on a case-sensitive volume.
            if !linked_a && !linked_b {
                return Some(true);
            }
            let (mut found_name, mut found_rule) = (false, false);
            for entry in parent.read_dir().ok()? {
                let actual = entry.ok()?.file_name();
                let Some(actual) = actual.to_str() else {
                    continue;
                };
                if folded {
                    found_name |= actual == name;
                    found_rule |= actual == rule;
                } else {
                    // A Windows rule can spell the long name in another case.
                    found_name |= folded_eq(actual, name);
                    found_rule |= folded_eq(actual, rule);
                }
                if found_name && found_rule {
                    return Some(false);
                }
            }
            // If a DOS spelling of a multiply linked file cannot be associated
            // with one directory entry, it cannot grant a different name access.
            folded.then_some(true)
        }
        (Some(_), Some(_)) => Some(false),
        (Some(_), None) | (None, Some(_)) => Some(false),
        (None, None) if folded && name.is_ascii() && rule.is_ascii() => {
            // Future entries inherit the lookup behavior of their nearest
            // existing parent. Unknown volumes cannot grant an ambiguous rule.
            let ancestor = parent.ancestors().find(|dir| dir.is_dir())?;
            case_sensitive(ancestor).map(|sensitive| !sensitive)
        }
        (None, None) if folded => None,
        (None, None) => Some(false),
    }
}

fn folded_eq(name: &str, rule: &str) -> bool {
    if name.is_ascii() && rule.is_ascii() {
        name.eq_ignore_ascii_case(rule)
    } else {
        unicase::eq(
            &name.nfd().collect::<String>(),
            &rule.nfd().collect::<String>(),
        )
    }
}

// Directory entries are resolved without following a final symlink. A separate
// link-count flag lets two independently named hard links keep different rules.
fn entry_id(path: &Path) -> io::Result<((u64, u64), bool)> {
    use cap_fs_ext::MetadataExt;
    #[cfg(unix)]
    let metadata = path.symlink_metadata()?;
    #[cfg(windows)]
    let metadata = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        let handle = std::fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        cap_std::fs::Metadata::from_file(&handle)?
    };
    if metadata.ino() == 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok((
        (metadata.dev(), metadata.ino()),
        !metadata.is_dir() && metadata.nlink() > 1,
    ))
}

#[cfg(target_vendor = "apple")]
fn case_sensitive(parent: &Path) -> Option<bool> {
    use std::{fs::File, os::fd::AsRawFd};
    let dir = File::open(parent).ok()?;
    // The descriptor stays open while querying the volume's name lookup policy.
    let value = unsafe { libc::fpathconf(dir.as_raw_fd(), libc::_PC_CASE_SENSITIVE) };
    (value >= 0).then_some(value != 0)
}

#[cfg(windows)]
fn case_sensitive(parent: &Path) -> Option<bool> {
    use std::{
        fs::OpenOptions,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FileCaseSensitiveInfo, GetFileInformationByHandleEx, FILE_CASE_SENSITIVE_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    };
    let dir = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(parent)
        .ok()?;
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // FileCaseSensitiveInfo returns a single FILE_CASE_SENSITIVE_INFO.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            dir.as_raw_handle(),
            FileCaseSensitiveInfo,
            (&raw mut info).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    };
    (ok != 0).then_some(info.Flags & 1 != 0) // FILE_CS_FLAG_CASE_SENSITIVE_DIR
}

#[cfg(target_os = "linux")]
fn case_sensitive(parent: &Path) -> Option<bool> {
    use rustix::fs::{fstatfs, ioctl_getflags};
    let dir = std::fs::File::open(parent).ok()?;
    // ext4, F2FS and tmpfs expose directory flags with FS_IOC_GETFLAGS.
    const EXT4: u32 = 0xef53;
    const F2FS: u32 = 0xf2f5_2010;
    const TMPFS: u32 = 0x0102_1994;
    if !matches!(fstatfs(&dir).ok()?.f_type as u32, EXT4 | F2FS | TMPFS) {
        return None;
    }
    let flags = ioctl_getflags(&dir).ok()?;
    Some(flags.bits() & 0x4000_0000 == 0) // FS_CASEFOLD_FL
}

#[cfg(not(any(target_vendor = "apple", windows, target_os = "linux")))]
fn case_sensitive(_: &Path) -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separately_named_hard_links_keep_separate_rules() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        std::fs::write(dir.join("report.txt"), b"report")?;
        std::fs::hard_link(dir.join("report.txt"), dir.join("copy.txt"))?;
        let rule = if dir.join("REPORT.TXT").try_exists()? {
            "REPORT.TXT"
        } else {
            "report.txt"
        };
        assert_eq!(matches(dir, "copy.txt", rule), Some(false));
        if !dir.join("REPORT.TXT").try_exists()? {
            std::fs::hard_link(dir.join("report.txt"), dir.join("REPORT.TXT"))?;
            assert_eq!(matches(dir, "REPORT.TXT", "report.txt"), Some(false));
        }
        Ok(())
    }
}
