use cap_std::fs::Dir;
use std::{ffi::OsStr, io};

// Both names are single components in already opened directories. Refuse to
// replace a destination that appeared between validation and publication.
pub(super) fn rename_new(from: &Dir, to: &Dir, name: &OsStr, directory: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{renameat_with, RenameFlags};
        match renameat_with(from, "contents", to, name, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(
                rustix::io::Errno::NOSYS | rustix::io::Errno::NOTSUP | rustix::io::Errno::INVAL,
            ) => (),
            Err(err) => return Err(err.into()),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::{
            ffi::{OsStrExt, OsStringExt},
            io::AsRawHandle,
        };
        use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, MoveFileW};
        fn child(dir: &Dir, name: &OsStr) -> io::Result<Vec<u16>> {
            // cap-std directory handles omit FILE_SHARE_DELETE on Windows.
            // Resolve the pinned parent just as cap-std does for Dir::rename.
            let mut buf = vec![0; 260];
            loop {
                let n = unsafe {
                    GetFinalPathNameByHandleW(
                        dir.as_raw_handle(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        0,
                    )
                };
                if n == 0 {
                    return Err(io::Error::last_os_error());
                }
                if n < buf.len() as u32 {
                    let path =
                        std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize]))
                            .join(name);
                    return Ok(path.as_os_str().encode_wide().chain([0]).collect());
                }
                buf.resize(n as usize + 1, 0);
            }
        }
        let _ = directory;
        let source = child(from, OsStr::new("contents"))?;
        let target = child(to, name)?;
        if unsafe { MoveFileW(source.as_ptr(), target.as_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if directory {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "The filesystem cannot publish a directory without overwriting an existing name.",
            ));
        }
        // The staging directory will unlink our temporary name on drop.
        from.hard_link("contents", to, name)
    }
}
