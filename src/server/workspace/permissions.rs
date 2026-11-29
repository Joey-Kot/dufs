use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use std::{ffi::OsStr, fs, io};

pub(super) fn open_original(parent: &Dir, name: &OsStr) -> io::Result<Option<fs::File>> {
    let mut options = OpenOptions::new();
    options.write(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_WRITE_DATA, READ_CONTROL};
        options.access_mode(READ_CONTROL | FILE_WRITE_DATA);
    }
    match parent.open_with(name, &options) {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file.into_std())),
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
pub(super) fn preserve(original: &fs::File, staged: &fs::File) -> io::Result<()> {
    use rustix::fs::{fchown, Gid, Uid};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = original.metadata()?;
    let current = staged.metadata()?;
    let owner = (meta.uid() != current.uid()).then(|| Uid::from_raw(meta.uid()));
    let group = (meta.gid() != current.gid()).then(|| Gid::from_raw(meta.gid()));
    if owner.is_some() || group.is_some() {
        fchown(staged, owner, group)?;
    }
    staged.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o777))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::fs::{fgetxattr, fgetxattr_query, fremovexattr, fsetxattr, XattrFlags};
        use rustix::io::Errno;
        let acl = "system.posix_acl_access";
        match fgetxattr_query(original, acl) {
            Ok(n) => {
                let mut data = vec![0; n];
                let len = fgetxattr(original, acl, data.as_mut_slice())?;
                fsetxattr(staged, acl, &data[..len], XattrFlags::empty())?;
            }
            Err(Errno::NODATA) => match fremovexattr(staged, acl) {
                Ok(()) | Err(Errno::NODATA | Errno::NOTSUP) => (),
                Err(err) => return Err(err.into()),
            },
            Err(Errno::NOTSUP) => (),
            Err(err) => return Err(err.into()),
        }
    }
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        // Both descriptors remain open throughout the ACL copy.
        if unsafe {
            libc::fcopyfile(
                original.as_raw_fd(),
                staged.as_raw_fd(),
                std::ptr::null_mut(),
                libc::COPYFILE_ACL,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn preserve(original: &fs::File, staged: &fs::File) -> io::Result<()> {
    use cap_fs_ext::Reopen;
    use cap_std::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::{LocalFree, ERROR_SUCCESS},
        Security::{
            AclSizeInformation,
            Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT},
            EqualSid, GetAclInformation, GetSecurityDescriptorControl, ACL, ACL_SIZE_INFORMATION,
            DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PRESENT,
            SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, WRITE_OWNER},
    };

    struct Security {
        descriptor: PSECURITY_DESCRIPTOR,
        owner: PSID,
        group: PSID,
        acl: *mut ACL,
        control: u16,
    }
    fn same_sid(a: PSID, b: PSID) -> bool {
        a == b || (!a.is_null() && !b.is_null() && unsafe { EqualSid(a, b) } != 0)
    }
    impl Security {
        fn read(file: &fs::File) -> io::Result<Self> {
            let mut info = Self {
                descriptor: ptr::null_mut(),
                owner: ptr::null_mut(),
                group: ptr::null_mut(),
                acl: ptr::null_mut(),
                control: 0,
            };
            // All returned pointers other than descriptor borrow the single allocation.
            let status = unsafe {
                GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION
                        | GROUP_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION,
                    &mut info.owner,
                    &mut info.group,
                    &mut info.acl,
                    ptr::null_mut(),
                    &mut info.descriptor,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let mut revision = 0;
            if unsafe {
                GetSecurityDescriptorControl(info.descriptor, &mut info.control, &mut revision)
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(info)
        }

        fn entries(&self) -> io::Result<Option<&[u8]>> {
            if self.acl.is_null() {
                return Ok(None);
            }
            let mut size = ACL_SIZE_INFORMATION::default();
            // Compare the ordered ACEs. The ACL header can include unused capacity.
            unsafe {
                if GetAclInformation(
                    self.acl,
                    ptr::from_mut(&mut size).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                let len = (size.AclBytesInUse as usize)
                    .checked_sub(size_of::<ACL>())
                    .ok_or(io::ErrorKind::InvalidData)?;
                Ok(Some(std::slice::from_raw_parts(
                    self.acl.add(1).cast(),
                    len,
                )))
            }
        }

        fn matches(&self, other: &Self) -> io::Result<bool> {
            let mask = SE_DACL_PRESENT | SE_DACL_PROTECTED;
            Ok(same_sid(self.owner, other.owner)
                && same_sid(self.group, other.group)
                && self.control & mask == other.control & mask
                && self.entries()? == other.entries()?)
        }
    }
    impl Drop for Security {
        fn drop(&mut self) {
            // GetSecurityInfo allocates the self-relative descriptor with LocalAlloc.
            unsafe {
                LocalFree(self.descriptor);
            }
        }
    }

    let source = Security::read(original)?;
    let current = Security::read(staged)?;
    if source.matches(&current)? {
        return Ok(());
    }
    let mut flags = DACL_SECURITY_INFORMATION;
    // Copy the descriptor before the atomic rename. A failure can be retried
    // without changing the original file or discarding the uploaded bytes.
    unsafe {
        flags |= if source.control & SE_DACL_PROTECTED != 0 {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        let mut owner = ptr::null_mut();
        if !same_sid(source.owner, current.owner) {
            flags |= OWNER_SECURITY_INFORMATION;
            owner = source.owner;
        }
        let mut group = ptr::null_mut();
        if !same_sid(source.group, current.group) {
            flags |= GROUP_SECURITY_INFORMATION;
            group = source.group;
        }
        // Reopen reads file attributes to check identity, and SetSecurityInfo
        // reads the staged security descriptor when applying an inherited DACL.
        let mut rights = FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC;
        if !owner.is_null() || !group.is_null() {
            rights |= WRITE_OWNER;
        }
        let file = staged.reopen(OpenOptions::new().write(true).access_mode(rights))?;
        let status = SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            flags,
            owner,
            group,
            source.acl,
            ptr::null(),
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // Inheritance from the staging directory can change the resulting ACL.
        if !source.matches(&Security::read(&file)?)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(super) fn preserve(original: &fs::File, staged: &fs::File) -> io::Result<()> {
    staged.set_permissions(original.metadata()?.permissions())
}
