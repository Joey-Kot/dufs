use super::{ApiError, ApiResult};
use cap_std::fs::Dir;
use chrono::{Local, NaiveDateTime, TimeZone};
use std::fs;
use std::io::{self, Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zip::write::{FullFileOptions, SimpleFileOptions};

pub(super) struct MemberAttributes {
    mode: Option<u32>,
    modified: Option<SystemTime>,
}

impl MemberAttributes {
    pub(super) fn from_zip<R: Read>(member: &zip::read::ZipFile<'_, R>) -> Self {
        let mut unix = None;
        let mut ntfs = None;
        for field in member.extra_data_fields() {
            match field {
                zip::ExtraField::ExtendedTimestamp(ts) => {
                    unix = ts.mod_time().map(|s| {
                        let seconds = s as i32;
                        let delta = Duration::from_secs(seconds.unsigned_abs().into());
                        if seconds < 0 {
                            UNIX_EPOCH - delta
                        } else {
                            UNIX_EPOCH + delta
                        }
                    });
                }
                zip::ExtraField::Ntfs(times) if times.mtime() != 0 => {
                    let ticks = times.mtime();
                    let time = Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100);
                    ntfs = ntfs_epoch().and_then(|epoch| epoch.checked_add(time));
                }
                _ => (),
            }
        }
        Self {
            mode: member.unix_mode(),
            modified: ntfs.or(unix).or_else(|| {
                let time = NaiveDateTime::try_from(member.last_modified()?).ok()?;
                Local.from_local_datetime(&time).earliest().map(Into::into)
            }),
        }
    }

    pub(super) fn from_tar(header: &tar::Header, pax_modified: Option<SystemTime>) -> Self {
        let modified = pax_modified.or_else(|| {
            header
                .mtime()
                .ok()
                .and_then(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)))
        });
        Self {
            modified,
            mode: header.mode().ok(),
        }
    }

    pub(super) fn apply_file(&self, file: &fs::File) -> io::Result<()> {
        if let Some(time) = self.modified {
            file.set_times(fs::FileTimes::new().set_modified(time))?;
        }
        if let Some(mode) = self.mode {
            let mut permissions = file.metadata()?.permissions();
            set_mode(&mut permissions, mode);
            file.set_permissions(permissions)?;
        }
        Ok(())
    }

    pub(super) fn apply_dir(&self, dir: &Dir) -> io::Result<()> {
        use cap_fs_ext::{DirExt, SystemTimeSpec};
        if let Some(time) = self.modified {
            dir.set_mtime(
                ".",
                SystemTimeSpec::Absolute(cap_std::time::SystemTime::from_std(time)),
            )?;
        }
        if let Some(mode) = self.mode {
            let file = dir.try_clone()?.into_std_file();
            let mut permissions = file.metadata()?.permissions();
            set_mode(&mut permissions, mode);
            dir.set_permissions(".", cap_std::fs::Permissions::from_std(permissions))?;
        }
        Ok(())
    }
}

fn set_mode(permissions: &mut fs::Permissions, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(mode & 0o777);
    }
    #[cfg(not(unix))]
    permissions.set_readonly(mode & 0o222 == 0);
}

pub(super) fn parse_pax_time(value: &str) -> Option<SystemTime> {
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let (seconds, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = &fraction[..fraction.len().min(9)];
    let nanos = if digits.is_empty() {
        0
    } else {
        digits.parse::<u32>().ok()? * 10u32.pow(9 - digits.len() as u32)
    };
    let time = Duration::new(seconds.parse().ok()?, nanos);
    if value.starts_with('-') {
        UNIX_EPOCH.checked_sub(time)
    } else {
        UNIX_EPOCH.checked_add(time)
    }
}

pub(super) fn tar_header<W: Write>(
    archive: &mut tar::Builder<W>,
    meta: &fs::Metadata,
) -> io::Result<tar::Header> {
    let mut header = tar::Header::new_gnu();
    #[cfg(not(windows))]
    header.set_metadata(meta);
    #[cfg(windows)]
    {
        // tar's complete Windows header cannot represent pre-1970 timestamps.
        header.set_metadata_in_mode(meta, tar::HeaderMode::Deterministic);
        header.set_mode(file_mode(meta));
    }
    let (sign, time) = match meta.modified()?.duration_since(UNIX_EPOCH) {
        Ok(time) => ("", time),
        Err(err) => ("-", err.duration()),
    };
    header.set_mtime(if sign.is_empty() { time.as_secs() } else { 0 });
    if time.subsec_nanos() != 0 || !sign.is_empty() {
        let timestamp = format!("{sign}{}.{:09}", time.as_secs(), time.subsec_nanos());
        archive.append_pax_extensions([("mtime", timestamp.as_bytes())])?;
    }
    Ok(header)
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode(meta: &fs::Metadata) -> u32 {
    let base = if meta.is_dir() { 0o755 } else { 0o644 };
    if meta.permissions().readonly() {
        base & !0o222
    } else {
        base
    }
}

fn ntfs_epoch() -> Option<SystemTime> {
    UNIX_EPOCH.checked_sub(Duration::from_secs(11_644_473_600))
}

fn ntfs_ticks(time: SystemTime) -> Option<u64> {
    let duration = time.duration_since(ntfs_epoch()?).ok()?;
    (duration.as_nanos() / 100).try_into().ok()
}

pub(super) fn zip_options(
    options: SimpleFileOptions,
    meta: &fs::Metadata,
) -> ApiResult<FullFileOptions<'static>> {
    let modified = meta.modified()?;
    let local: chrono::DateTime<Local> = modified.into();
    let dos = zip::DateTime::try_from(local.naive_local()).unwrap_or_default();
    let mut options = options
        .unix_permissions(file_mode(meta))
        .last_modified_time(dos)
        .into_full_options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Info-ZIP Unix UID/GID, also written by the original directory download.
        let mut ownership = [0u8; 11];
        ownership[0] = 1;
        ownership[1] = 4;
        ownership[2..6].copy_from_slice(&meta.uid().to_le_bytes());
        ownership[6] = 4;
        ownership[7..].copy_from_slice(&meta.gid().to_le_bytes());
        options
            .add_extra_data(0x7875, ownership, false)
            .map_err(ApiError::internal)?;
    }
    // UT is widely supported. NTFS supplies subsecond or out-of-range values.
    let utc: chrono::DateTime<chrono::Utc> = modified.into();
    let seconds = i32::try_from(utc.timestamp()).ok();
    if let Some(seconds) = seconds {
        let mut timestamp = [1u8; 5];
        timestamp[1..].copy_from_slice(&seconds.to_le_bytes());
        options
            .add_extra_data(0x5455, timestamp, false)
            .map_err(ApiError::internal)?;
    }
    if seconds.is_none() || utc.timestamp_subsec_nanos() != 0 {
        if let Some(mtime) = ntfs_ticks(modified) {
            let mut times = [0u8; 32];
            times[4..6].copy_from_slice(&1u16.to_le_bytes());
            times[6..8].copy_from_slice(&24u16.to_le_bytes());
            times[8..16].copy_from_slice(&mtime.to_le_bytes());
            let atime = meta.accessed().ok().and_then(ntfs_ticks).unwrap_or(0);
            let ctime = meta.created().ok().and_then(ntfs_ticks).unwrap_or(0);
            times[16..24].copy_from_slice(&atime.to_le_bytes());
            times[24..32].copy_from_slice(&ctime.to_le_bytes());
            options
                .add_extra_data(0x000a, times, false)
                .map_err(ApiError::internal)?;
        }
    }
    Ok(options)
}
