use super::{dir_beneath, is_private_name, ApiError, ApiResult, PRIVATE_PREFIX, RETENTION};
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::{NamedTempFile, TempPath};
use uuid::Uuid;

/// Each process keeps one lease. A receipt records a same-filesystem staging
/// directory before it is created. Downloads live inside the leased directory.
pub(super) struct Storage {
    primary: PathBuf,
    fallback: Option<PathBuf>,
    run: Mutex<Option<Run>>,
}

struct Run {
    directory: PathBuf,
    _lease: File,
}

fn private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn registry_lock(runs: &Path) -> io::Result<File> {
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(runs.join("registry.lock"))?;
    lock.lock()?;
    Ok(lock)
}

impl Run {
    fn create(state: &Path) -> io::Result<Self> {
        let runs = state.join("runs");
        private_directory(state)?;
        private_directory(&runs)?;
        let _registry = registry_lock(&runs)?;
        let directory = runs.join(Uuid::new_v4().to_string());
        fs::create_dir(&directory)?;
        let lease = File::create_new(directory.join("lease"))?;
        lease.lock()?;
        Ok(Self {
            directory,
            _lease: lease,
        })
    }
}

impl Storage {
    pub(super) fn new(primary: PathBuf, fallback: Option<PathBuf>) -> Self {
        Self {
            primary,
            fallback,
            run: Mutex::default(),
        }
    }

    pub(super) fn has_runs(&self) -> bool {
        std::iter::once(&self.primary)
            .chain(self.fallback.as_ref())
            .any(|s| s.join("runs").is_dir())
    }

    fn directory(&self) -> io::Result<PathBuf> {
        let mut active = self.run.lock().expect("workspace storage poisoned");
        if let Some(run) = active.as_ref() {
            return Ok(run.directory.clone());
        }
        let run = Run::create(&self.primary).or_else(|error| -> io::Result<Run> {
            let fallback = self.fallback.as_ref().ok_or(error)?;
            private_directory(fallback)?;
            check_private_fallback(fallback)?;
            Run::create(fallback)
        })?;
        let directory = run.directory.clone();
        *active = Some(run);
        Ok(directory)
    }

    pub(super) fn download(&self) -> io::Result<NamedTempFile> {
        NamedTempFile::new_in(self.directory()?)
    }

    pub(super) fn stage(&self, parent: Dir, relative: &Path) -> io::Result<StageDir> {
        let run = self.directory()?;
        let id = Uuid::new_v4();
        let receipt = run.join(format!("stage-{id}"));
        let mut record = NamedTempFile::new_in(&run)?;
        serde_json::to_writer(record.as_file_mut(), relative)?;
        record.as_file().sync_all()?;
        record.persist_noclobber(&receipt).map_err(|e| e.error)?;
        let name = format!("{PRIVATE_PREFIX}{id}");
        let mut options = cap_std::fs::DirBuilder::new();
        options.recursive(false);
        #[cfg(unix)]
        {
            use cap_std::fs::DirBuilderExt;
            options.mode(0o700);
        }
        if let Err(err) = parent.create_dir_with(&name, &options) {
            let _ = fs::remove_file(receipt);
            return Err(err);
        }
        let cleanup = StageCleanup {
            parent,
            name,
            receipt,
        };
        let directory = cleanup.parent.open_dir_nofollow(&cleanup.name)?;
        Ok(StageDir { directory, cleanup })
    }

    pub(super) fn recover(&self, root: &Dir) {
        for state in std::iter::once(&self.primary).chain(self.fallback.as_ref()) {
            let result = if self.fallback.as_ref() == Some(state) && state.exists() {
                check_private_fallback(state).and_then(|_| recover_runs(root, state))
            } else {
                recover_runs(root, state)
            };
            if let Err(error) = result {
                warn!(
                    "Cannot reclaim workspace storage in {}: {error}",
                    state.display()
                );
            }
        }
    }
}

fn check_private_fallback(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

pub(super) struct StageDir {
    // Windows requires the directory handle to close before its removal.
    pub(super) directory: Dir,
    cleanup: StageCleanup,
}

impl StageDir {
    pub(super) fn parent(&self) -> &Dir {
        &self.cleanup.parent
    }
}

struct StageCleanup {
    parent: Dir,
    name: String,
    receipt: PathBuf,
}

impl Drop for StageCleanup {
    fn drop(&mut self) {
        if remove_stage(&self.parent, &self.name).is_ok() {
            let _ = fs::remove_file(&self.receipt);
        }
    }
}

fn recover_runs(root: &Dir, state: &Path) -> io::Result<()> {
    if !state.try_exists()? {
        return Ok(());
    }
    if !fs::symlink_metadata(state)?.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Older versions stored completed downloads directly in the instance's
    // state directory. Their six-character temporary names carry no lease.
    for entry in fs::read_dir(state)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|n| n.strip_prefix(PRIVATE_PREFIX))
            .is_some_and(|s| s.len() == 6 && s.bytes().all(|c| c.is_ascii_alphanumeric()))
            && entry.file_type()?.is_file()
            && entry
                .metadata()?
                .modified()?
                .elapsed()
                .is_ok_and(|age| age >= RETENTION)
        {
            fs::remove_file(entry.path())?;
        }
    }
    let runs = state.join("runs");
    if !runs.try_exists()? {
        return Ok(());
    }
    if !fs::symlink_metadata(&runs)?.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let _registry = registry_lock(&runs)?;
    for entry in fs::read_dir(&runs)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir()
            || Uuid::parse_str(&entry.file_name().to_string_lossy()).is_err()
        {
            continue;
        }
        if let Err(error) = reclaim_run(root, &entry.path()) {
            warn!(
                "Cannot reclaim expired workspace run {}: {error}",
                entry.path().display()
            );
        }
    }
    Ok(())
}

fn reclaim_run(root: &Dir, dir: &Path) -> io::Result<()> {
    let lease = match File::options()
        .read(true)
        .write(true)
        .open(dir.join("lease"))
    {
        Ok(file) => match file.try_lock() {
            Ok(()) => Some(file),
            Err(fs::TryLockError::WouldBlock) => return Ok(()),
            Err(fs::TryLockError::Error(err)) => return Err(err),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let mut failure = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "lease" {
            continue;
        }
        let id = name
            .to_str()
            .and_then(|s| s.strip_prefix("stage-"))
            .and_then(|s| Uuid::parse_str(s).ok());
        let result = match id {
            Some(id) => reclaim_stage(root, &entry.path(), id),
            // The leased run directory contains only our journals and downloads.
            None => fs::remove_file(entry.path()),
        };
        if let Err(error) = result {
            failure = Some(error);
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    drop(lease);
    fs::remove_dir_all(dir)
}

fn reclaim_stage(root: &Dir, receipt: &Path, id: Uuid) -> io::Result<()> {
    let relative: PathBuf = serde_json::from_reader(File::open(receipt)?)?;
    if relative
        .components()
        .any(|p| !matches!(p, Component::Normal(_)))
        || super::is_private_path(&relative)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let stage = format!("{PRIVATE_PREFIX}{id}");
    // The original parent may have been removed, replaced or moved.
    match dir_beneath(root, &relative) {
        Ok(parent) => match remove_stage(&parent, &stage) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => remove_relocated_stage(root, &stage)?,
            Err(e) => return Err(e),
        },
        Err(_) => remove_relocated_stage(root, &stage)?,
    }
    fs::remove_file(receipt)
}

fn remove_stage(parent: &Dir, name: impl AsRef<Path>) -> io::Result<()> {
    let name = name.as_ref();
    match parent.remove_dir_all(name) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (),
        result => return result,
    }
    // Restoring archived permissions may leave read-only children in a
    // cancelled extraction. Only change entries inside this private stage.
    let stage = parent.open_dir_nofollow(name)?;
    let mut pending = vec![PathBuf::new()];
    while let Some(path) = pending.pop() {
        let directory = dir_beneath(&stage, &path)?;
        for entry in directory.entries()? {
            let entry = entry?;
            let name = entry.file_name();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                #[cfg(unix)]
                {
                    use cap_std::fs::{Permissions, PermissionsExt};
                    directory.set_symlink_permissions(&name, Permissions::from_mode(0o700))?;
                }
                pending.push(path.join(&name));
            }
            #[cfg(windows)]
            if kind.is_file() || kind.is_dir() {
                let mut perms = directory.symlink_metadata(&name)?.permissions();
                perms.set_readonly(false);
                directory.set_symlink_permissions(&name, perms)?;
            }
        }
    }
    parent.remove_dir_all(name)
}

fn remove_relocated_stage(root: &Dir, stage: &str) -> io::Result<()> {
    let mut failure = None;
    let mut pending = vec![PathBuf::new()];
    while let Some(path) = pending.pop() {
        let (dir, entries) = match dir_beneath(root, &path)
            .and_then(|dir| dir.entries().map(|entries| (dir, entries)))
        {
            Ok(pair) => pair,
            Err(error) => {
                failure = Some(error);
                continue;
            }
        };
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if name == stage {
                remove_stage(&dir, stage)?;
                return Ok(());
            }
            if !is_private_name(&name.to_string_lossy()) {
                pending.push(path.join(name));
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

pub(super) struct ArchiveSpace {
    used: AtomicU64,
    limit: u64,
}

impl ArchiveSpace {
    pub(super) fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    pub(super) fn reservation(self: &Arc<Self>) -> Reservation {
        Reservation {
            space: self.clone(),
            bytes: 0,
            full: false,
        }
    }
}

pub(super) struct CachedDownload {
    pub(super) path: TempPath,
    pub(super) _reservation: Reservation,
}

pub(super) struct Reservation {
    space: Arc<ArchiveSpace>,
    bytes: u64,
    full: bool,
}

impl Reservation {
    fn grow(&mut self, end: u64) -> io::Result<()> {
        if end > self.bytes {
            let extra = end - self.bytes;
            if self
                .space
                .used
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(extra).filter(|n| *n <= self.space.limit)
                })
                .is_err()
            {
                self.full = true;
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.bytes = end;
        }
        Ok(())
    }

    pub(super) fn check(&self) -> ApiResult<()> {
        if self.full {
            Err(ApiError::new(
                hyper::StatusCode::INSUFFICIENT_STORAGE,
                "The temporary archive download cache is full.",
            ))
        } else {
            Ok(())
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.space.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

pub(super) struct ArchiveWriter<'a> {
    pub(super) file: &'a mut File,
    pub(super) reservation: &'a mut Reservation,
    pub(super) position: u64,
}

impl Write for ArchiveWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.reservation.grow(
            self.position
                .checked_add(buf.len() as u64)
                .ok_or(io::ErrorKind::FileTooLarge)?,
        )?;
        let written = self.file.write(buf)?;
        self.position += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for ArchiveWriter<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.position = self.file.seek(pos)?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unresolved_receipt_does_not_hold_other_abandoned_files() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        let share = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority())?;
        let run = Run::create(state.path())?;
        let directory = run.directory.clone();
        let invalid = directory.join(format!("stage-{}", Uuid::new_v4()));
        fs::write(&invalid, b"unfinished receipt")?;
        let id = Uuid::new_v4();
        let stage = format!("{PRIVATE_PREFIX}{id}");
        share.create_dir(&stage)?;
        let valid = directory.join(format!("stage-{id}"));
        serde_json::to_writer(File::create(&valid)?, Path::new(""))?;
        let cached = directory.join("cached-download");
        fs::write(&cached, b"archive")?;
        drop(run);
        assert!(reclaim_run(&share, &directory).is_err());
        assert!(invalid.is_file());
        assert!(!valid.exists() && !cached.exists() && !root.path().join(stage).exists());
        Ok(())
    }

    #[test]
    fn recovery_preserves_a_running_process_files() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let state = tempfile::tempdir()?;
        let share = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority())?;
        let live = Storage::new(state.path().to_owned(), None);
        let stage = live.stage(share.try_clone()?, Path::new(""))?;
        let download = live.download()?.into_temp_path();
        let other = Storage::new(state.path().to_owned(), None);
        other.recover(&share);
        assert!(stage
            .parent()
            .symlink_metadata(&stage.cleanup.name)?
            .is_dir());
        assert!(download.is_file());
        Ok(())
    }
}
