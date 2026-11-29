mod metadata;
pub(super) mod preview;
mod tar_members;

use super::{
    allowed_path, dir_beneath, json, no_content, open_source, read_json, relative_path,
    storage::{ArchiveWriter, CachedDownload, StageDir},
    valid_path_part, AccessPaths, ApiError, ApiResult, CreateKey, Request, Response, Server,
    StagedFile, RETENTION,
};
use crate::args::Compress;
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use flate2::{read::MultiGzDecoder, write::GzEncoder, Compression};
use headers::{HeaderMap, HeaderValue};
use http_body_util::BodyExt;
use hyper::{header, Method, StatusCode};
use metadata::{tar_header, zip_options, MemberAttributes};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

const PREVIEW_PAGE_SIZE: usize = 250;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ArchiveFormat {
    Zip,
    Tar,
    TarGz,
}

impl ArchiveFormat {
    fn from_path(path: &Path) -> ApiResult<Self> {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if name.ends_with(".zip") {
            Ok(Self::Zip)
        } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            Ok(Self::TarGz)
        } else if name.ends_with(".tar") {
            Ok(Self::Tar)
        } else {
            Err(ApiError::invalid("Use a ZIP, TAR or TAR.GZ archive."))
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Zip => ".zip",
            Self::Tar => ".tar",
            Self::TarGz => ".tar.gz",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum ArchiveRequest {
    Create {
        base: String,
        paths: Vec<String>,
        name: String,
        format: ArchiveFormat,
        directory: Option<String>,
    },
    Extract {
        path: String,
        destination: String,
    },
}

struct Destination {
    path: PathBuf,
    parent: Dir,
}

enum ArchivePlan {
    Create {
        base: PathBuf,
        paths: Vec<PathBuf>,
        format: ArchiveFormat,
        destination: Option<Destination>,
    },
    Extract {
        source: PathBuf,
        format: ArchiveFormat,
        destination: Destination,
    },
}

enum ArchiveOutput {
    Download(Arc<CachedDownload>),
    Saved(PathBuf),
}

enum PreparedArchive {
    Download(CachedDownload),
    File(StagedFile, PathBuf),
    Directory(StageDir, PathBuf),
}

pub(super) struct ArchiveJob {
    owner: Option<String>,
    request_fingerprint: Option<[u8; 32]>,
    name: String,
    state: Mutex<ArchiveState>,
    cancelled: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
}

enum ArchiveState {
    Running,
    Finished(ArchiveOutput, Instant),
    Failed(String, Instant),
    Cancelled(Instant),
}

#[derive(Serialize)]
struct ArchiveStatus<'a> {
    id: String,
    name: &'a str,
    status: &'static str,
    done: u64,
    total: u64,
    download: bool,
    path: Option<String>,
    error: Option<&'a str>,
}

#[derive(Serialize)]
struct ArchiveContents {
    entries: Vec<ArchiveMember>,
    next_offset: Option<usize>,
}

#[derive(Serialize)]
struct ArchiveMember {
    #[serde(serialize_with = "serialize_member_name")]
    name: PathBuf,
    size: u64,
    kind: MemberKind,
    #[serde(skip)]
    attributes: MemberAttributes,
    #[serde(skip)]
    sparse: Option<tar_members::SparseFile>,
}

fn serialize_member_name<S: serde::Serializer>(
    name: &Path,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&name.to_string_lossy())
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum MemberKind {
    File,
    Directory,
    Special,
}

struct SourceEntry {
    path: PathBuf,
    name: PathBuf,
    directory: bool,
}

impl ArchiveJob {
    pub(super) fn expired(&self) -> bool {
        match &*self.state.lock().expect("archive job poisoned") {
            ArchiveState::Running => false,
            ArchiveState::Finished(_, time)
            | ArchiveState::Failed(_, time)
            | ArchiveState::Cancelled(time) => time.elapsed() >= RETENTION,
        }
    }

    fn response(&self, id: Uuid, code: StatusCode) -> ApiResult<Response> {
        let state = self.state.lock().expect("archive job poisoned");
        let (status, download, path, error) = match &*state {
            ArchiveState::Running => ("running", false, None, None),
            ArchiveState::Finished(ArchiveOutput::Download(_), _) => ("complete", true, None, None),
            ArchiveState::Finished(ArchiveOutput::Saved(path), _) => (
                "complete",
                false,
                Some(format!("/{}", super::super::normalize_path(path))),
                None,
            ),
            ArchiveState::Failed(error, _) => ("error", false, None, Some(error.as_str())),
            ArchiveState::Cancelled(_) => return Err(ApiError::not_found()),
        };
        json(
            code,
            ArchiveStatus {
                id: id.to_string(),
                name: &self.name,
                status,
                done: self.done.load(Ordering::Relaxed),
                total: self.total.load(Ordering::Relaxed),
                download,
                path,
                error,
            },
        )
    }

    fn check_cancelled(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(io::Error::other("Archive operation was cancelled"))
        } else {
            Ok(())
        }
    }
}

impl Server {
    fn reserve_archive_slot(&self) -> ApiResult<OwnedSemaphorePermit> {
        self.workspace
            .archive_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The server is processing other archives. Try again shortly.",
                )
            })
    }

    pub(super) async fn archive_contents(
        self: &Arc<Self>,
        req: Request,
        access: &AccessPaths,
    ) -> ApiResult<Response> {
        if !self.args.allow_archive {
            return Err(ApiError::forbidden());
        }
        let query = form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
            .collect::<std::collections::HashMap<_, _>>();
        let relative = relative_path(
            query
                .get("path")
                .ok_or_else(|| ApiError::invalid("Choose an archive."))?,
        )?;
        if allowed_path(&self.args.serve_path, access, &relative, false)?
            .perm()
            .indexonly()
        {
            return Err(ApiError::forbidden());
        }
        let offset = query
            .get("offset")
            .map(|value| value.parse::<usize>())
            .transpose()
            .map_err(|_| ApiError::invalid("Invalid archive offset."))?
            .unwrap_or_default();
        let format = ArchiveFormat::from_path(&relative)?;
        let root = self.workspace.archive_root()?.clone();
        let slot = self.reserve_archive_slot()?;
        let server = self.clone();
        let contents = tokio::task::spawn_blocking(move || -> ApiResult<ArchiveContents> {
            let _slot = slot;
            let file = open_source(&root, &relative, false)?;
            if !matches!(format, ArchiveFormat::Zip) {
                return server
                    .workspace
                    .previews
                    .page(&relative, file, format, offset);
            }
            let mut entries = Vec::new();
            let mut has_more = false;
            visit_zip(file, offset, None, |member, _| {
                if entries.len() == PREVIEW_PAGE_SIZE {
                    has_more = true;
                    return Ok(false);
                }
                entries.push(member);
                Ok(true)
            })?;
            Ok(ArchiveContents {
                next_offset: has_more.then_some(offset.saturating_add(entries.len())),
                entries,
            })
        })
        .await??;
        json(StatusCode::OK, contents)
    }

    pub(super) async fn start_archive(
        self: &Arc<Self>,
        req: Request,
        access: AccessPaths,
        owner: Option<String>,
    ) -> ApiResult<Response> {
        if !self.args.allow_archive {
            return Err(ApiError::forbidden());
        }
        let headers = req.headers().clone();
        let input = read_json(req).await?;
        let key = CreateKey::read(&headers, &input)?;
        let creation = key
            .begin(&self.workspace, super::TaskKind::Archive, &owner)
            .await?;
        if creation.is_some() {
            let existing = self
                .workspace
                .archives
                .lock()
                .expect("archive jobs poisoned")
                .get(&key.id)
                .cloned();
            if let Some(job) = existing {
                drop(creation);
                key.check(job.owner == owner, job.request_fingerprint)?;
                return job.response(key.id, StatusCode::ACCEPTED);
            }
        }
        let (name, plan) = self.archive_plan(input, &access, &headers)?;
        let slot = self.reserve_archive_slot()?;
        let id = key.id;
        let job = Arc::new(ArchiveJob {
            owner,
            request_fingerprint: key.fingerprint,
            name,
            state: Mutex::new(ArchiveState::Running),
            cancelled: AtomicBool::new(false),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
        });
        let response = job.response(id, StatusCode::ACCEPTED)?;
        self.workspace
            .archives
            .lock()
            .expect("archive jobs poisoned")
            .insert(id, job.clone());
        drop(creation);
        let server = self.clone();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let prepared = server.prepare_archive(plan, &access, &job);
            let mut state = job.state.lock().expect("archive job poisoned");
            if !job.cancelled.load(Ordering::Relaxed) {
                *state =
                    match prepared.and_then(|archive| server.publish_archive(archive, &headers)) {
                        Ok(output) => ArchiveState::Finished(output, Instant::now()),
                        Err(error) => ArchiveState::Failed(error.message, Instant::now()),
                    };
            }
        });
        Ok(response)
    }

    fn archive_plan(
        &self,
        input: ArchiveRequest,
        access: &AccessPaths,
        headers: &HeaderMap,
    ) -> ApiResult<(String, ArchivePlan)> {
        match input {
            ArchiveRequest::Create {
                base,
                paths,
                name,
                format,
                directory,
            } => {
                if !valid_path_part(&name)
                    || !name.to_ascii_lowercase().ends_with(format.extension())
                {
                    return Err(ApiError::invalid(
                        "Use a valid filename for the selected archive format.",
                    ));
                }
                let base = relative_path(&base)?;
                let paths = paths
                    .iter()
                    .map(|value| relative_path(value))
                    .collect::<ApiResult<Vec<_>>>()?;
                if paths.is_empty() {
                    return Err(ApiError::invalid("Select at least one file or folder."));
                }
                for path in &paths {
                    if !path.starts_with(&base) || path == &base {
                        return Err(ApiError::invalid(
                            "The selection must be inside the current folder.",
                        ));
                    }
                    allowed_path(&self.args.serve_path, access, path, false)?;
                }
                let destination = directory
                    .map(|dir| {
                        let target = relative_path(&dir)?.join(&name);
                        self.archive_destination(access, target, headers)
                    })
                    .transpose()?;
                Ok((
                    name,
                    ArchivePlan::Create {
                        base,
                        paths,
                        format,
                        destination,
                    },
                ))
            }
            ArchiveRequest::Extract { path, destination } => {
                let source = relative_path(&path)?;
                let destination = relative_path(&destination)?;
                if allowed_path(&self.args.serve_path, access, &source, false)?
                    .perm()
                    .indexonly()
                {
                    return Err(ApiError::forbidden());
                }
                let format = ArchiveFormat::from_path(&source)?;
                let destination = self.archive_destination(access, destination, headers)?;
                let name = destination
                    .path
                    .file_name()
                    .expect("a destination has a filename")
                    .to_string_lossy()
                    .into_owned();
                Ok((
                    name,
                    ArchivePlan::Extract {
                        source,
                        format,
                        destination,
                    },
                ))
            }
        }
    }

    fn archive_destination(
        &self,
        access: &AccessPaths,
        path: PathBuf,
        headers: &HeaderMap,
    ) -> ApiResult<Destination> {
        if !self.args.allow_upload {
            return Err(ApiError::forbidden());
        }
        allowed_path(&self.args.serve_path, access, &path, true)?;
        let parent = self.workspace_destination(&path, headers, false)?;
        Ok(Destination { path, parent })
    }

    fn prepare_archive(
        &self,
        plan: ArchivePlan,
        access: &AccessPaths,
        job: &ArchiveJob,
    ) -> ApiResult<PreparedArchive> {
        let root = self.workspace.archive_root()?;
        match plan {
            ArchivePlan::Create {
                base,
                paths,
                format,
                destination,
            } => {
                let sources = self.archive_sources(&base, paths, access, job)?;
                if let Some(Destination { path, parent }) = destination {
                    let mut stage = StagedFile::new(
                        self.workspace
                            .storage
                            .stage(parent, path.parent().expect("validated destination"))?,
                    )?;
                    create_archive(
                        root,
                        &mut stage.file,
                        format,
                        self.args.compress,
                        sources,
                        job,
                    )?;
                    stage.file.sync_all()?;
                    Ok(PreparedArchive::File(stage, path))
                } else {
                    let mut part = self.workspace.storage.download()?;
                    let mut reservation = self.workspace.archive_space.reservation();
                    let writer = ArchiveWriter {
                        file: part.as_file_mut(),
                        reservation: &mut reservation,
                        position: 0,
                    };
                    let result =
                        create_archive(root, writer, format, self.args.compress, sources, job);
                    reservation.check()?;
                    result?;
                    part.as_file().sync_all()?;
                    Ok(PreparedArchive::Download(CachedDownload {
                        path: part.into_temp_path(),
                        _reservation: reservation,
                    }))
                }
            }
            ArchivePlan::Extract {
                source,
                format,
                destination,
            } => {
                let source = open_source(root, &source, false)?;
                let Destination {
                    path: destination,
                    parent,
                } = destination;
                let part = self
                    .workspace
                    .storage
                    .stage(parent, destination.parent().expect("validated destination"))?;
                part.directory.create_dir("contents")?;
                let contents = part.directory.open_dir_nofollow("contents")?;
                extract_archive(
                    source,
                    format,
                    &contents,
                    &self.args.serve_path,
                    &destination,
                    access,
                    job,
                )?;
                Ok(PreparedArchive::Directory(part, destination))
            }
        }
    }

    fn publish_archive(
        &self,
        archive: PreparedArchive,
        headers: &HeaderMap,
    ) -> ApiResult<ArchiveOutput> {
        match archive {
            PreparedArchive::Download(part) => Ok(ArchiveOutput::Download(Arc::new(part))),
            PreparedArchive::File(part, relative) => {
                self.check_stage_parent(&part.directory, &relative)?;
                self.workspace_destination(&relative, headers, false)?;
                part.publish(relative.file_name().expect("validated destination"), false)?;
                Ok(ArchiveOutput::Saved(relative))
            }
            PreparedArchive::Directory(part, relative) => {
                self.check_stage_parent(&part, &relative)?;
                self.workspace_destination(&relative, headers, false)?;
                super::publication::rename_new(
                    &part.directory,
                    part.parent(),
                    relative.file_name().expect("validated destination"),
                    true,
                )?;
                Ok(ArchiveOutput::Saved(relative))
            }
        }
    }

    fn archive_sources(
        &self,
        base: &Path,
        mut paths: Vec<PathBuf>,
        access: &AccessPaths,
        job: &ArchiveJob,
    ) -> ApiResult<Vec<SourceEntry>> {
        let root = self.workspace.archive_root()?;
        paths.sort();
        let mut sources = Vec::new();
        let mut previous: Option<PathBuf> = None;
        let mut total = 0_u64;
        for selected in paths {
            if previous.as_ref().is_some_and(|p| selected.starts_with(p)) {
                continue;
            }
            previous = Some(selected.clone());
            let mut pending = vec![selected.clone()];
            while let Some(relative) = pending.pop() {
                job.check_cancelled()?;
                let Some(permissions) = access.find_fs(&self.args.serve_path, &relative) else {
                    continue;
                };
                let name = relative.file_name().expect("selected path has a filename");
                let parent =
                    dir_beneath(root, relative.parent().expect("selected path has a parent"))?;
                let meta = parent.symlink_metadata(name)?;
                if relative != selected
                    && super::super::is_hidden(
                        &self.args.hidden,
                        &name.to_string_lossy(),
                        meta.is_dir(),
                    )
                {
                    continue;
                }
                if meta.is_dir() {
                    let directory = parent.open_dir_nofollow(name)?;
                    for child in directory.entries()? {
                        pending.push(relative.join(child?.file_name()));
                    }
                } else if meta.is_file() && !permissions.perm().indexonly() {
                    total = total.saturating_add(meta.len());
                } else if meta.is_symlink() {
                    return Err(ApiError::invalid(format!(
                        "The selection contains a symbolic link: {}",
                        relative.display()
                    )));
                } else if relative == selected {
                    return Err(ApiError::invalid("Select a regular file or directory."));
                } else {
                    continue;
                }
                sources.push(SourceEntry {
                    name: relative
                        .strip_prefix(base)
                        .expect("source is within the requested base")
                        .to_owned(),
                    path: relative,
                    directory: meta.is_dir(),
                });
            }
        }
        job.total.store(total, Ordering::Relaxed);
        Ok(sources)
    }

    fn owned_archive(&self, id: &str, user: Option<&str>) -> ApiResult<(Uuid, Arc<ArchiveJob>)> {
        let id = Uuid::parse_str(id).map_err(|_| ApiError::not_found())?;
        let job = self
            .workspace
            .archives
            .lock()
            .expect("archive jobs poisoned")
            .get(&id)
            .filter(|job| job.owner.as_deref() == user)
            .cloned()
            .ok_or_else(ApiError::not_found)?;
        Ok((id, job))
    }

    pub(super) fn archive_status(&self, id: &str, user: Option<&str>) -> ApiResult<Response> {
        let (id, job) = self.owned_archive(id, user)?;
        job.response(id, StatusCode::OK)
    }

    pub(super) fn cancel_archive(&self, id: &str, user: Option<&str>) -> ApiResult<Response> {
        let (id, job) = self.owned_archive(id, user)?;
        {
            let mut state = job.state.lock().expect("archive job poisoned");
            if job.request_fingerprint.is_some()
                && matches!(*state, ArchiveState::Finished(ArchiveOutput::Saved(_), _))
            {
                drop(state);
                return job.response(id, StatusCode::OK);
            }
            job.cancelled.store(true, Ordering::Relaxed);
            if job.request_fingerprint.is_some() {
                *state = ArchiveState::Cancelled(Instant::now());
                return Ok(no_content());
            }
        }
        self.workspace
            .archives
            .lock()
            .expect("archive jobs poisoned")
            .remove(&id);
        Ok(no_content())
    }

    pub(super) async fn send_archive(
        &self,
        id: &str,
        req: Request,
        user: Option<&str>,
    ) -> ApiResult<Response> {
        let (_, job) = self.owned_archive(id, user)?;
        let download = {
            let state = job.state.lock().expect("archive job poisoned");
            match &*state {
                ArchiveState::Finished(ArchiveOutput::Download(part), _) => Arc::clone(part),
                ArchiveState::Running => {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "The archive is still being prepared.",
                    ))
                }
                _ => return Err(ApiError::not_found()),
            }
        };
        let mut res = Response::default();
        self.send_file(
            &download.path,
            req.headers(),
            *req.method() == Method::HEAD,
            Some(&job.name),
            &mut res,
        )
        .await
        .map_err(ApiError::internal)?;
        res.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-cache"),
        );
        // A cancelled or expired job may still have an open HTTP response.
        // Keep its disk reservation until the response body is dropped.
        Ok(res.map(|body| {
            body.map_frame(move |frame| {
                let _keep = &download;
                frame
            })
            .boxed()
        }))
    }
}

fn create_archive(
    root: &Dir,
    file: impl Write + Seek,
    format: ArchiveFormat,
    compression: Compress,
    sources: Vec<SourceEntry>,
    job: &ArchiveJob,
) -> ApiResult<()> {
    let level = compression.level();
    let mut output = BufWriter::new(file);
    match format {
        ArchiveFormat::Zip => {
            let mut archive = ZipWriter::new(&mut output);
            for source in sources {
                job.check_cancelled()?;
                let name = zip_name(&source.name)?;
                let file = open_source(root, &source.path, source.directory)?;
                append_zip_entry(
                    &mut archive,
                    &name,
                    file,
                    source.directory,
                    level,
                    Some(job),
                )?;
            }
            archive.finish().map_err(ApiError::internal)?;
        }
        ArchiveFormat::Tar => {
            write_tar(root, &mut output, sources, job)?;
        }
        ArchiveFormat::TarGz => {
            let encoder = GzEncoder::new(&mut output, Compression::new(level));
            write_tar(root, encoder, sources, job)?.finish()?;
        }
    }
    output.flush()?;
    Ok(())
}

fn zip_name(path: &Path) -> ApiResult<String> {
    if path.to_str().is_none() {
        return Err(ApiError::invalid(
            "A file or folder name is not valid UTF-8.",
        ));
    }
    Ok(super::super::normalize_path(path))
}

fn append_zip_entry<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    name: &str,
    file: File,
    directory: bool,
    level: u32,
    job: Option<&ArchiveJob>,
) -> ApiResult<()> {
    let meta = file.metadata()?;
    let mut options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    if !directory && level != 0 {
        options = options
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(level.into()));
    }
    let options = zip_options(options, &meta)?;
    if directory {
        zip.add_directory(name, options)
            .map_err(ApiError::internal)?;
    } else {
        let size = meta.len();
        let large = size.saturating_add(size / 1000 + 65536) >= u64::from(u32::MAX);
        zip.start_file(name, options.large_file(large))
            .map_err(ApiError::internal)?;
        let mut reader = ProgressReader::new(file.take(size), job);
        if io::copy(&mut reader, zip)? != size {
            return Err(ApiError::invalid(
                "A source file changed while it was being archived.",
            ));
        }
    }
    Ok(())
}

pub(in crate::server) fn stream_zip(
    writer: impl Write,
    root: &Dir,
    serve_path: &Path,
    base: &Path,
    paths: Vec<PathBuf>,
    follow_symlinks: bool,
    compression: Compress,
    running: &AtomicBool,
) -> anyhow::Result<()> {
    let mut zip = ZipWriter::new_stream(BufWriter::new(writer));
    for path in paths {
        if !running.load(Ordering::Relaxed) {
            anyhow::bail!("Server shutting down");
        }
        let name = zip_name(path.strip_prefix(base)?).map_err(|e| anyhow::anyhow!(e.message))?;
        let real = fs::canonicalize(&path)?;
        let file = match real.strip_prefix(serve_path) {
            Ok(relative) if !super::is_private_path(relative) => {
                open_source(root, relative, false).map_err(|e| anyhow::anyhow!(e.message))?
            }
            Err(_) if follow_symlinks && !super::is_private_path(&real) => File::open(&real)?,
            _ => anyhow::bail!("The source path changed during archiving"),
        };
        append_zip_entry(&mut zip, &name, file, false, compression.level(), None)
            .map_err(|e| anyhow::anyhow!(e.message))?;
    }
    zip.finish()?.flush()?;
    Ok(())
}

fn write_tar<W: Write>(
    root: &Dir,
    writer: W,
    sources: Vec<SourceEntry>,
    job: &ArchiveJob,
) -> ApiResult<W> {
    let mut archive = tar::Builder::new(writer);
    for source in sources {
        job.check_cancelled()?;
        let file = open_source(root, &source.path, source.directory)?;
        let metadata = file.metadata()?;
        let mut header = tar_header(&mut archive, &metadata)?;
        if source.directory {
            archive.append_data(&mut header, &source.name, io::empty())?;
        } else {
            let mut reader = ProgressReader::new(file.take(metadata.len()), Some(job));
            archive.append_data(&mut header, &source.name, &mut reader)?;
            if reader.inner.limit() != 0 {
                return Err(ApiError::invalid(
                    "A source file changed while it was being archived.",
                ));
            }
        }
    }
    Ok(archive.into_inner()?)
}

fn visit_zip(
    file: File,
    offset: usize,
    job: Option<&ArchiveJob>,
    mut visit: impl FnMut(ArchiveMember, &mut dyn Read) -> ApiResult<bool>,
) -> ApiResult<()> {
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(invalid_archive)?;
    if let Some(job) = job {
        let size = archive
            .decompressed_size()
            .and_then(|size| u64::try_from(size).ok())
            .unwrap_or_default();
        job.total.store(size, Ordering::Relaxed);
    }
    for index in offset..archive.len() {
        let member = if job.is_some() {
            archive.by_index(index)
        } else {
            archive.by_index_raw(index)
        };
        let mut member = member.map_err(invalid_archive)?;
        let kind = if member.is_dir() {
            MemberKind::Directory
        } else if member.is_symlink()
            || member
                .unix_mode()
                .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000))
        {
            MemberKind::Special
        } else {
            MemberKind::File
        };
        let info = ArchiveMember {
            name: PathBuf::from(member.name()),
            size: member.size(),
            kind,
            attributes: MemberAttributes::from_zip(&member),
            sparse: None,
        };
        if !visit(info, &mut ProgressReader::new(&mut member, job))? {
            break;
        }
    }
    Ok(())
}

fn extract_members(
    file: File,
    format: ArchiveFormat,
    job: &ArchiveJob,
    visit: impl FnMut(ArchiveMember, &mut dyn Read) -> ApiResult<bool>,
) -> ApiResult<()> {
    if matches!(format, ArchiveFormat::Zip) {
        return visit_zip(file, 0, Some(job), visit);
    }
    job.total.store(file.metadata()?.len(), Ordering::Relaxed);
    let input = BufReader::new(ProgressReader::new(file, Some(job)));
    match format {
        ArchiveFormat::Tar => visit_tar(input, visit),
        ArchiveFormat::TarGz => visit_tar(MultiGzDecoder::new(input), visit),
        ArchiveFormat::Zip => unreachable!(),
    }
}

fn visit_tar<R: Read>(
    reader: R,
    mut visit: impl FnMut(ArchiveMember, &mut dyn Read) -> ApiResult<bool>,
) -> ApiResult<()> {
    let mut archive = tar::Archive::new(reader);
    let mut globals = tar_members::Globals::default();
    for entry in archive.entries().map_err(invalid_archive)? {
        let mut entry = entry.map_err(invalid_archive)?;
        let Some(info) = tar_members::member(&mut entry, &mut globals, true)? else {
            continue;
        };
        if !visit(info, &mut entry)? {
            return Ok(());
        }
    }
    // Consume the gzip trailer so checksum errors fail the job before publication.
    io::copy(&mut archive.into_inner(), &mut io::sink()).map_err(invalid_archive)?;
    Ok(())
}

fn extract_archive(
    file: File,
    format: ArchiveFormat,
    output: &Dir,
    root: &Path,
    destination: &Path,
    access: &AccessPaths,
    job: &ArchiveJob,
) -> ApiResult<()> {
    let mut directories = std::collections::BTreeMap::new();
    extract_members(file, format, job, |member, reader| {
        job.check_cancelled()?;
        let relative = member_path(&member.name)?;
        // A file may create implicit parents. Check each new directory as
        // well as the leaf, including overrides below a writable destination.
        let mut logical = destination.to_path_buf();
        for part in &relative {
            logical.push(part);
            allowed_path(root, access, &logical, true)?;
        }
        match member.kind {
            MemberKind::Directory => {
                ensure_directories(output, &relative)?;
                directories.insert(relative, member.attributes);
            }
            MemberKind::File if !relative.as_os_str().is_empty() => {
                let parent = relative.parent().expect("a member has a parent");
                let parent = ensure_directories(output, parent)?;
                let name = relative.file_name().expect("a member has a name");
                let mut options = cap_std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                let mut target = parent.open_with(name, &options)?.into_std();
                if let Some(sparse) = member.sparse {
                    sparse.write(reader, &mut target, member.size)?;
                } else {
                    let mut file = BufWriter::new(&mut target);
                    if io::copy(&mut reader.take(member.size.saturating_add(1)), &mut file)?
                        != member.size
                    {
                        return Err(ApiError::invalid(
                            "An archive entry does not match its declared size.",
                        ));
                    }
                    file.flush()?;
                }
                member.attributes.apply_file(&target)?;
            }
            _ => {
                return Err(ApiError::invalid(
                    "The archive contains links, special files or invalid entries.",
                ))
            }
        }
        Ok(true)
    })?;
    // Set children before parents, after all writes have finished. This also
    // preserves timestamps and permits extracting into a read-only directory.
    for (path, attributes) in directories.into_iter().rev() {
        let dir = dir_beneath(output, &path)?;
        attributes.apply_dir(&dir)?;
    }
    Ok(())
}

fn ensure_directories(root: &Dir, relative: &Path) -> io::Result<Dir> {
    let mut parent = root.try_clone()?;
    for name in relative {
        parent = match parent.open_dir_nofollow(name) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match parent.create_dir(name) {
                    Err(err) if err.kind() != io::ErrorKind::AlreadyExists => return Err(err),
                    _ => (),
                }
                parent.open_dir_nofollow(name)?
            }
            result => result?,
        };
    }
    Ok(parent)
}

fn member_path(name: &Path) -> ApiResult<PathBuf> {
    let mut result = PathBuf::new();
    for component in name.components() {
        match component {
            Component::CurDir => (),
            Component::Normal(part) if valid_path_part(&part.to_string_lossy()) => {
                result.push(part)
            }
            _ => return Err(ApiError::invalid("The archive contains an unsafe path.")),
        }
    }
    Ok(result)
}

fn invalid_archive(error: impl std::fmt::Display) -> ApiError {
    ApiError::invalid(format!("Could not read the archive: {error}"))
}

struct ProgressReader<'a, R> {
    inner: R,
    job: Option<&'a ArchiveJob>,
}

impl<'a, R> ProgressReader<'a, R> {
    fn new(inner: R, job: Option<&'a ArchiveJob>) -> Self {
        Self { inner, job }
    }
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(job) = self.job {
            job.check_cancelled()?;
        }
        let length = self.inner.read(buffer)?;
        if let Some(job) = self.job {
            job.done.fetch_add(length as u64, Ordering::Relaxed);
        }
        Ok(length)
    }
}
