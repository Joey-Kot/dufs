mod archives;
mod permissions;
mod publication;
pub(super) use archives::stream_zip;
mod storage;
mod uploads;

use super::{body_full, set_webdav_headers, AccessPaths, Args, Request, Response, Server};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::{ambient_authority, fs::Dir};
use headers::HeaderValue;
use http_body_util::BodyExt;
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::{Builder, NamedTempFile};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub(super) const API_PREFIX: &str = "__dufs__/workspace/";
const PRIVATE_PREFIX: &str = ".dufs-stage-";
const DEFAULT_NAME: &str = "Dufs Files";
const APP_NAME_FILE: &str = "app-name";
const RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_UPLOAD_SESSIONS: usize = 64;
const MAX_PENDING_CANCELLATIONS: usize = 4096;
const MAX_JSON_BYTES: usize = 1024 * 1024;

pub(super) struct Workspace {
    state_dir: PathBuf,
    root: Option<Arc<Dir>>,
    storage: storage::Storage,
    archive_space: Arc<storage::ArchiveSpace>,
    previews: archives::preview::TarPreviews,
    app_name: Mutex<String>,
    creation_locks: [tokio::sync::Mutex<()>; 32],
    cancelled_creates: Mutex<HashMap<TaskIdentity, Instant>>,
    archives: Mutex<HashMap<Uuid, Arc<archives::ArchiveJob>>>,
    archive_slots: Arc<Semaphore>,
    upload_slots: Arc<Semaphore>,
    uploads: Mutex<HashMap<Uuid, Arc<uploads::UploadSession>>>,
}

#[derive(Debug, Serialize)]
pub(super) struct WorkspaceInfo {
    name: String,
    allow_rename: bool,
    idempotent_create: bool,
    cancel_before_create: bool,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum TaskKind {
    Upload,
    Archive,
}

#[derive(Eq, Hash, PartialEq)]
struct TaskIdentity {
    kind: TaskKind,
    owner: Option<String>,
    id: Uuid,
}

struct CreateKey {
    id: Uuid,
    fingerprint: Option<[u8; 32]>,
}

impl CreateKey {
    fn parse_id(header: &HeaderValue) -> ApiResult<Uuid> {
        header
            .to_str()
            .ok()
            .and_then(|value| Uuid::parse_str(value).ok())
            .filter(|value| {
                value.get_version_num() == 4 && value.get_variant() == uuid::Variant::RFC4122
            })
            .ok_or_else(|| ApiError::invalid("Use a random UUID v4 as the Idempotency-Key."))
    }

    fn read(headers: &headers::HeaderMap, input: &impl Serialize) -> ApiResult<Self> {
        let Some(header) = headers.get("idempotency-key") else {
            return Ok(Self {
                id: Uuid::new_v4(),
                fingerprint: None,
            });
        };
        let id = Self::parse_id(header)?;
        let body = serde_json::to_vec(input).map_err(ApiError::internal)?;
        Ok(Self {
            id,
            fingerprint: Some(Sha256::digest(body).into()),
        })
    }

    fn check(&self, same_owner: bool, fingerprint: Option<[u8; 32]>) -> ApiResult<()> {
        if same_owner && self.fingerprint.is_some() && self.fingerprint == fingerprint {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::CONFLICT,
                "This request key is already in use.",
            ))
        }
    }

    async fn begin<'a>(
        &self,
        workspace: &'a Workspace,
        kind: TaskKind,
        owner: &Option<String>,
    ) -> ApiResult<Option<tokio::sync::MutexGuard<'a, ()>>> {
        if self.fingerprint.is_none() {
            return Ok(None);
        }
        let guard = workspace.creation_lock(self.id).lock().await;
        if workspace
            .cancelled_creates
            .lock()
            .expect("cancellations poisoned")
            .contains_key(&TaskIdentity {
                kind,
                owner: owner.clone(),
                id: self.id,
            })
        {
            return Err(ApiError::not_found());
        }
        Ok(Some(guard))
    }
}

#[derive(Deserialize)]
struct Settings {
    name: String,
}

impl Workspace {
    pub(super) fn new(args: &Args) -> io::Result<Self> {
        let mut identity = Sha256::new();
        identity.update(args.serve_path.as_os_str().as_encoded_bytes());
        identity.update(format!(
            "\0{}\0{}\0{:?}",
            args.path_prefix, args.port, args.addrs
        ));
        let identity = hex::encode(identity.finalize());
        let parent = args
            .state_dir
            .clone()
            .or_else(|| {
                dirs::state_dir()
                    .or_else(dirs::data_local_dir)
                    .map(|path| path.join("dufs"))
            })
            .unwrap_or_else(|| {
                if args.path_is_file {
                    args.serve_path
                        .parent()
                        .unwrap_or(&args.serve_path)
                        .to_path_buf()
                } else {
                    args.serve_path.clone()
                }
            });
        let state_name = format!("{PRIVATE_PREFIX}state-{identity}");
        let state_dir = parent.join(&state_name);
        let storage = storage::Storage::new(
            state_dir.clone(),
            args.state_dir
                .is_none()
                .then(|| std::env::temp_dir().join(state_name)),
        );
        let root = if !args.path_is_file
            && (args.allow_archive || args.allow_upload || storage.has_runs())
        {
            Some(Arc::new(Dir::open_ambient_dir(
                &args.serve_path,
                ambient_authority(),
            )?))
        } else {
            None
        };
        if let Some(root) = &root {
            storage.recover(root);
        }
        let app_name = fs::read_to_string(state_dir.join(APP_NAME_FILE))
            .ok()
            .and_then(|name| valid_app_name(&name).map(str::to_owned))
            .unwrap_or_else(|| DEFAULT_NAME.to_owned());
        Ok(Self {
            state_dir,
            root,
            storage,
            archive_space: Arc::new(storage::ArchiveSpace::new(args.archive_cache_size)),
            app_name: Mutex::new(app_name),
            creation_locks: Default::default(),
            cancelled_creates: Default::default(),
            previews: Default::default(),
            archives: Mutex::default(),
            archive_slots: Arc::new(Semaphore::new(2)),
            upload_slots: Arc::new(Semaphore::new(MAX_UPLOAD_SESSIONS)),
            uploads: Mutex::default(),
        })
    }

    pub(super) fn archive_root(&self) -> io::Result<&Arc<Dir>> {
        self.root
            .as_ref()
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    fn creation_lock(&self, id: Uuid) -> &tokio::sync::Mutex<()> {
        &self.creation_locks[usize::from(id.as_bytes()[0]) % self.creation_locks.len()]
    }

    fn state_dir(&self) -> ApiResult<&Path> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&self.state_dir)?;
        Ok(&self.state_dir)
    }

    fn name(&self) -> String {
        self.app_name
            .lock()
            .expect("workspace name poisoned")
            .clone()
    }

    fn save_name(&self, name: String) -> ApiResult<()> {
        let mut current = self.app_name.lock().expect("workspace name poisoned");
        let directory = self.state_dir()?;
        let mut staged = staged_file(directory)?;
        staged.write_all(name.as_bytes())?;
        staged.as_file().sync_all()?;
        staged
            .persist(directory.join(APP_NAME_FILE))
            .map_err(|error| error.error)?;
        *current = name;
        Ok(())
    }
}

impl Server {
    fn check_stage_parent(&self, stage: &storage::StageDir, target: &Path) -> ApiResult<()> {
        let relative = target.parent().ok_or_else(ApiError::not_found)?;
        let root = self.workspace.archive_root()?;
        let current = dir_beneath(root, relative).and_then(|dir| dir.dir_metadata());
        let original = stage.parent().dir_metadata()?;
        if current.is_ok_and(|meta| same_file(&meta, &original)) {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::CONFLICT,
                "The destination folder moved or was replaced.",
            ))
        }
    }

    pub fn start_workspace_cleanup(self: &Arc<Self>) {
        let server = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let Some(server) = server.upgrade() else {
                    break;
                };
                server.workspace.previews.expire();
                server
                    .workspace
                    .cancelled_creates
                    .lock()
                    .expect("cancellations poisoned")
                    .retain(|_, time| time.elapsed() < RETENTION);
                server
                    .workspace
                    .archives
                    .lock()
                    .expect("archive jobs poisoned")
                    .retain(|_, job| !job.expired());
                server
                    .workspace
                    .uploads
                    .lock()
                    .expect("upload sessions poisoned")
                    .retain(|_, session| !session.expired());
            }
        });
    }

    pub(super) fn workspace_info(&self, user: Option<&str>) -> WorkspaceInfo {
        WorkspaceInfo {
            name: self.workspace.name(),
            allow_rename: self.args.allow_upload && self.args.auth.can_write_root(user),
            idempotent_create: true,
            cancel_before_create: true,
        }
    }

    pub(super) async fn send_workspace_manifest(
        &self,
        template: &Path,
        res: &mut Response,
    ) -> anyhow::Result<()> {
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(template).await?)?;
        let object = manifest
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("Invalid PWA manifest"))?;
        let name = serde_json::Value::String(self.workspace.name());
        object.insert("name".to_owned(), name.clone());
        object.insert("short_name".to_owned(), name);
        object.insert(
            "id".to_owned(),
            serde_json::Value::String(self.args.uri_prefix.clone()),
        );
        res.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/manifest+json"),
        );
        res.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        *res.body_mut() = body_full(serde_json::to_vec(&manifest)?);
        Ok(())
    }

    pub(super) async fn handle_workspace(
        self: &Arc<Self>,
        route: &str,
        req: Request,
    ) -> anyhow::Result<Response> {
        let mut res = Response::default();
        if *req.method() == Method::OPTIONS {
            set_webdav_headers(&mut res);
            return Ok(res);
        }
        let (user, access) = self.args.auth.guard_as(
            &self.args.serve_path,
            "",
            (req.method(), &Method::GET),
            req.headers().get(AUTHORIZATION),
            None,
            false,
        );
        let access = match (user.as_deref(), access) {
            (None, None) => {
                self.auth_reject(&mut res)?;
                return Ok(res);
            }
            (_, None) => return Ok(ApiError::forbidden().response()),
            (_, Some(access)) => access,
        };
        if !matches!(*req.method(), Method::GET | Method::HEAD)
            && req
                .headers()
                .get("sec-fetch-site")
                .is_some_and(|value| value == "cross-site")
        {
            return Ok(ApiError::forbidden().response());
        }
        let route: Vec<_> = route.split('/').collect();
        let result = match (req.method().as_str(), route.as_slice()) {
            ("GET", ["settings"]) => json(StatusCode::OK, self.workspace_info(user.as_deref())),
            ("PUT", ["settings"]) => self.save_workspace_settings(req, user.as_deref()).await,
            ("GET", ["archive-contents"]) => self.archive_contents(req, &access).await,
            ("POST", ["archives"]) => self.start_archive(req, access, user).await,
            ("GET", ["archives", id]) => self.archive_status(id, user.as_deref()),
            ("DELETE", [kind @ ("archives" | "uploads"), id]) => {
                let kind = if *kind == "archives" {
                    TaskKind::Archive
                } else {
                    TaskKind::Upload
                };
                self.cancel_task(kind, id, req, &access, user).await
            }
            ("GET" | "HEAD", ["archives", id, "download"]) => {
                self.send_archive(id, req, user.as_deref()).await
            }
            ("POST", ["uploads"]) => self.start_upload(req, &access, user).await,
            ("GET" | "PATCH", ["uploads", id]) => {
                self.upload_request(id, req, &access, user.as_deref()).await
            }
            ("POST", ["uploads", id, "complete"]) => {
                self.complete_upload(id, req, &access, user.as_deref())
                    .await
            }
            _ => Err(ApiError::not_found()),
        };
        Ok(result.unwrap_or_else(ApiError::response))
    }

    async fn cancel_task(
        &self,
        kind: TaskKind,
        id: &str,
        req: Request,
        access: &AccessPaths,
        owner: Option<String>,
    ) -> ApiResult<Response> {
        let pending = if let Some(header) = req.headers().get("idempotency-key") {
            let key = CreateKey::parse_id(header)?;
            if Uuid::parse_str(id).ok() != Some(key) {
                return Err(ApiError::invalid("The request key must match the task ID."));
            }
            Some((key, self.workspace.creation_lock(key).lock().await))
        } else {
            None
        };
        let result = match kind {
            TaskKind::Archive if !self.args.allow_archive => Err(ApiError::forbidden()),
            TaskKind::Archive => self.cancel_archive(id, owner.as_deref()),
            TaskKind::Upload => self.upload_request(id, req, access, owner.as_deref()).await,
        };
        if let (Some((key, _guard)), Err(error)) = (pending, &result) {
            if error.status == StatusCode::NOT_FOUND {
                // The original POST may still be in flight in another connection or tab.
                let mut receipts = self
                    .workspace
                    .cancelled_creates
                    .lock()
                    .expect("cancellations poisoned");
                let entry = TaskIdentity {
                    kind,
                    owner,
                    id: key,
                };
                if !receipts.contains_key(&entry) && receipts.len() >= MAX_PENDING_CANCELLATIONS {
                    return Err(ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Too many pending cancellation receipts. Retry later.",
                    ));
                }
                receipts.insert(entry, Instant::now());
                return Ok(no_content());
            }
        }
        result
    }

    async fn save_workspace_settings(
        self: &Arc<Self>,
        req: Request,
        user: Option<&str>,
    ) -> ApiResult<Response> {
        if !self.workspace_info(user).allow_rename {
            return Err(ApiError::forbidden());
        }
        let settings: Settings = read_json(req).await?;
        let name = valid_app_name(&settings.name)
            .ok_or_else(|| ApiError::invalid("Use between 1 and 80 characters for the app name."))?
            .to_owned();
        let server = self.clone();
        tokio::task::spawn_blocking(move || server.workspace.save_name(name)).await??;
        json(StatusCode::OK, self.workspace_info(user))
    }
}

fn valid_app_name(name: &str) -> Option<&str> {
    let name = name.trim();
    (!name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control))
        .then_some(name)
}

async fn read_json<T: DeserializeOwned>(req: Request) -> ApiResult<T> {
    if !req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next() == Some("application/json"))
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Send an application/json body.",
        ));
    }
    let mut body = req.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ApiError::invalid("The request body was interrupted."))?;
        if let Ok(chunk) = frame.into_data() {
            if chunk.len() > MAX_JSON_BYTES - bytes.len() {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "The request body is too large.",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| ApiError::invalid(format!("Invalid request: {error}")))
}

fn json(status: StatusCode, data: impl Serialize) -> ApiResult<Response> {
    let mut res = Response::new(body_full(
        serde_json::to_vec(&data).map_err(ApiError::internal)?,
    ));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

fn no_content() -> Response {
    let mut res = Response::default();
    *res.status_mut() = StatusCode::NO_CONTENT;
    res
}

type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "Forbidden")
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "Not found")
    }

    fn exists() -> Self {
        Self::new(
            StatusCode::PRECONDITION_FAILED,
            "The destination already exists.",
        )
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        error!("Dufs workspace: {error}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The server could not complete the operation.",
        )
    }

    fn response(self) -> Response {
        let mut res = Response::new(body_full(self.message));
        *res.status_mut() = self.status;
        res.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        res.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        res
    }
}

impl From<io::Error> for ApiError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::not_found(),
            io::ErrorKind::PermissionDenied => Self::forbidden(),
            io::ErrorKind::AlreadyExists => Self::exists(),
            io::ErrorKind::StorageFull => Self::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "The server is out of disk space.",
            ),
            _ => Self::internal(error),
        }
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(error: tokio::task::JoinError) -> Self {
        Self::internal(error)
    }
}

pub(super) fn is_private_name(name: &str) -> bool {
    name.get(..PRIVATE_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PRIVATE_PREFIX))
}

pub(super) fn is_private_path(path: &Path) -> bool {
    path.components()
        .any(|part| is_private_name(&part.as_os_str().to_string_lossy()))
}

fn dir_beneath(root: &Dir, relative: &Path) -> io::Result<Dir> {
    let mut dir = root.try_clone()?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        dir = dir.open_dir_nofollow(name)?;
    }
    Ok(dir)
}

fn open_source(root: &Dir, relative: &Path, directory: bool) -> ApiResult<fs::File> {
    if directory {
        return Ok(dir_beneath(root, relative)?.into_std_file());
    }
    let parent = dir_beneath(root, relative.parent().ok_or_else(ApiError::not_found)?)?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        // A file replaced by a FIFO must not block an archive worker on open.
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = parent
        .open_with(
            relative.file_name().ok_or_else(ApiError::not_found)?,
            &options,
        )?
        .into_std();
    if !file.metadata()?.is_file() {
        return Err(ApiError::invalid("Choose a regular file."));
    }
    Ok(file)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::symlink;

    #[test]
    fn archive_sources_open_relative_to_the_pinned_share() {
        let tmp = tempfile::tempdir().unwrap();
        let share = tmp.path().join("share");
        fs::create_dir_all(share.join("docs")).unwrap();
        fs::write(share.join("docs/note"), b"original").unwrap();
        symlink("docs", share.join("alias")).unwrap();
        symlink("note", share.join("docs/link")).unwrap();
        let root = Dir::open_ambient_dir(&share, ambient_authority()).unwrap();
        assert!(open_source(&root, Path::new("alias/note"), false).is_err());
        assert!(open_source(&root, Path::new("docs/link"), false).is_err());
        assert!(open_source(&root, Path::new("alias"), true).is_err());

        fs::rename(&share, tmp.path().join("moved")).unwrap();
        fs::create_dir_all(share.join("docs")).unwrap();
        fs::write(share.join("docs/note"), b"replacement").unwrap();
        let mut contents = Vec::new();
        open_source(&root, Path::new("docs/note"), false)
            .unwrap()
            .read_to_end(&mut contents)
            .unwrap();
        assert_eq!(contents, b"original");
    }
}

fn staged_file(parent: &Path) -> io::Result<NamedTempFile> {
    Builder::new().prefix(PRIVATE_PREFIX).tempfile_in(parent)
}

fn same_file(a: &cap_std::fs::Metadata, b: &cap_std::fs::Metadata) -> bool {
    use cap_fs_ext::MetadataExt;
    a.ino() != 0 && a.dev() == b.dev() && a.ino() == b.ino()
}

struct StagedFile {
    file: fs::File,
    directory: storage::StageDir,
}

impl StagedFile {
    fn new(directory: storage::StageDir) -> io::Result<Self> {
        let file = Self::create_file(&directory.directory, "contents")?;
        Ok(Self { file, directory })
    }

    fn create_file(dir: &Dir, name: &str) -> io::Result<fs::File> {
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(true)
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        Ok(dir.open_with(name, &opts)?.into_std())
    }

    fn check_overwrite(&self, name: &std::ffi::OsStr) -> ApiResult<()> {
        let Some(original) = permissions::open_original(self.directory.parent(), name)? else {
            return Ok(());
        };
        let probe = Self::create_file(&self.directory.directory, "permissions")?;
        let result = permissions::preserve(&original, &probe);
        drop(probe);
        self.directory.directory.remove_file("permissions")?;
        result.map_err(|error| if error.kind() == io::ErrorKind::PermissionDenied {
            ApiError::new(StatusCode::FORBIDDEN, "Dufs cannot atomically replace this file while preserving its owner and permissions.")
        } else { error.into() })
    }

    fn publish(&self, name: &std::ffi::OsStr, overwrite: bool) -> ApiResult<()> {
        let parent = self.directory.parent();
        if overwrite {
            if let Some(original) = permissions::open_original(parent, name)? {
                permissions::preserve(&original, &self.file)?;
                // Windows can refuse to replace the destination while it is open.
                drop(original);
                self.directory.directory.rename("contents", parent, name)?;
                return Ok(());
            }
        }
        publication::rename_new(&self.directory.directory, parent, name, false)?;
        Ok(())
    }
}

fn relative_path(value: &str) -> ApiResult<PathBuf> {
    let value = value.trim_matches('/');
    let mut path = PathBuf::new();
    if !value.is_empty() {
        for part in value.split('/') {
            if !valid_path_part(part) {
                return Err(ApiError::invalid("Invalid path."));
            }
            path.push(part);
        }
    }
    Ok(path)
}

fn valid_path_part(part: &str) -> bool {
    if matches!(part, "" | "." | "..") || part.contains('\0') || is_private_name(part) {
        return false;
    }
    if cfg!(windows)
        && (part.contains(['\\', ':', '*', '?', '"', '<', '>', '|']) || part.ends_with(['.', ' ']))
    {
        return false;
    }
    let mut components = Path::new(part).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

fn allowed_path(
    root: &Path,
    access: &AccessPaths,
    path: &Path,
    write: bool,
) -> ApiResult<AccessPaths> {
    let path = access.find_fs(root, path).ok_or_else(ApiError::forbidden)?;
    if write && !path.perm().readwrite() {
        Err(ApiError::forbidden())
    } else {
        Ok(path)
    }
}

impl Server {
    fn workspace_destination(
        &self,
        relative: &Path,
        headers: &headers::HeaderMap,
        overwrite: bool,
    ) -> ApiResult<Dir> {
        let name = relative
            .file_name()
            .ok_or_else(|| ApiError::invalid("Choose a destination name."))?;
        let parent = dir_beneath(
            self.workspace.archive_root()?,
            relative.parent().expect("a child has a parent"),
        )?;
        let path = self.args.serve_path.join(relative);
        if self.is_locked(&path, headers) {
            return Err(ApiError::new(
                StatusCode::LOCKED,
                "The destination is locked.",
            ));
        }
        match parent.symlink_metadata(name) {
            Ok(meta) if overwrite && meta.is_file() => Ok(parent),
            Ok(_) => Err(ApiError::exists()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(parent),
            Err(error) => Err(error.into()),
        }
    }
}
