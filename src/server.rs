#![allow(clippy::too_many_arguments)]

mod workspace;

use crate::auth::{www_authenticate, AccessPaths, AccessPerm};
use crate::http_utils::{body_full, IncomingStream};
use crate::noscript::{detect_noscript, generate_noscript_html};
use crate::utils::{decode_uri, encode_uri, get_file_name, glob, parse_range, try_get_file_name};
use crate::Args;

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use chrono::{LocalResult, TimeZone, Utc};
use futures_util::{pin_mut, TryStreamExt};
use headers::{
    AcceptRanges, AccessControlAllowCredentials, AccessControlAllowOrigin, CacheControl,
    ContentLength, ContentType, ETag, HeaderMap, HeaderMapExt, IfMatch, IfModifiedSince,
    IfNoneMatch, IfRange, IfUnmodifiedSince, LastModified, Range,
};
use http_body_util::{combinators::BoxBody, BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::{
    body::Incoming,
    header::{
        HeaderValue, AUTHORIZATION, CONNECTION, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, RANGE,
    },
    Method, StatusCode, Uri,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::Metadata;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{self, AtomicBool};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::{fs, io};

use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;
use walkdir::{DirEntry, WalkDir};
use xml::escape::escape_str_pcdata;
use xml::reader::{EventReader, XmlEvent};

pub type Request = hyper::Request<Incoming>;
pub type Response = hyper::Response<BoxBody<Bytes, anyhow::Error>>;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const INDEX_CSS: &str = include_str!("../assets/index.css");
const INDEX_JS: &str = include_str!("../assets/index.js");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");
const INDEX_NAME: &str = "index.html";
const BUF_SIZE: usize = 65536;
const EDITABLE_TEXT_MAX_SIZE: u64 = 4194304; // 4M
const RESUMABLE_UPLOAD_MIN_SIZE: u64 = 20971520; // 20M
const MAX_PROPPATCH_BODY_SIZE: usize = 65536; // 64K
const HEALTH_CHECK_PATH: &str = "__dufs__/health";
pub const MAX_SUBPATHS_COUNT: u64 = 1000;

pub struct Server {
    args: Args,
    assets_prefix: String,
    html: Cow<'static, str>,
    single_file_req_paths: Vec<String>,
    running: Arc<AtomicBool>,
    webdav: Mutex<WebDavState>,
    workspace: workspace::Workspace,
}

#[derive(Default)]
struct WebDavState {
    locks: HashMap<PathBuf, WebDavLock>,
    properties: HashMap<PathBuf, HashMap<WebDavPropertyName, String>>,
}

#[derive(Clone)]
struct WebDavLock {
    token: String,
    expires_at: Instant,
    recursive: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct WebDavPropertyName {
    namespace: String,
    local_name: String,
}

struct WebDavPropertyPatch {
    name: WebDavPropertyName,
    value: Option<String>,
}

impl Server {
    pub fn init(args: Args, running: Arc<AtomicBool>) -> Result<Self> {
        let assets_prefix = format!("__dufs_v{}__/", env!("CARGO_PKG_VERSION"));
        let single_file_req_paths = if args.path_is_file {
            vec![
                args.uri_prefix.to_string(),
                args.uri_prefix[0..args.uri_prefix.len() - 1].to_string(),
                encode_uri(&format!(
                    "{}{}",
                    args.uri_prefix,
                    get_file_name(&args.serve_path)
                )),
            ]
        } else {
            vec![]
        };
        let html = match args.assets.as_ref() {
            Some(path) => Cow::Owned(std::fs::read_to_string(path.join("index.html"))?),
            None => Cow::Borrowed(INDEX_HTML),
        };
        let workspace = workspace::Workspace::new(&args)?;
        Ok(Self {
            args,
            running,
            single_file_req_paths,
            assets_prefix,
            html,
            webdav: Mutex::new(WebDavState::default()),
            workspace,
        })
    }

    pub async fn call(
        self: Arc<Self>,
        req: Request,
        addr: Option<SocketAddr>,
    ) -> Result<Response, hyper::Error> {
        let uri = req.uri().clone();
        let assets_prefix = &self.assets_prefix;
        let enable_cors = self.args.enable_cors;
        let mut http_log_data = self.args.http_logger.data(&req);
        if let Some(addr) = addr {
            http_log_data.insert("remote_addr".to_string(), addr.ip().to_string());
        }

        let mut res = match self.clone().handle(req).await {
            Ok(res) => {
                http_log_data.insert("status".to_string(), res.status().as_u16().to_string());
                if !uri.path().starts_with(assets_prefix) {
                    self.args.http_logger.log(&http_log_data, None);
                }
                res
            }
            Err(err) => {
                let mut res = Response::default();
                let status = StatusCode::INTERNAL_SERVER_ERROR;
                *res.status_mut() = status;
                http_log_data.insert("status".to_string(), status.as_u16().to_string());
                self.args
                    .http_logger
                    .log(&http_log_data, Some(err.to_string()));
                res
            }
        };

        if enable_cors {
            add_cors(&mut res);
        }
        Ok(res)
    }

    pub async fn handle(self: Arc<Self>, req: Request) -> Result<Response> {
        let mut res = Response::default();

        let req_path = req.uri().path();
        let headers = req.headers();
        let method = req.method().clone();

        let relative_path = match self.resolve_path(req_path) {
            Some(v) => v,
            None => {
                status_bad_request(&mut res, "Invalid Path");
                return Ok(res);
            }
        };

        if !self.args.path_is_file && relative_path.starts_with(workspace::API_PREFIX) {
            return self
                .handle_workspace(&relative_path[workspace::API_PREFIX.len()..], req)
                .await;
        }

        if method == Method::GET
            && self
                .handle_internal(&relative_path, headers, &mut res)
                .await?
        {
            return Ok(res);
        }

        let user_agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_lowercase())
            .unwrap_or_default();

        let is_microsoft_webdav = user_agent.starts_with("microsoft-webdav-miniredir/");

        if is_microsoft_webdav {
            // microsoft webdav requires this.
            res.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
        }

        let authorization = headers.get(AUTHORIZATION);

        let query = req.uri().query().unwrap_or_default();
        let mut query_params: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        let guard = self.args.auth.guard(
            &self.args.serve_path,
            &relative_path,
            &method,
            authorization,
            query_params.get("token"),
            is_microsoft_webdav,
        );

        let (user, access_paths) = match guard {
            (None, None) => {
                self.auth_reject(&mut res)?;
                return Ok(res);
            }
            (Some(_), None) => {
                status_forbid(&mut res);
                return Ok(res);
            }
            (x, Some(y)) => (x, y),
        };

        if detect_noscript(&user_agent) {
            query_params.insert("noscript".to_string(), String::new());
        }

        if method.as_str() == "CHECKAUTH" {
            match user.clone() {
                Some(user) => {
                    *res.body_mut() = body_full(user);
                }
                None => {
                    if has_query_flag(&query_params, "login") || !access_paths.perm().readwrite() {
                        self.auth_reject(&mut res)?
                    } else {
                        *res.body_mut() = body_full("");
                    }
                }
            }
            return Ok(res);
        } else if method.as_str() == "LOGOUT" {
            self.auth_reject(&mut res)?;
            return Ok(res);
        }

        if has_query_flag(&query_params, "tokengen") {
            self.handle_tokengen(&relative_path, user, &mut res).await?;
            return Ok(res);
        }

        let head_only = method == Method::HEAD;
        let download = has_query_flag(&query_params, "download");

        if self.args.path_is_file {
            if self
                .single_file_req_paths
                .iter()
                .any(|v| v.as_str() == req_path)
            {
                if download && (method == Method::GET || head_only) {
                    let name = try_get_file_name(&self.args.serve_path)?;
                    self.send_file(
                        &self.args.serve_path,
                        headers,
                        head_only,
                        Some(name),
                        &mut res,
                    )
                    .await?;
                } else {
                    self.handle_send_file(&self.args.serve_path, headers, head_only, &mut res)
                        .await?;
                }
            } else {
                self.handle_not_found(&query_params, headers, head_only, &mut res)
                    .await?;
            }
            return Ok(res);
        }
        let path = match self.join_path(&relative_path) {
            Some(v) => v,
            None => {
                status_forbid(&mut res);
                return Ok(res);
            }
        };

        let path = path.as_path();

        let (is_miss, is_dir, is_file, size) = match fs::metadata(path).await.ok() {
            Some(meta) => (false, meta.is_dir(), meta.is_file(), meta.len()),
            None => (true, false, false, 0),
        };

        let allow_upload = self.args.allow_upload;
        let allow_delete = self.args.allow_delete;
        let allow_search = self.args.allow_search;
        let allow_archive = self.args.allow_archive;
        let render_index = self.args.render_index;
        let render_spa = self.args.render_spa;
        let render_try_index = self.args.render_try_index;

        if self.guard_root_contained(path).await {
            self.handle_not_found(&query_params, headers, head_only, &mut res)
                .await?;
            return Ok(res);
        }

        match method {
            Method::GET | Method::HEAD => {
                if is_dir {
                    if render_try_index {
                        if allow_archive && has_query_flag(&query_params, "zip") {
                            if !allow_archive {
                                self.handle_not_found(&query_params, headers, head_only, &mut res)
                                    .await?;
                                return Ok(res);
                            }
                            self.handle_zip_dir(path, head_only, access_paths, &mut res)
                                .await?;
                        } else if allow_search && query_params.contains_key("q") {
                            self.handle_search_dir(
                                path,
                                &query_params,
                                head_only,
                                user,
                                access_paths,
                                &mut res,
                            )
                            .await?;
                        } else {
                            self.handle_render_index(
                                path,
                                &query_params,
                                headers,
                                head_only,
                                user,
                                access_paths,
                                &mut res,
                            )
                            .await?;
                        }
                    } else if render_index || render_spa {
                        self.handle_render_index(
                            path,
                            &query_params,
                            headers,
                            head_only,
                            user,
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    } else if has_query_flag(&query_params, "zip") {
                        if !allow_archive {
                            status_not_found(&mut res);
                            return Ok(res);
                        }
                        self.handle_zip_dir(path, head_only, access_paths, &mut res)
                            .await?;
                    } else if allow_search && query_params.contains_key("q") {
                        self.handle_search_dir(
                            path,
                            &query_params,
                            head_only,
                            user,
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    } else {
                        self.handle_ls_dir(
                            path,
                            true,
                            &query_params,
                            head_only,
                            user,
                            access_paths,
                            &mut res,
                        )
                        .await?;
                    }
                } else if is_file {
                    if has_query_flag(&query_params, "json") {
                        self.handle_file_json(path, head_only, &mut res).await?;
                    } else if has_query_flag(&query_params, "edit") {
                        self.handle_edit_file(path, DataKind::Edit, head_only, user, &mut res)
                            .await?;
                    } else if has_query_flag(&query_params, "view") {
                        self.handle_edit_file(path, DataKind::View, head_only, user, &mut res)
                            .await?;
                    } else if has_query_flag(&query_params, "hash") {
                        if self.args.allow_hash {
                            self.handle_hash_file(path, head_only, &mut res).await?;
                        } else {
                            status_forbid(&mut res);
                        }
                    } else if download {
                        let name = try_get_file_name(path)?;
                        self.send_file(path, headers, head_only, Some(name), &mut res)
                            .await?;
                    } else {
                        self.handle_send_file(path, headers, head_only, &mut res)
                            .await?;
                    }
                } else if render_spa {
                    self.handle_render_spa(path, &query_params, headers, head_only, &mut res)
                        .await?;
                } else if allow_upload && req_path.ends_with('/') {
                    self.handle_ls_dir(
                        path,
                        false,
                        &query_params,
                        head_only,
                        user,
                        access_paths,
                        &mut res,
                    )
                    .await?;
                } else {
                    self.handle_not_found(&query_params, headers, head_only, &mut res)
                        .await?;
                }
            }
            Method::OPTIONS => {
                set_webdav_headers(&mut res);
            }
            Method::PUT => {
                if is_dir || !allow_upload || (!allow_delete && size > 0) {
                    status_forbid(&mut res);
                } else if self.is_locked(path, headers) {
                    status_locked(&mut res);
                } else {
                    self.handle_upload(path, None, size, req, &mut res).await?;
                }
            }
            Method::PATCH => {
                if is_miss {
                    status_not_found(&mut res);
                } else if !allow_upload {
                    status_forbid(&mut res);
                } else if self.is_locked(path, headers) {
                    status_locked(&mut res);
                } else {
                    let offset = match parse_upload_offset(headers, size) {
                        Ok(v) => v,
                        Err(err) => {
                            status_bad_request(&mut res, &err.to_string());
                            return Ok(res);
                        }
                    };
                    match offset {
                        Some(offset) => {
                            if offset < size && !allow_delete {
                                status_forbid(&mut res);
                                return Ok(res);
                            }
                            self.handle_upload(path, Some(offset), size, req, &mut res)
                                .await?;
                        }
                        None => {
                            *res.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                        }
                    }
                }
            }
            Method::DELETE => {
                if !allow_delete {
                    status_forbid(&mut res);
                } else if !is_miss {
                    if self.is_locked(path, headers) {
                        status_locked(&mut res);
                    } else {
                        self.handle_delete(path, is_dir, &mut res).await?
                    }
                } else {
                    status_not_found(&mut res);
                }
            }
            method => match method.as_str() {
                "PROPFIND" => {
                    if is_dir {
                        let access_paths =
                            if access_paths.perm().indexonly() && authorization.is_none() {
                                // see https://github.com/sigoden/dufs/issues/229
                                AccessPaths::new(AccessPerm::ReadOnly)
                            } else {
                                access_paths
                            };
                        self.handle_propfind_dir(path, headers, access_paths, &mut res)
                            .await?;
                    } else if is_file {
                        self.handle_propfind_file(path, &mut res).await?;
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "PROPPATCH" => {
                    if !allow_upload {
                        status_forbid(&mut res);
                    } else if is_file || is_dir {
                        if self.is_locked(path, headers) {
                            status_locked(&mut res);
                        } else {
                            let prop_path = req_path.to_string();
                            self.handle_proppatch(path, &prop_path, req, &mut res)
                                .await?;
                        }
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "MKCOL" => {
                    if !allow_upload {
                        status_forbid(&mut res);
                    } else if !is_miss {
                        *res.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                        *res.body_mut() = body_full("Already exists");
                    } else if self.is_locked(path, headers) {
                        status_locked(&mut res);
                    } else {
                        self.handle_mkcol(path, &mut res).await?;
                    }
                }
                "COPY" => {
                    if !allow_upload {
                        status_forbid(&mut res);
                    } else if is_miss {
                        status_not_found(&mut res);
                    } else {
                        self.handle_copy(path, &req, &mut res).await?
                    }
                }
                "MOVE" => {
                    if !allow_upload || !allow_delete {
                        status_forbid(&mut res);
                    } else if is_miss {
                        status_not_found(&mut res);
                    } else {
                        self.handle_move(path, &req, &mut res).await?
                    }
                }
                "LOCK" => {
                    if !allow_upload {
                        status_forbid(&mut res);
                    } else if is_file || is_dir {
                        self.handle_lock(path, req_path, headers, &mut res).await?;
                    } else {
                        status_not_found(&mut res);
                    }
                }
                "UNLOCK" => {
                    if !allow_upload {
                        status_forbid(&mut res);
                    } else if is_miss {
                        status_not_found(&mut res);
                    } else {
                        self.handle_unlock(path, headers, &mut res);
                    }
                }
                _ => {
                    *res.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
                }
            },
        }
        Ok(res)
    }

    async fn handle_upload(
        &self,
        path: &Path,
        upload_offset: Option<u64>,
        size: u64,
        req: Request,
        res: &mut Response,
    ) -> Result<()> {
        ensure_path_parent(path).await?;
        let (mut file, status) = match upload_offset {
            None => (fs::File::create(path).await?, StatusCode::CREATED),
            Some(offset) if offset == size => (
                fs::OpenOptions::new().append(true).open(path).await?,
                StatusCode::NO_CONTENT,
            ),
            Some(offset) => {
                let mut file = fs::OpenOptions::new().write(true).open(path).await?;
                file.seek(SeekFrom::Start(offset)).await?;
                (file, StatusCode::NO_CONTENT)
            }
        };
        let stream = IncomingStream::new(req.into_body());

        let body_with_io_error = stream.map_err(io::Error::other);
        let body_reader = StreamReader::new(body_with_io_error);

        pin_mut!(body_reader);

        let ret = io::copy(&mut body_reader, &mut file).await;
        let size = fs::metadata(path)
            .await
            .map(|v| v.len())
            .unwrap_or_default();
        if ret.is_err() {
            if upload_offset.is_none() && size < RESUMABLE_UPLOAD_MIN_SIZE {
                let _ = tokio::fs::remove_file(&path).await;
            }
            ret?;
        }

        *res.status_mut() = status;

        Ok(())
    }

    async fn handle_delete(&self, path: &Path, is_dir: bool, res: &mut Response) -> Result<()> {
        match is_dir {
            true => fs::remove_dir_all(path).await?,
            false => fs::remove_file(path).await?,
        }
        self.remove_webdav_state(path);

        status_no_content(res);
        Ok(())
    }

    async fn handle_ls_dir(
        &self,
        path: &Path,
        exist: bool,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: AccessPaths,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths = vec![];
        if !head_only && exist {
            paths = match self.list_dir(path, path, access_paths.clone()).await {
                Ok(paths) => paths,
                Err(_) => {
                    status_forbid(res);
                    return Ok(());
                }
            }
        };
        self.send_index(
            path,
            paths,
            exist,
            query_params,
            head_only,
            user,
            access_paths,
            res,
        )
    }

    async fn handle_search_dir(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: AccessPaths,
        res: &mut Response,
    ) -> Result<()> {
        let mut paths: Vec<PathItem> = vec![];
        let search = query_params
            .get("q")
            .ok_or_else(|| anyhow!("invalid q"))?
            .to_lowercase();
        if search.is_empty() {
            return self
                .handle_ls_dir(path, true, query_params, head_only, user, access_paths, res)
                .await;
        }

        if !head_only {
            let path_buf = path.to_path_buf();
            let hidden = Arc::new(self.args.hidden.to_vec());
            let search = search.clone();

            let search_paths = tokio::spawn(collect_dir_entries(
                access_paths.clone(),
                self.running.clone(),
                path_buf,
                hidden,
                self.args.allow_symlink,
                self.args.serve_path.clone(),
                move |x| get_file_name(x.path()).to_lowercase().contains(&search),
            ))
            .await?;

            let mut writable_parents = HashMap::new();
            for search_path in &search_paths {
                if let Ok(Some(mut item)) = self.to_pathitem(search_path.as_path(), path).await {
                    if let Some(parent) = search_path.parent().filter(|parent| *parent != path) {
                        item.parent_allow_upload =
                            Some(*writable_parents.entry(parent).or_insert_with(|| {
                                self.args.allow_upload
                                    && parent
                                        .strip_prefix(path)
                                        .ok()
                                        .and_then(|p| access_paths.find_fs(path, p))
                                        .is_some_and(|access| access.perm().readwrite())
                            }));
                    }
                    paths.push(item);
                }
            }
        }
        self.send_index(
            path,
            paths,
            true,
            query_params,
            head_only,
            user,
            access_paths,
            res,
        )
    }

    async fn handle_zip_dir(
        &self,
        path: &Path,
        head_only: bool,
        access_paths: AccessPaths,
        res: &mut Response,
    ) -> Result<()> {
        let filename = try_get_file_name(path)?;
        set_content_disposition(res, false, &format!("{filename}.zip"))?;
        res.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/zip"));
        if head_only {
            return Ok(());
        }
        let path = path.to_owned();
        let hidden = Arc::new(self.args.hidden.clone());
        let running = self.running.clone();
        let compression = self.args.compress;
        let follow_symlinks = self.args.allow_symlink;
        let serve_path = self.args.serve_path.clone();
        let root = self.workspace.archive_root()?.clone();
        let (writer, reader) = tokio::io::duplex(BUF_SIZE);
        let worker = tokio::spawn(async move {
            let paths = collect_dir_entries(
                access_paths,
                running.clone(),
                path.clone(),
                hidden,
                follow_symlinks,
                serve_path.clone(),
                |entry| entry.file_type().is_file(),
            )
            .await;
            tokio::task::spawn_blocking(move || {
                let writer = tokio_util::io::SyncIoBridge::new(writer);
                workspace::stream_zip(
                    writer,
                    &root,
                    &serve_path,
                    &path,
                    paths,
                    follow_symlinks,
                    compression,
                    &running,
                )
            })
            .await?
        });
        let mut reader_stream = ReaderStream::with_capacity(reader, BUF_SIZE);
        let stream = async_stream::try_stream! {
            while let Some(chunk) = reader_stream.try_next().await? {
                yield Frame::data(chunk);
            }
            worker.await??;
        };
        *res.body_mut() = StreamBody::new(stream).boxed();
        Ok(())
    }

    async fn handle_render_index(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        user: Option<String>,
        access_paths: AccessPaths,
        res: &mut Response,
    ) -> Result<()> {
        let index_path = path.join(INDEX_NAME);
        if fs::metadata(&index_path)
            .await
            .ok()
            .map(|v| v.is_file())
            .unwrap_or_default()
        {
            self.handle_send_file(&index_path, headers, head_only, res)
                .await?;
        } else if self.args.render_try_index {
            self.handle_ls_dir(path, true, query_params, head_only, user, access_paths, res)
                .await?;
        } else {
            self.handle_not_found(query_params, headers, head_only, res)
                .await?;
        }
        Ok(())
    }

    async fn handle_file_json(
        &self,
        path: &Path,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        let pathitem = match self.to_pathitem(path, &self.args.serve_path).await? {
            Some(v) => v,
            None => {
                status_not_found(res);
                return Ok(());
            }
        };
        let output = serde_json::to_string_pretty(&pathitem)?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    async fn handle_render_spa(
        &self,
        path: &Path,
        query_params: &HashMap<String, String>,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        if path.extension().is_none() {
            let path = self.args.serve_path.join(INDEX_NAME);
            self.handle_send_file(&path, headers, head_only, res)
                .await?;
        } else {
            self.handle_not_found(query_params, headers, head_only, res)
                .await?;
        }
        Ok(())
    }

    async fn handle_not_found(
        &self,
        query_params: &HashMap<String, String>,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        if let Some(error_page) = &self.args.error_page {
            if !has_query_flag(query_params, "noscript") {
                self.handle_send_file(error_page, headers, head_only, res)
                    .await?;
                *res.status_mut() = StatusCode::NOT_FOUND;
                return Ok(());
            }
        }
        status_not_found(res);
        Ok(())
    }

    async fn handle_internal(
        &self,
        req_path: &str,
        headers: &HeaderMap<HeaderValue>,
        res: &mut Response,
    ) -> Result<bool> {
        if let Some(name) = req_path.strip_prefix(&self.assets_prefix) {
            match self.args.assets.as_ref() {
                Some(assets_path) => {
                    let path = assets_path.join(name);
                    if name == "__dufs-pwa/manifest.webmanifest" && path.is_file() {
                        self.send_workspace_manifest(&path, res).await?;
                        return Ok(true);
                    }
                    if path.exists() {
                        self.handle_send_file(&path, headers, false, res).await?;
                    } else {
                        status_not_found(res);
                        return Ok(true);
                    }
                }
                None => match name {
                    "index.js" => {
                        *res.body_mut() = body_full(INDEX_JS);
                        res.headers_mut().insert(
                            "content-type",
                            HeaderValue::from_static("application/javascript; charset=UTF-8"),
                        );
                    }
                    "index.css" => {
                        *res.body_mut() = body_full(INDEX_CSS);
                        res.headers_mut().insert(
                            "content-type",
                            HeaderValue::from_static("text/css; charset=UTF-8"),
                        );
                    }
                    "favicon.ico" => {
                        *res.body_mut() = body_full(FAVICON_ICO);
                        res.headers_mut()
                            .insert("content-type", HeaderValue::from_static("image/x-icon"));
                    }
                    _ => {
                        status_not_found(res);
                    }
                },
            }
            res.headers_mut().insert(
                "cache-control",
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
            res.headers_mut().insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            Ok(true)
        } else if req_path == HEALTH_CHECK_PATH {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));

            *res.body_mut() = body_full(r#"{"status":"OK"}"#);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn handle_send_file(
        &self,
        path: &Path,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        self.send_file(path, headers, head_only, None, res).await
    }

    async fn send_file(
        &self,
        path: &Path,
        headers: &HeaderMap<HeaderValue>,
        head_only: bool,
        download_name: Option<&str>,
        res: &mut Response,
    ) -> Result<()> {
        let mut file = fs::File::open(path).await?;
        let meta = file.metadata().await?;
        let size = meta.len();
        let mut use_range = true;
        if let Some((etag, last_modified)) = extract_cache_headers(&meta) {
            if let (Some(since), Some(date)) =
                (headers.typed_get::<IfUnmodifiedSince>(), last_modified)
            {
                if !since.precondition_passes(date.into()) {
                    *res.status_mut() = StatusCode::PRECONDITION_FAILED;
                    return Ok(());
                }
            }
            if let Some(if_match) = headers.typed_get::<IfMatch>() {
                if !if_match.precondition_passes(&etag) {
                    *res.status_mut() = StatusCode::PRECONDITION_FAILED;
                    return Ok(());
                }
            }
            if let (Some(since), Some(date)) =
                (headers.typed_get::<IfModifiedSince>(), last_modified)
            {
                if !since.is_modified(date.into()) {
                    *res.status_mut() = StatusCode::NOT_MODIFIED;
                    return Ok(());
                }
            }
            if let Some(if_none_match) = headers.typed_get::<IfNoneMatch>() {
                if !if_none_match.precondition_passes(&etag) {
                    *res.status_mut() = StatusCode::NOT_MODIFIED;
                    return Ok(());
                }
            }

            res.headers_mut()
                .typed_insert(CacheControl::new().with_no_cache());
            if let Some(date) = last_modified {
                res.headers_mut().typed_insert(date);
            }
            res.headers_mut().typed_insert(etag.clone());

            if headers.typed_get::<Range>().is_some() {
                use_range = headers
                    .typed_get::<IfRange>()
                    .map(|if_range| !if_range.is_modified(Some(&etag), last_modified.as_ref()))
                    // Always be fresh if there is no validators
                    .unwrap_or(true);
            } else {
                use_range = false;
            }
        }

        let ranges = if use_range {
            headers.get(RANGE).map(|range| {
                range
                    .to_str()
                    .ok()
                    .and_then(|range| parse_range(range, size))
            })
        } else {
            None
        };

        let content_type =
            get_content_type(&mut file, download_name.map(Path::new).unwrap_or(path)).await?;
        res.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_str(&content_type)?);

        let filename = download_name.unwrap_or(try_get_file_name(path)?);
        set_content_disposition(res, download_name.is_none(), filename)?;

        res.headers_mut().typed_insert(AcceptRanges::bytes());

        if let Some(ranges) = ranges {
            if let Some(ranges) = ranges {
                if ranges.len() == 1 {
                    let (start, end) = ranges[0];
                    file.seek(SeekFrom::Start(start)).await?;
                    let range_size = end - start + 1;
                    *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let content_range = format!("bytes {start}-{end}/{size}");
                    res.headers_mut()
                        .insert(CONTENT_RANGE, content_range.parse()?);
                    res.headers_mut()
                        .insert(CONTENT_LENGTH, format!("{range_size}").parse()?);
                    if head_only {
                        return Ok(());
                    }

                    let stream_body = StreamBody::new(
                        ReaderStream::with_capacity(file.take(range_size), BUF_SIZE)
                            .map_ok(Frame::data)
                            .map_err(|err| anyhow!("{err}")),
                    );
                    let boxed_body = stream_body.boxed();
                    *res.body_mut() = boxed_body;
                } else {
                    *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let boundary = Uuid::new_v4();
                    let end_marker = format!("--{boundary}--\r\n");
                    let mut length = end_marker.len() as u128;
                    let mut parts = Vec::with_capacity(ranges.len());
                    for (start, end) in ranges {
                        let len = end - start + 1;
                        let header = format!("--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{size}\r\n\r\n");
                        length += header.len() as u128 + u128::from(len) + 2;
                        parts.push((start, len, header));
                    }
                    res.headers_mut().insert(
                        CONTENT_TYPE,
                        format!("multipart/byteranges; boundary={boundary}").parse()?,
                    );
                    if let Ok(length) = u64::try_from(length) {
                        res.headers_mut().typed_insert(ContentLength(length));
                    }
                    if head_only {
                        return Ok(());
                    }
                    let stream = async_stream::try_stream! {
                        for (start, len, header) in parts {
                            yield Frame::data(Bytes::from(header));
                            file.seek(SeekFrom::Start(start)).await?;
                            let mut chunks = ReaderStream::with_capacity((&mut file).take(len), BUF_SIZE);
                            let mut remaining = len;
                            while let Some(chunk) = chunks.try_next().await? {
                                remaining -= chunk.len() as u64;
                                yield Frame::data(chunk);
                            }
                            if remaining != 0 { Err(io::Error::from(io::ErrorKind::UnexpectedEof))?; }
                            yield Frame::data(Bytes::from_static(b"\r\n"));
                        }
                        yield Frame::data(Bytes::from(end_marker));
                    };
                    *res.body_mut() = StreamBody::new(stream).boxed();
                }
            } else {
                *res.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                res.headers_mut()
                    .insert(CONTENT_RANGE, format!("bytes */{size}").parse()?);
            }
        } else {
            res.headers_mut()
                .insert(CONTENT_LENGTH, format!("{size}").parse()?);
            if head_only {
                return Ok(());
            }

            let reader_stream = ReaderStream::with_capacity(file, BUF_SIZE);
            let stream_body = StreamBody::new(
                reader_stream
                    .map_ok(Frame::data)
                    .map_err(|err| anyhow!("{err}")),
            );
            let boxed_body = stream_body.boxed();
            *res.body_mut() = boxed_body;
        }
        Ok(())
    }

    async fn handle_edit_file(
        &self,
        path: &Path,
        kind: DataKind,
        head_only: bool,
        user: Option<String>,
        res: &mut Response,
    ) -> Result<()> {
        let (file, meta) = tokio::join!(fs::File::open(path), fs::metadata(path),);
        let (file, meta) = (file?, meta?);
        let href = format!(
            "/{}",
            normalize_path(path.strip_prefix(&self.args.serve_path)?)
        );
        let mut buffer: Vec<u8> = vec![];
        file.take(1024).read_to_end(&mut buffer).await?;
        let editable =
            meta.len() <= EDITABLE_TEXT_MAX_SIZE && content_inspector::inspect(&buffer).is_text();
        let data = EditData {
            href,
            kind,
            uri_prefix: self.args.uri_prefix.clone(),
            allow_upload: self.args.allow_upload,
            allow_delete: self.args.allow_delete,
            auth: self.args.auth.has_users(),
            user,
            editable,
        };
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
        let index_data = STANDARD.encode(serde_json::to_string(&data)?);
        let output = self
            .html
            .replace(
                "__ASSETS_PREFIX__",
                &format!("{}{}", self.args.uri_prefix, self.assets_prefix),
            )
            .replace("__INDEX_DATA__", &index_data);
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        res.headers_mut()
            .typed_insert(CacheControl::new().with_no_cache());
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    async fn handle_hash_file(
        &self,
        path: &Path,
        head_only: bool,
        res: &mut Response,
    ) -> Result<()> {
        let output = sha256_file(path).await?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    async fn handle_tokengen(
        &self,
        relative_path: &str,
        user: Option<String>,
        res: &mut Response,
    ) -> Result<()> {
        let output = self
            .args
            .auth
            .generate_token(relative_path, &user.unwrap_or_default())?;
        res.headers_mut()
            .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        *res.body_mut() = body_full(output);
        Ok(())
    }

    async fn handle_propfind_dir(
        &self,
        path: &Path,
        headers: &HeaderMap<HeaderValue>,
        access_paths: AccessPaths,
        res: &mut Response,
    ) -> Result<()> {
        let depth: u32 = match headers.get("depth") {
            Some(v) => match v.to_str().ok().and_then(|v| v.parse().ok()) {
                Some(0) => 0,
                Some(1) => 1,
                _ => {
                    status_bad_request(res, "Invalid depth: only 0 and 1 are allowed.");
                    return Ok(());
                }
            },
            None => 1,
        };
        let mut paths = match self.to_pathitem(path, &self.args.serve_path).await? {
            Some(v) => vec![v],
            None => vec![],
        };
        if depth == 1 {
            match self
                .list_dir(path, &self.args.serve_path, access_paths)
                .await
            {
                Ok(child) => paths.extend(child),
                Err(_) => {
                    status_forbid(res);
                    return Ok(());
                }
            }
        }
        let output =
            paths
                .iter()
                .map(|v| self.pathitem_to_dav_xml(v))
                .fold(String::new(), |mut acc, v| {
                    acc.push_str(&v);
                    acc
                });
        res_multistatus(res, &output);
        Ok(())
    }

    async fn handle_propfind_file(&self, path: &Path, res: &mut Response) -> Result<()> {
        if let Some(pathitem) = self.to_pathitem(path, &self.args.serve_path).await? {
            res_multistatus(res, &self.pathitem_to_dav_xml(&pathitem));
        } else {
            status_not_found(res);
        }
        Ok(())
    }

    async fn handle_mkcol(&self, path: &Path, res: &mut Response) -> Result<()> {
        fs::create_dir_all(path).await?;
        *res.status_mut() = StatusCode::CREATED;
        Ok(())
    }

    async fn handle_copy(&self, path: &Path, req: &Request, res: &mut Response) -> Result<()> {
        let dest = match self.extract_dest(req, res) {
            Some(dest) => dest,
            None => {
                return Ok(());
            }
        };
        let overwrite = match req.headers().get("overwrite") {
            Some(value) => match value.to_str() {
                Ok("T") => true,
                Ok("F") => false,
                _ => {
                    status_bad_request(res, "Invalid Overwrite header");
                    return Ok(());
                }
            },
            None => true,
        };

        if self.is_locked(path, req.headers()) {
            status_locked(res);
            return Ok(());
        }

        let meta = fs::symlink_metadata(path).await?;
        if meta.is_symlink() {
            status_forbid(res);
            return Ok(());
        }
        if meta.is_dir() && self.contains_symlink(path).await? {
            status_forbid(res);
            return Ok(());
        }
        if self.is_locked(&dest, req.headers()) {
            status_locked(res);
            return Ok(());
        }
        if self.guard_root_contained(&dest).await {
            status_bad_request(res, "Invalid Destination");
            return Ok(());
        }
        let destination_metadata = match fs::symlink_metadata(&dest).await {
            Ok(metadata) => Some(metadata),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        if !overwrite && destination_metadata.is_some() {
            *res.status_mut() = StatusCode::PRECONDITION_FAILED;
            return Ok(());
        }
        if destination_metadata.is_some() && !self.args.allow_delete {
            status_forbid(res);
            return Ok(());
        }
        if path.starts_with(&dest) || dest.starts_with(path) {
            status_bad_request(res, "Source and destination cannot contain each other");
            return Ok(());
        }
        if let Some(metadata) = destination_metadata {
            if metadata.is_dir() {
                fs::remove_dir_all(&dest).await?;
            } else {
                fs::remove_file(&dest).await?;
            }
        }
        if meta.is_dir() {
            copy_dir(path, &dest).await?;
            self.copy_webdav_properties(path, &dest);
        } else {
            ensure_path_parent(&dest).await?;
            fs::copy(path, &dest).await?;
            self.copy_webdav_properties(path, &dest);
        }

        status_no_content(res);
        Ok(())
    }

    async fn handle_move(&self, path: &Path, req: &Request, res: &mut Response) -> Result<()> {
        let dest = match self.extract_dest(req, res) {
            Some(dest) => dest,
            None => {
                return Ok(());
            }
        };

        if self.is_locked(path, req.headers()) || self.is_locked(&dest, req.headers()) {
            status_locked(res);
            return Ok(());
        }

        ensure_path_parent(&dest).await?;

        if self.guard_root_contained(&dest).await {
            status_bad_request(res, "Invalid Destination");
            return Ok(());
        }

        fs::rename(path, &dest).await?;
        self.move_webdav_state(path, &dest);

        status_no_content(res);
        Ok(())
    }

    async fn handle_lock(
        &self,
        path: &Path,
        req_path: &str,
        headers: &HeaderMap<HeaderValue>,
        res: &mut Response,
    ) -> Result<()> {
        let timeout = lock_timeout(headers);
        let supplied_tokens = lock_tokens_from_headers(headers);
        let recursive = match headers.get("depth") {
            Some(value) => match value.to_str() {
                Ok("0") => false,
                Ok("infinity") => true,
                _ => {
                    status_bad_request(res, "Invalid Depth: only 0 and infinity are allowed.");
                    return Ok(());
                }
            },
            None => true,
        } && fs::metadata(path)
            .await
            .map(|v| v.is_dir())
            .unwrap_or_default();

        let token = {
            let mut state = self.webdav.lock().expect("webdav state poisoned");
            state
                .locks
                .retain(|_, lock| lock.expires_at > Instant::now());
            if let Some(lock) = state.locks.get_mut(path) {
                if !supplied_tokens.iter().any(|token| token == &lock.token) {
                    status_locked(res);
                    return Ok(());
                }
                lock.expires_at = Instant::now() + timeout;
                lock.token.clone()
            } else if state.locks.iter().any(|(lock_path, lock)| {
                path == lock_path
                    || (lock.recursive && path.starts_with(lock_path))
                    || (recursive && lock_path.starts_with(path))
            }) {
                status_locked(res);
                return Ok(());
            } else {
                let token = format!("opaquelocktoken:{}", Uuid::new_v4());
                state.locks.insert(
                    path.to_path_buf(),
                    WebDavLock {
                        token: token.clone(),
                        expires_at: Instant::now() + timeout,
                        recursive,
                    },
                );
                token
            }
        };

        res.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        res.headers_mut()
            .insert("lock-token", format!("<{token}>").parse()?);

        *res.body_mut() = body_full(format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>
<D:lockscope><D:exclusive/></D:lockscope>
<D:locktype><D:write/></D:locktype>
<D:locktoken><D:href>{token}</D:href></D:locktoken>
<D:lockroot><D:href>{req_path}</D:href></D:lockroot>
<D:depth>{}</D:depth>
</D:activelock></D:lockdiscovery></D:prop>"#,
            if recursive { "infinity" } else { "0" }
        ));
        Ok(())
    }

    fn handle_unlock(&self, path: &Path, headers: &HeaderMap<HeaderValue>, res: &mut Response) {
        let token = match lock_tokens_from_headers(headers).into_iter().next() {
            Some(token) => token,
            None => {
                status_bad_request(res, "Missing Lock-Token header");
                return;
            }
        };
        let mut state = self.webdav.lock().expect("webdav state poisoned");
        state
            .locks
            .retain(|_, lock| lock.expires_at > Instant::now());
        match state.locks.get(path) {
            Some(lock) if lock.token == token => {
                state.locks.remove(path);
                status_no_content(res);
            }
            _ => *res.status_mut() = StatusCode::CONFLICT,
        }
    }

    async fn handle_proppatch(
        &self,
        path: &Path,
        req_path: &str,
        req: Request,
        res: &mut Response,
    ) -> Result<()> {
        let body = match collect_proppatch_body(req).await? {
            Some(body) => body,
            None => {
                status_payload_too_large(res);
                return Ok(());
            }
        };
        let patches = match parse_proppatch(&body) {
            Ok(patches) if !patches.is_empty() => patches,
            Ok(_) => {
                status_bad_request(res, "PROPPATCH request contains no properties");
                return Ok(());
            }
            Err(err) => {
                status_bad_request(res, &err.to_string());
                return Ok(());
            }
        };

        let forbidden = patches
            .iter()
            .filter(|patch| patch.name.namespace == "DAV:")
            .map(|patch| patch.name.clone())
            .collect::<Vec<_>>();
        if !forbidden.is_empty() {
            let failed_dependencies = patches
                .iter()
                .filter(|patch| patch.name.namespace != "DAV:")
                .map(|patch| patch.name.clone())
                .collect::<Vec<_>>();
            let output = proppatch_response(req_path, &[], &forbidden, &failed_dependencies);
            res_multistatus(res, &output);
            return Ok(());
        }

        let success = patches
            .iter()
            .map(|patch| patch.name.clone())
            .collect::<Vec<_>>();
        let mut state = self.webdav.lock().expect("webdav state poisoned");
        let properties_empty = {
            let props = state.properties.entry(path.to_path_buf()).or_default();
            for patch in patches {
                match patch.value {
                    Some(value) => {
                        props.insert(patch.name.clone(), value);
                    }
                    None => {
                        props.remove(&patch.name);
                    }
                }
            }
            props.is_empty()
        };
        if properties_empty {
            state.properties.remove(path);
        }

        let output = proppatch_response(req_path, &success, &[], &[]);
        res_multistatus(res, &output);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn send_index(
        &self,
        path: &Path,
        mut paths: Vec<PathItem>,
        exist: bool,
        query_params: &HashMap<String, String>,
        head_only: bool,
        user: Option<String>,
        access_paths: AccessPaths,
        res: &mut Response,
    ) -> Result<()> {
        if let Some(sort) = query_params.get("sort") {
            if sort == "name" {
                paths.sort_by(|v1, v2| v1.sort_by_name(v2))
            } else if sort == "mtime" {
                paths.sort_by(|v1, v2| v1.sort_by_mtime(v2))
            } else if sort == "size" {
                paths.sort_by(|v1, v2| v1.sort_by_size(v2))
            }
            if query_params
                .get("order")
                .map(|v| v == "desc")
                .unwrap_or_default()
            {
                paths.reverse()
            }
        } else {
            paths.sort_by(|v1, v2| v1.sort_by_name(v2))
        }
        if has_query_flag(query_params, "simple") {
            let output = paths
                .into_iter()
                .map(|v| {
                    let displayname = escape_str_pcdata(&v.name);
                    if v.is_dir() {
                        format!("{}/\n", displayname)
                    } else {
                        format!("{}\n", displayname)
                    }
                })
                .collect::<Vec<String>>()
                .join("");
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
            res.headers_mut()
                .typed_insert(ContentLength(output.len() as u64));
            *res.body_mut() = body_full(output);
            if head_only {
                return Ok(());
            }
            return Ok(());
        }
        let href = format!(
            "/{}",
            normalize_path(path.strip_prefix(&self.args.serve_path)?)
        );
        let readwrite = access_paths.perm().readwrite();
        let data = IndexData {
            kind: DataKind::Index,
            href,
            uri_prefix: self.args.uri_prefix.clone(),
            allow_upload: self.args.allow_upload && readwrite,
            allow_delete: self.args.allow_delete && readwrite,
            allow_search: self.args.allow_search,
            allow_archive: self.args.allow_archive,
            workspace: self.workspace_info(user.as_deref()),
            dir_exists: exist,
            auth: self.args.auth.has_users(),
            user,
            paths,
        };
        let output = if has_query_flag(query_params, "json") {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::APPLICATION_JSON));
            serde_json::to_string_pretty(&data)?
        } else if has_query_flag(query_params, "noscript") {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));
            generate_noscript_html(&data)?
        } else {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_HTML_UTF_8));

            let index_data = STANDARD.encode(serde_json::to_string(&data)?);
            self.html
                .replace(
                    "__ASSETS_PREFIX__",
                    &format!("{}{}", self.args.uri_prefix, self.assets_prefix),
                )
                .replace("__INDEX_DATA__", &index_data)
        };
        res.headers_mut()
            .typed_insert(ContentLength(output.len() as u64));
        res.headers_mut()
            .typed_insert(CacheControl::new().with_no_cache());
        res.headers_mut().insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        if head_only {
            return Ok(());
        }
        *res.body_mut() = body_full(output);
        Ok(())
    }

    fn auth_reject(&self, res: &mut Response) -> Result<()> {
        set_webdav_headers(res);

        www_authenticate(res, &self.args)?;
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        Ok(())
    }

    async fn guard_root_contained(&self, path: &Path) -> bool {
        let mut check_path = path.to_path_buf();
        loop {
            if let Ok(resolved) = fs::canonicalize(&check_path).await {
                let relative = resolved.strip_prefix(&self.args.serve_path).ok();
                return workspace::is_private_path(relative.unwrap_or(&resolved))
                    || (!self.args.allow_symlink && relative.is_none());
            }
            if !check_path.pop() {
                return true;
            }
        }
    }

    async fn is_root_contained(&self, path: &Path) -> bool {
        fs::canonicalize(path)
            .await
            .ok()
            .map(|v| v.starts_with(&self.args.serve_path))
            .unwrap_or_default()
    }

    fn extract_dest(&self, req: &Request, res: &mut Response) -> Option<PathBuf> {
        let headers = req.headers();
        let dest_path = match self
            .extract_destination_header(headers)
            .and_then(|dest| self.resolve_path(&dest))
        {
            Some(dest) => dest,
            None => {
                status_bad_request(res, "Invalid Destination");
                return None;
            }
        };

        let authorization = headers.get(AUTHORIZATION);
        let guard = self.args.auth.guard(
            &self.args.serve_path,
            &dest_path,
            req.method(),
            authorization,
            None,
            false,
        );

        match guard {
            (_, Some(_)) => {}
            _ => {
                status_forbid(res);
                return None;
            }
        };

        let dest = match self.join_path(&dest_path) {
            Some(dest) => dest,
            None => {
                *res.status_mut() = StatusCode::BAD_REQUEST;
                return None;
            }
        };

        Some(dest)
    }

    fn is_locked(&self, path: &Path, headers: &HeaderMap<HeaderValue>) -> bool {
        let tokens = lock_tokens_from_headers(headers);
        let mut state = self.webdav.lock().expect("webdav state poisoned");
        state
            .locks
            .retain(|_, lock| lock.expires_at > Instant::now());
        state.locks.iter().any(|(lock_path, lock)| {
            let applies = path == lock_path
                || (lock.recursive && path.starts_with(lock_path))
                || lock_path.starts_with(path);
            applies && !tokens.iter().any(|token| token == &lock.token)
        })
    }

    async fn contains_symlink(&self, path: &Path) -> Result<bool> {
        let mut dirs = vec![path.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            let mut entries = fs::read_dir(dir).await?;
            while let Some(entry) = entries.next_entry().await? {
                let file_type = entry.file_type().await?;
                if file_type.is_symlink() {
                    return Ok(true);
                }
                if file_type.is_dir() {
                    dirs.push(entry.path());
                }
            }
        }
        Ok(false)
    }

    fn copy_webdav_properties(&self, source: &Path, destination: &Path) {
        let mut state = self.webdav.lock().expect("webdav state poisoned");
        let copies = state
            .properties
            .iter()
            .filter_map(|(path, properties)| {
                path.strip_prefix(source)
                    .ok()
                    .map(|suffix| (destination.join(suffix), properties.clone()))
            })
            .collect::<Vec<_>>();
        state
            .properties
            .retain(|path, _| !path.starts_with(destination));
        state.properties.extend(copies);
    }

    fn move_webdav_state(&self, source: &Path, destination: &Path) {
        let mut state = self.webdav.lock().expect("webdav state poisoned");
        let moved_locks = state
            .locks
            .iter()
            .filter_map(|(path, lock)| {
                path.strip_prefix(source)
                    .ok()
                    .map(|suffix| (destination.join(suffix), lock.clone()))
            })
            .collect::<Vec<_>>();
        state.locks.retain(|path, _| !path.starts_with(source));
        state.locks.extend(moved_locks);

        let moved_properties = state
            .properties
            .iter()
            .filter_map(|(path, properties)| {
                path.strip_prefix(source)
                    .ok()
                    .map(|suffix| (destination.join(suffix), properties.clone()))
            })
            .collect::<Vec<_>>();
        state
            .properties
            .retain(|path, _| !path.starts_with(source) && !path.starts_with(destination));
        state.properties.extend(moved_properties);
    }

    fn remove_webdav_state(&self, path: &Path) {
        let mut state = self.webdav.lock().expect("webdav state poisoned");
        state
            .locks
            .retain(|state_path, _| !state_path.starts_with(path));
        state
            .properties
            .retain(|state_path, _| !state_path.starts_with(path));
    }

    fn pathitem_to_dav_xml(&self, item: &PathItem) -> String {
        let path = self.args.serve_path.join(&item.name);
        let properties = self
            .webdav
            .lock()
            .expect("webdav state poisoned")
            .properties
            .get(&path)
            .map(|properties| {
                properties
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        item.to_dav_xml(self.args.uri_prefix.as_str(), &properties)
    }

    fn extract_destination_header(&self, headers: &HeaderMap<HeaderValue>) -> Option<String> {
        let dest = headers.get("Destination")?.to_str().ok()?;
        let uri: Uri = dest.parse().ok()?;
        Some(uri.path().to_string())
    }

    fn resolve_path(&self, path: &str) -> Option<String> {
        let path = decode_uri(path)?;
        let path = path.trim_matches('/');
        let mut parts = vec![];
        for comp in Path::new(path).components() {
            if let Component::Normal(v) = comp {
                let v = v.to_string_lossy();
                if workspace::is_private_name(&v) {
                    return None;
                }
                if cfg!(windows) {
                    let chars: Vec<char> = v.chars().collect();
                    if chars.len() == 2 && chars[1] == ':' && chars[0].is_ascii_alphabetic() {
                        return None;
                    }
                }
                parts.push(v);
            } else {
                return None;
            }
        }
        let new_path = parts.join("/");
        let path_prefix = self.args.path_prefix.as_str();
        if path_prefix.is_empty() {
            return Some(new_path);
        }
        if new_path == path_prefix {
            return Some(String::new());
        }
        new_path
            .strip_prefix(&format!("{path_prefix}/"))
            .map(|v| v.trim_matches('/').to_string())
    }

    fn join_path(&self, path: &str) -> Option<PathBuf> {
        if path.is_empty() {
            return Some(self.args.serve_path.clone());
        }
        let path = if cfg!(windows) {
            path.replace('/', "\\")
        } else {
            path.to_string()
        };
        Some(self.args.serve_path.join(path))
    }

    async fn list_dir(
        &self,
        entry_path: &Path,
        base_path: &Path,
        access_paths: AccessPaths,
    ) -> Result<Vec<PathItem>> {
        let mut paths: Vec<PathItem> = vec![];
        if access_paths.perm().indexonly() {
            for name in access_paths.child_names() {
                let entry_path = entry_path.join(name);
                self.add_pathitem(&mut paths, base_path, &entry_path).await;
            }
        } else {
            let mut rd = fs::read_dir(entry_path).await?;
            while let Ok(Some(entry)) = rd.next_entry().await {
                let entry_path = entry.path();
                self.add_pathitem(&mut paths, base_path, &entry_path).await;
            }
        }
        Ok(paths)
    }

    async fn add_pathitem(&self, paths: &mut Vec<PathItem>, base_path: &Path, entry_path: &Path) {
        let base_name = get_file_name(entry_path);
        if let Ok(Some(item)) = self.to_pathitem(entry_path, base_path).await {
            if is_hidden(&self.args.hidden, base_name, item.is_dir()) {
                return;
            }
            paths.push(item);
        }
    }

    async fn to_pathitem<P: AsRef<Path>>(&self, path: P, base_path: P) -> Result<Option<PathItem>> {
        let path = path.as_ref();
        let (meta, meta2) = tokio::join!(fs::metadata(&path), fs::symlink_metadata(&path));
        let (meta, meta2) = (meta?, meta2?);
        let is_symlink = meta2.is_symlink();
        if !self.args.allow_symlink && is_symlink && !self.is_root_contained(path).await {
            return Ok(None);
        }
        let is_dir = meta.is_dir();
        let path_type = match (is_symlink, is_dir) {
            (true, true) => PathType::SymlinkDir,
            (false, true) => PathType::Dir,
            (true, false) => PathType::SymlinkFile,
            (false, false) => PathType::File,
        };
        let mtime = match meta.modified().ok().or_else(|| meta.created().ok()) {
            Some(v) => to_timestamp(&v),
            None => 0,
        };
        let size = match path_type {
            PathType::Dir | PathType::SymlinkDir => {
                let mut count = 0;
                let mut entries = tokio::fs::read_dir(&path).await?;
                while let Some(entry) = entries.next_entry().await? {
                    let entry_path = entry.path();
                    let base_name = get_file_name(&entry_path);
                    let is_dir = entry
                        .file_type()
                        .await
                        .map(|v| v.is_dir())
                        .unwrap_or_default();
                    if is_hidden(&self.args.hidden, base_name, is_dir) {
                        continue;
                    }
                    count += 1;
                    if count >= MAX_SUBPATHS_COUNT {
                        break;
                    }
                }
                count
            }
            PathType::File | PathType::SymlinkFile => meta.len(),
        };
        let rel_path = path.strip_prefix(base_path)?;
        let name = normalize_path(rel_path);
        Ok(Some(PathItem {
            path_type,
            name,
            mtime,
            size,
            parent_allow_upload: None,
        }))
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub enum DataKind {
    Index,
    Edit,
    View,
}

#[derive(Debug, Serialize)]
pub struct IndexData {
    pub href: String,
    pub kind: DataKind,
    pub uri_prefix: String,
    pub allow_upload: bool,
    pub allow_delete: bool,
    pub allow_search: bool,
    pub allow_archive: bool,
    workspace: workspace::WorkspaceInfo,
    pub dir_exists: bool,
    pub auth: bool,
    pub user: Option<String>,
    pub paths: Vec<PathItem>,
}

#[derive(Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathItem {
    pub path_type: PathType,
    pub name: String,
    pub mtime: u64,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_allow_upload: Option<bool>,
}

impl PathItem {
    pub fn is_dir(&self) -> bool {
        self.path_type == PathType::Dir || self.path_type == PathType::SymlinkDir
    }

    fn to_dav_xml(&self, prefix: &str, properties: &[(WebDavPropertyName, String)]) -> String {
        let mtime = match Utc.timestamp_millis_opt(self.mtime as i64) {
            LocalResult::Single(v) => format!("{}", v.format("%a, %d %b %Y %H:%M:%S GMT")),
            _ => String::new(),
        };
        let mut href = encode_uri(&format!("{}{}", prefix, self.name));
        if self.is_dir() && !href.ends_with('/') {
            href.push('/');
        }
        let displayname = escape_str_pcdata(self.base_name());
        let properties = properties
            .iter()
            .map(|(name, value)| webdav_property_xml(name, Some(value)))
            .collect::<String>();
        match self.path_type {
            PathType::Dir | PathType::SymlinkDir => format!(
                r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>
<D:displayname>{displayname}</D:displayname>
<D:getlastmodified>{mtime}</D:getlastmodified>
<D:resourcetype><D:collection/></D:resourcetype>
{properties}
</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#
            ),
            PathType::File | PathType::SymlinkFile => format!(
                r#"<D:response>
<D:href>{href}</D:href>
<D:propstat>
<D:prop>
<D:displayname>{displayname}</D:displayname>
<D:getcontentlength>{}</D:getcontentlength>
<D:getlastmodified>{mtime}</D:getlastmodified>
<D:resourcetype></D:resourcetype>
{properties}
</D:prop>
<D:status>HTTP/1.1 200 OK</D:status>
</D:propstat>
</D:response>"#,
                self.size
            ),
        }
    }

    pub fn base_name(&self) -> &str {
        self.name.split('/').next_back().unwrap_or_default()
    }

    pub fn sort_by_name(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => {
                alphanumeric_sort::compare_str(self.name.to_lowercase(), other.name.to_lowercase())
            }
            v => v,
        }
    }

    pub fn sort_by_mtime(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => self.mtime.cmp(&other.mtime),
            v => v,
        }
    }

    pub fn sort_by_size(&self, other: &Self) -> Ordering {
        match self.path_type.cmp(&other.path_type) {
            Ordering::Equal => self.size.cmp(&other.size),
            v => v,
        }
    }
}

#[derive(Debug, Serialize, Clone, Copy, Eq, PartialEq)]
pub enum PathType {
    Dir,
    SymlinkDir,
    File,
    SymlinkFile,
}

impl PathType {
    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Dir | Self::SymlinkDir)
    }
}

impl Ord for PathType {
    fn cmp(&self, other: &Self) -> Ordering {
        let to_value = |t: &Self| -> u8 {
            if matches!(t, Self::Dir | Self::SymlinkDir) {
                0
            } else {
                1
            }
        };
        to_value(self).cmp(&to_value(other))
    }
}
impl PartialOrd for PathType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Serialize)]
struct EditData {
    href: String,
    kind: DataKind,
    uri_prefix: String,
    allow_upload: bool,
    allow_delete: bool,
    auth: bool,
    user: Option<String>,
    editable: bool,
}

fn to_timestamp(time: &SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn normalize_path<P: AsRef<Path>>(path: P) -> String {
    let path = path.as_ref().to_str().unwrap_or_default();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

async fn ensure_path_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if fs::symlink_metadata(parent).await.is_err() {
            fs::create_dir_all(&parent).await?;
        }
    }
    Ok(())
}

fn add_cors(res: &mut Response) {
    res.headers_mut()
        .typed_insert(AccessControlAllowOrigin::ANY);
    res.headers_mut()
        .typed_insert(AccessControlAllowCredentials);
    res.headers_mut().insert(
        "Access-Control-Allow-Methods",
        HeaderValue::from_static("*"),
    );
    res.headers_mut().insert(
        "Access-Control-Allow-Headers",
        HeaderValue::from_static("Authorization,*"),
    );
    res.headers_mut().insert(
        "Access-Control-Expose-Headers",
        HeaderValue::from_static("Authorization,*"),
    );
}

fn res_multistatus(res: &mut Response, content: &str) {
    *res.status_mut() = StatusCode::MULTI_STATUS;
    res.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    *res.body_mut() = body_full(format!(
        r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:">
{content}
</D:multistatus>"#,
    ));
}

async fn copy_dir(source: &Path, destination: &Path) -> Result<()> {
    ensure_path_parent(destination).await?;
    let mut pending = vec![(source.to_path_buf(), destination.to_path_buf())];
    while let Some((source_dir, destination_dir)) = pending.pop() {
        fs::create_dir_all(&destination_dir).await?;
        let mut entries = fs::read_dir(&source_dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            if workspace::is_private_name(&entry.file_name().to_string_lossy()) {
                continue;
            }
            let source_path = entry.path();
            let destination_path = destination_dir.join(entry.file_name());
            if entry.file_type().await?.is_dir() {
                pending.push((source_path, destination_path));
            } else {
                ensure_path_parent(&destination_path).await?;
                fs::copy(&source_path, &destination_path).await?;
            }
        }
    }
    Ok(())
}

async fn collect_proppatch_body(req: Request) -> Result<Option<Vec<u8>>> {
    if req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .map(|length| length > MAX_PROPPATCH_BODY_SIZE)
        .unwrap_or(false)
    {
        return Ok(None);
    }

    let mut stream = IncomingStream::new(req.into_body());
    let mut body = Vec::new();
    while let Some(chunk) = stream.try_next().await? {
        if chunk.len() > MAX_PROPPATCH_BODY_SIZE.saturating_sub(body.len()) {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

fn lock_timeout(headers: &HeaderMap<HeaderValue>) -> Duration {
    let seconds = headers
        .get("timeout")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value.split(',').find_map(|value| {
                value
                    .trim()
                    .strip_prefix("Second-")
                    .and_then(|value| value.parse::<u64>().ok())
            })
        })
        .unwrap_or(3600)
        .min(86_400);
    Duration::from_secs(seconds)
}

fn lock_tokens_from_headers(headers: &HeaderMap<HeaderValue>) -> Vec<String> {
    ["lock-token", "if"]
        .iter()
        .flat_map(|header| headers.get_all(*header).iter())
        .filter_map(|value| value.to_str().ok())
        .flat_map(lock_tokens_from_value)
        .collect()
}

fn lock_tokens_from_value(value: &str) -> Vec<String> {
    let mut tokens = vec![];
    let mut value = value;
    while let Some(start) = value.find("opaquelocktoken:") {
        let token = &value[start..];
        let end = token.find(['>', ')', ']', ' ']).unwrap_or(token.len());
        tokens.push(token[..end].to_string());
        value = &token[end..];
    }
    tokens
}

fn parse_proppatch(body: &[u8]) -> Result<Vec<WebDavPropertyPatch>> {
    let parser = EventReader::new(body);
    let mut action = None;
    let mut prop_depth = 0;
    let mut current_property: Option<(WebDavPropertyName, String)> = None;
    let mut patches = vec![];

    for event in parser {
        match event.map_err(|err| anyhow!("Invalid PROPPATCH XML: {err}"))? {
            XmlEvent::StartElement { name, .. } => {
                if action.is_none() && name.namespace.as_deref() == Some("DAV:") {
                    action = match name.local_name.as_str() {
                        "set" => Some(true),
                        "remove" => Some(false),
                        _ => None,
                    };
                } else if action.is_some()
                    && prop_depth == 0
                    && name.namespace.as_deref() == Some("DAV:")
                    && name.local_name == "prop"
                {
                    prop_depth = 1;
                } else if prop_depth > 0 {
                    prop_depth += 1;
                    if prop_depth == 2 {
                        current_property = Some((
                            WebDavPropertyName {
                                namespace: name.namespace.unwrap_or_default(),
                                local_name: name.local_name,
                            },
                            String::new(),
                        ));
                    } else {
                        return Err(anyhow!(
                            "Nested values in PROPPATCH properties are not supported"
                        ));
                    }
                }
            }
            XmlEvent::Characters(value) | XmlEvent::CData(value) => {
                if let Some((_, property_value)) = current_property.as_mut() {
                    property_value.push_str(&value);
                }
            }
            XmlEvent::EndElement { name } => {
                if prop_depth == 2 {
                    let (name, value) = match current_property.take() {
                        Some(property) => property,
                        None => return Err(anyhow!("Invalid PROPPATCH property")),
                    };
                    patches.push(WebDavPropertyPatch {
                        name,
                        value: if action.unwrap_or_default() {
                            Some(value)
                        } else {
                            None
                        },
                    });
                    prop_depth = 1;
                } else if prop_depth == 1
                    && name.namespace.as_deref() == Some("DAV:")
                    && name.local_name == "prop"
                {
                    prop_depth = 0;
                } else if prop_depth == 0
                    && name.namespace.as_deref() == Some("DAV:")
                    && matches!(name.local_name.as_str(), "set" | "remove")
                {
                    action = None;
                }
            }
            _ => {}
        }
    }
    Ok(patches)
}

fn proppatch_response(
    req_path: &str,
    success: &[WebDavPropertyName],
    forbidden: &[WebDavPropertyName],
    failed_dependencies: &[WebDavPropertyName],
) -> String {
    let propstat = |properties: &[WebDavPropertyName], status| {
        if properties.is_empty() {
            String::new()
        } else {
            let properties = properties
                .iter()
                .map(|name| webdav_property_xml(name, None))
                .collect::<String>();
            format!(
                "<D:propstat><D:prop>{properties}</D:prop><D:status>HTTP/1.1 {status}</D:status></D:propstat>"
            )
        }
    };
    format!(
        "<D:response><D:href>{}</D:href>{}{}{}</D:response>",
        escape_str_pcdata(req_path),
        propstat(success, "200 OK"),
        propstat(forbidden, "403 Forbidden"),
        propstat(failed_dependencies, "424 Failed Dependency"),
    )
}

fn webdav_property_xml(name: &WebDavPropertyName, value: Option<&String>) -> String {
    let local_name = &name.local_name;
    let namespace = escape_xml_attribute(&name.namespace);
    let value = value
        .map(|value| escape_str_pcdata(value))
        .unwrap_or_default();
    if name.namespace == "DAV:" {
        if value.is_empty() {
            format!("<D:{local_name}/>")
        } else {
            format!("<D:{local_name}>{value}</D:{local_name}>")
        }
    } else if value.is_empty() {
        format!("<P:{local_name} xmlns:P=\"{namespace}\"/>")
    } else {
        format!("<P:{local_name} xmlns:P=\"{namespace}\">{value}</P:{local_name}>")
    }
}

fn escape_xml_attribute(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_cache_headers(meta: &Metadata) -> Option<(ETag, Option<LastModified>)> {
    let mtime = meta.modified().ok().or_else(|| meta.created().ok())?;
    let timestamp = match mtime.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos().to_string(),
        Err(error) => format!("-{}", error.duration().as_nanos()),
    };
    let size = meta.len();
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        format!(
            "{}-{}-{}-{}",
            meta.dev(),
            meta.ino(),
            meta.ctime(),
            meta.ctime_nsec()
        )
    };
    #[cfg(not(unix))]
    let identity = meta
        .created()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|value| value.as_nanos())
        .unwrap_or_default();
    let etag = format!(r#""{timestamp}-{size}-{identity}""#)
        .parse::<ETag>()
        .ok()?;
    // httpdate can only encode years 1970 through 9999.
    let last_modified = mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .filter(|value| value.as_secs() < 253_402_300_800)
        .map(|_| LastModified::from(mtime));
    Some((etag, last_modified))
}

fn status_forbid(res: &mut Response) {
    *res.status_mut() = StatusCode::FORBIDDEN;
    *res.body_mut() = body_full("Forbidden");
}

fn status_locked(res: &mut Response) {
    *res.status_mut() = StatusCode::from_u16(423).expect("423 is a valid HTTP status code");
    *res.body_mut() = body_full("Locked");
}

fn status_payload_too_large(res: &mut Response) {
    *res.status_mut() = StatusCode::from_u16(413).expect("413 is a valid HTTP status code");
    *res.body_mut() = body_full("PROPPATCH body is too large");
}

fn status_not_found(res: &mut Response) {
    *res.status_mut() = StatusCode::NOT_FOUND;
    *res.body_mut() = body_full("Not Found");
}

fn status_no_content(res: &mut Response) {
    *res.status_mut() = StatusCode::NO_CONTENT;
}

fn status_bad_request(res: &mut Response, body: &str) {
    *res.status_mut() = StatusCode::BAD_REQUEST;
    if !body.is_empty() {
        *res.body_mut() = body_full(body.to_string());
    }
}

fn set_content_disposition(res: &mut Response, inline: bool, filename: &str) -> Result<()> {
    let kind = if inline { "inline" } else { "attachment" };
    let filename: String = filename
        .chars()
        .map(|ch| if ch.is_ascii_control() { ' ' } else { ch })
        .collect();
    let quoted_name = filename.replace('\\', "\\\\").replace('"', "\\\"");
    let value = if filename.is_ascii() {
        HeaderValue::from_str(&format!("{kind}; filename=\"{quoted_name}\""))?
    } else {
        HeaderValue::from_str(&format!(
            "{kind}; filename=\"{}\"; filename*=UTF-8''{}",
            quoted_name,
            encode_uri(&filename),
        ))?
    };
    res.headers_mut().insert(CONTENT_DISPOSITION, value);
    Ok(())
}

fn is_hidden(hidden: &[String], file_name: &str, is_dir: bool) -> bool {
    workspace::is_private_name(file_name)
        || hidden.iter().any(|v| {
            if is_dir {
                if let Some(x) = v.strip_suffix('/') {
                    return glob(x, file_name);
                }
            }
            glob(v, file_name)
        })
}

fn set_webdav_headers(res: &mut Response) {
    res.headers_mut().insert(
        "Allow",
        HeaderValue::from_static(
            "GET,HEAD,PUT,OPTIONS,DELETE,PATCH,PROPFIND,PROPPATCH,MKCOL,COPY,MOVE,LOCK,UNLOCK,CHECKAUTH,LOGOUT",
        ),
    );
    res.headers_mut()
        .insert("DAV", HeaderValue::from_static("1, 2, 3"));
}

async fn get_content_type(file: &mut fs::File, name: &Path) -> Result<String> {
    let mut buffer: Vec<u8> = vec![];
    (&mut *file).take(1024).read_to_end(&mut buffer).await?;
    file.rewind().await?;
    let mime = mime_guess::from_path(name).first();
    let is_text = content_inspector::inspect(&buffer).is_text();
    let content_type = if is_text {
        let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Allow);
        detector.feed(&buffer, buffer.len() < 1024);
        let enc = detector.guess(None, chardetng::Utf8Detection::Allow);
        let charset = format!("; charset={}", enc.name());
        match mime {
            Some(m) => format!("{m}{charset}"),
            None => format!("text/plain{charset}"),
        }
    } else {
        match mime {
            Some(m) => m.to_string(),
            None => "application/octet-stream".into(),
        }
    };
    Ok(content_type)
}

fn parse_upload_offset(headers: &HeaderMap<HeaderValue>, size: u64) -> Result<Option<u64>> {
    let value = match headers.get("x-update-range") {
        Some(v) => v,
        None => return Ok(None),
    };
    let err = || anyhow!("Invalid X-Update-Range Header");
    let value = value.to_str().map_err(|_| err())?;
    if value == "append" {
        return Ok(Some(size));
    }
    // use the first range
    let ranges = crate::utils::parse_update_range(value, size).ok_or_else(err)?;
    let (start, _) = ranges.first().ok_or_else(err)?;
    Ok(Some(*start))
}

async fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];

    loop {
        let bytes_read = file.read(&mut buffer).await?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    let result = hasher.finalize();
    Ok(hex::encode(result))
}

fn has_query_flag(query_params: &HashMap<String, String>, name: &str) -> bool {
    query_params
        .get(name)
        .map(|v| v.is_empty())
        .unwrap_or_default()
}

async fn collect_dir_entries<F>(
    access_paths: AccessPaths,
    running: Arc<AtomicBool>,
    path: PathBuf,
    hidden: Arc<Vec<String>>,
    follow_symlinks: bool,
    serve_path: PathBuf,
    include_entry: F,
) -> Vec<PathBuf>
where
    F: Fn(&DirEntry) -> bool,
{
    let mut paths: Vec<PathBuf> = vec![];
    for dir in access_paths.entry_paths(&path) {
        let mut it = WalkDir::new(&dir).follow_links(true).into_iter();
        it.next();
        while let Some(entry) = it.next() {
            if !running.load(atomic::Ordering::SeqCst) {
                break;
            }
            let entry = match entry {
                Ok(v) => v,
                Err(_) => continue,
            };
            let entry_path = entry.path();
            let base_name = get_file_name(entry_path);
            let is_dir = entry.file_type().is_dir();
            if is_hidden(&hidden, base_name, is_dir) {
                if is_dir {
                    it.skip_current_dir();
                }
                continue;
            }

            let allowed = match fs::canonicalize(entry_path).await {
                Ok(path) => {
                    !workspace::is_private_path(&path)
                        && (follow_symlinks || path.starts_with(&serve_path))
                }
                Err(_) => false,
            };
            if !allowed {
                // We walked outside the server's root. This could only have
                // happened if we followed a symlink, and hence we only allow it
                // if allow_symlink is enabled, otherwise we skip this entry.
                if is_dir {
                    it.skip_current_dir();
                }
                continue;
            }
            if !include_entry(&entry) {
                continue;
            }
            paths.push(entry_path.to_path_buf());
        }
    }
    paths
}
