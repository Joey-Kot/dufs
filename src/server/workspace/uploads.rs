use super::{
    allowed_path, json, no_content, read_json, relative_path, AccessPaths, ApiError, ApiResult,
    CreateKey, Request, Response, Server, StagedFile, RETENTION,
};
use http_body_util::BodyExt;
use hyper::body::Body;
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::fs::File;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;
use uuid::Uuid;

const MAX_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
struct UploadTarget {
    path: String,
    #[serde(default)]
    overwrite: bool,
}

#[derive(Deserialize, Serialize)]
struct StartUpload {
    #[serde(flatten)]
    target: UploadTarget,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Deserialize)]
struct CompleteUpload {
    #[serde(flatten)]
    target: UploadTarget,
    sha256: Option<String>,
}

#[derive(Serialize)]
struct UploadStatus {
    id: String,
    size: u64,
    offset: u64,
    path: String,
    complete: bool,
}

pub(super) struct UploadSession {
    owner: Option<String>,
    request_fingerprint: Option<[u8; 32]>,
    destination: PathBuf,
    size: u64,
    state: Mutex<UploadState>,
    expected_digest: Option<[u8; 32]>,
}

struct UploadState {
    phase: UploadPhase,
    touched: Instant,
}

enum UploadPhase {
    Active {
        part: StagedFile,
        digest: Option<[u8; 32]>,
        _slot: tokio::sync::OwnedSemaphorePermit,
    },
    Complete(PathBuf),
    Cancelled,
}

impl UploadSession {
    pub(super) fn expired(&self) -> bool {
        self.state
            .try_lock()
            .is_ok_and(|state| state.touched.elapsed() >= RETENTION)
    }

    fn status(&self, id: Uuid, state: &UploadState) -> ApiResult<UploadStatus> {
        let (offset, path, complete) = match &state.phase {
            UploadPhase::Active { part, .. } => {
                (part.file.metadata()?.len(), &self.destination, false)
            }
            UploadPhase::Complete(path) => (self.size, path, true),
            UploadPhase::Cancelled => return Err(ApiError::not_found()),
        };
        Ok(UploadStatus {
            id: id.to_string(),
            size: self.size,
            offset,
            path: format!("/{}", super::super::normalize_path(path)),
            complete,
        })
    }
}

impl Server {
    fn upload_session(
        &self,
        id: &str,
        access: &AccessPaths,
        user: Option<&str>,
    ) -> ApiResult<(Uuid, Arc<UploadSession>)> {
        if !self.args.allow_upload {
            return Err(ApiError::forbidden());
        }
        let id = Uuid::parse_str(id).map_err(|_| ApiError::not_found())?;
        let session = self
            .workspace
            .uploads
            .lock()
            .expect("upload sessions poisoned")
            .get(&id)
            .filter(|session| session.owner.as_deref() == user)
            .cloned()
            .ok_or_else(ApiError::not_found)?;
        allowed_path(&self.args.serve_path, access, &session.destination, true)?;
        Ok((id, session))
    }

    pub(super) async fn start_upload(
        &self,
        req: Request,
        access: &AccessPaths,
        owner: Option<String>,
    ) -> ApiResult<Response> {
        if !self.args.allow_upload {
            return Err(ApiError::forbidden());
        }
        let headers = req.headers().clone();
        let input: StartUpload = read_json(req).await?;
        let expected_digest = parse_digest(input.sha256.as_deref())?;
        let destination = relative_path(&input.target.path)?;
        allowed_path(&self.args.serve_path, access, &destination, true)?;
        if input.target.overwrite && !self.args.allow_delete {
            return Err(ApiError::forbidden());
        }
        let key = CreateKey::read(&headers, &input)?;
        let creation = key
            .begin(&self.workspace, super::TaskKind::Upload, &owner)
            .await?;
        if creation.is_some() {
            let existing = self
                .workspace
                .uploads
                .lock()
                .expect("upload sessions poisoned")
                .get(&key.id)
                .cloned();
            if let Some(session) = existing {
                drop(creation);
                key.check(session.owner == owner, session.request_fingerprint)?;
                let state = session.state.lock().await;
                return json(StatusCode::CREATED, session.status(key.id, &state)?);
            }
        }
        let phase = self.stage_upload(&destination, &headers, input.target.overwrite)?;
        let id = key.id;
        let session = Arc::new(UploadSession {
            owner,
            request_fingerprint: key.fingerprint,
            destination,
            size: input.size,
            expected_digest,
            state: Mutex::new(UploadState {
                phase,
                touched: Instant::now(),
            }),
        });
        self.workspace
            .uploads
            .lock()
            .expect("upload sessions poisoned")
            .insert(id, session.clone());
        drop(creation);
        let state = session.state.lock().await;
        json(StatusCode::CREATED, session.status(id, &state)?)
    }

    fn stage_upload(
        &self,
        destination: &Path,
        headers: &headers::HeaderMap,
        overwrite: bool,
    ) -> ApiResult<UploadPhase> {
        let slot = self
            .workspace
            .upload_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "All upload sessions are in use. Retry after an upload finishes.",
                )
            })?;
        let parent = self.workspace_destination(destination, headers, overwrite)?;
        let directory = self
            .workspace
            .storage
            .stage(parent, destination.parent().expect("validated destination"))?;
        let part = StagedFile::new(directory)?;
        if overwrite {
            part.check_overwrite(destination.file_name().expect("validated destination"))?;
        }
        Ok(UploadPhase::Active {
            part,
            digest: None,
            _slot: slot,
        })
    }

    pub(super) async fn upload_request(
        &self,
        id: &str,
        req: Request,
        access: &AccessPaths,
        user: Option<&str>,
    ) -> ApiResult<Response> {
        let (id, session) = self.upload_session(id, access, user)?;
        let mut state = session.state.lock().await;
        state.touched = Instant::now();
        match *req.method() {
            Method::GET => json(StatusCode::OK, session.status(id, &state)?),
            Method::DELETE => {
                if session.request_fingerprint.is_some()
                    && matches!(state.phase, UploadPhase::Complete(_))
                {
                    return json(StatusCode::OK, session.status(id, &state)?);
                }
                state.phase = UploadPhase::Cancelled;
                if session.request_fingerprint.is_none() {
                    self.workspace
                        .uploads
                        .lock()
                        .expect("upload sessions poisoned")
                        .remove(&id);
                }
                Ok(no_content())
            }
            Method::PATCH => {
                let UploadPhase::Active { part, .. } = &state.phase else {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "This upload is closed.",
                    ));
                };
                self.check_stage_parent(&part.directory, &session.destination)?;
                let offset = req
                    .headers()
                    .get("upload-offset")
                    .and_then(|header| header.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| ApiError::invalid("Provide an Upload-Offset header."))?;
                let mut file = File::from_std(part.file.try_clone()?);
                let size = file.metadata().await?.len();
                if offset != size {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "The upload offset has changed.",
                    ));
                }
                let remaining = session.size.saturating_sub(offset).min(MAX_CHUNK_BYTES);
                if req.body().size_hint().lower() > remaining {
                    return Err(ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "The upload chunk is too large.",
                    ));
                }
                file.seek(SeekFrom::Start(offset)).await?;
                let result = write_chunk(req, &mut file, remaining).await;
                file.flush().await?;
                state.touched = Instant::now();
                result?;
                json(StatusCode::OK, session.status(id, &state)?)
            }
            _ => unreachable!("upload routes admit only GET, DELETE and PATCH"),
        }
    }

    pub(super) async fn complete_upload(
        &self,
        id: &str,
        req: Request,
        access: &AccessPaths,
        user: Option<&str>,
    ) -> ApiResult<Response> {
        let (id, session) = self.upload_session(id, access, user)?;
        let headers = req.headers().clone();
        let CompleteUpload {
            target: input,
            sha256,
        } = read_json(req).await?;
        let supplied = parse_digest(sha256.as_deref())?;
        if supplied.is_some()
            && session.expected_digest.is_some()
            && supplied != session.expected_digest
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "This session belongs to a different file.",
            ));
        }
        let expected = session.expected_digest.or(supplied);
        let relative = relative_path(&input.path)?;
        if relative.parent() != session.destination.parent() {
            return Err(ApiError::invalid(
                "The upload destination must stay in the same folder.",
            ));
        }
        allowed_path(&self.args.serve_path, access, &relative, true)?;
        if input.overwrite && !self.args.allow_delete {
            return Err(ApiError::forbidden());
        }
        let mut state = session.state.lock().await;
        state.touched = Instant::now();
        let UploadPhase::Active { part, digest, .. } = &mut state.phase else {
            return json(StatusCode::OK, session.status(id, &state)?);
        };
        let size = part.file.metadata()?.len();
        if session.size != size {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "The upload is incomplete.",
            ));
        }
        if let Some(expected) = expected {
            if digest.is_none() {
                let file = part.directory.directory.open("contents")?.into_std();
                *digest = Some(tokio::task::spawn_blocking(move || staged_digest(file)).await??);
            }
            if *digest != Some(expected) {
                state.phase = UploadPhase::Cancelled;
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "The uploaded bytes do not match the selected file. Select the file again.",
                ));
            }
        }
        File::from_std(part.file.try_clone()?).sync_all().await?;
        self.check_stage_parent(&part.directory, &relative)?;
        self.workspace_destination(&relative, &headers, input.overwrite)?;
        part.publish(
            relative.file_name().expect("validated destination"),
            input.overwrite,
        )?;
        state.phase = UploadPhase::Complete(relative);
        json(StatusCode::OK, session.status(id, &state)?)
    }
}

fn parse_digest(value: Option<&str>) -> ApiResult<Option<[u8; 32]>> {
    value
        .map(|value| {
            let mut bytes = [0; 32];
            hex::decode_to_slice(value, &mut bytes)
                .map_err(|_| ApiError::invalid("Invalid SHA-256 digest."))?;
            Ok(bytes)
        })
        .transpose()
}

fn staged_digest(mut file: std::fs::File) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buffer[..count]);
    }
}

async fn write_chunk(req: Request, file: &mut File, mut remaining: u64) -> ApiResult<()> {
    let mut body = req.into_body();
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|_| ApiError::invalid("The upload connection was interrupted."))?;
        if let Ok(bytes) = frame.into_data() {
            let len = bytes.len() as u64;
            if len > remaining {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "The upload chunk is too large.",
                ));
            }
            file.write_all(&bytes).await?;
            remaining -= len;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Args;

    #[test]
    fn idle_upload_holds_one_slot_until_closed() {
        let share = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let args = Args {
            serve_path: share.path().into(),
            state_dir: Some(state.path().into()),
            allow_upload: true,
            ..Args::default()
        };
        let mut server = Server::init(args, Default::default()).unwrap();
        server.workspace.upload_slots = Arc::new(tokio::sync::Semaphore::new(1));
        let headers = Default::default();
        let open = |name: &str| server.stage_upload(Path::new(name), &headers, false);
        let idle = open("first").unwrap();
        assert!(
            matches!(open("next"), Err(error) if error.status == StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(std::fs::read_dir(share.path()).unwrap().count(), 1);
        drop(idle);
        assert!(open("next").is_ok());
        assert_eq!(std::fs::read_dir(share.path()).unwrap().count(), 0);
    }
}
