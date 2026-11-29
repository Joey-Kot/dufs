mod fixtures;

use fixtures::{port, server, wait_for_port, Error, TestServer};
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header::{ACCEPT_RANGES, CONTENT_DISPOSITION, CONTENT_RANGE, ETAG, IF_RANGE, RANGE};
use reqwest::{Method, StatusCode, Url};
use rstest::rstest;
use serde_json::{json, Value};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime};
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

fn api(server: &TestServer, path: &str) -> Url {
    server
        .url()
        .join(&format!("__dufs__/workspace/{path}"))
        .unwrap()
}

fn json_request(request: RequestBuilder, body: Value) -> Result<Response, Error> {
    Ok(request
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()?)
}

fn response_json(response: Response) -> Result<Value, Error> {
    Ok(serde_json::from_str(&response.error_for_status()?.text()?)?)
}

fn wait_job(client: &Client, url: &Url, user: Option<&str>) -> Result<Value, Error> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let request = client.get(url.clone());
        let request = match user {
            Some(user) => request.basic_auth(user, Some("pass")),
            None => request,
        };
        let status = response_json(request.send()?)?;
        if status["status"] != "running" {
            return Ok(status);
        }
        assert!(Instant::now() < deadline, "archive job did not finish");
        sleep(Duration::from_millis(20));
    }
}

#[test]
fn keyed_archive_retries_recover_the_published_result() -> Result<(), Error> {
    let server = server([
        "--allow-upload",
        "--allow-archive",
        "-a",
        "alice:pass@/:rw|bob:pass@/:rw",
    ]);
    let key = uuid::Uuid::new_v4().to_string();
    let client = Client::new();
    let body = json!({"operation":"create","base":"/","paths":["/test.txt"],"directory":"/","name":"saved.zip","format":"zip"});
    let url = api(&server, "archives");
    let start = |body: &Value, user| {
        json_request(
            client
                .post(url.clone())
                .basic_auth(user, Some("pass"))
                .header("idempotency-key", &key),
            body.clone(),
        )
    };
    // Both requests can arrive before either response reaches the client.
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                barrier.wait();
                assert_eq!(
                    response_json(start(&body, "alice").unwrap()).unwrap()["id"],
                    key
                );
            });
        }
    });
    let job = api(&server, &format!("archives/{key}"));
    assert_eq!(
        wait_job(&client, &job, Some("alice"))?["path"],
        "/saved.zip"
    );
    assert_eq!(response_json(start(&body, "alice")?)?["status"], "complete");
    assert_eq!(start(&body, "bob")?.status(), StatusCode::CONFLICT);
    let mut changed = body.clone();
    changed["name"] = json!("other.zip");
    assert_eq!(start(&changed, "alice")?.status(), StatusCode::CONFLICT);
    let cancelled = client
        .delete(job)
        .basic_auth("alice", Some("pass"))
        .send()?;
    assert_eq!(response_json(cancelled)?["path"], "/saved.zip");
    assert!(!server.path().join("other.zip").exists());
    Ok(())
}

#[rstest]
fn keyed_upload_preserves_bytes_and_cancellation(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let key = uuid::Uuid::new_v4().to_string();
    let client = Client::new();
    let url = api(&server, "uploads");
    let target = json!({"path":"/new.bin","size":5});
    let start = |key: &str, body: &Value| {
        json_request(
            client.post(url.clone()).header("idempotency-key", key),
            body.clone(),
        )
    };
    assert_eq!(start("invalid", &target)?.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(start(&key, &target)?)?["id"], key);
    let job = api(&server, &format!("uploads/{key}"));
    client
        .patch(job.clone())
        .header("upload-offset", 0)
        .body("abc")
        .send()?
        .error_for_status()?;
    assert_eq!(response_json(start(&key, &target)?)?["offset"], 3);
    assert_eq!(
        start(&key, &json!({"path":"/new.bin","size":9}))?.status(),
        StatusCode::CONFLICT
    );
    client.delete(job.clone()).send()?.error_for_status()?;
    assert_eq!(client.get(job).send()?.status(), StatusCode::NOT_FOUND);
    assert_eq!(start(&key, &target)?.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response_json(start(&uuid::Uuid::new_v4().to_string(), &target)?)?["offset"],
        0
    );
    Ok(())
}

#[rstest]
fn cancel_before_create_is_scoped_to_user_and_task_kind(
    #[with(&["-A", "-a", "alice:pass@/:rw", "-a", "bob:pass@/:rw"])] server: TestServer,
) -> Result<(), Error> {
    let client = Client::new();
    let key = uuid::Uuid::new_v4().to_string();
    let upload = json!({"path":"/new","size":3});
    let archive = json!({"operation":"create","base":"/","paths":["/test.txt"],"directory":"/","name":"later.zip","format":"zip"});
    let start = |kind, who, body| {
        json_request(
            client
                .post(api(&server, kind))
                .basic_auth(who, Some("pass"))
                .header("idempotency-key", &key),
            body,
        )
    };
    let cancel = |kind| {
        client
            .delete(api(&server, &format!("{kind}/{key}")))
            .basic_auth("alice", Some("pass"))
            .header("idempotency-key", &key)
            .send()
    };
    assert_eq!(cancel("archives")?.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        start("archives", "alice", archive.clone())?.status(),
        StatusCode::NOT_FOUND
    );
    assert!(!server.path().join("later.zip").exists());
    assert_eq!(
        start("uploads", "bob", upload.clone())?.status(),
        StatusCode::CREATED
    );
    assert_eq!(cancel("uploads")?.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        start("uploads", "alice", upload.clone())?.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        response_json(start("uploads", "bob", upload)?)?["offset"],
        0
    );
    let job = response_json(start("archives", "bob", archive)?)?;
    assert_eq!(job["id"], key);
    Ok(())
}

#[rstest]
fn verify_staged_upload_and_report_published_replacement(
    #[with(&["--allow-upload", "--allow-delete"])] server: TestServer,
) -> Result<(), Error> {
    use sha2::{Digest, Sha256};
    let client = Client::new();
    let digest = hex::encode(Sha256::digest(b"123456"));
    let target = server.path().join("original");
    fs::write(&target, b"original")?;
    for (tail, bind_at_creation) in [("abc", true), ("abc", false), ("456", true)] {
        let key = uuid::Uuid::new_v4().to_string();
        let mut start = json!({"path":"/original","size":6,"overwrite":true});
        let mut finish = json!({"path":"/original","overwrite":true});
        if bind_at_creation {
            start["sha256"] = json!(digest);
        } else {
            finish["sha256"] = json!(digest);
        }
        let job = api(&server, &format!("uploads/{key}"));
        let response = json_request(
            client
                .post(api(&server, "uploads"))
                .header("idempotency-key", &key),
            start,
        )?;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "{}",
            response.text()?
        );
        for (offset, bytes) in [(0, "123"), (3, tail)] {
            client
                .patch(job.clone())
                .header("upload-offset", offset)
                .body(bytes)
                .send()?
                .error_for_status()?;
        }
        let response = json_request(
            client.post(api(&server, &format!("uploads/{key}/complete"))),
            finish,
        )?;
        if tail == "456" {
            assert_eq!(response.status(), StatusCode::OK, "{}", response.text()?);
            assert_eq!(response_json(response)?["complete"], true);
            assert_eq!(
                response_json(client.delete(job).send()?)?["path"],
                "/original"
            );
            assert_eq!(fs::read(&target)?, b"123456");
        } else {
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(client.get(job).send()?.status(), StatusCode::NOT_FOUND);
            assert_eq!(fs::read(&target)?, b"original");
        }
    }
    Ok(())
}

#[rstest]
#[case("zip", "bundle.zip")]
#[case("tar", "bundle.tar")]
#[case("tar_gz", "bundle.tar.gz")]
fn create_preview_and_extract(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
    #[case] format: &str,
    #[case] filename: &str,
) -> Result<(), Error> {
    fs::create_dir(server.path().join("empty"))?;
    let modified = SystemTime::UNIX_EPOCH + Duration::new(1_704_067_201, 123_456_700);
    for name in ["empty", "test.txt"] {
        let path = server.path().join(name);
        fs::set_times(&path, fs::FileTimes::new().set_modified(modified))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o750))?;
        }
    }
    let client = Client::new();
    let job = archive_job(
        &server,
        &client,
        json!({
            "operation": "create", "base": "/", "paths": ["/empty", "/test.txt"], "directory": "/",
            "name": filename, "format": format,
        }),
        None,
    )?;
    assert_eq!(job["status"], "complete", "{job}");
    assert_eq!(job["path"], format!("/{filename}"));

    let mut contents_url = api(&server, "archive-contents");
    contents_url
        .query_pairs_mut()
        .append_pair("path", &format!("/{filename}"));
    let contents = response_json(client.get(contents_url).send()?)?;
    let entries = contents["entries"].as_array().unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry["name"].as_str().unwrap().trim_end_matches('/') == "empty"));
    assert!(entries
        .iter()
        .any(|entry| entry["name"] == "test.txt" && entry["size"] == 16));

    let extract = json!({
        "operation": "extract", "path": format!("/{filename}"), "destination": "/result",
    });
    let job = archive_job(&server, &client, extract.clone(), None)?;
    assert_eq!(job["status"], "complete", "{job}");
    assert_eq!(
        fs::read(server.path().join("result/test.txt"))?,
        b"This is test.txt"
    );
    assert!(server.path().join("result/empty").is_dir());
    for name in ["empty", "test.txt"] {
        let meta = fs::metadata(server.path().join("result").join(name))?;
        assert_eq!(meta.modified()?, modified, "{format} {name}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o750);
        }
    }
    let retry = json_request(client.post(api(&server, "archives")), extract)?;
    assert_eq!(retry.status(), StatusCode::PRECONDITION_FAILED);
    Ok(())
}

#[rstest]
fn batch_download_is_resumable_and_scoped(
    #[with(&["--allow-archive", "-a", "alice:pass@/dir1/test.txt,/test.txt|bob:pass@/"])]
    server: TestServer,
) -> Result<(), Error> {
    let client = Client::new();
    let ready = archive_job(
        &server,
        &client,
        json!({"operation":"create","base":"/","paths":["/dir1","/test.txt"],"name":"batch.zip","format":"zip"}),
        Some("alice"),
    )?;
    assert_eq!(ready["download"], true, "{ready}");
    let route = format!("archives/{}", ready["id"].as_str().unwrap());
    let download = api(&server, &format!("{route}/download"));
    let get = || {
        client
            .get(download.clone())
            .basic_auth("alice", Some("pass"))
    };
    let response = get().send()?.error_for_status()?;
    let etag = response.headers()[ETAG].clone();
    assert_eq!(response.headers()[ACCEPT_RANGES], "bytes");
    assert_eq!(
        response.headers()[CONTENT_DISPOSITION],
        "attachment; filename=\"batch.zip\""
    );
    let full = response.bytes()?;
    let resumed = get()
        .header(RANGE, "bytes=10-")
        .header(IF_RANGE, etag)
        .send()?;
    assert_eq!(resumed.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resumed.bytes()?[..], full[10..]);
    for range in ["bytes=-999999", "bytes=0-999999,999999-"] {
        let partial = get().header(RANGE, range).send()?;
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.bytes()?, full);
    }
    let multiple = get().header(RANGE, "bytes=0-3,10-13").send()?;
    assert_eq!(multiple.status(), StatusCode::PARTIAL_CONTENT);
    let kind = multiple.headers()["content-type"].to_str()?;
    let boundary = kind
        .strip_prefix("multipart/byteranges; boundary=")
        .unwrap();
    let mut expected = Vec::new();
    for (start, end) in [(0, 3), (10, 13)] {
        write!(expected, "--{boundary}\r\nContent-Type: application/zip\r\nContent-Range: bytes {start}-{end}/{}\r\n\r\n", full.len())?;
        expected.extend_from_slice(&full[start..=end]);
        expected.extend_from_slice(b"\r\n");
    }
    write!(expected, "--{boundary}--\r\n")?;
    assert_eq!(multiple.bytes()?.as_ref(), &expected);
    let archive = ZipArchive::new(Cursor::new(full))?;
    assert!(archive.file_names().any(|name| name == "dir1/test.txt"));
    assert!(!archive.file_names().any(|name| name == "dir1/test.html"));
    assert_eq!(
        client
            .get(download)
            .basic_auth("bob", Some("pass"))
            .send()?
            .status(),
        StatusCode::NOT_FOUND
    );

    let file = server.url().join("test.txt?download")?;
    let partial = client
        .get(file)
        .basic_auth("alice", Some("pass"))
        .header(RANGE, "bytes=8-")
        .send()?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.headers()[CONTENT_RANGE], "bytes 8-15/16");
    assert_eq!(
        partial.headers()[CONTENT_DISPOSITION],
        "attachment; filename=\"test.txt\""
    );
    assert_eq!(partial.text()?, "test.txt");
    Ok(())
}

#[rstest]
fn extraction_rejects_traversal_without_publishing(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let mut archive = ZipWriter::new(fs::File::create(server.path().join("unsafe.zip"))?);
    archive.start_file("inside.txt", SimpleFileOptions::default())?;
    archive.write_all(b"safe entry")?;
    archive.start_file("../outside.txt", SimpleFileOptions::default())?;
    archive.write_all(b"outside")?;
    archive.finish()?;
    let client = Client::new();
    let job = archive_job(
        &server,
        &client,
        json!({
            "operation": "extract", "path": "/unsafe.zip", "destination": "/unsafe",
        }),
        None,
    )?;
    assert_eq!(job["status"], "error", "{job}");
    assert!(!server.path().join("unsafe").exists());
    assert!(!server.path().join("outside.txt").exists());
    Ok(())
}

#[rstest]
fn upload_keeps_confirmed_bytes_after_interruption(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let client = Client::new();
    let start = response_json(json_request(
        client.post(api(&server, "uploads")),
        json!({
            "path": "/resume.bin", "size": 10,
        }),
    )?)?;
    let route = format!("uploads/{}", start["id"].as_str().unwrap());
    let url = api(&server, &route);
    let mut socket = TcpStream::connect(("localhost", server.port()))?;
    write!(socket, "PATCH {} HTTP/1.1\r\nHost: localhost\r\nUpload-Offset: 0\r\nContent-Length: 10\r\n\r\nabcde", url.path())?;
    socket.shutdown(std::net::Shutdown::Write)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut discarded = Vec::new();
    socket.read_to_end(&mut discarded)?;

    let partial = response_json(client.get(url.clone()).send()?)?;
    assert_eq!(partial["offset"], 5);
    assert!(!server.path().join("resume.bin").exists());
    let listing = client.get(server.url().join("?json")?).send()?.text()?;
    assert!(!listing.contains(".dufs-stage-"));
    let file = fs::read_dir(server.path())?
        .find_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.starts_with(".dufs-stage-").then_some(name)
        })
        .expect("there is a staged upload");
    assert!(!client
        .get(server.url().join(&file)?)
        .send()?
        .status()
        .is_success());
    let patch = |offset: u64| {
        client
            .request(Method::PATCH, url.clone())
            .header("upload-offset", offset)
            .body("fghij")
            .send()
    };
    assert_eq!(patch(0)?.status(), StatusCode::CONFLICT);
    assert_eq!(response_json(patch(5)?)?["offset"], 10);
    let complete = || {
        json_request(
            client.post(api(&server, &format!("{route}/complete"))),
            json!({"path": "/resume.bin"}),
        )
    };
    for attempt in ["first completion", "retry"] {
        let published = response_json(complete()?)?;
        assert_eq!(published["complete"], true, "{attempt}");
        assert_eq!(published["path"], "/resume.bin", "{attempt}");
    }
    assert_eq!(fs::read(server.path().join("resume.bin"))?, b"abcdefghij");
    Ok(())
}

#[test]
fn app_name_is_persistent_and_manifest_keeps_instance_id() -> Result<(), Error> {
    let root = tempfile::tempdir()?;
    let assets = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    fs::write(assets.path().join("index.html"), "<title>Workspace</title>")?;
    fs::create_dir(assets.path().join("__dufs-pwa"))?;
    fs::write(
        assets.path().join("__dufs-pwa/manifest.webmanifest"),
        r#"{"name":"Dufs Files","short_name":"Dufs Files","start_url":"../../","scope":"../../"}"#,
    )?;
    let port = port();
    let start = |prefix: &str| -> Result<_, Error> {
        let child = Command::new(assert_cmd::cargo::cargo_bin!())
            .arg(root.path())
            .args([
                "-b",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "--path-prefix",
                prefix,
                "--allow-upload",
            ])
            .arg("--assets")
            .arg(assets.path())
            .arg("--state-dir")
            .arg(state.path())
            .stdout(Stdio::null())
            .spawn()?;
        wait_for_port(port);
        Ok(child)
    };
    let run = |prefix, action: &dyn Fn() -> Result<(), Error>| -> Result<(), Error> {
        let mut child = start(prefix)?;
        let result = action();
        child.kill()?;
        child.wait()?;
        result
    };
    let client = Client::new();
    let url = format!("http://127.0.0.1:{port}/share");
    let manifest = format!(
        "{url}/__dufs_v{}__/__dufs-pwa/manifest.webmanifest",
        env!("CARGO_PKG_VERSION")
    );
    run("share", &|| {
        let response = json_request(
            client.put(format!("{url}/__dufs__/workspace/settings")),
            json!({"name": "备份 / NAS"}),
        )?;
        assert_eq!(response_json(response)?["name"], "备份 / NAS");
        let response = client.get(&manifest).send()?;
        assert_eq!(response.headers()["cache-control"], "no-cache");
        let data = response_json(response)?;
        assert_eq!(data["short_name"], "备份 / NAS");
        assert_eq!(data["id"], "/share/");
        Ok(())
    })?;
    run("share", &|| {
        assert_eq!(
            response_json(client.get(&manifest).send()?)?["name"],
            "备份 / NAS"
        );
        Ok(())
    })?;
    run("other", &|| {
        let manifest = manifest.replace("/share/", "/other/");
        let data = response_json(client.get(manifest).send()?)?;
        assert_eq!(data["name"], "Dufs Files");
        assert_eq!(data["id"], "/other/");
        Ok(())
    })?;
    Ok(())
}

fn archive_job(
    server: &TestServer,
    client: &Client,
    body: Value,
    user: Option<&str>,
) -> Result<Value, Error> {
    let mut start = client.post(api(server, "archives"));
    if let Some(user) = user {
        start = start.basic_auth(user, Some("pass"));
    }
    let created = response_json(json_request(start, body)?)?;
    wait_job(
        client,
        &api(
            server,
            &format!("archives/{}", created["id"].as_str().unwrap()),
        ),
        user,
    )
}

#[rstest]
fn workspace_honors_permission_overrides(
    #[with(&["--allow-upload", "--allow-archive", "--allow-search", "-a", "writer:pass@/:ro,/dir1:rw|editor:pass@/:rw,/dir1:ro,/result/doc:ro"])]
    server: TestServer,
) -> Result<(), Error> {
    let client = Client::new();
    for (user, writable) in [("writer", true), ("editor", false)] {
        let listing = response_json(
            client
                .get(server.url().join("?json&q=test.txt")?)
                .basic_auth(user, Some("pass"))
                .send()?,
        )?;
        let entry = listing["paths"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "dir1/test.txt")
            .unwrap();
        assert_eq!(entry["parent_allow_upload"], writable);
        assert_eq!(listing["allow_upload"], !writable);
    }
    for (user, dest, expected) in [
        ("writer", "/dir1/new", StatusCode::CREATED),
        ("writer", "/new", StatusCode::FORBIDDEN),
        ("editor", "/new", StatusCode::CREATED),
        ("editor", "/dir1/new", StatusCode::FORBIDDEN),
    ] {
        let response = json_request(
            client
                .post(api(&server, "uploads"))
                .basic_auth(user, Some("pass")),
            json!({"path":dest,"size":0}),
        )?;
        assert_eq!(response.status(), expected, "{user} {dest}");
    }
    // The directory entry is implicit in this ordinary project archive.
    let mut archive = ZipWriter::new(fs::File::create(server.path().join("project.zip"))?);
    archive.start_file("doc/notes.txt", SimpleFileOptions::default())?;
    archive.write_all(b"notes")?;
    archive.finish()?;
    let extract = |destination| json!({"operation":"extract","path":"/project.zip","destination":destination});
    let readonly = archive_job(&server, &client, extract("/result"), Some("editor"))?;
    assert_eq!(readonly["error"], "Forbidden");
    assert!(!server.path().join("result").exists());
    let writable = archive_job(&server, &client, extract("/dir1/result"), Some("writer"))?;
    assert_eq!(writable["status"], "complete", "{writable}");
    assert_eq!(
        fs::read(server.path().join("dir1/result/doc/notes.txt"))?,
        b"notes"
    );
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn overwriting_an_upload_preserves_existing_modes(
    #[with(&["--allow-upload", "--allow-delete"])] server: TestServer,
) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let client = Client::new();
    for (name, mode) in [("runner", 0o751), ("private", 0o600)] {
        let path = server.path().join(name);
        fs::write(&path, b"old")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        let target = json!({"path":name,"overwrite":true});
        let mut start = target.clone();
        start["size"] = json!(3);
        let session = response_json(json_request(client.post(api(&server, "uploads")), start)?)?;
        let route = format!("uploads/{}", session["id"].as_str().unwrap());
        client
            .patch(api(&server, &route))
            .header("upload-offset", 0)
            .body("new")
            .send()?
            .error_for_status()?;
        json_request(
            client.post(api(&server, &format!("{route}/complete"))),
            target,
        )?
        .error_for_status()?;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, mode);
        assert_eq!(fs::read(&path)?, b"new");
    }
    Ok(())
}

#[cfg(windows)]
#[rstest]
fn overwriting_an_upload_preserves_a_restricted_dacl(
    #[with(&["--allow-upload", "--allow-delete"])] server: TestServer,
) -> Result<(), Error> {
    use std::{ffi::CStr, io, os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::{
        Foundation::{LocalFree, ERROR_SUCCESS},
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorA,
                ConvertStringSecurityDescriptorToSecurityDescriptorA, GetNamedSecurityInfoW,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        },
    };
    struct Local<T>(*mut T);
    impl<T> Drop for Local<T> {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0.cast()) };
        }
    }
    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    let target = server.path().join("restricted");
    fs::write(&target, b"original")?;
    let path: Vec<_> = target.as_os_str().encode_wide().chain([0]).collect();
    let read_dacl = || -> Result<(bool, String), Error> {
        let mut sd = Local(ptr::null_mut());
        let mut text = Local(ptr::null_mut());
        unsafe {
            let status = GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd.0,
            );
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32).into());
            }
            check(ConvertSecurityDescriptorToStringSecurityDescriptorA(
                sd.0,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text.0,
                ptr::null_mut(),
            ))?;
            let sddl = CStr::from_ptr(text.0.cast()).to_str()?;
            let (flags, entries) = sddl
                .split_once('(')
                .ok_or("Expected a populated test DACL")?;
            Ok((flags.contains('P'), entries.to_owned()))
        }
    };
    let inherited = read_dacl()?;
    let mut sd = Local(ptr::null_mut());
    // Give the owner and SYSTEM full access and protect the file from inheritance.
    unsafe {
        check(ConvertStringSecurityDescriptorToSecurityDescriptorA(
            c"D:P(A;;FA;;;OW)(A;;FA;;;SY)".as_ptr().cast(),
            SDDL_REVISION_1,
            &mut sd.0,
            ptr::null_mut(),
        ))?;
        check(SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        ))?;
    }
    let expected = read_dacl()?;
    assert_ne!(expected, inherited);

    let client = Client::new();
    let route = json!({"path":"/restricted","overwrite":true});
    let mut start = route.clone();
    start["size"] = json!(0);
    let response = json_request(client.post(api(&server, "uploads")), start)?;
    if !expected.0 && response.status() == StatusCode::FORBIDDEN {
        // Filesystems that cannot reproduce this ACL must leave the original intact.
        assert_eq!(fs::read(&target)?, b"original");
    } else {
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "{}",
            response.text()?
        );
        let session = response_json(response)?;
        let complete = format!("uploads/{}/complete", session["id"].as_str().unwrap());
        let response = json_request(client.post(api(&server, &complete)), route)?;
        assert_eq!(response.status(), StatusCode::OK, "{}", response.text()?);
        assert!(fs::read(&target)?.is_empty());
    }
    assert_eq!(read_dacl()?, expected);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn tar_preserves_native_names_and_zip_reports_unsupported_names(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    use rustix::io::Errno;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let client = Client::new();
    let folder = server.path().join("legacy");
    fs::create_dir(&folder)?;
    let raw_name = OsStr::from_bytes(b"caf\xe9.txt");
    let data = b"data".as_slice();
    let name = match fs::File::create(folder.join(raw_name)) {
        Ok(mut file) => {
            file.write_all(data)?;
            raw_name
        }
        Err(err) => {
            let errno = Errno::from_io_error(&err);
            if !matches!(errno, Some(Errno::ILSEQ | Errno::INVAL)) {
                return Err(err.into());
            }
            // This volume rejects the name. It can still receive a TAR made elsewhere.
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(data.len() as u64);
            tar.append_data(&mut header, "first.txt", data)?;
            tar.append_data(&mut header, raw_name, data)?;
            fs::write(server.path().join("incoming.tar"), tar.into_inner()?)?;
            let contents = response_json(
                client
                    .get(api(&server, "archive-contents?path=/incoming.tar"))
                    .send()?,
            )?;
            assert_eq!(
                contents["entries"][1]["name"],
                raw_name.to_string_lossy().as_ref()
            );
            let job = archive_job(
                &server,
                &client,
                json!({"operation":"extract","path":"/incoming.tar","destination":"/unpacked"}),
                None,
            )?;
            assert_eq!(job["status"], "error", "{job}");
            assert!(!server.path().join("unpacked").try_exists()?);

            let unicode = OsStr::new("café.txt");
            fs::write(folder.join(unicode), data)?;
            unicode
        }
    };
    for (format, filename) in [
        ("zip", "pack.zip"),
        ("tar", "pack.tar"),
        ("tar_gz", "pack.tar.gz"),
    ] {
        let job = archive_job(
            &server,
            &client,
            json!({
                "operation":"create","base":"/","paths":["/legacy"],"directory":"/","name":filename,"format":format
            }),
            None,
        )?;
        if format == "zip" && name.to_str().is_none() {
            assert_eq!(job["status"], "error");
            assert!(job["error"].as_str().unwrap().contains("UTF-8"));
            assert!(!server.path().join(filename).exists());
            continue;
        }
        assert_eq!(job["status"], "complete", "{job}");
        let job = archive_job(
            &server,
            &client,
            json!({"operation":"extract","path":filename,"destination":format}),
            None,
        )?;
        assert_eq!(job["status"], "complete", "{job}");
        assert_eq!(
            fs::read(server.path().join(format).join("legacy").join(name))?,
            data
        );
    }
    Ok(())
}

#[rstest]
fn download_cache_limits_active_and_retained_output(
    #[with(&["--allow-archive", "--allow-upload", "--archive-cache-size", "3000"])]
    server: TestServer,
) -> Result<(), Error> {
    // A single-member TAR with a whole-second timestamp is exactly 2048 bytes.
    fs::set_times(
        server.path().join("test.txt"),
        fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH),
    )?;
    let client = Client::new();
    let spec = json!({"operation":"create","base":"/","paths":["/test.txt"],"name":"batch.tar","format":"tar"});
    let first = archive_job(&server, &client, spec.clone(), None)?;
    assert_eq!(first["status"], "complete", "{first}");
    let second = archive_job(&server, &client, spec.clone(), None)?;
    assert!(
        second["error"].as_str().unwrap().contains("cache is full"),
        "{second}"
    );
    let mut saved = spec.clone();
    saved["directory"] = json!("/");
    assert_eq!(
        archive_job(&server, &client, saved, None)?["status"],
        "complete"
    );
    client
        .delete(api(
            &server,
            &format!("archives/{}", first["id"].as_str().unwrap()),
        ))
        .send()?
        .error_for_status()?;
    assert_eq!(
        archive_job(&server, &client, spec, None)?["status"],
        "complete"
    );
    Ok(())
}

#[test]
fn restart_reclaims_only_abandoned_workspace_files() -> Result<(), Error> {
    let root = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let port = port();
    let client = Client::new();
    fs::create_dir(root.path().join("inbox"))?;
    fs::write(root.path().join("source.txt"), "source")?;
    let endpoint = Url::parse(&format!("http://127.0.0.1:{port}/__dufs__/workspace/"))?;
    let run = |action: &dyn Fn(u32) -> Result<(), Error>| -> Result<(), Error> {
        let mut process = Command::new(assert_cmd::cargo::cargo_bin!())
            .arg(root.path())
            .args([
                "-b",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "--allow-upload",
                "--allow-archive",
                "--state-dir",
            ])
            .arg(state.path())
            .stdout(Stdio::null())
            .spawn()?;
        wait_for_port(port);
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(process.id())));
        process.kill()?;
        process.wait()?;
        result.unwrap()
    };
    run(&|_pid| {
        json_request(
            client.post(endpoint.join("uploads")?),
            json!({"path":"/inbox/incomplete.txt","size":8}),
        )?
        .error_for_status()?;
        let job = response_json(json_request(
            client.post(endpoint.join("archives")?),
            json!({
                "operation":"create","base":"/","paths":["/source.txt"],"name":"out.zip","format":"zip"
            }),
        )?)?;
        let ready = wait_job(
            &client,
            &endpoint.join(&format!("archives/{}", job["id"].as_str().unwrap()))?,
            None,
        )?;
        assert_eq!(ready["download"], true, "{ready}");
        #[cfg(target_os = "linux")]
        for fd in fs::read_dir(format!("/proc/{_pid}/fd"))? {
            use std::os::unix::fs::MetadataExt;
            let fd = fd?.path();
            if let Ok(path) = fs::read_link(&fd) {
                if path.starts_with(state.path()) {
                    // On casefolded ext4, /proc can append " (deleted)" to a live lease.
                    let opened = fs::metadata(&fd)?;
                    let lease = fs::metadata(path.with_file_name("lease"))?;
                    assert_eq!(
                        (opened.dev(), opened.ino()),
                        (lease.dev(), lease.ino()),
                        "retained open file {path:?}"
                    );
                }
            }
        }
        Ok(())
    })?;
    fs::rename(root.path().join("inbox"), root.path().join("prior-inbox"))?;
    fs::write(
        root.path().join("inbox"),
        "new file at the old directory name",
    )?;
    let stages = || -> Result<Vec<_>, std::io::Error> {
        fs::read_dir(root.path().join("prior-inbox"))?
            .filter_map(|entry| match entry {
                Ok(entry)
                    if entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".dufs-stage-") =>
                {
                    Some(Ok(entry.path()))
                }
                Ok(_) => None,
                Err(err) => Some(Err(err)),
            })
            .collect()
    };
    assert_eq!(stages()?.len(), 1);
    let state_files = || {
        walkdir::WalkDir::new(state.path())
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file())
            .count()
    };
    assert!(state_files() >= 4);
    let unrelated = root.path().join("prior-inbox/.dufs-stage-unrelated");
    fs::create_dir(&unrelated)?;
    run(&|_| {
        assert_eq!(stages()?.as_slice(), std::slice::from_ref(&unrelated));
        assert_eq!(state_files(), 1, "only the registry lock remains");
        assert_eq!(fs::read(root.path().join("source.txt"))?, b"source");
        Ok(())
    })
}

#[rstest]
#[case("tar")]
#[case("tar.gz")]
fn git_global_header_and_sparse_member_survive_pagination(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
    #[case] extension: &str,
) -> Result<(), Error> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::XGlobalHeader);
    let global = b"19 comment=project\n"; // A Git archive's commit comment.
    header.set_size(global.len() as u64);
    tar.append_data(&mut header, "pax_global_header", &global[..])?;
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(1);
    for i in 0..250 {
        tar.append_data(&mut header, format!("file-{i}"), &b"x"[..])?;
    }
    tar.append_pax_extensions([
        ("GNU.sparse.major", &b"1"[..]),
        ("GNU.sparse.minor", b"0"),
        ("GNU.sparse.name", b"disk.img"),
        ("GNU.sparse.realsize", b"65536"),
    ])?;
    let mut data = b"2\n0\n4\n65532\n4\n".to_vec();
    data.resize(512, 0);
    data.extend_from_slice(b"headtail");
    header.set_size(data.len() as u64);
    tar.append_data(&mut header, "GNUSparseFile.1/disk.img", &data[..])?;
    let bytes = tar.into_inner()?;
    let name = format!("project.{extension}");
    let path = server.path().join(&name);
    if extension == "tar.gz" {
        let mut gzip =
            flate2::write::GzEncoder::new(fs::File::create(path)?, flate2::Compression::fast());
        gzip.write_all(&bytes)?;
        gzip.finish()?;
    } else {
        fs::write(path, bytes)?;
    }
    let client = Client::new();
    let contents = api(&server, "archive-contents");
    let page = |offset: usize| {
        let mut url = contents.clone();
        url.query_pairs_mut()
            .append_pair("path", &name)
            .append_pair("offset", &offset.to_string());
        response_json(client.get(url).send()?)
    };
    let first = page(0)?;
    assert_eq!(first["entries"][0]["name"], "file-0");
    assert_eq!(first["entries"][249]["name"], "file-249");
    assert_eq!(first["next_offset"], 250);
    let second = page(250)?;
    assert!(second["next_offset"].is_null());
    assert_eq!(
        second["entries"],
        json!([{"name":"disk.img","size":65536,"kind":"file"}])
    );
    let job = archive_job(
        &server,
        &client,
        json!({"operation":"extract", "path":name, "destination":"out"}),
        None,
    )?;
    assert_eq!(job["status"], "complete", "{job}");
    let mut expected = vec![0; 65536];
    expected[..4].copy_from_slice(b"head");
    expected[65532..].copy_from_slice(b"tail");
    assert_eq!(fs::read(server.path().join("out/disk.img"))?, expected);
    assert!(!server.path().join("out/pax_global_header").exists());
    Ok(())
}

#[rstest]
fn pre_epoch_zip_member_can_be_downloaded_and_resumed(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let date = -157_766_400i32;
    let mut timestamp = vec![1u8];
    timestamp.extend_from_slice(&date.to_le_bytes());
    let mut opts = SimpleFileOptions::default().into_full_options();
    opts.add_extra_data(0x5455, timestamp, false)?;
    let mut zip = ZipWriter::new(fs::File::create(server.path().join("history.zip"))?);
    zip.start_file("minutes.txt", opts)?;
    zip.write_all(b"meeting minutes")?;
    zip.finish()?;
    let client = Client::new();
    let job = archive_job(
        &server,
        &client,
        json!({"operation":"extract","path":"history.zip","destination":"history"}),
        None,
    )?;
    assert_eq!(job["status"], "complete", "{job}");
    assert_eq!(
        server
            .path()
            .join("history/minutes.txt")
            .metadata()?
            .modified()?,
        SystemTime::UNIX_EPOCH - Duration::from_secs(date.unsigned_abs().into())
    );
    let url = server.url().join("history/minutes.txt")?;
    let head = client.head(url.clone()).send()?.error_for_status()?;
    assert!(head.headers().get("last-modified").is_none());
    let tag = head.headers()[ETAG].clone();
    let get = client.get(url.clone()).send()?.error_for_status()?;
    assert_eq!(get.text()?, "meeting minutes");
    let part = client
        .get(url)
        .header(RANGE, "bytes=8-")
        .header(IF_RANGE, tag)
        .send()?;
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.text()?, "minutes");
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn moving_the_upload_folder_preserves_progress(
    #[with(&["--allow-upload", "--allow-delete"])] server: TestServer,
) -> Result<(), Error> {
    let client = Client::new();
    let start = response_json(json_request(
        client.post(api(&server, "uploads")),
        json!({"path":"dir1/new.bin","size":3}),
    )?)?;
    let route = format!("uploads/{}", start["id"].as_str().unwrap());
    let url = api(&server, &route);
    client
        .patch(url.clone())
        .header("upload-offset", 0)
        .body("abc")
        .send()?
        .error_for_status()?;
    client
        .request(Method::from_bytes(b"MOVE")?, server.url().join("dir1")?)
        .header("destination", server.url().join("moved")?.as_str())
        .send()?
        .error_for_status()?;
    fs::create_dir(server.path().join("dir1"))?;
    assert_eq!(response_json(client.get(url.clone()).send()?)?["offset"], 3);
    let complete = || {
        json_request(
            client.post(api(&server, &format!("{route}/complete"))),
            json!({"path":"dir1/new.bin"}),
        )
    };
    assert_eq!(complete()?.status(), StatusCode::CONFLICT);
    assert!(!server.path().join("dir1/new.bin").exists());
    assert!(!server.path().join("moved/new.bin").exists());
    client.delete(url).send()?.error_for_status()?;
    assert!(!fs::read_dir(server.path().join("moved"))?.any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".dufs-stage-")));
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn archive_reports_selected_folders_containing_symlinks(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    std::os::unix::fs::symlink("test.txt", server.path().join("dir1/current.txt"))?;
    let result = archive_job(
        &server,
        &Client::new(),
        json!({"operation":"create","base":"/","paths":["dir1"],"name":"docs.zip","format":"zip","directory":"/"}),
        None,
    )?;
    assert_eq!(result["status"], "error");
    let error = result["error"].as_str().unwrap();
    assert!(
        error.contains("symbolic link") && error.contains("current.txt"),
        "{error}"
    );
    assert!(!server.path().join("docs.zip").exists());
    Ok(())
}

#[rstest]
fn case_variants_use_the_permissions_of_the_actual_directory(
    #[with(&["--allow-upload", "--allow-archive", "-a", "editor:pass@/:rw,/dir1:ro,/result/doc:ro"])]
    server: TestServer,
) -> Result<(), Error> {
    let alias = server.path().join("DIR1");
    let insensitive = alias.try_exists()?;
    if !insensitive {
        fs::create_dir(&alias)?;
    }
    let client = Client::new();
    let upload = |path: &str| {
        json_request(
            client
                .post(api(&server, "uploads"))
                .basic_auth("editor", Some("pass")),
            json!({"path":path, "size":0}),
        )
    };
    assert_eq!(upload("dir1/new")?.status(), StatusCode::FORBIDDEN);
    let expected = if insensitive {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::CREATED
    };
    assert_eq!(upload("DIR1/new")?.status(), expected);
    let put = client
        .put(server.url().join("DIR1/webdav.txt")?)
        .basic_auth("editor", Some("pass"))
        .body("test")
        .send()?;
    assert_eq!(put.status(), expected);
    if insensitive {
        // The archive creates both components below a destination that does not yet exist.
        let mut archive = ZipWriter::new(fs::File::create(server.path().join("project.zip"))?);
        archive.start_file("DOC/notes.txt", SimpleFileOptions::default())?;
        archive.write_all(b"notes")?;
        archive.finish()?;
        let result = archive_job(
            &server,
            &client,
            json!({"operation":"extract","path":"project.zip","destination":"result"}),
            Some("editor"),
        )?;
        assert_eq!(result["error"], "Forbidden");
        assert!(!server.path().join("result").exists());
    }
    Ok(())
}

#[rstest]
fn unknown_sparse_format_fails_before_publishing(
    #[with(&["--allow-archive", "--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let mut archive = tar::Builder::new(fs::File::create(server.path().join("future.tar"))?);
    archive.append_pax_extensions([
        ("GNU.sparse.major", &b"2"[..]),
        ("GNU.sparse.minor", b"0"),
        ("GNU.sparse.realsize", b"1024"),
        ("GNU.sparse.name", b"image"),
    ])?;
    let mut header = tar::Header::new_ustar();
    header.set_size(5);
    archive.append_data(&mut header, "storage", &b"bytes"[..])?;
    archive.finish()?;
    drop(archive);
    let client = Client::new();
    let mut url = api(&server, "archive-contents");
    url.query_pairs_mut().append_pair("path", "future.tar");
    assert_eq!(client.get(url).send()?.status(), StatusCode::BAD_REQUEST);
    let job = archive_job(
        &server,
        &client,
        json!({"operation":"extract","path":"future.tar","destination":"result"}),
        None,
    )?;
    assert_eq!(job["status"], "error");
    assert!(!server.path().join("result").exists());
    Ok(())
}
