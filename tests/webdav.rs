mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer, FILES};
use rstest::rstest;
use xml::escape::escape_str_pcdata;

#[cfg(unix)]
use assert_fs::{fixture::TempDir, prelude::*};
#[cfg(unix)]
use fixtures::tmpdir;
#[cfg(unix)]
use std::os::unix::fs::symlink;

#[rstest]
fn propfind_dir(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:displayname>dir1</D:displayname>"));
    for f in FILES {
        assert!(body.contains(&format!("<D:href>/dir1/{}</D:href>", utils::encode_uri(f))));
        assert!(body.contains(&format!(
            "<D:displayname>{}</D:displayname>",
            escape_str_pcdata(f)
        )));
    }
    Ok(())
}

#[rstest]
fn propfind_dir_depth0(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "0")
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/dir1/</D:href>"));
    assert!(body.contains("<D:displayname>dir1</D:displayname>"));
    assert_eq!(
        body.lines()
            .filter(|v| *v == "<D:status>HTTP/1.1 200 OK</D:status>")
            .count(),
        1
    );
    Ok(())
}

#[rstest]
fn propfind_dir_depth2(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}dir1", server.url()))
        .header("depth", "2")
        .send()?;
    assert_eq!(resp.status(), 400);
    let body = resp.text()?;
    assert_eq!(body, "Invalid depth: only 0 and 1 are allowed.");
    Ok(())
}

#[rstest]
fn propfind_404(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn propfind_double_slash(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", server.url()).send()?;
    assert_eq!(resp.status(), 207);
    Ok(())
}

#[rstest]
fn propfind_file(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    assert!(body.contains("<D:displayname>test.html</D:displayname>"));
    assert_eq!(
        body.lines()
            .filter(|v| *v == "<D:status>HTTP/1.1 200 OK</D:status>")
            .count(),
        1
    );
    Ok(())
}

#[rstest]
fn proppatch_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:dufs:test">
  <D:set><D:prop><Z:color>blue</Z:color></D:prop></D:set>
</D:propertyupdate>"#;
    let url = format!("{}test.html", server.url());
    let resp = fetch!(b"PROPPATCH", &url).body(body.to_string()).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    assert!(body.contains("HTTP/1.1 200 OK"));

    let resp = fetch!(b"PROPFIND", url).send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("<P:color xmlns:P=\"urn:dufs:test\">blue</P:color>"));

    let remove_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:dufs:test">
  <D:remove><D:prop><Z:color/></D:prop></D:remove>
</D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(remove_body.to_string())
        .send()?;
    assert_eq!(resp.status(), 207);
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    assert!(!resp.text()?.contains("urn:dufs:test"));

    let atomic_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:dufs:test">
  <D:set><D:prop><Z:color>blue</Z:color><D:displayname>renamed</D:displayname></D:prop></D:set>
</D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(atomic_body.to_string())
        .send()?;
    assert_eq!(resp.status(), 207);
    let body = resp.text()?;
    assert!(body.contains("HTTP/1.1 403 Forbidden"));
    assert!(body.contains("HTTP/1.1 424 Failed Dependency"));
    let resp = fetch!(b"PROPFIND", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 207);
    assert!(!resp.text()?.contains("urn:dufs:test"));
    Ok(())
}

#[rstest]
fn proppatch_body_too_large(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let body = format!(
        r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:dufs:test"><D:set><D:prop><Z:value>{}</Z:value></D:prop></D:set></D:propertyupdate>"#,
        "x".repeat(65536)
    );
    let resp = fetch!(b"PROPPATCH", format!("{}test.html", server.url()))
        .body(body)
        .send()?;
    assert_eq!(resp.status(), 413);
    Ok(())
}

#[rstest]
fn proppatch_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"PROPPATCH", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn mkcol_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url())).send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn mkcol_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}newdir", server.url())).send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn mkcol_already_exists(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"MKCOL", format!("{}dir1", server.url())).send()?;
    assert_eq!(resp.status(), 405);
    Ok(())
}

#[rstest]
fn copy_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn copy_dir(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}dir-copy", server.url());
    let resp = fetch!(b"COPY", format!("{}dir1", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(format!("{new_url}/test.html"))?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn copy_dir_replaces_existing_destination(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let destination = format!("{}dir2", server.url());
    let extra_file = format!("{destination}/only-in-destination.txt");
    let resp = fetch!(b"PUT", &extra_file).body(b"old".to_vec()).send()?;
    assert_eq!(resp.status(), 201);

    let resp = fetch!(b"COPY", format!("{}dir1", server.url()))
        .header("Destination", &destination)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(extra_file)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn copy_dir_rejects_external_symlink(
    #[with(&["-A"])] server: TestServer,
    tmpdir: TempDir,
) -> Result<(), Error> {
    let secret = tmpdir.child("secret.txt");
    secret.write_str("secret")?;
    symlink(secret.path(), server.path().join("dir1/leak.txt"))?;
    let destination = format!("{}dir2", server.url());
    let keep_file = format!("{destination}/keep.txt");
    let resp = fetch!(b"PUT", &keep_file).body(b"keep".to_vec()).send()?;
    assert_eq!(resp.status(), 201);

    let resp = fetch!(b"COPY", format!("{}dir1", server.url()))
        .header("Destination", &destination)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(keep_file)?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[cfg(unix)]
#[rstest]
fn copy_rejects_in_root_directory_symlink(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    symlink(server.path().join("dir1"), server.path().join("linked-dir"))?;

    let new_url = format!("{}dir-copy", server.url());
    let resp = fetch!(b"COPY", format!("{}linked-dir", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn copy_does_not_overwrite_when_disabled(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", format!("{}index.html", server.url()))
        .header("Overwrite", "F")
        .send()?;
    assert_eq!(resp.status(), 412);
    Ok(())
}

#[rstest]
fn copy_existing_destination_not_allow_delete(
    #[with(&["--allow-upload"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"COPY", format!("{}dir1", server.url()))
        .header("Destination", format!("{}dir2", server.url()))
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn copy_replaces_destination_properties(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let destination = format!("{}index.html", server.url());
    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:dufs:test"><D:set><D:prop><Z:color>blue</Z:color></D:prop></D:set></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", &destination)
        .body(body.to_string())
        .send()?;
    assert_eq!(resp.status(), 207);

    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &destination)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = fetch!(b"PROPFIND", destination).send()?;
    assert_eq!(resp.status(), 207);
    assert!(!resp.text()?.contains("urn:dufs:test"));
    Ok(())
}

#[rstest]
fn copy_not_allow_upload(server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}test.html", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn copy_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"COPY", format!("{}404", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn move_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = reqwest::blocking::get(new_url)?;
    assert_eq!(resp.status(), 200);
    let resp = reqwest::blocking::get(origin_url)?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn move_replaces_destination_properties(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let destination = format!("{}index.html", server.url());
    let body = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:dufs:test"><D:set><D:prop><Z:color>blue</Z:color></D:prop></D:set></D:propertyupdate>"#;
    let resp = fetch!(b"PROPPATCH", &destination)
        .body(body.to_string())
        .send()?;
    assert_eq!(resp.status(), 207);

    let resp = fetch!(b"MOVE", format!("{}test.html", server.url()))
        .header("Destination", &destination)
        .send()?;
    assert_eq!(resp.status(), 204);
    let resp = fetch!(b"PROPFIND", destination).send()?;
    assert_eq!(resp.status(), 207);
    assert!(!resp.text()?.contains("urn:dufs:test"));
    Ok(())
}

#[rstest]
fn move_not_allow_upload(#[with(&["--allow-delete"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn move_not_allow_delete(#[with(&["--allow-upload"])] server: TestServer) -> Result<(), Error> {
    let origin_url = format!("{}test.html", server.url());
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", &origin_url)
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 403);
    Ok(())
}

#[rstest]
fn move_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let new_url = format!("{}test2.html", server.url());
    let resp = fetch!(b"MOVE", format!("{}404", server.url()))
        .header("Destination", &new_url)
        .send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn lock_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}test.html", server.url())).send()?;
    assert_eq!(resp.status(), 200);
    let body = resp.text()?;
    assert!(body.contains("<D:href>/test.html</D:href>"));
    Ok(())
}

#[rstest]
fn lock_rejects_invalid_depth(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}dir1", server.url()))
        .header("Depth", "1")
        .send()?;
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.text()?,
        "Invalid Depth: only 0 and infinity are allowed."
    );
    Ok(())
}

#[rstest]
fn depth_zero_lock_can_coexist_with_child_lock(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let child = format!("{}dir1/test.html", server.url());
    let resp = fetch!(b"LOCK", child).send()?;
    assert_eq!(resp.status(), 200);

    let resp = fetch!(b"LOCK", format!("{}dir1", server.url()))
        .header("Depth", "0")
        .send()?;
    assert_eq!(resp.status(), 200);
    Ok(())
}

#[rstest]
fn lock_blocks_writes_until_released(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.html", server.url());
    let resp = fetch!(b"LOCK", &url).send()?;
    assert_eq!(resp.status(), 200);
    let token = resp
        .headers()
        .get("lock-token")
        .ok_or_else(|| std::io::Error::other("missing lock token"))?
        .to_str()?
        .to_string();

    let resp = fetch!(b"PUT", &url).body(b"locked".to_vec()).send()?;
    assert_eq!(resp.status(), 423);

    let resp = fetch!(b"PUT", &url)
        .header("If", format!("({token})"))
        .body(b"updated".to_vec())
        .send()?;
    assert_eq!(resp.status(), 201);

    let resp = fetch!(b"UNLOCK", &url).header("Lock-Token", token).send()?;
    assert_eq!(resp.status(), 204);
    let resp = fetch!(b"PUT", &url).body(b"unlocked".to_vec()).send()?;
    assert_eq!(resp.status(), 201);
    Ok(())
}

#[rstest]
fn multiple_lock_tokens_authorize_collection_delete(
    #[with(&["-A"])] server: TestServer,
) -> Result<(), Error> {
    let first_url = format!("{}dir1/test.html", server.url());
    let first = fetch!(b"LOCK", &first_url).send()?;
    let first_token = first
        .headers()
        .get("lock-token")
        .ok_or_else(|| std::io::Error::other("missing lock token"))?
        .to_str()?
        .to_string();
    let second_url = format!("{}dir1/test.txt", server.url());
    let second = fetch!(b"LOCK", &second_url).send()?;
    let second_token = second
        .headers()
        .get("lock-token")
        .ok_or_else(|| std::io::Error::other("missing lock token"))?
        .to_str()?
        .to_string();

    let resp = fetch!(b"DELETE", format!("{}dir1", server.url()))
        .header("If", format!("({first_token}) ({second_token})"))
        .send()?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn lock_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"LOCK", format!("{}404", server.url())).send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}

#[rstest]
fn unlock_file(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let url = format!("{}test.html", server.url());
    let resp = fetch!(b"LOCK", &url).send()?;
    let token = resp
        .headers()
        .get("lock-token")
        .ok_or_else(|| std::io::Error::other("missing lock token"))?
        .to_str()?
        .to_string();
    let resp = fetch!(b"UNLOCK", &url).header("Lock-Token", token).send()?;
    assert_eq!(resp.status(), 204);
    Ok(())
}

#[rstest]
fn unlock_file_404(#[with(&["-A"])] server: TestServer) -> Result<(), Error> {
    let resp = fetch!(b"UNLOCK", format!("{}404", server.url()))
        .header("Lock-Token", "<opaquelocktoken:missing>")
        .send()?;
    assert_eq!(resp.status(), 404);
    Ok(())
}
