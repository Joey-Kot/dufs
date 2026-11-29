mod fixtures;
mod utils;

use assert_fs::fixture::TempDir;
use fixtures::{port, server, tmpdir, wait_for_port, Error, TestServer, DIR_ASSETS};
use reqwest::blocking::Client;
use rstest::rstest;
use std::process::{Command, Stdio};

#[rstest]
#[case::root(server(&[] as &[&str]), "/")]
#[case::prefixed(server(&["--path-prefix", "xyz"]), "/xyz/")]
fn index_links_to_served_assets(
    #[case] server: TestServer,
    #[case] base: &str,
) -> Result<(), Error> {
    let client = Client::new();
    let root = server.url().join(base)?;
    let html = client
        .get(root.clone())
        .send()?
        .error_for_status()?
        .text()?;
    let assets = root.join(&format!("__dufs_v{}__/", env!("CARGO_PKG_VERSION")))?;
    for (name, attribute, mime) in [
        ("index.js", "src", "application/javascript; charset=UTF-8"),
        ("index.css", "href", "text/css; charset=UTF-8"),
        ("favicon.ico", "href", "image/x-icon"),
    ] {
        let url = assets.join(name)?;
        let link = format!(r#"{attribute}="{}""#, url.path());
        assert!(html.contains(&link), "missing {link}");
        let resp = client.get(url).send()?;
        assert_eq!(resp.status(), 200, "{name}");
        assert_eq!(resp.headers()["content-type"], mime, "{name}");
    }
    Ok(())
}

#[rstest]
fn assets_override(tmpdir: TempDir, port: u16) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .arg("--assets")
        .arg(tmpdir.join(DIR_ASSETS))
        .stdout(Stdio::piped())
        .spawn()?;

    wait_for_port(port);

    let url = format!("http://localhost:{port}");
    let resp = reqwest::blocking::get(&url)?;
    assert!(resp.text()?.starts_with(&format!(
        "/__dufs_v{}__/index.js;<template id=\"index-data\">",
        env!("CARGO_PKG_VERSION")
    )));
    let resp = reqwest::blocking::get(&url)?;
    assert_resp_paths!(resp);

    child.kill()?;
    Ok(())
}

#[rstest]
fn assets_override_not_found_page(tmpdir: TempDir, port: u16) -> Result<(), Error> {
    let not_found_html = "<html><body>custom 404 page</body></html>";
    std::fs::write(
        tmpdir.join(format!("{}404.html", DIR_ASSETS)),
        not_found_html,
    )?;

    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path())
        .arg("-p")
        .arg(port.to_string())
        .arg("--assets")
        .arg(tmpdir.join(DIR_ASSETS))
        .stdout(Stdio::piped())
        .spawn()?;

    wait_for_port(port);

    let url = format!("http://localhost:{port}/missing-path");
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text()?, not_found_html);

    let url = format!("http://localhost:{port}/missing-path?noscript");
    let resp = reqwest::blocking::get(&url)?;
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.text()?, "Not Found");

    child.kill()?;
    Ok(())
}
