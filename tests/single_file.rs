//! Run file server with different args

mod fixtures;

use assert_fs::fixture::TempDir;
use fixtures::{port, tmpdir, wait_for_port, Error};
use rstest::rstest;
use std::process::{Command, Stdio};

#[rstest]
#[case::root(&[], &[("/", 200), ("/index.html", 200)])]
#[case::prefixed(&["--path-prefix", "xyz"], &[("/xyz", 200), ("/xyz/", 200), ("/xyz/index.html", 200), ("/", 400)])]
fn single_file(
    tmpdir: TempDir,
    port: u16,
    #[case] args: &[&str],
    #[case] routes: &[(&str, u16)],
) -> Result<(), Error> {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!())
        .arg(tmpdir.path().join("index.html"))
        .arg("-p")
        .arg(port.to_string())
        .args(args)
        .stdout(Stdio::null())
        .spawn()?;

    wait_for_port(port);
    for &(path, status) in routes {
        let resp = reqwest::blocking::get(format!("http://localhost:{port}{path}"))?;
        assert_eq!(resp.status(), status, "{path}");
        if status == 200 {
            assert_eq!(resp.text()?, "This is index.html", "{path}");
        }
    }

    child.kill()?;
    child.wait()?;
    Ok(())
}
