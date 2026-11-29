//! Run file server with different args

mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn path_prefix_serves_directories_and_files(
    #[with(&["--path-prefix", "xyz"])] server: TestServer,
) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url().join("xyz")?)?;
    assert_resp_paths!(resp);
    let resp = reqwest::blocking::get(server.url().join("xyz/index.html")?)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, "This is index.html");
    Ok(())
}

#[rstest]
fn path_prefix_must_match_a_whole_component(
    #[with(&["--path-prefix", "xyz"])] server: TestServer,
) -> Result<(), Error> {
    for path in ["xyzpublic.txt", "xyzevil/public.txt"] {
        let resp = reqwest::blocking::get(server.url().join(path)?)?;
        assert_eq!(resp.status(), 400, "{path}");
    }
    Ok(())
}

#[rstest]
fn path_prefix_propfind(
    #[with(&["--path-prefix", "xyz"])] server: TestServer,
) -> Result<(), Error> {
    let resp = fetch!(b"PROPFIND", format!("{}{}", server.url(), "xyz")).send()?;
    let text = resp.text()?;
    assert!(text.contains("<D:href>/xyz/</D:href>"));
    Ok(())
}
