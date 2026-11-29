mod fixtures;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

const HEALTH_CHECK_PATH: &str = "__dufs__/health";
const HEALTH_CHECK_RESPONSE: &str = r#"{"status":"OK"}"#;

#[rstest]
#[case::root(server(&[] as &[&str]), "/")]
#[case::authenticated_instance(server(&["--auth", "user:pass@/:rw", "-A"]), "/")]
#[case::path_prefix(server(&["--path-prefix", "xyz"]), "/xyz/")]
fn health_check(#[case] server: TestServer, #[case] base: &str) -> Result<(), Error> {
    let resp = reqwest::blocking::get(server.url().join(&format!("{base}{HEALTH_CHECK_PATH}"))?)?;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text()?, HEALTH_CHECK_RESPONSE);
    Ok(())
}
