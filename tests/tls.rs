mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use predicates::str::contains;
use reqwest::blocking::ClientBuilder;
use rstest::rstest;

use crate::fixtures::port;

/// Can start the server with TLS and receive encrypted responses.
#[rstest]
#[case(server(&[
        "--tls-cert", "tests/data/cert.pem",
        "--tls-key", "tests/data/key_pkcs8.pem",
]))]
#[case(server(&[
        "--tls-cert", "tests/data/cert.pem",
        "--tls-key", "tests/data/key_pkcs1.pem",
]))]
#[case(server(&[
        "--tls-cert", "tests/data/cert_ecdsa.pem",
        "--tls-key", "tests/data/key_ecdsa.pem",
]))]
fn tls_works(#[case] server: TestServer) -> Result<(), Error> {
    let client = ClientBuilder::new()
        .tls_danger_accept_invalid_certs(true)
        .build()?;
    let resp = client.get(server.url()).send()?.error_for_status()?;
    assert_resp_paths!(resp);
    Ok(())
}

#[rstest]
#[case::missing_cert("wrong", "tests/data/key_pkcs8.pem", "cert")]
#[case::missing_key("tests/data/cert.pem", "wrong", "key")]
fn missing_tls_file(port: u16, #[case] cert: &str, #[case] key: &str, #[case] kind: &str) {
    assert_cmd::cargo::cargo_bin_cmd!()
        .args([
            "--tls-cert",
            cert,
            "--tls-key",
            key,
            "--port",
            &port.to_string(),
        ])
        .assert()
        .failure()
        .stderr(contains(format!("Failed to load {kind} file at `wrong`")));
}
