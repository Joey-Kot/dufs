mod fixtures;

use chrono::{DateTime, Duration};
use fixtures::{server, Error, TestServer};
use reqwest::blocking::Client;
use reqwest::header::{
    ETAG, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_UNMODIFIED_SINCE, LAST_MODIFIED,
};
use reqwest::StatusCode;
use rstest::rstest;

#[rstest]
fn get_file_with_date_conditions(server: TestServer) -> Result<(), Error> {
    let client = Client::new();
    let url = server.url().join("index.html")?;
    let head = client.head(url.clone()).send()?.error_for_status()?;
    let modified = DateTime::parse_from_rfc2822(head.headers()[LAST_MODIFIED].to_str()?)?;
    for (header, days, expected) in [
        (IF_UNMODIFIED_SINCE, 1, StatusCode::OK),
        (IF_UNMODIFIED_SINCE, 0, StatusCode::OK),
        (IF_UNMODIFIED_SINCE, -1, StatusCode::PRECONDITION_FAILED),
        (IF_MODIFIED_SINCE, 1, StatusCode::NOT_MODIFIED),
        (IF_MODIFIED_SINCE, 0, StatusCode::NOT_MODIFIED),
        (IF_MODIFIED_SINCE, -1, StatusCode::OK),
    ] {
        let date = (modified + Duration::days(days)).format("%a, %d %b %Y %T GMT");
        let resp = client
            .get(url.clone())
            .header(&header, date.to_string())
            .send()?;
        assert_eq!(resp.status(), expected, "{header} {date}");
    }
    Ok(())
}

#[rstest]
fn get_file_with_etag_conditions(server: TestServer) -> Result<(), Error> {
    let client = Client::new();
    let url = server.url().join("index.html")?;
    let head = client.head(url.clone()).send()?.error_for_status()?;
    let etag = head.headers()[ETAG].to_str()?;
    let malformed = format!("{etag}1234");
    for (header, tag, expected) in [
        (IF_MATCH, etag, StatusCode::OK),
        (IF_MATCH, r#""other""#, StatusCode::PRECONDITION_FAILED),
        (IF_MATCH, &malformed, StatusCode::PRECONDITION_FAILED),
        (IF_NONE_MATCH, etag, StatusCode::NOT_MODIFIED),
        (IF_NONE_MATCH, r#""other""#, StatusCode::OK),
        (IF_NONE_MATCH, &malformed, StatusCode::OK),
    ] {
        let resp = client.get(url.clone()).header(&header, tag).send()?;
        assert_eq!(resp.status(), expected, "{header} {tag}");
    }
    Ok(())
}
