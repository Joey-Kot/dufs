mod fixtures;
mod utils;

use fixtures::{server, Error, TestServer};
use rstest::rstest;

#[rstest]
fn listings_and_search_results_sort_by_name(
    #[with(&["--allow-search"])] server: TestServer,
) -> Result<(), Error> {
    let url = server.url().join("content-types/")?;
    for (query, expected) in [
        (
            "",
            &["bin", "bin.tar", "file", "file-gbk.txt", "file-utf8.txt"][..],
        ),
        ("q=file&", &["file", "file-gbk.txt", "file-utf8.txt"]),
    ] {
        let paths = |order: &str| -> Result<Vec<String>, Error> {
            let resp = reqwest::blocking::get(format!("{url}?{query}sort=name&order={order}"))?;
            Ok(
                utils::retrieve_index_paths(&resp.error_for_status()?.text()?)
                    .into_iter()
                    .collect(),
            )
        };
        assert_eq!(paths("asc")?, expected, "ascending {query:?}");
        let descending: Vec<_> = expected.iter().copied().rev().collect();
        assert_eq!(paths("desc")?, descending, "descending {query:?}");
    }
    Ok(())
}
