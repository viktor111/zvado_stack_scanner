//! Choosing the pages that are not there to ask a site for.
//!
//! A page that loads says what its author wanted said. The answer to a
//! request that nothing was written for comes from deeper in: the framework's
//! own page for what it cannot find, which few sites replace, and the headers
//! the server puts on a refusal.
//!
//! Where the page is one place to ask. The paths the site's own API answers
//! under are others, and often better ones: behind a proxy, `/api` goes to a
//! different program than the page came from.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use reqwest::Url;

use crate::apis;
use crate::detect::file_name;
use crate::snapshot::Script;

/// The name asked for, which no site has a page for. It says who is asking,
/// for whoever reads the site's logs.
pub const MISSING: &str = "zss-missing-page";

/// The usual place for an API, tried when the site's code names none there.
const USUAL: &str = "/api";

/// Most API paths asked under, the usual one included.
const MAX_PATHS: usize = 3;

/// A place to ask for a missing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The address to ask for.
    pub url: Url,
    /// The API path it is under. `None` for the one next to the page.
    pub under: Option<String>,
    /// Where the site names that path, if it does.
    pub named_in: Option<String>,
}

/// A path written into a page or a script as text: `"/api/users"`,
/// `'/graphql'`, or with the slashes escaped as in JSON, `"\/api\/v1"`.
static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`](?<path>(?:\\?/[A-Za-z0-9._~%-]{1,60}){1,4})"#).expect("a valid pattern")
});

/// An address with its path, to find the ones that are on the site's own
/// host.
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bhttps?:(?:\\?/){2}(?<host>[a-z0-9.-]{1,253}(?::\d{1,5})?)(?<path>(?:\\?/[a-z0-9._~%-]{1,60}){1,4})",
    )
    .expect("a valid pattern")
});

/// A part of a path that says an API answers under it.
static API: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:api|graphql|gql|rest|rpc|wp-json)$").expect("a valid pattern")
});

/// A part of a path that is a version: `v2`. APIs are kept under versions,
/// and so are files, which makes this the weaker sign.
static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^v[0-9]{1,2}$").expect("a valid pattern"));

/// A part of a path that says files are kept under it, so that a version
/// further on is theirs: `/assets/v4/logo.svg`.
static FILES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:assets?|static|public|dist|build|cdn|img|images?|css|js|scripts?|fonts?|media|files?|downloads?|themes?|vendor|libs?|wp-content|wp-includes)$",
    )
    .expect("a valid pattern")
});

/// A part of a path that is a plain name, and not a file's.
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]+$").expect("a valid pattern"));

/// The missing pages to ask the host of the page at `page_url` for: one next
/// to the page, and one under each path where its API answers, as the HTML
/// and `scripts` name them.
pub fn places(page_url: &Url, html: &str, scripts: &[Script]) -> Vec<Place> {
    let mut places = Vec::new();
    // Next to the page and not at the top of the host, so that an
    // application that has only part of a host is the one asked.
    if let Ok(url) = page_url.join(MISSING) {
        places.push(Place {
            url,
            under: None,
            named_in: None,
        });
    }

    for (under, named_in) in api_paths(page_url, html, scripts) {
        let Ok(url) = page_url.join(&format!("{under}/{MISSING}")) else {
            continue;
        };
        if places.iter().all(|place| place.url != url) {
            places.push(Place {
                url,
                under: Some(under),
                named_in,
            });
        }
    }
    places
}

/// The one missing page to ask a followed host for.
pub fn place(host: &Url) -> Option<Place> {
    Some(Place {
        url: host.join(&format!("/{MISSING}")).ok()?,
        under: None,
        named_in: None,
    })
}

/// The paths on the page's host that its API answers under, the surest
/// first, each with where it is named.
fn api_paths(page_url: &Url, html: &str, scripts: &[Script]) -> Vec<(String, Option<String>)> {
    let host = apis::place(page_url);
    let mut sure: Vec<(String, Option<String>)> = Vec::new();
    let mut versions: Vec<(String, Option<String>)> = Vec::new();
    let mut known: HashSet<String> = HashSet::new();

    let mut sources = vec![("the page".to_string(), html)];
    sources.extend(
        scripts
            .iter()
            .map(|script| (file_name(&script.url), script.body.as_str())),
    );
    for (named_in, text) in sources {
        let written = PATH
            .captures_iter(text)
            .map(|found| found["path"].to_string());
        let on_host = ADDRESS
            .captures_iter(text)
            .filter(|found| found["host"].eq_ignore_ascii_case(&host))
            .map(|found| found["path"].to_string());
        for path in written.chain(on_host) {
            // Enough of each kind to choose from has been found.
            if sure.len() >= MAX_PATHS && versions.len() >= MAX_PATHS {
                break;
            }
            let Some((under, is_version)) = api_path(&path.replace('\\', "")) else {
                continue;
            };
            if !known.insert(under.clone()) {
                continue;
            }
            let list = if is_version { &mut versions } else { &mut sure };
            if list.len() < MAX_PATHS {
                list.push((under, Some(named_in.clone())));
            }
        }
    }

    // What the code names by its use, then the usual place, then what may
    // as well be where files are kept.
    if sure.iter().all(|(under, _)| under != USUAL) {
        sure.push((USUAL.to_string(), None));
    }
    sure.extend(versions);
    sure.truncate(MAX_PATHS);
    sure
}

/// The start of `path` up to the part that says an API answers there, and
/// whether that part is only a version. `None` when no part within the first
/// three says so.
fn api_path(path: &str) -> Option<(String, bool)> {
    let mut under = String::new();
    let mut files = false;
    for part in path.split('/').skip(1).take(3) {
        if !NAME.is_match(part) {
            return None;
        }
        under.push('/');
        under.push_str(part);
        if API.is_match(part) {
            return Some((under, false));
        }
        if VERSION.is_match(part) {
            return (!files).then_some((under, true));
        }
        files |= FILES.is_match(part);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::script;

    /// The places to ask on `page`, as (address, API path, where named).
    fn asked(page: &str, html: &str, code: &str) -> Vec<(String, Option<String>, Option<String>)> {
        let scripts = [script("https://cdn.test/assets/app-4f2a91.js", code)];
        places(&Url::parse(page).unwrap(), html, &scripts)
            .into_iter()
            .map(|place| (place.url.to_string(), place.under, place.named_in))
            .collect()
    }

    /// The API paths that `code` names on `https://site.test/`.
    fn paths(code: &str) -> Vec<String> {
        asked("https://site.test/", "", code)
            .into_iter()
            .filter(|(_, _, named_in)| named_in.is_some())
            .filter_map(|(_, under, _)| under)
            .collect()
    }

    fn some(text: &str) -> Option<String> {
        Some(text.to_string())
    }

    #[test]
    fn a_missing_page_is_asked_for_next_to_the_page_and_under_the_usual_api_path() {
        assert_eq!(
            asked("https://site.test/", "<p>hello</p>", "render()"),
            [
                ("https://site.test/zss-missing-page".to_string(), None, None),
                (
                    "https://site.test/api/zss-missing-page".to_string(),
                    some("/api"),
                    None
                ),
            ]
        );
    }

    #[test]
    fn the_page_decides_where_next_to_it_is() {
        for (page, next_to) in [
            ("https://site.test", "https://site.test/zss-missing-page"),
            (
                "https://site.test/app/",
                "https://site.test/app/zss-missing-page",
            ),
            (
                "https://site.test/app/index.html?tab=1#top",
                "https://site.test/app/zss-missing-page",
            ),
            (
                "https://site.test/docs/intro",
                "https://site.test/docs/zss-missing-page",
            ),
            (
                "http://localhost:3000/",
                "http://localhost:3000/zss-missing-page",
            ),
        ] {
            let places = asked(page, "", "");
            assert_eq!(places[0].0, next_to, "{page}");
            // The API's path is counted from the top of the host.
            assert!(places[1].0.ends_with("/api/zss-missing-page"), "{page}");
            assert_eq!(places[1].0.matches('/').count(), 4, "{page}");
        }
    }

    #[test]
    fn the_paths_an_api_answers_under_are_read_from_the_code() {
        let asked = asked(
            "https://site.test/",
            r#"<form action="/graphql"></form>"#,
            r#"fetch("/api/v1/users/"+id); axios.get('/rest/items'); fetch(`/api/orders/${n}`)"#,
        );

        assert_eq!(
            asked,
            [
                ("https://site.test/zss-missing-page".to_string(), None, None),
                (
                    "https://site.test/graphql/zss-missing-page".to_string(),
                    some("/graphql"),
                    some("the page")
                ),
                (
                    "https://site.test/api/zss-missing-page".to_string(),
                    some("/api"),
                    some("app-4f2a91.js")
                ),
                (
                    "https://site.test/rest/zss-missing-page".to_string(),
                    some("/rest"),
                    some("app-4f2a91.js")
                ),
            ]
        );
    }

    #[test]
    fn a_path_is_an_apis_by_one_of_its_first_parts() {
        for (code, under) in [
            (r#""/api""#, "/api"),
            (r#""/api/""#, "/api"),
            (r#""/API/Users""#, "/API"),
            (r#"'/graphql'"#, "/graphql"),
            (r#"`/gql`"#, "/gql"),
            (r#""/rpc/call""#, "/rpc"),
            (r#""/wp-json/wp/v2/posts""#, "/wp-json"),
            // Under where an application is kept.
            (r#""/app/api/users""#, "/app/api"),
            (r#""/static/api/users""#, "/static/api"),
            (r#""/shop/backend/api/users""#, "/shop/backend/api"),
            // By a version, when nothing says more.
            (r#""/v1/users""#, "/v1"),
            (r#""/services/v2/users""#, "/services/v2"),
            // With the slashes escaped, as in JSON.
            (r#"{"root":"\/api\/v1\/"}"#, "/api"),
            // Written out in full, on the site's own host.
            (r#""https://site.test/api/users""#, "/api"),
            (r#""http://SITE.test/graphql""#, "/graphql"),
        ] {
            assert_eq!(paths(code), [under], "{code}");
        }
    }

    #[test]
    fn a_path_that_only_holds_the_word_is_not_an_apis() {
        for code in [
            r#""/apiary/users""#,
            r#""/therapist""#,
            r#""/docs/guide/intro/api""#,
            r#""/a/b/c/api/users""#,
            r#""/img/logo.v2/api""#,
            r#""/app.js/api""#,
            r#""/v123/users""#,
            r#""/version/users""#,
            // Files kept under a version.
            r#""/assets/v4/logo.svg""#,
            r#""/static/js/v2/app""#,
            r#""/wp-content/themes/v2/x""#,
            // Not paths on this host.
            r#""api/users""#,
            r#""//cdn.other.test/api/users""#,
            r#""https://other.test/api/users""#,
            r#""https://api.site.test/graphql""#,
            // Not text that was written as a path.
            r#"x = a /api/ b"#,
            r#"/\/api\//.test(path)"#,
        ] {
            assert_eq!(paths(code), Vec::<String>::new(), "{code}");
        }
    }

    #[test]
    fn what_the_code_names_comes_before_the_usual_place_and_versions_last() {
        let asked = asked(
            "https://site.test/",
            "",
            r#"get("/v2/items"); get("/graphql"); get("/v1/users"); get("/rest/x")"#,
        );
        let under: Vec<_> = asked
            .iter()
            .filter_map(|place| place.1.as_deref())
            .collect();
        assert_eq!(under, ["/graphql", "/rest", "/api"]);
        // The usual place is tried, not named.
        assert_eq!(asked[3].2, None);

        let asked = asked_under(r#"get("/v2/items"); get("/v1/users"); get("/v3/x")"#);
        assert_eq!(asked, ["/api", "/v2", "/v1"]);
    }

    fn asked_under(code: &str) -> Vec<String> {
        asked("https://site.test/", "", code)
            .into_iter()
            .filter_map(|place| place.1)
            .collect()
    }

    #[test]
    fn only_so_many_paths_are_asked_under() {
        let code: String = (0..50)
            .map(|i| format!(r#"get("/svc{i}/api/items"); "#))
            .collect();
        let asked = asked("https://site.test/", "", &code);

        // The one next to the page, and three more.
        assert_eq!(asked.len(), 1 + MAX_PATHS);
        assert_eq!(asked[1].1.as_deref(), Some("/svc0/api"));
    }

    #[test]
    fn a_path_named_twice_is_asked_under_once() {
        let asked = asked(
            "https://site.test/",
            r#"<a href="/api/docs">docs</a>"#,
            r#"get("/api/users"); get("/api/orders"); get("https://site.test/api/x")"#,
        );
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1].2.as_deref(), Some("the page"));
    }

    #[test]
    fn a_page_under_the_api_path_is_asked_about_once() {
        // Next to the page is under the usual place already.
        let asked = asked("https://site.test/api/", "", "");
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].0, "https://site.test/api/zss-missing-page");
    }

    #[test]
    fn a_followed_host_is_asked_at_its_top() {
        let host = Url::parse("https://api.site.test/v1/docs?x=1").unwrap();
        let place = place(&host).unwrap();
        assert_eq!(place.url.as_str(), "https://api.site.test/zss-missing-page");
        assert_eq!((place.under, place.named_in), (None, None));
    }
}
