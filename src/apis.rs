//! Finding the hosts that a site's own code talks to.
//!
//! A page is often only the front of a site. What runs on the server sits
//! behind an API on another host, which the page's code names, and that host
//! says more about the backend than the page does.
//!
//! The site chooses the names, so they are not all followed. A host is one
//! to follow when it belongs to the site that was scanned, and when the code
//! uses it the way an API is used. The API hosts it names on other sites are
//! only listed: those are mostly services the site buys, and what runs them
//! says nothing about the site.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use reqwest::Url;
use url::Host;

use crate::detect::file_name;
use crate::snapshot::{Hop, Script};

/// Most hosts on other sites that are remembered, to be listed.
const MAX_ELSEWHERE: usize = 20;

/// Most hosts on the site that are weighed against each other. A page can
/// name any number, and no site has this many APIs.
const MAX_ON_SITE: usize = 200;

/// A host to follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The host's front page, which is what gets requested.
    pub url: Url,
    /// Where the host is named: `the page`, or a script's file.
    pub named_in: String,
}

/// The API hosts that a site's code names.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Named {
    /// Those on the site itself, the likeliest API first, as many as the
    /// limit allows.
    pub follow: Vec<Candidate>,
    /// How many more are on the site, past the limit.
    pub over_limit: usize,
    /// Those on other sites, in the order they are named.
    pub elsewhere: Vec<String>,
}

/// An address written into a page or a script: `https://api.site.test/v1`,
/// `wss://live.site.test`, or with the slashes escaped as in JSON,
/// `https:\/\/api.site.test`. Only as much as tells an API from a page is
/// read: the host, the port, where the path starts, and the path as far as
/// it is plain.
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?<scheme>https?|wss?):(?:\\?/){2}(?<host>[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::(?<port>\d{1,5}))?(?:\\?/(?<first>[a-z0-9._~-]{0,40})(?<rest>(?:\\?/[a-z0-9._~%-]{0,60}){0,8}))?",
    )
    .expect("a valid pattern")
});

/// The end of a path that names a file to load, as in `/v3/polyfill.min.js`
/// and `/api/player.js`: what is fetched there is not an answer of an API.
static FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp[34]|webm|pdf|html?|txt|zip|wasm)$",
    )
    .expect("a valid pattern")
});

/// The start of a path that is a version and nothing else: `/v2`. Files are
/// kept under versions as often as APIs are, so off the site this says too
/// little.
static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v[0-9]{1,2}(?:\.[0-9]+)?$").expect("a valid pattern"));

/// Names that are written like hosts and are not called: the first is how
/// WordPress marks a link to its API.
const NOT_HOSTS: &[&str] = &["api.w.org"];

/// A label of a host that says the host is an API: `api`, `api2`,
/// `api-eu`, `mobile-api`, `graphql`.
static API_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:apis?|backend|gateway|graphql|gql|rest|rpc)(?:[0-9]+|-[a-z0-9-]+)?|[a-z0-9-]+-(?:api|backend|gateway|graphql))$",
    )
    .expect("a valid pattern")
});

/// The start of a path that says what is under it is an API: `/api`,
/// `/graphql`, `/v2`.
static API_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:apis?|graphql|gql|rest|rpc|v[0-9]{1,2}(?:\.[0-9]+)?)$")
        .expect("a valid pattern")
});

/// A label of a host that says the host serves something to read or to
/// load, so that an address like `docs.site.test/api/` is a page about an
/// API and not one.
static PAGES_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:www[0-9]*|docs?|developers?|help|support|blog|news|status|community|forum|learn|cdn|static|assets|img|images|media|fonts|js|scripts|files|downloads?|videos?)$",
    )
    .expect("a valid pattern")
});

/// How surely an address is that of an API, the surest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sign {
    /// The host is named as one.
    Label,
    /// It is spoken to over a socket, or under a path that APIs sit under.
    Use,
    /// It is the site's own host on another port.
    Port,
}

/// The API hosts named in the HTML of the page at `page_url` and in
/// `scripts`. `hops` are the responses on the way to the page: the hosts
/// that answered them have been seen and are not named again. At most
/// `limit` hosts are given to follow.
pub fn named(page_url: &Url, hops: &[Hop], html: &str, scripts: &[Script], limit: usize) -> Named {
    let Some(page_host) = page_url.host() else {
        return Named::default();
    };
    let page_site = site(&page_host);
    let seen: HashSet<String> = hops
        .iter()
        .filter_map(|hop| Url::parse(&hop.url).ok())
        .chain([page_url.clone()])
        .map(|url| place(&url))
        .collect();

    let mut on_site: Vec<(Sign, Candidate)> = Vec::new();
    // Where in `on_site` each host is.
    let mut places: HashMap<String, usize> = HashMap::new();
    let mut elsewhere: Vec<String> = Vec::new();
    let mut known: HashSet<String> = HashSet::new();
    let mut sources = vec![("the page".to_string(), html)];
    sources.extend(
        scripts
            .iter()
            .map(|script| (file_name(&script.url), script.body.as_str())),
    );
    for (named_in, text) in sources {
        for found in ADDRESS.captures_iter(text) {
            let Some((url, socket)) = address(&found) else {
                continue;
            };
            let Some(host) = url.host() else { continue };
            let place = place(&url);
            if seen.contains(&place) {
                continue;
            }

            let same_site = site(&host) == page_site;
            let first = found.name("first").map_or("", |first| first.as_str());
            let first = first.to_ascii_lowercase();
            let path = &found[0];
            let called = API_PATH.is_match(&first)
                && !has_pages_label(&host)
                && !FILE.is_match(path)
                && (same_site || !VERSION.is_match(&first));
            let sign = if has_api_label(&host) {
                Sign::Label
            } else if socket || called {
                Sign::Use
            } else if same_site && host == page_host {
                Sign::Port
            } else {
                continue;
            };

            if same_site {
                if let Some(&at) = places.get(&place) {
                    // The same host, named again in a way that may say more.
                    on_site[at].0 = on_site[at].0.min(sign);
                } else if on_site.len() < MAX_ON_SITE {
                    places.insert(place, on_site.len());
                    on_site.push((
                        sign,
                        Candidate {
                            url,
                            named_in: named_in.clone(),
                        },
                    ));
                }
            } else if let Host::Domain(name) = host
                // A name of one label is a machine near whoever wrote the
                // code, such as `localhost`, and not a site.
                && name.contains('.')
                && !NOT_HOSTS.contains(&name)
                && elsewhere.len() < MAX_ELSEWHERE
                && known.insert(name.to_string())
            {
                elsewhere.push(name.to_string());
            }
        }
    }

    // The likeliest first, and among equals the one named first.
    on_site.sort_by_key(|(sign, _)| *sign);
    let over_limit = on_site.len().saturating_sub(limit);
    Named {
        follow: on_site
            .into_iter()
            .take(limit)
            .map(|(_, candidate)| candidate)
            .collect(),
        over_limit,
        elsewhere,
    }
}

/// The front page of the host that `found` names, and whether the host is
/// spoken to over a socket. `None` for what is not an address after all.
fn address(found: &regex::Captures) -> Option<(Url, bool)> {
    let scheme = found["scheme"].to_ascii_lowercase();
    // A socket is opened with a request over HTTP, which is what tells what
    // the server is.
    let (scheme, socket) = match scheme.as_str() {
        "ws" => ("http", true),
        "wss" => ("https", true),
        other => (other, false),
    };
    let host = found["host"].to_ascii_lowercase();
    let port = match found.name("port") {
        Some(port) => format!(":{}", port.as_str()),
        None => String::new(),
    };
    let url = Url::parse(&format!("{scheme}://{host}{port}/")).ok()?;
    match url.host()? {
        // A name with a dot in it, which rules out most of what only looks
        // like an address in code: `http://localhost`, `https://a`.
        Host::Domain(name) if name.contains('.') || url.port().is_some() => Some((url, socket)),
        Host::Domain(_) => None,
        _ => Some((url, socket)),
    }
}

/// The host and port of `url`, which is what tells one server from another
/// here. The scheme does not: a host answers `http` and `https` alike.
pub fn place(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// The site a host belongs to: the name that was registered, which for
/// `api.site.co.uk` is `site.co.uk`. A host that is an address, or a name of
/// one label, is a site by itself.
fn site(host: &Host<&str>) -> String {
    match host {
        Host::Domain(name) => {
            let name = name.trim_end_matches('.');
            psl::domain_str(name).unwrap_or(name).to_string()
        }
        other => other.to_string(),
    }
}

/// Whether a label of `host` says that the host is an API.
///
/// The labels that count are those to the left of the name that was
/// registered: in `api.site.com`, `site` is what the site is called and says
/// nothing. Under a suffix where a platform hands out names, such as
/// `onrender.com`, the name itself counts too: there it is what a developer
/// called a deployment, as in `shop-api.onrender.com`.
fn has_api_label(host: &Host<&str>) -> bool {
    let Host::Domain(name) = host else {
        return false;
    };
    let name = name.trim_end_matches('.');
    let Some(registered) = psl::domain(name.as_bytes()) else {
        return false;
    };
    let suffix = registered.suffix();
    let on_platform = suffix.typ() == Some(psl::Type::Private);
    let keep = if on_platform {
        suffix.as_bytes().len()
    } else {
        registered.as_bytes().len()
    };
    name[..name.len() - keep]
        .split('.')
        .any(|label| API_LABEL.is_match(label))
}

/// Whether the first label of `host` says that it serves pages or files.
fn has_pages_label(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => name
            .split('.')
            .next()
            .is_some_and(|label| PAGES_LABEL.is_match(label)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{script, snapshot};

    /// What the page at `page` names, in its HTML and in one script.
    fn found(page: &str, html: &str, code: &str) -> Named {
        let visit = snapshot(&[], html);
        let mut hops = visit.hops;
        hops[0].url = page.to_string();
        named(
            &Url::parse(page).unwrap(),
            &hops,
            html,
            &[script("https://cdn.test/assets/main-4f2a91.js", code)],
            3,
        )
    }

    fn followed(named: &Named) -> Vec<(&str, &str)> {
        named
            .follow
            .iter()
            .map(|candidate| (candidate.url.as_str(), candidate.named_in.as_str()))
            .collect()
    }

    /// The hosts followed from `https://www.site.test/` when its script is
    /// `code`.
    fn hosts(code: &str) -> Vec<String> {
        found("https://www.site.test/", "", code)
            .follow
            .iter()
            .map(|candidate| candidate.url.to_string())
            .collect()
    }

    #[test]
    fn an_api_host_of_the_site_is_found_in_its_code() {
        let named = found(
            "https://www.site.test/",
            "<html></html>",
            r#"const r=await fetch("https://api.site.test/v1/users/"+id,{headers:h});"#,
        );

        assert_eq!(
            followed(&named),
            [("https://api.site.test/", "main-4f2a91.js")]
        );
        assert_eq!(named.over_limit, 0);
        assert!(named.elsewhere.is_empty());
    }

    #[test]
    fn it_is_found_in_the_page_as_well() {
        let named = found(
            "https://www.site.test/",
            r#"<link rel="preconnect" href="https://api.site.test">
               <script>window.config = {"graph": "https://data.site.test/graphql"};</script>"#,
            "",
        );

        assert_eq!(
            followed(&named),
            [
                ("https://api.site.test/", "the page"),
                ("https://data.site.test/", "the page")
            ]
        );
    }

    #[test]
    fn a_host_is_an_api_by_its_name_or_by_how_it_is_used() {
        for code in [
            // By a label of its name.
            "'https://api.site.test'",
            "'https://API.Site.Test/'",
            "'https://api2.site.test/users'",
            "'https://api-eu.site.test/users'",
            "'https://mobile-api.site.test/users'",
            "'https://api.eu.site.test/users'",
            "'https://graphql.site.test'",
            "'https://gateway.site.test/'",
            "'https://backend.site.test/'",
            // By the path it is called under.
            "'https://data.site.test/api/users'",
            "'https://data.site.test/API'",
            "'https://data.site.test/graphql'",
            "'https://data.site.test/v1/users'",
            "'https://data.site.test/v2.1/users'",
            "'https://data.site.test/rest/'",
            // By being spoken to over a socket.
            "'wss://live.site.test/socket'",
            "'ws://live.site.test'",
            // With the slashes escaped, as PHP and others write JSON.
            r#"{"root":"https:\/\/api.site.test\/wp-json\/"}"#,
            r#"{"root":"https:\/\/data.site.test\/api\/"}"#,
            // In a template, cut off where the code takes over.
            "`https://api.site.test/${version}/users`",
            "'https://api.site.test:8443/users'",
        ] {
            assert_eq!(hosts(code).len(), 1, "{code}");
        }
    }

    #[test]
    fn a_host_that_is_only_mentioned_is_not_followed() {
        for code in [
            // Other parts of the site, which are not its API.
            "'https://www.site.test/pricing'",
            "'https://blog.site.test/'",
            "'https://cdn.site.test/img/logo.png'",
            "'https://docs.site.test/apiary/intro'",
            "'https://capital.site.test/'",
            "'https://therapist.site.test/'",
            "'https://shop.site.test/vouchers'",
            "'https://status.site.test/v'",
            // Pages about the API, and files kept under a version.
            "'https://docs.site.test/api/charges'",
            "'https://developers.site.test/api'",
            "'https://cdn.site.test/v2/app.css'",
            "'https://static.site.test/v1/logo.svg'",
            "'https://embed.site.test/v3/widget.min.js'",
            "'https://player.site.test/api/player.js'",
            r#"{"sdk":"https:\/\/player.site.test\/api\/v2\/sdk.js"}"#,
            // Not an address of a host at all.
            "'https://' + host + '/api'",
            "'https://api.'+domain",
            "'https://*.site.test/api'",
            "'https://localhost/api'",
            "xhttps://api.site.test",
            "'ftp://api.site.test/'",
            // The page itself.
            "'https://www.site.test/api/users'",
            "'http://www.site.test/api/users'",
        ] {
            assert_eq!(hosts(code), Vec::<String>::new(), "{code}");
        }
    }

    #[test]
    fn hosts_on_other_sites_are_listed_and_not_followed() {
        let named = found(
            "https://www.site.test/",
            "",
            r#"fetch("https://api.site.test/v1");
               fetch("https://api.payments.test/v1/charges");
               fetch("https://site-backend.onrender.com/api/items");
               fetch("https://api.payments.test/v1/refunds");
               import("https://cdn.other.test/lib.js");
               const docs = "https://reactjs.org/docs/error-decoder.html";
               const ns = "http://www.w3.org/2000/svg";"#,
        );

        assert_eq!(
            followed(&named),
            [("https://api.site.test/", "main-4f2a91.js")]
        );
        // Only what is used as an API, and each host once.
        assert_eq!(
            named.elsewhere,
            ["api.payments.test", "site-backend.onrender.com"]
        );
    }

    #[test]
    fn what_only_looks_like_an_api_elsewhere_is_not_listed() {
        let named = found(
            "https://www.site.test/",
            r#"<link rel="https://api.w.org/" href="https://www.site.test/wp-json/">"#,
            r#"import("https://js.payments.test/v3/");
               import("https://scripts.other.test/v1/script.js");
               import("https://polyfill.other.test/v3/polyfill.min.js?features=es6");
               import("https://player.video.test/api/player.js");
               const dev = "http://localhost:3000/api", lan = "http://10.0.0.5:8080/api";
               fetch("https://content.other.test/graphql");
               new WebSocket("wss://realtime.other.test/socket");"#,
        );

        assert!(named.follow.is_empty());
        assert_eq!(
            named.elsewhere,
            ["content.other.test", "realtime.other.test"]
        );
    }

    #[test]
    fn a_site_is_the_name_that_was_registered() {
        // Under a suffix that anyone can register a name in, each name is a
        // site of its own.
        for (page, code, same) in [
            ("https://site.co.uk/", "'https://api.site.co.uk/'", true),
            ("https://www.site.co.uk/", "'https://api.site.co.uk/'", true),
            ("https://site.co.uk/", "'https://api.other.co.uk/'", false),
            (
                "https://mine.github.io/",
                "'https://api.yours.github.io/'",
                false,
            ),
            (
                "https://mine.vercel.app/",
                "'https://mine-api.vercel.app/'",
                false,
            ),
            ("https://app.site.com/", "'https://api.site.com/'", true),
            ("https://app.site.com/", "'https://api.site.org/'", false),
            (
                "https://app.internal.corp/",
                "'https://api.internal.corp/'",
                true,
            ),
        ] {
            let named = found(page, "", code);
            assert_eq!(named.follow.len(), usize::from(same), "{page} {code}");
            assert_eq!(named.elsewhere.len(), usize::from(!same), "{page} {code}");
        }
    }

    #[test]
    fn a_name_handed_out_by_a_platform_counts_as_a_label() {
        let named = found(
            "https://shop.vercel.app/",
            "",
            r#""https://shop-api.onrender.com"; "https://shop-backend.azurewebsites.net/";
               "https://api-docs.com/guide"; "https://static.gateway.com/logo.png";
               "https://shop-assets.netlify.app/logo.png""#,
        );

        assert!(named.follow.is_empty());
        // What a company is called says nothing about its hosts.
        assert_eq!(
            named.elsewhere,
            ["shop-api.onrender.com", "shop-backend.azurewebsites.net"]
        );
    }

    #[test]
    fn the_sites_own_host_on_another_port_is_taken_for_its_api() {
        let named = found(
            "http://localhost:3000/",
            "",
            r#"const base = "http://localhost:8080"; const page = "http://localhost:3000/about";
               const other = "http://127.0.0.1:8080/";"#,
        );
        assert_eq!(
            followed(&named),
            [("http://localhost:8080/", "main-4f2a91.js")]
        );
        assert!(named.elsewhere.is_empty());

        // An address is a site by itself, whatever its last numbers are.
        let named = found(
            "http://10.0.0.1/",
            "",
            r#""http://10.0.0.1:8080/items"; "http://192.168.0.1/api/items"; "http://20.0.0.1/api""#,
        );
        assert_eq!(
            followed(&named),
            [("http://10.0.0.1:8080/", "main-4f2a91.js")]
        );
        // Not a site, and so not one to list either.
        assert!(named.elsewhere.is_empty());
    }

    #[test]
    fn hosts_that_answered_on_the_way_are_not_followed_again() {
        let html = "";
        let code = r#""https://api.site.test/v1"; "https://old-api.site.test/v1";"#;
        let mut visit = snapshot(&[], html);
        visit.hops[0].url = "https://www.site.test/".into();
        visit.hops.insert(
            0,
            Hop {
                url: "http://old-api.site.test/".into(),
                status: 301,
                headers: Vec::new(),
                address: None,
            },
        );

        let named = named(
            &Url::parse("https://www.site.test/").unwrap(),
            &visit.hops,
            html,
            &[script("https://www.site.test/app.js", code)],
            3,
        );

        assert_eq!(followed(&named), [("https://api.site.test/", "app.js")]);
    }

    #[test]
    fn the_likeliest_hosts_are_followed_up_to_the_limit() {
        let code = r#""http://www.site.test:8080/"; "https://data.site.test/v1/items";
                      "wss://live.site.test/"; "https://api.site.test/"; "https://graphql.site.test/";
                      "https://data.site.test/v1/other";"#;
        let named = found("https://www.site.test/", "", code);

        let urls: Vec<&str> = named.follow.iter().map(|c| c.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://api.site.test/",
                "https://graphql.site.test/",
                "https://data.site.test/"
            ]
        );
        assert_eq!(named.over_limit, 2);
    }

    #[test]
    fn a_host_named_twice_is_followed_once_as_what_says_most() {
        let named = found(
            "https://www.site.test/",
            r#"<a href="https://data.site.test:8443/v1/docs">docs</a>"#,
            r#""wss://data.site.test:8443/live"; "https://api.site.test/"; "http://api.site.test/x""#,
        );

        assert_eq!(
            followed(&named),
            [
                ("https://api.site.test/", "main-4f2a91.js"),
                ("https://data.site.test:8443/", "the page")
            ]
        );
    }

    #[test]
    fn a_socket_is_followed_over_http() {
        assert_eq!(
            hosts("'wss://live.site.test/socket'"),
            ["https://live.site.test/"]
        );
        assert_eq!(
            hosts("'ws://live.site.test:9000/'"),
            ["http://live.site.test:9000/"]
        );
    }

    #[test]
    fn a_page_without_a_host_names_nothing() {
        let page = Url::parse("data:text/html,hello").unwrap();
        assert_eq!(
            named(&page, &[], "'https://api.site.test/'", &[], 3),
            Named::default()
        );
    }

    #[test]
    fn the_list_of_hosts_elsewhere_does_not_grow_without_end() {
        let code: String = (0..100)
            .map(|i| format!("'https://api.other{i}.test/'; "))
            .collect();
        let named = found("https://www.site.test/", "", &code);
        assert_eq!(named.elsewhere.len(), MAX_ELSEWHERE);
        assert_eq!(named.elsewhere[0], "api.other0.test");
    }

    #[test]
    fn a_page_cannot_make_the_scan_weigh_hosts_without_end() {
        let code: String = (0..5000)
            .map(|i| format!("'https://api{i}.site.test/'; "))
            .collect();
        let named = found("https://www.site.test/", "", &code);

        assert_eq!(named.follow.len(), 3);
        assert_eq!(named.follow[0].url.as_str(), "https://api0.site.test/");
        assert_eq!(named.over_limit, MAX_ON_SITE - 3);
    }
}
