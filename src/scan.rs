//! Scanning a target: visiting it, then working out what it runs on.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::{StatusCode, Url};
use serde::Serialize;

use crate::browser::Browser;
use crate::cert::CertInfo;
use crate::clearance::Clearance;
use crate::detect::{self, Detection};
use crate::fetch::Fetcher;
use crate::rules::Rules;
use crate::snapshot::{Apis, Dns, Followed, Outcome, Probe, Snapshot};
use crate::store::Store;
use crate::target::Target;
use crate::text;

/// Pause before retrying a failed visit.
const RETRY_DELAY: Duration = Duration::from_millis(250);

/// Longest piece of an unparseable target kept in its report.
const MAX_INVALID_TARGET: usize = 60;

/// Most API hosts on other sites that a note names.
const MAX_ELSEWHERE_NAMED: usize = 4;

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub target: String,
    /// The address requested first.
    pub url: Option<String>,
    /// The address of the page that was examined, after any redirects.
    pub final_url: Option<String>,
    /// The HTTP status the page came with.
    pub status: Option<u16>,
    /// How many redirects led to the page.
    pub redirects: usize,
    /// Address the page was fetched from.
    pub address: Option<String>,
    /// The technologies found, by category and then from most to least
    /// likely.
    pub technologies: Vec<Detection>,
    /// How many further technologies were left out for being less likely
    /// than asked for.
    pub hidden: usize,
    /// What the reader should know before trusting `technologies`.
    pub notes: Vec<String>,
    /// How much of the page's code was looked into, when scripts were
    /// fetched at all.
    pub scripts: Option<ScriptsRead>,
    /// What the API hosts that the site's code names run on, when following
    /// them was asked for.
    pub apis: Option<Vec<Api>>,
    /// How the host answered requests for pages that are not there, when
    /// those were asked for. What the answers showed is among the
    /// technologies.
    pub probes: Option<Vec<Probed>>,
    /// The certificate of the server that sent the page.
    pub certificate: Option<CertInfo>,
    /// What the DNS says of the host that sent the page, when it was asked.
    pub dns: Option<Dns>,
    /// Why the target was not scanned, when it was not.
    pub error: Option<String>,
    /// Whether what answered for the page was a challenge that only a
    /// browser gets past. The note says so to the reader. This is for
    /// asking whoever sits at the terminal to get past it.
    #[serde(skip)]
    pub challenged: bool,
}

/// A request for a page that is not there, and how it was answered.
#[derive(Debug, Clone, Serialize)]
pub struct Probed {
    /// The address that was asked for.
    pub url: String,
    /// The path of the API it was asked for under, such as `/api`. `None`
    /// for the one next to the page.
    pub under: Option<String>,
    /// Where the site names that path, when it does.
    pub named_in: Option<String>,
    /// The HTTP status of the answer.
    pub status: Option<u16>,
    /// Why there was no answer, when there was none.
    pub error: Option<String>,
}

impl Probed {
    fn of(probe: &Probe) -> Self {
        let (status, error) = match &probe.outcome {
            Outcome::Answered(answer) => (Some(answer.page().status), None),
            Outcome::Failed(error) => (None, Some(error.clone())),
        };
        Probed {
            url: probe.url.clone(),
            under: probe.under.clone(),
            named_in: probe.named_in.clone(),
            status,
            error,
        }
    }

    fn all(probes: &Option<Vec<Probe>>) -> Option<Vec<Probed>> {
        probes
            .as_ref()
            .map(|probes| probes.iter().map(Probed::of).collect())
    }
}

/// A host that was followed from the site's code, and what it runs on.
#[derive(Debug, Clone, Serialize)]
pub struct Api {
    /// The address that was asked for: the host's front page.
    pub url: String,
    /// Where the site names the host: `the page`, or a script's file.
    pub named_in: String,
    /// The address on the host that answered, after any redirects there.
    pub final_url: Option<String>,
    /// The HTTP status of the answer. An API often has nothing at its front
    /// page, and what refuses still shows what it is.
    pub status: Option<u16>,
    pub redirects: usize,
    /// Where the host sent the scan on to, when that was to another host.
    /// What is there is not the API, and it is not visited.
    pub redirects_to: Option<String>,
    pub address: Option<String>,
    pub technologies: Vec<Detection>,
    /// How many further technologies were left out for being less likely
    /// than asked for.
    pub hidden: usize,
    /// How the host answered a request for a page that is not there, when
    /// that was asked for.
    pub probes: Option<Vec<Probed>>,
    pub certificate: Option<CertInfo>,
    /// What the DNS says of the host, when it was asked.
    pub dns: Option<Dns>,
    /// Why the host was not visited, when it was not.
    pub error: Option<String>,
}

impl Api {
    fn of(followed: Followed, rules: &Rules, min_confidence: u8) -> Self {
        let answer = match followed.outcome {
            Outcome::Answered(answer) => *answer,
            Outcome::Failed(error) => {
                return Api {
                    url: followed.url,
                    named_in: followed.named_in,
                    final_url: None,
                    status: None,
                    redirects: 0,
                    redirects_to: None,
                    address: None,
                    technologies: Vec::new(),
                    hidden: 0,
                    probes: None,
                    certificate: None,
                    dns: None,
                    error: Some(error),
                };
            }
        };
        let redirects_to = sent_on(&answer);
        let (technologies, hidden) = likely(detect::detect(rules, &answer), min_confidence);
        let page = answer.page();
        Api {
            url: followed.url,
            named_in: followed.named_in,
            final_url: Some(page.url.clone()),
            status: Some(page.status),
            redirects: answer.hops.len() - 1,
            redirects_to,
            address: page.address.clone(),
            technologies,
            hidden,
            probes: Probed::all(&answer.probes),
            certificate: answer.certificate,
            dns: answer.dns,
            error: None,
        }
    }
}

/// Where a followed host sent the scan on to, if its answer is a redirect.
/// A redirect within the host is followed, so this one leads off it, and
/// what is there is left alone.
fn sent_on(answer: &Snapshot) -> Option<String> {
    let page = answer.page();
    if !(300..400).contains(&page.status) {
        return None;
    }
    let (_, location) = page.headers.iter().find(|(name, _)| name == "location")?;
    let from = Url::parse(&page.url).ok()?;
    Some(from.join(location).ok()?.to_string())
}

/// The technologies of `all` that are at least `min_confidence` percent
/// likely, and how many are not.
fn likely(all: Vec<Detection>, min_confidence: u8) -> (Vec<Detection>, usize) {
    let found = all.len();
    let likely: Vec<Detection> = all
        .into_iter()
        .filter(|detection| detection.confidence >= min_confidence)
        .collect();
    let hidden = found - likely.len();
    (likely, hidden)
}

/// What the reader should know about the hosts that were not followed.
fn api_notes(apis: &Apis) -> Vec<String> {
    let mut notes = Vec::new();
    match apis.over_limit {
        0 => {}
        1 => notes.push(
            "1 more API host of the site was not followed (--follow-limit allows more)".to_string(),
        ),
        count => notes.push(format!(
            "{count} more API hosts of the site were not followed (--follow-limit allows more)"
        )),
    }
    match apis.refused {
        0 => {}
        1 => notes.push(
            "1 API host on a private address was not followed (--allow-private follows it)"
                .to_string(),
        ),
        count => notes.push(format!(
            "{count} API hosts on private addresses were not followed \
             (--allow-private follows them)"
        )),
    }
    if !apis.elsewhere.is_empty() {
        let mut names = apis
            .elsewhere
            .iter()
            .take(MAX_ELSEWHERE_NAMED)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        match apis.elsewhere.len().saturating_sub(MAX_ELSEWHERE_NAMED) {
            0 => {}
            more => names.push_str(&format!(" and {more} more")),
        }
        notes.push(format!(
            "the site's code also calls APIs on other sites, which are not followed: {names}"
        ));
    }
    notes
}

/// What there is to say of the questions that the DNS left unanswered, when
/// it left any: about the site, or else about the hosts that were followed
/// from it. One note tells it, since what kept the DNS from answering about
/// the site has mostly kept it from answering about the rest.
fn dns_note(snapshot: &Snapshot) -> Option<String> {
    if let Some(dns) = &snapshot.dns
        && let Some(reason) = &dns.failed
    {
        let nothing =
            dns.aliases.is_empty() && dns.name_servers.is_empty() && dns.reverse.is_empty();
        return Some(match nothing {
            true => format!(
                "the DNS was not heard from ({reason}), so what it tells of where the site \
                 is kept is missing"
            ),
            false => format!(
                "the DNS left a question unanswered ({reason}), so some of what it tells of \
                 where the site is kept may be missing"
            ),
        });
    }

    let unheard: Vec<(&str, &str)> = snapshot
        .apis
        .iter()
        .flat_map(|apis| &apis.followed)
        .filter_map(|followed| match &followed.outcome {
            Outcome::Answered(answer) => {
                let reason = answer.dns.as_ref()?.failed.as_deref()?;
                Some((followed.url.as_str(), reason))
            }
            Outcome::Failed(_) => None,
        })
        .collect();
    match unheard.as_slice() {
        [] => None,
        [(url, reason)] => {
            let host = Url::parse(url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_string))
                .unwrap_or_else(|| url.to_string());
            Some(format!(
                "the DNS left a question about {host} unanswered ({reason}), so some of what \
                 it tells of where that host is kept may be missing"
            ))
        }
        [(_, reason), ..] => Some(format!(
            "the DNS left questions about {} of the hosts that were followed unanswered \
             ({reason}), so some of what it tells of where those are kept may be missing",
            unheard.len()
        )),
    }
}

/// How many of a page's scripts were fetched and looked into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScriptsRead {
    /// How many scripts the page loads.
    pub listed: usize,
    pub read: usize,
}

impl Report {
    fn failed(target: String, url: Option<String>, error: String) -> Self {
        Report {
            target,
            url,
            final_url: None,
            status: None,
            redirects: 0,
            address: None,
            technologies: Vec::new(),
            hidden: 0,
            notes: Vec::new(),
            scripts: None,
            apis: None,
            probes: None,
            certificate: None,
            dns: None,
            error: Some(error),
            challenged: false,
        }
    }

    /// The report for an entry that is not a usable target. `input` may be
    /// arbitrarily long, so only its start is kept.
    pub fn invalid_target(input: &str, reason: &str) -> Self {
        Report::failed(
            text::truncate(input, MAX_INVALID_TARGET),
            None,
            format!("invalid target: {reason}"),
        )
    }

    /// The report for a file that was to be replayed and is not a snapshot
    /// that can be.
    pub fn unreadable_snapshot(file: &Path, reason: String) -> Self {
        Report::failed(file.display().to_string(), None, reason)
    }

    /// What `snapshot` says about `target` going by `rules`, keeping the
    /// technologies that are at least `min_confidence` percent likely.
    pub fn of(target: &Target, snapshot: Snapshot, rules: &Rules, min_confidence: u8) -> Self {
        let page = snapshot.page();
        let mut notes = Vec::new();
        let challenge = page.status >= 400 && page.challenged();
        if page.status >= 400 {
            notes.push(match (challenge, snapshot.cleared) {
                (true, false) => format!(
                    "Cloudflare answered {} with a challenge that only a browser gets past, \
                     so the site behind it was not reached and what it runs on does not show \
                     (--clearance and --browser let a browser of yours get past it)",
                    status_line(page.status)
                ),
                (true, true) => format!(
                    "Cloudflare answered {} with a challenge again, though the clearance of a \
                     browser was passed on, so the site behind it was not reached: a clearance \
                     holds only from the address and with the User-Agent of the browser that \
                     got it, and some sites tell a browser by more than those",
                    status_line(page.status)
                ),
                (false, _) => format!(
                    "the server answered {}, so this describes an error page, which may come \
                     from something in front of the site rather than the site itself",
                    status_line(page.status)
                ),
            });
        }
        if snapshot.seen {
            notes.push(
                "the page and its scripts were read from a browser (--browser), and what \
                 else is here zss asked for itself"
                    .to_string(),
            );
        }
        if snapshot.cleared && !challenge {
            notes.push(
                "the site let the scan through on the clearance that a browser got by getting \
                 past Cloudflare's challenge"
                    .to_string(),
            );
        }
        notes.extend(snapshot.incomplete.clone());
        match snapshot.script_count.map_or(0, |count| count.refused) {
            0 => {}
            1 => notes.push(
                "1 script on a private address was not fetched (--allow-private fetches it)"
                    .to_string(),
            ),
            count => notes.push(format!(
                "{count} scripts on private addresses were not fetched \
                 (--allow-private fetches them)"
            )),
        }

        if let Some(apis) = &snapshot.apis {
            notes.extend(api_notes(apis));
        }
        if snapshot.unverified {
            notes.push(
                "the certificate was not verified (--insecure), so the answer may be from \
                 someone other than the site"
                    .to_string(),
            );
        }
        notes.extend(dns_note(&snapshot));

        let (technologies, hidden) = likely(detect::detect(rules, &snapshot), min_confidence);
        let scripts = snapshot.script_count.map(|count| ScriptsRead {
            listed: count.listed,
            read: snapshot.scripts.len(),
        });

        Report {
            target: target.to_string(),
            url: Some(target.url.to_string()),
            final_url: Some(page.url.clone()),
            status: Some(page.status),
            redirects: snapshot.hops.len() - 1,
            address: page.address.clone(),
            hidden,
            technologies,
            notes,
            scripts,
            probes: Probed::all(&snapshot.probes),
            apis: snapshot.apis.map(|apis| {
                apis.followed
                    .into_iter()
                    .map(|followed| Api::of(followed, rules, min_confidence))
                    .collect()
            }),
            certificate: snapshot.certificate,
            dns: snapshot.dns,
            error: None,
            challenged: challenge,
        }
    }
}

impl Report {
    /// The hosts that were followed from the site's code.
    pub fn followed(&self) -> &[Api] {
        self.apis.as_deref().unwrap_or_default()
    }

    /// How many technologies the report lists: the site's, and those of the
    /// hosts that were followed.
    pub fn found(&self) -> usize {
        let followed: usize = self
            .followed()
            .iter()
            .map(|api| api.technologies.len())
            .sum();
        self.technologies.len() + followed
    }

    /// How many technologies were left out of the report for being less
    /// likely than asked for.
    pub fn hidden_in_all(&self) -> usize {
        let followed: usize = self.followed().iter().map(|api| api.hidden).sum();
        self.hidden + followed
    }
}

/// A status code with its usual name, such as "404 Not Found".
pub fn status_line(status: u16) -> String {
    match StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
    {
        Some(reason) => format!("{status} {reason}"),
        None => status.to_string(),
    }
}

/// How a target's page is got.
#[derive(Clone, Copy)]
enum By<'a> {
    /// By asking for it.
    Itself,
    /// By asking for it with what a browser got by getting past a challenge.
    Clearance(&'a Clearance),
    /// By having a browser open it.
    Browser(&'a Browser),
}

pub struct Options {
    /// Extra attempts for a target that could not be reached.
    pub retries: u32,
    /// Technologies less likely than this many percent are left out.
    pub min_confidence: u8,
}

pub struct Scanner {
    fetcher: Fetcher,
    rules: Arc<Rules>,
    /// Where to keep what each visit showed, when that was asked for.
    store: Option<Store>,
    /// How many snapshots could not be kept there.
    unsaved: Mutex<Vec<(String, String)>>,
    options: Options,
}

impl Scanner {
    pub fn new(
        fetcher: Fetcher,
        rules: Arc<Rules>,
        store: Option<Store>,
        options: Options,
    ) -> Self {
        Scanner {
            fetcher,
            rules,
            store,
            unsaved: Mutex::new(Vec::new()),
            options,
        }
    }

    /// The visits made so far that could not be saved: for each its target,
    /// and why.
    pub fn unsaved(&self) -> Vec<(String, String)> {
        self.unsaved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub async fn scan(&self, target: &Target) -> Report {
        self.scan_with(target, By::Itself).await
    }

    /// Scans `target` as the browser that got `clearance`, where the
    /// clearance holds.
    pub async fn scan_cleared(&self, target: &Target, clearance: &Clearance) -> Report {
        self.scan_with(target, By::Clearance(clearance)).await
    }

    /// Scans `target` by what `browser` gets of its page.
    pub async fn scan_seen(&self, target: &Target, browser: &Browser) -> Report {
        self.scan_with(target, By::Browser(browser)).await
    }

    async fn scan_with(&self, target: &Target, by: By<'_>) -> Report {
        let mut retries_left = self.options.retries;
        loop {
            let visit = match by {
                By::Itself => self.fetcher.fetch(target).await,
                By::Clearance(clearance) => self.fetcher.fetch_cleared(target, clearance).await,
                By::Browser(browser) => self.fetcher.fetch_seen(target, browser).await,
            };
            match visit {
                Ok(snapshot) => {
                    let unsaved = self
                        .store
                        .as_ref()
                        .and_then(|store| store.save(target, &snapshot).err());
                    let mut report =
                        Report::of(target, snapshot, &self.rules, self.options.min_confidence);
                    if let Some(error) = unsaved {
                        self.unsaved
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push((target.to_string(), error.to_string()));
                        report
                            .notes
                            .push(format!("the snapshot could not be saved: {error}"));
                    }
                    return report;
                }
                Err(failure) if failure.retryable && retries_left > 0 => {
                    retries_left -= 1;
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                Err(failure) => {
                    return Report::failed(
                        target.to_string(),
                        Some(target.url.to_string()),
                        failure.message,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    use super::*;
    use crate::fetch;
    use crate::snapshot::ScriptCount;
    use crate::store;
    use crate::testing::{Scratch, page, response, serve, snapshot, target};

    fn scanner(retries: u32, min_confidence: u8) -> Scanner {
        scanner_saving(None, retries, min_confidence)
    }

    /// A scanner that keeps what it sees in `store`.
    fn scanner_saving(store: Option<Store>, retries: u32, min_confidence: u8) -> Scanner {
        scanner_with(store, None, retries, min_confidence)
    }

    /// A scanner that follows up to `follow_apis` of the API hosts a site
    /// names, if any.
    fn scanner_with(
        store: Option<Store>,
        follow_apis: Option<usize>,
        retries: u32,
        min_confidence: u8,
    ) -> Scanner {
        scanner_asking(store, follow_apis, false, retries, min_confidence)
    }

    /// A scanner that also asks for pages that are not there, if `deep`.
    fn scanner_asking(
        store: Option<Store>,
        follow_apis: Option<usize>,
        deep: bool,
        retries: u32,
        min_confidence: u8,
    ) -> Scanner {
        let fetcher = Fetcher::new(fetch::Options {
            timeout: Duration::from_secs(5),
            user_agent: "zss-test".into(),
            insecure: false,
            scripts: true,
            allow_private: false,
            follow_apis,
            deep,
            dns: false,
        })
        .unwrap();
        Scanner::new(
            fetcher,
            Rules::built_in(),
            store,
            Options {
                retries,
                min_confidence,
            },
        )
    }

    /// A site built with React and Vite, behind a redirect.
    async fn a_site() -> u16 {
        serve(|request| {
            if request.starts_with("GET / ") {
                response("302 Found", &[("Location", "/home")], "")
            } else if request.starts_with("GET /home ") {
                response(
                    "200 OK",
                    &[("Server", "nginx/1.25.3"), ("Set-Cookie", "sid=1")],
                    &page(
                        r#"<script type="module" src="/assets/index-4f2a91c3.js"></script>"#,
                        r#"<div id="app"></div>"#,
                    ),
                )
            } else if request.starts_with("GET /assets/index-4f2a91c3.js ") {
                response(
                    "200 OK",
                    &[],
                    r#"const __vite__mapDeps=(i)=>i;var r={version:"19.3.1",rendererPackageName:"react-dom"};"#,
                )
            } else {
                response("404 Not Found", &[], "")
            }
        })
        .await
    }

    fn names(report: &Report) -> Vec<&str> {
        report
            .technologies
            .iter()
            .map(|d| d.name.as_str())
            .collect()
    }

    #[tokio::test]
    async fn a_site_is_scanned_end_to_end() {
        let port = serve(|request| {
            if request.starts_with("GET / ") {
                response("301 Moved Permanently", &[("Location", "/en/")], "")
            } else {
                response(
                    "200 OK",
                    &[
                        ("Server", "nginx/1.25.3"),
                        ("X-Powered-By", "Express"),
                        ("Content-Type", "text/html; charset=utf-8"),
                    ],
                    &page(
                        "",
                        r#"<div id="__nuxt"></div><script src="/_nuxt/entry.js"></script>"#,
                    ),
                )
            }
        })
        .await;

        let report = scanner(0, 50).scan(&target(port, "/")).await;

        assert_eq!(report.error, None);
        assert_eq!(report.target, format!("http://127.0.0.1:{port}"));
        assert_eq!(report.url, Some(format!("http://127.0.0.1:{port}/")));
        assert_eq!(
            report.final_url,
            Some(format!("http://127.0.0.1:{port}/en/"))
        );
        assert_eq!((report.status, report.redirects), (Some(200), 1));
        assert_eq!(
            names(&report),
            ["Nuxt", "Vue.js", "Express", "Node.js", "nginx"]
        );
        assert_eq!(report.technologies[4].version.as_deref(), Some("1.25.3"));
        assert_eq!(report.hidden, 0);
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    #[test]
    fn unlikely_technologies_are_counted_rather_than_listed() {
        let visit = snapshot(
            &[("server", "nginx"), ("set-cookie", "XSRF-TOKEN=abc")],
            &page("", r#"<div id="root"></div>"#),
        );
        let target = Target::parse("site.test").unwrap();

        let report = Report::of(&target, visit.clone(), &Rules::built_in(), 50);
        assert_eq!(names(&report), ["nginx"]);
        // React, Laravel, and the PHP that Laravel would imply.
        assert_eq!(report.hidden, 3);

        let report = Report::of(&target, visit, &Rules::built_in(), 0);
        assert_eq!(names(&report), ["React", "Laravel", "PHP", "nginx"]);
        assert_eq!(report.hidden, 0);
    }

    #[test]
    fn an_error_page_is_reported_with_a_warning() {
        let mut visit = snapshot(&[("server", "cloudflare")], "<h1>Access denied</h1>");
        visit.hops[0].status = 403;

        let report = Report::of(
            &Target::parse("site.test").unwrap(),
            visit,
            &Rules::built_in(),
            50,
        );

        assert_eq!(names(&report), ["Cloudflare"]);
        assert_eq!(report.notes.len(), 1);
        assert!(
            report.notes[0].starts_with("the server answered 403 Forbidden"),
            "{}",
            report.notes[0]
        );
    }

    #[test]
    fn a_challenge_for_browsers_is_said_to_be_one() {
        let notes = |status: u16, headers: &[(&str, &str)]| {
            let mut visit = snapshot(headers, "<title>Just a moment...</title>");
            visit.hops[0].status = status;
            Report::of(
                &Target::parse("site.test").unwrap(),
                visit,
                &Rules::built_in(),
                50,
            )
            .notes
        };

        let challenge = [("server", "cloudflare"), ("cf-mitigated", "challenge")];
        assert_eq!(
            notes(403, &challenge),
            [
                "Cloudflare answered 403 Forbidden with a challenge that only a browser gets \
                 past, so the site behind it was not reached and what it runs on does not show \
                 (--clearance and --browser let a browser of yours get past it)"
            ]
        );
        // Whatever status it comes with, and however the header is written.
        assert!(
            notes(503, &[("cf-mitigated", " Challenge ")])[0]
                .starts_with("Cloudflare answered 503 Service Unavailable with a challenge"),
        );

        // Any other refusal by Cloudflare is an error page like the rest.
        for other in [
            &[("server", "cloudflare")][..],
            &[("server", "cloudflare"), ("cf-mitigated", "block")],
            &[("x-cf-mitigated", "challenge")],
        ] {
            assert!(
                notes(403, other)[0].starts_with("the server answered 403 Forbidden"),
                "{other:?}"
            );
        }
        // A page that arrived is not noted, whatever it claims.
        assert!(notes(200, &challenge).is_empty());
    }

    #[test]
    fn a_report_says_what_became_of_a_clearance_that_was_passed_on() {
        let report = |status: u16, headers: &[(&str, &str)], cleared: bool| {
            let mut visit = snapshot(headers, "");
            visit.hops[0].status = status;
            visit.cleared = cleared;
            Report::of(
                &Target::parse("site.test").unwrap(),
                visit,
                &Rules::built_in(),
                50,
            )
        };
        let challenge = [("cf-mitigated", "challenge")];

        // A challenge is what the terminal is asked about.
        assert!(report(403, &challenge, false).challenged);
        assert!(!report(403, &[], false).challenged);
        assert!(!report(200, &challenge, false).challenged);
        assert!(!report(200, &[], false).challenged);

        let through = report(200, &[("server", "nginx")], true);
        assert!(!through.challenged);
        assert_eq!(
            through.notes,
            [
                "the site let the scan through on the clearance that a browser got by getting \
                 past Cloudflare's challenge"
            ]
        );

        let kept_out = report(403, &challenge, true);
        assert!(kept_out.challenged);
        assert_eq!(
            kept_out.notes,
            [
                "Cloudflare answered 403 Forbidden with a challenge again, though the \
                 clearance of a browser was passed on, so the site behind it was not reached: \
                 a clearance holds only from the address and with the User-Agent of the \
                 browser that got it, and some sites tell a browser by more than those"
            ]
        );

        // Let through to a page of the site's that is an error all the same.
        let missing = report(404, &[], true);
        assert_eq!(missing.notes.len(), 2, "{:?}", missing.notes);
        assert!(missing.notes[0].starts_with("the server answered 404 Not Found"));
        assert!(missing.notes[1].starts_with("the site let the scan through"));

        // Whether it was challenged is not part of what is printed.
        let json = serde_json::to_string(&kept_out).unwrap();
        assert!(!json.contains("challenged"), "{json}");
    }

    #[test]
    fn a_page_that_was_cut_short_is_reported_with_the_reason() {
        let mut visit = snapshot(&[("server", "nginx")], "<p>start");
        visit.incomplete = Some("only the first 2 MiB of the page were examined".into());

        let report = Report::of(
            &Target::parse("site.test").unwrap(),
            visit,
            &Rules::built_in(),
            50,
        );

        assert_eq!(
            report.notes,
            ["only the first 2 MiB of the page were examined"]
        );
    }

    /// A server that closes its first `drops` connections unanswered.
    async fn serve_after_drops(drops: usize) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                if counter.fetch_add(1, Ordering::SeqCst) < drops {
                    continue;
                }
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    if crate::testing::read_request(&mut stream).await.is_some() {
                        let page = response("200 OK", &[("Server", "nginx")], "ok");
                        let _ = stream.write_all(page.as_bytes()).await;
                    }
                });
            }
        });
        (port, connections)
    }

    #[tokio::test]
    async fn a_failed_visit_is_retried() {
        let (port, connections) = serve_after_drops(1).await;

        let report = scanner(1, 50).scan(&target(port, "/")).await;

        assert_eq!(report.error, None);
        assert_eq!(names(&report), ["nginx"]);
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_scan_gives_up_when_retries_run_out() {
        let (port, connections) = serve_after_drops(usize::MAX).await;

        let report = scanner(2, 50).scan(&target(port, "/")).await;

        assert!(report.error.is_some());
        assert!(report.technologies.is_empty());
        assert_eq!(report.url, Some(format!("http://127.0.0.1:{port}/")));
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn invalid_target_report_keeps_only_the_start_of_the_input() {
        let report = Report::invalid_target(&"x".repeat(5000), "nonsense");

        assert!(text::width(&report.target) <= MAX_INVALID_TARGET);
        assert_eq!(report.error.as_deref(), Some("invalid target: nonsense"));
        assert_eq!(report.url, None);
    }

    #[test]
    fn status_lines_name_the_status() {
        assert_eq!(status_line(200), "200 OK");
        assert_eq!(status_line(403), "403 Forbidden");
        assert_eq!(status_line(599), "599");
    }

    #[tokio::test]
    async fn what_is_inside_a_sites_scripts_is_part_of_the_scan() {
        let port = serve(|request| {
            if request.starts_with("GET / ") {
                response(
                    "200 OK",
                    &[("Content-Type", "text/html")],
                    &page(
                        r#"<script type="module" src="/assets/index-4f2a91c3.js"></script>
                           <script src="/assets/missing.js"></script>"#,
                        r#"<div id="app"></div>"#,
                    ),
                )
            } else if request.starts_with("GET /assets/index-4f2a91c3.js ") {
                response(
                    "200 OK",
                    &[("Content-Type", "text/javascript")],
                    r#"const __vite__mapDeps=(i)=>i;var r={version:"19.3.1",rendererPackageName:"react-dom"};"#,
                )
            } else {
                response("404 Not Found", &[], "")
            }
        })
        .await;

        let report = scanner(0, 50).scan(&target(port, "/")).await;

        assert_eq!(report.error, None);
        assert_eq!(names(&report), ["React", "Vite"]);
        assert_eq!(report.technologies[0].version.as_deref(), Some("19.3.1"));
        assert_eq!(report.scripts, Some(ScriptsRead { listed: 2, read: 1 }));
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    #[test]
    fn scripts_left_alone_for_their_address_are_mentioned() {
        let target = Target::parse("https://site.test").unwrap();
        let mut visit = snapshot(&[], "");

        visit.script_count = Some(ScriptCount {
            listed: 4,
            refused: 1,
        });
        let report = Report::of(&target, visit.clone(), &Rules::built_in(), 50);
        assert_eq!(
            report.notes,
            ["1 script on a private address was not fetched (--allow-private fetches it)"]
        );
        assert_eq!(report.scripts, Some(ScriptsRead { listed: 4, read: 0 }));

        visit.script_count = Some(ScriptCount {
            listed: 4,
            refused: 3,
        });
        let report = Report::of(&target, visit.clone(), &Rules::built_in(), 50);
        assert_eq!(
            report.notes,
            ["3 scripts on private addresses were not fetched (--allow-private fetches them)"]
        );
    }

    #[test]
    fn a_scan_that_left_scripts_alone_says_nothing_of_them() {
        let target = Target::parse("https://site.test").unwrap();
        let report = Report::of(&target, snapshot(&[], ""), &Rules::built_in(), 50);
        assert_eq!(report.scripts, None);
        assert!(report.notes.is_empty());
    }

    #[tokio::test]
    async fn a_saved_scan_is_judged_again_to_the_same_report() {
        let port = a_site().await;
        let scratch = Scratch::new();
        let scanner = scanner_saving(Some(Store::open(&scratch.0).unwrap()), 0, 50);

        let live = scanner.scan(&target(port, "/")).await;

        assert_eq!(names(&live), ["React", "Vite", "nginx"]);
        assert!(scanner.unsaved().is_empty());
        assert!(live.notes.is_empty(), "{:?}", live.notes);
        let files = store::files(&scratch.0).unwrap();
        assert_eq!(
            files,
            [scratch
                .0
                .join(format!("http%3A%2F%2F127.0.0.1%3A{port}.json"))]
        );

        // The same report, with no site to ask: the port is not even right.
        let (saved_target, saved) = store::load(&files[0]).unwrap();
        let replayed = Report::of(&saved_target, saved, &Rules::built_in(), 50);
        assert_eq!(
            serde_json::to_value(&replayed).unwrap(),
            serde_json::to_value(&live).unwrap()
        );
        assert_eq!(replayed.redirects, 1);
        assert_eq!(replayed.scripts, Some(ScriptsRead { listed: 1, read: 1 }));
    }

    #[tokio::test]
    async fn a_saved_scan_can_be_judged_by_other_rules() {
        let port = a_site().await;
        let scratch = Scratch::new();
        let scanner = scanner_saving(Some(Store::open(&scratch.0).unwrap()), 0, 50);
        scanner.scan(&target(port, "/")).await;
        let files = store::files(&scratch.0).unwrap();

        let own = r#"
            [[tech]]
            name = "Session cookie"
            category = "backend"
            signals = [{ where = "cookie", pattern = '^sid$', weight = 0.9 }]

            [[tech]]
            name = "nginx"
            category = "server"
            signals = [{ where = "header", name = "server", pattern = '^nginx', weight = 0.3 }]
        "#;
        let rules = Rules::with([("own.toml", own)]).unwrap();
        let (saved_target, saved) = store::load(&files[0]).unwrap();
        let replayed = Report::of(&saved_target, saved, &rules, 50);

        // One technology more, and one that the new weight hides.
        assert_eq!(names(&replayed), ["React", "Session cookie", "Vite"]);
        assert_eq!(replayed.hidden, 1);
    }

    #[tokio::test]
    async fn a_snapshot_that_cannot_be_saved_is_noted_and_counted() {
        let port = a_site().await;
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0.join("kept")).unwrap();
        std::fs::remove_dir_all(scratch.0.join("kept")).unwrap();
        let scanner = scanner_saving(Some(store), 0, 50);

        let report = scanner.scan(&target(port, "/")).await;

        // The scan itself went well, and says so.
        assert_eq!(report.error, None);
        assert_eq!(names(&report), ["React", "Vite", "nginx"]);
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        assert!(
            report.notes[0].starts_with("the snapshot could not be saved: "),
            "{:?}",
            report.notes
        );
        let unsaved = scanner.unsaved();
        assert_eq!(unsaved.len(), 1);
        assert_eq!(unsaved[0].0, report.target);
        assert_eq!(
            format!("the snapshot could not be saved: {}", unsaved[0].1),
            report.notes[0]
        );
    }

    #[tokio::test]
    async fn a_target_that_was_not_reached_leaves_no_snapshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let scratch = Scratch::new();
        let scanner = scanner_saving(Some(Store::open(&scratch.0).unwrap()), 0, 50);

        let report = scanner.scan(&target(port, "/")).await;

        assert!(report.error.is_some());
        assert!(scanner.unsaved().is_empty());
        assert!(store::files(&scratch.0).unwrap().is_empty());
    }

    /// A site built with React whose code calls an API on another port,
    /// where Express answers behind nginx.
    async fn a_site_with_an_api() -> (u16, u16) {
        let api = serve(|_| {
            response(
                "404 Not Found",
                &[("Server", "nginx/1.25.3"), ("X-Powered-By", "Express")],
                "<pre>Cannot GET /</pre>",
            )
        })
        .await;
        let port = serve(move |request| {
            if request.starts_with("GET / ") {
                response(
                    "200 OK",
                    &[],
                    &page(
                        r#"<script src="/app.js"></script>"#,
                        r#"<div id="root"></div>"#,
                    ),
                )
            } else if request.starts_with("GET /app.js ") {
                response(
                    "200 OK",
                    &[],
                    &format!(
                        r#"var r={{version:"19.3.1",rendererPackageName:"react-dom"}};
                           fetch("http://127.0.0.1:{api}/api/items");"#
                    ),
                )
            } else {
                response("404 Not Found", &[], "")
            }
        })
        .await;
        (port, api)
    }

    fn found_at(api: &Api) -> Vec<&str> {
        api.technologies.iter().map(|d| d.name.as_str()).collect()
    }

    #[tokio::test]
    async fn what_an_api_host_runs_on_is_part_of_the_scan() {
        let (port, api) = a_site_with_an_api().await;

        let report = scanner_with(None, Some(3), 0, 50)
            .scan(&target(port, "/"))
            .await;

        assert_eq!(names(&report), ["React"]);
        let apis = report.apis.as_deref().unwrap();
        assert_eq!(apis.len(), 1);
        assert_eq!(apis[0].url, format!("http://127.0.0.1:{api}/"));
        assert_eq!(apis[0].named_in, "app.js");
        assert_eq!(apis[0].final_url, Some(format!("http://127.0.0.1:{api}/")));
        assert_eq!(apis[0].status, Some(404));
        assert_eq!(apis[0].address, Some(format!("127.0.0.1:{api}")));
        assert_eq!(found_at(&apis[0]), ["Express", "Node.js", "nginx"]);
        assert_eq!(apis[0].technologies[2].version.as_deref(), Some("1.25.3"));
        assert_eq!(apis[0].error, None);
        assert_eq!(report.found(), 4);
        // An API has no front page to speak of: nothing to warn about.
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }

    #[tokio::test]
    async fn a_scan_that_follows_nothing_says_nothing_of_api_hosts() {
        let (port, _) = a_site_with_an_api().await;

        let report = scanner(0, 50).scan(&target(port, "/")).await;

        assert_eq!(names(&report), ["React"]);
        assert!(report.apis.is_none());
        assert_eq!(report.found(), 1);
    }

    #[tokio::test]
    async fn a_saved_scan_keeps_what_the_api_hosts_sent() {
        let (port, _) = a_site_with_an_api().await;
        let scratch = Scratch::new();
        let scanner = scanner_with(Some(Store::open(&scratch.0).unwrap()), Some(3), 0, 50);

        let live = scanner.scan(&target(port, "/")).await;

        assert_eq!(
            found_at(&live.followed()[0]),
            ["Express", "Node.js", "nginx"]
        );
        let files = store::files(&scratch.0).unwrap();
        let (saved_target, saved) = store::load(&files[0]).unwrap();
        let replayed = Report::of(&saved_target, saved, &Rules::built_in(), 50);
        assert_eq!(
            serde_json::to_value(&replayed).unwrap(),
            serde_json::to_value(&live).unwrap()
        );
    }

    /// A response: where it came from, its status and its headers.
    type Sent<'a> = (&'a str, u16, &'a [(&'a str, &'a str)]);

    /// A host followed from `https://www.site.test/` that answered with
    /// `hops`, the last of them with `body`.
    fn followed(hops: &[Sent], body: &str) -> Followed {
        let mut answer = snapshot(&[], body);
        answer.certificate = Some(crate::testing::certificate("C=US, O=Example CA"));
        answer.hops = hops
            .iter()
            .map(|(url, status, headers)| crate::snapshot::Hop {
                url: url.to_string(),
                status: *status,
                headers: headers
                    .iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect(),
                address: Some("192.0.2.20:443".into()),
            })
            .collect();
        Followed {
            url: hops[0].0.to_string(),
            named_in: "app.js".into(),
            outcome: Outcome::Answered(Box::new(answer)),
        }
    }

    #[test]
    fn an_api_host_that_sends_its_visitors_elsewhere_says_where() {
        // Nothing at its front page but a redirect to the documentation.
        let sent_on = followed(
            &[
                (
                    "http://api.site.test/",
                    301,
                    &[("location", "https://api.site.test/")],
                ),
                (
                    "https://api.site.test/",
                    302,
                    &[
                        ("x-powered-by", "Express"),
                        ("location", "//docs.site.test/api"),
                    ],
                ),
            ],
            "",
        );

        let api = Api::of(sent_on, &Rules::built_in(), 50);

        assert_eq!(found_at(&api), ["Express", "Node.js"]);
        assert_eq!(api.status, Some(302));
        assert_eq!(api.redirects, 1);
        assert_eq!(api.final_url.as_deref(), Some("https://api.site.test/"));
        assert_eq!(
            api.redirects_to.as_deref(),
            Some("https://docs.site.test/api")
        );
        // The certificate is the host's own.
        assert!(api.certificate.is_some());
    }

    #[test]
    fn an_api_host_that_answers_sends_its_visitors_nowhere() {
        let answered = followed(
            &[
                (
                    "https://api.site.test/",
                    302,
                    &[("x-powered-by", "Express"), ("location", "/v1/")],
                ),
                // A header that only looks like a redirect's.
                (
                    "https://api.site.test/v1/",
                    200,
                    &[("server", "nginx"), ("location", "https://docs.site.test/")],
                ),
            ],
            "{}",
        );

        let api = Api::of(answered, &Rules::built_in(), 50);

        assert_eq!(found_at(&api), ["Express", "Node.js", "nginx"]);
        assert_eq!(api.status, Some(200));
        assert_eq!(api.redirects, 1);
        assert_eq!(api.final_url.as_deref(), Some("https://api.site.test/v1/"));
        assert_eq!(api.redirects_to, None);
    }

    #[test]
    fn an_api_host_that_was_not_reached_is_reported_with_the_reason() {
        let unreached = Followed {
            url: "https://api.site.test/".into(),
            named_in: "the page".into(),
            outcome: Outcome::Failed("timed out after 10s (--timeout allows more)".into()),
        };

        let api = Api::of(unreached, &Rules::built_in(), 50);

        assert_eq!(api.url, "https://api.site.test/");
        assert_eq!(api.named_in, "the page");
        assert_eq!(
            api.error.as_deref(),
            Some("timed out after 10s (--timeout allows more)")
        );
        assert_eq!((api.status, api.final_url), (None, None));
        assert!(api.technologies.is_empty());
    }

    #[test]
    fn unlikely_technologies_of_an_api_host_are_counted_too() {
        let mut visit = snapshot(&[], "<p>hello</p>");
        visit.apis = Some(Apis {
            followed: vec![followed(
                &[(
                    "https://api.site.test/",
                    200,
                    &[("x-powered-by", "Express")],
                )],
                "{}",
            )],
            ..Apis::default()
        });

        let shown = Report::of(
            &Target::parse("site.test").unwrap(),
            visit.clone(),
            &Rules::built_in(),
            50,
        );
        let cut = Report::of(
            &Target::parse("site.test").unwrap(),
            visit,
            &Rules::built_in(),
            100,
        );

        assert_eq!(found_at(&shown.followed()[0]), ["Express", "Node.js"]);
        assert_eq!(shown.hidden_in_all(), 0);
        assert!(cut.followed()[0].technologies.is_empty());
        assert_eq!(cut.followed()[0].hidden, 2);
        assert_eq!((cut.hidden, cut.hidden_in_all()), (0, 2));
    }

    #[test]
    fn hosts_that_were_not_followed_are_mentioned() {
        let mut visit = snapshot(&[], "<p>hello</p>");
        visit.apis = Some(Apis {
            followed: Vec::new(),
            over_limit: 2,
            refused: 1,
            elsewhere: (1..=6).map(|i| format!("api.other{i}.test")).collect(),
        });

        let report = Report::of(
            &Target::parse("site.test").unwrap(),
            visit.clone(),
            &Rules::built_in(),
            50,
        );

        assert_eq!(
            report.notes,
            [
                "2 more API hosts of the site were not followed (--follow-limit allows more)",
                "1 API host on a private address was not followed (--allow-private follows it)",
                "the site's code also calls APIs on other sites, which are not followed: \
                 api.other1.test, api.other2.test, api.other3.test, api.other4.test and 2 more",
            ]
        );
        assert_eq!(report.apis.as_deref().map(<[Api]>::len), Some(0));

        visit.apis = Some(Apis {
            over_limit: 1,
            refused: 3,
            ..Apis::default()
        });
        let report = Report::of(
            &Target::parse("site.test").unwrap(),
            visit,
            &Rules::built_in(),
            50,
        );
        assert_eq!(
            report.notes,
            [
                "1 more API host of the site was not followed (--follow-limit allows more)",
                "3 API hosts on private addresses were not followed (--allow-private follows them)",
            ]
        );
    }

    /// A site that shows nothing of itself on its page: files handed out by
    /// nginx, with an API under `/api` that FastAPI answers.
    async fn a_site_that_hides_its_backend() -> u16 {
        serve(|request| {
            let path = request.split(' ').nth(1).unwrap_or_default();
            if path == "/" {
                response(
                    "200 OK",
                    &[],
                    &page(r#"<script src="/app.js"></script>"#, r#"<div id="root"></div>"#),
                )
            } else if path == "/app.js" {
                response("200 OK", &[], r#"fetch("/api/items").then(render)"#)
            } else if path.starts_with("/api/") {
                response(
                    "404 Not Found",
                    &[("Server", "uvicorn"), ("Content-Type", "application/json")],
                    r#"{"detail":"Not Found"}"#,
                )
            } else {
                response(
                    "404 Not Found",
                    &[],
                    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.25.3</center>\r\n</body>\r\n</html>\r\n",
                )
            }
        })
        .await
    }

    #[tokio::test]
    async fn what_a_missing_page_shows_is_part_of_the_scan() {
        let port = a_site_that_hides_its_backend().await;

        let plain = scanner(0, 50).scan(&target(port, "/")).await;
        let deep = scanner_asking(None, None, true, 0, 50)
            .scan(&target(port, "/"))
            .await;

        // The page gives nothing away.
        assert!(plain.technologies.is_empty(), "{:?}", names(&plain));
        assert!(plain.probes.is_none());

        // Python first: two of the others say so.
        assert_eq!(names(&deep), ["Python", "FastAPI", "Uvicorn", "nginx"]);
        let nginx = &deep.technologies[3];
        assert_eq!(nginx.version.as_deref(), Some("1.25.3"));
        assert_eq!(
            nginx.evidence,
            ["error page <hr><center>nginx/1.25.3</center> (missing page)"]
        );
        assert_eq!(
            deep.technologies[1].evidence,
            [r#"error page {"detail":"Not Found"} (missing page under /api)"#]
        );
        assert_eq!(
            deep.technologies[2].evidence,
            ["header server: uvicorn (missing page under /api)"]
        );

        let probes = deep.probes.as_deref().unwrap();
        assert_eq!(probes.len(), 2);
        assert_eq!(
            probes[0].url,
            format!("http://127.0.0.1:{port}/zss-missing-page")
        );
        assert_eq!((probes[0].status, &probes[0].error), (Some(404), &None));
        assert_eq!((&probes[0].under, &probes[0].named_in), (&None, &None));
        assert_eq!(probes[1].under.as_deref(), Some("/api"));
        assert_eq!(probes[1].named_in.as_deref(), Some("app.js"));
        assert_eq!(probes[1].status, Some(404));
        // The page itself loaded: there is no error page to warn about.
        assert_eq!(deep.status, Some(200));
        assert!(deep.notes.is_empty(), "{:?}", deep.notes);
    }

    #[tokio::test]
    async fn a_saved_scan_keeps_how_the_site_refused() {
        let port = a_site_that_hides_its_backend().await;
        let scratch = Scratch::new();
        let scanner = scanner_asking(Some(Store::open(&scratch.0).unwrap()), None, true, 0, 50);

        let live = scanner.scan(&target(port, "/")).await;

        assert_eq!(names(&live), ["Python", "FastAPI", "Uvicorn", "nginx"]);
        let files = store::files(&scratch.0).unwrap();
        let (saved_target, saved) = store::load(&files[0]).unwrap();
        let replayed = Report::of(&saved_target, saved, &Rules::built_in(), 50);
        assert_eq!(
            serde_json::to_value(&replayed).unwrap(),
            serde_json::to_value(&live).unwrap()
        );
    }

    #[tokio::test]
    async fn a_followed_host_shows_how_it_refuses_too() {
        // An API host with nothing at its front but the way elsewhere.
        let api = serve(|request| match request.split(' ').nth(1) {
            Some("/") => response("302 Found", &[("Location", "https://docs.site.test/")], ""),
            _ => response(
                "404 Not Found",
                &[],
                r#"{"message":"Route GET:/zss-missing-page not found","error":"Not Found","statusCode":404}"#,
            ),
        })
        .await;
        let port = serve(move |request| {
            if request.starts_with("GET / ") {
                response(
                    "200 OK",
                    &[],
                    &format!(r#"<script>fetch("http://127.0.0.1:{api}/v1/items")</script>"#),
                )
            } else {
                response("404 Not Found", &[], "")
            }
        })
        .await;

        let followed = scanner_with(None, Some(3), 0, 50)
            .scan(&target(port, "/"))
            .await;
        let deep = scanner_asking(None, Some(3), true, 0, 50)
            .scan(&target(port, "/"))
            .await;

        let host = &followed.followed()[0];
        assert!(host.technologies.is_empty(), "{:?}", found_at(host));
        assert!(host.probes.is_none());

        let host = &deep.followed()[0];
        assert_eq!(found_at(host), ["Fastify", "Node.js"]);
        assert_eq!(host.status, Some(302));
        assert_eq!(
            host.redirects_to.as_deref(),
            Some("https://docs.site.test/")
        );
        let probes = host.probes.as_deref().unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(
            probes[0].url,
            format!("http://127.0.0.1:{api}/zss-missing-page")
        );
        assert_eq!(probes[0].status, Some(404));
    }

    #[test]
    fn a_request_that_got_no_answer_is_reported_with_the_reason() {
        let mut visit = snapshot(&[], "<p>hello</p>");
        let mut unanswered = crate::testing::probe(Some("/api"), 404, &[], "");
        unanswered.outcome = Outcome::Failed("timed out after 10s (--timeout allows more)".into());
        visit.probes = Some(vec![
            crate::testing::probe(None, 200, &[], "<p>hello</p>"),
            unanswered,
        ]);

        let report = Report::of(
            &Target::parse("site.test").unwrap(),
            visit,
            &Rules::built_in(),
            50,
        );

        let probes = report.probes.as_deref().unwrap();
        assert_eq!((probes[0].status, &probes[0].error), (Some(200), &None));
        assert_eq!(probes[1].status, None);
        assert_eq!(
            probes[1].error.as_deref(),
            Some("timed out after 10s (--timeout allows more)")
        );
        assert_eq!(probes[1].url, "https://site.test/api/zss-missing-page");
        // Not being answered there is nothing to remark on for the site.
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        assert!(report.error.is_none());
    }

    #[test]
    fn a_file_that_is_no_snapshot_is_reported_under_its_name() {
        let report = Report::unreadable_snapshot(
            Path::new("kept/site.test.json"),
            "not a snapshot: EOF while parsing a value at line 1 column 0".into(),
        );
        assert_eq!(report.target, "kept/site.test.json");
        assert_eq!(
            report.error.as_deref(),
            Some("not a snapshot: EOF while parsing a value at line 1 column 0")
        );
        assert_eq!(report.url, None);
    }

    // What the DNS says.

    /// A visit to `https://www.site.test/` that showed nothing, of whose
    /// host the DNS says `dns`.
    fn placed(dns: Dns) -> Snapshot {
        let mut visit = snapshot(&[("content-type", "text/html")], "<p>hello</p>");
        visit.hops[0].url = "https://www.site.test/".into();
        visit.dns = Some(dns);
        visit
    }

    #[test]
    fn what_the_dns_says_is_reported_with_what_it_shows() {
        let dns = Dns {
            aliases: vec!["cname.vercel-dns.com".into()],
            name_servers: vec!["ns1.keeper.test".into()],
            reverse: Vec::new(),
            failed: None,
        };
        let target = Target::parse("www.site.test").unwrap();

        let report = Report::of(&target, placed(dns.clone()), &Rules::built_in(), 50);

        assert_eq!(names(&report), ["Vercel"]);
        assert_eq!(
            report.technologies[0].evidence,
            ["host is an alias for cname.vercel-dns.com"]
        );
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        assert_eq!(report.dns, Some(dns));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["dns"]["aliases"][0], "cname.vercel-dns.com");
        assert_eq!(json["dns"]["name_servers"][0], "ns1.keeper.test");
    }

    #[test]
    fn what_the_dns_says_of_a_followed_host_is_reported_with_that_host() {
        let mut api = snapshot(&[("x-powered-by", "Express")], "Cannot GET /");
        api.hops[0].url = "https://api.site.test/".into();
        api.hops[0].status = 404;
        api.dns = Some(Dns {
            aliases: vec!["frozen-river-1234.herokudns.com".into()],
            ..Dns::default()
        });
        let mut visit = placed(Dns::default());
        visit.apis = Some(Apis {
            followed: vec![Followed {
                url: "https://api.site.test/".into(),
                named_in: "the page".into(),
                outcome: Outcome::Answered(Box::new(api)),
            }],
            ..Apis::default()
        });
        let target = Target::parse("www.site.test").unwrap();

        let report = Report::of(&target, visit, &Rules::built_in(), 50);

        // The page's host is nowhere in particular. The API's is on Heroku.
        assert!(report.technologies.is_empty());
        let api = &report.followed()[0];
        let found: Vec<&str> = api.technologies.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(found, ["Express", "Node.js", "Heroku"]);
        assert_eq!(
            api.dns.as_ref().unwrap().aliases,
            ["frozen-river-1234.herokudns.com"]
        );
    }

    /// A visit to `www.site.test` that followed `hosts`, with what the DNS
    /// said of the site and of each host.
    fn followed_with(site: Dns, hosts: &[(&str, Dns)]) -> Snapshot {
        let mut visit = placed(site);
        visit.apis = Some(Apis {
            followed: hosts
                .iter()
                .map(|(host, dns)| {
                    let mut api = snapshot(&[], "");
                    api.hops[0].url = format!("https://{host}/");
                    api.dns = Some(dns.clone());
                    Followed {
                        url: format!("https://{host}/"),
                        named_in: "the page".into(),
                        outcome: Outcome::Answered(Box::new(api)),
                    }
                })
                .collect(),
            ..Apis::default()
        });
        visit
    }

    #[test]
    fn a_dns_that_was_not_heard_from_about_a_followed_host_is_noted() {
        let target = Target::parse("www.site.test").unwrap();
        let silent = Dns {
            failed: Some("no name server answered in time".into()),
            ..Dns::default()
        };
        let notes = |site: Dns, hosts: &[(&str, Dns)]| {
            Report::of(&target, followed_with(site, hosts), &Rules::built_in(), 50).notes
        };

        assert_eq!(
            notes(
                Dns::default(),
                &[
                    ("api.site.test", silent.clone()),
                    ("cdn.site.test", Dns::default())
                ]
            ),
            [
                "the DNS left a question about api.site.test unanswered (no name server \
                 answered in time), so some of what it tells of where that host is kept may \
                 be missing"
            ]
        );
        assert_eq!(
            notes(
                Dns::default(),
                &[
                    ("api.site.test", silent.clone()),
                    ("cdn.site.test", silent.clone())
                ]
            ),
            [
                "the DNS left questions about 2 of the hosts that were followed unanswered \
                 (no name server answered in time), so some of what it tells of where those \
                 are kept may be missing"
            ]
        );
        // What kept it from answering about the site is told once.
        assert_eq!(
            notes(silent.clone(), &[("api.site.test", silent)]),
            [
                "the DNS was not heard from (no name server answered in time), so what it \
                 tells of where the site is kept is missing"
            ]
        );
        assert!(notes(Dns::default(), &[("api.site.test", Dns::default())]).is_empty());
    }

    #[test]
    fn a_visit_that_verified_no_certificate_is_noted() {
        let target = Target::parse("www.site.test").unwrap();
        let mut visit = snapshot(&[("server", "nginx")], "");
        assert!(
            Report::of(&target, visit.clone(), &Rules::built_in(), 50)
                .notes
                .is_empty()
        );

        visit.unverified = true;
        let report = Report::of(&target, visit, &Rules::built_in(), 50);
        assert_eq!(
            report.notes,
            [
                "the certificate was not verified (--insecure), so the answer may be from \
                 someone other than the site"
            ]
        );
    }

    #[test]
    fn a_dns_that_was_not_heard_from_is_noted() {
        let target = Target::parse("www.site.test").unwrap();
        let silent = Dns {
            failed: Some("no name server answered in time".into()),
            ..Dns::default()
        };

        let report = Report::of(&target, placed(silent), &Rules::built_in(), 50);

        assert_eq!(
            report.notes,
            [
                "the DNS was not heard from (no name server answered in time), so what it \
              tells of where the site is kept is missing"
            ]
        );
        // The scan itself went well.
        assert_eq!(report.error, None);

        // Where some of it was learnt, the note does not say that none was.
        let partly = Dns {
            aliases: vec!["cname.vercel-dns.com".into()],
            failed: Some("no name server answered in time".into()),
            ..Dns::default()
        };
        let report = Report::of(&target, placed(partly), &Rules::built_in(), 50);
        assert_eq!(
            report.notes,
            [
                "the DNS left a question unanswered (no name server answered in time), so \
                 some of what it tells of where the site is kept may be missing"
            ]
        );
        let found: Vec<&str> = report
            .technologies
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        assert_eq!(found, ["Vercel"]);

        // A scan that left the DNS alone has nothing to note.
        let mut unasked = placed(Dns::default());
        unasked.dns = None;
        let report = Report::of(&target, unasked, &Rules::built_in(), 50);
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        assert_eq!(report.dns, None);
    }
}
