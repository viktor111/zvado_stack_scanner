//! Scanning a target: visiting it, then working out what it runs on.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use reqwest::StatusCode;
use serde::Serialize;

use crate::cert::CertInfo;
use crate::detect::{self, Detection};
use crate::fetch::Fetcher;
use crate::rules::Rules;
use crate::snapshot::Snapshot;
use crate::store::Store;
use crate::target::Target;
use crate::text;

/// Pause before retrying a failed visit.
const RETRY_DELAY: Duration = Duration::from_millis(250);

/// Longest piece of an unparseable target kept in its report.
const MAX_INVALID_TARGET: usize = 60;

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
    /// The certificate of the server that sent the page.
    pub certificate: Option<CertInfo>,
    /// Why the target was not scanned, when it was not.
    pub error: Option<String>,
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
            certificate: None,
            error: Some(error),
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
        if page.status >= 400 {
            notes.push(format!(
                "the server answered {}, so this describes an error page, which may come \
                 from something in front of the site rather than the site itself",
                status_line(page.status)
            ));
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

        let all = detect::detect(rules, &snapshot);
        let found = all.len();
        let technologies: Vec<Detection> = all
            .into_iter()
            .filter(|detection| detection.confidence >= min_confidence)
            .collect();

        Report {
            target: target.to_string(),
            url: Some(target.url.to_string()),
            final_url: Some(page.url.clone()),
            status: Some(page.status),
            redirects: snapshot.hops.len() - 1,
            address: page.address.clone(),
            hidden: found - technologies.len(),
            technologies,
            notes,
            scripts: snapshot.script_count.map(|count| ScriptsRead {
                listed: count.listed,
                read: snapshot.scripts.len(),
            }),
            certificate: snapshot.certificate,
            error: None,
        }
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
    unsaved: AtomicUsize,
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
            unsaved: AtomicUsize::new(0),
            options,
        }
    }

    /// How many of the visits made so far could not be saved.
    pub fn unsaved(&self) -> usize {
        self.unsaved.load(Ordering::SeqCst)
    }

    pub async fn scan(&self, target: &Target) -> Report {
        let mut retries_left = self.options.retries;
        loop {
            match self.fetcher.fetch(target).await {
                Ok(snapshot) => {
                    let unsaved = self
                        .store
                        .as_ref()
                        .and_then(|store| store.save(target, &snapshot).err());
                    let mut report =
                        Report::of(target, snapshot, &self.rules, self.options.min_confidence);
                    if let Some(error) = unsaved {
                        self.unsaved.fetch_add(1, Ordering::SeqCst);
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
        let fetcher = Fetcher::new(fetch::Options {
            timeout: Duration::from_secs(5),
            user_agent: "zss-test".into(),
            insecure: false,
            scripts: true,
            allow_private: false,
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
        assert_eq!(scanner.unsaved(), 0);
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
        assert_eq!(scanner.unsaved(), 1);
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
        assert_eq!(scanner.unsaved(), 0);
        assert!(store::files(&scratch.0).unwrap().is_empty());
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
}
