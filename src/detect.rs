//! Drawing conclusions from a snapshot: which technologies its evidence
//! points to, and how strongly.

use serde::Serialize;

use crate::page::Page;
use crate::rules::{Category, Rules, Signal, Source};
use crate::snapshot::{Script, Snapshot};
use crate::text;

/// Most confidence any amount of evidence adds up to. Everything here is
/// inferred from outside, and a server can say whatever it likes.
const MAX_CONFIDENCE: f64 = 0.99;

/// Longest piece of a page or header quoted as evidence, in columns.
const MAX_QUOTE: usize = 80;

/// Longest name of a script's file quoted as evidence, in columns.
const MAX_FILE_NAME: usize = 40;

/// Longest version worth believing.
const MAX_VERSION_LENGTH: usize = 24;

/// A technology the evidence points to.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Detection {
    pub name: String,
    pub category: Category,
    pub version: Option<String>,
    /// How likely the technology is in use, in percent.
    pub confidence: u8,
    /// What pointed to it, strongest first.
    pub evidence: Vec<String>,
}

/// The kinds of source, each of which counts once towards a detection.
///
/// Two matches of one kind mostly restate a single fact (a CDN names itself
/// in three headers), so only the strongest counts. Matches of different
/// kinds were produced by different parts of the site and corroborate each
/// other.
const KINDS: usize = 7;

/// The kind that code is.
const CODE: usize = 5;

fn kind(source: &Source) -> usize {
    match source {
        Source::Header(_) => 0,
        Source::Cookie => 1,
        Source::Html => 2,
        Source::Meta(_) => 3,
        Source::Script => 4,
        Source::ScriptBody => CODE,
        Source::CertIssuer => 6,
    }
}

/// A signal that matched.
struct Hit {
    kind: usize,
    weight: f64,
    evidence: String,
    version: Option<String>,
}

/// The technologies of `rules` that `snapshot` points to, by category and
/// then from most to least likely. Includes the unlikely ones: the caller
/// decides how sure is sure enough.
pub fn detect(rules: &Rules, snapshot: &Snapshot) -> Vec<Detection> {
    let techs = rules.techs();
    let facts = Facts::of(snapshot);

    // What each technology's own signals say.
    let mut hits: Vec<Vec<Hit>> = Vec::with_capacity(techs.len());
    let mut own = Vec::with_capacity(techs.len());
    for tech in techs {
        let mut strongest = [0.0_f64; KINDS];
        let mut found = Vec::new();
        for signal in &tech.signals {
            if let Some(hit) = facts.find(signal) {
                let slot = &mut strongest[hit.kind];
                *slot = slot.max(hit.weight);
                found.push(hit);
            }
        }
        found.sort_by(|a, b| b.weight.total_cmp(&a.weight));
        // A library shows in its code in many ways at once, which all say
        // the same. One is quoted: the one that gives the version, or else
        // the strongest.
        let quoted = found
            .iter()
            .position(|hit| hit.kind == CODE && hit.version.is_some())
            .or_else(|| found.iter().position(|hit| hit.kind == CODE));
        let mut position = 0..;
        found.retain(|hit| {
            let position = position.next();
            hit.kind != CODE || position == quoted
        });
        own.push(either(strongest));
        hits.push(found);
    }

    // What follows from the others. A technology is at least as likely as
    // the likeliest one that implies it. Implications never circle, so
    // chains settle within as many rounds as there are technologies.
    let mut confidence = own.clone();
    let mut implied_by: Vec<Option<usize>> = vec![None; techs.len()];
    for _ in 0..techs.len() {
        let before = confidence.clone();
        for (from, tech) in techs.iter().enumerate() {
            for &to in &tech.implies {
                let lent = implied_by[to].map_or(0.0, |lender| confidence[lender]);
                if confidence[from] > lent {
                    implied_by[to] = Some(from);
                }
            }
        }
        for (to, lender) in implied_by.iter().enumerate() {
            if let Some(lender) = lender {
                confidence[to] = either([own[to], confidence[*lender]]);
            }
        }
        if confidence == before {
            break;
        }
    }

    // Evidence that a likelier technology accounts for.
    let before = confidence.clone();
    for (winner, tech) in techs.iter().enumerate() {
        for &loser in &tech.excludes {
            if before[winner] > 0.0 && before[winner] >= before[loser] {
                confidence[loser] = 0.0;
            }
        }
    }

    // Within a category: the likeliest first, and of two equally likely, the
    // one that was seen before the one that was only inferred.
    let mut detections: Vec<(bool, Detection)> = techs
        .iter()
        .enumerate()
        .filter_map(|(index, tech)| {
            let percent = (confidence[index].min(MAX_CONFIDENCE) * 100.0).round() as u8;
            if percent == 0 {
                return None;
            }
            let found = &hits[index];
            let mut evidence: Vec<String> = found.iter().map(|hit| hit.evidence.clone()).collect();
            if let Some(lender) = implied_by[index] {
                evidence.push(format!("implied by {}", techs[lender].name));
            }
            let detection = Detection {
                name: tech.name.clone(),
                category: tech.category,
                version: found.iter().find_map(|hit| hit.version.clone()),
                confidence: percent,
                evidence,
            };
            Some((found.is_empty(), detection))
        })
        .collect();
    detections.sort_by(|(a_inferred, a), (b_inferred, b)| {
        (a.category, b.confidence, a_inferred, &a.name).cmp(&(
            b.category,
            a.confidence,
            b_inferred,
            &b.name,
        ))
    });
    detections
        .into_iter()
        .map(|(_, detection)| detection)
        .collect()
}

/// The chance that at least one of several independent observations is
/// right, given the chance that each is.
fn either<const N: usize>(chances: [f64; N]) -> f64 {
    1.0 - chances.iter().map(|chance| 1.0 - chance).product::<f64>()
}

/// A snapshot laid out the way the rules look at it.
struct Facts<'a> {
    /// Headers of every response, redirects included.
    headers: Vec<(&'a str, &'a str)>,
    /// Names of the cookies set by any response.
    cookies: Vec<&'a str>,
    html: &'a str,
    /// The page's `<meta>` tags, the addresses of its scripts, and the code
    /// written into it.
    page: Page,
    /// The scripts that were fetched.
    scripts: &'a [Script],
    issuer: Option<&'a str>,
}

impl<'a> Facts<'a> {
    fn of(snapshot: &'a Snapshot) -> Self {
        let headers: Vec<(&str, &str)> = snapshot
            .hops
            .iter()
            .flat_map(|hop| &hop.headers)
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let cookies = headers
            .iter()
            .filter(|(name, _)| *name == "set-cookie")
            .filter_map(|(_, value)| {
                let name = value.split(['=', ';']).next()?.trim();
                (!name.is_empty()).then_some(name)
            })
            .collect();
        Facts {
            headers,
            cookies,
            html: &snapshot.body,
            page: Page::parse(&snapshot.body),
            scripts: &snapshot.scripts,
            issuer: snapshot
                .certificate
                .as_ref()
                .map(|certificate| certificate.issuer.as_str()),
        }
    }

    /// Looks for `signal` in its source. Of several matches, one that gives
    /// a version is preferred.
    fn find(&self, signal: &Signal) -> Option<Hit> {
        let pattern = &signal.pattern;
        let versioned = pattern
            .capture_names()
            .flatten()
            .any(|name| name == "version");
        let mut found: Option<Hit> = None;
        let mut consider = |text: &str, describe: &dyn Fn(&str) -> String| {
            // Nothing more to learn once the version is known, or when the
            // signal cannot tell it.
            if found
                .as_ref()
                .is_some_and(|hit| !versioned || hit.version.is_some())
            {
                return;
            }
            let Some(captures) = pattern.captures(text) else {
                return;
            };
            let version = captures
                .name("version")
                .map(|version| version.as_str())
                .filter(|version| is_version(version))
                .map(str::to_string);
            if found.is_none() || version.is_some() {
                let matched = captures.get(0).map_or("", |all| all.as_str());
                found = Some(Hit {
                    kind: kind(&signal.source),
                    weight: signal.weight,
                    evidence: describe(matched),
                    version,
                });
            }
        };

        match &signal.source {
            Source::Header(wanted) => {
                for (name, value) in &self.headers {
                    if name == wanted {
                        consider(value, &|_| format!("header {name}: {}", quote(value)));
                    }
                }
            }
            Source::Cookie => {
                for name in &self.cookies {
                    consider(name, &|_| format!("cookie {}", quote(name)));
                }
            }
            Source::Html => consider(self.html, &|matched| format!("html {}", quote(matched))),
            Source::Meta(wanted) => {
                for (name, content) in &self.page.metas {
                    if name == wanted {
                        consider(content, &|_| format!("meta {name}: {}", quote(content)));
                    }
                }
            }
            Source::Script => {
                for address in &self.page.scripts {
                    consider(address, &|_| {
                        format!("script {}", text::shorten_middle(address, MAX_QUOTE))
                    });
                }
            }
            Source::ScriptBody => {
                for script in self.scripts {
                    consider(&script.body, &|matched| {
                        format!("code in {}: {}", file_name(&script.url), quote(matched))
                    });
                }
                for code in &self.page.inline {
                    consider(code, &|matched| {
                        format!("code in the page: {}", quote(matched))
                    });
                }
            }
            Source::CertIssuer => {
                if let Some(issuer) = self.issuer {
                    consider(issuer, &|_| {
                        format!("certificate issued by {}", quote(issuer))
                    });
                }
            }
        }
        found
    }
}

/// The file a script's address ends in, which is the name a reader knows it
/// by.
pub fn file_name(address: &str) -> String {
    let path = address.split(['?', '#']).next().unwrap_or(address);
    let name = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path);
    text::shorten_middle(name, MAX_FILE_NAME)
}

/// Whether `text` looks like a version number rather than like whatever else
/// a pattern happened to capture.
fn is_version(text: &str) -> bool {
    text.len() <= MAX_VERSION_LENGTH
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
}

/// `text` on one line and short enough to sit in a list of evidence.
fn quote(text: &str) -> String {
    let one_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text::truncate(&one_line, MAX_QUOTE)
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;
    use crate::testing::{page, script, snapshot};

    /// A small rule set for trying the arithmetic on round numbers.
    static RULES: LazyLock<Rules> = LazyLock::new(|| {
        rules(
            r#"
            [[tech]]
            name = "Widget"
            category = "frontend"
            signals = [
              { where = "header", name = "x-widget", weight = 0.5 },
              { where = "header", name = "server", pattern = '^widget(?:/(?<version>.+))?', weight = 0.8 },
              { where = "cookie", pattern = '^widget_session$', weight = 0.5 },
              { where = "html", pattern = 'widget\.js', weight = 0.5 },
            ]

            [[tech]]
            name = "Kit"
            category = "frontend"
            implies = ["Engine"]
            signals = [{ where = "header", name = "x-kit", weight = 0.9 }]

            [[tech]]
            name = "Engine"
            category = "backend"
            implies = ["Language"]
            signals = [{ where = "header", name = "x-engine", weight = 0.5 }]

            [[tech]]
            name = "Language"
            category = "backend"

            [[tech]]
            name = "New"
            category = "server"
            excludes = ["Old"]
            signals = [{ where = "cookie", pattern = '^new$', weight = 0.9 }]

            [[tech]]
            name = "Old"
            category = "server"
            signals = [
              { where = "header", name = "x-shared", weight = 0.6 },
              { where = "cookie", pattern = '^old$', weight = 0.95 },
            ]
            "#,
        )
    });

    fn rules(text: &str) -> Rules {
        Rules::load([("test.toml", text)]).unwrap()
    }

    fn run(headers: &[(&str, &str)], body: &str) -> Vec<Detection> {
        detect(&RULES, &snapshot(headers, body))
    }

    fn found<'a>(detections: &'a [Detection], name: &str) -> &'a Detection {
        detections
            .iter()
            .find(|detection| detection.name == name)
            .unwrap_or_else(|| panic!("{name} was not detected among {detections:#?}"))
    }

    fn names(detections: &[Detection]) -> Vec<&str> {
        detections.iter().map(|d| d.name.as_str()).collect()
    }

    #[test]
    fn nothing_is_detected_without_evidence() {
        assert!(run(&[("content-type", "text/html")], "<p>hello</p>").is_empty());
    }

    #[test]
    fn one_signal_gives_its_own_weight() {
        let detections = run(&[("x-widget", "1")], "");
        let widget = found(&detections, "Widget");
        assert_eq!(widget.confidence, 50);
        assert_eq!(widget.evidence, ["header x-widget: 1"]);
    }

    #[test]
    fn signals_of_one_kind_do_not_add_up() {
        let detections = run(&[("x-widget", "1"), ("server", "widget")], "");
        let widget = found(&detections, "Widget");
        assert_eq!(widget.confidence, 80);
        // Both are still listed, strongest first.
        assert_eq!(
            widget.evidence,
            ["header server: widget", "header x-widget: 1"]
        );
    }

    #[test]
    fn signals_of_different_kinds_corroborate() {
        let detections = run(
            &[
                ("x-widget", "1"),
                ("set-cookie", "widget_session=abc; Path=/"),
            ],
            "",
        );
        assert_eq!(found(&detections, "Widget").confidence, 75);

        let detections = run(
            &[("x-widget", "1"), ("set-cookie", "widget_session=abc")],
            r#"<script src="/static/widget.js"></script>"#,
        );
        assert_eq!(found(&detections, "Widget").confidence, 88);
    }

    #[test]
    fn confidence_never_reaches_certainty() {
        let detections = run(
            &[
                ("server", "widget"),
                ("set-cookie", "new=1"),
                ("set-cookie", "widget_session=1"),
            ],
            "widget.js",
        );
        assert_eq!(found(&detections, "Widget").confidence, 95);

        let sure = rules(
            r#"
            [[tech]]
            name = "Sure"
            category = "server"
            signals = [
              { where = "header", name = "a", weight = 0.99 },
              { where = "cookie", pattern = '^c$', weight = 0.99 },
            ]
            "#,
        );
        let detections = detect(&sure, &snapshot(&[("a", "1"), ("set-cookie", "c=1")], ""));
        assert_eq!(found(&detections, "Sure").confidence, 99);
    }

    #[test]
    fn version_is_taken_from_the_named_group() {
        let detections = run(&[("server", "widget/2.4.1")], "");
        assert_eq!(
            found(&detections, "Widget").version.as_deref(),
            Some("2.4.1")
        );

        let detections = run(&[("server", "widget")], "");
        assert_eq!(found(&detections, "Widget").version, None);
    }

    #[test]
    fn a_capture_that_is_no_version_is_not_reported_as_one() {
        for junk in [
            "widget/<script>",
            "widget/v2",
            "widget/2.0 (Ubuntu)",
            "widget/\x1b[2J",
            "widget/1.2.3.4.5.6.7.8.9.10.11.12.13",
        ] {
            let detections = run(&[("server", junk)], "");
            let widget = found(&detections, "Widget");
            assert_eq!(widget.version, None, "{junk:?}");
            assert_eq!(widget.confidence, 80, "{junk:?}");
        }
    }

    #[test]
    fn a_match_with_a_version_is_preferred() {
        let detections = run(&[("server", "widget"), ("server", "widget/3.0")], "");
        let widget = found(&detections, "Widget");
        assert_eq!(widget.version.as_deref(), Some("3.0"));
        assert_eq!(widget.evidence, ["header server: widget/3.0"]);
    }

    #[test]
    fn headers_and_cookies_of_redirects_count() {
        let mut visit = snapshot(&[("content-type", "text/html")], "");
        visit.hops.insert(
            0,
            crate::snapshot::Hop {
                url: "http://site.test/".into(),
                status: 301,
                headers: vec![
                    ("x-widget".into(), "1".into()),
                    ("set-cookie".into(), "widget_session=1".into()),
                ],
                address: None,
            },
        );

        let detections = detect(&RULES, &visit);

        assert_eq!(found(&detections, "Widget").confidence, 75);
    }

    #[test]
    fn an_implied_technology_is_as_likely_as_what_implies_it() {
        let detections = run(&[("x-kit", "1")], "");
        assert_eq!(found(&detections, "Kit").confidence, 90);
        let engine = found(&detections, "Engine");
        assert_eq!(engine.confidence, 90);
        assert_eq!(engine.evidence, ["implied by Kit"]);
    }

    #[test]
    fn implication_adds_to_a_technologys_own_evidence() {
        let detections = run(&[("x-kit", "1"), ("x-engine", "1")], "");
        let engine = found(&detections, "Engine");
        assert_eq!(engine.confidence, 95);
        assert_eq!(engine.evidence, ["header x-engine: 1", "implied by Kit"]);
    }

    #[test]
    fn implications_chain() {
        let detections = run(&[("x-kit", "1")], "");
        let language = found(&detections, "Language");
        assert_eq!(language.confidence, 90);
        assert_eq!(language.evidence, ["implied by Engine"]);
    }

    #[test]
    fn nothing_is_implied_by_what_was_not_found() {
        let detections = run(&[("x-engine", "1")], "");
        assert_eq!(names(&detections), ["Engine", "Language"]);
        assert_eq!(found(&detections, "Language").confidence, 50);
    }

    #[test]
    fn a_likelier_technology_takes_over_shared_evidence() {
        let detections = run(&[("x-shared", "1"), ("set-cookie", "new=1")], "");
        assert_eq!(names(&detections), ["New"]);
    }

    #[test]
    fn stronger_evidence_of_its_own_keeps_a_technology() {
        let detections = run(&[("set-cookie", "new=1"), ("set-cookie", "old=1")], "");
        assert_eq!(names(&detections), ["Old", "New"]);
    }

    #[test]
    fn detections_are_grouped_by_category_and_sorted_by_confidence() {
        let detections = run(&[("x-kit", "1"), ("x-widget", "1"), ("x-shared", "1")], "");
        assert_eq!(
            names(&detections),
            ["Kit", "Widget", "Engine", "Language", "Old"]
        );
    }

    #[test]
    fn quoted_evidence_is_one_short_line() {
        let detections = run(&[("x-widget", &format!("a\n  b {}", "x".repeat(200)))], "");
        let evidence = &found(&detections, "Widget").evidence[0];
        assert!(
            evidence.starts_with("header x-widget: a b xxx"),
            "{evidence}"
        );
        assert!(evidence.ends_with('…'));
        assert!(text::width(evidence) <= "header x-widget: ".len() + MAX_QUOTE);
    }

    // What the real rules make of pages in the shape real sites send them.

    fn real(headers: &[(&str, &str)], body: &str) -> Vec<Detection> {
        detect(&Rules::built_in(), &snapshot(headers, body))
    }

    fn summary(detections: &[Detection]) -> Vec<String> {
        detections
            .iter()
            .filter(|detection| detection.confidence >= 50)
            .map(|d| match &d.version {
                Some(version) => format!("{} {version}", d.name),
                None => d.name.clone(),
            })
            .collect()
    }

    #[test]
    fn a_next_js_site_on_vercel() {
        let detections = real(
            &[
                ("server", "Vercel"),
                ("x-vercel-id", "fra1::abcde-1700000000000-0123456789ab"),
            ],
            &page(
                "",
                r#"<div id="__next"></div>
                   <script id="__NEXT_DATA__" type="application/json">{}</script>
                   <script src="/_next/static/chunks/main-0a1b2c3d.js" defer></script>"#,
            ),
        );
        assert_eq!(summary(&detections), ["Next.js", "React", "Vercel"]);
        assert_eq!(found(&detections, "React").evidence, ["implied by Next.js"]);
    }

    #[test]
    fn a_wordpress_site_behind_cloudflare() {
        let detections = real(
            &[
                ("server", "cloudflare"),
                ("cf-ray", "8a1b2c3d4e5f6a7b-SOF"),
                (
                    "link",
                    r#"<https://blog.test/wp-json/>; rel="https://api.w.org/""#,
                ),
                ("x-powered-by", "PHP/8.2.12"),
            ],
            &page(
                r#"<meta name="generator" content="WordPress 6.4.2">"#,
                r#"<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css">
                   <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>"#,
            ),
        );
        assert_eq!(
            summary(&detections),
            [
                "jQuery 3.7.1",
                "PHP 8.2.12",
                "WordPress 6.4.2",
                "Cloudflare"
            ]
        );
    }

    #[test]
    fn asp_net_core_on_iis_is_not_also_called_asp_net() {
        let detections = real(
            &[
                ("server", "Microsoft-IIS/10.0"),
                ("x-powered-by", "ASP.NET"),
                (
                    "set-cookie",
                    ".AspNetCore.Antiforgery.abc123=xyz; path=/; samesite=strict; httponly",
                ),
                (
                    "set-cookie",
                    "ARRAffinity=0123abcd; Path=/; HttpOnly; Secure",
                ),
            ],
            &page(
                "",
                r#"<input name="__RequestVerificationToken" type="hidden" value="x">"#,
            ),
        );
        assert_eq!(summary(&detections), ["ASP.NET Core", "IIS 10.0", "Azure"]);
    }

    #[test]
    fn classic_asp_net_is_still_recognised() {
        let detections = real(
            &[
                ("server", "Microsoft-IIS/8.5"),
                ("x-powered-by", "ASP.NET"),
                ("x-aspnet-version", "4.0.30319"),
            ],
            &page(
                "",
                r#"<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="x">"#,
            ),
        );
        assert_eq!(summary(&detections), ["ASP.NET 4.0.30319", "IIS 8.5"]);
    }

    #[test]
    fn kestrel_gives_away_asp_net_core() {
        let detections = real(&[("server", "Kestrel")], "{}");
        assert_eq!(summary(&detections), ["ASP.NET Core", "Kestrel"]);
    }

    #[test]
    fn tomcat_is_not_taken_for_apache() {
        let detections = real(&[("server", "Apache-Coyote/1.1")], "");
        assert_eq!(summary(&detections), ["Java", "Tomcat"]);

        let detections = real(&[("server", "Apache/2.4.58 (Ubuntu)")], "");
        assert_eq!(summary(&detections), ["Apache 2.4.58"]);
    }

    #[test]
    fn github_itself_is_not_taken_for_github_pages() {
        let detections = real(&[("server", "github.com")], "");
        assert!(summary(&detections).is_empty(), "{detections:#?}");

        let detections = real(
            &[
                ("server", "GitHub.com"),
                ("via", "1.1 varnish"),
                ("x-served-by", "cache-fra-eddf8230066-FRA"),
                ("x-fastly-request-id", "0123456789abcdef"),
            ],
            "",
        );
        assert_eq!(summary(&detections), ["GitHub Pages", "Fastly"]);
    }

    #[test]
    fn a_weak_hint_alone_stays_below_even_odds() {
        let detections = real(&[], &page("", r#"<div id="root"></div>"#));
        assert!(summary(&detections).is_empty());
        assert_eq!(found(&detections, "React").confidence, 35);
    }

    #[test]
    fn a_server_rendered_angular_page_gives_its_version() {
        let detections = real(
            &[],
            &page(
                "",
                r#"<app-root ng-version="17.3.1" ng-server-context="ssr"></app-root>"#,
            ),
        );
        assert_eq!(summary(&detections), ["Angular 17.3.1"]);
    }

    #[test]
    fn a_generator_gives_its_version_whatever_surrounds_it() {
        for (content, expected) in [
            ("Hugo 0.173.0", "Hugo 0.173.0"),
            ("Jekyll v4.4.1", "Jekyll 4.4.1"),
            ("Astro v7.5.1", "Astro 7.5.1"),
            ("Eleventy v2.0.1", "Eleventy 2.0.1"),
            ("Eleventy (Build Awesome) v4.0.0", "Eleventy 4.0.0"),
            ("VitePress v2.0.0-alpha.17", "VitePress 2.0.0-alpha.17"),
            ("WordPress 7.3-alpha-66114", "WordPress 7.3-alpha-66114"),
            ("WordPress 6.4.2", "WordPress 6.4.2"),
            ("WordPress", "WordPress"),
            ("mkdocs-1.6.1, mkdocs-material-9.5.44", "MkDocs 1.6.1"),
            ("Docusaurus v4.0.0", "Docusaurus 4.0.0"),
            ("Gatsby 4.24.6", "Gatsby 4.24.6"),
        ] {
            let head = format!(r#"<meta name="generator" content="{content}">"#);
            let detections = real(&[], &page(&head, ""));
            assert!(
                summary(&detections).contains(&expected.to_string()),
                "{content:?} gave {:?}",
                summary(&detections)
            );
        }
    }

    #[test]
    fn a_page_rendered_through_inertia_is_not_taken_for_vue() {
        let detections = real(
            &[],
            &page(
                r#"<script type="module" src="https://app.test/build/assets/app-BhMTv4mJ.js"></script>"#,
                r#"<div data-server-rendered="true" id="app"></div>"#,
            ),
        );
        assert_eq!(summary(&detections), ["Laravel", "PHP"]);
        assert_eq!(found(&detections, "Vue.js").confidence, 40);
    }

    #[test]
    fn a_rails_application() {
        let detections = real(
            &[
                ("x-runtime", "0.045120"),
                ("set-cookie", "_shop_session=abc%3D%3D; path=/; HttpOnly"),
            ],
            &page(
                r#"<meta name="csrf-param" content="authenticity_token">"#,
                "",
            ),
        );
        assert_eq!(summary(&detections), ["Ruby on Rails", "Ruby"]);
        assert_eq!(found(&detections, "Ruby on Rails").confidence, 98);
    }

    #[test]
    fn a_certificate_from_amazon_points_to_aws() {
        let mut visit = snapshot(&[("content-type", "text/html")], "");
        visit.certificate = Some(crate::testing::certificate(
            "C=US, O=Amazon, CN=Amazon RSA 2048 M02",
        ));
        let detections = detect(&Rules::built_in(), &visit);
        let aws = found(&detections, "AWS");
        assert_eq!(aws.confidence, 80);
        assert_eq!(
            aws.evidence,
            ["certificate issued by C=US, O=Amazon, CN=Amazon RSA 2048 M02"]
        );
    }

    /// What is detected on a page whose scripts, by address and code, are
    /// `scripts`.
    fn coded(scripts: &[(&str, &str)], body: &str) -> Vec<Detection> {
        let mut visit = snapshot(&[("content-type", "text/html")], body);
        visit.scripts = scripts
            .iter()
            .map(|(url, code)| script(url, code))
            .collect();
        detect(&Rules::built_in(), &visit)
    }

    #[test]
    fn react_is_recognised_inside_a_bundle_with_its_version() {
        // As react-dom 18 reads once minified.
        let detections = coded(
            &[(
                "https://site.test/assets/vendor-4f2a91.js",
                r#"var Zl={findFiberByHostInstance:wn,bundleType:0,version:"18.2.0-next-9e3b772b8-20220608",rendererPackageName:"react-dom"};function p(a){return"Minified React error #"+a}"#,
            )],
            &page("", r#"<div id="app"></div>"#),
        );

        assert_eq!(summary(&detections), ["React 18.2.0"]);
        let react = found(&detections, "React");
        assert_eq!(react.confidence, 95);
        assert_eq!(
            react.evidence,
            [
                r#"code in vendor-4f2a91.js: version:"18.2.0-next-9e3b772b8-20220608",rendererPackageName:"react-dom""#
            ]
        );
    }

    #[test]
    fn react_is_recognised_however_the_bundle_is_written() {
        // Not minified, and with the quotes another minifier prefers.
        for code in [
            "var internals = {\n  bundleType: 0,\n  version: \"19.0.0\",\n  rendererPackageName: \"react-dom\",\n};",
            "const i={bundleType:0,version:`19.0.0`,rendererPackageName:`react-dom`}",
            "const i={version:'19.0.0-rc-f994737d14-20240522',rendererPackageName:'react-dom'}",
            "const i={rendererPackageName:\"react-art\",reconcilerVersion:\"19.0.0\"}",
        ] {
            let detections = coded(&[("https://site.test/main.js", code)], "");
            assert_eq!(summary(&detections), ["React 19.0.0"], "{code}");
        }
    }

    #[test]
    fn the_version_is_looked_for_in_every_script() {
        let detections = coded(
            &[
                (
                    "https://site.test/chunks/react.js",
                    r#"throw Error("Minified React error #"+e)"#,
                ),
                (
                    "https://site.test/chunks/react-dom.js",
                    r#"x={version:"19.3.1",rendererPackageName:"react-dom"}"#,
                ),
            ],
            "",
        );

        let react = found(&detections, "React");
        assert_eq!(react.version.as_deref(), Some("19.3.1"));
        assert_eq!(
            react.evidence,
            [r#"code in react-dom.js: version:"19.3.1",rendererPackageName:"react-dom""#]
        );
    }

    #[test]
    fn a_library_that_imitates_react_is_not_taken_for_it() {
        // Preact answers to React's name without being it.
        let detections = coded(
            &[(
                "https://site.test/preact.js",
                r#"var n=Symbol.for("react.element");e.__PREACT_DEVTOOLS__&&e.__PREACT_DEVTOOLS__.attachPreact("10.19.3",l,{Fragment:k});t.version="17.0.2""#,
            )],
            "",
        );
        assert!(detections.is_empty(), "{detections:#?}");
    }

    #[test]
    fn frameworks_are_recognised_inside_their_bundles() {
        let cases: &[(&str, &str)] = &[
            (
                "/**\n* @vue/runtime-core v3.5.13\n* (c) 2018-present Yuxi (Evan) You and Vue contributors\n**/function Xe(e){return e?e.__v_isVNode===!0:!1}",
                "Vue.js 3.5.13",
            ),
            (
                "/**\n* vue v3.4.21\n* (c) 2018-present Yuxi (Evan) You and Vue contributors\n* @license MIT\n**/\nvar Vue=function(e){\"use strict\";",
                "Vue.js 3.4.21",
            ),
            (
                "/*!\n * Vue.js v2.7.16\n * (c) 2014-2023 Evan You\n */\n!function(t,e){",
                "Vue.js 2.7.16",
            ),
            ("const a=e=>e.__vccOpts||e;", "Vue.js"),
            (
                "const c={__v_isVNode:!0,__v_skip:!0,type:e,props:t}",
                "Vue.js",
            ),
            (
                "rootEl.setAttribute(`ng-version`,`22.3.4+sha-b184388`);var x=e?[`ng-version`,`22.3.4+sha-b184388`]:[]",
                "Angular 22.3.4",
            ),
            (
                "static ɵfac=function(t){return new(t||e)};static ɵcmp=ɵɵdefineComponent({type:e})",
                "Angular",
            ),
            (
                "/*\n AngularJS v1.8.2\n (c) 2010-2020 Google LLC. http://angularjs.org\n License: MIT\n*/\n(function(z){'use strict';",
                "AngularJS 1.8.2",
            ),
            (
                "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */\n!function(e,t){",
                "jQuery 3.7.1",
            ),
            (
                "/*! jQuery v3.6.0 -ajax,-ajax/jsonp,-effects | (c) OpenJS Foundation and other contributors | jquery.org/license */",
                "jQuery 3.6.0",
            ),
            (
                "ce.fn=ce.prototype={jquery:t,constructor:ce,length:0}",
                "jQuery",
            ),
            (
                "typeof window<\"u\"&&(window.__svelte||(window.__svelte={v:new Set})).v.add(\"4\");",
                "Svelte 4",
            ),
            (
                "typeof window<`u`&&((window.__svelte??={}).v??=new Set).add(`5`);",
                "Svelte 5",
            ),
            ("function c(e){e.$$.fragment&&e.$$.fragment.c()}", "Svelte"),
            (
                "(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[179],{}])",
                "webpack",
            ),
            (
                "(window[\"webpackJsonp\"]=window[\"webpackJsonp\"]||[]).push([[0],[]])",
                "webpack",
            ),
            (
                "const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=[\"assets/a.js\"])))=>i.map(i=>d[i]);",
                "Vite",
            ),
            (
                "(globalThis.TURBOPACK||(globalThis.TURBOPACK=[])).push([\"chunks/a.js\",{}])",
                "Turbopack",
            ),
            (
                "var n=globalThis.parcelRequire94c2;n.register(\"abc\",function(e,t){})",
                "Parcel",
            ),
            (
                "var b={get raw(){return at},version:\"3.14.9\",flushAndStopDeferringMutations:ie}",
                "Alpine.js 3.14.9",
            ),
            (
                "function k(e){return e._x_dataStack?e._x_dataStack:[]}",
                "Alpine.js",
            ),
        ];

        for (code, expected) in cases {
            let detections = coded(&[("https://site.test/assets/main-8d2f.js", code)], "");
            assert_eq!(summary(&detections), [*expected], "{code}");
        }
    }

    #[test]
    fn code_that_checks_for_vue_is_not_taken_for_vue() {
        // As an error tracker asks whether what it was handed is Vue's.
        let detections = coded(
            &[(
                "https://site.test/assets/index-8986b9ea.js",
                r#"function x(t){return!("object"!=typeof t||null===t||!(t.__isVue||t._isVue||t.__v_isVNode))}"#,
            )],
            "",
        );
        assert!(detections.is_empty(), "{detections:#?}");
    }

    #[test]
    fn what_is_built_on_part_of_vue_is_not_taken_for_vue() {
        // Alpine.js as it is served, with the comments of what went into it.
        let detections = coded(
            &[(
                "https://cdn.test/npm/alpinejs@3.14.9/dist/cdn.min.js",
                "/**\n* @vue/shared v3.5.41\n**/\n/**\n* @vue/reactivity v3.5.41\n**/(()=>{var e={__v_isRef:!0};function k(t){return t._x_dataStack}})()",
            )],
            "",
        );
        assert_eq!(summary(&detections), ["Alpine.js"]);
    }

    #[test]
    fn rspack_is_told_from_the_webpack_it_imitates() {
        // As GitHub's scripts read.
        let rspack = "export const __rspack_esm_ids=[10124];export const __webpack_modules__={451167(d,$,t){t.r($)}};import{__webpack_require__ as e}from\"@github/wp-runtime\";";
        let detections = coded(&[("https://site.test/assets/a.js", rspack)], "");
        assert_eq!(names(&detections), ["Rspack"]);

        // Rspack that splits its code the way webpack does.
        let both =
            format!("{rspack}(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{{}}])");
        let detections = coded(&[("https://site.test/assets/a.js", &both)], "");
        assert_eq!(names(&detections), ["Rspack"]);
    }

    #[test]
    fn a_library_built_with_webpack_does_not_make_the_site_so() {
        let detections = coded(
            &[(
                "https://cdn.test/docsearch.min.js",
                "!function(e,t){module.exports=t()}(this,function(){return function(e){function __webpack_require__(n){return e[n]}return __webpack_require__(0)}([])})",
            )],
            "",
        );

        assert!(summary(&detections).is_empty(), "{detections:#?}");
        assert_eq!(found(&detections, "webpack").confidence, 40);
    }

    #[test]
    fn code_is_matched_with_its_case_and_at_its_word_ends() {
        for code in [
            // A page of prose about tools, set in capitals or lower case.
            "var help='MINIFIED REACT ERROR #31; vue.js V2.7.16; turbopack; jquery v3.7.1 | (C)'",
            // Longer names that only contain a known one.
            "my__v_isVNodeish=1;NOTURBOPACKHERE=2;unproductionTips=3;x.window.__sveltekit=4",
            // A page number is not a version.
            "var page={title:'Vue.js vNext'};var s={version:'beta',rendererPackageName:'my-own'}",
        ] {
            let detections = coded(&[("https://site.test/a.js", code)], "");
            assert!(detections.is_empty(), "{code}: {detections:#?}");
        }
    }

    #[test]
    fn code_written_into_the_page_counts_as_code() {
        let detections = coded(
            &[],
            &page(
                r#"<script>(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{}])</script>"#,
                "",
            ),
        );

        let webpack = found(&detections, "webpack");
        assert_eq!(webpack.confidence, 95);
        assert_eq!(webpack.evidence, ["code in the page: self.webpackChunk"]);
    }

    #[test]
    fn data_kept_in_a_script_tag_is_not_code() {
        let detections = coded(
            &[],
            &page(
                r#"<script type="application/json">{"log":"Minified React error #31","b":"__vite__mapDeps"}</script>"#,
                "<p>Fixing Minified React error #31 in jQuery v3.7.1 | (c) pages</p>",
            ),
        );
        assert!(detections.is_empty(), "{detections:#?}");
    }

    #[test]
    fn one_line_of_code_is_quoted_however_much_of_it_matches() {
        let detections = coded(
            &[
                (
                    "https://site.test/assets/a.js",
                    "function Xe(e){return e?e.__v_isVNode===!0:!1}const a=e=>e.__vccOpts||e;",
                ),
                (
                    "https://site.test/assets/b.js",
                    "/**\n* @vue/runtime-dom v3.5.13\n**/function Xe(e){return e?e.__v_isVNode===!0:!1}",
                ),
            ],
            &page("", r#"<div id="app"><p data-v-7a3b9c2d>hello</p></div>"#),
        );

        let vue = found(&detections, "Vue.js");
        assert_eq!(vue.version.as_deref(), Some("3.5.13"));
        assert_eq!(
            vue.evidence,
            [
                "code in b.js: @vue/runtime-dom v3.5.13",
                "html data-v-7a3b9c2d>"
            ]
        );
        // The code and the page corroborate each other.
        assert_eq!(vue.confidence, 99);
    }

    #[test]
    fn code_and_the_address_it_came_from_corroborate_each_other() {
        let mut visit = snapshot(
            &[],
            &page(
                r#"<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>"#,
                "",
            ),
        );
        visit.scripts = vec![script(
            "https://code.jquery.com/jquery-3.7.1.min.js",
            "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */",
        )];

        let detections = detect(&Rules::built_in(), &visit);

        let jquery = found(&detections, "jQuery");
        assert_eq!(jquery.version.as_deref(), Some("3.7.1"));
        assert_eq!(jquery.confidence, 99);
        assert_eq!(
            jquery.evidence,
            [
                "script https://code.jquery.com/jquery-3.7.1.min.js",
                "code in jquery-3.7.1.min.js: jQuery v3.7.1 | (c)"
            ]
        );
    }

    #[test]
    fn evidence_from_code_cannot_bring_anything_along() {
        let detections = coded(
            &[(
                "https://site.test/a.js?x=\u{1b}[31m",
                "/*! jQuery v3.7.1\u{1b}[2J | (c) x */var a='\u{1b}[31mMinified React error #\u{7}'",
            )],
            "",
        );

        for detection in &detections {
            for line in &detection.evidence {
                assert!(!line.chars().any(char::is_control), "{line:?}");
            }
        }
        assert_eq!(names(&detections), ["React"]);
    }

    #[test]
    fn a_script_is_called_by_the_name_of_its_file() {
        assert_eq!(
            file_name("https://cdn.test/a/b/app.min.js?v=3#top"),
            "app.min.js"
        );
        assert_eq!(file_name("https://site.test/bundle/"), "bundle");
        assert_eq!(file_name("https://site.test/"), "site.test");
        let long = format!("https://site.test/{}.js", "a".repeat(100));
        assert_eq!(text::width(&file_name(&long)), MAX_FILE_NAME);
    }
}
