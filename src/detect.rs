//! Drawing conclusions from a snapshot: which technologies its evidence
//! points to, and how strongly.

use serde::Serialize;
use url::{Host, Url};

use crate::page::Page;
use crate::rules::{Category, Rules, Signal, Source, Tech};
use crate::snapshot::{Dns, Outcome, Probe, Script, Snapshot};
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
const KINDS: usize = 9;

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
        Source::ErrorPage => 7,
        // How a host is named, whose name servers answer for it and what
        // its address is called all come of the one choice of where to
        // keep the site.
        Source::Host | Source::NameServer | Source::ReverseDns => 8,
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

    // What follows from the others, and what a likelier technology accounts
    // for. A technology that is accounted for is not there, so nothing
    // follows from it either: what it lent is taken back, which may leave
    // another to be accounted for in turn. Each round takes at least one
    // technology out, so the rounds come to an end.
    let mut gone = vec![false; techs.len()];
    let (confidence, implied_by) = loop {
        let (confidence, implied_by) = settled(rules, &own, &gone);
        let accounted = accounted_for(techs, &confidence, &gone);
        if accounted.is_empty() {
            break (confidence, implied_by);
        }
        for loser in accounted {
            gone[loser] = true;
        }
    };

    // Within a category: the likeliest first, and of two equally likely, the
    // one that was seen before the one that was only inferred.
    let mut detections: Vec<(bool, Detection)> = techs
        .iter()
        .enumerate()
        .filter_map(|(index, tech)| {
            let percent = percent(confidence[index]);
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

/// How likely a technology is, as it is reported: in percent, and never
/// quite certain.
fn percent(confidence: f64) -> u8 {
    (confidence.min(MAX_CONFIDENCE) * 100.0).round() as u8
}

/// How likely each technology is once what follows from the others is
/// counted in, and which other each has the most of that from. The
/// technologies that are `gone` are not there: they are worth nothing and
/// lend nothing.
///
/// A technology is at least as likely as the likeliest one that implies
/// it. Implications never circle, so the technologies can be taken in an
/// order that has each one settled before it lends.
fn settled(rules: &Rules, own: &[f64], gone: &[bool]) -> (Vec<f64>, Vec<Option<usize>>) {
    let techs = rules.techs();
    let mut confidence: Vec<f64> = own
        .iter()
        .zip(gone)
        .map(|(own, gone)| if *gone { 0.0 } else { *own })
        .collect();
    let mut implied_by: Vec<Option<usize>> = vec![None; techs.len()];
    for &from in rules.in_order() {
        if gone[from] {
            continue;
        }
        if let Some(lender) = implied_by[from] {
            confidence[from] = either([own[from], confidence[lender]]);
        }
        for &to in &techs[from].implies {
            if gone[to] {
                continue;
            }
            // Of two that lend the same, the one written first is named.
            let lends_more = match implied_by[to] {
                None => confidence[from] > 0.0,
                Some(lender) => {
                    confidence[from] > confidence[lender]
                        || (confidence[from] == confidence[lender] && from < lender)
                }
            };
            if lends_more {
                implied_by[to] = Some(from);
            }
        }
    }
    (confidence, implied_by)
}

/// The technologies whose evidence another accounts for: each one that a
/// technology at least as likely excludes. How likely is as it is
/// reported, so that of two which both show as 99% one is the winner.
/// Where two exclude each other and are as likely as each other, the one
/// written first stays.
fn accounted_for(techs: &[Tech], confidence: &[f64], gone: &[bool]) -> Vec<usize> {
    let shown = |tech: usize| match gone[tech] {
        true => 0,
        false => percent(confidence[tech]),
    };
    let mut accounted = Vec::new();
    for (winner, tech) in techs.iter().enumerate() {
        if shown(winner) == 0 {
            continue;
        }
        for &loser in &tech.excludes {
            let mutual = techs[loser].excludes.contains(&winner);
            let wins = shown(winner) > shown(loser)
                || (shown(winner) == shown(loser) && !(mutual && loser < winner));
            if wins && shown(loser) > 0 {
                accounted.push(loser);
            }
        }
    }
    accounted
}

/// The chance that at least one of several independent observations is
/// right, given the chance that each is.
fn either<const N: usize>(chances: [f64; N]) -> f64 {
    1.0 - chances.iter().map(|chance| 1.0 - chance).product::<f64>()
}

/// A snapshot laid out the way the rules look at it.
struct Facts<'a> {
    /// Headers of every response, redirects included, each with where it
    /// was seen if that was not on the way to the page.
    headers: Vec<(&'a str, &'a str, Seen)>,
    /// Names of the cookies set by any response, each with where.
    cookies: Vec<(&'a str, Seen)>,
    /// What came with an error status, each with where.
    errors: Vec<(&'a str, Seen)>,
    html: &'a str,
    /// The page's `<meta>` tags, the addresses of its scripts, and the code
    /// written into it.
    page: Page,
    /// The scripts that were fetched.
    scripts: &'a [Script],
    issuer: Option<&'a str>,
    /// The name of the host that sent the page, when it has one.
    host: Option<String>,
    dns: Option<&'a Dns>,
}

impl<'a> Facts<'a> {
    fn of(snapshot: &'a Snapshot) -> Self {
        // The page first, so that what shows there is quoted from there.
        let mut answers = vec![(snapshot, Seen::default())];
        for probe in snapshot.probes.iter().flatten() {
            if let Outcome::Answered(answer) = &probe.outcome {
                answers.push((answer, Seen::at(probe)));
            }
        }

        let mut headers = Vec::new();
        let mut errors = Vec::new();
        for (answer, seen) in &answers {
            headers.extend(
                answer
                    .hops
                    .iter()
                    .flat_map(|hop| &hop.headers)
                    .map(|(name, value)| (name.as_str(), value.as_str(), seen.clone())),
            );
            if answer.page().status >= 400 && !answer.body.is_empty() {
                errors.push((answer.body.as_str(), seen.clone()));
            }
        }
        let cookies = headers
            .iter()
            .filter(|(name, _, _)| *name == "set-cookie")
            .filter_map(|(_, value, seen)| {
                let name = value.split(['=', ';']).next()?.trim();
                (!name.is_empty()).then_some((name, seen.clone()))
            })
            .collect();
        Facts {
            headers,
            cookies,
            errors,
            html: &snapshot.body,
            page: Page::parse(&snapshot.body),
            scripts: &snapshot.scripts,
            issuer: snapshot
                .certificate
                .as_ref()
                .map(|certificate| certificate.issuer.as_str()),
            host: host_name(&snapshot.page().url),
            dns: snapshot.dns.as_ref(),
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
                for (name, value, seen) in &self.headers {
                    if name == wanted {
                        consider(value, &|_| format!("header {name}: {}{seen}", quote(value)));
                    }
                }
            }
            Source::Cookie => {
                for (name, seen) in &self.cookies {
                    consider(name, &|_| format!("cookie {}{seen}", quote(name)));
                }
            }
            Source::ErrorPage => {
                for (body, seen) in &self.errors {
                    consider(body, &|matched| {
                        format!("error page {}{seen}", quote(matched))
                    });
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
            Source::Host => {
                if let Some(host) = &self.host {
                    consider(host, &|_| format!("host {}", quote(host)));
                }
                for alias in self.dns.into_iter().flat_map(|dns| &dns.aliases) {
                    consider(alias, &|_| format!("host is an alias for {}", quote(alias)));
                }
            }
            Source::NameServer => {
                for server in self.dns.into_iter().flat_map(|dns| &dns.name_servers) {
                    consider(server, &|_| format!("name server {}", quote(server)));
                }
            }
            Source::ReverseDns => {
                for name in self.dns.into_iter().flat_map(|dns| &dns.reverse) {
                    consider(name, &|_| format!("address is named {}", quote(name)));
                }
            }
        }
        found
    }
}

/// The name of the host in `address`, in lower case. `None` when the address
/// gives a number in place of a name.
fn host_name(address: &str) -> Option<String> {
    match Url::parse(address).ok()?.host()? {
        Host::Domain(name) => Some(name.trim_end_matches('.').to_lowercase()),
        _ => None,
    }
}

/// Where a fact was seen, when that was not on the way to the page: in the
/// answer to a request for a page that is not there. It is written after the
/// evidence, in brackets.
#[derive(Debug, Clone, Default)]
struct Seen(Option<String>);

impl Seen {
    fn at(probe: &Probe) -> Self {
        Seen(Some(match &probe.under {
            Some(under) => format!("missing page under {}", quote(under)),
            None => "missing page".to_string(),
        }))
    }
}

impl std::fmt::Display for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match &self.0 {
            Some(place) => write!(f, " ({place})"),
            None => Ok(()),
        }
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
    use crate::testing::{page, probe, script, snapshot};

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
              { where = "error-page", pattern = 'Widget cannot find (?<version>\S+)?', weight = 0.5 },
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

    /// What `rules` make of a page that came with `headers`: each
    /// technology with how likely it is, and with what its last piece of
    /// evidence is.
    fn judged(rules: &Rules, headers: &[(&str, &str)]) -> Vec<(String, u8, String)> {
        detect(rules, &snapshot(headers, ""))
            .into_iter()
            .map(|found| {
                let last = found.evidence.last().cloned().unwrap_or_default();
                (found.name, found.confidence, last)
            })
            .collect()
    }

    fn listed(judged: &[(String, u8, String)]) -> Vec<(&str, u8)> {
        judged
            .iter()
            .map(|(name, confidence, _)| (name.as_str(), *confidence))
            .collect()
    }

    #[test]
    fn of_two_that_show_as_equally_likely_the_one_that_takes_over_is_listed() {
        // Nothing is shown as more than 99% likely, however much points to
        // it. What has more than that to its name is no likelier to the
        // reader, and does not stay beside what accounts for it.
        let rules = rules(
            r#"
            [[tech]]
            name = "Platform"
            category = "hosting"
            excludes = ["Cloud"]
            signals = [
              { where = "header", name = "x-platform", weight = 0.99 },
              { where = "header", name = "x-platform-maybe", weight = 0.904 },
            ]

            [[tech]]
            name = "Cloud"
            category = "hosting"
            signals = [
              { where = "header", name = "x-cloud", weight = 0.99 },
              { where = "cookie", pattern = '^cloud$', weight = 0.99 },
              { where = "header", name = "x-cloud-maybe", weight = 0.9049 },
              { where = "header", name = "x-cloud-likely", weight = 0.92 },
            ]
            "#,
        );
        let headers = [
            ("x-platform", "1"),
            ("x-cloud", "1"),
            ("set-cookie", "cloud=1"),
        ];
        assert_eq!(listed(&judged(&rules, &headers)), [("Platform", 99)]);
        // What rounds to the same is as likely to the reader as well.
        let headers = [("x-platform-maybe", "1"), ("x-cloud-maybe", "1")];
        assert_eq!(listed(&judged(&rules, &headers)), [("Platform", 90)]);
        // The less likely of the two still leaves the other alone.
        let headers = [("x-platform-maybe", "1"), ("x-cloud-likely", "1")];
        assert_eq!(
            listed(&judged(&rules, &headers)),
            [("Cloud", 92), ("Platform", 90)]
        );
    }

    #[test]
    fn of_two_that_exclude_each_other_one_is_left() {
        let rules = rules(
            r#"
            [[tech]]
            name = "First"
            category = "server"
            excludes = ["Second"]
            signals = [
              { where = "header", name = "x-first", weight = 0.9 },
              { where = "header", name = "x-first-weak", weight = 0.4 },
            ]

            [[tech]]
            name = "Second"
            category = "server"
            excludes = ["First"]
            signals = [
              { where = "header", name = "x-second", weight = 0.9 },
              { where = "header", name = "x-second-weak", weight = 0.4 },
            ]
            "#,
        );
        let left = |headers: &[(&str, &str)]| {
            let judged = judged(&rules, headers);
            listed(&judged)
                .iter()
                .map(|(name, _)| name.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(left(&[("x-first", "1"), ("x-second-weak", "1")]), ["First"]);
        assert_eq!(
            left(&[("x-first-weak", "1"), ("x-second", "1")]),
            ["Second"]
        );
        // As likely as each other: both were left out, each by the other.
        // The one that is written first stays.
        assert_eq!(left(&[("x-first", "1"), ("x-second", "1")]), ["First"]);
        assert_eq!(left(&[("x-second", "1")]), ["Second"]);
    }

    #[test]
    fn nothing_follows_from_a_technology_that_another_accounts_for() {
        let rules = rules(
            r#"
            [[tech]]
            name = "Boss"
            category = "backend"
            excludes = ["Parent"]
            signals = [{ where = "header", name = "x-boss", weight = 0.9 }]

            [[tech]]
            name = "Parent"
            category = "backend"
            implies = ["Child"]
            signals = [{ where = "header", name = "x-parent", weight = 0.8 }]

            [[tech]]
            name = "Child"
            category = "backend"
            implies = ["Grandchild"]
            signals = [{ where = "header", name = "x-child", weight = 0.3 }]

            [[tech]]
            name = "Grandchild"
            category = "backend"

            [[tech]]
            name = "Rival"
            category = "backend"
            excludes = ["Child"]
            signals = [{ where = "header", name = "x-rival", weight = 0.5 }]
            "#,
        );

        // While its parent is there, the child is as likely as the parent.
        let judged_with_parent = judged(&rules, &[("x-parent", "1"), ("x-child", "1")]);
        assert_eq!(
            judged_with_parent,
            [
                ("Child".to_string(), 86, "implied by Parent".to_string()),
                ("Grandchild".to_string(), 86, "implied by Child".to_string()),
                ("Parent".to_string(), 80, "header x-parent: 1".to_string()),
            ]
        );

        // Once the parent is accounted for it is not there, and what it
        // lent is not either: the child was listed at 86%, as implied by a
        // technology that was not on the list.
        let headers = [("x-boss", "1"), ("x-parent", "1"), ("x-child", "1")];
        assert_eq!(
            judged(&rules, &headers),
            [
                ("Boss".to_string(), 90, "header x-boss: 1".to_string()),
                ("Child".to_string(), 30, "header x-child: 1".to_string()),
                ("Grandchild".to_string(), 30, "implied by Child".to_string()),
            ]
        );
        // With nothing of its own, nothing is left of the child.
        let headers = [("x-boss", "1"), ("x-parent", "1")];
        assert_eq!(listed(&judged(&rules, &headers)), [("Boss", 90)]);

        // What is taken back from one may leave it to be accounted for by
        // another, and what followed from it goes with it.
        let headers = [("x-parent", "1"), ("x-child", "1"), ("x-rival", "1")];
        assert_eq!(
            listed(&judged(&rules, &headers)),
            [
                ("Child", 86),
                ("Grandchild", 86),
                ("Parent", 80),
                ("Rival", 50)
            ]
        );
        let headers = [
            ("x-boss", "1"),
            ("x-parent", "1"),
            ("x-child", "1"),
            ("x-rival", "1"),
        ];
        assert_eq!(
            listed(&judged(&rules, &headers)),
            [("Boss", 90), ("Rival", 50)]
        );
    }

    #[test]
    fn of_several_that_imply_a_technology_the_likeliest_is_named() {
        let rules = rules(
            r#"
            [[tech]]
            name = "Base"
            category = "backend"

            [[tech]]
            name = "Late"
            category = "frontend"
            implies = ["Base"]
            signals = [{ where = "header", name = "x-late", weight = 0.7 }]

            [[tech]]
            name = "Early"
            category = "frontend"
            implies = ["Late", "Base"]
            signals = [{ where = "header", name = "x-early", weight = 0.7 }]

            [[tech]]
            name = "Strong"
            category = "frontend"
            implies = ["Base"]
            signals = [{ where = "header", name = "x-strong", weight = 0.9 }]
            "#,
        );
        let base = |headers: &[(&str, &str)]| {
            let judged = judged(&rules, headers);
            let (_, confidence, by) = judged.iter().find(|(name, ..)| name == "Base").unwrap();
            (*confidence, by.clone())
        };
        assert_eq!(
            base(&[("x-late", "1")]),
            (70, "implied by Late".to_string())
        );
        assert_eq!(
            base(&[("x-late", "1"), ("x-strong", "1")]),
            (90, "implied by Strong".to_string())
        );
        // What one has from another counts before it lends: Late is 91%
        // likely with what Early lends it, and lends that on.
        assert_eq!(
            base(&[("x-late", "1"), ("x-early", "1"), ("x-strong", "1")]),
            (91, "implied by Late".to_string())
        );
        // Of two that lend the same, the one written first is named.
        assert_eq!(
            base(&[("x-early", "1")]),
            (70, "implied by Late".to_string())
        );
    }

    #[test]
    fn a_long_chain_of_implications_settles_in_one_go() {
        // Ten thousand technologies, each implying the next, written from
        // the last to the first.
        let count = 10_000;
        let mut text: String = (1..count)
            .rev()
            .map(|at| {
                format!(
                    "[[tech]]\nname = \"T{at}\"\ncategory = \"cdn\"\nimplies = [\"T{}\"]\n",
                    at + 1
                )
            })
            .collect();
        text.push_str(&format!(
            "[[tech]]\nname = \"T{count}\"\ncategory = \"cdn\"\n"
        ));
        text.push_str(
            "[[tech]]\nname = \"T0\"\ncategory = \"cdn\"\nimplies = [\"T1\"]\n\
             signals = [{ where = \"header\", name = \"x-first\", weight = 0.8 }]\n",
        );
        let rules = rules(&text);

        let started = std::time::Instant::now();
        let detections = detect(&rules, &snapshot(&[("x-first", "1")], ""));
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());

        assert_eq!(detections.len(), count + 1);
        assert!(detections.iter().all(|found| found.confidence == 80));
        assert_eq!(
            found(&detections, &format!("T{count}")).evidence,
            [format!("implied by T{}", count - 1)]
        );
    }

    #[test]
    fn what_accounts_for_another_does_so_however_much_points_to_the_other() {
        // Netlify and Heroku run on Amazon's servers, and it shows.
        let on = |headers: &[(&str, &str)]| {
            let detections = real(headers, "");
            names(&detections)
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>()
        };
        let amazon = [
            ("x-amz-request-id", "8F3A"),
            ("set-cookie", "AWSALB=abc; Path=/"),
        ];
        assert_eq!(on(&amazon), ["AWS"]);
        let netlify: Vec<_> = [("x-nf-request-id", "01J"), ("server", "Netlify")]
            .into_iter()
            .chain(amazon)
            .collect();
        assert_eq!(on(&netlify), ["Netlify"]);

        // ASP.NET Core, by its own server, with what says only "ASP.NET"
        // said in three ways beside it.
        let dotnet = [
            ("server", "Kestrel"),
            ("x-aspnet-version", "4.0.30319"),
            ("set-cookie", "ASP.NET_SessionId=abc; path=/"),
            ("x-powered-by", "ASP.NET"),
        ];
        assert_eq!(on(&dotnet), ["ASP.NET Core", "Kestrel"]);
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
            ("zensical-0.0.67", "Zensical 0.0.67"),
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
    fn rails_shows_in_the_scripts_it_brings() {
        // Loaded through an import map, as a new application does.
        let detections = real(
            &[],
            &page(
                r#"<script type="importmap">{"imports": {"application": "/assets/application-ae34b86d.js", "@hotwired/turbo-rails": "/assets/turbo.min-9fd88cd5.js", "@rails/ujs": "/assets/@rails--ujs-2089e246.js"}}</script>"#,
                "",
            ),
        );
        assert_eq!(summary(&detections), ["Ruby on Rails", "Ruby"]);
        assert_eq!(found(&detections, "Ruby on Rails").confidence, 85);

        // And by what those scripts do, however they were bundled.
        for code in [
            r#"const csrfParam=()=>{const t=document.querySelector("meta[name=csrf-param]");return t&&t.content};"#,
            r#"function u(){let e=document.querySelector(`meta[name="csrf-param"]`),t=document.querySelector(`meta[name="csrf-token"]`);return e&&t?{param:e.content,token:t.content}:null}"#,
        ] {
            let detections = coded(&[("https://site.test/packs/links-Bb_4vIIN.js", code)], "");
            assert_eq!(found(&detections, "Ruby on Rails").confidence, 80, "{code}");
        }

        // Yii keeps a tag of the same name, and looks it up with jQuery.
        let detections = coded(
            &[(
                "https://site.test/assets/yii.js",
                "getCsrfParam: function () { return $('meta[name=csrf-param]').attr('content'); }",
            )],
            "",
        );
        assert!(!names(&detections).contains(&"Ruby on Rails"));
        // And the token alone is what many frameworks put in a tag.
        let detections = coded(
            &[(
                "https://site.test/app.js",
                r#"document.querySelector("meta[name=csrf-token]").content"#,
            )],
            "",
        );
        assert!(!names(&detections).contains(&"Ruby on Rails"));
    }

    #[test]
    fn a_phoenix_application() {
        // A page that LiveView renders.
        let detections = real(
            &[],
            &page(
                r#"<link phx-track-static rel="stylesheet" href="/assets/app-c275531ea4e6a5956feff2fa6cbd61cc.css?vsn=d">"#,
                r#"<div id="phx-GPP5zGuuDXgbJLpC" data-phx-main data-phx-session="SFMyNTY.g2gDaAJhBnQAAAAJdwJpZG0AAAAUcGh4" data-phx-static="SFMyNTY.g2gDaAJhBnQAAAADdwJpZG0AAAAU">"#,
            ),
        );
        assert_eq!(summary(&detections), ["Phoenix"]);
        assert_eq!(found(&detections, "Phoenix").confidence, 95);

        // One that is rendered once, in the layout every application starts
        // with.
        let detections = real(
            &[],
            &page(
                r#"<script defer phx-track-static type="text/javascript" src="/assets/app-7d4b37ee.js"></script>"#,
                "",
            ),
        );
        assert_eq!(found(&detections, "Phoenix").confidence, 90);

        // A page that writes about it.
        let detections = real(
            &[],
            &page(
                "",
                "<p>Mark the tags with phx-track-static. The element gets data-phx-main, and \
                 data-phx-session=\"…\" holds the session.</p>",
            ),
        );
        assert!(detections.is_empty(), "{detections:?}");
    }

    #[test]
    fn a_picture_kept_by_wordpress_does_not_make_a_page_wordpress() {
        // As on a page of Jenkins that shows the logo of another project.
        let detections = real(
            &[],
            &page(
                "",
                r#"<img src="https://other.test/wp-content/uploads/2018/01/logo-dark.svg" alt="Folder">"#,
            ),
        );
        assert!(summary(&detections).is_empty());
        assert_eq!(found(&detections, "WordPress").confidence, 30);

        // What only a page made by WordPress loads still says so.
        for body in [
            r#"<link rel="stylesheet" href="https://site.test/wp-content/themes/twentytwentyfour/style.css">"#,
            r#"<script src="/wp-content/plugins/akismet/_inc/akismet.js"></script>"#,
            r#"<script src="/wp-includes/js/wp-emoji-release.min.js"></script>"#,
            r#"<link rel="stylesheet" href="/wp-content/cache/min/1/style.css">"#,
        ] {
            let detections = real(&[], &page(body, ""));
            assert_eq!(found(&detections, "WordPress").confidence, 90, "{body}");
        }
    }

    #[test]
    fn mkdocs_is_recognised_by_the_themes_it_comes_with() {
        // They have no generator tag, and sign the front page.
        let detections = real(
            &[],
            "<html><body><p>hello</p></body></html>\n<!--\nMkDocs version : 1.5.3\nBuild Date UTC : 2024-08-30 12:33:35.584562+00:00\n-->\n",
        );
        assert_eq!(summary(&detections), ["MkDocs 1.5.3"]);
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

    #[test]
    fn certificates_from_a_platforms_own_authority_point_to_it() {
        let cases = [
            // Fastly's authority.
            (
                "C=US, O=Certainly, CN=Certainly Intermediate R1",
                "Fastly",
                90,
            ),
            // Microsoft's, under the names it has had.
            (
                "C=US, O=Microsoft Corporation, CN=Microsoft Azure RSA TLS Issuing CA 04",
                "Azure",
                85,
            ),
            (
                "C=US, O=Microsoft Corporation, CN=Microsoft TLS G2 RSA CA OCSP 04",
                "Azure",
                85,
            ),
        ];
        for (issuer, platform, confidence) in cases {
            let mut visit = snapshot(&[("content-type", "text/html")], "");
            visit.certificate = Some(crate::testing::certificate(issuer));
            let detections = detect(&Rules::built_in(), &visit);
            assert_eq!(names(&detections), [platform], "{issuer}");
            assert_eq!(detections[0].confidence, confidence, "{issuer}");
        }

        // An authority that issues for anybody says nothing.
        for issuer in [
            "C=US, O=Let's Encrypt, CN=R11",
            "C=US, O=Google Trust Services, CN=WE1",
            "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
        ] {
            let mut visit = snapshot(&[("content-type", "text/html")], "");
            visit.certificate = Some(crate::testing::certificate(issuer));
            assert!(detect(&Rules::built_in(), &visit).is_empty(), "{issuer}");
        }
    }

    /// What `body` shows when it comes with the status `status`.
    fn answered(status: u16, body: &str) -> Vec<Detection> {
        let mut visit = snapshot(&[("content-type", "text/html")], body);
        visit.hops[0].status = status;
        detect(&Rules::built_in(), &visit)
    }

    #[test]
    fn an_error_page_is_what_came_with_an_error_status() {
        let refusal = "<p>Widget cannot find it</p>";
        let mut visit = snapshot(&[], refusal);

        // A page that loaded may say anything: it may be about the widget.
        assert!(detect(&RULES, &visit).is_empty());

        for status in [400, 403, 404, 500, 503] {
            visit.hops[0].status = status;
            let detections = detect(&RULES, &visit);
            let widget = found(&detections, "Widget");
            assert_eq!(widget.confidence, 50, "{status}");
            assert_eq!(widget.evidence, ["error page Widget cannot find it</p>"]);
        }
        // A redirect is no error.
        visit.hops[0].status = 302;
        assert!(detect(&RULES, &visit).is_empty());
    }

    #[test]
    fn an_error_page_counts_beside_the_other_kinds_of_evidence() {
        let mut visit = snapshot(&[("x-widget", "1")], "Widget cannot find 2.5.1");
        visit.hops[0].status = 404;

        let detections = detect(&RULES, &visit);

        let widget = found(&detections, "Widget");
        // 1 - 0.5 * 0.5
        assert_eq!(widget.confidence, 75);
        assert_eq!(widget.version.as_deref(), Some("2.5.1"));
    }

    #[test]
    fn what_a_missing_page_shows_counts_with_where_it_was_seen() {
        let mut visit = snapshot(&[("content-type", "text/html")], "<p>hello</p>");
        visit.probes = Some(vec![
            probe(
                None,
                404,
                &[
                    ("x-widget", "1"),
                    ("set-cookie", "widget_session=abc; Path=/"),
                ],
                "plain",
            ),
            probe(
                Some("/api"),
                404,
                &[("server", "widget/3.1")],
                "Widget cannot find it",
            ),
        ]);

        let detections = detect(&RULES, &visit);

        let widget = found(&detections, "Widget");
        // Header 0.8, cookie 0.5 and error page 0.5, each a kind of its own.
        assert_eq!(widget.confidence, 95);
        assert_eq!(widget.version.as_deref(), Some("3.1"));
        assert_eq!(
            widget.evidence,
            [
                "header server: widget/3.1 (missing page under /api)",
                "header x-widget: 1 (missing page)",
                "cookie widget_session (missing page)",
                "error page Widget cannot find it (missing page under /api)",
            ]
        );
    }

    #[test]
    fn what_the_page_shows_is_quoted_from_the_page() {
        let mut visit = snapshot(&[("x-widget", "1")], "<p>hello</p>");
        visit.probes = Some(vec![probe(None, 404, &[("x-widget", "1")], "")]);

        let detections = detect(&RULES, &visit);

        assert_eq!(
            found(&detections, "Widget").evidence,
            ["header x-widget: 1"]
        );
    }

    #[test]
    fn a_missing_page_answered_with_a_page_is_not_an_error_page() {
        // A site that answers everything with its application.
        let mut visit = snapshot(&[], "<p>hello</p>");
        visit.probes = Some(vec![probe(
            None,
            200,
            &[("x-kit", "1")],
            "Widget cannot find it",
        )]);

        let detections = detect(&RULES, &visit);

        // What came with it still counts.
        assert_eq!(names(&detections), ["Kit", "Engine", "Language"]);
    }

    #[test]
    fn a_missing_page_is_read_as_an_error_page_and_not_as_the_page() {
        let mut visit = snapshot(&[], "<p>hello</p>");
        visit.probes = Some(vec![probe(
            None,
            404,
            &[],
            "<script src=widget.js></script>",
        )]);
        assert!(detect(&RULES, &visit).is_empty());
    }

    #[test]
    fn a_request_that_was_not_answered_shows_nothing() {
        let mut visit = snapshot(&[], "<p>hello</p>");
        let mut unanswered = probe(Some("/api"), 404, &[("x-widget", "1")], "");
        unanswered.outcome = Outcome::Failed("timed out after 10s".into());
        visit.probes = Some(vec![unanswered]);
        assert!(detect(&RULES, &visit).is_empty());
    }

    #[test]
    fn frameworks_are_recognised_by_how_they_refuse() {
        let cases: &[(&str, &str)] = &[
            // Express, by its last resort.
            (
                "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot GET /zss-missing-page</pre>\n</body>\n</html>\n",
                "Express",
            ),
            (
                r#"{"message":"Cannot GET /api/zss-missing-page","error":"Not Found","statusCode":404}"#,
                "NestJS",
            ),
            (
                r#"{"message":"Route GET:/api/zss-missing-page not found","error":"Not Found","statusCode":404}"#,
                "Fastify",
            ),
            (
                "\n<!doctype html>\n<html lang=\"en\">\n<head>\n  <title>Not Found</title>\n</head>\n<body>\n  <h1>Not Found</h1><p>The requested resource was not found on this server.</p>\n</body>\n</html>\n",
                "Django",
            ),
            (
                "<p>You’re seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>",
                "Django",
            ),
            (r#"{"detail":"Not found."}"#, "Django"),
            (r#"{"detail":"Not Found"}"#, "FastAPI"),
            // Werkzeug, as it has long been and as it is now.
            (
                "<!doctype html>\n<html lang=en>\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\n",
                "Flask",
            ),
            (
                "<!doctype html>\n<html lang=en>\n<head>\n<meta charset=utf-8>\n<title>404 Not Found</title>\n</head>\n<body>\n<h1>404 Not Found</h1>\nThe requested resource does not exist.\n</body>\n</html>\n",
                "Flask",
            ),
            (
                "<title>The page you were looking for doesn't exist (404 Not Found)</title>",
                "Ruby on Rails",
            ),
            (
                "<h1>The page you were looking for doesn&#39;t exist.</h1>\n<p>You may have mistyped the address or the page may have moved.</p>",
                "Ruby on Rails",
            ),
            (
                "<title>The page you were looking for doesn't exist (404)</title>",
                "Ruby on Rails",
            ),
            (r#"{"status":404,"error":"Not Found"}"#, "Ruby on Rails"),
            (
                r#"{"message": "The route api\/zss-missing-page could not be found."}"#,
                "Laravel",
            ),
            (
                "<div class=\"ml-4 text-lg text-gray-500 uppercase tracking-wider\">\n                        Not Found                    </div>",
                "Laravel",
            ),
            (
                "<div class=\"ml-4 text-lg dark:text-gray-300 text-gray-700 uppercase tracking-wider\">\n Not Found </div>",
                "Laravel",
            ),
            (
                "<h1>Oops! An Error Occurred</h1>\n    <h2>The server returned a \"404 Not Found\".</h2>",
                "Symfony",
            ),
            (
                "<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, so you are seeing this as a fallback.</p>",
                "Spring Boot",
            ),
            (
                r#"{"timestamp":"2026-12-23T18:05:11.123+00:00","status":404,"error":"Not Found","path":"/api/zss-missing-page"}"#,
                "Spring Boot",
            ),
            (
                r#"{"timestamp":1766513111123,"status":404,"error":"Not Found","message":"No message available","path":"/zss-missing-page"}"#,
                "Spring Boot",
            ),
            (
                r#"{"timestamp":"2026-12-23T18:05:11.123+00:00","path":"/zss-missing-page","status":404,"error":"Not Found","requestId":"3f2a91c3-1"}"#,
                "Spring Boot",
            ),
            (
                r#"{"type":"https://tools.ietf.org/html/rfc9110#section-15.5.5","title":"Not Found","status":404,"traceId":"00-84c1fd4063c38d9f3900d06e56542d48-85d1d4-00"}"#,
                "ASP.NET Core",
            ),
            (
                "<h1>Server Error in '/' Application.</h1><h2><i>The resource cannot be found.</i></h2><b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4718.0",
                "ASP.NET 4.8.4718",
            ),
            (
                "<html><title>404: Not Found</title><body>404: Not Found</body></html>",
                "Tornado",
            ),
            ("404: Not Found", "aiohttp"),
            ("<h2>Sinatra doesn’t know this ditty.</h2>", "Sinatra"),
            (
                "<div role=\"contentinfo\" align=\"center\">\n        <small>Rocket</small>\n    </div>",
                "Rocket",
            ),
            ("404 page not found\n", "Go"),
            (r#"{"errors":{"detail":"Not Found"}}"#, "Phoenix"),
            (
                r#"{"data":null,"error":{"status":404,"name":"NotFoundError","message":"Not Found","details":{}}}"#,
                "Strapi",
            ),
            (
                r#"{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}"#,
                "WordPress",
            ),
            (
                r#"<h1 class="next-error-h1" style="display:inline-block">404</h1><h2>This page could not be found.</h2>"#,
                "Next.js",
            ),
        ];
        for (body, expected) in cases {
            let detections = answered(404, body);
            let found = summary(&detections);
            assert!(
                found.contains(&expected.to_string()),
                "{expected} is not among {found:?} for: {body}"
            );
            // And not when the same text is on a page that loaded.
            let loaded = summary(&answered(200, body));
            assert!(
                !loaded.contains(&expected.to_string()),
                "{expected} from a page that says: {body}"
            );
        }
    }

    #[test]
    fn servers_and_hosts_are_recognised_by_how_they_refuse() {
        let cases: &[(&str, &[&str])] = &[
            (
                "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.25.3</center>\r\n</body>\r\n</html>\r\n",
                &["nginx 1.25.3"],
            ),
            (
                "<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>",
                &["nginx"],
            ),
            (
                "<center><h1>404 Not Found</h1></center>\r\n<hr><center>openresty/1.21.4.1</center>",
                // Which is nginx with more built in.
                &["OpenResty 1.21.4.1", "nginx"],
            ),
            (
                "<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>Apache/2.4.57 (Debian) Server at site.test Port 443</address>",
                &["Apache 2.4.57"],
            ),
            (
                "<h1>Not Found</h1>\n<p>The requested URL /zss-missing-page was not found on this server.</p>",
                &["Apache"],
            ),
            (
                "<h1>HTTP Status 404 – Not Found</h1><hr class=\"line\" /><h3>Apache Tomcat/10.1.19</h3>",
                &["Java", "Tomcat 10.1.19"],
            ),
            (
                "<h1>HTTP Status 404 – Not Found</h1></body></html>",
                &["Java", "Tomcat"],
            ),
            (
                "<hr/><a href=\"https://jetty.org/\">Powered by Jetty:// 12.0.16</a><hr/>",
                &["Java", "Jetty 12.0.16"],
            ),
            (
                "<title>IIS 10.0 Detailed Error - 404.0 - Not Found</title>",
                &["IIS 10.0"],
            ),
            (
                "<h2>404 - File or directory not found.</h2>\n  <h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3>",
                &["IIS"],
            ),
            (
                "<div style=\"color:#f0f0f0;\">Proudly powered by  <a href=\"http://www.litespeedtech.com/error-page\">LiteSpeed Web Server</a></div>",
                &["LiteSpeed"],
            ),
            (
                "<h1>Error 503 Backend fetch failed</h1>\n<p>Backend fetch failed</p>\n<h3>Guru Meditation:</h3>\n<p>XID: 32770</p>\n<hr>\n<p>Varnish cache server</p>",
                &["Varnish"],
            ),
            (
                r#"{"message":"no Route matched with those values"}"#,
                &["Kong"],
            ),
            (
                "The page could not be found\n\nNOT_FOUND\n\ncdg1::x7kq2-1766513111123-4f2a91c3d7e8\n",
                &["Vercel"],
            ),
            (
                "<p>Looks like you've followed a broken link or entered a URL that doesn't exist on this site.</p>",
                &["Netlify"],
            ),
            (
                "<title>Page not found &middot; GitHub Pages</title>",
                &["GitHub Pages"],
            ),
            (r#"{"message":"Missing Authentication Token"}"#, &["AWS"]),
            (
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>4F2A91C3D7E8</RequestId><HostId>x7kq2+abc/def=</HostId></Error>",
                &["AWS"],
            ),
            (
                "<h1>404 Not Found</h1>\n<ul>\n<li>Code: NoSuchKey</li>\n<li>Message: The specified key does not exist.</li>\n<li>Key: zss-missing-page</li>\n<li>RequestId: 4F2A91C3D7E8</li>\n<li>HostId: x7kq2</li>\n</ul>",
                &["AWS"],
            ),
            (
                "<iframe src=\"//www.herokucdn.com/error-pages/no-such-app.html\"></iframe>",
                &["Heroku"],
            ),
            ("<title>Error 404 (Not Found)!!1</title>", &["Google Cloud"]),
            (
                "<HR noshade size=\"1px\">\nGenerated by cloudfront (CloudFront)\nRequest ID: abc",
                &["AWS", "CloudFront"],
            ),
            (
                "<H1>Access Denied</H1>\n \nYou don't have permission to access \"http&#58;&#47;&#47;site&#46;test&#47;\" on this server.<P>\nReference&#32;&#35;18&#46;4f2a91c3&#46;1766513111&#46;d7e8",
                &["Akamai"],
            ),
            (
                "<title>Attention Required! | Cloudflare</title>",
                &["Cloudflare"],
            ),
            (
                "<title>Just a moment...</title><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1\"></script>",
                &["Cloudflare"],
            ),
            ("Fastly error: unknown domain: site.test.", &["Fastly"]),
        ];
        for (body, expected) in cases {
            let detections = answered(404, body);
            assert_eq!(summary(&detections), *expected, "{body}");
            assert!(summary(&answered(200, body)).is_empty(), "{body}");
        }
    }

    #[test]
    fn one_refusal_is_not_taken_for_another() {
        // Each of these is close to what something else says.
        for (body, wrong) in [
            (r#"{"detail":"Not found."}"#, "FastAPI"),
            (r#"{"detail":"Not Found"}"#, "Django"),
            (r#"{"detail":"Not Found","more":1}"#, "FastAPI"),
            (
                r#"{"message":"Cannot GET /x","error":"Not Found","statusCode":404}"#,
                "Express",
            ),
            ("Cannot GET /zss-missing-page", "Express"),
            ("<h3>Apache Tomcat/10.1.19</h3>", "Apache"),
            ("<hr><center>nginx</center>", "OpenResty"),
            (
                "<p>The requested URL was not found on this server.</p>",
                "Flask",
            ),
            (
                "<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>",
                "Apache",
            ),
            ("<p>404 page not found, sorry</p>", "Go"),
            // What a site of any kind may say, as wordpress.com does.
            (
                "<p>Sorry, the page you were looking for doesn’t exist or has been moved.</p>",
                "Ruby on Rails",
            ),
            (
                r#"{"status":404,"error":"Not Found","path":"/x"}"#,
                "Ruby on Rails",
            ),
            (r#"{"status":404,"error":"Not Found"}"#, "Spring Boot"),
            ("<p>error 404: Not Found</p>", "aiohttp"),
            (
                "<html><title>404: Not Found</title><body>404: Not Found</body></html>",
                "aiohttp",
            ),
        ] {
            let detections = answered(404, body);
            assert!(!names(&detections).contains(&wrong), "{wrong} from: {body}");
        }
    }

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
    fn code_that_looks_for_reacts_errors_is_not_taken_for_react() {
        // As Sentry's tracker tells React's messages from others.
        let detections = coded(
            &[(
                "https://site.test/media/js/sentry.d1770d77b071.js",
                r#"const An=/Minified React error #\d+;/i;function Rn(t){return t&&An.test(t.message)}let l=/Minified React error #(?<invariant>\d+)/"#,
            )],
            "",
        );
        assert!(detections.is_empty(), "{detections:#?}");

        // React says it by putting the message together, in whatever
        // quotes the bundler chose.
        for code in [
            r#"return"Minified React error #"+e+"; visit "+t+" for the full message""#,
            "return`Minified React error #`+e+`; visit `+t",
            "throw Error(`Minified React error #${e}; visit ${t}`)",
        ] {
            let detections = coded(&[("https://site.test/assets/vendor.js", code)], "");
            assert_eq!(found(&detections, "React").confidence, 95, "{code}");
        }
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
                "/*! jQuery v3.7.1\u{1b}[2J | (c) x */var a='\u{1b}[31mMinified React error #'\u{b}+e+'\u{7}'",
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

    // What the names of a host and of its address say.

    /// A platform that shows in each thing the DNS says, and in a header.
    static PLACES: LazyLock<Rules> = LazyLock::new(|| {
        rules(
            r#"
            [[tech]]
            name = "Platform"
            category = "hosting"
            signals = [
              { where = "host", pattern = '\.platform\.test$', weight = 0.9 },
              { where = "name-server", pattern = '\.platformdns\.test$', weight = 0.5 },
              { where = "reverse-dns", pattern = '\.platform-servers\.test$', weight = 0.8 },
              { where = "header", name = "x-platform", weight = 0.5 },
            ]
            "#,
        )
    });

    /// A visit to `url`, of whose host the DNS says this.
    fn named(url: &str, aliases: &[&str], name_servers: &[&str], reverse: &[&str]) -> Snapshot {
        let owned = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        let mut visit = snapshot(&[("content-type", "text/html")], "");
        visit.hops[0].url = url.to_string();
        visit.dns = Some(Dns {
            aliases: owned(aliases),
            name_servers: owned(name_servers),
            reverse: owned(reverse),
            failed: None,
        });
        visit
    }

    #[test]
    fn a_host_is_known_by_its_own_name() {
        // Which the address of the page gives, whether or not the DNS was
        // asked.
        let mut visit = snapshot(&[], "");
        visit.hops[0].url = "https://Shop.Platform.test./en".into();
        let detections = detect(&PLACES, &visit);

        let platform = found(&detections, "Platform");
        assert_eq!(platform.confidence, 90);
        assert_eq!(platform.evidence, ["host shop.platform.test"]);
    }

    #[test]
    fn a_host_is_known_by_the_names_it_is_an_alias_for() {
        let visit = named(
            "https://www.site.test/",
            &["site.cdn.test", "shops.platform.test"],
            &[],
            &[],
        );
        let detections = detect(&PLACES, &visit);
        assert_eq!(
            found(&detections, "Platform").evidence,
            ["host is an alias for shops.platform.test"]
        );
    }

    #[test]
    fn name_servers_and_the_name_of_an_address_tell_of_a_host_too() {
        let kept = named("https://site.test/", &[], &["ns1.platformdns.test"], &[]);
        let detections = detect(&PLACES, &kept);
        let platform = found(&detections, "Platform");
        assert_eq!(platform.confidence, 50);
        assert_eq!(platform.evidence, ["name server ns1.platformdns.test"]);

        let served = named(
            "https://site.test/",
            &[],
            &[],
            &["s7.platform-servers.test"],
        );
        let detections = detect(&PLACES, &served);
        let platform = found(&detections, "Platform");
        assert_eq!(platform.confidence, 80);
        assert_eq!(
            platform.evidence,
            ["address is named s7.platform-servers.test"]
        );
    }

    #[test]
    fn what_the_dns_says_in_several_ways_counts_once() {
        let mut visit = named(
            "https://www.site.test/",
            &["shops.platform.test"],
            &["ns1.platformdns.test"],
            &["s7.platform-servers.test"],
        );
        let detections = detect(&PLACES, &visit);
        let platform = found(&detections, "Platform");
        // All of it comes of the one choice of where to keep the site.
        assert_eq!(platform.confidence, 90);
        assert_eq!(
            platform.evidence,
            [
                "host is an alias for shops.platform.test",
                "address is named s7.platform-servers.test",
                "name server ns1.platformdns.test",
            ]
        );

        // What the server sends is another matter, and adds to it.
        visit.hops[0]
            .headers
            .push(("x-platform".into(), "1".into()));
        let detections = detect(&PLACES, &visit);
        assert_eq!(found(&detections, "Platform").confidence, 95);
    }

    #[test]
    fn only_the_host_that_sent_the_page_is_gone_by() {
        // A host that only sent the visitor on is not where the site is.
        let mut visit = snapshot(&[], "");
        visit.hops[0].url = "https://www.site.test/".into();
        let mut redirect = visit.hops[0].clone();
        redirect.url = "https://old.platform.test/".into();
        redirect.status = 301;
        visit.hops.insert(0, redirect);
        assert!(detect(&PLACES, &visit).is_empty());

        // Nor is an address a name.
        assert_eq!(host_name("https://192.0.2.10/"), None);
        assert_eq!(host_name("https://[2001:db8::1]:8443/"), None);
        assert_eq!(host_name("not an address"), None);
        assert_eq!(
            host_name("https://WWW.Site.Test.:8443/a").as_deref(),
            Some("www.site.test")
        );
    }

    #[test]
    fn sites_are_placed_by_the_names_they_go_by() {
        // The address of the page, the names its host is an alias for, the
        // name servers of its domain, what its address is called, and what
        // that makes it.
        type Case<'a> = (
            &'a str,
            &'a [&'a str],
            &'a [&'a str],
            &'a [&'a str],
            &'a [&'a str],
        );
        let site = "https://www.site.test/";
        let cases: &[Case] = &[
            (site, &["cname.vercel-dns.com"], &[], &[], &["Vercel"]),
            (site, &["abc123.vercel-dns-017.com"], &[], &[], &["Vercel"]),
            ("https://my-app.vercel.app/", &[], &[], &[], &["Vercel"]),
            (
                site,
                &[],
                &["ns1.vercel-dns.com", "ns2.vercel-dns.com"],
                &[],
                &["Vercel"],
            ),
            (
                site,
                &["teacher-glances-63085.netlify.com"],
                &[],
                &[],
                &["Netlify"],
            ),
            (
                site,
                &["netlify.netlifyglobalcdn.com"],
                &[],
                &[],
                &["Netlify"],
            ),
            // Netlify's servers are on Amazon's network.
            (
                site,
                &["site.netlify.app"],
                &[],
                &["afa7f374f51cc8991.awsglobalaccelerator.com"],
                &["Netlify"],
            ),
            // The rest of netlify.com is the company's own.
            ("https://app.netlify.com/", &[], &[], &[], &[]),
            (site, &["someone.github.io"], &[], &[], &["GitHub Pages"]),
            (
                site,
                &[],
                &[],
                &["cdn-185-199-108-153.github.com"],
                &["GitHub Pages"],
            ),
            // A neighbour of those addresses, which serves files.
            (site, &[], &[], &["cdn-185-199-108-133.github.com"], &[]),
            (
                site,
                &[
                    "site.azurewebsites.net",
                    "waws-prod-am2-321.sip.azurewebsites.windows.net",
                    "waws-prod-am2-321-7f2a.westeurope.cloudapp.azure.com",
                ],
                &[],
                &[],
                &["Azure"],
            ),
            (
                site,
                &[
                    "site.azurefd.net",
                    "shed.dual-low.s-part-0017.t-0009.t-msedge.net",
                ],
                &[],
                &[],
                &["Azure"],
            ),
            (
                site,
                &["lb-1233169176.us-east-2.elb.amazonaws.com"],
                &[],
                &[],
                &["AWS"],
            ),
            (
                site,
                &[],
                &[],
                &["ec2-52-0-70-202.compute-1.amazonaws.com"],
                &["AWS"],
            ),
            (
                site,
                &["d111111abcdef8.cloudfront.net"],
                &[],
                &[],
                &["AWS", "CloudFront"],
            ),
            (
                site,
                &[],
                &[],
                &["server-13-33-235-73.hel51.r.cloudfront.net"],
                &["AWS", "CloudFront"],
            ),
            (
                site,
                &[],
                &[],
                &["39.14.241.35.bc.googleusercontent.com"],
                &["Google Cloud"],
            ),
            (site, &["ghs.googlehosted.com"], &[], &[], &["Google Cloud"]),
            (
                "https://project-1f2e3.web.app/",
                &[],
                &[],
                &[],
                &["Google Cloud"],
            ),
            // Google's own servers, which carry its own sites.
            (site, &[], &[], &["lo-in-f100.1e100.net"], &[]),
            // Heroku is on Amazon's servers.
            (
                site,
                &["frozen-river-1234.herokudns.com"],
                &[],
                &["ec2-54-80-1-2.compute-1.amazonaws.com"],
                &["Heroku"],
            ),
            (
                site,
                &[],
                &[],
                &["ip-66-241-124-1.shared.customer.flyio.net"],
                &["Fly.io"],
            ),
            (
                site,
                &[
                    "site.onrender.com",
                    "gcp-us-west1-1.origin.onrender.com",
                    "gcp-us-west1-1.origin.onrender.com.cdn.cloudflare.net",
                ],
                &[],
                &["ip-216-24-57-18.ingress.render.com"],
                &["Render", "Cloudflare"],
            ),
            (site, &["site.up.railway.app"], &[], &[], &["Railway"]),
            (
                site,
                &["site-1e4.pages.dev"],
                &[],
                &[],
                &["Cloudflare Pages", "Cloudflare"],
            ),
            (
                "https://api.someone.workers.dev/",
                &[],
                &[],
                &[],
                &["Cloudflare Workers", "Cloudflare"],
            ),
            (
                "https://group.gitlab.io/project/",
                &[],
                &[],
                &[],
                &["GitLab Pages"],
            ),
            (site, &["readthedocs.io"], &[], &[], &["Read the Docs"]),
            (
                site,
                &["site.ondigitalocean.app"],
                &[],
                &[],
                &["DigitalOcean"],
            ),
            (
                site,
                &[],
                &["ns1.digitalocean.com", "ns2.digitalocean.com"],
                &[],
                &["DigitalOcean"],
            ),
            (
                site,
                &[],
                &[],
                &["static.88-198-0-2.clients.your-server.de"],
                &["Hetzner"],
            ),
            (
                site,
                &[],
                &["helium.ns.hetzner.de", "hydrogen.ns.hetzner.com"],
                &[],
                &["Hetzner"],
            ),
            (site, &[], &[], &["ns510761.ip-198-27-80.net"], &["OVH"]),
            (site, &[], &[], &["vps-8e720c58.vps.ovh.net"], &["OVH"]),
            (
                site,
                &[],
                &[],
                &["139-162-130-5.ip.linodeusercontent.com"],
                &["Linode"],
            ),
            (
                site,
                &[],
                &[],
                &["45.76.1.1.vultrusercontent.com"],
                &["Vultr"],
            ),
            (
                site,
                &[],
                &[],
                &["51-15-1-1.rev.poneytelecom.eu"],
                &["Scaleway"],
            ),
            (
                site,
                &[],
                &[],
                &["10-230-47-212.instances.scw.cloud"],
                &["Scaleway"],
            ),
            (
                site,
                &["dualstack.m.sni.global.fastly.net"],
                &[],
                &[],
                &["Fastly"],
            ),
            (site, &["www-site.fastly-edge.com"], &[], &[], &["Fastly"]),
            (
                site,
                &["www.site.test.edgekey.net", "e17307.dscb.akamaiedge.net"],
                &[],
                &["a23-1-2-3.deploy.static.akamaitechnologies.com"],
                &["Akamai"],
            ),
            (
                site,
                &["www.site.test.cdn.cloudflare.net"],
                &[],
                &[],
                &["Cloudflare"],
            ),
            (site, &["site.b-cdn.net"], &[], &[], &["bunny.net"]),
            (site, &["shops.myshopify.com"], &[], &[], &["Shopify"]),
            (
                site,
                &["site.ghost.io", "ghost.map.fastly.net"],
                &[],
                &[],
                &["Ghost", "Fastly"],
            ),
            (
                site,
                &[],
                &["ns8.wixdns.net", "ns9.wixdns.net"],
                &[],
                &["Wix"],
            ),
            (site, &["cdn1.wixdns.net"], &[], &[], &["Wix"]),
            (
                site,
                &["ext-cust.squarespace.com"],
                &[],
                &[],
                &["Squarespace"],
            ),
            (site, &["proxy-ssl.webflow.com"], &[], &[], &["Webflow"]),
            (site, &["site.go-vip.net"], &[], &[], &["PHP", "WordPress"]),
            (
                site,
                &["site.wpengine.com"],
                &[],
                &[],
                &["PHP", "WordPress"],
            ),
        ];
        for (url, aliases, name_servers, reverse, expected) in cases {
            let visit = named(url, aliases, name_servers, reverse);
            let detections = detect(&Rules::built_in(), &visit);
            assert_eq!(
                &summary(&detections),
                expected,
                "{url} {aliases:?} {name_servers:?} {reverse:?}"
            );
        }
    }

    #[test]
    fn who_keeps_a_domains_dns_is_not_taken_for_who_serves_its_pages() {
        // Name servers that answer for sites kept anywhere at all.
        for name_servers in [
            ["damian.ns.cloudflare.com", "sureena.ns.cloudflare.com"],
            ["ns-1283.awsdns-32.org", "ns-421.awsdns-52.com"],
            ["ns1-39.azure-dns.com", "ns2-39.azure-dns.net"],
            [
                "ns-cloud-a1.googledomains.com",
                "ns-cloud-a2.googledomains.com",
            ],
            ["dns1.p08.nsone.net", "dns2.p08.nsone.net"],
            ["ns77.domaincontrol.com", "ns78.domaincontrol.com"],
        ] {
            let visit = named("https://www.site.test/", &[], &name_servers, &[]);
            let detections = detect(&Rules::built_in(), &visit);
            assert!(detections.is_empty(), "{name_servers:?}: {detections:#?}");
        }
    }

    #[test]
    fn names_that_only_look_like_a_platforms_are_not_taken_for_it() {
        type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str]);
        let cases: &[Case] = &[
            // A domain that ends as a platform's does without being under it.
            (
                "https://notvercel.app.site.test/",
                &["myvercel-dns.com.site.test"],
                &[],
            ),
            ("https://www.site.test/", &["github.io.site.test"], &[]),
            ("https://www.mygithub.io.test/", &[], &[]),
            // An address named for its place in a network that is not OVH's.
            (
                "https://www.site.test/",
                &[],
                &["ip-10-0-3-7.eu-west-1.compute.internal"],
            ),
            (
                "https://www.site.test/",
                &[],
                &["ip-216-24-57-18.ingress.site.test"],
            ),
            // The platforms' own front pages.
            ("https://vercel.com/", &[], &[]),
            ("https://www.heroku.com/", &[], &[]),
            ("https://wordpress.com/", &[], &[]),
        ];
        for (url, aliases, reverse) in cases {
            let visit = named(url, aliases, &[], reverse);
            let detections = detect(&Rules::built_in(), &visit);
            assert!(detections.is_empty(), "{url}: {detections:#?}");
        }
    }

    #[test]
    fn names_from_the_dns_are_quoted_as_one_short_line() {
        let long = format!("{}.platform.test", "a".repeat(200));
        let visit = named("https://www.site.test/", &[&long], &[], &[]);
        let detections = detect(&PLACES, &visit);
        let evidence = &found(&detections, "Platform").evidence[0];
        assert!(
            evidence.starts_with("host is an alias for aaa"),
            "{evidence}"
        );
        assert!(text::width(evidence) <= "host is an alias for ".len() + MAX_QUOTE);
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
