//! Scoring results against what sites are known to run on.
//!
//! A scan gives an informed guess. How good the guesses are shows only on
//! sites whose stack is known some other way, and a TOML file records that:
//! what each site runs on, what it runs on without showing it, and what it
//! does not run on. A [`Scorecard`] sets the reports of a run against such a
//! file.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::apis;
use crate::detect::Detection;
use crate::rules::{Category, Rules};
use crate::scan::Report;
use crate::target::Target;
use crate::text;

/// Longest piece of a target quoted in a message about the file.
const MAX_QUOTED_TARGET: usize = 80;

/// What is known of a number of sites.
#[derive(Debug)]
pub struct Known {
    /// The name the file goes by in a message.
    pub file: String,
    pub sites: Vec<Site>,
}

/// What is known of one site, in the names the rules give to technologies.
#[derive(Debug)]
pub struct Site {
    pub target: Target,
    /// What it runs on, and shows: a scan should find these.
    pub runs: Vec<String>,
    /// What it runs on without anything it sends saying so. A scan is not
    /// expected to find these, and they count as not found all the same.
    pub unseen: Vec<String>,
    /// What it does not run on: a scan that finds one of these is wrong.
    pub not: Vec<String>,
}

/// A file of known sites as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    site: Vec<Written>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    target: String,
    #[serde(default)]
    runs: Vec<String>,
    #[serde(default)]
    unseen: Vec<String>,
    #[serde(default)]
    not: Vec<String>,
}

impl Known {
    /// Reads `text`, the content of the file called `file`. Every technology
    /// it names has to be one that `rules` describe, under the same name: a
    /// name nothing can be found under would count as missed for ever.
    pub fn parse(file: &str, text: &str, rules: &Rules) -> Result<Known> {
        let parsed: File = toml::from_str(text).map_err(|error| anyhow!("{file}: {error}"))?;
        ensure!(
            !parsed.site.is_empty(),
            "{file}: it names no sites (each is a [[site]] with a `target`)"
        );

        let mut described = HashSet::new();
        let mut sites = Vec::new();
        for written in parsed.site {
            let quoted = text::truncate(&written.target, MAX_QUOTED_TARGET);
            let site = written
                .checked(rules)
                .with_context(|| format!("{file}: site {quoted:?}"))?;
            ensure!(
                described.insert(site.target.to_string()),
                "{file}: site {:?} is described twice",
                site.target.to_string()
            );
            sites.push(site);
        }
        Ok(Known {
            file: file.to_string(),
            sites,
        })
    }

    /// The sites, as targets to scan.
    pub fn targets(&self) -> Vec<Target> {
        self.sites.iter().map(|site| site.target.clone()).collect()
    }
}

impl Written {
    fn checked(self, rules: &Rules) -> Result<Site> {
        let target =
            Target::parse(&self.target).map_err(|reason| anyhow!("invalid target: {reason}"))?;
        ensure!(
            !(self.runs.is_empty() && self.unseen.is_empty() && self.not.is_empty()),
            "nothing is said of it (give it `runs`, `unseen` or `not`)"
        );

        let mut listed: HashMap<&str, &str> = HashMap::new();
        for (list, names) in [
            ("runs", &self.runs),
            ("unseen", &self.unseen),
            ("not", &self.not),
        ] {
            for name in names {
                if !rules.techs().iter().any(|tech| tech.name == *name) {
                    let close = rules
                        .techs()
                        .iter()
                        .find(|tech| tech.name.eq_ignore_ascii_case(name.trim()));
                    match close {
                        Some(tech) => bail!(
                            "{name:?} is not a technology the rules describe (they have {:?})",
                            tech.name
                        ),
                        None => bail!("{name:?} is not a technology the rules describe"),
                    }
                }
                match listed.insert(name, list) {
                    None => {}
                    Some(other) if other == list => {
                        bail!("{name:?} is listed twice under `{list}`")
                    }
                    Some(other) => bail!("{name:?} is listed under both `{other}` and `{list}`"),
                }
            }
        }
        Ok(Site {
            target,
            runs: self.runs,
            unseen: self.unseen,
            not: self.not,
        })
    }
}

/// How a technology did at a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Known to be there, and found.
    Found,
    /// Known to be there and to show, and not found.
    Missed,
    /// Known to be there without showing, and not found.
    Unseen,
    /// Known to be there, thought not to show, and found.
    NowSeen,
    /// Known not to be there, and found.
    Wrong,
    /// Found, and the file says nothing of it.
    Unlisted,
}

/// A technology at a site, set against what is known.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Judged {
    pub target: String,
    pub technology: String,
    pub verdict: Verdict,
    /// How likely the scan took it to be, when it found it.
    pub confidence: Option<u8>,
    /// The followed host it was found at, when that was not the site itself.
    pub via: Option<String>,
    /// What the scan went by, when it found it.
    pub evidence: Vec<String>,
}

/// How a technology did over all the sites.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tally {
    pub name: String,
    pub category: Category,
    /// Sites known to run on it.
    pub known: usize,
    /// Of those, the ones it was found at.
    pub found: usize,
    /// Sites where it should have shown and was not found.
    pub missed: usize,
    /// Sites where it does not show, and was not found.
    pub unseen: usize,
    /// Sites known not to run on it where it was found.
    pub wrong: usize,
    /// Sites where it was found and the file says nothing of it.
    pub unlisted: usize,
}

/// The sums over all the sites that were scored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    /// Technologies the sites are known to run on.
    pub known: usize,
    /// Of those, how many were found.
    pub found: usize,
    pub missed: usize,
    pub unseen: usize,
    /// Of the found, how many were thought not to show.
    pub now_seen: usize,
    /// Technologies the sites are known not to run on.
    pub ruled_out: usize,
    /// Of those, how many were found all the same.
    pub wrong: usize,
    pub unlisted: usize,
}

/// A site of the file that there is no scan to score.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Unscored {
    pub target: String,
    pub error: String,
}

/// The reports of a run, set against what is known of the sites.
#[derive(Debug, Clone, Serialize)]
pub struct Scorecard {
    /// The file that says what is known.
    pub file: String,
    /// How many sites the file names.
    pub sites: usize,
    /// How many results were scored.
    pub scored: usize,
    /// The sites of the file that could not be scanned.
    pub unscored: Vec<Unscored>,
    /// How many results were of sites the file does not name.
    pub unnamed: usize,
    /// Of those, the ones that are errors: a target the file does not name
    /// that could not be scanned, a file that is no snapshot.
    pub failed: Vec<Unscored>,
    /// How many results were of a site that an earlier result was of. The
    /// first for a site is the one that counts.
    pub repeated: usize,
    pub totals: Totals,
    /// The technologies that are known of or were found at some site, in the
    /// order of the rules.
    pub technologies: Vec<Tally>,
    /// Every technology at every site that was scored: for each site what
    /// the file lists, in its order, and then what else was found.
    pub findings: Vec<Judged>,
}

/// A technology as a report has it, and where.
struct Seen<'a> {
    detection: &'a Detection,
    via: Option<String>,
}

impl Scorecard {
    /// Sets `reports` against `known`. A report counts for the site whose
    /// target it has; a technology counts as found wherever the report has
    /// it, at the site itself or at a host followed from it.
    pub fn of(known: &Known, reports: &[Report], rules: &Rules) -> Scorecard {
        let sites: HashMap<String, &Site> = known
            .sites
            .iter()
            .map(|site| (site.target.to_string(), site))
            .collect();

        let mut card = Scorecard {
            file: known.file.clone(),
            sites: known.sites.len(),
            scored: 0,
            unscored: Vec::new(),
            unnamed: 0,
            failed: Vec::new(),
            repeated: 0,
            totals: Totals::default(),
            technologies: Vec::new(),
            findings: Vec::new(),
        };
        let mut seen = HashSet::new();
        for report in reports {
            let Some(site) = sites.get(&report.target) else {
                card.unnamed += 1;
                // Nothing is scored here, and the run still counts as one
                // in which something could not be scanned, so the reason
                // is kept to be shown.
                if let Some(error) = &report.error {
                    card.failed.push(Unscored {
                        target: report.target.clone(),
                        error: error.clone(),
                    });
                }
                continue;
            };
            // A site that is listed twice, or whose snapshot is replayed
            // twice, is still one site.
            if !seen.insert(report.target.as_str()) {
                card.repeated += 1;
                continue;
            }
            match &report.error {
                Some(error) => card.unscored.push(Unscored {
                    target: report.target.clone(),
                    error: error.clone(),
                }),
                None => {
                    card.scored += 1;
                    card.totals.ruled_out += site.not.len();
                    card.findings.extend(judge(site, report));
                }
            }
        }
        card.tally(rules);
        card
    }

    /// Whether the scan did as well as the file says it should: nothing
    /// that should show was missed, and nothing was found that is known not
    /// to be there.
    pub fn holds(&self) -> bool {
        self.totals.missed == 0 && self.totals.wrong == 0
    }

    /// Counts the findings, by technology and in all.
    fn tally(&mut self, rules: &Rules) {
        let mut tallies: Vec<Tally> = rules
            .techs()
            .iter()
            .map(|tech| Tally {
                name: tech.name.clone(),
                category: tech.category,
                known: 0,
                found: 0,
                missed: 0,
                unseen: 0,
                wrong: 0,
                unlisted: 0,
            })
            .collect();
        let places: HashMap<&str, usize> = rules
            .techs()
            .iter()
            .enumerate()
            .map(|(place, tech)| (tech.name.as_str(), place))
            .collect();

        let totals = &mut self.totals;
        for judged in &self.findings {
            // Both the file and the reports were made with these rules.
            let Some(&place) = places.get(judged.technology.as_str()) else {
                continue;
            };
            let tally = &mut tallies[place];
            match judged.verdict {
                Verdict::Found | Verdict::NowSeen => {
                    tally.known += 1;
                    tally.found += 1;
                    totals.known += 1;
                    totals.found += 1;
                    if judged.verdict == Verdict::NowSeen {
                        totals.now_seen += 1;
                    }
                }
                Verdict::Missed => {
                    tally.known += 1;
                    tally.missed += 1;
                    totals.known += 1;
                    totals.missed += 1;
                }
                Verdict::Unseen => {
                    tally.known += 1;
                    tally.unseen += 1;
                    totals.known += 1;
                    totals.unseen += 1;
                }
                Verdict::Wrong => {
                    tally.wrong += 1;
                    totals.wrong += 1;
                }
                Verdict::Unlisted => {
                    tally.unlisted += 1;
                    totals.unlisted += 1;
                }
            }
        }
        self.technologies = tallies
            .into_iter()
            .filter(|tally| tally.known + tally.wrong + tally.unlisted > 0)
            .collect();
    }
}

/// What `report` has of each technology `site` is known for, and what else
/// it has.
fn judge<'a>(site: &Site, report: &'a Report) -> Vec<Judged> {
    // Where the scan was surest of each technology: the site itself, unless
    // a host followed from it showed more.
    let mut found: Vec<Seen<'a>> = Vec::new();
    let mut places: HashMap<&'a str, usize> = HashMap::new();
    let mut note =
        |detection: &'a Detection, via: Option<String>| match places.get(detection.name.as_str()) {
            Some(&place) => {
                if detection.confidence > found[place].detection.confidence {
                    found[place] = Seen { detection, via };
                }
            }
            None => {
                places.insert(&detection.name, found.len());
                found.push(Seen { detection, via });
            }
        };
    for detection in &report.technologies {
        note(detection, None);
    }
    for api in report.followed() {
        let host = Url::parse(&api.url).map_or_else(|_| api.url.clone(), |url| apis::place(&url));
        for detection in &api.technologies {
            note(detection, Some(host.clone()));
        }
    }

    let judged = |name: &str, verdict: Verdict, seen: Option<&Seen>| Judged {
        target: report.target.clone(),
        technology: name.to_string(),
        verdict,
        confidence: seen.map(|seen| seen.detection.confidence),
        via: seen.and_then(|seen| seen.via.clone()),
        evidence: seen.map_or_else(Vec::new, |seen| seen.detection.evidence.clone()),
    };
    let seen = |name: &str| places.get(name).map(|&place| &found[place]);

    let mut all = Vec::new();
    for name in &site.runs {
        all.push(match seen(name) {
            Some(seen) => judged(name, Verdict::Found, Some(seen)),
            None => judged(name, Verdict::Missed, None),
        });
    }
    for name in &site.unseen {
        all.push(match seen(name) {
            Some(seen) => judged(name, Verdict::NowSeen, Some(seen)),
            None => judged(name, Verdict::Unseen, None),
        });
    }
    for name in &site.not {
        if let Some(seen) = seen(name) {
            all.push(judged(name, Verdict::Wrong, Some(seen)));
        }
    }
    let listed: HashSet<&str> = [&site.runs, &site.unseen, &site.not]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    for seen in &found {
        if !listed.contains(seen.detection.name.as_str()) {
            all.push(judged(&seen.detection.name, Verdict::Unlisted, Some(seen)));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Category::{Backend, Cdn, Frontend, Server};
    use crate::testing::{api, detection, report_with};

    fn known(text: &str) -> Known {
        Known::parse("known.toml", text, &Rules::built_in()).unwrap()
    }

    /// Why `text` is not a file of known sites.
    fn refused(text: &str) -> String {
        let error = Known::parse("known.toml", text, &Rules::built_in()).unwrap_err();
        format!("{error:#}")
    }

    /// One site, with something known of every kind.
    const A_SITE: &str = r#"
        [[site]]
        target = "site.test"
        runs = ["React", "Express"]
        unseen = ["Node.js", "nginx"]
        not = ["Vue.js", "WordPress"]
    "#;

    fn score(known: &Known, reports: &[Report]) -> Scorecard {
        Scorecard::of(known, reports, &Rules::built_in())
    }

    /// The verdicts of `card`, as `technology: verdict`.
    fn verdicts(card: &Scorecard) -> Vec<String> {
        card.findings
            .iter()
            .map(|judged| format!("{}: {:?}", judged.technology, judged.verdict))
            .collect()
    }

    #[test]
    fn a_file_says_what_each_site_runs_on() {
        let known = known(
            r#"
            # A comment.
            [[site]]
            target = "https://site.test/"
            runs = ["React", "Express"]
            unseen = ["Node.js"]
            not = ["Vue.js"]

            [[site]]
            target = "shop.test:8443/app"
            not = ["WordPress"]
            "#,
        );

        assert_eq!(known.file, "known.toml");
        assert_eq!(known.sites.len(), 2);
        // A site goes by the name a report has for it.
        assert_eq!(known.sites[0].target.to_string(), "site.test");
        assert_eq!(known.sites[0].runs, ["React", "Express"]);
        assert_eq!(known.sites[0].unseen, ["Node.js"]);
        assert_eq!(known.sites[0].not, ["Vue.js"]);
        assert!(known.sites[1].runs.is_empty());
        let targets: Vec<String> = known.targets().iter().map(Target::to_string).collect();
        assert_eq!(targets, ["site.test", "shop.test:8443/app"]);
    }

    #[test]
    fn a_file_that_does_not_hold_up_is_refused_with_the_place() {
        let site = |rest: &str| format!("[[site]]\ntarget = \"site.test\"\n{rest}\n");
        for (text, reason) in [
            (
                String::new(),
                "known.toml: it names no sites (each is a [[site]] with a `target`)",
            ),
            (
                "[[site]]\ntarget = \"ftp://files.test\"\nruns = [\"React\"]\n".to_string(),
                "known.toml: site \"ftp://files.test\": invalid target: unsupported scheme \
                 \"ftp\" (only http and https can be scanned)",
            ),
            (
                site(""),
                "known.toml: site \"site.test\": nothing is said of it (give it `runs`, \
                 `unseen` or `not`)",
            ),
            // A name nothing is found under would be missed for ever.
            (
                site("runs = [\"react\"]"),
                "known.toml: site \"site.test\": \"react\" is not a technology the rules \
                 describe (they have \"React\")",
            ),
            (
                site("unseen = [\"Elixir\"]"),
                "known.toml: site \"site.test\": \"Elixir\" is not a technology the rules \
                 describe",
            ),
            (
                site("runs = [\"React\"]\nnot = [\"Vue.js\", \"React\"]"),
                "known.toml: site \"site.test\": \"React\" is listed under both `runs` and \
                 `not`",
            ),
            (
                site("runs = [\"React\", \"React\"]"),
                "known.toml: site \"site.test\": \"React\" is listed twice under `runs`",
            ),
            (
                site("runs = [\"React\"]")
                    + "[[site]]\ntarget = \"https://site.test/\"\nnot = [\"PHP\"]\n",
                "known.toml: site \"site.test\" is described twice",
            ),
        ] {
            assert_eq!(refused(&text), reason, "{text}");
        }

        // What TOML or the layout does not allow is said in TOML's words.
        let misspelt = refused(&site("run = [\"React\"]"));
        assert!(
            misspelt.starts_with("known.toml: ") && misspelt.contains("unknown field `run`"),
            "{misspelt}"
        );
        assert!(refused("[[site]\n").starts_with("known.toml: "));
    }

    #[test]
    fn every_technology_at_a_site_gets_a_verdict() {
        let known = known(A_SITE);
        let report = report_with(
            "site.test",
            vec![
                detection("React", Frontend, Some("18.2.0"), 96),
                detection("Vue.js", Frontend, None, 95),
                detection("Node.js", Backend, None, 60),
                detection("Cloudflare", Cdn, None, 99),
            ],
        );

        let card = score(&known, &[report]);

        assert_eq!(
            verdicts(&card),
            [
                "React: Found",
                "Express: Missed",
                "Node.js: NowSeen",
                "nginx: Unseen",
                "Vue.js: Wrong",
                "Cloudflare: Unlisted",
            ]
        );
        // What was found comes with what the scan made of it.
        let react = &card.findings[0];
        assert_eq!(react.target, "site.test");
        assert_eq!((react.confidence, &react.via), (Some(96), &None));
        assert_eq!(react.evidence, ["header x-made-with: React"]);
        let express = &card.findings[1];
        assert_eq!((express.confidence, &express.via), (None, &None));
        assert!(express.evidence.is_empty());

        assert_eq!((card.sites, card.scored, card.unnamed), (1, 1, 0));
        assert!(card.unscored.is_empty());
        assert_eq!(
            card.totals,
            Totals {
                known: 4,
                found: 2,
                missed: 1,
                unseen: 1,
                now_seen: 1,
                ruled_out: 2,
                wrong: 1,
                unlisted: 1,
            }
        );
        assert!(!card.holds());
    }

    #[test]
    fn technologies_are_tallied_in_the_order_of_the_rules() {
        let known = known(
            r#"
            [[site]]
            target = "one.test"
            runs = ["nginx", "React"]
            not = ["Vue.js"]

            [[site]]
            target = "two.test"
            runs = ["React"]
            unseen = ["nginx"]
            not = ["Vue.js", "PHP"]
            "#,
        );
        let reports = [
            report_with(
                "one.test",
                vec![
                    detection("React", Frontend, None, 95),
                    detection("nginx", Server, None, 99),
                    detection("Cloudflare", Cdn, None, 99),
                ],
            ),
            report_with(
                "two.test",
                vec![
                    detection("Vue.js", Frontend, None, 80),
                    detection("Cloudflare", Cdn, None, 99),
                ],
            ),
        ];

        let card = score(&known, &reports);

        let tallies: Vec<(&str, [usize; 6])> = card
            .technologies
            .iter()
            .map(|t| {
                (
                    t.name.as_str(),
                    [t.known, t.found, t.missed, t.unseen, t.wrong, t.unlisted],
                )
            })
            .collect();
        // PHP is ruled out at a site and was found nowhere: nothing to say.
        assert_eq!(
            tallies,
            [
                ("React", [2, 1, 1, 0, 0, 0]),
                ("Vue.js", [0, 0, 0, 0, 1, 0]),
                ("nginx", [2, 1, 0, 1, 0, 0]),
                ("Cloudflare", [0, 0, 0, 0, 0, 2]),
            ]
        );
        assert_eq!(card.technologies[0].category, Frontend);
        assert_eq!((card.scored, card.totals.ruled_out), (2, 3));
    }

    #[test]
    fn what_a_followed_host_shows_counts_for_the_site() {
        let known = known(A_SITE);
        let mut report = report_with(
            "site.test",
            vec![
                detection("React", Frontend, None, 95),
                detection("nginx", Server, None, 90),
            ],
        );
        report.apis = Some(vec![api(
            "https://api.site.test:8443/",
            "app.js",
            vec![
                detection("Express", Backend, None, 99),
                // Surer here than at the site, and no surer.
                detection("React", Frontend, None, 99),
                detection("nginx", Server, None, 90),
            ],
        )]);

        let card = score(&known, &[report]);

        let seen: Vec<(&str, Option<u8>, Option<&str>)> = card
            .findings
            .iter()
            .filter(|judged| judged.confidence.is_some())
            .map(|j| (j.technology.as_str(), j.confidence, j.via.as_deref()))
            .collect();
        assert_eq!(
            seen,
            [
                ("React", Some(99), Some("api.site.test:8443")),
                ("Express", Some(99), Some("api.site.test:8443")),
                ("nginx", Some(90), None),
            ]
        );
        // Once for the site, however many places it was seen at.
        assert_eq!(card.totals.found, 3);
        assert_eq!(card.totals.unlisted, 0);
    }

    #[test]
    fn a_scan_that_finds_what_should_show_holds() {
        let known = known(A_SITE);
        let report = report_with(
            "site.test",
            vec![
                detection("React", Frontend, None, 95),
                detection("Express", Backend, None, 85),
                // Better than expected, and more than is known of.
                detection("Node.js", Backend, None, 85),
                detection("Cloudflare", Cdn, None, 99),
            ],
        );

        let card = score(&known, &[report]);

        assert!(card.holds());
        assert_eq!((card.totals.now_seen, card.totals.unlisted), (1, 1));
        assert_eq!((card.totals.missed, card.totals.wrong), (0, 0));
    }

    #[test]
    fn a_site_that_was_not_scanned_is_not_scored() {
        let known = known(A_SITE);
        let mut report = report_with("site.test", Vec::new());
        report.error = Some("timed out after 10s".into());

        let card = score(&known, &[report]);

        assert_eq!((card.sites, card.scored), (1, 0));
        assert_eq!(
            card.unscored,
            [Unscored {
                target: "site.test".into(),
                error: "timed out after 10s".into(),
            }]
        );
        // Nothing was looked for, so nothing was missed.
        assert!(card.findings.is_empty());
        assert_eq!(card.totals, Totals::default());
    }

    #[test]
    fn results_of_other_sites_are_counted_and_left_alone() {
        let known = known(A_SITE);
        let reports = [
            report_with("other.test", vec![detection("Vue.js", Frontend, None, 95)]),
            report_with(
                "site.test/docs",
                vec![detection("Vue.js", Frontend, None, 95)],
            ),
        ];

        let card = score(&known, &reports);

        assert_eq!((card.scored, card.unnamed), (0, 2));
        assert!(card.findings.is_empty() && card.technologies.is_empty());
        assert!(card.failed.is_empty());
    }

    #[test]
    fn a_result_that_is_an_error_is_kept_with_its_reason_whatever_it_is_of() {
        let known = known(A_SITE);
        // A file that is no snapshot, and a target the file does not name.
        let mut broken = report_with("kept/broken.json", Vec::new());
        broken.error = Some("not a snapshot: EOF while parsing a value".into());
        let mut down = report_with("other.test", Vec::new());
        down.error = Some("timed out after 10s".into());
        let fine = report_with("more.test", Vec::new());

        let card = score(&known, &[broken, down, fine]);

        assert_eq!((card.scored, card.unnamed), (0, 3));
        assert!(card.unscored.is_empty());
        assert_eq!(
            card.failed,
            [
                Unscored {
                    target: "kept/broken.json".into(),
                    error: "not a snapshot: EOF while parsing a value".into(),
                },
                Unscored {
                    target: "other.test".into(),
                    error: "timed out after 10s".into(),
                },
            ]
        );
    }

    #[test]
    fn a_site_that_has_several_results_is_scored_once() {
        let known = known(A_SITE);
        let found = || report_with("site.test", vec![detection("Vue.js", Frontend, None, 95)]);
        let once = score(&known, &[found()]);

        let card = score(&known, &[found(), found(), found()]);

        assert_eq!((card.sites, card.scored, card.repeated), (1, 1, 2));
        assert_eq!(card.totals, once.totals);
        assert_eq!(card.findings, once.findings);
        assert_eq!(once.repeated, 0);

        // The first is the one that counts, also when it is an error.
        let mut down = found();
        down.error = Some("timed out after 10s".into());
        let card = score(&known, &[down, found()]);
        assert_eq!((card.scored, card.repeated), (0, 1));
        assert_eq!(card.unscored.len(), 1);
    }

    #[test]
    fn the_sites_this_project_is_scored_on_are_written_in_its_rules_names() {
        let known = Known::parse(
            "accuracy/known.toml",
            include_str!("../accuracy/known.toml"),
            &Rules::built_in(),
        )
        .unwrap();
        assert!(known.sites.len() >= 100, "{}", known.sites.len());
        // Every site says what should be found there or what should not.
        for site in &known.sites {
            assert!(
                !site.runs.is_empty() || !site.not.is_empty(),
                "{} is only known for what does not show",
                site.target
            );
        }
    }
}
