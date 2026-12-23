//! The technologies zss knows, and the evidence that points to each.
//!
//! A rule is data: where to look, what to look for, and how much finding it
//! is worth. The rules are written in TOML. Those in `rules/` are built into
//! the program, and more can be read from files when it runs.
//! [`crate::detect`] does the looking.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result, anyhow, bail, ensure};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

/// The rule files built into the program, by the name each goes by in a
/// message. Their order is the order of the technologies.
///
/// Signals of one source kind are alternatives, not corroboration: the
/// strongest that matches counts, so a fact should be listed under one kind
/// only. Weights say how often the observation is wrong, which for text found
/// in HTML includes pages that merely mention it.
///
/// Patterns for code look for what survives minifying: text in strings,
/// property names, and licence comments. Minifiers choose their own quotes,
/// so a string may be delimited by any of `"`, `'` and a backtick.
const BUILT_IN: &[(&str, &str)] = &[
    (
        "rules/frontend.toml",
        include_str!("../rules/frontend.toml"),
    ),
    ("rules/backend.toml", include_str!("../rules/backend.toml")),
    ("rules/cms.toml", include_str!("../rules/cms.toml")),
    (
        "rules/generator.toml",
        include_str!("../rules/generator.toml"),
    ),
    ("rules/build.toml", include_str!("../rules/build.toml")),
    ("rules/server.toml", include_str!("../rules/server.toml")),
    ("rules/hosting.toml", include_str!("../rules/hosting.toml")),
    ("rules/cdn.toml", include_str!("../rules/cdn.toml")),
];

/// What part of a stack a technology is, in the order cards list them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Frontend,
    Backend,
    Cms,
    Generator,
    Build,
    Server,
    Hosting,
    Cdn,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Frontend => "Frontend",
            Category::Backend => "Backend",
            Category::Cms => "CMS",
            Category::Generator => "Generator",
            Category::Build => "Build",
            Category::Server => "Server",
            Category::Hosting => "Hosting",
            Category::Cdn => "CDN",
        }
    }
}

/// Where a signal looks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The value of the response header with this name, which is in lower
    /// case. Headers of redirects count as well as the page's.
    Header(String),
    /// The name of a cookie set by any response.
    Cookie,
    /// The page's HTML, as text.
    Html,
    /// The content of the `<meta>` tag with this name, which is in lower
    /// case.
    Meta(String),
    /// The address of a script the page loads.
    Script,
    /// The code of a script: one the page loads, or one written into it.
    /// Unlike the other sources, this one is matched with case as written,
    /// since code is.
    ScriptBody,
    /// The issuer of the certificate of the server that sent the page, as a
    /// distinguished name.
    CertIssuer,
    /// What a server sent along with an error status: the page itself when
    /// it is one, and the answers to requests for pages that are not there.
    ErrorPage,
    /// The name of the host that sent the page, and each name the DNS says
    /// that one is an alias for.
    Host,
    /// The name of a name server of the domain the host is in.
    NameServer,
    /// A name that the address the page came from goes by in the DNS.
    ReverseDns,
}

/// One observation that points to a technology.
#[derive(Debug, Clone)]
pub struct Signal {
    pub source: Source,
    /// What the source must match, ignoring case except in code. A group
    /// named `version` captures the version, and no other group captures.
    /// The empty pattern asks only that the source is there.
    pub pattern: Regex,
    /// How sure this observation alone makes the detection, above 0 and
    /// below 1.
    pub weight: f64,
}

#[derive(Debug, Clone)]
pub struct Tech {
    pub name: String,
    pub category: Category,
    pub signals: Vec<Signal>,
    /// Technologies that are in use wherever this one is, by their place in
    /// the rules.
    pub implies: Vec<usize>,
    /// Technologies whose evidence this one explains better, by their place
    /// in the rules. Each is dropped when this one is at least as likely.
    pub excludes: Vec<usize>,
}

/// A set of technologies that has been checked: every pattern is a regular
/// expression, every technology referred to is there, and no technology
/// implies itself, however indirectly.
#[derive(Debug)]
pub struct Rules {
    techs: Vec<Tech>,
    /// The places of the technologies, each before those it implies.
    order: Vec<usize>,
}

impl Rules {
    /// The rules built into the program.
    pub fn built_in() -> Arc<Rules> {
        static RULES: LazyLock<Arc<Rules>> = LazyLock::new(|| {
            let rules = Rules::load(BUILT_IN.iter().copied())
                .unwrap_or_else(|error| panic!("the built-in rules are broken: {error:#}"));
            Arc::new(rules)
        });
        RULES.clone()
    }

    /// The built-in rules together with those of `files`, each given as the
    /// name to call it by in a message and its text. A technology in a file
    /// takes the place of an earlier one of the same name.
    pub fn with<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Rules> {
        Rules::load(BUILT_IN.iter().copied().chain(files))
    }

    /// The rules of `files` alone.
    pub fn load<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Rules> {
        Rules::load_within(files, ROOM)
    }

    /// The rules of `files`, whose patterns may take `room` bytes together.
    fn load_within<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
        mut room: usize,
    ) -> Result<Rules> {
        // Technologies as written, in the order first described.
        let mut written: Vec<(&str, Written)> = Vec::new();
        let mut places: HashMap<String, usize> = HashMap::new();
        for (file, text) in files {
            let parsed: File = toml::from_str(text).map_err(|error| anyhow!("{file}: {error}"))?;
            let mut here = HashSet::new();
            for tech in parsed.tech {
                ensure!(
                    !tech.name.trim().is_empty(),
                    "{file}: a technology has no name"
                );
                ensure!(
                    here.insert(tech.name.clone()),
                    "{file}: technology {:?} is described twice",
                    tech.name
                );
                match places.get(&tech.name) {
                    Some(&place) => written[place] = (file, tech),
                    None => {
                        places.insert(tech.name.clone(), written.len());
                        written.push((file, tech));
                    }
                }
            }
        }

        let techs = written
            .into_iter()
            .map(|(file, tech)| {
                let name = tech.name.clone();
                tech.checked(&places, &mut room)
                    .with_context(|| format!("{file}: technology {name:?}"))
            })
            .collect::<Result<Vec<Tech>>>()?;
        let order = implications_in_order(&techs)?;
        Ok(Rules { techs, order })
    }

    pub fn techs(&self) -> &[Tech] {
        &self.techs
    }

    /// The places of the technologies, each before those it implies: the
    /// order in which what one lends to another can be passed on in one go.
    pub fn in_order(&self) -> &[usize] {
        &self.order
    }
}

/// The places of `techs`, each before those it implies. Fails if a
/// technology implies itself by way of others: detection passes confidence
/// along implications, which has to come to an end.
///
/// Each technology is gone into once, however many others lead to it, and
/// the way to it is kept as a list and not as calls inside calls: a file
/// may chain more technologies than there is stack to call through, and
/// may lead to each in more ways than can be walked.
fn implications_in_order(techs: &[Tech]) -> Result<Vec<usize>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Seen {
        No,
        OnTheWay,
        Through,
    }
    let mut seen = vec![Seen::No; techs.len()];
    // Each technology after everything it implies, as the search leaves it.
    let mut left = Vec::with_capacity(techs.len());
    for start in 0..techs.len() {
        if seen[start] != Seen::No {
            continue;
        }
        // The way from `start` to where the search is, with how many of
        // each technology's implications have been followed.
        let mut way = vec![(start, 0)];
        seen[start] = Seen::OnTheWay;
        while let Some((at, followed)) = way.last_mut() {
            let Some(&implied) = techs[*at].implies.get(*followed) else {
                seen[*at] = Seen::Through;
                left.push(*at);
                way.pop();
                continue;
            };
            *followed += 1;
            match seen[implied] {
                Seen::Through => {}
                Seen::No => {
                    seen[implied] = Seen::OnTheWay;
                    way.push((implied, 0));
                }
                Seen::OnTheWay => {
                    let circle: Vec<&str> = way
                        .iter()
                        .map(|(place, _)| *place)
                        .skip_while(|place| *place != implied)
                        .chain([implied])
                        .map(|place| techs[place].name.as_str())
                        .collect();
                    bail!(
                        "technologies imply each other in a circle: {}",
                        circle.join(" → ")
                    );
                }
            }
        }
    }
    left.reverse();
    Ok(left)
}

/// Memory that the patterns of all the rules may take together, once they
/// are made ready for matching, and what one pattern may take: an ordinary
/// one, and the largest there may be.
///
/// A pattern a few characters long can ask for megabytes: `\w` stands for
/// every letter of every script, and `\w{200}` for two hundred of those in
/// a row. A small file of such patterns would take all the memory there is.
/// The largest of the built-in patterns takes under a megabyte, and all of
/// them are counted against the same room as a file's.
const ROOM: usize = 256 * 1024 * 1024;
const ORDINARY: usize = 256 * 1024;
const LARGEST: usize = 2 * 1024 * 1024;

/// `pattern` made ready for matching, in what is left of `room`.
///
/// How much a pattern takes cannot be asked, only whether it stays under a
/// limit. It is counted as an ordinary one where that is enough for it,
/// and as one of the largest where it is not.
fn compiled(pattern: &str, ignore_case: bool, room: &mut usize) -> Result<Regex> {
    for size in [ORDINARY, LARGEST] {
        ensure!(
            size <= *room,
            "the rules hold more patterns, or larger ones, than there is room for: \
             it is a class of characters repeated many times, as in \\w{{50}}, that makes one large"
        );
        let built = RegexBuilder::new(pattern)
            .case_insensitive(ignore_case)
            .size_limit(size)
            .build();
        match built {
            Ok(pattern) => {
                *room -= size;
                return Ok(pattern);
            }
            Err(regex::Error::CompiledTooBig(_)) => {}
            Err(error) => bail!("`pattern` is not a regular expression: {error}"),
        }
    }
    bail!(
        "`pattern` takes too much memory: it is a class of characters repeated many times, \
         as in \\w{{200}}, that makes one large"
    )
}

/// A rules file as it is written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    tech: Vec<Written>,
}

/// A technology as it is written in a rules file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    name: String,
    category: Category,
    #[serde(default)]
    implies: Vec<String>,
    #[serde(default)]
    excludes: Vec<String>,
    #[serde(default)]
    signals: Vec<WrittenSignal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenSignal {
    r#where: Where,
    /// Which header or `<meta>` tag, for the sources that have several.
    name: Option<String>,
    pattern: Option<String>,
    weight: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Where {
    Header,
    Cookie,
    Html,
    Meta,
    Script,
    Code,
    CertificateIssuer,
    ErrorPage,
    Host,
    NameServer,
    ReverseDns,
}

impl Written {
    /// The technology, once everything written about it holds up. `places`
    /// tells where each technology of the rules is, and `room` how much
    /// memory is left for patterns.
    fn checked(self, places: &HashMap<String, usize>, room: &mut usize) -> Result<Tech> {
        let signals = self
            .signals
            .into_iter()
            .enumerate()
            .map(|(index, signal)| {
                signal
                    .checked(room)
                    .with_context(|| format!("signal {}", index + 1))
            })
            .collect::<Result<_>>()?;
        let refer = |names: &[String], verb: &str| {
            names
                .iter()
                .map(|other| {
                    ensure!(*other != self.name, "it {verb} itself");
                    places
                        .get(other)
                        .copied()
                        .ok_or_else(|| anyhow!("it {verb} {other:?}, which no rule describes"))
                })
                .collect::<Result<Vec<usize>>>()
        };
        Ok(Tech {
            implies: refer(&self.implies, "implies")?,
            excludes: refer(&self.excludes, "excludes")?,
            name: self.name,
            category: self.category,
            signals,
        })
    }
}

impl WrittenSignal {
    fn checked(self, room: &mut usize) -> Result<Signal> {
        let name = self.name.map(|name| name.trim().to_lowercase());
        let source = match (self.r#where, name) {
            (Where::Header, Some(name)) if !name.is_empty() => Source::Header(name),
            (Where::Meta, Some(name)) if !name.is_empty() => Source::Meta(name),
            (Where::Header, _) => bail!("a header signal needs the header's `name`"),
            (Where::Meta, _) => bail!("a meta signal needs the tag's `name`"),
            (_, Some(_)) => bail!("only header and meta signals take a `name`"),
            (Where::Cookie, None) => Source::Cookie,
            (Where::Html, None) => Source::Html,
            (Where::Script, None) => Source::Script,
            (Where::Code, None) => Source::ScriptBody,
            (Where::CertificateIssuer, None) => Source::CertIssuer,
            (Where::ErrorPage, None) => Source::ErrorPage,
            (Where::Host, None) => Source::Host,
            (Where::NameServer, None) => Source::NameServer,
            (Where::ReverseDns, None) => Source::ReverseDns,
        };
        // A header or a meta tag says something by being there. The other
        // sources are always there, so only what is in them does.
        let named = matches!(source, Source::Header(_) | Source::Meta(_));
        let pattern = match self.pattern {
            Some(pattern) if !pattern.is_empty() => pattern,
            _ if named => String::new(),
            _ => bail!("it needs a `pattern`: without one it would match every page"),
        };
        ensure!(
            self.weight > 0.0 && self.weight < 1.0,
            "`weight` must be above 0 and below 1, and is {}",
            self.weight
        );

        let pattern = compiled(&pattern, source != Source::ScriptBody, room)?;
        let named: Vec<&str> = pattern.capture_names().flatten().collect();
        ensure!(
            named.iter().all(|name| *name == "version") && named.len() <= 1,
            "the only group `pattern` may name is (?<version>…)"
        );
        // A group that captures and is not read costs time on every page,
        // and is what a misspelt (?<version>…) turns into.
        ensure!(
            pattern.captures_len() == 1 + named.len(),
            "the only group of `pattern` that may capture is (?<version>…); write the others as (?:…)"
        );

        Ok(Signal {
            source,
            pattern,
            weight: self.weight,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Result<Rules> {
        Rules::load([("test.toml", text)])
    }

    /// What goes wrong when `text` is loaded.
    fn problem(text: &str) -> String {
        match load(text) {
            Ok(_) => panic!("these rules should not load:\n{text}"),
            Err(error) => format!("{error:#}"),
        }
    }

    fn named<'a>(rules: &'a Rules, name: &str) -> &'a Tech {
        rules
            .techs()
            .iter()
            .find(|tech| tech.name == name)
            .unwrap_or_else(|| panic!("no technology is called {name:?}"))
    }

    fn names(rules: &Rules) -> Vec<&str> {
        rules
            .techs()
            .iter()
            .map(|tech| tech.name.as_str())
            .collect()
    }

    #[test]
    fn the_built_in_rules_hold_up() {
        let rules = Rules::built_in();
        assert!(rules.techs().len() >= 70, "{}", rules.techs().len());
        for name in ["React", "ASP.NET Core", "WordPress", "nginx", "Cloudflare"] {
            named(&rules, name);
        }
    }

    #[test]
    fn no_built_in_technology_is_described_in_two_files() {
        let separately: usize = BUILT_IN
            .iter()
            .map(|(file, text)| {
                let parsed: File = toml::from_str(text).unwrap_or_else(|e| panic!("{file}: {e}"));
                parsed.tech.len()
            })
            .sum();
        assert_eq!(separately, Rules::built_in().techs().len());
    }

    #[test]
    fn each_built_in_file_holds_the_category_it_is_named_for() {
        for (file, text) in BUILT_IN {
            let parsed: File = toml::from_str(text).unwrap();
            for tech in parsed.tech {
                let category = serde_json::to_value(tech.category).unwrap();
                assert_eq!(
                    *file,
                    format!("rules/{}.toml", category.as_str().unwrap()),
                    "{}",
                    tech.name
                );
            }
        }
    }

    #[test]
    fn a_technology_that_can_only_be_implied_is_implied_by_something() {
        let rules = Rules::built_in();
        for (place, tech) in rules.techs().iter().enumerate() {
            if tech.signals.is_empty() {
                assert!(
                    rules
                        .techs()
                        .iter()
                        .any(|other| other.implies.contains(&place)),
                    "{} can never be detected",
                    tech.name
                );
            }
        }
    }

    #[test]
    fn a_technology_is_read_as_it_is_written() {
        let rules = load(
            r#"
            [[tech]]
            name = "Widget"
            category = "frontend"
            implies = ["Engine"]
            excludes = ["Gadget"]
            signals = [
              { where = "header", name = "X-Widget", weight = 0.5 },
              { where = "header", name = "server", pattern = '^widget(?:/(?<version>[\d.]+))?', weight = 0.8 },
              { where = "cookie", pattern = '^widget_session$', weight = 0.6 },
              { where = "html", pattern = 'widget\.js', weight = 0.7 },
              { where = "meta", name = " Generator ", pattern = '^Widget', weight = 0.9 },
              { where = "script", pattern = '/widget\.min\.js', weight = 0.9 },
              { where = "code", pattern = 'WidgetVersion', weight = 0.95 },
              { where = "certificate-issuer", pattern = 'Widget CA', weight = 0.4 },
              { where = "error-page", pattern = 'No widget here', weight = 0.3 },
              { where = "host", pattern = '\.widget\.app$', weight = 0.35 },
              { where = "name-server", pattern = '\.widgetdns\.com$', weight = 0.45 },
              { where = "reverse-dns", pattern = '\.widgethost\.net$', weight = 0.55 },
            ]

            [[tech]]
            name = "Engine"
            category = "backend"

            [[tech]]
            name = "Gadget"
            category = "cdn"
            "#,
        )
        .unwrap();

        assert_eq!(names(&rules), ["Widget", "Engine", "Gadget"]);
        let widget = named(&rules, "Widget");
        assert_eq!(widget.category, Category::Frontend);
        assert_eq!((&widget.implies, &widget.excludes), (&vec![1], &vec![2]));
        let sources: Vec<&Source> = widget.signals.iter().map(|signal| &signal.source).collect();
        assert_eq!(
            sources,
            [
                // Names of headers and meta tags are matched in lower case.
                &Source::Header("x-widget".into()),
                &Source::Header("server".into()),
                &Source::Cookie,
                &Source::Html,
                &Source::Meta("generator".into()),
                &Source::Script,
                &Source::ScriptBody,
                &Source::CertIssuer,
                &Source::ErrorPage,
                &Source::Host,
                &Source::NameServer,
                &Source::ReverseDns,
            ]
        );
        let weights: Vec<f64> = widget.signals.iter().map(|signal| signal.weight).collect();
        assert_eq!(
            weights,
            [
                0.5, 0.8, 0.6, 0.7, 0.9, 0.9, 0.95, 0.4, 0.3, 0.35, 0.45, 0.55
            ]
        );
        // A header without a pattern need only be there.
        assert!(widget.signals[0].pattern.is_match(""));
        assert_eq!(named(&rules, "Engine").category, Category::Backend);
        assert!(named(&rules, "Engine").signals.is_empty());
    }

    #[test]
    fn patterns_ignore_case_except_in_code() {
        let rules = load(
            r#"
            [[tech]]
            name = "Widget"
            category = "frontend"

            [[tech.signals]]
            where = "html"
            pattern = 'Widget'
            weight = 0.5

            [[tech.signals]]
            where = "code"
            pattern = 'Widget'
            weight = 0.5
            "#,
        )
        .unwrap();

        let [html, code] = &named(&rules, "Widget").signals[..] else {
            panic!("two signals were written");
        };
        assert!(html.pattern.is_match("a WIDGET") && html.pattern.is_match("a widget"));
        assert!(code.pattern.is_match("a Widget") && !code.pattern.is_match("a widget"));
    }

    #[test]
    fn a_file_that_is_not_toml_is_refused_with_the_place() {
        let problem = problem("[[tech]]\nname = \"Widget\ncategory = \"frontend\"\n");
        assert!(
            problem.starts_with("test.toml: TOML parse error at line 2"),
            "{problem}"
        );
    }

    #[test]
    fn what_a_rule_does_not_know_is_refused() {
        for (text, expected) in [
            (
                "[[techs]]\nname = \"W\"\ncategory = \"cdn\"\n",
                "unknown field `techs`",
            ),
            (
                "[[tech]]\nname = \"W\"\ncategory = \"cdn\"\nimply = [\"X\"]\n",
                "unknown field `imply`",
            ),
            (
                "[[tech]]\nname = \"W\"\ncategory = \"database\"\n",
                "unknown variant `database`",
            ),
            ("[[tech]]\nname = \"W\"\n", "missing field `category`"),
            (
                "[[tech]]\nname = \"W\"\ncategory = \"cdn\"\nsignals = [{ where = \"body\", pattern = 'x', weight = 0.5 }]\n",
                "unknown variant `body`",
            ),
            (
                "[[tech]]\nname = \"W\"\ncategory = \"cdn\"\nsignals = [{ where = \"html\", pattern = 'x' }]\n",
                "missing field `weight`",
            ),
            (
                "[[tech]]\nname = \"W\"\ncategory = \"cdn\"\nsignals = [{ where = \"html\", regex = 'x', weight = 0.5 }]\n",
                "unknown field `regex`",
            ),
        ] {
            let problem = problem(text);
            assert!(
                problem.contains(expected),
                "{expected:?} is not in:\n{problem}"
            );
            assert!(problem.starts_with("test.toml: "), "{problem}");
        }
    }

    /// The problem with a technology whose one signal is `signal`.
    fn signal_problem(signal: &str) -> String {
        problem(&format!(
            "[[tech]]\nname = \"Widget\"\ncategory = \"frontend\"\nsignals = [{signal}]\n"
        ))
    }

    #[test]
    fn a_signal_that_cannot_work_is_refused() {
        for (signal, expected) in [
            (
                "{ where = 'header', pattern = 'x', weight = 0.5 }",
                "a header signal needs the header's `name`",
            ),
            (
                "{ where = 'meta', name = ' ', weight = 0.5 }",
                "a meta signal needs the tag's `name`",
            ),
            (
                "{ where = 'html', name = 'x', pattern = 'x', weight = 0.5 }",
                "only header and meta signals take a `name`",
            ),
            (
                "{ where = 'html', weight = 0.5 }",
                "it needs a `pattern`: without one it would match every page",
            ),
            (
                "{ where = 'cookie', pattern = '', weight = 0.5 }",
                "it needs a `pattern`: without one it would match every page",
            ),
            (
                "{ where = 'html', pattern = 'x', weight = 1 }",
                "`weight` must be above 0 and below 1, and is 1",
            ),
            (
                "{ where = 'html', pattern = 'x', weight = 0.0 }",
                "`weight` must be above 0 and below 1, and is 0",
            ),
            (
                "{ where = 'html', pattern = 'x', weight = -0.5 }",
                "`weight` must be above 0 and below 1, and is -0.5",
            ),
            (
                "{ where = 'html', pattern = 'x', weight = nan }",
                "`weight` must be above 0 and below 1, and is NaN",
            ),
            (
                "{ where = 'html', pattern = 'widget(', weight = 0.5 }",
                "`pattern` is not a regular expression",
            ),
            (
                "{ where = 'html', pattern = 'widget/(?<ver>\\d+)', weight = 0.5 }",
                "the only group `pattern` may name is (?<version>…)",
            ),
            (
                "{ where = 'html', pattern = '(?<version>\\d+)|v(?<version>\\d+)', weight = 0.5 }",
                "`pattern` is not a regular expression",
            ),
            (
                "{ where = 'html', pattern = 'widget(\\.min)?\\.js', weight = 0.5 }",
                "the only group of `pattern` that may capture is (?<version>…); write the others as (?:…)",
            ),
        ] {
            let problem = signal_problem(signal);
            let start = "test.toml: technology \"Widget\": signal 1: ";
            assert!(problem.starts_with(start), "{problem}");
            assert!(
                problem.contains(expected),
                "{expected:?} is not in:\n{problem}"
            );
        }
    }

    #[test]
    fn the_signal_at_fault_is_counted_from_one() {
        let problem = signal_problem(
            "{ where = 'html', pattern = 'a', weight = 0.5 }, { where = 'html', pattern = 'b', weight = 2 }",
        );
        assert!(
            problem.starts_with("test.toml: technology \"Widget\": signal 2: `weight`"),
            "{problem}"
        );
    }

    #[test]
    fn a_technology_needs_a_name_of_its_own() {
        assert_eq!(
            problem("[[tech]]\nname = \" \"\ncategory = \"cdn\"\n"),
            "test.toml: a technology has no name"
        );
        assert_eq!(
            problem(
                "[[tech]]\nname = \"W\"\ncategory = \"cdn\"\n[[tech]]\nname = \"W\"\ncategory = \"server\"\n"
            ),
            "test.toml: technology \"W\" is described twice"
        );
    }

    #[test]
    fn a_technology_can_only_refer_to_others_that_are_described() {
        let two = |extra: &str| {
            format!(
                "[[tech]]\nname = \"A\"\ncategory = \"cdn\"\n{extra}\n[[tech]]\nname = \"B\"\ncategory = \"cdn\"\n"
            )
        };
        assert!(load(&two("implies = [\"B\"]\nexcludes = [\"B\"]")).is_ok());
        assert_eq!(
            problem(&two("implies = [\"C\"]")),
            "test.toml: technology \"A\": it implies \"C\", which no rule describes"
        );
        assert_eq!(
            problem(&two("excludes = [\"b\"]")),
            "test.toml: technology \"A\": it excludes \"b\", which no rule describes"
        );
        assert_eq!(
            problem(&two("implies = [\"A\"]")),
            "test.toml: technology \"A\": it implies itself"
        );
        assert_eq!(
            problem(&two("excludes = [\"A\"]")),
            "test.toml: technology \"A\": it excludes itself"
        );
    }

    /// Technologies named by number, each implying those that `implied`
    /// gives for it.
    fn implying(count: usize, implied: impl Fn(usize) -> Vec<usize>) -> String {
        (0..count)
            .map(|at| {
                let implied: Vec<String> = implied(at)
                    .iter()
                    .map(|other| format!("\"T{other}\""))
                    .collect();
                format!(
                    "[[tech]]\nname = \"T{at}\"\ncategory = \"cdn\"\nimplies = [{}]\n",
                    implied.join(", ")
                )
            })
            .collect()
    }

    #[test]
    fn a_long_chain_of_implications_is_followed_to_its_end() {
        // Longer than there is stack to follow it by calls inside calls.
        let count = 100_000;
        let chain = |last: Vec<usize>| {
            implying(count, |at| match at + 1 < count {
                true => vec![at + 1],
                false => last.clone(),
            })
        };
        assert!(load(&chain(vec![])).is_ok());

        let problem = problem(&chain(vec![count - 3]));
        assert_eq!(
            problem,
            format!(
                "technologies imply each other in a circle: T{} → T{} → T{} → T{}",
                count - 3,
                count - 2,
                count - 1,
                count - 3
            )
        );
    }

    #[test]
    fn technologies_that_are_implied_in_many_ways_are_gone_into_once() {
        // Sixty pairs, each of a pair implying both of the next: more ways
        // from the first to the last than could be walked one by one.
        let layers = 60;
        let layered = |last: Vec<usize>| {
            implying(2 * layers, |at| match at / 2 + 1 < layers {
                true => vec![2 * (at / 2 + 1), 2 * (at / 2 + 1) + 1],
                false => last.clone(),
            })
        };
        let started = std::time::Instant::now();
        assert!(load(&layered(vec![])).is_ok());
        assert!(
            problem(&layered(vec![0]))
                .starts_with("technologies imply each other in a circle: T0 → T2 → ")
        );
        assert!(started.elapsed().as_secs() < 5);
    }

    fn matching(patterns: &[String]) -> String {
        let signals: Vec<String> = patterns
            .iter()
            .map(|pattern| format!("{{ where = \"html\", pattern = '{pattern}', weight = 0.5 }}"))
            .collect();
        format!(
            "[[tech]]\nname = \"A\"\ncategory = \"cdn\"\nsignals = [\n{}\n]\n",
            signals.join(",\n")
        )
    }

    #[test]
    fn a_pattern_may_take_only_so_much_memory() {
        // Six megabytes, from seven characters.
        assert_eq!(
            problem(&matching(&[r"\w{190}".to_string()])),
            "test.toml: technology \"A\": signal 1: `pattern` takes too much memory: it is a \
             class of characters repeated many times, as in \\w{200}, that makes one large"
        );
        // What the built-in rules need is there for a file's as well.
        assert!(
            load(&matching(&[
                r#"[^"`]{0,40}\bversion\b\s*\d+\.\d+"#.to_string()
            ]))
            .is_ok()
        );
        assert!(load(&matching(&[r"\w{20}".to_string()])).is_ok());
    }

    #[test]
    fn the_patterns_of_a_file_may_take_only_so_much_memory_together() {
        // Each of these is allowed, at the better part of a megabyte, and
        // a few hundred of them make a file of 15 KB.
        let large: Vec<String> = (0..9).map(|at| format!(r"\w{{20}}{at}")).collect();
        let within = |patterns: &[String], room: usize| {
            Rules::load_within([("test.toml", matching(patterns).as_str())], room)
                .map_err(|error| format!("{error:#}"))
        };

        // Room for eight of the largest is not room for nine.
        assert!(within(&large[..8], 8 * LARGEST).is_ok());
        assert_eq!(
            within(&large, 8 * LARGEST).unwrap_err(),
            "test.toml: technology \"A\": signal 9: the rules hold more patterns, or larger \
             ones, than there is room for: it is a class of characters repeated many times, as \
             in \\w{50}, that makes one large"
        );
        // Patterns of an ordinary size are counted as that, and may be many.
        let ordinary: Vec<String> = (0..64).map(|at| format!(r"\bwidget-{at}\s+v\d+")).collect();
        assert!(within(&ordinary, 8 * LARGEST).is_ok());
        assert!(within(&ordinary, 63 * ORDINARY).is_err());
        // What there is room for by default is far more than rules need,
        // and less than a machine has.
        assert_eq!(ROOM / LARGEST, 128);
    }

    #[test]
    fn the_built_in_rules_leave_room_for_a_file_of_ones_own() {
        // Everything is counted against the same room.
        let ordinary: Vec<String> = (0..400)
            .map(|at| format!(r"\bwidget-{at}\s+v\d+"))
            .collect();
        let rules = Rules::with([("own.toml", matching(&ordinary).as_str())]).unwrap();
        assert_eq!(named(&rules, "A").signals.len(), 400);
    }

    #[test]
    fn every_technology_comes_before_what_it_implies() {
        fn holds(rules: &Rules) {
            let order = rules.in_order();
            let mut sorted = order.to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..rules.techs().len()).collect::<Vec<_>>());
            let place = |tech: usize| order.iter().position(|at| *at == tech).unwrap();
            for (tech, written) in rules.techs().iter().enumerate() {
                for &implied in &written.implies {
                    assert!(
                        place(tech) < place(implied),
                        "{} is after {}, which it implies",
                        written.name,
                        rules.techs()[implied].name
                    );
                }
            }
        }
        holds(&Rules::built_in());
        // Written from last to first, and implied in more ways than one.
        holds(&load(&implying(40, |at| (0..at).rev().take(3).collect())).unwrap());
    }

    #[test]
    fn implications_may_not_run_in_a_circle() {
        let chain = |last: &str| {
            format!(
                "[[tech]]\nname = \"A\"\ncategory = \"cdn\"\nimplies = [\"B\"]\n\
                 [[tech]]\nname = \"B\"\ncategory = \"cdn\"\nimplies = [\"C\"]\n\
                 [[tech]]\nname = \"C\"\ncategory = \"cdn\"\n{last}\n"
            )
        };
        assert!(load(&chain("")).is_ok());
        assert_eq!(
            problem(&chain("implies = [\"A\"]")),
            "technologies imply each other in a circle: A → B → C → A"
        );
        // Two technologies may each account for the other's evidence.
        assert!(
            load(&chain("excludes = [\"A\"]").replace("implies = [\"B\"]", "excludes = [\"C\"]"))
                .is_ok()
        );
    }

    #[test]
    fn rules_of_ones_own_join_the_built_in_ones() {
        let own = r#"
            [[tech]]
            name = "Widget"
            category = "frontend"
            implies = ["React"]
            signals = [{ where = "header", name = "x-widget", weight = 0.9 }]
        "#;
        let rules = Rules::with([("own.toml", own)]).unwrap();
        let built_in = Rules::built_in();

        assert_eq!(rules.techs().len(), built_in.techs().len() + 1);
        assert_eq!(rules.techs().last().unwrap().name, "Widget");
        let react = names(&rules)
            .iter()
            .position(|name| *name == "React")
            .unwrap();
        assert_eq!(named(&rules, "Widget").implies, [react]);
    }

    #[test]
    fn a_rule_of_ones_own_takes_the_place_of_the_built_in_one() {
        let own = r#"
            [[tech]]
            name = "nginx"
            category = "server"
            signals = [{ where = "header", name = "server", pattern = '^nginx', weight = 0.6 }]
        "#;
        let rules = Rules::with([("own.toml", own)]).unwrap();
        let built_in = Rules::built_in();

        assert_eq!(names(&rules), names(&built_in));
        let nginx = named(&rules, "nginx");
        assert_eq!(nginx.signals.len(), 1);
        assert_eq!(nginx.signals[0].weight, 0.6);
        // What refers to it still does.
        let place = names(&rules)
            .iter()
            .position(|name| *name == "nginx")
            .unwrap();
        assert_eq!(named(&rules, "OpenResty").implies, [place]);
    }

    #[test]
    fn a_later_file_takes_precedence_and_problems_name_their_file() {
        let first = "[[tech]]\nname = \"W\"\ncategory = \"cdn\"\n";
        let second = "[[tech]]\nname = \"W\"\ncategory = \"server\"\n";
        let rules = Rules::load([("first.toml", first), ("second.toml", second)]).unwrap();
        assert_eq!(rules.techs().len(), 1);
        assert_eq!(rules.techs()[0].category, Category::Server);

        let broken = "[[tech]]\nname = \"V\"\ncategory = \"cdn\"\nimplies = [\"Nothing\"]\n";
        let error = Rules::load([("first.toml", first), ("broken.toml", broken)]).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "broken.toml: technology \"V\": it implies \"Nothing\", which no rule describes"
        );
    }

    #[test]
    fn a_file_with_no_technologies_adds_none() {
        let rules = Rules::with([("empty.toml", "# nothing yet\n")]).unwrap();
        assert_eq!(rules.techs().len(), Rules::built_in().techs().len());
    }
}
