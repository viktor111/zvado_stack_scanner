//! Scans websites and reports the technology stack they appear to run on.

mod apis;
mod browser;
mod cert;
mod clearance;
mod detect;
mod dns;
mod fetch;
mod guard;
mod output;
mod page;
mod probe;
mod rules;
mod scan;
mod score;
mod snapshot;
mod store;
mod target;
#[cfg(test)]
mod testing;
mod text;

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use reqwest::Url;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::browser::Browser;
use crate::fetch::Fetcher;
use crate::output::Style;
use crate::rules::Rules;
use crate::scan::{Report, Scanner};
use crate::score::{Known, Scorecard};
use crate::store::Store;
use crate::target::Target;

/// Card width when the terminal's cannot be determined.
const DEFAULT_WIDTH: usize = 80;

/// Longest piece of a rejected target quoted in an error message.
const MAX_QUOTED_TARGET: usize = 80;

/// How often whoever is at the terminal is asked for the clearance of one
/// site, when the site does not take what they give.
const MAX_CLEARANCES: usize = 3;

/// Longest time that may be allowed for a target, in seconds: a day. No
/// scan is meant to take that long, and a number without bound could not be
/// counted on from now.
const MAX_TIMEOUT: u64 = 24 * 60 * 60;

/// Scan websites and report the stack each appears to run on: frontend and
/// backend frameworks, CMS, build tool, web server, hosting and CDN, each
/// with a confidence score.
///
/// Only what a browser would load is requested: the page, and the scripts
/// it names. --follow-apis adds the front page of each API host that the
/// site's code calls, and --deep a few pages that are not there. The DNS
/// is asked what it says of the host, unless --no-dns leaves it out.
/// Everything is inferred from what the servers send back, so a result is
/// an informed guess, and a site can hide or fake what it runs on.
///
/// Exits with 0 when every target was scanned, 1 when any could not be, and
/// 2 on a usage error. With --score, also with 1 when the results fall short
/// of what the file says.
#[derive(Parser)]
#[command(name = "zss", version)]
struct Cli {
    /// Pages to scan: HOST, HOST:PORT, either with a path, or an http(s) URL
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Read more targets from a file, one per line ('-' for stdin; '#' starts a comment)
    #[arg(short, long, value_name = "PATH")]
    file: Option<PathBuf>,

    /// Seconds allowed per attempt for a target: its redirects, its page,
    /// the page's scripts, and whatever else is asked of it
    #[arg(short, long, default_value_t = 10, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=MAX_TIMEOUT))]
    timeout: u64,

    /// Extra attempts for a target that cannot be reached
    #[arg(short, long, default_value_t = 1, value_name = "N")]
    retries: u32,

    /// Number of targets scanned at the same time
    #[arg(short = 'j', long, default_value_t = 16, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    concurrency: u64,

    /// Leave out technologies less likely than this many percent
    #[arg(short, long, default_value_t = 50, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    min_confidence: u8,

    /// List the evidence behind each technology
    #[arg(short, long)]
    explain: bool,

    /// Scan sites whose certificate cannot be verified as well
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Read the page only, without fetching the scripts it loads
    #[arg(long)]
    no_scripts: bool,

    /// Let a site on the public internet lead the scan to private addresses,
    /// by a redirect, by the scripts it loads or by the hosts it names
    #[arg(long)]
    allow_private: bool,

    /// Also visit the API hosts that the site's code calls, to see what the
    /// backend runs on. Only hosts on the site's own domain are followed
    #[arg(long, conflicts_with = "replay")]
    follow_apis: bool,

    /// Most API hosts followed from one site
    #[arg(long, default_value_t = 3, value_name = "N", requires = "follow_apis", value_parser = clap::value_parser!(u64).range(1..))]
    follow_limit: u64,

    /// Also ask the site for pages that are not there, next to its page and
    /// under the paths its API answers at, to see how the server refuses.
    /// A framework shows in its error page when it shows nowhere else
    #[arg(long, conflicts_with = "replay")]
    deep: bool,

    /// When Cloudflare answers with a challenge that only a browser gets
    /// past, pause and ask at the terminal for the clearance that a browser
    /// got by getting past it, and scan the site with that
    #[arg(long, conflicts_with = "replay")]
    clearance: bool,

    /// When Cloudflare answers with a challenge that only a browser gets
    /// past, have the browser at this address open the page, wait for the
    /// challenge to be got past there, and read the page from the browser.
    /// The address is that of a browser's remote debugging port, as in
    /// 127.0.0.1:9222. With --clearance, that is tried first
    #[arg(long, value_name = "ADDRESS", conflicts_with = "replay")]
    browser: Option<String>,

    /// Leave the DNS out of it. Otherwise it is asked what the host is an
    /// alias for, whose name servers answer for its domain and what its
    /// address is called, which often tells where a site is kept
    #[arg(long, conflicts_with = "replay")]
    no_dns: bool,

    /// What to send as the User-Agent header
    #[arg(short = 'A', long, value_name = "STRING", default_value = concat!("zss/", env!("CARGO_PKG_VERSION")))]
    user_agent: String,

    /// Read more rules from a TOML file. A technology in it takes the place
    /// of a built-in one of the same name. May be given more than once
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,

    /// Keep what each site sent in a file in this directory, for --replay
    #[arg(long, value_name = "DIR")]
    save_snapshots: Option<PathBuf>,

    /// Judge saved snapshots again in place of scanning: snapshot files, or
    /// directories of them. Nothing is requested
    #[arg(long, value_name = "PATH", num_args = 1.., conflicts_with_all = ["targets", "file", "save_snapshots"])]
    replay: Vec<PathBuf>,

    /// Score the results against a file of what sites are known to run on,
    /// and print the scorecard in place of the reports. Without targets,
    /// the sites that the file names are scanned
    #[arg(long, value_name = "PATH")]
    score: Option<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Card)]
    output: Format,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    /// Each site's stack drawn as a card
    Card,
    /// One row per technology
    Table,
    /// Machine-readable array of reports
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start: {error}");
            return ExitCode::from(2);
        }
    };
    let outcome = runtime.block_on(run(cli));
    // A DNS lookup abandoned at its timeout keeps a thread busy until the
    // system resolver gives up. The results are out; do not wait for it.
    runtime.shutdown_background();

    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            // What went wrong may quote a file that someone else wrote.
            eprintln!("{}", text::clean_lines(&format!("error: {error:#}")));
            ExitCode::from(2)
        }
    }
}

/// Scans everything `cli` asks for and prints the result. Returns whether
/// every target was scanned and, when the results were scored, whether they
/// are what the sites are known to run on.
async fn run(cli: Cli) -> Result<bool> {
    let rules = load_rules(&cli.rules)?;
    let known = match &cli.score {
        Some(file) => Some(load_known(file, &rules)?),
        None => None,
    };
    if cli.clearance && !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        bail!("--clearance asks at the terminal, and there is none to ask at");
    }
    let mut unsaved = Vec::new();
    let reports = if cli.replay.is_empty() {
        let scanner = scanner(&cli, rules.clone())?;
        let reports = scan(&cli, known.as_ref(), scanner.clone()).await?;
        unsaved = scanner.unsaved();
        reports
    } else {
        replay(&cli.replay, &rules, cli.min_confidence)?
    };

    let style = Style {
        color: io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        explain: cli.explain,
        replayed: !cli.replay.is_empty(),
    };
    let mut holds = true;
    let rendered = match (&known, cli.output) {
        (Some(known), format) => {
            let card = Scorecard::of(known, &reports, &rules);
            // Results that are errors are shown with their reasons, also
            // when they are all there is.
            if card.scored == 0 && card.unscored.is_empty() && card.failed.is_empty() {
                bail!("none of the results is of a site that {} names", known.file);
            }
            holds = card.holds();
            match format {
                Format::Json => output::scorecard_json(&card),
                Format::Card | Format::Table => output::scorecard(&card, style),
            }
        }
        (None, Format::Card) => {
            let width = terminal_size::terminal_size()
                .map_or(DEFAULT_WIDTH, |(width, _)| usize::from(width.0));
            output::cards(&reports, width, style)
        }
        (None, Format::Table) => output::table(&reports, style),
        (None, Format::Json) => output::json(&reports),
    };
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(rendered.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => {}
        // The reader has gone away (e.g. `| head`), which is its business.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        Err(error) => return Err(error).context("cannot write the results"),
    }

    // The reports say which, and why. A scorecard takes their place, so
    // one is named here.
    match unsaved.as_slice() {
        [] => {}
        [(target, reason)] => bail!("the snapshot of {target} could not be saved: {reason}"),
        [(target, reason), ..] => bail!(
            "{} snapshots could not be saved, that of {target} among them: {reason}",
            unsaved.len()
        ),
    }
    Ok(holds && reports.iter().all(|report| report.error.is_none()))
}

/// What `file` says sites are known to run on, in the names `rules` give.
fn load_known(file: &Path, rules: &Rules) -> Result<Known> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    // Editors on Windows start UTF-8 files with a byte order mark.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Known::parse(&file.display().to_string(), text, rules)
}

/// The rules to go by: the built-in ones, with those of `files` on top.
fn load_rules(files: &[PathBuf]) -> Result<Arc<Rules>> {
    if files.is_empty() {
        return Ok(Rules::built_in());
    }
    let mut texts = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read rules file {}", file.display()))?;
        texts.push((file.display().to_string(), text));
    }
    let rules = Rules::with(
        texts
            .iter()
            .map(|(file, text)| (file.as_str(), text.as_str())),
    )?;
    Ok(Arc::new(rules))
}

/// What the snapshots that `paths` stand for say, going by `rules`. A path
/// that cannot be read is a usage error. A file found in a directory that
/// turns out not to be a snapshot becomes an error report instead, as does
/// a file that was named.
fn replay(paths: &[PathBuf], rules: &Rules, min_confidence: u8) -> Result<Vec<Report>> {
    // Each file, with whether it was named or found in a directory.
    let mut files = Vec::new();
    for path in paths {
        let found =
            store::files(path).with_context(|| format!("cannot read {}", path.display()))?;
        if found.is_empty() {
            bail!("no snapshots (.json files) in {}", path.display());
        }
        let named = found.first() == Some(path);
        files.extend(found.into_iter().map(|file| (file, named)));
    }
    files
        .iter()
        .map(|(file, named)| match store::load(file) {
            Ok((target, snapshot)) => Ok(Report::of(&target, snapshot, rules, min_confidence)),
            Err(store::Refused::Unread(error)) if *named => {
                Err(error).with_context(|| format!("cannot read {}", file.display()))
            }
            Err(refused) => Ok(Report::unreadable_snapshot(file, refused.to_string())),
        })
        .collect()
}

/// The scanner that `cli` describes.
fn scanner(cli: &Cli, rules: Arc<Rules>) -> Result<Arc<Scanner>> {
    let store = match &cli.save_snapshots {
        Some(dir) => Some(
            Store::open(dir)
                .with_context(|| format!("cannot save snapshots to {}", dir.display()))?,
        ),
        None => None,
    };
    let fetcher = Fetcher::new(fetch::Options {
        timeout: Duration::from_secs(cli.timeout),
        user_agent: cli.user_agent.clone(),
        insecure: cli.insecure,
        scripts: !cli.no_scripts,
        allow_private: cli.allow_private,
        follow_apis: cli
            .follow_apis
            .then(|| usize::try_from(cli.follow_limit).unwrap_or(usize::MAX)),
        deep: cli.deep,
        dns: !cli.no_dns,
    })
    .context("cannot set up the HTTP client (is --user-agent printable text?)")?;
    Ok(Arc::new(Scanner::new(
        fetcher,
        rules,
        store,
        scan::Options {
            retries: cli.retries,
            min_confidence: cli.min_confidence,
        },
    )))
}

/// Scans the targets `cli` names, returning a report for each entry in the
/// order given.
async fn scan(cli: &Cli, known: Option<&Known>, scanner: Arc<Scanner>) -> Result<Vec<Report>> {
    let browser = match &cli.browser {
        Some(address) => Some(Browser::at(address).map_err(anyhow::Error::msg)?),
        None => None,
    };
    let entries = collect_entries(cli, known)?;
    let concurrency = usize::try_from(cli.concurrency)
        .unwrap_or(usize::MAX)
        .min(Semaphore::MAX_PERMITS);

    // Entries that are not targets already have their report; the rest are
    // scanned, and each result takes its entry's place in the order given.
    let targets: Vec<Target> = entries
        .iter()
        .filter_map(|entry| entry.as_ref().ok().cloned())
        .collect();
    let mut scanned = scan_all(scanner.clone(), targets, concurrency)
        .await?
        .into_iter();
    let mut reports: Vec<(Option<Target>, Report)> = entries
        .into_iter()
        .map(|entry| match entry {
            Ok(target) => {
                let report = scanned.next().expect("one report per target");
                (Some(target), report)
            }
            Err(report) => (None, report),
        })
        .collect();

    // Whoever is asked is asked when the scans are over, about one site at
    // a time, so that no question comes in the middle of another.
    if cli.clearance || browser.is_some() {
        let mut output = io::stderr();
        for (target, report) in &mut reports {
            let Some(target) = target else {
                continue;
            };
            if cli.clearance {
                let mut input = io::stdin().lock();
                pass_challenge(&scanner, target, report, &mut input, &mut output)
                    .await
                    .context("cannot ask at the terminal")?;
            }
            // What the clearance did not get past is left to the browser.
            if let Some(browser) = &browser {
                read_from_browser(&scanner, browser, target, report, &mut output)
                    .await
                    .context("cannot write to the terminal")?;
            }
        }
    }
    Ok(reports.into_iter().map(|(_, report)| report).collect())
}

/// When what answered for `target` was a challenge that only a browser gets
/// past, has `browser` open the page, where whoever sits at it gets past
/// the challenge, and scans the target by what the browser then got.
/// `report` becomes the report of that scan. When the browser gets no page
/// that is no challenge, the report stays as it is.
async fn read_from_browser(
    scanner: &Scanner,
    browser: &Browser,
    target: &Target,
    report: &mut Report,
    output: &mut impl Write,
) -> io::Result<()> {
    if !report.challenged {
        return Ok(());
    }
    writeln!(
        output,
        "{}: Cloudflare answered with a challenge that only a browser gets past.",
        text::clean(&report.target)
    )?;
    writeln!(
        output,
        "  The browser at {} opens the page. Get past the challenge there if one shows: \
         zss goes on when the page has come, and waits {} for it.",
        browser.address(),
        browser::spell(browser.patience())
    )?;
    let seen = scanner.scan_seen(target, browser).await;
    match &seen.error {
        Some(error) => writeln!(
            output,
            "  {}, so the report stays as it was",
            text::clean(error)
        )?,
        None => {
            writeln!(output, "  the page was read from the browser")?;
            *report = seen;
        }
    }
    Ok(())
}

/// When what answered for `target` was a challenge that only a browser gets
/// past, asks whoever is at the terminal for the clearance that a browser
/// of theirs got by getting past it, and scans the target again with that.
/// `report` becomes the report of that scan.
///
/// A clearance that the site does not take can be given again, in case it
/// was the wrong one. A site that is left alone keeps the report it has.
async fn pass_challenge(
    scanner: &Scanner,
    target: &Target,
    report: &mut Report,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> io::Result<()> {
    for _ in 0..MAX_CLEARANCES {
        if !report.challenged {
            break;
        }
        // Where the page was challenged, which a redirect may have led to.
        let Some(challenged) = report
            .final_url
            .as_deref()
            .and_then(|url| Url::parse(url).ok())
        else {
            break;
        };
        let Some(clearance) = clearance::ask(&report.target, &challenged, input, output)? else {
            break;
        };
        writeln!(output, "  asking again with it")?;
        let cleared = scanner.scan_cleared(target, &clearance).await;
        if let Some(error) = &cleared.error {
            writeln!(
                output,
                "  the scan with it failed ({}), so the report stays as it was",
                text::clean(error)
            )?;
            break;
        }
        match cleared.challenged {
            true => writeln!(
                output,
                "  Cloudflare answered with a challenge again: a clearance holds only from \
                 the address and with the User-Agent of the browser that got it"
            )?,
            false => writeln!(output, "  the site let the scan through")?,
        }
        *report = cleared;
    }
    Ok(())
}

/// What to scan, in the order asked for. An unusable target given on the
/// command line is a usage error. One in a targets file becomes an error
/// report instead, so that a single bad line cannot cancel a whole run.
///
/// When nothing is asked for and the results are to be scored against
/// `known`, its sites are what is scanned.
fn collect_entries(cli: &Cli, known: Option<&Known>) -> Result<Vec<Result<Target, Report>>> {
    if let (true, None, Some(known)) = (cli.targets.is_empty(), &cli.file, known) {
        return Ok(known.targets().into_iter().map(Ok).collect());
    }
    let mut entries = Vec::new();
    for input in &cli.targets {
        let target = Target::parse(input).map_err(|reason| {
            let quoted = text::truncate(input, MAX_QUOTED_TARGET);
            anyhow::anyhow!("invalid target {quoted:?}: {reason}")
        })?;
        entries.push(Ok(target));
    }

    if let Some(path) = &cli.file {
        let content = if path == Path::new("-") {
            let mut content = String::new();
            io::stdin()
                .read_to_string(&mut content)
                .context("cannot read targets from stdin")?;
            content
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("cannot read targets file {}", path.display()))?
        };
        // Editors on Windows start UTF-8 files with a byte order mark.
        let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
        for line in content.lines() {
            // A fragment never reaches the server, so nothing is lost by
            // reading every '#' as the start of a comment.
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            entries
                .push(Target::parse(line).map_err(|reason| Report::invalid_target(line, &reason)));
        }
    }

    if entries.is_empty() {
        bail!("no targets given (pass HOST or URL arguments, --file or --replay; see --help)");
    }
    Ok(entries)
}

/// Scans `targets` with at most `concurrency` in flight, returning reports in
/// the order the targets were given.
async fn scan_all(
    scanner: Arc<Scanner>,
    targets: Vec<Target>,
    concurrency: usize,
) -> Result<Vec<Report>> {
    let permits = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    for (index, target) in targets.into_iter().enumerate() {
        let scanner = scanner.clone();
        let permits = permits.clone();
        tasks.spawn(async move {
            let _permit = permits
                .acquire_owned()
                .await
                .expect("semaphore is never closed");
            (index, scanner.scan(&target).await)
        });
    }

    let mut reports = Vec::with_capacity(tasks.len());
    while let Some(result) = tasks.join_next().await {
        reports.push(result.context("scan task failed")?);
    }
    reports.sort_by_key(|(index, _)| *index);
    Ok(reports.into_iter().map(|(_, report)| report).collect())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, ErrorKind> {
        Cli::try_parse_from([&["zss"], args].concat()).map_err(|error| error.kind())
    }

    #[test]
    fn command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn defaults_are_what_the_help_says() {
        let cli = parse(&["site.test"]).unwrap();
        assert_eq!(cli.targets, ["site.test"]);
        assert_eq!((cli.timeout, cli.retries, cli.concurrency), (10, 1, 16));
        assert_eq!(cli.min_confidence, 50);
        assert!(!cli.explain && !cli.insecure);
        // Scripts are read, and a public site is held to public addresses,
        // unless asked otherwise.
        assert!(!cli.no_scripts && !cli.allow_private);
        assert_eq!(cli.user_agent, concat!("zss/", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn api_hosts_are_followed_only_when_asked() {
        let cli = parse(&["site.test"]).unwrap();
        assert!(!cli.follow_apis);

        let cli = parse(&["site.test", "--follow-apis"]).unwrap();
        assert!(cli.follow_apis);
        assert_eq!(cli.follow_limit, 3);

        let cli = parse(&["site.test", "--follow-apis", "--follow-limit", "8"]).unwrap();
        assert_eq!(cli.follow_limit, 8);

        // A limit says nothing without what it limits, and none is no limit.
        assert!(parse(&["site.test", "--follow-limit", "8"]).is_err());
        assert!(parse(&["site.test", "--follow-apis", "--follow-limit", "0"]).is_err());
        // A replay requests nothing: it shows what was followed when the
        // snapshot was taken.
        assert!(parse(&["--replay", "kept", "--follow-apis"]).is_err());
    }

    #[test]
    fn missing_pages_are_asked_for_only_when_asked() {
        assert!(!parse(&["site.test"]).unwrap().deep);
        assert!(parse(&["site.test", "--deep"]).unwrap().deep);

        let cli = parse(&["site.test", "--deep", "--follow-apis", "--no-scripts"]).unwrap();
        assert!(cli.deep && cli.follow_apis && cli.no_scripts);
        // A replay requests nothing.
        assert!(parse(&["--replay", "kept", "--deep"]).is_err());
    }

    #[test]
    fn the_dns_is_asked_unless_told_not_to() {
        assert!(!parse(&["site.test"]).unwrap().no_dns);
        assert!(parse(&["site.test", "--no-dns"]).unwrap().no_dns);
        // A replay asks nothing of anyone.
        assert!(parse(&["--replay", "kept", "--no-dns"]).is_err());
    }

    #[test]
    fn scripts_and_the_guard_can_be_turned_off() {
        let cli = parse(&["site.test", "--no-scripts", "--allow-private"]).unwrap();
        assert!(cli.no_scripts && cli.allow_private);
    }

    #[test]
    fn asking_for_a_clearance_goes_with_a_scan_only() {
        assert!(!parse(&["site.test"]).unwrap().clearance);
        assert!(parse(&["site.test", "--clearance"]).unwrap().clearance);
        // A replay makes no request that a clearance could go with.
        assert!(parse(&["--replay", "kept", "--clearance"]).is_err());
    }

    /// A site behind a challenge that lets in whoever shows the cookie
    /// `cf_clearance=good` as `Browser/1.0`, and how often it was asked.
    async fn challenged_site() -> (Target, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let port = testing::serve(move |request| {
            count.fetch_add(1, Ordering::SeqCst);
            let sent = |name: &str| {
                request.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case(name).then(|| value.trim())
                })
            };
            match (sent("cookie"), sent("user-agent")) {
                (Some("cf_clearance=good"), Some("Browser/1.0")) => {
                    testing::response("200 OK", &[("Server", "nginx")], "<p>the site</p>")
                }
                _ => testing::response(
                    "403 Forbidden",
                    &[("Server", "cloudflare"), ("cf-mitigated", "challenge")],
                    "<title>Just a moment...</title>",
                ),
            }
        })
        .await;
        (testing::target(port, "/"), asked)
    }

    fn a_scanner() -> Scanner {
        let fetcher = Fetcher::new(fetch::Options {
            timeout: Duration::from_secs(5),
            user_agent: "zss-test".into(),
            insecure: false,
            scripts: true,
            allow_private: false,
            follow_apis: None,
            deep: false,
            dns: false,
        })
        .unwrap();
        Scanner::new(
            fetcher,
            Rules::built_in(),
            None,
            scan::Options {
                retries: 0,
                min_confidence: 50,
            },
        )
    }

    fn found(report: &Report) -> Vec<&str> {
        report
            .technologies
            .iter()
            .map(|t| t.name.as_str())
            .collect()
    }

    /// Scans a challenged site, and then lets whoever types `typed` get it
    /// past the challenge. The report, what was shown at the terminal, and
    /// how many requests the site got after the first scan.
    async fn paused(typed: &str) -> (Report, String, usize) {
        use std::sync::atomic::Ordering;
        let (target, asked) = challenged_site().await;
        let scanner = a_scanner();
        let mut report = scanner.scan(&target).await;
        assert!(report.challenged);
        assert_eq!(found(&report), ["Cloudflare"]);
        let before = asked.load(Ordering::SeqCst);

        let mut shown = Vec::new();
        pass_challenge(
            &scanner,
            &target,
            &mut report,
            &mut typed.as_bytes(),
            &mut shown,
        )
        .await
        .unwrap();
        let requests = asked.load(Ordering::SeqCst) - before;
        (report, String::from_utf8(shown).unwrap(), requests)
    }

    #[tokio::test]
    async fn a_site_behind_a_challenge_is_scanned_once_someone_got_past_it() {
        let (report, shown, requests) = paused("cf_clearance=good\nBrowser/1.0\n").await;

        assert!(!report.challenged);
        assert_eq!(report.status, Some(200));
        assert_eq!(found(&report), ["nginx"]);
        assert_eq!(
            report.notes,
            [
                "the site let the scan through on the clearance that a browser got by getting \
                 past Cloudflare's challenge"
            ]
        );
        assert_eq!(requests, 1);
        assert!(
            shown.ends_with("  asking again with it\n  the site let the scan through\n"),
            "{shown}"
        );
        // Nothing that was typed is shown again.
        assert!(!shown.contains("good"), "{shown}");
    }

    #[tokio::test]
    async fn a_site_that_is_left_alone_keeps_the_report_it_has() {
        for typed in ["\n", ""] {
            let (report, shown, requests) = paused(typed).await;
            assert!(report.challenged);
            assert_eq!(found(&report), ["Cloudflare"]);
            assert_eq!(requests, 0, "{typed:?}");
            assert!(!shown.contains("asking again"), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_clearance_that_is_not_taken_can_be_given_again() {
        // The wrong browser first, then the right one.
        let (report, shown, requests) = paused("good\nOther/2.0\ngood\nBrowser/1.0\n").await;
        assert!(!report.challenged);
        assert_eq!(found(&report), ["nginx"]);
        assert_eq!(requests, 2);
        assert!(
            shown.contains("  Cloudflare answered with a challenge again"),
            "{shown}"
        );

        // And not without end: the report then says what became of it.
        let (report, shown, requests) = paused(&"stale\nBrowser/1.0\n".repeat(5)).await;
        assert!(report.challenged);
        assert_eq!(requests, MAX_CLEARANCES);
        assert_eq!(
            shown.matches("asking again with it").count(),
            MAX_CLEARANCES
        );
        assert!(
            report.notes[0].starts_with("Cloudflare answered 403 Forbidden with a challenge again"),
            "{:?}",
            report.notes
        );
    }

    /// A browser that has got `target`'s page, which says that it runs on
    /// nginx and PHP, after `wait`. Until then it shows a challenge.
    async fn a_browser_past_the_challenge(
        target: &Target,
        wait: Duration,
    ) -> (Browser, Arc<std::sync::Mutex<browser::tests::Asked>>) {
        use browser::tests::{
            NOW, Play, answered, asked_for, browser_playing, finished, held, loaded,
        };
        use serde_json::json;
        let page = target.url.as_str();
        browser_playing(Play {
            then: vec![
                (NOW, asked_for("FIRST", "Document", "MAIN", page)),
                (
                    NOW,
                    answered(
                        "FIRST",
                        "Document",
                        "MAIN",
                        page,
                        403,
                        json!({ "cf-mitigated": "challenge" }),
                    ),
                ),
                (NOW, loaded()),
                (wait, asked_for("PAGE", "Document", "MAIN", page)),
                (
                    NOW,
                    answered(
                        "PAGE",
                        "Document",
                        "MAIN",
                        page,
                        200,
                        json!({ "Server": "nginx", "X-Powered-By": "PHP/8.2.1" }),
                    ),
                ),
                (NOW, finished("PAGE")),
                (NOW, loaded()),
            ],
            held: held(&[("PAGE", "<p>the site</p>")]),
            ..Play::default()
        })
        .await
    }

    #[tokio::test]
    async fn a_site_behind_a_challenge_is_read_from_a_browser() {
        let (target, _) = challenged_site().await;
        let scanner = a_scanner();
        let mut report = scanner.scan(&target).await;
        assert!(report.challenged);
        let (browser, _) = a_browser_past_the_challenge(&target, Duration::from_millis(200)).await;
        let mut shown = Vec::new();

        read_from_browser(&scanner, &browser, &target, &mut report, &mut shown)
            .await
            .unwrap();

        assert!(!report.challenged);
        assert_eq!(report.status, Some(200));
        assert_eq!(found(&report), ["PHP", "nginx"]);
        assert_eq!(
            report.notes,
            [
                "the page and its scripts were read from a browser (--browser), and what else \
                 is here zss asked for itself"
            ]
        );
        let shown = String::from_utf8(shown).unwrap();
        assert!(
            shown.contains(&format!(
                "The browser at {} opens the page.",
                browser.address()
            )),
            "{shown}"
        );
        assert!(shown.contains("waits 5 minutes for it"), "{shown}");
        assert!(
            shown.ends_with("  the page was read from the browser\n"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn a_browser_in_which_nobody_gets_past_leaves_the_report_as_it_is() {
        let (target, _) = challenged_site().await;
        let scanner = a_scanner();
        let mut report = scanner.scan(&target).await;
        // The page would come after a minute. Nobody is waited for that long.
        let (browser, _) = a_browser_past_the_challenge(&target, Duration::from_secs(60)).await;
        let browser = browser.waiting(Duration::from_millis(200));
        let mut shown = Vec::new();

        read_from_browser(&scanner, &browser, &target, &mut report, &mut shown)
            .await
            .unwrap();

        assert!(report.challenged);
        assert_eq!(found(&report), ["Cloudflare"]);
        let shown = String::from_utf8(shown).unwrap();
        assert!(
            shown.ends_with(
                "  the challenge was not got past in the browser within 200 ms, so the report \
                 stays as it was\n"
            ),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn a_browser_is_left_alone_for_a_site_that_was_not_challenged() {
        let port = testing::serve(|_| testing::response("200 OK", &[], "<p>hello</p>")).await;
        let target = testing::target(port, "/");
        let scanner = a_scanner();
        let mut report = scanner.scan(&target).await;
        let (browser, asked) = a_browser_past_the_challenge(&target, Duration::ZERO).await;
        let mut shown = Vec::new();

        read_from_browser(&scanner, &browser, &target, &mut report, &mut shown)
            .await
            .unwrap();

        assert!(shown.is_empty());
        assert!(asked.lock().unwrap().paths.is_empty());
    }

    #[test]
    fn a_browser_is_named_by_where_it_answers() {
        let cli = parse(&["site.test", "--browser", "127.0.0.1:9222"]).unwrap();
        assert_eq!(cli.browser.as_deref(), Some("127.0.0.1:9222"));
        assert!(parse(&["site.test"]).unwrap().browser.is_none());
        assert!(parse(&["site.test", "--browser"]).is_err());
        // A replay asks for no page that a browser could open.
        assert!(parse(&["--replay", "kept", "--browser", "127.0.0.1:9222"]).is_err());
    }

    #[tokio::test]
    async fn a_site_that_was_not_challenged_is_not_asked_about() {
        let port = testing::serve(|_| testing::response("403 Forbidden", &[], "no")).await;
        let target = testing::target(port, "/");
        let scanner = a_scanner();
        let mut report = scanner.scan(&target).await;
        let mut shown = Vec::new();

        pass_challenge(
            &scanner,
            &target,
            &mut report,
            &mut "good\nBrowser/1.0\n".as_bytes(),
            &mut shown,
        )
        .await
        .unwrap();

        assert!(shown.is_empty());
        assert_eq!(report.status, Some(403));
    }

    #[test]
    fn options_that_make_no_sense_are_refused() {
        for args in [
            ["site.test", "--min-confidence", "101"],
            ["site.test", "--timeout", "0"],
            // More seconds than can be counted on from now.
            ["site.test", "--timeout", "18446744073709551615"],
            ["site.test", "--timeout", "86401"],
            ["site.test", "--concurrency", "0"],
        ] {
            assert_eq!(
                parse(&args).err(),
                Some(ErrorKind::ValueValidation),
                "{args:?}"
            );
        }
        assert_eq!(
            parse(&["site.test", "--output", "xml"]).err(),
            Some(ErrorKind::InvalidValue)
        );
        assert_eq!(
            parse(&["site.test", "--timeout", "86400"]).unwrap().timeout,
            86400
        );
    }

    #[test]
    fn an_unusable_target_on_the_command_line_is_a_usage_error() {
        let cli = parse(&["site.test", "ftp://files.test"]).unwrap();
        let error = collect_entries(&cli, None).err().unwrap().to_string();
        assert!(
            error.starts_with("invalid target \"ftp://files.test\""),
            "{error}"
        );

        let error = collect_entries(&parse(&[]).unwrap(), None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.starts_with("no targets given"), "{error}");
    }

    #[test]
    fn results_are_scored_only_when_asked() {
        assert_eq!(parse(&["site.test"]).unwrap().score, None);

        let cli = parse(&["--score", "known.toml"]).unwrap();
        assert_eq!(cli.score.as_deref(), Some(Path::new("known.toml")));
        // What is scored may be a scan with any options, or a replay.
        assert!(
            parse(&[
                "site.test",
                "--score",
                "known.toml",
                "--deep",
                "--follow-apis"
            ])
            .is_ok()
        );
        assert!(parse(&["--replay", "kept", "--score", "known.toml", "-o", "json"]).is_ok());
        assert!(parse(&["--score"]).is_err());
    }

    #[test]
    fn the_sites_to_score_are_scanned_when_nothing_else_is_asked_for() {
        let known = Known::parse(
            "known.toml",
            "[[site]]\ntarget = \"https://site.test/\"\nruns = [\"React\"]\n\n\
             [[site]]\ntarget = \"shop.test:8443/app\"\nnot = [\"WordPress\"]\n",
            &Rules::built_in(),
        )
        .unwrap();
        let scanned = |args: &[&str]| -> Vec<String> {
            collect_entries(&parse(args).unwrap(), Some(&known))
                .unwrap()
                .into_iter()
                .map(|entry| entry.unwrap().to_string())
                .collect()
        };

        assert_eq!(
            scanned(&["--score", "known.toml"]),
            ["site.test", "shop.test:8443/app"]
        );
        // What is asked for is what is scanned, and only that.
        assert_eq!(
            scanned(&["other.test", "site.test", "--score", "known.toml"]),
            ["other.test", "site.test"]
        );
    }

    #[test]
    fn an_unusable_line_in_a_targets_file_becomes_an_error_report() {
        let path = std::env::temp_dir().join(format!("zss-targets-{}.txt", std::process::id()));
        std::fs::write(
            &path,
            "\u{feff}# production\nsite.test\n\n  app.test:8443/login  # the app\nftp://files.test\nsite.test/docs#install\n",
        )
        .unwrap();
        let cli = parse(&["first.test", "--file", path.to_str().unwrap()]).unwrap();

        let entries = collect_entries(&cli, None);
        std::fs::remove_file(&path).unwrap();

        let shown: Vec<String> = entries
            .unwrap()
            .into_iter()
            .map(|entry| match entry {
                Ok(target) => target.to_string(),
                Err(report) => format!("{}: {}", report.target, report.error.unwrap()),
            })
            .collect();
        assert_eq!(
            shown,
            [
                "first.test",
                "site.test",
                "app.test:8443/login",
                "ftp://files.test: invalid target: unsupported scheme \"ftp\" (only http and https can be scanned)",
                "site.test/docs",
            ]
        );
    }

    #[test]
    fn rules_and_snapshots_are_asked_for_by_path() {
        let cli = parse(&[
            "site.test",
            "--rules",
            "a.toml",
            "--rules",
            "b.toml",
            "--save-snapshots",
            "kept",
        ])
        .unwrap();
        assert_eq!(
            cli.rules,
            [PathBuf::from("a.toml"), PathBuf::from("b.toml")]
        );
        assert_eq!(cli.save_snapshots, Some(PathBuf::from("kept")));
        assert!(cli.replay.is_empty());

        // As a shell hands over `--replay kept/*.json`.
        let cli = parse(&[
            "--replay",
            "kept/a.json",
            "kept/b.json",
            "-m",
            "0",
            "--replay",
            "more",
        ])
        .unwrap();
        assert_eq!(
            cli.replay,
            [
                PathBuf::from("kept/a.json"),
                PathBuf::from("kept/b.json"),
                PathBuf::from("more")
            ]
        );
        assert_eq!(cli.min_confidence, 0);
        assert!(cli.targets.is_empty());
    }

    #[test]
    fn replaying_does_not_mix_with_scanning() {
        for args in [
            &["site.test", "--replay", "kept"][..],
            &["--replay", "kept", "--file", "sites.txt"],
            &["--replay", "kept", "--save-snapshots", "again"],
        ] {
            assert_eq!(
                parse(args).err(),
                Some(ErrorKind::ArgumentConflict),
                "{args:?}"
            );
        }
        // What follows --replay is a path, not a target.
        let cli = parse(&["--replay", "kept", "site.test"]).unwrap();
        assert!(cli.targets.is_empty());
        assert_eq!(cli.replay.len(), 2);
    }

    /// A snapshot of a visit to `site`, saved in `dir`.
    fn saved(dir: &Path, site: &str, headers: &[(&str, &str)]) -> PathBuf {
        let target = Target::parse(site).unwrap();
        Store::open(dir)
            .unwrap()
            .save(&target, &testing::snapshot(headers, "<p>hello</p>"))
            .unwrap()
    }

    fn technologies(report: &Report) -> Vec<&str> {
        report
            .technologies
            .iter()
            .map(|t| t.name.as_str())
            .collect()
    }

    #[test]
    fn a_directory_of_snapshots_is_replayed_in_the_order_of_its_files() {
        let scratch = testing::Scratch::new();
        saved(&scratch.0, "b.test", &[("server", "nginx/1.25.3")]);
        saved(&scratch.0, "a.test/shop", &[("x-powered-by", "Express")]);
        scratch.write("c.json", "{ not json");
        scratch.write("notes.txt", "not a snapshot, and not taken for one");

        let reports = replay(std::slice::from_ref(&scratch.0), &Rules::built_in(), 50).unwrap();

        let targets: Vec<&str> = reports.iter().map(|r| r.target.as_str()).collect();
        let broken = scratch.0.join("c.json").display().to_string();
        assert_eq!(targets, ["a.test/shop", "b.test", broken.as_str()]);
        assert_eq!(technologies(&reports[0]), ["Express", "Node.js"]);
        assert_eq!(technologies(&reports[1]), ["nginx"]);
        assert_eq!(
            reports[1].technologies[0].version.as_deref(),
            Some("1.25.3")
        );
        assert_eq!(reports[1].url.as_deref(), Some("https://b.test/"));
        let error = reports[2].error.as_deref().unwrap();
        assert!(error.starts_with("not a snapshot: "), "{error}");
    }

    #[test]
    fn snapshots_can_be_named_one_by_one_and_more_than_once() {
        let scratch = testing::Scratch::new();
        let a = saved(&scratch.0, "a.test", &[("server", "nginx")]);
        let b = saved(&scratch.0, "b.test", &[("server", "caddy")]);

        let reports = replay(&[b, a.clone(), a], &Rules::built_in(), 50).unwrap();

        let targets: Vec<&str> = reports.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(targets, ["b.test", "a.test", "a.test"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_named_file_that_cannot_be_read_is_a_usage_error() {
        // A file that is there and gives an error to whoever reads it.
        let unreadable = PathBuf::from("/proc/self/mem");
        let error = replay(std::slice::from_ref(&unreadable), &Rules::built_in(), 50)
            .expect_err("the file cannot be read");
        assert!(
            format!("{error:#}").starts_with("cannot read /proc/self/mem: "),
            "{error:#}"
        );

        // One that is read and is no snapshot is a result like any other.
        let scratch = testing::Scratch::new();
        let other = scratch.write("other.json", "{}");
        let reports = replay(&[other], &Rules::built_in(), 50).unwrap();
        assert!(
            reports[0]
                .error
                .as_deref()
                .unwrap()
                .starts_with("not a snapshot")
        );
    }

    #[test]
    fn replaying_keeps_to_the_confidence_asked_for() {
        let scratch = testing::Scratch::new();
        let file = saved(&scratch.0, "a.test", &[("set-cookie", "XSRF-TOKEN=abc")]);

        let sure = replay(std::slice::from_ref(&file), &Rules::built_in(), 90).unwrap();
        let all = replay(&[file], &Rules::built_in(), 0).unwrap();

        assert!(sure[0].technologies.is_empty());
        assert_eq!(sure[0].hidden, all[0].technologies.len());
        assert!(!all[0].technologies.is_empty());
    }

    #[test]
    fn nothing_to_replay_is_a_usage_error() {
        let scratch = testing::Scratch::new();
        scratch.write("notes.txt", "");

        let error = replay(std::slice::from_ref(&scratch.0), &Rules::built_in(), 50).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("no snapshots (.json files) in {}", scratch.0.display())
        );

        let missing = scratch.0.join("missing");
        let error = replay(std::slice::from_ref(&missing), &Rules::built_in(), 50).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("cannot read {}", missing.display())
        );
    }

    #[test]
    fn without_rules_of_ones_own_the_built_in_ones_are_used() {
        let rules = load_rules(&[]).unwrap();
        assert_eq!(rules.techs().len(), Rules::built_in().techs().len());
    }

    #[test]
    fn rules_of_ones_own_are_read_from_their_files() {
        let scratch = testing::Scratch::new();
        let own = scratch.write(
            "own.toml",
            "[[tech]]\nname = \"Widget\"\ncategory = \"frontend\"\nsignals = [{ where = \"header\", name = \"x-widget\", weight = 0.9 }]\n",
        );
        let more = scratch.write(
            "more.toml",
            "[[tech]]\nname = \"Gadget\"\ncategory = \"backend\"\nimplies = [\"Widget\"]\n",
        );

        let rules = load_rules(&[own, more]).unwrap();

        assert_eq!(rules.techs().len(), Rules::built_in().techs().len() + 2);
        let file = saved(&scratch.0, "a.test", &[("x-widget", "1")]);
        let reports = replay(&[file], &rules, 50).unwrap();
        assert_eq!(technologies(&reports[0]), ["Widget"]);
    }

    #[test]
    fn a_rules_file_that_is_wrong_is_a_usage_error_that_names_it() {
        let scratch = testing::Scratch::new();
        let missing = scratch.0.join("missing.toml");
        let error = load_rules(std::slice::from_ref(&missing)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("cannot read rules file {}", missing.display())
        );

        let broken = scratch.write(
            "broken.toml",
            "[[tech]]\nname = \"Widget\"\ncategory = \"frontend\"\nsignals = [{ where = \"html\", pattern = 'a(', weight = 0.5 }]\n",
        );
        let error = format!(
            "{:#}",
            load_rules(std::slice::from_ref(&broken)).unwrap_err()
        );
        assert!(
            error.starts_with(&format!(
                "{}: technology \"Widget\": signal 1: `pattern` is not a regular expression",
                broken.display()
            )),
            "{error}"
        );
    }
}
