//! Rendering of scan reports as cards, a table, or JSON, and of a scorecard.
//!
//! Cards and tables are read in a terminal, and much of what they show was
//! chosen by the server that was scanned. All text is therefore passed through
//! [`clean`] before it is laid out, and laid out by the columns it occupies
//! rather than by its length.

use crate::detect::Detection;
use crate::scan::{Probed, Report, ScriptsRead, status_line};
use crate::score::{Scorecard, Verdict};
use crate::text::{self, clean, pad, shorten_middle, truncate, width, wrap};

const MIN_CARD_WIDTH: usize = 40;
const MAX_CARD_WIDTH: usize = 80;
/// Card rows start with a label padded to this width.
const LABEL_WIDTH: usize = 10;
/// Columns a technology's name and version get at most, and at least when
/// the card is too narrow for everything.
const MAX_NAME_WIDTH: usize = 28;
const MIN_NAME_WIDTH: usize = 12;
/// Columns of the confidence bar, which is left out when there is not even
/// room for the shortest one.
const BAR_WIDTH: usize = 20;
const MIN_BAR_WIDTH: usize = 8;
/// Columns of a confidence written as a percentage: "99%".
const PERCENT_WIDTH: usize = 3;
/// Columns between a technology's name, its bar and its percentage.
const GAP: usize = 2;

/// How a report is to be shown.
#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
    /// List the evidence for each technology.
    pub explain: bool,
    /// The reports come from saved snapshots, not from visits just made.
    pub replayed: bool,
}

#[derive(Clone, Copy)]
enum Tone {
    Good,
    Fair,
    Bad,
}

impl Tone {
    /// The tone of a confidence, in percent. `None` for what is less likely
    /// than not, which gets no colour at all.
    fn of(confidence: u8) -> Option<Tone> {
        match confidence {
            80.. => Some(Tone::Good),
            50..80 => Some(Tone::Fair),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Paint {
    Plain,
    Dim,
    Bold,
    /// Green, yellow or red.
    Tone(Tone),
}

impl Paint {
    fn apply(self, text: &str, color: bool) -> String {
        let code = match self {
            _ if !color => return text.to_string(),
            Paint::Plain => return text.to_string(),
            Paint::Dim => 2,
            Paint::Bold => 1,
            Paint::Tone(Tone::Good) => 32,
            Paint::Tone(Tone::Fair) => 33,
            Paint::Tone(Tone::Bad) => 31,
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    fn confidence(confidence: u8) -> Paint {
        Tone::of(confidence).map_or(Paint::Dim, Paint::Tone)
    }
}

/// A run of text in one style. Made only by [`span`], so its text is always
/// safe to print.
type Span = (String, Paint);

fn span(text: &str, paint: Paint) -> Span {
    (clean(text), paint)
}

fn plain(text: &str) -> Span {
    span(text, Paint::Plain)
}

fn dim(text: &str) -> Span {
    span(text, Paint::Dim)
}

/// One line inside a card.
struct Row {
    /// Shown in the label column; empty on continuation rows. `None` makes
    /// the row span the whole card.
    label: Option<&'static str>,
    spans: Vec<Span>,
}

fn row(label: &'static str, spans: Vec<Span>) -> Row {
    Row {
        label: Some(label),
        spans,
    }
}

/// Rows holding `text` wrapped to `room` columns, the first labelled `label`.
fn wrapped_rows(label: &'static str, text: &str, room: usize, paint: Paint) -> Vec<Row> {
    wrap(&clean(text), room)
        .iter()
        .enumerate()
        .map(|(line, text)| row(if line == 0 { label } else { "" }, vec![span(text, paint)]))
        .collect()
}

/// One bordered card per target, at most `width` columns wide.
pub fn cards(reports: &[Report], width: usize, style: Style) -> String {
    let width = width.clamp(MIN_CARD_WIDTH, MAX_CARD_WIDTH);
    let mut out = String::new();
    for report in reports {
        card(&mut out, report, width, style);
        out.push('\n');
    }
    out.push_str(&summary(reports, style.replayed));
    out
}

fn card(out: &mut String, report: &Report, card_width: usize, style: Style) {
    let color = style.color;
    let (frame_tone, badge) = if report.error.is_some() {
        (Tone::Bad, "error".to_string())
    } else if report.found() == 0 {
        (Tone::Fair, "nothing found".to_string())
    } else {
        (Tone::Good, format!("{} found", report.found()))
    };
    let tone = |text: &str| Paint::Tone(frame_tone).apply(text, color);
    let inner = card_width - 4;

    // ╭─ title ──── badge ─╮ : eight columns of frame besides the three parts.
    let frame = 8 + badge.len();
    let title = truncate(&clean(&report.target), card_width - frame - 1);
    let fill = "─".repeat(card_width - frame - width(&title));
    out.push_str(&format!(
        "{} {} {} {}\n",
        tone("╭─"),
        Paint::Bold.apply(&title, color),
        tone(&fill),
        tone(&format!("{badge} ─╮")),
    ));

    for row in card_rows(report, inner, style.explain) {
        let (label, room) = match row.label {
            Some(label) => {
                let label = pad(label, LABEL_WIDTH);
                (Paint::Dim.apply(&label, color), inner - LABEL_WIDTH)
            }
            None => (String::new(), inner),
        };
        let (text, used) = fit(&row.spans, room, color);
        out.push_str(&format!(
            "{} {label}{text}{} {}\n",
            tone("│"),
            " ".repeat(room - used),
            tone("│"),
        ));
    }

    out.push_str(&tone(&format!("╰{}╯", "─".repeat(card_width - 2))));
    out.push('\n');
}

fn card_rows(report: &Report, inner: usize, explain: bool) -> Vec<Row> {
    let room = inner - LABEL_WIDTH;
    let mut rows = Vec::new();

    let Some(page) = &report.final_url else {
        let error = report
            .error
            .as_deref()
            .unwrap_or("the target was not scanned");
        rows.extend(wrap(&clean(error), inner).iter().map(|line| Row {
            label: None,
            spans: vec![plain(line)],
        }));
        return rows;
    };

    rows.push(row(
        "Page",
        vec![plain(&shorten_middle(&clean(page), room))],
    ));
    if let Some(status) = report.status {
        let mut answer = status_line(status);
        match report.redirects {
            0 => {}
            1 => answer.push_str(", after 1 redirect"),
            count => answer.push_str(&format!(", after {count} redirects")),
        }
        match report.scripts {
            None | Some(ScriptsRead { listed: 0, .. }) => {}
            Some(ScriptsRead { listed: 1, read: 1 }) => answer.push_str(", 1 script read"),
            Some(ScriptsRead { listed, read }) if read == listed => {
                answer.push_str(&format!(", {read} scripts read"));
            }
            Some(ScriptsRead { listed, read }) => {
                answer.push_str(&format!(", {read} of {listed} scripts read"));
            }
        }
        let paint = if status >= 400 {
            Paint::Tone(Tone::Fair)
        } else {
            Paint::Dim
        };
        rows.push(row("", vec![span(&answer, paint)]));
    }

    for (line, text) in probe_lines(report.probes.as_deref().unwrap_or_default())
        .iter()
        .enumerate()
    {
        let label = if line == 0 { "Deep" } else { "" };
        rows.extend(wrapped_rows(label, text, room, Paint::Dim));
    }

    // One set of columns for the whole card, so that the bars line up from
    // the site's own technologies to those of the hosts it led to.
    let followed = report.followed();
    let listed = report
        .technologies
        .iter()
        .chain(followed.iter().flat_map(|api| &api.technologies));
    let columns = Columns::for_card(listed, room);
    technology_rows(&mut rows, &report.technologies, &columns, explain);

    if report.apis.is_some() && followed.is_empty() {
        let none = "no API host of the site's own is named in its code";
        rows.extend(wrapped_rows("API", none, room, Paint::Dim));
    }
    for api in followed {
        rows.push(row(
            "API",
            vec![plain(&shorten_middle(&clean(&api.url), room))],
        ));
        let named = format!("named in {}", api.named_in);
        match (&api.error, api.status) {
            (Some(error), _) => {
                let unreached = format!("{error}, {named}");
                rows.extend(wrapped_rows("", &unreached, room, Paint::Tone(Tone::Fair)));
            }
            (None, Some(status)) => {
                let mut answer = status_line(status);
                match api.redirects {
                    0 => {}
                    1 => answer.push_str(", after 1 redirect"),
                    count => answer.push_str(&format!(", after {count} redirects")),
                }
                // An API seldom has a front page, so an error status here
                // is nothing to remark on.
                let answer = format!("{answer}, {named}");
                rows.extend(wrapped_rows("", &answer, room, Paint::Dim));
                if let Some(elsewhere) = &api.redirects_to {
                    const SENT: &str = "sent on to ";
                    let elsewhere = shorten_middle(&clean(elsewhere), room - SENT.len());
                    rows.push(row("", vec![dim(&format!("{SENT}{elsewhere}"))]));
                }
                for text in probe_lines(api.probes.as_deref().unwrap_or_default()) {
                    rows.extend(wrapped_rows("", &text, room, Paint::Dim));
                }
                technology_rows(&mut rows, &api.technologies, &columns, explain);
            }
            (None, None) => rows.push(row("", vec![dim(&named)])),
        }
    }

    match report.hidden_in_all() {
        0 => {}
        hidden => {
            let hint = match hidden {
                1 => "1 less likely match is not shown; --min-confidence 0 shows it".to_string(),
                count => format!(
                    "{count} less likely matches are not shown; --min-confidence 0 shows them"
                ),
            };
            rows.extend(wrapped_rows("", &hint, room, Paint::Dim));
        }
    }
    for note in &report.notes {
        rows.extend(wrapped_rows("Note", note, room, Paint::Plain));
    }
    rows
}

/// How each request for a page that is not there was answered, one line
/// for each.
fn probe_lines(probes: &[Probed]) -> Vec<String> {
    probes
        .iter()
        .map(|probe| {
            let what = match &probe.under {
                Some(under) => format!("one under {under}"),
                None => "a missing page".to_string(),
            };
            let mut line = match (&probe.error, probe.status) {
                (Some(error), _) => format!("no answer for {what}: {error}"),
                (None, Some(status)) => format!("{} for {what}", status_line(status)),
                (None, None) => format!("nothing for {what}"),
            };
            if let Some(named_in) = &probe.named_in {
                line.push_str(&format!(", named in {named_in}"));
            }
            line
        })
        .collect()
}

/// The rows that list `technologies`, each category named once, or the row
/// that says there are none.
fn technology_rows(
    rows: &mut Vec<Row>,
    technologies: &[Detection],
    columns: &Columns,
    explain: bool,
) {
    if technologies.is_empty() {
        rows.push(row("Stack", vec![plain("nothing recognised")]));
    }
    let mut category = None;
    for detection in technologies {
        let label = if category == Some(detection.category) {
            ""
        } else {
            detection.category.label()
        };
        category = Some(detection.category);
        rows.push(row(label, columns.spans(detection)));
        if explain {
            for evidence in &detection.evidence {
                rows.push(row("", vec![dim(&format!("  {evidence}"))]));
            }
        }
    }
}

/// What the filled part of a bar is drawn with. Not the full block: that
/// one fills its line from top to bottom, so the bars of rows one under the
/// other run together into a single slab. This one stops an eighth short of
/// the top, which leaves a thin gap between a bar and the one above it.
const BAR: &str = "▇";

/// What the rest of a bar is drawn with.
const BAR_REST: &str = "░";

/// A technology's name with its version, as a card and a table show it.
fn title(detection: &Detection) -> String {
    match &detection.version {
        Some(version) => clean(&format!("{} {version}", detection.name)),
        None => clean(&detection.name),
    }
}

/// How a card's rows of technologies divide their columns.
struct Columns {
    name: usize,
    /// Zero when the card has no room for a bar.
    bar: usize,
}

impl Columns {
    /// Columns for listing `detections` in `room` columns. Names get what
    /// the longest needs; on a narrow card the bar gives way first.
    fn for_card<'a>(detections: impl Iterator<Item = &'a Detection>, room: usize) -> Self {
        let wanted = detections
            .map(|detection| width(&title(detection)))
            .max()
            .unwrap_or(0)
            .clamp(MIN_NAME_WIDTH, MAX_NAME_WIDTH);
        let percent = GAP + PERCENT_WIDTH;
        let left = room.saturating_sub(wanted + percent + GAP);
        if left >= MIN_BAR_WIDTH {
            return Columns {
                name: wanted,
                bar: left.min(BAR_WIDTH),
            };
        }
        let spare = room.saturating_sub(percent + GAP + MIN_BAR_WIDTH);
        if spare >= MIN_NAME_WIDTH {
            Columns {
                name: spare,
                bar: MIN_BAR_WIDTH,
            }
        } else {
            Columns {
                name: room - percent,
                bar: 0,
            }
        }
    }

    /// A technology, a bar as long as it is likely, and how likely that is.
    fn spans(&self, detection: &Detection) -> Vec<Span> {
        let confidence = detection.confidence.min(100);
        let name = pad(&truncate(&title(detection), self.name), self.name);
        let mut spans = vec![plain(&name)];
        if self.bar > 0 {
            let filled = (usize::from(confidence) * self.bar + 50) / 100;
            spans.push(plain(&" ".repeat(GAP)));
            spans.push(span(&BAR.repeat(filled), Paint::confidence(confidence)));
            spans.push(dim(&BAR_REST.repeat(self.bar - filled)));
        }
        spans.push(plain(&format!(
            "{}{:>PERCENT_WIDTH$}",
            " ".repeat(GAP),
            format!("{confidence}%")
        )));
        spans
    }
}

/// One row per technology found, per note on a target, and per target or
/// followed host that has nothing to show.
pub fn table(reports: &[Report], style: Style) -> String {
    /// What a row stands for, which decides its colours.
    #[derive(Clone, Copy)]
    enum Kind {
        Found(u8),
        Note,
        Nothing,
        Error,
    }

    /// A row: what it stands for, the host it was seen through if that is
    /// not the target itself, and what goes in the category, technology,
    /// version, confidence and detail columns.
    struct Line {
        kind: Kind,
        target: String,
        via: String,
        cells: [String; 5],
    }

    let blank = String::new;
    let found = |detection: &Detection| {
        let detail = if style.explain {
            clean(&detection.evidence.join("; "))
        } else {
            blank()
        };
        (
            Kind::Found(detection.confidence),
            [
                detection.category.label().to_string(),
                clean(&detection.name),
                clean(detection.version.as_deref().unwrap_or_default()),
                format!("{}%", detection.confidence),
                detail,
            ],
        )
    };
    let remark =
        |word: &str, text: &str| [word.to_string(), blank(), blank(), blank(), clean(text)];
    let nothing = || (Kind::Nothing, remark("-", "nothing recognised"));

    let mut lines: Vec<Line> = Vec::new();
    for report in reports {
        let target = clean(&report.target);
        let mut push = |via: &str, (kind, cells): (Kind, [String; 5])| {
            lines.push(Line {
                kind,
                target: target.clone(),
                via: via.to_string(),
                cells,
            });
        };
        if let Some(error) = &report.error {
            push("", (Kind::Error, remark("error", error)));
            continue;
        }
        if report.technologies.is_empty() {
            push("", nothing());
        }
        for detection in &report.technologies {
            push("", found(detection));
        }
        for api in report.followed() {
            let via = clean(&host_of(&api.url));
            if let Some(error) = &api.error {
                push(&via, (Kind::Error, remark("error", error)));
                continue;
            }
            if api.technologies.is_empty() {
                push(&via, nothing());
            }
            for detection in &api.technologies {
                push(&via, found(detection));
            }
        }
        for note in &report.notes {
            push("", (Kind::Note, remark("note", note)));
        }
    }

    // The columns that have nothing in them in any row are left out.
    let followed = lines.iter().any(|line| !line.via.is_empty());
    let detailed = lines.iter().any(|line| !line.cells[4].is_empty());
    let mut headers = vec!["TARGET"];
    if followed {
        headers.push("VIA");
    }
    headers.extend(["CATEGORY", "TECHNOLOGY", "VERSION", "CONFIDENCE"]);
    if detailed {
        headers.push("DETAIL");
    }
    let headers: Vec<(&str, Align)> = headers
        .into_iter()
        .map(|header| (header, Align::Left))
        .collect();
    let rows: Vec<Vec<Span>> = lines
        .iter()
        .map(|line| {
            let mut cells = vec![plain(&line.target)];
            if followed {
                cells.push(plain(&line.via));
            }
            let shown = if detailed { 5 } else { 4 };
            for (column, cell) in line.cells[..shown].iter().enumerate() {
                // The category says what kind of row it is, and the
                // confidence how good the news is.
                let paint = match (line.kind, column) {
                    (Kind::Error, 0) => Paint::Tone(Tone::Bad),
                    (Kind::Note, 0) => Paint::Tone(Tone::Fair),
                    (Kind::Found(confidence), 3) => {
                        Tone::of(confidence).map_or(Paint::Plain, Paint::Tone)
                    }
                    _ => Paint::Plain,
                };
                cells.push(span(cell, paint));
            }
            cells
        })
        .collect();

    let mut out = grid(&headers, &rows, style.color);
    out.push('\n');
    out.push_str(&summary(reports, style.replayed));
    out
}

/// Which side of its column a cell keeps to.
#[derive(Clone, Copy)]
enum Align {
    Left,
    Right,
}

/// `rows` under `headers`, in columns as wide as the widest cell of each and
/// two spaces apart.
fn grid(headers: &[(&str, Align)], rows: &[Vec<Span>], color: bool) -> String {
    let titles: Vec<Span> = headers.iter().map(|(header, _)| plain(header)).collect();
    let mut widths: Vec<usize> = titles.iter().map(|(text, _)| width(text)).collect();
    for row in rows {
        for (column, (text, _)) in widths.iter_mut().zip(row) {
            *column = (*column).max(width(text));
        }
    }

    let mut out = String::new();
    for row in std::iter::once(&titles).chain(rows) {
        let mut line = String::new();
        for (i, ((text, paint), &column)) in row.iter().zip(&widths).enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            // Padding stays outside the colour, so that what trails the last
            // cell of a line can be trimmed.
            let padding = " ".repeat(column - width(text));
            let painted = paint.apply(text, color);
            match headers[i].1 {
                Align::Left => {
                    line.push_str(&painted);
                    line.push_str(&padding);
                }
                Align::Right => {
                    line.push_str(&padding);
                    line.push_str(&painted);
                }
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// A scorecard as text: how each technology did, the findings that call for
/// a look, and the sums. With `style.explain`, also what is as the file says
/// it would be and what the file says nothing about, with the evidence.
pub fn scorecard(card: &Scorecard, style: Style) -> String {
    let mut out = String::new();

    let count = |number: usize, paint: Paint| match number {
        0 => dim("-"),
        _ => span(&number.to_string(), paint),
    };
    let bad = Paint::Tone(Tone::Bad);
    let tallies: Vec<Vec<Span>> = card
        .technologies
        .iter()
        .map(|tally| {
            vec![
                plain(&tally.name),
                plain(&tally.known.to_string()),
                plain(&tally.found.to_string()),
                count(tally.missed, bad),
                count(tally.unseen, Paint::Plain),
                count(tally.wrong, bad),
                count(tally.unlisted, Paint::Plain),
            ]
        })
        .collect();
    if !tallies.is_empty() {
        let headers = [
            ("TECHNOLOGY", Align::Left),
            ("KNOWN", Align::Right),
            ("FOUND", Align::Right),
            ("MISSED", Align::Right),
            ("UNSEEN", Align::Right),
            ("WRONG", Align::Right),
            ("UNLISTED", Align::Right),
        ];
        out.push_str(&grid(&headers, &tallies, style.color));
        out.push('\n');
    }

    // What calls for a look comes first; what is only worth knowing follows
    // when it is asked for.
    let shown: &[(Verdict, &str, Paint)] = if style.explain {
        &[
            (Verdict::Missed, "missed", bad),
            (Verdict::Wrong, "wrong", bad),
            (Verdict::NowSeen, "now seen", Paint::Tone(Tone::Good)),
            (Verdict::Unseen, "unseen", Paint::Dim),
            (Verdict::Unlisted, "unlisted", Paint::Dim),
        ]
    } else {
        &[
            (Verdict::Missed, "missed", bad),
            (Verdict::Wrong, "wrong", bad),
            (Verdict::NowSeen, "now seen", Paint::Tone(Tone::Good)),
        ]
    };
    // A row: the result, the target, the host it was seen through, the
    // technology, the confidence and the detail.
    let mut lines: Vec<(Span, [String; 5])> = Vec::new();
    for (verdict, word, paint) in shown {
        for judged in card.findings.iter().filter(|j| j.verdict == *verdict) {
            let detail = match style.explain {
                true => judged.evidence.join("; "),
                false => String::new(),
            };
            lines.push((
                span(word, *paint),
                [
                    judged.target.clone(),
                    judged.via.clone().unwrap_or_default(),
                    judged.technology.clone(),
                    judged
                        .confidence
                        .map_or_else(String::new, |confidence| format!("{confidence}%")),
                    detail,
                ],
            ));
        }
    }
    for unscored in card.unscored.iter().chain(&card.failed) {
        lines.push((
            span("error", bad),
            [
                unscored.target.clone(),
                String::new(),
                String::new(),
                String::new(),
                unscored.error.clone(),
            ],
        ));
    }
    if !lines.is_empty() {
        let any = |column: usize| lines.iter().any(|(_, cells)| !cells[column].is_empty());
        let columns: Vec<(usize, &str)> = [
            (0, "TARGET"),
            (1, "VIA"),
            (2, "TECHNOLOGY"),
            (3, "CONFIDENCE"),
            (4, "DETAIL"),
        ]
        .into_iter()
        .filter(|&(column, _)| column == 0 || column == 2 || any(column))
        .collect();
        let mut headers = vec![("RESULT", Align::Left)];
        headers.extend(columns.iter().map(|&(_, header)| (header, Align::Left)));
        let rows: Vec<Vec<Span>> = lines
            .iter()
            .map(|(result, cells)| {
                let mut row = vec![result.clone()];
                row.extend(columns.iter().map(|&(column, _)| plain(&cells[column])));
                row
            })
            .collect();
        out.push_str(&grid(&headers, &rows, style.color));
        out.push('\n');
    }

    out.push_str(&sums(card, style.explain));
    out
}

/// What a scorecard comes to, in sentences.
fn sums(card: &Scorecard, explained: bool) -> String {
    let totals = card.totals;
    let was = |number: usize| if number == 1 { "was" } else { "were" };
    let mut text = format!(
        "{} of {} sites in {} scored",
        card.scored,
        card.sites,
        clean(&card.file)
    );
    match card.unnamed {
        0 => {}
        1 => text.push_str("; 1 result is of a site it does not name"),
        unnamed => text.push_str(&format!(
            "; {unnamed} results are of sites it does not name"
        )),
    }
    match card.repeated {
        0 => {}
        1 => text.push_str("; 1 result repeats a site and was left out"),
        repeated => text.push_str(&format!(
            "; {repeated} results repeat a site and were left out"
        )),
    }
    text.push('\n');
    if card.scored == 0 {
        return text;
    }

    match totals.known {
        0 => text.push_str("nothing is known to be there to find\n"),
        known => text.push_str(&format!(
            "{} of {known} known technologies found ({}%)\n",
            totals.found,
            totals.found * 100 / known
        )),
    }
    text.push_str(&format!(
        "{} that should show {} missed, and {} {} out of sight as marked\n",
        totals.missed,
        was(totals.missed),
        totals.unseen,
        was(totals.unseen),
    ));
    text.push_str(&format!(
        "{} of {} known not to be there {} found\n",
        totals.wrong,
        totals.ruled_out,
        was(totals.wrong),
    ));
    if totals.now_seen > 0 {
        text.push_str(&format!(
            "{} marked unseen {} found: `runs` is the place for what shows\n",
            totals.now_seen,
            was(totals.now_seen),
        ));
    }
    if totals.unlisted > 0 {
        text.push_str(&format!(
            "{} {} found that the file says nothing about",
            totals.unlisted,
            was(totals.unlisted),
        ));
        if !explained {
            text.push_str(" (--explain lists them)");
        }
        text.push('\n');
    }
    text
}

/// A scorecard as JSON, with every finding in it.
pub fn scorecard_json(card: &Scorecard) -> String {
    let out = serde_json::to_string_pretty(card).expect("a scorecard serializes to JSON");
    printable(&out)
}

/// `json` with a line end, and with the characters that a terminal acts on
/// written as the escapes JSON has for them. It says the same to whatever
/// reads it, and can be looked at.
///
/// The control characters below a space are escaped by the time JSON is
/// written. The others can be in it only inside a string, the one place
/// where JSON has anything that is not ASCII, and there an escape stands
/// for the character.
fn printable(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 1);
    for c in json.chars() {
        match text::acts_on_a_terminal(c) && c != '\n' {
            true => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            false => out.push(c),
        }
    }
    out.push('\n');
    out
}

/// The host of `address`, with its port if it gives one, which is the name
/// a followed host goes by in a table.
fn host_of(address: &str) -> String {
    match reqwest::Url::parse(address) {
        Ok(url) => match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_string(),
            (None, _) => address.to_string(),
        },
        Err(_) => address.to_string(),
    }
}

pub fn json(reports: &[Report]) -> String {
    let out = serde_json::to_string_pretty(reports).expect("reports serialize to JSON");
    printable(&out)
}

fn summary(reports: &[Report], replayed: bool) -> String {
    let count = |number: usize, one: &str, many: &str| match number {
        1 => format!("1 {one}"),
        _ => format!("{number} {many}"),
    };
    let found: usize = reports.iter().map(Report::found).sum();
    let failed = reports.iter().filter(|r| r.error.is_some()).count();
    let (what, done, undone) = if replayed {
        let what = count(reports.len(), "snapshot", "snapshots");
        (what, "replayed", "read")
    } else {
        let what = count(reports.len(), "target", "targets");
        (what, "scanned", "scanned")
    };
    let mut text = format!(
        "{what} {done}: {} found",
        count(found, "technology", "technologies")
    );
    if failed > 0 {
        text.push_str(&format!(", {failed} could not be {undone}"));
    }
    text.push('\n');
    text
}

/// Paints `spans`, ending them in an ellipsis if they exceed `room` columns.
/// Returns the text and the number of columns it takes up.
fn fit(spans: &[Span], room: usize, color: bool) -> (String, usize) {
    let total: usize = spans.iter().map(|(text, _)| width(text)).sum();
    let mut out = String::new();
    let mut used = 0;
    for (text, paint) in spans {
        let span_width = width(text);
        if total > room && used + span_width >= room {
            // The ellipsis is appended first so that it is kept even when
            // this span happens to end exactly at the edge.
            let cut = truncate(&format!("{text}…"), room - used);
            out.push_str(&paint.apply(&cut, color));
            return (out, used + width(&cut));
        }
        out.push_str(&paint.apply(text, color));
        used += span_width;
    }
    (out, used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Category::{Backend, Cdn, Frontend, Server};
    use crate::rules::Rules;
    use crate::scan::Api;
    use crate::score::Known;
    use crate::testing::{api, detection, report_with};

    const PLAIN: Style = Style {
        color: false,
        explain: false,
        replayed: false,
    };
    const EXPLAINED: Style = Style {
        color: false,
        explain: true,
        replayed: false,
    };

    /// The lines of the card for `report`, without the summary after it.
    fn card_lines(report: Report, width: usize, style: Style) -> Vec<String> {
        let out = cards(&[report], width, style);
        let card = out.split("\n\n").next().unwrap();
        card.lines().map(str::to_string).collect()
    }

    /// What the rows of a card say, without the frame around them.
    fn card_text(report: Report, width: usize, style: Style) -> Vec<String> {
        let lines = card_lines(report, width, style);
        lines[1..lines.len() - 1]
            .iter()
            .map(|line| {
                let inside = line.strip_prefix("│ ").unwrap().strip_suffix(" │").unwrap();
                inside.trim_end().to_string()
            })
            .collect()
    }

    fn assert_card_is_rectangular(lines: &[String], columns: usize) {
        for line in lines {
            assert_eq!(width(line), columns, "{line:?}");
        }
        assert!(lines.first().unwrap().starts_with("╭─ "));
        assert!(lines.last().unwrap().starts_with('╰'));
    }

    fn a_stack() -> Report {
        report_with(
            "site.test",
            vec![
                detection("React", Frontend, Some("18.2.0"), 96),
                detection("Next.js", Frontend, None, 93),
                detection("Express", Backend, None, 61),
                detection("nginx", Server, Some("1.25.3"), 99),
            ],
        )
    }

    fn failed(error: &str) -> Report {
        Report {
            final_url: None,
            status: None,
            address: None,
            error: Some(error.to_string()),
            ..report_with("site.test", Vec::new())
        }
    }

    #[test]
    fn card_shows_the_stack() {
        let lines = card_lines(a_stack(), 60, PLAIN);

        assert_eq!(
            lines[0],
            "╭─ site.test ──────────────────────────────────── 4 found ─╮"
        );
        assert_eq!(
            card_text(a_stack(), 60, PLAIN),
            [
                "Page      https://site.test/",
                "          200 OK",
                "Frontend  React 18.2.0  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  96%",
                "          Next.js       ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  93%",
                "Backend   Express       ▇▇▇▇▇▇▇▇▇▇▇▇░░░░░░░░  61%",
                "Server    nginx 1.25.3  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%",
            ]
        );
        assert_card_is_rectangular(&lines, 60);
    }

    #[test]
    fn every_card_line_has_the_card_width() {
        let mut noted = a_stack();
        noted.hidden = 2;
        noted.redirects = 3;
        noted.notes =
            vec!["the server answered 403 Forbidden, so this describes an error page".into()];
        let mut long = a_stack();
        long.technologies[0].name = "A technology with a remarkably long name".into();
        long.technologies[1].evidence = vec![format!("html {}", "x".repeat(300))];
        long.final_url = Some(format!("https://site.test/{}", "path/".repeat(60)));

        for report in [
            a_stack(),
            noted,
            long,
            report_with("site.test", Vec::new()),
            failed("cannot connect: Connection refused (os error 111)"),
        ] {
            for style in [PLAIN, EXPLAINED] {
                for width in [0, 39, 40, 41, 47, 48, 59, 60, 79, 80] {
                    let lines = card_lines(report.clone(), width, style);
                    assert_card_is_rectangular(&lines, width.clamp(40, 80));
                }
            }
        }
    }

    #[test]
    fn card_width_is_capped() {
        assert_card_is_rectangular(&card_lines(a_stack(), 200, PLAIN), 80);
    }

    #[test]
    fn a_narrow_card_shortens_the_bar_and_then_drops_it() {
        let react = |width| card_text(a_stack(), width, PLAIN)[2].clone();
        let bar = |filled: usize, empty: usize| "▇".repeat(filled) + &"░".repeat(empty);

        // Names take the 12 columns the longest needs, the percentage 5 with
        // its gap, and the bar what is left of the room, up to 20.
        assert_eq!(
            react(60),
            format!("Frontend  React 18.2.0  {}  96%", bar(19, 1))
        );
        assert_eq!(
            react(57),
            format!("Frontend  React 18.2.0  {}  96%", bar(19, 1))
        );
        assert_eq!(
            react(50),
            format!("Frontend  React 18.2.0  {}  96%", bar(16, 1))
        );
        assert_eq!(
            react(41),
            format!("Frontend  React 18.2.0  {}  96%", bar(8, 0))
        );
        // One column short of the shortest bar.
        assert_eq!(react(40), "Frontend  React 18.2.0           96%");
    }

    #[test]
    fn long_names_leave_room_for_a_short_bar() {
        let mut report = a_stack();
        report.technologies[0].name = "A technology with a remarkably long name".into();
        report.technologies[0].version = None;

        // 36 columns of room: 8 for the bar, 5 for the percentage, two gaps.
        let rows = card_text(report, 50, PLAIN);

        assert_eq!(
            rows[2],
            format!("Frontend  A technology with a …  {}  96%", "▇".repeat(8))
        );
        assert_eq!(
            rows[3],
            format!("          {:<21}  {}░  93%", "Next.js", "▇".repeat(7))
        );
    }

    #[test]
    fn a_long_name_is_cut_before_it_pushes_the_bar_out() {
        let mut report = a_stack();
        report.technologies[0].name = "A technology with a remarkably long name".into();
        report.technologies[0].version = None;

        let rows = card_text(report, 80, PLAIN);

        let bar = "▇".repeat(19) + "░";
        assert_eq!(
            rows[2],
            format!("Frontend  A technology with a remarka…  {bar}  96%")
        );
        assert_eq!(rows[3], format!("          {:<28}  {bar}  93%", "Next.js"));
    }

    #[test]
    fn wide_characters_do_not_push_the_border_out() {
        let mut report = a_stack();
        report.technologies[0].name = "株式会社フレームワーク".into();
        report.technologies[0].evidence = vec!["html 株式会社".repeat(20)];
        report.notes = vec!["株式会社 ".repeat(30)];

        for width in [40, 47, 60, 80] {
            assert_card_is_rectangular(&card_lines(report.clone(), width, EXPLAINED), width);
        }
    }

    #[test]
    fn evidence_is_listed_only_when_asked_for() {
        let mut report = a_stack();
        report.technologies[1].evidence = vec![
            r#"html id="__NEXT_DATA__""#.into(),
            "header x-powered-by: Next.js".into(),
        ];

        let rows = card_text(report.clone(), 60, EXPLAINED);
        assert_eq!(
            rows[2..7],
            [
                "Frontend  React 18.2.0  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  96%",
                "            header x-made-with: React",
                "          Next.js       ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  93%",
                r#"            html id="__NEXT_DATA__""#,
                "            header x-powered-by: Next.js",
            ]
        );

        let rows = card_text(report, 60, PLAIN);
        assert!(!rows.iter().any(|row| row.contains("__NEXT_DATA__")));
    }

    #[test]
    fn evidence_too_long_for_the_card_is_cut() {
        let mut report = a_stack();
        report.technologies[0].evidence = vec![format!("html {}", "x".repeat(300))];

        let rows = card_text(report, 60, EXPLAINED);

        assert!(
            rows[3].starts_with("            html xxxx"),
            "{:?}",
            rows[3]
        );
        assert!(rows[3].ends_with('…'));
    }

    #[test]
    fn the_answer_and_the_redirects_are_shown_under_the_page() {
        let mut report = a_stack();
        report.final_url = Some("https://www.site.test/en/".into());
        report.redirects = 1;
        let rows = card_text(report.clone(), 60, PLAIN);
        assert_eq!(rows[0], "Page      https://www.site.test/en/");
        assert_eq!(rows[1], "          200 OK, after 1 redirect");

        report.redirects = 3;
        report.status = Some(404);
        let rows = card_text(report, 60, PLAIN);
        assert_eq!(rows[1], "          404 Not Found, after 3 redirects");
    }

    #[test]
    fn a_long_address_keeps_both_ends() {
        let mut report = a_stack();
        report.final_url = Some(format!("https://site.test/{}end", "deep/".repeat(40)));

        let rows = card_text(report, 60, PLAIN);

        assert!(
            rows[0].starts_with("Page      https://site.test/deep/"),
            "{:?}",
            rows[0]
        );
        assert!(rows[0].ends_with("/deep/end"), "{:?}", rows[0]);
        assert!(rows[0].contains('…'));
    }

    #[test]
    fn notes_are_wrapped_not_cut() {
        let mut report = a_stack();
        report.notes = vec![
            "the server answered 403 Forbidden, so this describes an error page".into(),
            "only the first 2 MiB of the page were examined".into(),
        ];

        let rows = card_text(report, 60, PLAIN);

        assert_eq!(
            rows[6..],
            [
                "Note      the server answered 403 Forbidden, so this",
                "          describes an error page",
                "Note      only the first 2 MiB of the page were examined",
            ]
        );
    }

    #[test]
    fn matches_that_were_left_out_are_mentioned() {
        let mut report = a_stack();
        report.hidden = 1;
        let rows = card_text(report.clone(), 80, PLAIN);
        assert_eq!(
            rows[6..],
            ["          1 less likely match is not shown; --min-confidence 0 shows it"]
        );

        report.hidden = 4;
        let rows = card_text(report, 60, PLAIN);
        assert_eq!(
            rows[6..],
            [
                "          4 less likely matches are not shown;",
                "          --min-confidence 0 shows them",
            ]
        );
    }

    #[test]
    fn a_page_with_nothing_recognised_says_so() {
        let report = report_with("site.test", Vec::new());

        let lines = card_lines(report.clone(), 60, PLAIN);
        assert!(lines[0].ends_with(" nothing found ─╮"), "{}", lines[0]);
        assert_eq!(
            card_text(report, 60, PLAIN),
            [
                "Page      https://site.test/",
                "          200 OK",
                "Stack     nothing recognised",
            ]
        );
    }

    #[test]
    fn error_card_wraps_the_message() {
        let report = failed(
            "cannot connect: failed to lookup address information: Name or service not known",
        );

        let lines = card_lines(report.clone(), 60, PLAIN);
        assert!(lines[0].ends_with(" error ─╮"), "{}", lines[0]);
        assert_eq!(
            card_text(report, 60, PLAIN),
            [
                "cannot connect: failed to lookup address information:",
                "Name or service not known",
            ]
        );
    }

    #[test]
    fn text_from_the_server_cannot_act_on_the_terminal() {
        let hostile = "a\x1b[2Jb\nc\rd\te\u{202e}f\x07";
        let mut report = a_stack();
        report.target = hostile.into();
        report.final_url = Some(hostile.into());
        report.notes = vec![hostile.into()];
        report.technologies[0].name = hostile.into();
        report.technologies[0].version = Some(hostile.into());
        report.technologies[0].evidence = vec![hostile.into()];
        let failed = failed(hostile);

        for out in [
            cards(&[report.clone(), failed.clone()], 80, EXPLAINED),
            table(&[report, failed], EXPLAINED),
        ] {
            for bad in ['\x1b', '\r', '\t', '\x07', '\u{202e}'] {
                assert!(!out.contains(bad), "{bad:?} reached the output: {out:?}");
            }
            // Newlines only where the layout put them: no line is left that
            // starts with what followed one in the hostile text.
            assert!(!out.lines().any(|line| line.starts_with('c')), "{out}");
        }
    }

    #[test]
    fn color_does_not_change_the_layout() {
        fn without_color(text: &str) -> String {
            let mut out = String::new();
            let mut rest = text;
            while let Some(start) = rest.find('\x1b') {
                out.push_str(&rest[..start]);
                let end = rest[start..].find('m').expect("a complete colour code");
                rest = &rest[start + end + 1..];
            }
            out + rest
        }
        let mut unlikely = a_stack();
        unlikely.technologies[2].confidence = 12;
        unlikely.hidden = 1;
        let reports = [
            a_stack(),
            unlikely,
            report_with("empty.test", Vec::new()),
            failed("timed out after 10s"),
        ];

        for explain in [false, true] {
            let plain = Style {
                color: false,
                explain,
                replayed: false,
            };
            let colored = Style {
                color: true,
                explain,
                replayed: false,
            };
            let painted = cards(&reports, 72, colored);
            assert!(painted.contains("\x1b[32m"));
            assert_eq!(without_color(&painted), cards(&reports, 72, plain));
            let painted = table(&reports, colored);
            assert!(painted.contains("\x1b[31merror"));
            assert_eq!(without_color(&painted), table(&reports, plain));
        }
    }

    #[test]
    fn table_has_a_row_per_technology() {
        let mut second = report_with("http://other.test:8080/app", Vec::new());
        second.technologies = vec![detection("Cloudflare", Cdn, None, 99)];

        let out = table(&[a_stack(), second], PLAIN);

        assert_eq!(
            out,
            "\
TARGET                      CATEGORY  TECHNOLOGY  VERSION  CONFIDENCE
site.test                   Frontend  React       18.2.0   96%
site.test                   Frontend  Next.js              93%
site.test                   Backend   Express              61%
site.test                   Server    nginx       1.25.3   99%
http://other.test:8080/app  CDN       Cloudflare           99%

2 targets scanned: 5 technologies found
"
        );
    }

    #[test]
    fn table_gains_a_detail_column_when_there_is_something_to_say() {
        let cells = |cells: [&str; 6]| {
            let [target, category, technology, version, confidence, detail] = cells;
            format!(
                "{target:<10}  {category:<8}  {technology:<10}  {version:<7}  {confidence:<10}  {detail}"
            )
            .trim_end()
            .to_string()
        };
        let reports = [
            a_stack(),
            report_with("empty.test", Vec::new()),
            failed("timed out after 10s"),
        ];

        let out = table(&reports, PLAIN);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[..2],
            [
                cells([
                    "TARGET",
                    "CATEGORY",
                    "TECHNOLOGY",
                    "VERSION",
                    "CONFIDENCE",
                    "DETAIL"
                ]),
                cells(["site.test", "Frontend", "React", "18.2.0", "96%", ""]),
            ]
        );
        assert_eq!(
            lines[5..],
            [
                cells(["empty.test", "-", "", "", "", "nothing recognised"]),
                cells(["site.test", "error", "", "", "", "timed out after 10s"]),
                String::new(),
                "3 targets scanned: 4 technologies found, 1 could not be scanned".to_string(),
            ]
        );

        let out = table(&[a_stack()], EXPLAINED);
        assert_eq!(
            out.lines().nth(1).unwrap(),
            "site.test  Frontend  React       18.2.0   96%         header x-made-with: React"
        );
    }

    #[test]
    fn table_repeats_a_targets_notes_on_rows_of_their_own() {
        let mut blocked = report_with("site.test", vec![detection("Cloudflare", Cdn, None, 99)]);
        blocked.status = Some(403);
        blocked.notes = vec!["the server answered 403 Forbidden".into()];
        let mut empty = report_with("empty.test", Vec::new());
        empty.notes = vec!["only the first 2 MiB of the page were examined".into()];

        let out = table(&[blocked, empty], PLAIN);

        let rows: Vec<(&str, &str, &str)> = out
            .lines()
            .skip(1)
            .take(4)
            .map(|line| {
                let mut cells = line.split_whitespace();
                let target = cells.next().unwrap();
                let category = cells.next().unwrap();
                (target, category, line.rsplit("  ").next().unwrap())
            })
            .collect();
        assert_eq!(
            rows,
            [
                ("site.test", "CDN", "99%"),
                ("site.test", "note", "the server answered 403 Forbidden"),
                ("empty.test", "-", "nothing recognised"),
                (
                    "empty.test",
                    "note",
                    "only the first 2 MiB of the page were examined"
                ),
            ]
        );
    }

    #[test]
    fn summary_counts_what_was_found() {
        assert_eq!(
            summary(&[a_stack()], false),
            "1 target scanned: 4 technologies found\n"
        );
        let one = report_with("site.test", vec![detection("nginx", Server, None, 99)]);
        assert_eq!(
            summary(&[one, failed("refused")], false),
            "2 targets scanned: 1 technology found, 1 could not be scanned\n"
        );
        assert_eq!(
            summary(&[], false),
            "0 targets scanned: 0 technologies found\n"
        );
    }

    #[test]
    fn summary_says_when_snapshots_were_replayed() {
        assert_eq!(
            summary(&[a_stack()], true),
            "1 snapshot replayed: 4 technologies found\n"
        );
        let one = report_with("site.test", vec![detection("nginx", Server, None, 99)]);
        assert_eq!(
            summary(&[one, failed("not a snapshot: EOF")], true),
            "2 snapshots replayed: 1 technology found, 1 could not be read\n"
        );
        let replayed = Style {
            replayed: true,
            ..PLAIN
        };
        let last = "\n1 snapshot replayed: 4 technologies found\n";
        assert!(cards(&[a_stack()], 60, replayed).ends_with(last));
        assert!(table(&[a_stack()], replayed).ends_with(last));
    }

    #[test]
    fn json_says_what_a_site_sent_without_letting_it_act_on_the_terminal() {
        // An escape as eight bits read it, a delete, an order to write
        // backwards, and the ones JSON escapes by itself.
        let sent = "red\u{9b}31m del\u{7f} back\u{202e}wards \u{1b}[2J tab\t line\n é 日本 😀";
        let mut report = a_stack();
        report.notes = vec![sent.to_string()];
        report.technologies[0].evidence = vec![sent.to_string()];

        let out = json(&[report]);

        // One line end closes each line, and nothing else is acted on.
        let acted_on: Vec<char> = out
            .chars()
            .filter(|c| *c != '\n' && text::acts_on_a_terminal(*c))
            .collect();
        assert!(acted_on.is_empty(), "{acted_on:?}");
        for escaped in ["\\u009b31m", "\\u007f", "\\u202ewards", "\\u001b[2J"] {
            assert!(out.contains(escaped), "{escaped} is not in {out}");
        }
        // It reads back as what was sent, character for character.
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed[0]["notes"][0], sent);
        assert_eq!(parsed[0]["technologies"][0]["evidence"][0], sent);
        assert!(out.ends_with("]\n"));
    }

    #[test]
    fn json_holds_everything_the_scan_found() {
        let mut report = a_stack();
        report.hidden = 2;
        report.notes = vec!["a note".into()];
        report.certificate = Some(crate::testing::certificate("C=US, O=Example CA"));

        let out = json(&[report, failed("timed out after 10s")]);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();

        let first = &parsed[0];
        assert_eq!(first["target"], "site.test");
        assert_eq!(first["url"], "https://site.test/");
        assert_eq!(first["final_url"], "https://site.test/");
        assert_eq!(first["status"], 200);
        assert_eq!(first["hidden"], 2);
        assert_eq!(first["notes"][0], "a note");
        assert_eq!(first["certificate"]["issuer"], "C=US, O=Example CA");
        assert_eq!(first["error"], serde_json::Value::Null);
        assert_eq!(
            first["technologies"][0],
            serde_json::json!({
                "name": "React",
                "category": "frontend",
                "version": "18.2.0",
                "confidence": 96,
                "evidence": ["header x-made-with: React"],
            })
        );
        assert_eq!(first["technologies"][3]["category"], "server");
        assert_eq!(parsed[1]["error"], "timed out after 10s");
        assert_eq!(parsed[1]["technologies"], serde_json::json!([]));
        assert!(out.ends_with("]\n"));
    }

    /// The site of `a_stack`, having led to an API host that answered, one
    /// that sent the scan elsewhere, and one that could not be reached.
    fn a_stack_with_apis() -> Report {
        let mut report = a_stack();
        report.apis = Some(vec![
            Api {
                status: Some(404),
                ..api(
                    "https://api.site.test/",
                    "main-4f2a91.js",
                    vec![
                        detection("ASP.NET Core", Backend, None, 85),
                        detection("Kestrel", Server, None, 99),
                    ],
                )
            },
            Api {
                status: Some(301),
                redirects_to: Some("https://docs.site.test/graphql".into()),
                ..api("https://graphql.site.test/", "the page", Vec::new())
            },
            Api {
                final_url: None,
                status: None,
                address: None,
                error: Some("timed out after 10s (--timeout allows more)".into()),
                ..api("https://live.site.test:8443/", "main-4f2a91.js", Vec::new())
            },
        ]);
        report
    }

    #[test]
    fn card_lists_what_each_followed_host_runs_on() {
        let lines = card_lines(a_stack_with_apis(), 60, PLAIN);

        // Counted with what the site itself runs on.
        assert_eq!(
            lines[0],
            "╭─ site.test ──────────────────────────────────── 6 found ─╮"
        );
        assert_eq!(
            card_text(a_stack_with_apis(), 60, PLAIN),
            [
                "Page      https://site.test/",
                "          200 OK",
                "Frontend  React 18.2.0  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  96%",
                "          Next.js       ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  93%",
                "Backend   Express       ▇▇▇▇▇▇▇▇▇▇▇▇░░░░░░░░  61%",
                "Server    nginx 1.25.3  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%",
                "API       https://api.site.test/",
                "          404 Not Found, named in main-4f2a91.js",
                "Backend   ASP.NET Core  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░░░  85%",
                "Server    Kestrel       ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇  99%",
                "API       https://graphql.site.test/",
                "          301 Moved Permanently, named in the page",
                "          sent on to https://docs.site.test/graphql",
                "Stack     nothing recognised",
                "API       https://live.site.test:8443/",
                "          timed out after 10s (--timeout allows more),",
                "          named in main-4f2a91.js",
            ]
        );
        assert_card_is_rectangular(&lines, 60);
    }

    #[test]
    fn a_card_with_followed_hosts_fits_any_width() {
        for columns in [MIN_CARD_WIDTH, 44, 60, 80, MAX_CARD_WIDTH] {
            for style in [PLAIN, EXPLAINED] {
                let lines = card_lines(a_stack_with_apis(), columns, style);
                assert_card_is_rectangular(&lines, columns);
            }
        }

        // Where the host sent the scan keeps both its ends.
        let text = card_text(a_stack_with_apis(), 44, PLAIN);
        assert!(
            text.contains(&"          sent on to https://d…t/graphql".to_string()),
            "{text:#?}"
        );
    }

    #[test]
    fn the_columns_of_a_card_fit_the_followed_hosts_too() {
        let mut report = report_with("site.test", vec![detection("React", Frontend, None, 96)]);
        report.apis = Some(vec![api(
            "https://api.site.test/",
            "the page",
            vec![detection("Ruby on Rails", Backend, Some("7.1"), 85)],
        )]);

        assert_eq!(
            card_text(report, 60, PLAIN),
            [
                "Page      https://site.test/",
                "          200 OK",
                "Frontend  React              ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  96%",
                "API       https://api.site.test/",
                "          200 OK, named in the page",
                "Backend   Ruby on Rails 7.1  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░░░  85%",
            ]
        );
    }

    #[test]
    fn evidence_is_listed_for_followed_hosts_as_well() {
        let text = card_text(a_stack_with_apis(), 60, EXPLAINED);

        let at = text
            .iter()
            .position(|line| line.starts_with("Backend   ASP.NET Core"))
            .unwrap();
        assert_eq!(text[at + 1], "            header x-made-with: ASP.NET Core");
    }

    #[test]
    fn a_card_says_when_there_was_no_host_to_follow() {
        let mut report = a_stack();
        report.apis = Some(Vec::new());

        let text = card_text(report, 60, PLAIN);

        assert_eq!(
            text[text.len() - 2..],
            [
                "API       no API host of the site's own is named in its",
                "          code",
            ]
        );
        // And nothing, when following was not asked for.
        let text = card_text(a_stack(), 60, PLAIN);
        assert!(
            !text.iter().any(|line| line.starts_with("API")),
            "{text:#?}"
        );
    }

    #[test]
    fn matches_left_out_at_followed_hosts_are_counted_with_the_rest() {
        let mut report = a_stack_with_apis();
        report.hidden = 1;
        report.apis.as_mut().unwrap()[0].hidden = 2;

        let text = card_text(report, 60, PLAIN);

        assert_eq!(
            text[text.len() - 2..],
            [
                "          3 less likely matches are not shown;",
                "          --min-confidence 0 shows them",
            ]
        );
    }

    #[test]
    fn a_card_is_green_when_only_a_followed_host_showed_something() {
        let mut report = report_with("site.test", Vec::new());
        report.apis = Some(vec![api(
            "https://api.site.test/",
            "the page",
            vec![detection("Express", Backend, None, 61)],
        )]);

        let lines = card_lines(report, 60, PLAIN);

        assert!(lines[0].ends_with(" 1 found ─╮"), "{}", lines[0]);
        assert!(lines.iter().any(|line| line.contains("nothing recognised")));
    }

    #[test]
    fn table_names_the_host_each_technology_was_seen_at() {
        let mut second = report_with("other.test", Vec::new());
        second.technologies = vec![detection("Cloudflare", Cdn, None, 99)];

        let out = table(&[a_stack_with_apis(), second], PLAIN);

        assert_eq!(
            out,
            "\
TARGET      VIA                  CATEGORY  TECHNOLOGY    VERSION  CONFIDENCE  DETAIL
site.test                        Frontend  React         18.2.0   96%
site.test                        Frontend  Next.js                93%
site.test                        Backend   Express                61%
site.test                        Server    nginx         1.25.3   99%
site.test   api.site.test        Backend   ASP.NET Core           85%
site.test   api.site.test        Server    Kestrel                99%
site.test   graphql.site.test    -                                            nothing recognised
site.test   live.site.test:8443  error                                        timed out after 10s (--timeout allows more)
other.test                       CDN       Cloudflare             99%

2 targets scanned: 7 technologies found
"
        );
    }

    #[test]
    fn table_has_no_via_column_when_no_host_was_followed() {
        let mut asked = a_stack();
        asked.apis = Some(Vec::new());

        let out = table(&[asked], PLAIN);

        assert_eq!(
            out.lines().next().unwrap(),
            "TARGET     CATEGORY  TECHNOLOGY  VERSION  CONFIDENCE"
        );
    }

    #[test]
    fn json_holds_what_the_followed_hosts_showed() {
        let out = json(&[a_stack_with_apis(), a_stack()]);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();

        let apis = &parsed[0]["apis"];
        assert_eq!(apis.as_array().unwrap().len(), 3);
        assert_eq!(apis[0]["url"], "https://api.site.test/");
        assert_eq!(apis[0]["named_in"], "main-4f2a91.js");
        assert_eq!(apis[0]["final_url"], "https://api.site.test/");
        assert_eq!(apis[0]["status"], 404);
        assert_eq!(apis[0]["redirects"], 0);
        assert_eq!(apis[0]["redirects_to"], serde_json::Value::Null);
        assert_eq!(apis[0]["address"], "192.0.2.20:443");
        assert_eq!(apis[0]["technologies"][0]["name"], "ASP.NET Core");
        assert_eq!(apis[0]["technologies"][0]["category"], "backend");
        assert_eq!(apis[0]["error"], serde_json::Value::Null);
        assert_eq!(apis[1]["redirects_to"], "https://docs.site.test/graphql");
        assert_eq!(
            apis[2]["error"],
            "timed out after 10s (--timeout allows more)"
        );
        assert_eq!(apis[2]["status"], serde_json::Value::Null);
        // Not asked for is not the same as none found.
        assert_eq!(parsed[1]["apis"], serde_json::Value::Null);
    }

    #[test]
    fn text_from_a_followed_host_cannot_act_on_the_terminal() {
        let mut report = a_stack();
        report.apis = Some(vec![
            Api {
                redirects_to: Some("https://x.test/\x1b[2J".into()),
                ..api(
                    "https://api.site.test/\x1b[2J",
                    "a\x1b[31m.js",
                    vec![detection("Ex\x1b[2Jpress", Backend, Some("4\x07"), 61)],
                )
            },
            Api {
                error: Some("refused\x1b]0;title\x07".into()),
                ..api("https://b.site.test/", "the\rpage", Vec::new())
            },
        ]);

        for out in [
            cards(std::slice::from_ref(&report), 60, EXPLAINED),
            table(std::slice::from_ref(&report), EXPLAINED),
        ] {
            assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
        }
    }

    fn asked(under: Option<&str>, named_in: Option<&str>, status: u16) -> Probed {
        Probed {
            url: format!("https://site.test{}/zss-missing-page", under.unwrap_or("")),
            under: under.map(str::to_string),
            named_in: named_in.map(str::to_string),
            status: Some(status),
            error: None,
        }
    }

    /// The site of `a_stack`, asked for pages that are not there.
    fn a_stack_dug_into() -> Report {
        let mut report = a_stack();
        report.probes = Some(vec![
            asked(None, None, 404),
            asked(Some("/graphql"), Some("main-4f2a91.js"), 400),
            Probed {
                status: None,
                error: Some("timed out after 10s (--timeout allows more)".into()),
                ..asked(Some("/api"), None, 0)
            },
        ]);
        report
    }

    #[test]
    fn card_says_how_the_missing_pages_were_answered() {
        let text = card_text(a_stack_dug_into(), 60, PLAIN);

        assert_eq!(
            text[..8],
            [
                "Page      https://site.test/",
                "          200 OK",
                "Deep      404 Not Found for a missing page",
                "          400 Bad Request for one under /graphql, named",
                "          in main-4f2a91.js",
                "          no answer for one under /api: timed out after",
                "          10s (--timeout allows more)",
                "Frontend  React 18.2.0  ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  96%",
            ]
        );
        // And nothing, when they were not asked for.
        let text = card_text(a_stack(), 60, PLAIN);
        assert!(
            !text.iter().any(|line| line.starts_with("Deep")),
            "{text:#?}"
        );
    }

    #[test]
    fn card_says_how_a_followed_host_answered_a_missing_page() {
        let mut report = a_stack();
        report.apis = Some(vec![Api {
            status: Some(301),
            redirects_to: Some("https://docs.site.test/".into()),
            probes: Some(vec![asked(None, None, 404)]),
            ..api(
                "https://api.site.test/",
                "the page",
                vec![detection("Fastify", Backend, None, 95)],
            )
        }]);

        let text = card_text(report, 60, PLAIN);

        assert_eq!(
            text[6..],
            [
                "API       https://api.site.test/",
                "          301 Moved Permanently, named in the page",
                "          sent on to https://docs.site.test/",
                "          404 Not Found for a missing page",
                "Backend   Fastify       ▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░  95%",
            ]
        );
    }

    #[test]
    fn a_card_with_missing_pages_fits_any_width() {
        let mut report = a_stack_with_apis();
        report.probes = a_stack_dug_into().probes;
        report.apis.as_mut().unwrap()[0].probes = Some(vec![asked(None, None, 404)]);

        for columns in [MIN_CARD_WIDTH, 44, 60, 80, MAX_CARD_WIDTH] {
            for style in [PLAIN, EXPLAINED] {
                let lines = card_lines(report.clone(), columns, style);
                assert_card_is_rectangular(&lines, columns);
            }
        }
    }

    #[test]
    fn table_leaves_the_missing_pages_to_what_they_showed() {
        // A table lists technologies, and the evidence says where each was
        // seen.
        assert_eq!(
            table(&[a_stack_dug_into()], PLAIN),
            table(&[a_stack()], PLAIN)
        );
    }

    #[test]
    fn json_holds_how_the_missing_pages_were_answered() {
        let mut report = a_stack_dug_into();
        report.apis = Some(vec![Api {
            probes: Some(vec![asked(None, None, 404)]),
            ..api("https://api.site.test/", "the page", Vec::new())
        }]);

        let out = json(&[report, a_stack()]);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();

        let probes = &parsed[0]["probes"];
        assert_eq!(probes.as_array().unwrap().len(), 3);
        assert_eq!(
            probes[1],
            serde_json::json!({
                "url": "https://site.test/graphql/zss-missing-page",
                "under": "/graphql",
                "named_in": "main-4f2a91.js",
                "status": 400,
                "error": null,
            })
        );
        assert_eq!(probes[0]["under"], serde_json::Value::Null);
        assert_eq!(
            probes[2]["error"],
            "timed out after 10s (--timeout allows more)"
        );
        assert_eq!(parsed[0]["apis"][0]["probes"][0]["status"], 404);
        // Not asked for is not the same as nothing asked.
        assert_eq!(parsed[1]["probes"], serde_json::Value::Null);
    }

    #[test]
    fn text_about_a_missing_page_cannot_act_on_the_terminal() {
        let mut report = a_stack();
        report.probes = Some(vec![
            asked(Some("/api\x1b[2J"), Some("a\x1b[31m.js"), 404),
            Probed {
                status: None,
                error: Some("refused\x1b]0;title\x07".into()),
                ..asked(None, None, 0)
            },
        ]);

        let out = cards(std::slice::from_ref(&report), 60, EXPLAINED);

        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
    }

    /// Two sites that are known of: one scanned, with something of every
    /// kind to say about it, and one that could not be. A third result is of
    /// a site nothing is known of.
    fn a_scorecard() -> Scorecard {
        let known = Known::parse(
            "known.toml",
            r#"
            [[site]]
            target = "site.test"
            runs = ["React", "Express"]
            unseen = ["Node.js", "nginx"]
            not = ["Vue.js", "WordPress"]

            [[site]]
            target = "down.test"
            runs = ["React"]
            "#,
            &Rules::built_in(),
        )
        .unwrap();
        let mut site = report_with(
            "site.test",
            vec![
                detection("React", Frontend, Some("18.2.0"), 96),
                detection("Vue.js", Frontend, None, 95),
                detection("Cloudflare", Cdn, None, 99),
            ],
        );
        site.apis = Some(vec![api(
            "https://api.site.test/",
            "app.js",
            vec![detection("Node.js", Backend, None, 60)],
        )]);
        let mut down = report_with("down.test", Vec::new());
        down.error = Some("timed out after 10s".into());
        let other = report_with("other.test", Vec::new());
        Scorecard::of(&known, &[site, down, other], &Rules::built_in())
    }

    #[test]
    fn a_scorecard_shows_how_each_technology_did_and_what_calls_for_a_look() {
        let out = scorecard(&a_scorecard(), PLAIN);

        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            [
                "TECHNOLOGY  KNOWN  FOUND  MISSED  UNSEEN  WRONG  UNLISTED",
                "React           1      1       -       -      -         -",
                "Vue.js          0      0       -       -      1         -",
                "Express         1      0       1       -      -         -",
                "Node.js         1      1       -       -      -         -",
                "nginx           1      0       -       1      -         -",
                "Cloudflare      0      0       -       -      -         1",
                "",
                "RESULT    TARGET     VIA            TECHNOLOGY  CONFIDENCE  DETAIL",
                "missed    site.test                 Express",
                "wrong     site.test                 Vue.js      95%",
                "now seen  site.test  api.site.test  Node.js     60%",
                "error     down.test                                         timed out after 10s",
                "",
                "1 of 2 sites in known.toml scored; 1 result is of a site it does not name",
                "2 of 4 known technologies found (50%)",
                "1 that should show was missed, and 1 was out of sight as marked",
                "1 of 2 known not to be there was found",
                "1 marked unseen was found: `runs` is the place for what shows",
                "1 was found that the file says nothing about (--explain lists them)",
            ]
        );
    }

    #[test]
    fn an_explained_scorecard_lists_the_rest_with_the_evidence() {
        let out = scorecard(&a_scorecard(), EXPLAINED);

        let results: Vec<&str> = out
            .lines()
            .skip_while(|line| !line.starts_with("RESULT"))
            .take_while(|line| !line.is_empty())
            .collect();
        assert_eq!(
            results,
            [
                "RESULT    TARGET     VIA            TECHNOLOGY  CONFIDENCE  DETAIL",
                "missed    site.test                 Express",
                "wrong     site.test                 Vue.js      95%         header x-made-with: Vue.js",
                "now seen  site.test  api.site.test  Node.js     60%         header x-made-with: Node.js",
                "unseen    site.test                 nginx",
                "unlisted  site.test                 Cloudflare  99%         header x-made-with: Cloudflare",
                "error     down.test                                         timed out after 10s",
            ]
        );
        assert!(
            out.ends_with("1 was found that the file says nothing about\n"),
            "{out}"
        );
    }

    #[test]
    fn a_scorecard_with_nothing_to_look_at_is_the_tallies_and_the_sums() {
        let known = Known::parse(
            "known.toml",
            "[[site]]\ntarget = \"site.test\"\nruns = [\"React\"]\nnot = [\"Vue.js\"]\n",
            &Rules::built_in(),
        )
        .unwrap();
        let report = report_with("site.test", vec![detection("React", Frontend, None, 96)]);
        let card = Scorecard::of(&known, &[report], &Rules::built_in());

        assert_eq!(
            scorecard(&card, PLAIN),
            "TECHNOLOGY  KNOWN  FOUND  MISSED  UNSEEN  WRONG  UNLISTED\n\
             React           1      1       -       -      -         -\n\
             \n\
             1 of 1 sites in known.toml scored\n\
             1 of 1 known technologies found (100%)\n\
             0 that should show were missed, and 0 were out of sight as marked\n\
             0 of 1 known not to be there were found\n"
        );
    }

    #[test]
    fn a_scorecard_of_no_scan_says_only_that() {
        let known = Known::parse(
            "known.toml",
            "[[site]]\ntarget = \"down.test\"\nruns = [\"React\"]\n",
            &Rules::built_in(),
        )
        .unwrap();
        let mut down = report_with("down.test", Vec::new());
        down.error = Some("timed out after 10s".into());
        let card = Scorecard::of(&known, &[down], &Rules::built_in());

        assert_eq!(
            scorecard(&card, PLAIN),
            "RESULT  TARGET     TECHNOLOGY  DETAIL\n\
             error   down.test              timed out after 10s\n\
             \n\
             0 of 1 sites in known.toml scored\n"
        );
    }

    #[test]
    fn a_scorecard_shows_every_error_and_says_what_was_left_out() {
        let known = Known::parse(
            "known.toml",
            "[[site]]\ntarget = \"site.test\"\nruns = [\"React\"]\n",
            &Rules::built_in(),
        )
        .unwrap();
        let site = || report_with("site.test", vec![detection("React", Frontend, None, 96)]);
        let mut broken = report_with("kept/broken.json", Vec::new());
        broken.error = Some("not a snapshot: EOF while parsing a value".into());
        let card = Scorecard::of(&known, &[site(), broken, site()], &Rules::built_in());

        assert_eq!(
            scorecard(&card, PLAIN),
            "TECHNOLOGY  KNOWN  FOUND  MISSED  UNSEEN  WRONG  UNLISTED\n\
             React           1      1       -       -      -         -\n\
             \n\
             RESULT  TARGET            TECHNOLOGY  DETAIL\n\
             error   kept/broken.json              not a snapshot: EOF while parsing a value\n\
             \n\
             1 of 1 sites in known.toml scored; 1 result is of a site it does not name; \
             1 result repeats a site and was left out\n\
             1 of 1 known technologies found (100%)\n\
             0 that should show were missed, and 0 were out of sight as marked\n\
             0 of 0 known not to be there were found\n"
        );

        let parsed: serde_json::Value = serde_json::from_str(&scorecard_json(&card)).unwrap();
        assert_eq!(parsed["repeated"], 1);
        assert_eq!(
            parsed["failed"],
            serde_json::json!([{
                "target": "kept/broken.json",
                "error": "not a snapshot: EOF while parsing a value",
            }])
        );
    }

    #[test]
    fn a_scorecard_is_coloured_where_it_falls_short() {
        let style = Style {
            color: true,
            ..PLAIN
        };
        let out = scorecard(&a_scorecard(), style);

        // What fell short is red, what did better green, and no line ends
        // in padding.
        assert!(out.contains("\x1b[31mmissed\x1b[0m"), "{out:?}");
        assert!(out.contains("\x1b[31mwrong\x1b[0m"), "{out:?}");
        assert!(out.contains("\x1b[32mnow seen\x1b[0m"), "{out:?}");
        assert!(out.lines().all(|line| !line.ends_with(' ')), "{out:?}");
        assert!(!scorecard(&a_scorecard(), PLAIN).contains('\x1b'));
    }

    #[test]
    fn a_scorecard_cannot_act_on_the_terminal() {
        let mut card = a_scorecard();
        card.file = "known\x1b[2J.toml".into();
        for judged in &mut card.findings {
            judged.evidence = vec!["header server: x\x1b]0;title\x07".into()];
            judged.via = judged.via.as_ref().map(|via| format!("{via}\x1b[31m"));
        }
        card.unscored[0].error = "refused\r\nwrong  site.test  PHP".into();

        let out = scorecard(&card, EXPLAINED);

        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
        // Nothing a server sent can start a row of its own.
        assert_eq!(
            out.lines().filter(|line| line.starts_with("wrong")).count(),
            1
        );
    }

    #[test]
    fn a_scorecard_as_json_holds_every_finding() {
        let out = scorecard_json(&a_scorecard());
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();

        assert_eq!(parsed["file"], "known.toml");
        assert_eq!(
            (&parsed["sites"], &parsed["scored"]),
            (&2.into(), &1.into())
        );
        assert_eq!(parsed["unnamed"], 1);
        assert_eq!(
            parsed["unscored"],
            serde_json::json!([{"target": "down.test", "error": "timed out after 10s"}])
        );
        assert_eq!(
            parsed["totals"],
            serde_json::json!({
                "known": 4, "found": 2, "missed": 1, "unseen": 1, "now_seen": 1,
                "ruled_out": 2, "wrong": 1, "unlisted": 1,
            })
        );
        assert_eq!(
            parsed["technologies"][0],
            serde_json::json!({
                "name": "React", "category": "frontend", "known": 1, "found": 1,
                "missed": 0, "unseen": 0, "wrong": 0, "unlisted": 0,
            })
        );
        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 6);
        assert_eq!(
            findings[2],
            serde_json::json!({
                "target": "site.test",
                "technology": "Node.js",
                "verdict": "now_seen",
                "confidence": 60,
                "via": "api.site.test",
                "evidence": ["header x-made-with: Node.js"],
            })
        );
        assert_eq!(findings[1]["verdict"], "missed");
        assert_eq!(findings[1]["confidence"], serde_json::Value::Null);
        assert!(out.ends_with("}\n"));
    }

    #[test]
    fn the_scripts_that_were_read_are_counted_under_the_page() {
        let mut report = report_with("site.test", vec![]);
        let line = |report: &Report| card_text(report.clone(), 60, PLAIN)[1].trim().to_string();

        report.scripts = None;
        assert_eq!(line(&report), "200 OK");
        report.scripts = Some(ScriptsRead { listed: 0, read: 0 });
        assert_eq!(line(&report), "200 OK");
        report.scripts = Some(ScriptsRead { listed: 1, read: 1 });
        assert_eq!(line(&report), "200 OK, 1 script read");
        report.scripts = Some(ScriptsRead { listed: 7, read: 7 });
        assert_eq!(line(&report), "200 OK, 7 scripts read");
        report.scripts = Some(ScriptsRead {
            listed: 41,
            read: 16,
        });
        assert_eq!(line(&report), "200 OK, 16 of 41 scripts read");
        report.scripts = Some(ScriptsRead { listed: 1, read: 0 });
        assert_eq!(line(&report), "200 OK, 0 of 1 scripts read");

        report.redirects = 2;
        report.scripts = Some(ScriptsRead { listed: 3, read: 3 });
        assert_eq!(line(&report), "200 OK, after 2 redirects, 3 scripts read");
    }
}
