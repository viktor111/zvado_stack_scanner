//! Rendering of scan reports as cards, a table, or JSON.
//!
//! Cards and tables are read in a terminal, and much of what they show was
//! chosen by the server that was scanned. All text is therefore passed through
//! [`clean`] before it is laid out, and laid out by the columns it occupies
//! rather than by its length.

use crate::detect::Detection;
use crate::scan::{Report, ScriptsRead, status_line};
use crate::text::{clean, pad, shorten_middle, truncate, width, wrap};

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
    } else if report.technologies.is_empty() {
        (Tone::Fair, "nothing found".to_string())
    } else {
        (Tone::Good, format!("{} found", report.technologies.len()))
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

    if report.technologies.is_empty() {
        rows.push(row("Stack", vec![plain("nothing recognised")]));
    }
    let columns = Columns::for_card(&report.technologies, room);
    let mut category = None;
    for detection in &report.technologies {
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

    if report.hidden > 0 {
        let hint = match report.hidden {
            1 => "1 less likely match is not shown; --min-confidence 0 shows it".to_string(),
            count => {
                format!("{count} less likely matches are not shown; --min-confidence 0 shows them")
            }
        };
        rows.extend(wrapped_rows("", &hint, room, Paint::Dim));
    }
    for note in &report.notes {
        rows.extend(wrapped_rows("Note", note, room, Paint::Plain));
    }
    rows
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
    fn for_card(detections: &[Detection], room: usize) -> Self {
        let wanted = detections
            .iter()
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

/// One row per technology found, per note on a target, and per target that
/// has nothing to show.
pub fn table(reports: &[Report], style: Style) -> String {
    const CATEGORY_COLUMN: usize = 1;
    const CONFIDENCE_COLUMN: usize = 4;

    /// What a row stands for, which decides its colours.
    #[derive(Clone, Copy)]
    enum Kind {
        Found(u8),
        Note,
        Nothing,
        Error,
    }

    let mut rows: Vec<(Kind, Vec<String>)> = Vec::new();
    for report in reports {
        let target = clean(&report.target);
        let blank = String::new;
        if let Some(error) = &report.error {
            rows.push((
                Kind::Error,
                vec![
                    target,
                    "error".into(),
                    blank(),
                    blank(),
                    blank(),
                    clean(error),
                ],
            ));
            continue;
        }
        if report.technologies.is_empty() {
            rows.push((
                Kind::Nothing,
                vec![
                    target.clone(),
                    "-".into(),
                    blank(),
                    blank(),
                    blank(),
                    "nothing recognised".into(),
                ],
            ));
        }
        for detection in &report.technologies {
            let detail = if style.explain {
                clean(&detection.evidence.join("; "))
            } else {
                blank()
            };
            rows.push((
                Kind::Found(detection.confidence),
                vec![
                    target.clone(),
                    detection.category.label().to_string(),
                    clean(&detection.name),
                    clean(detection.version.as_deref().unwrap_or_default()),
                    format!("{}%", detection.confidence),
                    detail,
                ],
            ));
        }
        for note in &report.notes {
            rows.push((
                Kind::Note,
                vec![
                    target.clone(),
                    "note".into(),
                    blank(),
                    blank(),
                    blank(),
                    clean(note),
                ],
            ));
        }
    }

    let mut headers = vec!["TARGET", "CATEGORY", "TECHNOLOGY", "VERSION", "CONFIDENCE"];
    let detailed = rows
        .iter()
        .any(|(_, cells)| cells.last().is_some_and(|detail| !detail.is_empty()));
    if detailed {
        headers.push("DETAIL");
    }

    let mut widths: Vec<usize> = headers.iter().map(|header| width(header)).collect();
    for (_, cells) in &rows {
        for (column, cell) in widths.iter_mut().zip(cells) {
            *column = (*column).max(width(cell));
        }
    }

    let mut out = String::new();
    let mut line = |cells: &[&str], kind: Option<Kind>| {
        let mut text = String::new();
        for (i, (cell, &column)) in cells.iter().zip(&widths).enumerate() {
            if i > 0 {
                text.push_str("  ");
            }
            let paint = match kind {
                Some(Kind::Error) if i == CATEGORY_COLUMN => Paint::Tone(Tone::Bad),
                Some(Kind::Note) if i == CATEGORY_COLUMN => Paint::Tone(Tone::Fair),
                Some(Kind::Found(confidence)) if i == CONFIDENCE_COLUMN => {
                    Tone::of(confidence).map_or(Paint::Plain, Paint::Tone)
                }
                _ => Paint::Plain,
            };
            // Padding stays outside the colour, so that what trails the last
            // cell of a line can be trimmed.
            text.push_str(&paint.apply(cell, style.color));
            text.push_str(&" ".repeat(column - width(cell)));
        }
        out.push_str(text.trim_end());
        out.push('\n');
    };

    line(&headers, None);
    for (kind, cells) in &rows {
        let cells: Vec<&str> = cells.iter().map(String::as_str).collect();
        line(&cells, Some(*kind));
    }
    out.push('\n');
    out.push_str(&summary(reports, style.replayed));
    out
}

pub fn json(reports: &[Report]) -> String {
    let mut out = serde_json::to_string_pretty(reports).expect("reports serialize to JSON");
    out.push('\n');
    out
}

fn summary(reports: &[Report], replayed: bool) -> String {
    let count = |number: usize, one: &str, many: &str| match number {
        1 => format!("1 {one}"),
        _ => format!("{number} {many}"),
    };
    let found: usize = reports.iter().map(|r| r.technologies.len()).sum();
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
    use crate::testing::{detection, report_with};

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
