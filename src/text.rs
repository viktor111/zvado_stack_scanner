//! Making untrusted text safe to print, and fitting it into terminal columns.
//!
//! Certificate fields and target names are chosen by whoever runs the server
//! being scanned, so nothing here assumes they are short, ASCII or printable.

use std::borrow::Cow;

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Stands in for a character that must not reach the terminal.
const REPLACEMENT: char = '\u{fffd}';

/// Most characters in a row that take up no column. Writing has a few on
/// one letter: accents, the joiners inside an emoji, the tags that make a
/// flag. Text made of them without end would be megabytes that fit in any
/// width.
const MAX_UNSEEN: usize = 8;

/// Replaces the characters that would let text act on a terminal instead of
/// being shown by it: control characters (escape, newline, tab and the rest)
/// and the marks that reorder surrounding text. Characters that take up no
/// column are dropped where there are more in a row than writing has.
pub fn clean(text: &str) -> String {
    thinned(text)
        .chars()
        .map(|c| {
            if acts_on_a_terminal(c) {
                REPLACEMENT
            } else {
                c
            }
        })
        .collect()
}

/// Several lines of text, each made safe to print as [`clean`] makes one.
pub fn clean_lines(text: &str) -> String {
    let lines: Vec<String> = text
        .lines()
        .map(|line| clean(&line.replace('\t', "    ")))
        .collect();
    lines.join("\n")
}

/// Whether `c` is acted on by a terminal, where another character is shown.
pub fn acts_on_a_terminal(c: char) -> bool {
    c.is_control() || reorders_text(c)
}

fn reorders_text(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// `text` without the characters that take up no column, past the first
/// [`MAX_UNSEEN`] of each run of them.
fn thinned(text: &str) -> Cow<'_, str> {
    /// Says of each character in turn whether it is kept.
    fn keeper() -> impl FnMut(char) -> bool {
        let mut unseen = 0;
        move |c| {
            unseen = match c.width() {
                Some(0) => unseen + 1,
                _ => 0,
            };
            unseen <= MAX_UNSEEN
        }
    }
    if text.chars().all(keeper()) {
        return Cow::Borrowed(text);
    }
    let mut kept = keeper();
    Cow::Owned(text.chars().filter(|c| kept(*c)).collect())
}

/// Columns `text` takes up in a terminal.
pub fn width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// `text` followed by spaces up to `columns`.
pub fn pad(text: &str, columns: usize) -> String {
    let spaces = columns.saturating_sub(width(text));
    format!("{text}{}", " ".repeat(spaces))
}

/// `text` if it fits in `columns`, else its start followed by an ellipsis.
pub fn truncate(text: &str, columns: usize) -> String {
    let text = thinned(text);
    if width(&text) <= columns {
        return text.into_owned();
    }
    if columns == 0 {
        return String::new();
    }
    format!("{}…", start(&text, columns - 1))
}

/// Like [`truncate`], but keeps both ends of `text`.
pub fn shorten_middle(text: &str, columns: usize) -> String {
    let text = thinned(text);
    if width(&text) <= columns {
        return text.into_owned();
    }
    if columns == 0 {
        return String::new();
    }
    let kept = columns - 1;
    format!(
        "{}…{}",
        start(&text, kept.div_ceil(2)),
        end(&text, kept / 2)
    )
}

/// Most characters that are looked at for filling `columns`. Characters are
/// measured one by one to find about where to cut, and what they come to
/// together is measured again for each one taken off after that. The two
/// do not always agree, and text that sets them far apart would have the
/// whole of it measured once for every character in it.
fn most(columns: usize) -> usize {
    (MAX_UNSEEN + 1) * (columns + 1)
}

/// The longest prefix of `text` no wider than `columns`.
fn start(text: &str, columns: usize) -> &str {
    let mut used = 0;
    let mut cut = text.len();
    for (count, (index, c)) in text.char_indices().enumerate() {
        used += c.width().unwrap_or(1);
        if used > columns || count >= most(columns) {
            cut = index;
            break;
        }
    }
    // Characters can combine into something wider than their parts.
    let mut prefix = &text[..cut];
    while width(prefix) > columns {
        let last = prefix.chars().next_back().map_or(0, char::len_utf8);
        prefix = &prefix[..prefix.len() - last];
    }
    prefix
}

/// The longest suffix of `text` no wider than `columns`.
fn end(text: &str, columns: usize) -> &str {
    let mut used = 0;
    let mut cut = 0;
    for (count, (index, c)) in text.char_indices().rev().enumerate() {
        used += c.width().unwrap_or(1);
        if used > columns || count >= most(columns) {
            cut = index + c.len_utf8();
            break;
        }
    }
    let mut suffix = &text[cut..];
    while width(suffix) > columns {
        let first = suffix.chars().next().map_or(0, char::len_utf8);
        suffix = &suffix[first..];
    }
    suffix
}

/// Breaks `text` at whitespace into lines no wider than `columns`. A word
/// wider than a whole line is split across lines.
pub fn wrap(text: &str, columns: usize) -> Vec<String> {
    let columns = columns.max(1);
    let text = thinned(text);
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split_whitespace() {
        let word_width = width(word);
        let gap = usize::from(used > 0);
        if used + gap + word_width <= columns {
            let line = lines.last_mut().expect("lines is never empty");
            line.push_str(&" ".repeat(gap));
            line.push_str(word);
            used += gap + word_width;
            continue;
        }
        if used > 0 {
            lines.push(String::new());
            used = 0;
        }
        for c in word.chars() {
            let char_width = c.width().unwrap_or(1);
            if used > 0 && used + char_width > columns {
                lines.push(String::new());
                used = 0;
            }
            lines.last_mut().expect("lines is never empty").push(c);
            used += char_width;
        }
        // Characters can combine into something wider than their parts,
        // which leaves the last line of the word wider than it was counted.
        used = width(lines.last().expect("lines is never empty"));
    }
    if lines.iter().all(|line| width(line) <= columns) {
        return lines;
    }
    lines
        .into_iter()
        .flat_map(|line| split(line, columns))
        .collect()
}

/// `line` in pieces no wider than `columns`, as far as one character is not
/// wider than that by itself.
fn split(line: String, columns: usize) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut rest = line.as_str();
    while width(rest) > columns {
        let mut piece = start(rest, columns);
        if piece.is_empty() {
            let first = rest.chars().next().map_or(0, char::len_utf8);
            piece = &rest[..first];
        }
        pieces.push(piece.to_string());
        rest = &rest[piece.len()..];
    }
    if !rest.is_empty() || pieces.is_empty() {
        pieces.push(rest.to_string());
    }
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_replaces_what_a_terminal_would_act_on() {
        assert_eq!(clean("a\x1b[2Jb"), "a\u{fffd}[2Jb");
        assert_eq!(
            clean("row one\nrow\ttwo\r"),
            "row one\u{fffd}row\u{fffd}two\u{fffd}"
        );
        assert_eq!(clean("del\x7f c1\u{9b}31m"), "del\u{fffd} c1\u{fffd}31m");
        assert_eq!(
            clean("abc\u{202e}dcba\u{2066}x"),
            "abc\u{fffd}dcba\u{fffd}x"
        );
    }

    #[test]
    fn clean_keeps_ordinary_text() {
        for text in [
            "example.com",
            "*.münchen.de",
            "株式会社テスト",
            "O'Brien & Sons, Inc.",
        ] {
            assert_eq!(clean(text), text);
        }
    }

    #[test]
    fn clean_keeps_what_writing_puts_on_one_letter() {
        for text in [
            // A letter with two accents, a family, a flag, a keycap, Thai.
            "e\u{301}\u{323}",
            "👨\u{200d}👩\u{200d}👧\u{200d}👦",
            "🏴\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}",
            "1\u{fe0f}\u{20e3}",
            "ที่นี่",
        ] {
            assert_eq!(clean(text), text);
            assert_eq!(truncate(text, 40), text);
        }
    }

    #[test]
    fn characters_that_take_no_column_are_not_kept_without_end() {
        let joiners = "\u{200d}".repeat(700_000);
        let unseen = format!("a{joiners}b{joiners}");
        let kept = format!("a{0}b{0}", "\u{200d}".repeat(MAX_UNSEEN));

        assert_eq!(clean(&unseen), kept);
        // Megabytes of them fit in any width, and would be printed as that.
        assert_eq!(truncate(&unseen, 80), kept);
        assert_eq!(shorten_middle(&unseen, 80), kept);
        assert_eq!(wrap(&unseen, 80), [kept.as_str()]);
        assert_eq!(
            clean_lines(&format!("{unseen}\n{unseen}")),
            format!("{kept}\n{kept}")
        );

        let accents = format!("e{}", "\u{301}".repeat(1000));
        assert_eq!(clean(&accents).chars().count(), 1 + MAX_UNSEEN);
    }

    #[test]
    fn text_is_shortened_in_time_whatever_it_is_made_of() {
        // Characters that are one column wide by themselves and two as a
        // pair, followed by ones that take none: every character that is
        // taken off leaves the rest to be measured again.
        let pairs = "\u{263a}\u{fe0f}".repeat(60);
        for filler in ["\u{200d}", "\u{1}", "\u{301}", "x\u{200d}"] {
            let text = format!("{pairs}{}", filler.repeat(700_000));
            let started = std::time::Instant::now();
            for columns in [0, 1, 39, 80] {
                assert!(width(&truncate(&text, columns)) <= columns);
                assert!(width(&shorten_middle(&text, columns)) <= columns);
                let reversed: String = text.chars().rev().collect();
                assert!(width(&shorten_middle(&reversed, columns)) <= columns);
            }
            assert!(wrap(&text, 80).iter().all(|line| width(line) <= 80));
            let taken = started.elapsed();
            assert!(taken.as_secs() < 5, "{filler:?} took {taken:?}");
        }
    }

    #[test]
    fn clean_lines_keeps_the_lines_and_nothing_a_terminal_acts_on() {
        assert_eq!(
            clean_lines(
                "TOML parse error at line 2\r\n  |\n2 | \tpattern = \"\x1b]0;x\x07\x1b[2J\"\n"
            ),
            "TOML parse error at line 2\n  |\n2 |     pattern = \"\u{fffd}]0;x\u{fffd}\u{fffd}[2J\""
        );
        assert_eq!(clean_lines("one line"), "one line");
        assert_eq!(clean_lines(""), "");
    }

    #[test]
    fn wrap_keeps_to_the_width_where_characters_widen_each_other() {
        // A heart and a keycap are each wider than their parts add up to.
        let word = "\u{2764}\u{fe0f}1\u{fe0f}\u{20e3}".repeat(40);
        for columns in [1, 2, 3, 7, 20, 76] {
            let lines = wrap(&format!("see {word} here"), columns);
            for line in &lines {
                assert!(
                    width(line) <= columns.max(2),
                    "{line:?} is wider than {columns}"
                );
            }
            // Nothing of the text is lost to the breaking.
            assert_eq!(lines.concat().replace(' ', ""), format!("see{word}here"));
        }
    }

    #[test]
    fn width_counts_columns_not_characters() {
        assert_eq!(width("abc"), 3);
        assert_eq!(width("株式会社"), 8);
        assert_eq!(width("e\u{301}"), 1);
    }

    #[test]
    fn pad_fills_to_the_column() {
        assert_eq!(pad("ab", 5), "ab   ");
        assert_eq!(pad("株式", 5), "株式 ");
        assert_eq!(pad("abcdef", 3), "abcdef");
    }

    #[test]
    fn truncate_never_exceeds_the_columns() {
        assert_eq!(truncate("example.com", 11), "example.com");
        assert_eq!(truncate("example.com", 8), "example…");
        assert_eq!(truncate("株式会社テスト", 8), "株式会…");
        assert_eq!(truncate("株式会社テスト", 7), "株式会…");
        assert_eq!(truncate("abc", 0), "");
        for columns in 0..20 {
            assert!(width(&truncate("a株b式c会d社e", columns)) <= columns);
        }
    }

    #[test]
    fn shorten_middle_keeps_both_ends() {
        assert_eq!(shorten_middle("0123456789", 10), "0123456789");
        assert_eq!(shorten_middle("0123456789", 7), "012…789");
        assert_eq!(shorten_middle("0123456789", 6), "012…89");
        for columns in 0..12 {
            assert!(width(&shorten_middle("株式会社テスト証明書", columns)) <= columns);
        }
    }

    #[test]
    fn wrap_breaks_at_spaces() {
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(wrap("  spaced   out  ", 20), ["spaced out"]);
        assert_eq!(wrap("", 4), [""]);
    }

    #[test]
    fn wrap_splits_words_wider_than_a_line() {
        assert_eq!(wrap("ab cdefghij k", 4), ["ab", "cdef", "ghij", "k"]);
        assert_eq!(wrap("株式会社", 5), ["株式", "会社"]);
    }

    #[test]
    fn wrap_handles_a_huge_word_quickly() {
        let lines = wrap(&"x".repeat(2_000_000), 76);
        assert_eq!(lines.len(), 2_000_000_usize.div_ceil(76));
    }
}
