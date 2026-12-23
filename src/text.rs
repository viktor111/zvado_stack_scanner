//! Making untrusted text safe to print, and fitting it into terminal columns.
//!
//! Certificate fields and target names are chosen by whoever runs the server
//! being scanned, so nothing here assumes they are short, ASCII or printable.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Stands in for a character that must not reach the terminal.
const REPLACEMENT: char = '\u{fffd}';

/// Replaces the characters that would let text act on a terminal instead of
/// being shown by it: control characters (escape, newline, tab and the rest)
/// and the marks that reorder surrounding text.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || reorders_text(c) {
                REPLACEMENT
            } else {
                c
            }
        })
        .collect()
}

fn reorders_text(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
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
    if width(text) <= columns {
        return text.to_string();
    }
    if columns == 0 {
        return String::new();
    }
    format!("{}…", start(text, columns - 1))
}

/// Like [`truncate`], but keeps both ends of `text`.
pub fn shorten_middle(text: &str, columns: usize) -> String {
    if width(text) <= columns {
        return text.to_string();
    }
    if columns == 0 {
        return String::new();
    }
    let kept = columns - 1;
    format!("{}…{}", start(text, kept.div_ceil(2)), end(text, kept / 2))
}

/// The longest prefix of `text` no wider than `columns`.
fn start(text: &str, columns: usize) -> &str {
    let mut used = 0;
    let mut cut = text.len();
    for (index, c) in text.char_indices() {
        used += c.width().unwrap_or(0);
        if used > columns {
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
    for (index, c) in text.char_indices().rev() {
        used += c.width().unwrap_or(0);
        if used > columns {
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
            let char_width = c.width().unwrap_or(0);
            if used > 0 && used + char_width > columns {
                lines.push(String::new());
                used = 0;
            }
            lines.last_mut().expect("lines is never empty").push(c);
            used += char_width;
        }
    }
    lines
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
