//! Reading an HTML page for what the rules and the fetcher need from it.

use std::collections::HashSet;

use std::borrow::Cow;

use reqwest::Url;

/// What a page says about itself and what it loads.
#[derive(Debug, Default, PartialEq)]
pub struct Page {
    /// Name, in lower case, and content of the `<meta>` tags.
    pub metas: Vec<(String, String)>,
    /// Addresses of the scripts the page loads, as written in it and without
    /// repeats: those of its script tags, then those it asks the browser to
    /// load ahead of time.
    pub scripts: Vec<String>,
    /// The text of the scripts written into the page itself.
    pub inline: Vec<String>,
    /// What the page says relative addresses start from, when it says.
    pub base: Option<String>,
}

impl Page {
    pub fn parse(html: &str) -> Self {
        let mut page = Page::default();
        let mut preloaded = Vec::new();
        let mut based = false;
        let mut reader = Reader {
            html,
            at: 0,
            foreign: 0,
        };
        while let Some(tag) = reader.next_tag() {
            match tag.name {
                Name::Meta => {
                    if let (Some(name), Some(content)) = (tag.get(NAME), tag.get(CONTENT)) {
                        page.metas
                            .push((name.trim().to_lowercase(), content.trim().to_string()));
                    }
                }
                Name::Script => match tag.get(SRC) {
                    Some(address) => page.scripts.extend(written(&address)),
                    None => {
                        let kind = tag.get(TYPE);
                        if is_javascript(kind.as_deref()) && !tag.text.trim().is_empty() {
                            page.inline.push(plain(tag.text).into_owned());
                        }
                    }
                },
                Name::Link => {
                    let rel = tag.get(REL).unwrap_or_default();
                    let is = |kind: &str| {
                        rel.split_ascii_whitespace()
                            .any(|word| word.eq_ignore_ascii_case(kind))
                    };
                    let script = tag
                        .get(AS)
                        .is_some_and(|what| what.eq_ignore_ascii_case("script"));
                    if (is("modulepreload") || (is("preload") && script))
                        && let Some(address) = tag.get(HREF)
                    {
                        preloaded.extend(written(&address));
                    }
                }
                Name::Base => {
                    // The first one that says where is the one that counts.
                    if !based && let Some(address) = tag.get(HREF) {
                        based = true;
                        page.base = written(&address);
                    }
                }
            }
        }

        let mut seen = HashSet::new();
        page.scripts.append(&mut preloaded);
        page.scripts.retain(|address| seen.insert(address.clone()));
        page
    }

    /// The scripts' addresses in full, for a page fetched from `page_url`,
    /// in the order of `scripts` and without repeats. Addresses that are not
    /// `http` or `https` are left out.
    pub fn script_urls(&self, page_url: &Url) -> Vec<Url> {
        let base = self
            .base
            .as_deref()
            .and_then(|base| page_url.join(base).ok())
            .filter(|base| matches!(base.scheme(), "http" | "https"));
        let base = base.as_ref().unwrap_or(page_url);

        let mut seen = HashSet::new();
        self.scripts
            .iter()
            .filter_map(|address| {
                let mut url = base.join(address).ok()?;
                url.set_fragment(None);
                matches!(url.scheme(), "http" | "https").then_some(url)
            })
            .filter(|url| seen.insert(url.clone()))
            .collect()
    }
}

/// An address as it is written in a tag, when one is.
fn written(address: &str) -> Option<String> {
    let address = address.trim();
    (!address.is_empty()).then(|| address.to_string())
}

/// The tags that are read. Everything else on a page is passed over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    Meta,
    Script,
    Link,
    Base,
}

/// The attributes that are read, each by its place in [`Tag::attributes`].
const ATTRIBUTES: [&str; 7] = ["name", "content", "src", "href", "rel", "as", "type"];
const NAME: usize = 0;
const CONTENT: usize = 1;
const SRC: usize = 2;
const HREF: usize = 3;
const REL: usize = 4;
const AS: usize = 5;
const TYPE: usize = 6;

/// A start tag, with those of its attributes that are read.
struct Tag<'a> {
    name: Name,
    /// The value of each of [`ATTRIBUTES`] as it is written, for those the
    /// tag has. Where a tag repeats an attribute, the first is the one it
    /// has, as in a browser.
    attributes: [Option<&'a str>; ATTRIBUTES.len()],
    /// What a script holds, as it is written.
    text: &'a str,
}

impl Tag<'_> {
    /// The value of the attribute at `place`, when the tag has it.
    fn get(&self, place: usize) -> Option<Cow<'_, str>> {
        self.attributes[place].map(unescaped)
    }
}

/// Reads a page for its tags, one after the other, the way the first stage
/// of a browser's parser does, and builds nothing from them.
///
/// A browser goes on to build a tree, and a tree can be made to cost far
/// more than the page that describes it: a few kilobytes of unclosed tags,
/// repeated, grow into gigabytes. Nothing that is looked for here needs the
/// tree. What is read takes one pass, and what is kept is part of the page.
struct Reader<'a> {
    html: &'a str,
    /// How far the page has been read, in bytes. Always between characters:
    /// it only ever stops at an ASCII one, or at the end.
    at: usize,
    /// How many `<svg>` and `<math>` elements this place is inside of. What
    /// is in them is not HTML, and there a tag that is written as closing
    /// itself does: an icon's `<title/>` is empty, where in HTML it would
    /// take the rest of the page for its text.
    foreign: usize,
}

impl<'a> Reader<'a> {
    /// The next start tag that is one of those read. Comments, end tags and
    /// the text of elements that hold no tags are passed over.
    fn next_tag(&mut self) -> Option<Tag<'a>> {
        loop {
            self.at += self.rest().iter().position(|&byte| byte == b'<')?;
            let after = self.rest().get(1).copied()?;
            match after {
                b'!' if self.rest().starts_with(b"<!--") => self.comment(),
                // A doctype, or what a browser reads as a comment.
                b'!' | b'?' => self.past(b'>'),
                b'/' => match self.rest().get(2).copied() {
                    Some(letter) if letter.is_ascii_alphabetic() => {
                        self.at += 2;
                        let (name, ..) = self.tag()?;
                        if let Some("svg" | "math") = lowered(name, &mut [0; 9]) {
                            self.foreign = self.foreign.saturating_sub(1);
                        }
                    }
                    Some(b'>') => self.at += 3,
                    _ => self.past(b'>'),
                },
                letter if letter.is_ascii_alphabetic() => {
                    self.at += 1;
                    let (name, attributes, closed) = self.tag()?;
                    let empty = closed && self.foreign > 0;
                    let name = match lowered(name, &mut [0; 9]) {
                        Some("meta") => Name::Meta,
                        Some("script") => Name::Script,
                        Some("link") => Name::Link,
                        Some("base") => Name::Base,
                        Some("svg" | "math") => {
                            self.foreign += usize::from(!closed);
                            continue;
                        }
                        // What these hold is text to a browser, whatever it
                        // looks like, up to the tag that ends them.
                        Some(
                            text @ ("title" | "textarea" | "style" | "xmp" | "iframe" | "noembed"
                            | "noframes" | "noscript"),
                        ) if !empty => {
                            self.at = self.end_tag(text, self.at);
                            continue;
                        }
                        Some("plaintext") if !empty => return None,
                        _ => continue,
                    };
                    let text = match name {
                        Name::Script if !empty => self.script(),
                        _ => "",
                    };
                    return Some(Tag {
                        name,
                        attributes,
                        text,
                    });
                }
                // A `<` that opens nothing.
                _ => self.at += 1,
            }
        }
    }

    fn rest(&self) -> &'a [u8] {
        &self.html.as_bytes()[self.at..]
    }

    /// Moves past the next `byte`, or to the end where there is none.
    fn past(&mut self, byte: u8) {
        self.at = match self.rest().iter().position(|&found| found == byte) {
            Some(found) => self.at + found + 1,
            None => self.html.len(),
        };
    }

    /// Moves past the comment that starts here.
    fn comment(&mut self) {
        self.at += 4;
        // `<!-->` and `<!--->` are comments already ended.
        for ended in [&b">"[..], b"->"] {
            if self.rest().starts_with(ended) {
                self.at += ended.len();
                return;
            }
        }
        let rest = self.rest();
        let mut from = 0;
        while let Some(dashes) = find(rest, from, b"--") {
            match rest.get(dashes + 2..) {
                Some([b'>', ..]) => {
                    self.at += dashes + 3;
                    return;
                }
                Some([b'!', b'>', ..]) => {
                    self.at += dashes + 4;
                    return;
                }
                _ => from = dashes + 1,
            }
        }
        self.at = self.html.len();
    }

    /// Reads the tag whose name starts here, to past its `>`: the name as
    /// it is written, the attributes that are read, and whether the tag is
    /// written as closing itself, with `/>`. `None` when the page ends
    /// inside the tag, which is then no tag.
    #[allow(clippy::type_complexity)]
    fn tag(&mut self) -> Option<(&'a str, [Option<&'a str>; ATTRIBUTES.len()], bool)> {
        let html = self.html;
        let bytes = html.as_bytes();
        let space = |byte: u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c');
        let named = self.at;
        let mut at = named;
        let mut attributes = [None; ATTRIBUTES.len()];
        // Where the page ends inside the tag, the rest of it is read as
        // nothing more.
        self.at = bytes.len();

        while at < bytes.len() && !space(bytes[at]) && !matches!(bytes[at], b'/' | b'>') {
            at += 1;
        }
        let name = &html[named..at];
        loop {
            // A tag closes itself with a `/` right before its `>`.
            let mut closed = false;
            while at < bytes.len() && (space(bytes[at]) || bytes[at] == b'/') {
                closed = bytes[at] == b'/';
                at += 1;
            }
            if *bytes.get(at)? == b'>' {
                self.at = at + 1;
                return Some((name, attributes, closed));
            }

            // A `=` at the start of a name is part of the name.
            let start = at;
            at += 1;
            while at < bytes.len() && !space(bytes[at]) && !matches!(bytes[at], b'/' | b'>' | b'=')
            {
                at += 1;
            }
            let attribute = &html[start..at];
            while at < bytes.len() && space(bytes[at]) {
                at += 1;
            }

            let mut value = "";
            if bytes.get(at) == Some(&b'=') {
                at += 1;
                while at < bytes.len() && space(bytes[at]) {
                    at += 1;
                }
                match *bytes.get(at)? {
                    quote @ (b'"' | b'\'') => {
                        let from = at + 1;
                        let length = bytes[from..].iter().position(|&byte| byte == quote)?;
                        value = &html[from..from + length];
                        at = from + length + 1;
                    }
                    // `name=>` has no value, and the tag ends.
                    b'>' => {}
                    _ => {
                        let from = at;
                        while at < bytes.len() && !space(bytes[at]) && bytes[at] != b'>' {
                            at += 1;
                        }
                        value = &html[from..at];
                    }
                }
            }
            let place = ATTRIBUTES
                .iter()
                .position(|known| attribute.eq_ignore_ascii_case(known));
            if let Some(place) = place
                && attributes[place].is_none()
            {
                attributes[place] = Some(value);
            }
        }
    }

    /// The text of the script whose start tag was just read, moving to the
    /// tag that ends it.
    fn script(&mut self) -> &'a str {
        let from = self.at;
        self.at = script_end(self.html.as_bytes(), from);
        &self.html[from..self.at]
    }

    /// Where the element `name` whose text starts at `from` ends: at its
    /// end tag, or with the page.
    fn end_tag(&self, name: &str, from: usize) -> usize {
        let bytes = self.html.as_bytes();
        let mut at = from;
        while let Some(found) = find(bytes, at, b"</") {
            if names(bytes, found + 2, name) {
                return found;
            }
            at = found + 2;
        }
        bytes.len()
    }
}

/// `name` in lower case, when it is short enough to be one of the names
/// that are known here.
fn lowered<'b>(name: &str, buffer: &'b mut [u8; 9]) -> Option<&'b str> {
    let lowered = buffer.get_mut(..name.len())?;
    lowered.copy_from_slice(name.as_bytes());
    lowered.make_ascii_lowercase();
    std::str::from_utf8(lowered).ok()
}

/// Where `wanted` first is in `bytes` at or after `from`.
fn find(bytes: &[u8], from: usize, wanted: &[u8]) -> Option<usize> {
    let first = *wanted.first()?;
    let mut at = from;
    loop {
        at += bytes.get(at..)?.iter().position(|&byte| byte == first)?;
        if bytes[at..].starts_with(wanted) {
            return Some(at);
        }
        at += 1;
    }
}

/// Whether a tag's name at `at` is `name`: those letters in either case,
/// and then what ends a name.
fn names(bytes: &[u8], at: usize, name: &str) -> bool {
    bytes
        .get(at..at + name.len())
        .is_some_and(|found| found.eq_ignore_ascii_case(name.as_bytes()))
        && matches!(
            bytes.get(at + name.len()),
            Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'/' | b'>')
        )
}

/// Where the text of a script that starts at `from` ends: at the `<` of its
/// end tag, or with the page.
///
/// Inside `<!--` and `-->` a script may hold a whole script element, both
/// tags of it, without ending: pages written for browsers that knew no
/// scripts hid them that way, and browsers still read them so.
fn script_end(bytes: &[u8], from: usize) -> usize {
    enum In {
        /// The script's own text.
        Script,
        /// Past a `<!--`.
        Comment,
        /// Past a `<script` inside the comment.
        Inner,
    }
    let mut state = In::Script;
    let mut at = from;
    loop {
        let wanted = |byte: &u8| *byte == b'<' || (*byte == b'-' && !matches!(state, In::Script));
        let Some(found) = bytes[at..].iter().position(wanted) else {
            return bytes.len();
        };
        at += found;
        let rest = &bytes[at..];
        let ends = rest.starts_with(b"</") && names(bytes, at + 2, "script");
        (state, at) = match state {
            In::Script if ends => return at,
            // The comment may end with the dashes that opened it.
            In::Script if rest.starts_with(b"<!--") => (In::Comment, at + 2),
            In::Comment if ends => return at,
            In::Comment if rest[0] == b'<' && names(bytes, at + 1, "script") => (In::Inner, at + 7),
            In::Inner if ends => (In::Comment, at + 8),
            In::Comment | In::Inner if rest.starts_with(b"-->") => (In::Script, at + 3),
            state => (state, at + 1),
        };
    }
}

/// `text` as a browser's parser hands it on: with one line feed for each
/// end of a line, however the page wrote them, and without the character
/// that text cannot hold.
fn plain(text: &str) -> Cow<'_, str> {
    match text.contains(['\r', '\0']) {
        true => Cow::Owned(
            text.replace("\r\n", "\n")
                .replace('\r', "\n")
                .replace('\0', "\u{fffd}"),
        ),
        false => Cow::Borrowed(text),
    }
}

/// The value of an attribute as it is meant: with the characters that it
/// writes as references, and with plain line ends.
///
/// The references that addresses and the names of generators are written
/// with are known here, and the numbered ones. Any other is left as it is
/// written.
fn unescaped(value: &str) -> Cow<'_, str> {
    if !value.contains('&') {
        return plain(value);
    }
    let mut text = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        text.push_str(&rest[..at]);
        rest = &rest[at..];
        match reference(rest) {
            Some((character, length)) => {
                text.push(character);
                rest = &rest[length..];
            }
            None => {
                text.push('&');
                rest = &rest[1..];
            }
        }
    }
    text.push_str(rest);
    Cow::Owned(plain(&text).into_owned())
}

/// The character that the reference at the start of `text` stands for, and
/// how many bytes the reference takes.
fn reference(text: &str) -> Option<(char, usize)> {
    const NAMED: [(&str, char); 20] = [
        ("amp", '&'),
        ("lt", '<'),
        ("gt", '>'),
        ("quot", '"'),
        ("apos", '\''),
        ("nbsp", '\u{a0}'),
        ("copy", '©'),
        ("reg", '®'),
        ("trade", '™'),
        ("hellip", '…'),
        ("mdash", '—'),
        ("ndash", '–'),
        ("lsquo", '‘'),
        ("rsquo", '’'),
        ("ldquo", '“'),
        ("rdquo", '”'),
        ("laquo", '«'),
        ("raquo", '»'),
        ("middot", '·'),
        ("bull", '•'),
    ];
    /// The names that browsers have always taken without the `;` too.
    const UNENDED: [&str; 7] = ["amp", "lt", "gt", "quot", "nbsp", "copy", "reg"];

    let body = text.strip_prefix('&')?;
    if let Some(number) = body.strip_prefix('#') {
        let (digits, radix, marked) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (hex, 16, 1),
            None => (number, 10, 0),
        };
        let length = digits
            .bytes()
            .take_while(|byte| (*byte as char).is_digit(radix))
            .count();
        if length == 0 {
            return None;
        }
        // A number too long to be a character is not one.
        let code = u32::from_str_radix(&digits[..length.min(8)], radix)
            .ok()
            .filter(|_| length <= 8);
        let character = match code {
            // What browsers make of the numbers that Windows gave these
            // characters, which pages still use.
            Some(0x80..=0x9f) => WINDOWS[(code? - 0x80) as usize],
            Some(0) | None => char::REPLACEMENT_CHARACTER,
            Some(code) => char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER),
        };
        let ended = usize::from(digits[length..].starts_with(';'));
        return Some((character, 2 + marked + length + ended));
    }

    let (name, character) = NAMED
        .iter()
        .find(|(name, _)| body.starts_with(name))
        .copied()?;
    match body[name.len()..].bytes().next() {
        Some(b';') => Some((character, name.len() + 2)),
        // In an attribute, a name without its `;` that runs on is part of
        // an address: `?a=1&copy=2` asks for no copyright sign.
        Some(next) if next == b'=' || next.is_ascii_alphanumeric() => None,
        _ if UNENDED.contains(&name) => Some((character, name.len() + 1)),
        _ => None,
    }
}

/// The characters that the numbers 128 to 159 stand for in a reference.
const WINDOWS: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

/// Whether a script tag of this `type` holds code, rather than data or a
/// template that happens to sit in a script tag.
fn is_javascript(kind: Option<&str>) -> bool {
    let kind = kind.unwrap_or_default().trim().to_ascii_lowercase();
    kind.is_empty()
        || kind == "module"
        || kind.contains("javascript")
        || kind.contains("ecmascript")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(html: &str, page_url: &str) -> Vec<String> {
        Page::parse(html)
            .script_urls(&Url::parse(page_url).unwrap())
            .iter()
            .map(Url::to_string)
            .collect()
    }

    #[test]
    fn meta_tags_and_scripts_are_read_from_the_page() {
        let page = Page::parse(
            r#"<!doctype html><html><head>
               <META NAME="Generator" CONTENT=" WordPress 6.4.2 ">
               <meta property="og:title" content="ignored">
               <script src="/a.js"></script><script>inline()</script>
               </head><body><script src=' https://cdn.test/b.js '></script></body></html>"#,
        );

        assert_eq!(page.metas, [("generator".into(), "WordPress 6.4.2".into())]);
        assert_eq!(page.scripts, ["/a.js", "https://cdn.test/b.js"]);
        assert_eq!(page.inline, ["inline()"]);
        assert_eq!(page.base, None);
    }

    #[test]
    fn a_tag_inside_a_comment_or_a_script_is_not_a_tag() {
        let page = Page::parse(
            r#"<html><head><!-- <meta name="generator" content="Hugo 0.1"> -->
               <script>var s = '<script src="/fake.js"><\/script>';</script>
               </head></html>"#,
        );

        assert!(page.metas.is_empty(), "{:?}", page.metas);
        assert!(page.scripts.is_empty(), "{:?}", page.scripts);
        assert_eq!(page.inline.len(), 1);
    }

    #[test]
    fn scripts_the_page_asks_to_preload_count_as_its_scripts() {
        let page = Page::parse(
            r#"<link rel="modulepreload" href="/assets/vendor.js">
               <link rel="preload" as="script" href="/assets/chunk.js">
               <link rel="PRELOAD modulepreload" href="/assets/both.js">
               <link rel="preload" as="style" href="/assets/site.css">
               <link rel="stylesheet" href="/assets/other.css">
               <script type="module" src="/assets/index.js"></script>
               <script src="/assets/vendor.js"></script>"#,
        );

        assert_eq!(
            page.scripts,
            [
                "/assets/index.js",
                "/assets/vendor.js",
                "/assets/chunk.js",
                "/assets/both.js"
            ]
        );
    }

    #[test]
    fn only_scripts_that_hold_code_are_read_as_inline_code() {
        let page = Page::parse(
            r#"<script>plain()</script>
               <script type="module">module()</script>
               <script type="text/javascript">typed()</script>
               <script type="application/json" id="__NEXT_DATA__">{"webpackChunk":1}</script>
               <script type="application/ld+json">{"@type":"Thing"}</script>
               <script type="text/x-template"><div></div></script>
               <script type="importmap">{"imports":{}}</script>
               <script>   </script>"#,
        );

        assert_eq!(page.inline, ["plain()", "module()", "typed()"]);
    }

    #[test]
    fn script_addresses_are_completed_from_the_pages_address() {
        assert_eq!(
            urls(
                r#"<script src="/static/app.js?v=3#top"></script>
                   <script src="lib/vendor.js"></script>
                   <script src="//cdn.test/x.js"></script>
                   <script src="https://other.test/y.js"></script>"#,
                "https://site.test/docs/page?tab=1"
            ),
            [
                "https://site.test/static/app.js?v=3",
                "https://site.test/docs/lib/vendor.js",
                "https://cdn.test/x.js",
                "https://other.test/y.js",
            ]
        );
    }

    #[test]
    fn a_base_tag_moves_where_relative_addresses_start() {
        assert_eq!(
            urls(
                r#"<base href="/app/"><script src="main.js"></script>"#,
                "https://site.test/docs/page"
            ),
            ["https://site.test/app/main.js"]
        );
        assert_eq!(
            urls(
                r#"<base href="https://cdn.test/v2/"><script src="main.js"></script>"#,
                "https://site.test/"
            ),
            ["https://cdn.test/v2/main.js"]
        );
    }

    #[test]
    fn addresses_that_cannot_be_fetched_are_left_out() {
        assert_eq!(
            urls(
                r#"<script src="data:text/javascript,alert(1)"></script>
                   <script src="javascript:void(0)"></script>
                   <script src="chrome-extension://abc/x.js"></script>
                   <script src="http://[bad/x.js"></script>
                   <script src="/real.js"></script>
                   <script src="/real.js#again"></script>"#,
                "https://site.test/"
            ),
            ["https://site.test/real.js"]
        );
    }

    #[test]
    fn tags_are_read_however_they_are_written() {
        let page = Page::parse(concat!(
            "<META\n  CONTENT='Hugo 0.125.4'\n  NAME=generator>",
            "<meta name=first name=second content=a content=b>",
            "<meta name content>",
            "<meta name = \"spaced\" content = 'a > b'/>",
            "<Script SRC=/unquoted.js></Script>",
            "<script async src='/single.js' data-x=\"</script>\"></script>",
            "<script\tsrc=\"/tabbed.js\"\n></script>",
            "<script src=></script>",
            "<base target=_blank><base href=' /app/ '><base href=/other/>",
        ));

        assert_eq!(
            page.metas,
            [
                ("generator".into(), "Hugo 0.125.4".into()),
                ("first".into(), "a".into()),
                ("".into(), "".into()),
                ("spaced".into(), "a > b".into()),
            ]
        );
        assert_eq!(page.scripts, ["/unquoted.js", "/single.js", "/tabbed.js"]);
        assert!(page.inline.is_empty(), "{:?}", page.inline);
        assert_eq!(page.base.as_deref(), Some("/app/"));
    }

    #[test]
    fn what_only_looks_like_a_tag_is_not_one() {
        for hidden in [
            "<!-- {} -->",
            "<!-- > -> {} -->",
            "<!-- a -- b {} --!>",
            "<title>{}</title>",
            "<TEXTAREA>{}</textarea >",
            "<style>{}</STYLE>",
            "<noscript>{}</noscript>",
            "<xmp>{}</xmp>",
            "<iframe>{}</iframe>",
            "<a title='{}'>",
            "<script>{}</script>",
            "<script type='text/template'>{}</script>",
            "<plaintext>{}",
        ] {
            let page = Page::parse(&hidden.replace(
                "{}",
                r#"<meta name="generator" content="Hidden"><script src="/hidden.js"></script>"#,
            ));
            assert!(page.metas.is_empty(), "{hidden}: {:?}", page.metas);
            assert!(page.scripts.is_empty(), "{hidden}: {:?}", page.scripts);
        }

        let page = Page::parse(r#"<a title="<script src='/hidden.js'></script>">"#);
        assert!(page.scripts.is_empty(), "{:?}", page.scripts);

        // And what comes after each of them is read again.
        for before in [
            "<!---->",
            "<!-->",
            "<!--->",
            "<!-- <script> -->",
            "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\" \"x.dtd\">",
            "<?xml version=\"1.0\"?>",
            "</>",
            "</ p>",
            "<title><script></title>",
            "<style>a > b { }</style>",
            "<textarea><!--</textarea>",
            "a < b and 1 <3 and <>",
            "<p class=\"<script>\">",
            "</script>",
        ] {
            let page = Page::parse(&format!(r#"{before}<script src="/seen.js"></script>"#));
            assert_eq!(page.scripts, ["/seen.js"], "{before}");
        }
    }

    #[test]
    fn a_script_ends_where_a_browser_ends_it() {
        let inline = |html: &str| Page::parse(html).inline;

        assert_eq!(inline("<script>a()</SCRIPT\n>after"), ["a()"]);
        assert_eq!(inline("<script>a()</script foo='bar'>after"), ["a()"]);
        assert_eq!(
            inline("<script>a('</scripts>', '< /script>')</script>"),
            ["a('</scripts>', '< /script>')"]
        );
        // A script that the page ends in is a script all the same.
        assert_eq!(inline("<script>cut off he"), ["cut off he"]);
        assert_eq!(inline("<script>a()</script"), ["a()</script"]);
        // The old way of hiding a script from browsers that knew none: what
        // the comment holds does not end the script, whole elements included.
        assert_eq!(
            inline(
                "<script><!--\nif (a < b) write('<script>x()</script>');\n--></script><script>b()</script>"
            ),
            [
                "<!--\nif (a < b) write('<script>x()</script>');\n-->",
                "b()"
            ]
        );
        // Without a script inside it, the comment ends nothing either way.
        assert_eq!(
            inline("<script><!-- a() </script><script>b()</script>"),
            ["<!-- a() ", "b()"]
        );
        assert_eq!(
            inline("<script><!--> a() </script><script>b()</script>"),
            ["<!--> a() ", "b()"]
        );
        // Lines end as a browser hands them to the code.
        assert_eq!(
            inline("<script>a()\r\nb()\rc()</script>"),
            ["a()\nb()\nc()"]
        );
    }

    #[test]
    fn an_icons_empty_title_does_not_take_the_page_with_it() {
        // In an SVG picture a tag may close itself, and icons are written
        // so. In HTML the same tag would open a title that never ends.
        let page = Page::parse(concat!(
            r#"<a href="/builds"><svg viewBox="0 0 512 512"><title/><style/><script/>"#,
            r#"<path d="M384 80H128"/></svg></a>"#,
            r#"<script src="/after.js"></script>"#,
            r#"<svg><title>An <b>icon</b></title><style>path { fill: red }</style></svg>"#,
            r#"<math><mi>x</mi></math><svg/>"#,
            r#"<meta name="generator" content="Jenkins">"#,
        ));
        assert_eq!(page.scripts, ["/after.js"]);
        assert_eq!(page.metas, [("generator".into(), "Jenkins".into())]);

        let page = Page::parse(r#"<title/><script src="/in-the-title.js"></script></title>"#);
        assert!(page.scripts.is_empty(), "{:?}", page.scripts);
        let page = Page::parse(r#"<svg></svg><title/><script src="/in-the-title.js"></script>"#);
        assert!(page.scripts.is_empty(), "{:?}", page.scripts);
    }

    #[test]
    fn characters_written_as_references_are_read_as_what_they_stand_for() {
        let read = |written: &str| unescaped(written).into_owned();

        assert_eq!(read("/a.js?x=1&amp;y=2"), "/a.js?x=1&y=2");
        assert_eq!(
            read("/a.js?x=1&#038;y=2&#x26;z=3&#X26;"),
            "/a.js?x=1&y=2&z=3&"
        );
        assert_eq!(
            read("&lt;b&gt; &quot;x&quot; &apos;y&apos;"),
            "<b> \"x\" 'y'"
        );
        assert_eq!(
            read("Tom &amp Jerry &copy 2024&nbsp;&reg;"),
            "Tom & Jerry © 2024\u{a0}®"
        );
        assert_eq!(
            read("It&#8217;s &hellip; &mdash; &#150; &#128512;"),
            "It’s … — – 😀"
        );
        // Part of an address, and no reference at all.
        assert_eq!(
            read("?a=1&copy=2&amp=3&region=4&lt2"),
            "?a=1&copy=2&amp=3&region=4&lt2"
        );
        // Not known, or not a reference: left as written.
        assert_eq!(
            read("&eacute; &bogus; & &; &# &#; &#x; &#xZ;"),
            "&eacute; &bogus; & &; &# &#; &#x; &#xZ;"
        );
        // Numbers that are no character.
        assert_eq!(
            read("&#0;&#x110000;&#xD800;&#99999999999;"),
            "\u{fffd}\u{fffd}\u{fffd}\u{fffd}"
        );
        assert_eq!(read("a\r\nb\rc"), "a\nb\nc");
        assert_eq!(read("&"), "&");
        assert_eq!(read("ends in &amp"), "ends in &");

        let page = Page::parse(
            r#"<script src="/wp-includes/js/jquery.js?ver=3.7.1&#038;m=1"></script>
               <meta name="generator" content="Site &amp; Co 2.0">"#,
        );
        assert_eq!(page.scripts, ["/wp-includes/js/jquery.js?ver=3.7.1&m=1"]);
        assert_eq!(page.metas, [("generator".into(), "Site & Co 2.0".into())]);
    }

    #[test]
    fn a_page_that_ends_inside_a_tag_ends_there() {
        for cut in [
            "<",
            "</",
            "<!",
            "<!-",
            "<!--",
            "<!-- never ended",
            "<meta",
            "<meta ",
            "<meta name",
            "<meta name=",
            "<meta name=\"generator",
            "<meta name=\"generator\" content='Hugo",
            "<meta name=generator content=Hugo",
            "<script src=\"/a.js\"",
            "<script src=\"/a.js\"/",
            "</script",
            "<title>never ended",
            "<svg><title/",
        ] {
            let page = Page::parse(cut);
            assert_eq!(page, Page::default(), "{cut}");
            // The same after a page that was read.
            let page = Page::parse(&format!("<script src=\"/a.js\"></script>{cut}"));
            assert_eq!(page.scripts, ["/a.js"], "{cut}");
        }
    }

    #[test]
    fn text_that_is_not_ascii_is_read_around() {
        let page = Page::parse(
            "<p>Ünïcödé — 日本語 <é></p><meta name=\"généráteur\" content=\"日本語 ✓\">\
             <meta name=generator content=Писать><script>const π = 'пи';</script>\
             <script src=\"/скрипт.js\"></script>",
        );
        assert_eq!(
            page.metas,
            [
                ("généráteur".into(), "日本語 ✓".into()),
                ("generator".into(), "Писать".into())
            ]
        );
        assert_eq!(page.inline, ["const π = 'пи';"]);
        assert_eq!(page.scripts, ["/скрипт.js"]);
    }

    /// Pages that cost a parser which builds a tree far more than their
    /// size: time or memory that grows with the square of it.
    fn costly() -> Vec<(&'static str, String)> {
        let megabytes = |piece: &str, count: usize| piece.repeat(count * 1024 * 1024 / piece.len());
        let unclosed: String = (0..2000).map(|at| format!("<b a={at}>")).collect();
        let attributes: String = (0..250_000).map(|at| format!(" a{at}")).collect();
        vec![
            (
                "formatting left open, taken up again in every paragraph",
                format!("<p>{unclosed}</p>{}", "<p>x</p>".repeat(8000)),
            ),
            ("tags that are never closed", megabytes("<div>", 2)),
            (
                "one tag with very many attributes",
                format!("<meta{attributes} name=a content=b>"),
            ),
            (
                "the same attribute over and over",
                format!("<meta{}>", megabytes(" name=a", 2)),
            ),
            ("nothing but openings", megabytes("<", 2)),
            ("comments that open and never end", megabytes("<!--", 2)),
            ("a comment of dashes", format!("<!--{}", megabytes("-", 2))),
            (
                "a comment of dashes that ends",
                format!("<!--{}>", megabytes("- ", 2)),
            ),
            (
                "end tags that end nothing",
                format!("<title>{}", megabytes("</titl", 2)),
            ),
            (
                "scripts inside a script",
                format!("<script><!--{}", megabytes("<script>", 2)),
            ),
            (
                "scripts ended inside a script",
                format!("<script><!--<script>{}", megabytes("</script><script>", 2)),
            ),
            ("pictures inside pictures", megabytes("<svg><title/>", 2)),
            (
                "very many scripts",
                megabytes("<script src=a.js></script>", 2),
            ),
            (
                "very many references",
                format!("<meta name=a content='{}'>", megabytes("&amp;&#38;&", 2)),
            ),
            (
                "a quote that is never closed",
                format!("<meta name=\"{}", megabytes("a ", 2)),
            ),
        ]
    }

    #[test]
    fn a_page_made_to_cost_more_than_its_size_costs_no_more() {
        for (what, html) in costly() {
            let started = std::time::Instant::now();
            let page = Page::parse(&html);
            let taken = started.elapsed();
            // A pass over two megabytes takes a few hundredths of a second.
            // The tree of the first of these took gigabytes, and those of
            // the next two took minutes.
            assert!(taken.as_secs() < 5, "{what} took {taken:?}");
            let kept: usize = page
                .metas
                .iter()
                .map(|(name, content)| name.len() + content.len())
                .chain(page.inline.iter().map(String::len))
                .chain(page.scripts.iter().map(String::len))
                .sum();
            assert!(kept <= html.len(), "{what} kept {kept} of {}", html.len());
        }
    }

    #[test]
    fn a_page_that_is_not_html_has_nothing_in_it() {
        assert_eq!(Page::parse(""), Page::default());
        let page = Page::parse(r#"{"scripts": ["/a.js"], "meta": "x"}"#);
        assert!(page.scripts.is_empty() && page.metas.is_empty() && page.inline.is_empty());
    }
}
