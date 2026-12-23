//! Reading an HTML page for what the rules and the fetcher need from it.

use std::collections::HashSet;

use reqwest::Url;
use scraper::{Html, Selector};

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
        if html.is_empty() {
            return Page::default();
        }
        let document = Html::parse_document(html);
        let select = |selector: &str| {
            let selector = Selector::parse(selector).expect("a valid selector");
            document.select(&selector).collect::<Vec<_>>()
        };
        let attribute = |tag: &scraper::ElementRef, name: &str| {
            let value = tag.value().attr(name)?.trim();
            (!value.is_empty()).then(|| value.to_string())
        };

        let metas = select("meta[name][content]")
            .iter()
            .filter_map(|tag| {
                let tag = tag.value();
                Some((
                    tag.attr("name")?.trim().to_lowercase(),
                    tag.attr("content")?.trim().to_string(),
                ))
            })
            .collect();

        let tagged = select("script[src]");
        let preloaded = select(
            r#"link[rel~="modulepreload" i][href], link[rel~="preload" i][as="script" i][href]"#,
        );
        let mut seen = HashSet::new();
        let scripts = tagged
            .iter()
            .filter_map(|tag| attribute(tag, "src"))
            .chain(preloaded.iter().filter_map(|tag| attribute(tag, "href")))
            .filter(|address| seen.insert(address.clone()))
            .collect();

        let inline = select("script:not([src])")
            .iter()
            .filter(|tag| is_javascript(tag.value().attr("type")))
            .map(|tag| tag.text().collect::<String>())
            .filter(|code| !code.trim().is_empty())
            .collect();

        let base = select("base[href]")
            .first()
            .and_then(|tag| attribute(tag, "href"));

        Page {
            metas,
            scripts,
            inline,
            base,
        }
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
    fn a_page_that_is_not_html_has_nothing_in_it() {
        assert_eq!(Page::parse(""), Page::default());
        let page = Page::parse(r#"{"scripts": ["/a.js"], "meta": "x"}"#);
        assert!(page.scripts.is_empty() && page.metas.is_empty() && page.inline.is_empty());
    }
}
