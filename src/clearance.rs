//! What a browser got by getting past a challenge, passed on by whoever sat
//! at the browser, so that the site lets the scan through as it let them.
//!
//! A site behind Cloudflare's check for browsers answers with a page whose
//! script a browser runs, with a person's help or without, and then holds a
//! cookie that says it passed. zss runs no script. It can be given the
//! cookie, together with the User-Agent of the browser that got it, since
//! the cookie is good only with that.
//!
//! Both go to the place that set the challenge and to no other, and neither
//! is kept in a snapshot. Nothing else of a browser is taken on: a site that
//! tells a browser by more than these two is not let believe it sees one.

use std::fmt;
use std::io::{self, BufRead, Write};

use reqwest::Url;
use reqwest::header::HeaderValue;
use url::Origin;

use crate::text::clean;

/// The cookie that a clearance is kept in.
const COOKIE: &str = "cf_clearance";

/// Longest value taken for the cookie, in bytes. Browsers keep no cookie of
/// more than 4096.
const MAX_VALUE: usize = 4096;

/// Longest User-Agent taken, in bytes.
const MAX_USER_AGENT: usize = 512;

/// How often whoever is asked may give something that cannot be used before
/// the site is left as it is.
const MAX_TRIES: usize = 3;

/// A clearance, and where it holds.
#[derive(Clone)]
pub struct Clearance {
    /// The place that set the challenge.
    origin: Origin,
    /// The `Cookie` header that says the challenge was passed.
    cookie: HeaderValue,
    /// The User-Agent of the browser that passed it.
    user_agent: HeaderValue,
}

impl fmt::Debug for Clearance {
    /// Without the cookie, which lets whoever has it in as the browser.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Clearance")
            .field("origin", &self.origin.ascii_serialization())
            .finish_non_exhaustive()
    }
}

impl Clearance {
    /// The clearance for the place that `challenged` is at, from the cookie
    /// and the User-Agent as a person gave them: the cookie as its value,
    /// as `cf_clearance=value`, or as the whole `Cookie` header that the
    /// browser sent, of which the rest is left out.
    pub fn new(challenged: &Url, cookie: &str, user_agent: &str) -> Result<Clearance, String> {
        let value = value(cookie)?;
        let mut cookie = HeaderValue::from_str(&format!("{COOKIE}={value}"))
            .map_err(|_| "that cannot be sent as a cookie".to_string())?;
        cookie.set_sensitive(true);

        let user_agent = user_agent.trim();
        let user_agent = without_name(user_agent, "user-agent:").unwrap_or(user_agent);
        if user_agent.is_empty() {
            return Err("the User-Agent is empty".into());
        }
        if user_agent.len() > MAX_USER_AGENT {
            return Err(format!(
                "the User-Agent is longer than {MAX_USER_AGENT} bytes"
            ));
        }
        if !user_agent.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
            return Err("the User-Agent holds more than plain letters and signs".into());
        }
        let user_agent = HeaderValue::from_str(user_agent)
            .map_err(|_| "that cannot be sent as a User-Agent".to_string())?;

        Ok(Clearance {
            origin: challenged.origin(),
            cookie,
            user_agent,
        })
    }

    /// Whether a request for `url` goes to the place that the clearance is
    /// from, and so takes it along.
    pub fn applies(&self, url: &Url) -> bool {
        url.origin() == self.origin
    }

    pub fn cookie(&self) -> &HeaderValue {
        &self.cookie
    }

    pub fn user_agent(&self) -> &HeaderValue {
        &self.user_agent
    }
}

/// `text` after `name`, however `name` is written in it.
fn without_name<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.get(..name.len())?;
    start
        .eq_ignore_ascii_case(name)
        .then(|| text[name.len()..].trim())
}

/// The value of the clearance cookie in what a person gave.
fn value(given: &str) -> Result<&str, String> {
    let given = given.trim();
    let given = without_name(given, "cookie:").unwrap_or(given);
    let value = match given.contains('=') {
        // Cookies as a browser sends them: `name=value; name=value`.
        true => given
            .split(';')
            .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
            .ok_or_else(|| format!("there is no {COOKIE} cookie in that"))?,
        false => given,
    };
    if value.is_empty() {
        return Err(format!("the {COOKIE} cookie is empty"));
    }
    if value.len() > MAX_VALUE {
        return Err(format!(
            "the {COOKIE} cookie is longer than {MAX_VALUE} bytes"
        ));
    }
    // What a cookie's value may be written with.
    let plain = |c: char| c.is_ascii_graphic() && !matches!(c, '"' | ',' | ';' | '\\');
    if !value.chars().all(plain) {
        return Err(format!(
            "the {COOKIE} cookie holds what no cookie is written with"
        ));
    }
    Ok(value)
}

/// Asks whoever is at the terminal for the clearance of the site `name`,
/// whose page at `challenged` was answered with a challenge. `None` when
/// they leave the site as it is: by an empty line, by the end of the input,
/// or by giving several times what cannot be used.
pub fn ask(
    name: &str,
    challenged: &Url,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> io::Result<Option<Clearance>> {
    writeln!(
        output,
        "{}: Cloudflare answered with a challenge that only a browser gets past.",
        clean(name)
    )?;
    writeln!(
        output,
        "  Open {} in a browser that reaches the site from this machine's address,",
        clean(challenged.as_str())
    )?;
    writeln!(
        output,
        "  and when the page shows, give what the browser holds. An empty line leaves the site as it is."
    )?;

    for _ in 0..MAX_TRIES {
        let Some(cookie) = line(&format!("  Cookie {COOKIE}: "), input, output)? else {
            return Ok(None);
        };
        if let Err(reason) = value(&cookie) {
            writeln!(output, "  {reason}")?;
            continue;
        }
        let Some(user_agent) = line("  User-Agent of that browser: ", input, output)? else {
            return Ok(None);
        };
        match Clearance::new(challenged, &cookie, &user_agent) {
            Ok(clearance) => return Ok(Some(clearance)),
            Err(reason) => writeln!(output, "  {reason}")?,
        }
    }
    Ok(None)
}

/// What is typed in answer to `prompt`, when anything is.
fn line(
    prompt: &str,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> io::Result<Option<String>> {
    write!(output, "{prompt}")?;
    output.flush()?;
    let mut typed = String::new();
    input.read_line(&mut typed)?;
    let typed = typed.trim();
    Ok((!typed.is_empty()).then(|| typed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    fn clearance(cookie: &str, user_agent: &str) -> Result<Clearance, String> {
        Clearance::new(&url("https://site.test/"), cookie, user_agent)
    }

    #[test]
    fn a_cookie_is_taken_however_it_was_copied() {
        for given in [
            "abc.DEF_123-456",
            "  abc.DEF_123-456\n",
            "cf_clearance=abc.DEF_123-456",
            "session=1; cf_clearance=abc.DEF_123-456; theme=dark",
            "Cookie: session=1;cf_clearance=abc.DEF_123-456",
            "cookie:cf_clearance=abc.DEF_123-456;",
        ] {
            let clearance = clearance(given, "Browser/1.0").unwrap();
            // Only the clearance is passed on, whatever else was copied.
            assert_eq!(
                clearance.cookie().as_bytes(),
                b"cf_clearance=abc.DEF_123-456",
                "{given:?}"
            );
            assert!(clearance.cookie().is_sensitive());
        }
    }

    #[test]
    fn what_cannot_be_a_clearance_is_refused_with_the_reason() {
        let refused = |cookie: &str, user_agent: &str| clearance(cookie, user_agent).unwrap_err();

        assert_eq!(
            refused("", "Browser/1.0"),
            "the cf_clearance cookie is empty"
        );
        assert_eq!(
            refused("cf_clearance=", "Browser/1.0"),
            "the cf_clearance cookie is empty"
        );
        assert_eq!(
            refused("session=1; theme=dark", "Browser/1.0"),
            "there is no cf_clearance cookie in that"
        );
        // A cookie of another name that ends in this one is not it.
        assert_eq!(
            refused("not_cf_clearance=abc", "Browser/1.0"),
            "there is no cf_clearance cookie in that"
        );
        for odd in [
            "abc def",
            "abc\r\nx-injected: 1",
            "abc\"",
            "caf\u{e9}",
            "a\u{0}b",
        ] {
            assert_eq!(
                refused(odd, "Browser/1.0"),
                "the cf_clearance cookie holds what no cookie is written with",
                "{odd:?}"
            );
        }
        assert_eq!(
            refused(&"a".repeat(MAX_VALUE + 1), "Browser/1.0"),
            "the cf_clearance cookie is longer than 4096 bytes"
        );

        assert_eq!(refused("abc", "  "), "the User-Agent is empty");
        assert_eq!(refused("abc", "User-Agent:"), "the User-Agent is empty");
        assert_eq!(
            refused("abc", "Browser/1.0\r\nx-injected: 1"),
            "the User-Agent holds more than plain letters and signs"
        );
        assert_eq!(
            refused("abc", &"a".repeat(MAX_USER_AGENT + 1)),
            "the User-Agent is longer than 512 bytes"
        );
    }

    #[test]
    fn a_user_agent_is_taken_with_or_without_its_name() {
        let browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)";
        for given in [
            browser.to_string(),
            format!("  {browser}\n"),
            format!("User-Agent: {browser}"),
            format!("user-agent:{browser}"),
        ] {
            let clearance = clearance("abc", &given).unwrap();
            assert_eq!(
                clearance.user_agent().to_str().unwrap(),
                browser,
                "{given:?}"
            );
        }
    }

    #[test]
    fn a_clearance_holds_only_where_the_challenge_was_set() {
        let clearance = clearance("abc", "Browser/1.0").unwrap();

        assert!(clearance.applies(&url("https://site.test/")));
        assert!(clearance.applies(&url("https://site.test:443/app.js?v=2")));
        assert!(clearance.applies(&url("https://SITE.test/api/zss-missing-page")));

        for elsewhere in [
            "http://site.test/",
            "https://site.test:8443/",
            "https://www.site.test/",
            "https://api.site.test/",
            "https://site.test.evil.example/",
            "https://evil.example/?site.test",
            "https://cdn.example/lib.js",
        ] {
            assert!(!clearance.applies(&url(elsewhere)), "{elsewhere}");
        }
    }

    #[test]
    fn a_clearance_does_not_show_its_cookie_when_it_is_printed() {
        let clearance = clearance("abc.DEF_123-456", "Browser/1.0").unwrap();
        let printed = format!("{clearance:?}");
        assert!(printed.contains("https://site.test"), "{printed}");
        assert!(!printed.contains("abc.DEF"), "{printed}");
    }

    /// What `ask` writes and returns when `typed` is what comes in.
    fn asked(typed: &str) -> (Option<Clearance>, String) {
        let mut output = Vec::new();
        let clearance = ask(
            "site.test",
            &url("https://www.site.test/start"),
            &mut typed.as_bytes(),
            &mut output,
        )
        .unwrap();
        (clearance, String::from_utf8(output).unwrap())
    }

    #[test]
    fn whoever_is_at_the_terminal_is_asked_for_the_clearance() {
        let (clearance, shown) = asked("cf_clearance=abc\nBrowser/1.0\n");

        let clearance = clearance.expect("both were given");
        assert_eq!(clearance.cookie().as_bytes(), b"cf_clearance=abc");
        assert_eq!(clearance.user_agent().as_bytes(), b"Browser/1.0");
        // It holds where the page was challenged, which is where the
        // browser is sent.
        assert!(clearance.applies(&url("https://www.site.test/app.js")));
        assert!(!clearance.applies(&url("https://site.test/")));
        assert_eq!(
            shown,
            "site.test: Cloudflare answered with a challenge that only a browser gets past.\n  \
             Open https://www.site.test/start in a browser that reaches the site from this \
             machine's address,\n  and when the page shows, give what the browser holds. An \
             empty line leaves the site as it is.\n  Cookie cf_clearance:   User-Agent of that \
             browser: "
        );
    }

    #[test]
    fn an_empty_answer_leaves_the_site_as_it_is() {
        // An empty line, the end of the input, and a cookie with no browser
        // to it.
        for typed in ["\n", "", "   \n", "abc\n\n", "abc\n"] {
            let (clearance, _) = asked(typed);
            assert!(clearance.is_none(), "{typed:?}");
        }
    }

    #[test]
    fn what_cannot_be_used_is_asked_for_again_a_few_times() {
        let (clearance, shown) = asked("session=1\nabc def\nabc\nBrowser/1.0\n");
        assert!(clearance.is_some());
        assert!(
            shown.contains("  there is no cf_clearance cookie in that\n"),
            "{shown}"
        );
        assert!(
            shown.contains("  the cf_clearance cookie holds what no cookie is written with\n"),
            "{shown}"
        );
        assert_eq!(shown.matches("Cookie cf_clearance: ").count(), 3);

        let (clearance, shown) = asked("a b\na b\na b\nabc\nBrowser/1.0\n");
        assert!(clearance.is_none());
        assert_eq!(shown.matches("Cookie cf_clearance: ").count(), MAX_TRIES);
    }

    #[test]
    fn what_a_site_is_called_cannot_act_on_the_terminal() {
        let mut output = Vec::new();
        ask(
            "site.test\x1b[2J",
            &url("https://site.test/\x1b]0;title\x07"),
            &mut "\n".as_bytes(),
            &mut output,
        )
        .unwrap();
        let shown = String::from_utf8(output).unwrap();
        assert!(
            !shown.chars().any(|c| c.is_control() && c != '\n'),
            "{shown:?}"
        );
    }
}
