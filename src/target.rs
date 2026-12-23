//! Parsing of scan targets given on the command line or in a targets file.

use std::fmt;
use std::net::Ipv6Addr;

use reqwest::Url;

/// Longest hostname DNS allows.
const MAX_HOST_LENGTH: usize = 253;

/// Longest target accepted at all, in bytes: as it is given, and as the
/// address it comes to.
const MAX_TARGET_LENGTH: usize = 2048;

/// A page to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The address requested first: `http` or `https`, with a host, and
    /// without credentials or a fragment.
    pub url: Url,
}

impl Target {
    /// Parses a host, `host:port`, `[ipv6]:port`, a bare IP address, any of
    /// those followed by a path, or an `http`/`https` URL. A target that
    /// names no scheme is scanned over HTTPS.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty() {
            return Err("empty target".into());
        }
        let too_long = || format!("target is longer than {MAX_TARGET_LENGTH} bytes");
        if input.len() > MAX_TARGET_LENGTH {
            return Err(too_long());
        }
        if input.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return Err("target contains a space or a control character".into());
        }

        // Only a leading scheme counts; "://" may also appear in a query.
        let address = match input.split_once("://") {
            Some((scheme, _)) if is_scheme(scheme) => {
                if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                    return Err(format!(
                        "unsupported scheme {scheme:?} (only http and https can be scanned)"
                    ));
                }
                input.to_string()
            }
            // A bare IPv6 address, whose colons are not port separators.
            _ if input.parse::<Ipv6Addr>().is_ok() => format!("https://[{input}]"),
            _ => format!("https://{input}"),
        };

        let mut url = Url::parse(&address).map_err(|e| e.to_string())?;
        let host = url.host_str().unwrap_or_default();
        if host.is_empty() {
            return Err("empty host".into());
        }
        if host.len() > MAX_HOST_LENGTH {
            return Err(format!("host is longer than {MAX_HOST_LENGTH} characters"));
        }
        if url.port() == Some(0) {
            return Err("invalid port \"0\"".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("a user name or password in the address is not supported".into());
        }
        url.set_fragment(None);
        // Letters that an address cannot hold are written as three bytes
        // or more each in it. The address is what a snapshot keeps, and
        // what is read back as the target when the snapshot is replayed.
        if url.as_str().len() > MAX_TARGET_LENGTH {
            return Err(format!("{}, written as an address", too_long()));
        }

        Ok(Target { url })
    }
}

fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// The address as it is requested, leaving out what goes without saying: the
/// `https` scheme and the path of a site's front page.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.url.as_str();
        let text = text.strip_prefix("https://").unwrap_or(text);
        let front_page = self.url.path() == "/" && self.url.query().is_none();
        match text.strip_suffix('/') {
            Some(bare) if front_page => f.write_str(bare),
            _ => f.write_str(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The address a target is requested at, and the name it is shown under.
    fn parse(input: &str) -> (String, String) {
        let target = Target::parse(input).unwrap();
        (target.url.to_string(), target.to_string())
    }

    #[test]
    fn a_bare_host_is_scanned_over_https() {
        assert_eq!(
            parse("example.com"),
            ("https://example.com/".into(), "example.com".into())
        );
        assert_eq!(parse("  example.com \n").0, "https://example.com/");
    }

    #[test]
    fn port_and_path_are_kept() {
        assert_eq!(
            parse("example.com:8443/app?tab=1"),
            (
                "https://example.com:8443/app?tab=1".into(),
                "example.com:8443/app?tab=1".into()
            )
        );
        assert_eq!(parse("10.0.0.1:8080").0, "https://10.0.0.1:8080/");
    }

    #[test]
    fn a_url_keeps_its_scheme() {
        assert_eq!(
            parse("http://example.com"),
            ("http://example.com/".into(), "http://example.com".into())
        );
        assert_eq!(
            parse("HTTPS://Example.COM/Docs").0,
            "https://example.com/Docs"
        );
    }

    #[test]
    fn a_fragment_is_dropped() {
        assert_eq!(
            parse("example.com/docs#install").0,
            "https://example.com/docs"
        );
    }

    #[test]
    fn ipv6_forms() {
        assert_eq!(parse("::1"), ("https://[::1]/".into(), "[::1]".into()));
        assert_eq!(parse("[2001:db8::1]").0, "https://[2001:db8::1]/");
        assert_eq!(parse("[2001:db8::1]:8443").0, "https://[2001:db8::1]:8443/");
    }

    #[test]
    fn only_a_leading_scheme_counts() {
        assert_eq!(
            parse("localhost:1/login?next=https://127.0.0.1:2/").0,
            "https://localhost:1/login?next=https://127.0.0.1:2/"
        );
        assert_eq!(
            parse("example.com/?u=ftp://other.test").0,
            "https://example.com/?u=ftp://other.test"
        );
    }

    #[test]
    fn other_schemes_are_refused() {
        for bad in [
            "ftp://example.com",
            "file:///etc/passwd",
            "svc+tls://a.test",
        ] {
            let error = Target::parse(bad).unwrap_err();
            assert!(error.contains("unsupported scheme"), "{bad:?}: {error}");
        }
    }

    #[test]
    fn credentials_are_refused() {
        for bad in ["https://user:secret@example.com", "user@example.com"] {
            assert!(Target::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn rejects_targets_that_are_too_long_or_not_printable() {
        let long = format!("{}.test", "a".repeat(250));
        assert!(Target::parse(&long).is_err());
        assert!(Target::parse(&format!("a.test/{}", "x".repeat(3000))).is_err());
        for bad in [
            "a\x1b]0;title\x07.test",
            "a\u{9b}.test",
            "a\x7f.test",
            "a b.test",
            "a.test/one two",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            "",
            "   ",
            ":443",
            "host:0",
            "host:99999",
            "host:https",
            "[::1",
            "[::1]x",
            "a:b:c",
            "https://",
        ] {
            assert!(Target::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn a_target_is_only_so_long_as_given_and_as_an_address() {
        let long = |path: &str| Target::parse(&format!("example.com/{path}"));
        assert!(long(&"a".repeat(2000)).is_ok());
        assert_eq!(
            long(&"a".repeat(2100)).unwrap_err(),
            "target is longer than 2048 bytes"
        );
        // A letter that an address has to write as six bytes: within the
        // length as given, and far beyond it as the address that a snapshot
        // would keep and a replay would be given back.
        assert_eq!(
            long(&"\u{e9}".repeat(500)).unwrap_err(),
            "target is longer than 2048 bytes, written as an address"
        );
        let kept = long(&"\u{e9}".repeat(300)).unwrap();
        assert_eq!(Target::parse(kept.url.as_str()).unwrap(), kept);
    }
}
