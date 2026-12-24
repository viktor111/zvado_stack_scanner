//! What a visit to a page showed, before any conclusions are drawn from it.
//!
//! Collecting ([`crate::fetch`]) and concluding ([`crate::detect`]) meet only
//! here, so the rules can be tried against a snapshot built by hand, or
//! against one kept in a file ([`crate::store`]).

use serde::{Deserialize, Serialize};

use crate::cert::CertInfo;

/// One response received on the way to a page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    /// The address that was requested.
    pub url: String,
    pub status: u16,
    /// Header names, in lower case, with their values, in the order sent.
    pub headers: Vec<(String, String)>,
    /// Address the connection was made to.
    pub address: Option<String>,
}

/// A script the page loads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Script {
    /// The address it was fetched from.
    pub url: String,
    /// Its code, as far as it was read.
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Every response received, in order: any redirects, then the page.
    /// Never empty.
    pub hops: Vec<Hop>,
    /// The page's body, as far as it was read.
    pub body: String,
    /// Why `body` is not the whole page, when it is not.
    pub incomplete: Option<String>,
    /// The certificate of the server that sent the page, when the page came
    /// over TLS.
    pub certificate: Option<CertInfo>,
    /// The scripts the page loads that were fetched, in the page's order.
    pub scripts: Vec<Script>,
    /// How the page's scripts were dealt with, when fetching them was asked
    /// for.
    pub script_count: Option<ScriptCount>,
    /// What became of the API hosts the site's code names, when following
    /// them was asked for.
    #[serde(default)]
    pub apis: Option<Apis>,
    /// What the host answered when asked for pages that are not there, when
    /// that was asked for.
    #[serde(default)]
    pub probes: Option<Vec<Probe>>,
    /// What the DNS says of the host that sent the page, when it was asked.
    #[serde(default)]
    pub dns: Option<Dns>,
    /// Whether the visit took certificates as they came, without verifying
    /// them, and an answer came over TLS. Said of the visit as a whole, in
    /// the snapshot of its page.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unverified: bool,
    /// Whether the visit passed on the clearance that a browser got by
    /// getting past a challenge. The clearance itself is not kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cleared: bool,
    /// Whether the page and its scripts were read from a browser, and not
    /// asked for by zss.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub seen: bool,
}

/// What the DNS says of a host and of the address a page came from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Dns {
    /// The names the host is an alias for, in the order the DNS leads
    /// through them: what its CNAME record names, and so on.
    pub aliases: Vec<String>,
    /// The name servers of the domain the host is in.
    pub name_servers: Vec<String>,
    /// The names that the address the page came from goes by.
    pub reverse: Vec<String>,
    /// Why some of this may be missing, when a question went unanswered.
    pub failed: Option<String>,
}

/// What became of the scripts a page loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptCount {
    /// How many the page loads.
    pub listed: usize,
    /// How many of them were left alone for being on a private address.
    pub refused: usize,
}

/// What became of the API hosts a site's code names.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Apis {
    /// The hosts on the site itself that were followed, the likeliest API
    /// first.
    pub followed: Vec<Followed>,
    /// How many more hosts on the site were left out for being past the
    /// limit.
    pub over_limit: usize,
    /// How many were left alone for being on a private address.
    pub refused: usize,
    /// The API hosts named on other sites. Those are not followed.
    pub elsewhere: Vec<String>,
}

/// A host that was followed from a site's code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Followed {
    /// The address that was asked for: the host's front page.
    pub url: String,
    /// Where the site names the host: `the page`, or a script's file.
    pub named_in: String,
    pub outcome: Outcome,
}

/// How a request beside the one for the page went: to a followed host, or
/// for a page that is not there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// What was sent. Nothing is followed from here: this snapshot has no
    /// scripts, and names no hosts of its own.
    Answered(Box<Snapshot>),
    /// Why there was no answer.
    Failed(String),
}

/// A request for a page that is not there, made to see how the server
/// refuses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Probe {
    /// The address that was asked for.
    pub url: String,
    /// The path of the API that the missing page was asked for under, such
    /// as `/api`. `None` for the one asked for next to the page itself.
    pub under: Option<String>,
    /// Where the site names that path: `the page`, or a script's file.
    /// `None` when it does not, and the path was tried as the usual place.
    pub named_in: Option<String>,
    pub outcome: Outcome,
}

impl Hop {
    /// Whether this is a challenge that Cloudflare set in front of the
    /// site, and not an answer of the site's: a page whose script a browser
    /// runs to be let through, which nothing that only reads the page gets
    /// past.
    ///
    /// Cloudflare marks every such answer with this header, whichever kind
    /// of challenge it is, for clients to tell it by.
    pub fn challenged(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name == "cf-mitigated" && value.trim().eq_ignore_ascii_case("challenge")
        })
    }
}

impl Snapshot {
    /// The response that was not a redirect.
    pub fn page(&self) -> &Hop {
        self.hops.last().expect("a snapshot has at least one hop")
    }
}
