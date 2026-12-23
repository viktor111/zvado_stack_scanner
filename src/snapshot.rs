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
}

/// What became of the scripts a page loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptCount {
    /// How many the page loads.
    pub listed: usize,
    /// How many of them were left alone for being on a private address.
    pub refused: usize,
}

impl Snapshot {
    /// The response that was not a redirect.
    pub fn page(&self) -> &Hop {
        self.hops.last().expect("a snapshot has at least one hop")
    }
}
