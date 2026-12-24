//! Visiting a target and recording what the server showed along the way.

use std::borrow::Cow;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{ACCEPT, COOKIE, HeaderMap, HeaderValue, LOCATION, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::tls::TlsInfo;
use reqwest::{Client, ClientBuilder, RequestBuilder, Response, Url};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::apis;
use crate::browser::Browser;
use crate::cert::CertInfo;
use crate::clearance::Clearance;
use crate::dns::Lookups;
use crate::guard::{self, Proxies, PublicOnly};
use crate::page::Page;
use crate::probe::{self, Place};
use crate::snapshot::{Apis, Dns, Followed, Hop, Outcome, Probe, Script, ScriptCount, Snapshot};
use crate::target::Target;

/// Most redirects followed on the way to a page.
const MAX_REDIRECTS: usize = 10;

/// Most of a page's body that is read, in bytes. What identifies a site sits
/// near the top of its page, and a server is free to send without end.
pub(crate) const MAX_BODY: usize = 2 * 1024 * 1024;

/// Most scripts fetched for one page.
pub(crate) const MAX_SCRIPTS: usize = 16;

/// Most that is read of one script, and of all of a page's scripts together,
/// in bytes.
pub(crate) const MAX_SCRIPT_BODY: usize = 4 * 1024 * 1024;
pub(crate) const MAX_SCRIPTS_TOTAL: usize = 16 * 1024 * 1024;

/// Scripts of one page fetched at the same time.
const SCRIPT_CONCURRENCY: usize = 6;

/// Most redirects followed on the way to a script.
const MAX_SCRIPT_REDIRECTS: usize = 3;

/// Most that is read of an answer that is not the page, in bytes: what an
/// API host sends, and what comes back for a page that is not there. What
/// identifies a server is in the headers and in a short error page.
const MAX_SIDE_BODY: usize = 256 * 1024;

/// API hosts of one site visited at the same time.
const API_CONCURRENCY: usize = 6;

pub struct Options {
    /// Budget for one attempt at a target: every redirect, the page, the
    /// page's scripts, the hosts that are followed from it, and the pages
    /// that are not there.
    pub timeout: Duration,
    pub user_agent: String,
    /// Visit servers whose certificate cannot be verified as well.
    pub insecure: bool,
    /// Fetch the scripts a page loads, to look inside them.
    pub scripts: bool,
    /// Let a site on the public internet lead to private addresses.
    pub allow_private: bool,
    /// Visit the API hosts on a site that its code names, at most this many
    /// of them, to see what answers there.
    pub follow_apis: Option<usize>,
    /// Ask for pages that are not there, to see how the server refuses.
    pub deep: bool,
    /// Ask the DNS what it says of the hosts that are visited.
    pub dns: bool,
}

/// Why a target could not be visited.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    /// Whether another attempt might go better.
    pub retryable: bool,
    /// The host is on a private address, where a public site may not lead.
    pub private: bool,
}

pub struct Fetcher {
    /// Connects wherever it is asked to.
    open: Client,
    /// Connects to public addresses only. `None` when a public site may lead
    /// anywhere.
    public_only: Option<Client>,
    /// The proxies that requests go through, as far as the environment
    /// names any.
    proxies: Proxies,
    timeout: Duration,
    /// Whether certificates are taken as they come.
    insecure: bool,
    scripts: bool,
    follow_apis: Option<usize>,
    deep: bool,
    /// What the DNS is asked through, when it is asked.
    lookups: Option<Arc<Lookups>>,
}

/// How one target is visited.
#[derive(Clone)]
struct Visit {
    client: Client,
    /// Whether what the site leads to is held to public addresses.
    guarded: bool,
    proxies: Proxies,
    deadline: Instant,
    /// What the deadline was set from, for saying so when it passes.
    timeout: Duration,
    lookups: Option<Arc<Lookups>>,
    /// What a browser got by getting past a challenge, when that was
    /// passed on.
    clearance: Option<Arc<Clearance>>,
}

impl Fetcher {
    pub fn new(options: Options) -> reqwest::Result<Self> {
        Self::build(options, true)
    }

    /// `proxies` says whether requests go through the proxy that the
    /// environment names, if it names one.
    fn build(options: Options, proxies: bool) -> reqwest::Result<Self> {
        let proxied = proxies;
        let proxies = match proxied {
            true => Proxies::from_env(),
            false => Proxies::default(),
        };
        let public_only = if options.allow_private {
            None
        } else {
            let guard = PublicOnly {
                proxies: proxies.clone(),
            };
            Some(builder(&options, Some(guard), proxied).build()?)
        };
        Ok(Fetcher {
            open: builder(&options, None, proxied).build()?,
            public_only,
            timeout: options.timeout,
            insecure: options.insecure,
            scripts: options.scripts,
            follow_apis: options.follow_apis,
            deep: options.deep,
            // Behind a proxy it is the proxy that looks names up, and zss
            // asks nothing about a site on its own.
            lookups: (options.dns && !proxies.any()).then(|| Arc::new(Lookups::system())),
            proxies,
        })
    }

    /// Requests the target's page, following redirects, then the scripts the
    /// page loads, and then the API hosts that the page and its scripts name
    /// and the pages that are not there, as far as each was asked for. The
    /// DNS is asked about the host meanwhile.
    pub async fn fetch(&self, target: &Target) -> Result<Snapshot, Failure> {
        let deadline = Instant::now() + self.timeout;
        self.visit(target, self.guards(target), deadline, None)
            .await
    }

    /// The same, as the browser that got `clearance`: with its cookie and
    /// its User-Agent, wherever the clearance holds.
    pub async fn fetch_cleared(
        &self,
        target: &Target,
        clearance: &Clearance,
    ) -> Result<Snapshot, Failure> {
        let deadline = Instant::now() + self.timeout;
        let clearance = Some(Arc::new(clearance.clone()));
        self.visit(target, self.guards(target), deadline, clearance)
            .await
    }

    /// Whether the visit to `target` is held to public addresses.
    ///
    /// A target that is written as a private address or as `localhost` is
    /// the user's own choice, and so is what it leads to. Any other is held
    /// to public addresses, itself included: what a name resolves to is for
    /// its DNS to say, and a site could have the guard taken off by it.
    fn guards(&self, target: &Target) -> bool {
        self.public_only.is_some() && !guard::names_private_place(&target.url)
    }

    async fn visit(
        &self,
        target: &Target,
        guarded: bool,
        deadline: Instant,
        clearance: Option<Arc<Clearance>>,
    ) -> Result<Snapshot, Failure> {
        let cleared = clearance.is_some();
        let visit = Visit {
            client: match &self.public_only {
                Some(client) if guarded => client.clone(),
                _ => self.open.clone(),
            },
            guarded,
            proxies: self.proxies.clone(),
            deadline,
            timeout: self.timeout,
            lookups: self.lookups.clone(),
            clearance,
        };

        // A target that is a private address written out is not held to
        // public ones, so there is only its name to judge here.
        if visit.at_private_proxy(&target.url).await {
            return Err(private_target());
        }
        let page = load(&visit, target.url.clone(), MAX_BODY, Redirects::Anywhere).await?;
        // The DNS has nothing to wait for but the page, and what is read
        // next does not wait for the DNS.
        let asked = Asked::of(&page);
        let (dns, mut snapshot) = tokio::join!(
            asked.answer(&visit, true),
            self.read_on(&visit, target, page)
        );
        snapshot.dns = dns;
        snapshot.cleared = cleared;
        // Said where it made a difference: of an answer that came over TLS.
        snapshot.unverified = self.insecure
            && snapshot
                .hops
                .iter()
                .any(|hop| hop.url.starts_with("https://"));
        Ok(snapshot)
    }

    /// Reads the target's page from `browser`, which opens it in a tab and
    /// waits there for whoever sits at it to get past a challenge, if one
    /// shows. The page and its scripts are what the browser got. What zss
    /// can ask for itself, it asks for: whose certificate the site shows,
    /// what the DNS says of it, and whatever else was asked for, which a
    /// site that lets only browsers in may answer with its challenge.
    pub async fn fetch_seen(
        &self,
        target: &Target,
        browser: &Browser,
    ) -> Result<Snapshot, Failure> {
        let guarded = self.guards(target);
        let visit = |deadline| Visit {
            client: match &self.public_only {
                Some(client) if guarded => client.clone(),
                _ => self.open.clone(),
            },
            guarded,
            proxies: self.proxies.clone(),
            deadline,
            timeout: self.timeout,
            lookups: self.lookups.clone(),
            clearance: None,
        };

        // The site is asked first as it always is. That says whether the
        // target may be visited at all, and brings the certificate.
        let first = visit(Instant::now() + self.timeout);
        if first.at_private_proxy(&target.url).await {
            return Err(private_target());
        }
        let own = load(&first, target.url.clone(), MAX_BODY, Redirects::Anywhere).await?;

        let seen = browser
            .open(&target.url, self.timeout)
            .await
            .map_err(|message| Failure {
                message,
                retryable: false,
                private: false,
            })?;
        // A browser goes wherever a site sends it. What a site held to
        // public addresses sent it to on a private one is not taken.
        if guarded && let Some(private) = led_to_private(&seen.hops) {
            return Err(private_redirect(&private));
        }

        let same_host = |a: &Hop, b: &Hop| {
            let host = |hop: &Hop| {
                Url::parse(&hop.url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
            };
            host(a).is_some() && host(a) == host(b)
        };
        let certificate = seen
            .hops
            .last()
            .filter(|page| same_host(page, own.page()))
            .and(own.certificate);
        let snapshot = Snapshot {
            hops: seen.hops,
            body: seen.body,
            incomplete: seen.incomplete,
            certificate,
            scripts: match self.scripts {
                true => seen.scripts,
                false => Vec::new(),
            },
            script_count: self.scripts.then_some(ScriptCount {
                listed: seen.listed,
                refused: 0,
            }),
            apis: None,
            probes: None,
            dns: None,
            unverified: false,
            cleared: false,
            seen: true,
        };

        // The person at the browser took their time, so the rest has its own.
        let rest = visit(Instant::now() + self.timeout);
        let asked = Asked::of(&snapshot);
        let (dns, mut snapshot) =
            tokio::join!(asked.answer(&rest, true), self.follow_on(&rest, snapshot));
        snapshot.dns = dns;
        snapshot.unverified = self.insecure && snapshot.certificate.is_some();
        Ok(snapshot)
    }

    /// Reads what `snapshot`, which holds a page, leads to.
    async fn read_on(&self, visit: &Visit, target: &Target, mut snapshot: Snapshot) -> Snapshot {
        if self.scripts {
            // The address came from a URL, so it is one.
            let page_url = Url::parse(&snapshot.page().url).unwrap_or_else(|_| target.url.clone());
            let (scripts, count) = fetch_scripts(visit, &page_url, &snapshot.body).await;
            snapshot.scripts = scripts;
            snapshot.script_count = Some(count);
        }
        self.follow_on(visit, snapshot).await
    }

    /// Asks for what a page and its scripts, which `snapshot` holds, lead
    /// to beyond themselves.
    async fn follow_on(&self, visit: &Visit, mut snapshot: Snapshot) -> Snapshot {
        // Both go by what the page and its scripts say, and neither waits
        // for the other.
        let (apis, probes) = tokio::join!(
            async {
                match self.follow_apis {
                    Some(limit) => Some(follow_apis(visit, &snapshot, limit, self.deep).await),
                    None => None,
                }
            },
            async {
                match (self.deep, Url::parse(&snapshot.page().url)) {
                    (true, Ok(page_url)) => {
                        let places = probe::places(&page_url, &snapshot.body, &snapshot.scripts);
                        Some(ask_all(visit, places).await)
                    }
                    _ => None,
                }
            },
        );
        snapshot.apis = apis;
        snapshot.probes = probes;
        snapshot
    }
}

impl Visit {
    /// A request for `url`. Where the clearance of a browser holds, it goes
    /// as that browser: with the cookie that says the challenge was passed
    /// and the User-Agent it was passed with. Everywhere else it goes as
    /// zss, and without the cookie.
    fn get(&self, url: &Url) -> RequestBuilder {
        let request = self.client.get(url.clone());
        match &self.clearance {
            Some(clearance) if clearance.applies(url) => request
                .header(COOKIE, clearance.cookie().clone())
                .header(USER_AGENT, clearance.user_agent().clone()),
            _ => request,
        }
    }

    /// Whether `url`, which the site leads to, is one that may not be
    /// asked for: a private address written out, where the visit is held
    /// to public ones. A name is judged when it is connected to, but for
    /// the names of the proxies, which have to be judged here.
    async fn forbids(&self, url: &Url) -> bool {
        self.guarded && (guard::names_private_address(url) || self.at_private_proxy(url).await)
    }

    /// Whether `url` is for the host of a proxy, by its name, and that host
    /// is on a private address the visit is held away from.
    async fn at_private_proxy(&self, url: &Url) -> bool {
        self.guarded
            && timeout_at(self.deadline, self.proxies.reached_privately(url))
                .await
                .unwrap_or(true)
    }
}

/// What the DNS is asked about the host that sent a page.
struct Asked {
    /// The host's name, when it has one.
    host: Option<String>,
    /// The address the page came from.
    address: Option<IpAddr>,
}

impl Asked {
    fn of(page: &Snapshot) -> Self {
        let page = page.page();
        let host = Url::parse(&page.url)
            .ok()
            .and_then(|url| url.domain().map(str::to_string));
        let address = page
            .address
            .as_deref()
            .and_then(|address| address.parse::<SocketAddr>().ok())
            .map(|address| address.ip());
        Asked { host, address }
    }

    /// What the DNS says, when it is asked and there is something to ask.
    /// The domain's name servers are asked for with `name_servers`.
    async fn answer(self, visit: &Visit, name_servers: bool) -> Option<Dns> {
        let lookups = visit.lookups.as_ref()?;
        // No question is given longer than the visit has, and what the
        // others learnt by then is kept.
        lookups
            .records(
                self.host.as_deref(),
                self.address,
                name_servers,
                visit.deadline,
            )
            .await
    }
}

/// How far a redirect is followed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Redirects {
    /// Wherever it leads, as a browser would.
    Anywhere,
    /// Only to the host that was asked. One that leads off it is taken as
    /// the host's answer.
    SameHost,
}

/// Requests `url`, following redirects as far as `redirects` says, and reads
/// up to `max_body` bytes of what is there. The snapshot holds that one page
/// and nothing it leads to.
async fn load(
    visit: &Visit,
    mut url: Url,
    max_body: usize,
    redirects: Redirects,
) -> Result<Snapshot, Failure> {
    let asked = apis::place(&url);
    let mut hops = Vec::new();
    let response = loop {
        let request = visit.get(&url).send();
        let response = match timeout_at(visit.deadline, request).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) if guard::refused(&error) => {
                return Err(if hops.is_empty() {
                    private_target()
                } else {
                    private_redirect(&url)
                });
            }
            Ok(Err(error)) => return Err(failure(&error)),
            Err(_) => return Err(timed_out(visit.timeout)),
        };
        hops.push(hop(&response, visit.proxies.any()));

        let Some(next) = redirect(&response) else {
            break response;
        };
        if redirects == Redirects::SameHost && apis::place(&next) != asked {
            break response;
        }
        if hops.len() > MAX_REDIRECTS {
            return Err(Failure {
                message: format!("gave up after {MAX_REDIRECTS} redirects"),
                retryable: false,
                private: false,
            });
        }
        if visit.forbids(&next).await {
            return Err(private_redirect(&next));
        }
        url = next;
    };

    let certificate = response
        .extensions()
        .get::<TlsInfo>()
        .and_then(TlsInfo::peer_certificate)
        .and_then(|der| CertInfo::from_der(der, unix_now()).ok());
    let (body, end) = read(response, visit.deadline, limit(max_body)).await;
    let body = text(&body);
    let incomplete = match end {
        End::Whole => None,
        End::Limit => Some(format!(
            "only the first {} of the page were examined",
            if max_body >= 1024 * 1024 {
                format!("{} MiB", max_body / (1024 * 1024))
            } else {
                format!("{} KiB", max_body / 1024)
            }
        )),
        End::Broken(cause) => Some(format!(
            "the page arrived incomplete ({cause}), so only part of it was examined"
        )),
        End::TimedOut => Some(
            "the page did not finish arriving in time, so only part of it was examined".to_string(),
        ),
    };

    Ok(Snapshot {
        hops,
        body,
        incomplete,
        certificate,
        scripts: Vec::new(),
        script_count: None,
        apis: None,
        probes: None,
        dns: None,
        unverified: false,
        cleared: false,
        seen: false,
    })
}

/// Asks for each of `places`, one after the other: a handful of requests
/// for what is not there, arriving all at once, is what a site's limits on
/// how often it may be asked are set against.
///
/// A redirect is followed only within the host, as for an API host: a site
/// that sends whoever asks for a missing page to another host has said all
/// it will about that page.
async fn ask_all(visit: &Visit, places: Vec<Place>) -> Vec<Probe> {
    let mut asked = Vec::with_capacity(places.len());
    for place in places {
        let answer = load(visit, place.url.clone(), MAX_SIDE_BODY, Redirects::SameHost).await;
        asked.push(Probe {
            url: place.url.to_string(),
            under: place.under,
            named_in: place.named_in,
            outcome: match answer {
                Ok(answer) => Outcome::Answered(Box::new(answer)),
                Err(failure) => Outcome::Failed(failure.message),
            },
        });
    }
    asked
}

/// Visits the API hosts that the site's code names: the front page of each,
/// at the same time, and nothing that those lead to in turn.
///
/// Many an API host has nothing at its front page but a redirect to the
/// site or to its documentation. What runs there is not what runs the API,
/// so such a redirect is kept as the host's answer and not followed.
///
/// With `deep`, a host that answered is also asked for a page that is not
/// there. For the host whose front page only sends its visitors elsewhere,
/// that is the one answer its own server gives.
async fn follow_apis(visit: &Visit, snapshot: &Snapshot, limit: usize, deep: bool) -> Apis {
    let Ok(page_url) = Url::parse(&snapshot.page().url) else {
        return Apis::default();
    };
    let named = apis::named(
        &page_url,
        &snapshot.hops,
        &snapshot.body,
        &snapshot.scripts,
        limit,
    );

    let permits = Arc::new(Semaphore::new(API_CONCURRENCY));
    let mut tasks = JoinSet::new();
    for (index, candidate) in named.follow.into_iter().enumerate() {
        let (visit, permits) = (visit.clone(), permits.clone());
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            let mut outcome = if visit.forbids(&candidate.url).await {
                Err(private_target())
            } else {
                load(
                    &visit,
                    candidate.url.clone(),
                    MAX_SIDE_BODY,
                    Redirects::SameHost,
                )
                .await
            };
            if let Ok(answer) = &mut outcome {
                // The host is in the domain the page is in, whose name
                // servers the page's own record tells.
                let asked = Asked::of(answer);
                let (dns, probes) = tokio::join!(asked.answer(&visit, false), async {
                    if !deep {
                        return None;
                    }
                    // Where the host answered, which may be over another
                    // scheme than the one it was named with.
                    let place = Url::parse(&answer.page().url)
                        .ok()
                        .and_then(|host| probe::place(&host));
                    Some(ask_all(&visit, place.into_iter().collect()).await)
                });
                answer.dns = dns;
                answer.probes = probes;
            }
            (index, candidate, outcome)
        });
    }

    let mut visited = Vec::new();
    let mut refused = 0;
    while let Some(result) = tasks.join_next().await {
        let Ok((index, candidate, outcome)) = result else {
            continue;
        };
        let outcome = match outcome {
            Ok(answer) => Outcome::Answered(Box::new(answer)),
            Err(failure) if failure.private => {
                refused += 1;
                continue;
            }
            Err(failure) => Outcome::Failed(failure.message),
        };
        visited.push((
            index,
            Followed {
                url: candidate.url.to_string(),
                named_in: candidate.named_in,
                outcome,
            },
        ));
    }
    visited.sort_by_key(|(index, _)| *index);
    Apis {
        followed: visited.into_iter().map(|(_, followed)| followed).collect(),
        over_limit: named.over_limit,
        refused,
        elsewhere: named.elsewhere,
    }
}

fn timed_out(timeout: Duration) -> Failure {
    Failure {
        message: format!(
            "timed out after {}s (--timeout allows more)",
            timeout.as_secs_f32()
        ),
        retryable: true,
        private: false,
    }
}

/// The makings of an HTTP client that visits as `options` say: one that
/// resolves names through `guard`, when there is one, and that goes through
/// the proxies of the environment when `proxied`.
fn builder(options: &Options, guard: Option<PublicOnly>, proxied: bool) -> ClientBuilder {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"),
    );
    let mut builder = Client::builder()
        .user_agent(options.user_agent.as_str())
        .default_headers(headers)
        // Redirects are followed here, so that every response on the way
        // is kept and every step can be checked.
        .redirect(Policy::none())
        .tls_info(true)
        .tls_danger_accept_invalid_certs(options.insecure);
    if !proxied {
        builder = builder.no_proxy();
    }
    // The guard resolves every name that is connected to from here. What
    // goes through a proxy is resolved by the proxy, and which requests
    // those are is for the environment to say: one variable may cover one
    // scheme only, and another may exempt hosts.
    if let Some(guard) = guard {
        builder = builder.dns_resolver(guard);
    }
    builder
}

/// What is kept of `response`. Behind a proxy the address it came from is
/// the proxy's and says nothing of the site, so it is not kept.
fn hop(response: &Response, proxied: bool) -> Hop {
    Hop {
        url: response.url().to_string(),
        status: response.status().as_u16(),
        headers: response
            .headers()
            .iter()
            .map(|(name, value)| {
                let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                (name.as_str().to_string(), value)
            })
            .collect(),
        address: response
            .remote_addr()
            .filter(|_| !proxied)
            .map(|address| address.to_string()),
    }
}

/// The first of `hops` that says of itself that it is on this machine or its
/// network, when one does.
fn led_to_private(hops: &[Hop]) -> Option<Url> {
    hops.iter()
        .filter_map(|hop| Url::parse(&hop.url).ok())
        .find(guard::names_private_place)
}

/// Where `response` sends the visitor on to, if it is a redirect that can be
/// followed. One that cannot is treated as the page it stands in for.
fn redirect(response: &Response) -> Option<Url> {
    if !response.status().is_redirection() {
        return None;
    }
    let location = written(response.headers().get(LOCATION)?.as_bytes());
    let next = response.url().join(&location).ok()?;
    matches!(next.scheme(), "http" | "https").then_some(next)
}

/// An address as a header gives it, in bytes, as text that an address can
/// be read from.
///
/// Addresses are sent with letters beyond ASCII as they are, though they
/// should not be, and browsers follow them. UTF-8 is read as the text it
/// is, and has its letters written as `%XX` when the address is put
/// together. In any other encoding it is the bytes that the server means,
/// so each of those is written as `%XX` here.
fn written(address: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(address) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(
            address
                .iter()
                .map(|&byte| match byte.is_ascii() {
                    true => char::from(byte).to_string(),
                    false => format!("%{byte:02X}"),
                })
                .collect(),
        ),
    }
}

/// What was read of a body, as text. What is not text is kept as the
/// character that stands for that: bytes that are not UTF-8, and the control
/// characters other than tabs, line ends and page breaks.
///
/// A snapshot is written as JSON, in which each of those control characters
/// takes six bytes. A site that sends megabytes of them would have its
/// snapshot come to six times what was read, which is more than is read
/// back, and nothing that is looked for is written with them.
pub(crate) fn text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let not_text = |c: char| c < ' ' && !matches!(c, '\t' | '\n' | '\r' | '\x0c');
    match text.contains(not_text) {
        true => text
            .chars()
            .map(|c| match not_text(c) {
                true => char::REPLACEMENT_CHARACTER,
                false => c,
            })
            .collect(),
        false => text.into_owned(),
    }
}

/// How the reading of a body came to a stop.
enum End {
    /// Everything the server sent was read.
    Whole,
    /// As much was read as is allowed.
    Limit,
    /// The connection failed part of the way through.
    Broken(String),
    TimedOut,
}

/// A limit of `bytes` for [`read`].
fn limit(bytes: usize) -> impl FnMut(usize) -> usize {
    let mut left = bytes;
    move |wanted| {
        let granted = wanted.min(left);
        left -= granted;
        granted
    }
}

/// Reads the body of `response` until it ends, until `deadline`, or until
/// `grant` allows no more. `grant` is asked for each piece that arrives and
/// answers with how many of its bytes may be kept.
async fn read(
    mut response: Response,
    deadline: Instant,
    mut grant: impl FnMut(usize) -> usize,
) -> (Vec<u8>, End) {
    let mut bytes = Vec::new();
    let end = loop {
        match timeout_at(deadline, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let granted = grant(chunk.len());
                bytes.extend_from_slice(&chunk[..granted]);
                if granted < chunk.len() {
                    break End::Limit;
                }
            }
            Ok(Ok(None)) => break End::Whole,
            Ok(Err(error)) => break End::Broken(root_cause(&error)),
            Err(_) => break End::TimedOut,
        }
    };
    (bytes, end)
}

/// Fetches the scripts that the page at `page_url` loads, as many as the
/// limits allow, with those from the page's own host first. Returns the
/// ones that could be read, in the order the page lists them.
async fn fetch_scripts(visit: &Visit, page_url: &Url, body: &str) -> (Vec<Script>, ScriptCount) {
    let mut urls: Vec<(usize, Url)> = Page::parse(body)
        .script_urls(page_url)
        .into_iter()
        .enumerate()
        .collect();
    let listed = urls.len();
    // The site's own code says more about it than what it borrows.
    urls.sort_by_key(|(_, url)| url.host_str() != page_url.host_str());
    urls.truncate(MAX_SCRIPTS);

    let budget = Arc::new(AtomicUsize::new(MAX_SCRIPTS_TOTAL));
    let permits = Arc::new(Semaphore::new(SCRIPT_CONCURRENCY));
    let mut tasks = JoinSet::new();
    for (index, url) in urls {
        let (visit, budget, permits) = (visit.clone(), budget.clone(), permits.clone());
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.ok();
            (index, fetch_script(&visit, url, &budget).await)
        });
    }

    let mut scripts = Vec::new();
    let mut refused = 0;
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok((index, Ok(script))) => scripts.push((index, script)),
            Ok((_, Err(Skipped::Private))) => refused += 1,
            Ok((_, Err(Skipped::Unread))) | Err(_) => {}
        }
    }
    scripts.sort_by_key(|(index, _)| *index);
    (
        scripts.into_iter().map(|(_, script)| script).collect(),
        ScriptCount { listed, refused },
    )
}

/// Why a script was not read.
enum Skipped {
    /// It is on a private address, which a public site may not lead to.
    Private,
    /// It could not be fetched, or there was nothing in it.
    Unread,
}

/// Fetches one script, keeping its share of `budget` bytes. A script that
/// arrives only in part is kept as far as it came.
async fn fetch_script(
    visit: &Visit,
    mut url: Url,
    budget: &AtomicUsize,
) -> Result<Script, Skipped> {
    for _ in 0..=MAX_SCRIPT_REDIRECTS {
        if visit.forbids(&url).await {
            return Err(Skipped::Private);
        }
        let request = visit.get(&url).header(ACCEPT, "*/*").send();
        let response = match timeout_at(visit.deadline, request).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) if guard::refused(&error) => return Err(Skipped::Private),
            _ => return Err(Skipped::Unread),
        };
        if let Some(next) = redirect(&response) {
            url = next;
            continue;
        }
        if !response.status().is_success() {
            return Err(Skipped::Unread);
        }

        let mut own = limit(MAX_SCRIPT_BODY);
        let grant = |wanted| {
            let wanted = own(wanted);
            let mut granted = 0;
            let _ = budget.try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                granted = wanted.min(left);
                Some(left - granted)
            });
            granted
        };
        let (body, _) = read(response, visit.deadline, grant).await;
        if body.is_empty() {
            return Err(Skipped::Unread);
        }
        return Ok(Script {
            url: url.to_string(),
            body: text(&body),
        });
    }
    Err(Skipped::Unread)
}

/// The host is on a private address, which its name does not say.
fn private_target() -> Failure {
    Failure {
        message: "the name resolves to a private address (--allow-private scans it regardless)"
            .to_string(),
        retryable: false,
        private: true,
    }
}

fn private_redirect(to: &Url) -> Failure {
    Failure {
        message: format!(
            "the site redirects to a private address, {to}, which was not followed \
             (--allow-private follows it)"
        ),
        retryable: false,
        private: false,
    }
}

fn failure(error: &reqwest::Error) -> Failure {
    let cause = root_cause(error);
    // The server answered, with a certificate that was refused. It will
    // present the same one again.
    if cause.to_lowercase().contains("certificate") {
        return Failure {
            message: format!("{cause} (--insecure scans the site regardless)"),
            retryable: false,
            private: false,
        };
    }
    let message = if error.is_connect() {
        format!("cannot connect: {cause}")
    } else {
        cause
    };
    Failure {
        message,
        retryable: error.is_connect() || error.is_timeout() || error.is_request(),
        private: false,
    }
}

/// What went wrong at the bottom of `error`. The outer layers only say that
/// a request failed, which the reader knows.
fn root_cause(error: &dyn Error) -> String {
    let mut cause = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    cause.to_string()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    use rustls::ServerConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::testing::{NameServer, name_server, read_request, response, serve, target};

    fn options(timeout: Duration) -> Options {
        Options {
            timeout,
            user_agent: "zss-test".into(),
            insecure: false,
            scripts: true,
            allow_private: false,
            follow_apis: None,
            deep: false,
            dns: false,
        }
    }

    /// A fetcher that goes straight to the server, whatever proxy the
    /// environment of the tests names.
    fn fetcher_with(options: Options) -> Fetcher {
        Fetcher::build(options, false).unwrap()
    }

    fn fetcher(timeout: Duration, insecure: bool) -> Fetcher {
        fetcher_with(Options {
            insecure,
            ..options(timeout)
        })
    }

    /// Visits a local server the way a site on the public internet is
    /// visited: held to public addresses in what it leads to.
    async fn fetch_guarded(port: u16) -> Result<Snapshot, Failure> {
        let deadline = Instant::now() + Duration::from_secs(5);
        fetcher(Duration::from_secs(5), false)
            .visit(&target(port, "/"), true, deadline, None)
            .await
    }

    /// A page that loads `scripts`.
    fn page_loading(scripts: &[String]) -> String {
        let tags: String = scripts
            .iter()
            .map(|src| format!(r#"<script src="{src}"></script>"#))
            .collect();
        response("200 OK", &[], &format!("<html><head>{tags}</head></html>"))
    }

    /// The path a request asks for.
    fn path(request: &str) -> &str {
        request.split(' ').nth(1).unwrap_or_default()
    }

    fn fetched(visit: &Snapshot, port: u16) -> Vec<(String, String)> {
        visit
            .scripts
            .iter()
            .map(|script| {
                let path = script.url.rsplit_once(&port.to_string()).unwrap().1;
                (path.to_string(), script.body.clone())
            })
            .collect()
    }

    async fn fetch(port: u16, path: &str) -> Result<Snapshot, Failure> {
        fetcher(Duration::from_secs(5), false)
            .fetch(&target(port, path))
            .await
    }

    #[tokio::test]
    async fn a_page_is_fetched_with_its_headers() {
        let port = serve(|_| {
            response(
                "200 OK",
                &[("Server", "widget/1.0"), ("X-Powered-By", "Tests")],
                "<p>hello</p>",
            )
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.hops.len(), 1);
        let page = visit.page();
        assert_eq!(page.url, format!("http://127.0.0.1:{port}/"));
        assert_eq!(page.status, 200);
        assert!(
            page.headers
                .contains(&("server".into(), "widget/1.0".into()))
        );
        assert!(
            page.headers
                .contains(&("x-powered-by".into(), "Tests".into()))
        );
        assert_eq!(page.address, Some(format!("127.0.0.1:{port}")));
        assert_eq!(visit.body, "<p>hello</p>");
        assert_eq!(visit.incomplete, None);
        assert!(visit.certificate.is_none());
    }

    #[tokio::test]
    async fn the_request_names_the_scanner_and_asks_for_html() {
        let port = serve(|request| response("200 OK", &[], &request.to_lowercase())).await;

        let visit = fetch(port, "/").await.unwrap();

        assert!(
            visit.body.contains("user-agent: zss-test\r\n"),
            "{}",
            visit.body
        );
        assert!(visit.body.contains("accept: text/html"), "{}", visit.body);
    }

    #[tokio::test]
    async fn redirects_are_followed_and_every_response_is_kept() {
        let port = serve(|request| {
            if request.starts_with("GET / ") {
                response(
                    "302 Found",
                    &[("Location", "/start"), ("Set-Cookie", "first=1")],
                    "",
                )
            } else if request.starts_with("GET /start ") {
                response("301 Moved Permanently", &[("Location", "home?x=1")], "")
            } else {
                response("200 OK", &[("Set-Cookie", "last=1")], "home")
            }
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        let seen: Vec<(u16, &str)> = visit
            .hops
            .iter()
            .map(|hop| {
                (
                    hop.status,
                    hop.url.rsplit_once(&port.to_string()).unwrap().1,
                )
            })
            .collect();
        assert_eq!(seen, [(302, "/"), (301, "/start"), (200, "/home?x=1")]);
        assert!(
            visit.hops[0]
                .headers
                .contains(&("set-cookie".into(), "first=1".into()))
        );
        assert_eq!(visit.body, "home");
    }

    #[tokio::test]
    async fn endless_redirects_are_given_up_on() {
        let port = serve(|_| response("302 Found", &[("Location", "/again")], "")).await;

        let failure = fetch(port, "/").await.unwrap_err();

        assert_eq!(failure.message, "gave up after 10 redirects");
        assert!(!failure.retryable);
    }

    #[tokio::test]
    async fn a_redirect_that_cannot_be_followed_is_taken_as_the_page() {
        let port = serve(|_| {
            response(
                "302 Found",
                &[
                    ("Location", "mailto:someone@site.test"),
                    ("Server", "widget"),
                ],
                "moved",
            )
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.hops.len(), 1);
        assert_eq!(visit.page().status, 302);
        assert_eq!(visit.body, "moved");
    }

    #[tokio::test]
    async fn an_error_page_is_still_a_page() {
        let port = serve(|_| response("404 Not Found", &[("Server", "widget")], "nope")).await;

        let visit = fetch(port, "/missing").await.unwrap();

        assert_eq!(visit.page().status, 404);
        assert_eq!(visit.body, "nope");
    }

    #[tokio::test]
    async fn a_page_past_the_size_limit_is_cut() {
        let port = serve(|_| response("200 OK", &[], &"x".repeat(MAX_BODY + 4096))).await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.body.len(), MAX_BODY);
        assert_eq!(
            visit.incomplete.as_deref(),
            Some("only the first 2 MiB of the page were examined")
        );
    }

    #[tokio::test]
    async fn a_page_that_stops_arriving_keeps_what_came() {
        let port = serve(|_| {
            // Promises more than it sends, then goes quiet.
            "HTTP/1.1 200 OK\r\nServer: widget\r\nContent-Length: 1000\r\n\r\n<p>start</p>".into()
        })
        .await;

        let visit = fetcher(Duration::from_millis(500), false)
            .fetch(&target(port, "/"))
            .await
            .unwrap();

        assert_eq!(visit.body, "<p>start</p>");
        assert!(
            visit
                .page()
                .headers
                .contains(&("server".into(), "widget".into()))
        );
        let why = visit.incomplete.unwrap();
        assert!(why.contains("only part of it was examined"), "{why}");
    }

    #[tokio::test]
    async fn bytes_that_are_not_text_do_not_stop_the_scan() {
        let port = serve(|_| {
            let mut raw =
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".to_vec();
            raw.extend_from_slice(&[b'a', 0xff, 0xfe, b'b']);
            // The test server sends text; these bytes pass through unchanged
            // because each stands for itself in Latin-1.
            raw.iter().map(|&byte| byte as char).collect()
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.body, "a\u{fffd}\u{fffd}b");
    }

    #[test]
    fn control_characters_are_kept_as_what_is_not_text() {
        assert_eq!(
            text(b"a\x00b\x01c\x1b[2Jd\x08\x0b\x1f"),
            "a\u{fffd}b\u{fffd}c\u{fffd}[2Jd\u{fffd}\u{fffd}\u{fffd}"
        );
        // What text is laid out with stays, and so does everything else.
        let plain = "tab\there\r\nnext line\x0cnext page caf\u{e9} \u{65e5}\u{672c} \u{7f}\u{85}";
        assert_eq!(text(plain.as_bytes()), plain);
        assert_eq!(text(b""), "");

        // As JSON, what a megabyte of them comes to is three megabytes at
        // the most, where it was six.
        let megabyte = vec![1u8; 1 << 20];
        let json = serde_json::to_string(&text(&megabyte)).unwrap();
        assert_eq!(json.len(), 3 * (1 << 20) + 2);
        let megabyte = vec![0xffu8; 1 << 20];
        let json = serde_json::to_string(&text(&megabyte)).unwrap();
        assert_eq!(json.len(), 3 * (1 << 20) + 2);
    }

    #[tokio::test]
    async fn a_server_that_never_answers_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let failure = fetcher(Duration::from_millis(300), false)
            .fetch(&target(port, "/"))
            .await
            .unwrap_err();

        assert_eq!(
            failure.message,
            "timed out after 0.3s (--timeout allows more)"
        );
        assert!(failure.retryable);
    }

    #[tokio::test]
    async fn a_refused_connection_is_a_failure_worth_retrying() {
        // Bound and released, so that nothing is listening on the port.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };

        let failure = fetch(port, "/").await.unwrap_err();

        assert!(
            failure.message.starts_with("cannot connect: "),
            "{}",
            failure.message
        );
        assert!(failure.retryable);
    }

    /// Serves one page over TLS with a self-signed certificate for `name`.
    async fn serve_tls(name: &str) -> u16 {
        let key = KeyPair::generate().unwrap();
        let mut params =
            CertificateParams::new(vec![name.to_string(), "127.0.0.1".into()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap().der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    if read_request(&mut tls).await.is_some() {
                        let page = response("200 OK", &[("Server", "widget")], "secure");
                        let _ = tls.write_all(page.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        port
    }

    fn tls_target(port: u16) -> Target {
        Target::parse(&format!("https://127.0.0.1:{port}/")).unwrap()
    }

    #[tokio::test]
    async fn a_certificate_that_cannot_be_verified_stops_the_scan() {
        let port = serve_tls("app.test").await;

        let failure = fetcher(Duration::from_secs(5), false)
            .fetch(&tls_target(port))
            .await
            .unwrap_err();

        assert!(
            failure.message.contains("certificate"),
            "{}",
            failure.message
        );
        assert!(
            failure
                .message
                .ends_with("(--insecure scans the site regardless)")
        );
        assert!(!failure.retryable);
    }

    #[tokio::test]
    async fn an_unverified_certificate_is_read_when_scanning_insecurely() {
        let port = serve_tls("app.test").await;

        let visit = fetcher(Duration::from_secs(5), true)
            .fetch(&tls_target(port))
            .await
            .unwrap();

        assert_eq!(visit.body, "secure");
        let certificate = visit.certificate.expect("the certificate is kept");
        assert_eq!(certificate.common_name.as_deref(), Some("app.test"));
        assert_eq!(certificate.sans, ["app.test", "127.0.0.1"]);
        // And the snapshot says that it was not verified.
        assert!(visit.unverified);
    }

    #[tokio::test]
    async fn a_visit_says_that_no_certificate_was_verified_only_where_one_came() {
        let port = serve(|_| response("200 OK", &[], "plain")).await;

        let insecurely = fetcher(Duration::from_secs(5), true)
            .fetch(&Target::parse(&format!("http://127.0.0.1:{port}/")).unwrap())
            .await
            .unwrap();
        assert!(!insecurely.unverified);

        let securely = fetch(port, "/").await.unwrap();
        assert!(!securely.unverified);
    }

    /// What a request gave for the header `name`, as the test server read it.
    fn sent<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    /// A site behind a challenge, which lets in whoever shows the cookie
    /// `cf_clearance=good` as `Browser/1.0`, and a server at another place
    /// that its page loads scripts from. With them, what that other server
    /// was asked for, and with which cookie and User-Agent.
    #[allow(clippy::type_complexity)]
    async fn challenged_site() -> (
        u16,
        Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>,
    ) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let elsewhere = serve(move |request| {
            let given = |name| sent(request, name).map(str::to_string);
            record.lock().unwrap().push((
                path(request).to_string(),
                given("cookie"),
                given("user-agent"),
            ));
            response("200 OK", &[], "var lib = 1;")
        })
        .await;
        let port = serve(move |request| {
            let cleared = sent(request, "cookie") == Some("cf_clearance=good")
                && sent(request, "user-agent") == Some("Browser/1.0");
            if !cleared {
                return response(
                    "403 Forbidden",
                    &[("Server", "cloudflare"), ("cf-mitigated", "challenge")],
                    "<title>Just a moment...</title>",
                );
            }
            match path(request) {
                "/" => page_loading(&[
                    "/app.js".to_string(),
                    format!("http://127.0.0.1:{elsewhere}/lib.js"),
                    "/moved.js".to_string(),
                ]),
                "/app.js" => response("200 OK", &[], "var app = 1;"),
                "/moved.js" => response(
                    "302 Found",
                    &[(
                        "Location",
                        &format!("http://127.0.0.1:{elsewhere}/moved.js"),
                    )],
                    "",
                ),
                _ => response("404 Not Found", &[("Server", "widget/1.0")], "no such page"),
            }
        })
        .await;
        (port, seen)
    }

    #[tokio::test]
    async fn a_clearance_goes_to_the_place_that_set_the_challenge_and_to_no_other() {
        let (port, elsewhere) = challenged_site().await;
        let site = target(port, "/");
        let fetcher = fetcher_with(Options {
            deep: true,
            ..options(Duration::from_secs(5))
        });

        // Without it, the challenge is all there is, for the page and for
        // the pages that are not there.
        let kept_out = fetcher.fetch(&site).await.unwrap();
        assert_eq!(kept_out.page().status, 403);
        assert!(!kept_out.cleared && kept_out.scripts.is_empty());
        assert!(elsewhere.lock().unwrap().is_empty());

        let clearance = Clearance::new(&site.url, "cf_clearance=good", "Browser/1.0").unwrap();
        let visit = fetcher.fetch_cleared(&site, &clearance).await.unwrap();

        assert_eq!(visit.page().status, 200);
        assert!(visit.cleared);
        // The site's own scripts come with it, and so do the answers for
        // what is not there.
        let scripts: Vec<&str> = visit.scripts.iter().map(|s| s.body.as_str()).collect();
        assert_eq!(scripts, ["var app = 1;", "var lib = 1;", "var lib = 1;"]);
        let probes = visit
            .probes
            .as_ref()
            .expect("the missing pages were asked for");
        assert!(!probes.is_empty());
        for probe in probes {
            let Outcome::Answered(answer) = &probe.outcome else {
                panic!("a missing page got no answer");
            };
            assert_eq!(answer.page().status, 404);
        }

        // The other place was asked as zss asks, and shown no cookie: for
        // the script that is kept there, and for the one that the site
        // sent the scan on to.
        let mut seen = elsewhere.lock().unwrap().clone();
        seen.sort();
        assert_eq!(
            seen,
            [
                ("/lib.js".to_string(), None, Some("zss-test".to_string())),
                ("/moved.js".to_string(), None, Some("zss-test".to_string())),
            ]
        );
    }

    #[tokio::test]
    async fn a_clearance_that_the_site_does_not_take_leaves_the_challenge() {
        let (port, _) = challenged_site().await;
        let site = target(port, "/");
        let fetcher = fetcher(Duration::from_secs(5), false);

        // The right cookie from another browser, and another cookie.
        for (cookie, user_agent) in [("good", "Other/2.0"), ("stale", "Browser/1.0")] {
            let clearance = Clearance::new(&site.url, cookie, user_agent).unwrap();
            let visit = fetcher.fetch_cleared(&site, &clearance).await.unwrap();
            assert_eq!(visit.page().status, 403, "{cookie} {user_agent}");
            assert!(visit.cleared);
        }

        // One that was got somewhere else is not shown here at all.
        let other = Url::parse("http://127.0.0.1:1/").unwrap();
        let clearance = Clearance::new(&other, "good", "Browser/1.0").unwrap();
        let visit = fetcher.fetch_cleared(&site, &clearance).await.unwrap();
        assert_eq!(visit.page().status, 403);
    }

    #[tokio::test]
    async fn a_page_is_taken_from_a_browser_and_the_rest_is_asked_for() {
        use crate::browser::tests::{
            NOW, Play, answered, asked_for, browser_playing, finished, held, loaded,
        };
        use serde_json::json;

        // A site that answers zss with a challenge, whatever it asks for.
        let (port, _) = challenged_site().await;
        let site = target(port, "/");
        let page = site.url.as_str();
        let script = format!("{page}app.js");
        // And a browser that someone got past the challenge with.
        let (browser, asked) = browser_playing(Play {
            then: vec![
                (NOW, asked_for("PAGE", "Document", "MAIN", page)),
                (
                    NOW,
                    answered(
                        "PAGE",
                        "Document",
                        "MAIN",
                        page,
                        200,
                        json!({ "Server": "nginx", "Set-Cookie": "PHPSESSID=abc; path=/" }),
                    ),
                ),
                (NOW, finished("PAGE")),
                (
                    NOW,
                    answered("APP", "Script", "MAIN", &script, 200, json!({})),
                ),
                (NOW, finished("APP")),
                (NOW, loaded()),
            ],
            held: held(&[("PAGE", "<p>the site</p>"), ("APP", "var app = 1;")]),
            ..Play::default()
        })
        .await;
        let fetcher = fetcher_with(Options {
            deep: true,
            ..options(Duration::from_secs(5))
        });

        let visit = fetcher.fetch_seen(&site, &browser).await.unwrap();

        // The page and its script are the browser's.
        assert!(visit.seen && !visit.cleared);
        assert_eq!(visit.hops.len(), 1);
        assert_eq!(visit.page().status, 200);
        assert_eq!(visit.page().url, page);
        assert!(
            visit
                .page()
                .headers
                .contains(&("set-cookie".into(), "PHPSESSID=abc; path=/".into()))
        );
        assert_eq!(visit.body, "<p>the site</p>");
        let scripts: Vec<(&str, &str)> = visit
            .scripts
            .iter()
            .map(|s| (s.url.as_str(), s.body.as_str()))
            .collect();
        assert_eq!(scripts, [(script.as_str(), "var app = 1;")]);
        assert_eq!(
            visit.script_count,
            Some(ScriptCount {
                listed: 1,
                refused: 0
            })
        );
        // The browser was sent to the target, and nowhere else.
        let navigated: Vec<String> = asked
            .lock()
            .unwrap()
            .commands
            .iter()
            .filter(|(method, _)| method == "Page.navigate")
            .map(|(_, params)| params["url"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(navigated, [page]);

        // What else was asked for, zss asked itself, and got the challenge.
        let probes = visit
            .probes
            .as_ref()
            .expect("the missing pages were asked for");
        assert!(!probes.is_empty());
        for probe in probes {
            let Outcome::Answered(answer) = &probe.outcome else {
                panic!("a missing page got no answer");
            };
            assert!(answer.page().challenged());
        }
    }

    #[tokio::test]
    async fn a_browser_that_gets_no_page_fails_the_visit() {
        let (port, _) = challenged_site().await;
        let site = target(port, "/");
        // Nothing listens where the browser is said to be.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        drop(listener);
        let browser = Browser::at(&address).unwrap();

        let failure = fetcher(Duration::from_secs(5), false)
            .fetch_seen(&site, &browser)
            .await
            .unwrap_err();

        assert!(
            failure
                .message
                .starts_with(&format!("no browser answers at {address}")),
            "{}",
            failure.message
        );
        assert!(!failure.retryable);
    }

    #[test]
    fn what_a_browser_was_led_to_on_a_private_address_is_told_apart() {
        let hops = |urls: &[&str]| -> Vec<Hop> {
            urls.iter()
                .map(|url| Hop {
                    url: url.to_string(),
                    status: 200,
                    headers: Vec::new(),
                    address: None,
                })
                .collect()
        };
        assert_eq!(
            led_to_private(&hops(&["https://site.test/", "https://www.site.test/"])),
            None
        );
        assert_eq!(
            led_to_private(&hops(&["https://site.test/", "http://192.168.1.1/admin"]))
                .map(String::from)
                .as_deref(),
            Some("http://192.168.1.1/admin")
        );
        assert!(led_to_private(&hops(&["http://localhost:8080/"])).is_some());
        assert!(led_to_private(&hops(&["not an address"])).is_none());
    }

    #[tokio::test]
    async fn a_redirect_to_an_address_with_letters_beyond_ascii_is_followed() {
        let port = serve(|request| {
            // The server sends each of these characters as one byte.
            if request.starts_with("GET / ") {
                // UTF-8, as most send it.
                response(
                    "302 Found",
                    &[("Location", "/caf\u{c3}\u{a9}?q=\u{c3}\u{bc}")],
                    "",
                )
            } else if request.starts_with("GET /caf%C3%A9?q=%C3%BC ") {
                // And the encoding of older servers, which is not UTF-8.
                response("302 Found", &[("Location", "/men\u{fc}")], "")
            } else if request.starts_with("GET /men%FC ") {
                response("200 OK", &[], "arrived")
            } else {
                response("404 Not Found", &[], "lost")
            }
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.body, "arrived");
        let seen: Vec<(u16, &str)> = visit
            .hops
            .iter()
            .map(|hop| {
                (
                    hop.status,
                    hop.url.rsplit_once(&port.to_string()).unwrap().1,
                )
            })
            .collect();
        assert_eq!(
            seen,
            [(302, "/"), (302, "/caf%C3%A9?q=%C3%BC"), (200, "/men%FC")]
        );
    }

    #[test]
    fn an_address_in_a_header_is_read_whatever_it_is_written_in() {
        assert_eq!(written(b"/plain?x=1"), "/plain?x=1");
        assert_eq!(written("/caf\u{e9}".as_bytes()), "/caf\u{e9}");
        assert_eq!(written(b"/caf\xe9/\xff x"), "/caf%E9/%FF x");
        assert_eq!(written(b""), "");
    }

    #[tokio::test]
    async fn the_scripts_a_page_loads_are_fetched_in_its_order() {
        let port = serve(|request| match path(request) {
            "/" => response(
                "200 OK",
                &[],
                r#"<html><head><link rel="modulepreload" href="/assets/vendor.js">
                   <script>inline()</script>
                   <script type="module" src="/assets/app.js?v=2"></script></head></html>"#,
            ),
            "/assets/app.js?v=2" => response("200 OK", &[("Server", "ignored")], "app()"),
            "/assets/vendor.js" => response("200 OK", &[], "vendor()"),
            _ => response("404 Not Found", &[], "no"),
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(
            fetched(&visit, port),
            [
                ("/assets/app.js?v=2".to_string(), "app()".to_string()),
                ("/assets/vendor.js".to_string(), "vendor()".to_string()),
            ]
        );
        assert_eq!(
            visit.script_count,
            Some(ScriptCount {
                listed: 2,
                refused: 0
            })
        );
        // Only the page's own responses are kept as the site's answers.
        assert_eq!(visit.hops.len(), 1);
    }

    #[tokio::test]
    async fn a_script_is_asked_for_as_a_browser_would() {
        let port = serve(|request| match path(request) {
            "/" => page_loading(&["/app.js".to_string()]),
            _ => response("200 OK", &[], &request.to_lowercase()),
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        let request = &visit.scripts[0].body;
        assert!(request.starts_with("get /app.js "), "{request}");
        assert!(request.contains("accept: */*\r\n"), "{request}");
        assert!(request.contains("user-agent: zss-test\r\n"), "{request}");
        assert!(!request.contains("cookie:"), "{request}");
    }

    #[tokio::test]
    async fn scripts_that_cannot_be_read_are_left_out() {
        let port = serve(|request| match path(request) {
            "/" => page_loading(&[
                "/missing.js".to_string(),
                "/empty.js".to_string(),
                "/fine.js".to_string(),
                "http://127.0.0.1:1/unreachable.js".to_string(),
                "/failing.js".to_string(),
            ]),
            "/empty.js" => response("200 OK", &[], ""),
            "/fine.js" => response("200 OK", &[], "fine()"),
            "/failing.js" => response("500 Internal Server Error", &[], "<h1>oops</h1>"),
            _ => response("404 Not Found", &[], "<h1>not here</h1>"),
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(
            fetched(&visit, port),
            [("/fine.js".to_string(), "fine()".to_string())]
        );
        assert_eq!(
            visit.script_count,
            Some(ScriptCount {
                listed: 5,
                refused: 0
            })
        );
        assert_eq!(visit.incomplete, None);
    }

    #[tokio::test]
    async fn a_script_that_moved_is_followed_to_where_it_is() {
        let port = serve(|request| match path(request) {
            "/" => page_loading(&["/old.js".to_string(), "/loop.js".to_string()]),
            "/old.js" => response("302 Found", &[("Location", "/v2/new.js")], ""),
            "/v2/new.js" => response("200 OK", &[], "moved()"),
            "/loop.js" => response("302 Found", &[("Location", "/loop.js")], ""),
            _ => response("404 Not Found", &[], "no"),
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(
            fetched(&visit, port),
            [("/v2/new.js".to_string(), "moved()".to_string())]
        );
    }

    #[tokio::test]
    async fn a_script_that_stops_arriving_is_kept_as_far_as_it_came() {
        let port = serve(|request| match path(request) {
            "/" => page_loading(&["/slow.js".to_string(), "/fine.js".to_string()]),
            "/slow.js" => "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nstart()".to_string(),
            _ => response("200 OK", &[], "fine()"),
        })
        .await;

        let visit = fetcher(Duration::from_millis(700), false)
            .fetch(&target(port, "/"))
            .await
            .unwrap();

        assert_eq!(
            fetched(&visit, port),
            [
                ("/slow.js".to_string(), "start()".to_string()),
                ("/fine.js".to_string(), "fine()".to_string()),
            ]
        );
        // The page itself arrived whole.
        assert_eq!(visit.incomplete, None);
    }

    #[tokio::test]
    async fn no_more_scripts_are_fetched_than_the_limit() {
        let listed: Vec<String> = (0..MAX_SCRIPTS + 9).map(|i| format!("/s{i}.js")).collect();
        let page = page_loading(&listed);
        let port = serve(move |request| match path(request) {
            "/" => page.clone(),
            path => response("200 OK", &[], path),
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        let paths: Vec<String> = fetched(&visit, port)
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(paths, listed[..MAX_SCRIPTS]);
        assert_eq!(
            visit.script_count,
            Some(ScriptCount {
                listed: MAX_SCRIPTS + 9,
                refused: 0
            })
        );
    }

    #[tokio::test]
    async fn the_sites_own_scripts_come_before_those_it_borrows() {
        // The same server under another name stands in for another site.
        let port = serve(|request| match path(request) {
            "/" => {
                let host = request.to_lowercase();
                let host = host.split("host: ").nth(1).unwrap().lines().next().unwrap();
                let port = host.rsplit(':').next().unwrap();
                let mut listed: Vec<String> = (0..10)
                    .map(|i| format!("http://localhost:{port}/far{i}.js"))
                    .collect();
                listed.extend((0..10).map(|i| format!("/near{i}.js")));
                page_loading(&listed)
            }
            path => response("200 OK", &[], path),
        })
        .await;

        let visit = fetch(port, "/").await.unwrap();

        let paths: Vec<String> = fetched(&visit, port)
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        let mut expected: Vec<String> = (0..6).map(|i| format!("/far{i}.js")).collect();
        expected.extend((0..10).map(|i| format!("/near{i}.js")));
        assert_eq!(paths, expected);
    }

    #[tokio::test]
    async fn a_long_script_is_read_up_to_the_limit() {
        let port = serve(move |request| match path(request) {
            "/" => page_loading(&["/big.js".to_string(), "/small.js".to_string()]),
            "/big.js" => response("200 OK", &[], &"x".repeat(MAX_SCRIPT_BODY + 1000)),
            _ => response("200 OK", &[], "small()"),
        })
        .await;

        let visit = fetcher(Duration::from_secs(30), false)
            .fetch(&target(port, "/"))
            .await
            .unwrap();

        let sizes: Vec<usize> = visit
            .scripts
            .iter()
            .map(|script| script.body.len())
            .collect();
        assert_eq!(sizes, [MAX_SCRIPT_BODY, 7]);
    }

    #[tokio::test]
    async fn the_scripts_of_a_page_are_read_up_to_a_limit_in_all() {
        // Together they are more than is read. Which of them are cut short
        // depends on how they happen to arrive.
        let listed: Vec<String> = (0..5).map(|i| format!("/big{i}.js")).collect();
        let page = page_loading(&listed);
        let port = serve(move |request| match path(request) {
            "/" => page.clone(),
            _ => response("200 OK", &[], &"x".repeat(MAX_SCRIPT_BODY)),
        })
        .await;

        let visit = fetcher(Duration::from_secs(30), false)
            .fetch(&target(port, "/"))
            .await
            .unwrap();

        let sizes: Vec<usize> = visit
            .scripts
            .iter()
            .map(|script| script.body.len())
            .collect();
        assert!(
            sizes.iter().all(|size| *size <= MAX_SCRIPT_BODY),
            "{sizes:?}"
        );
        assert_eq!(sizes.iter().sum::<usize>(), MAX_SCRIPTS_TOTAL, "{sizes:?}");
    }

    #[tokio::test]
    async fn without_scripts_only_the_page_is_requested() {
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let port = serve(move |request| {
            seen.fetch_add(1, Ordering::SeqCst);
            match path(request) {
                "/" => page_loading(&["/app.js".to_string()]),
                _ => response("200 OK", &[], "app()"),
            }
        })
        .await;

        let visit = fetcher_with(Options {
            scripts: false,
            ..options(Duration::from_secs(5))
        })
        .fetch(&target(port, "/"))
        .await
        .unwrap();

        assert!(visit.scripts.is_empty());
        assert_eq!(visit.script_count, None);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_public_site_cannot_point_the_scan_at_private_addresses() {
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let port = serve(move |request| {
            seen.fetch_add(1, Ordering::SeqCst);
            match path(request) {
                "/" => {
                    let host = request.to_lowercase();
                    let host = host.split("host: ").nth(1).unwrap().lines().next().unwrap();
                    let port = host.rsplit(':').next().unwrap();
                    page_loading(&[
                        // By address, by name, and by a redirect to either.
                        format!("http://127.0.0.1:{port}/address.js"),
                        format!("http://localhost:{port}/name.js"),
                        "http://[::1]:9/six.js".to_string(),
                    ])
                }
                _ => response("200 OK", &[], "secret()"),
            }
        })
        .await;

        let visit = fetch_guarded(port).await.unwrap();

        assert!(visit.scripts.is_empty(), "{:?}", visit.scripts);
        assert_eq!(
            visit.script_count,
            Some(ScriptCount {
                listed: 3,
                refused: 3
            })
        );
        // Nothing but the page was asked for.
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_public_site_cannot_redirect_the_scan_to_a_private_address() {
        for host in ["127.0.0.1", "localhost"] {
            let requests = Arc::new(AtomicUsize::new(0));
            let seen = requests.clone();
            let port = serve(move |request| {
                seen.fetch_add(1, Ordering::SeqCst);
                match path(request) {
                    "/" => {
                        let asked = request.to_lowercase();
                        let asked = asked
                            .split("host: ")
                            .nth(1)
                            .unwrap()
                            .lines()
                            .next()
                            .unwrap();
                        let port = asked.rsplit(':').next().unwrap();
                        let to = format!("http://{host}:{port}/admin");
                        response("302 Found", &[("Location", &to)], "")
                    }
                    _ => response("200 OK", &[], "admin"),
                }
            })
            .await;

            let failure = fetch_guarded(port).await.unwrap_err();

            assert_eq!(
                failure.message,
                format!(
                    "the site redirects to a private address, http://{host}:{port}/admin, \
                     which was not followed (--allow-private follows it)"
                )
            );
            assert!(!failure.retryable);
            assert_eq!(requests.load(Ordering::SeqCst), 1, "{host}");
        }
    }

    #[tokio::test]
    async fn a_script_cannot_redirect_the_scan_to_a_private_address() {
        // Only the last step can be watched here: everything this test can
        // serve is on a private address, so the scripts are named in a way
        // the guard lets through and are then sent on.
        let visit = Visit {
            client: fetcher(Duration::from_secs(5), false).public_only.unwrap(),
            guarded: true,
            proxies: Proxies::default(),
            deadline: Instant::now() + Duration::from_secs(5),
            timeout: Duration::from_secs(5),
            lookups: None,
            clearance: None,
        };
        let budget = AtomicUsize::new(MAX_SCRIPTS_TOTAL);

        for url in [
            "http://127.0.0.1:9/app.js",
            "http://[::ffff:127.0.0.1]:9/app.js",
            "http://localhost:9/app.js",
            "http://10.1.2.3/app.js",
            "http://169.254.169.254/latest/meta-data/",
        ] {
            let outcome = fetch_script(&visit, Url::parse(url).unwrap(), &budget).await;
            assert!(matches!(outcome, Err(Skipped::Private)), "{url}");
        }
    }

    #[tokio::test]
    async fn a_target_on_a_private_address_may_lead_to_others() {
        let port = serve(|request| match path(request) {
            "/" => response("302 Found", &[("Location", "/app/")], ""),
            "/app/" => page_loading(&["main.js".to_string()]),
            "/app/main.js" => response("200 OK", &[], "main()"),
            _ => response("404 Not Found", &[], "no"),
        })
        .await;

        // As the user names it, by address and by name.
        for host in ["127.0.0.1", "localhost"] {
            let target = Target::parse(&format!("http://{host}:{port}/")).unwrap();
            let visit = fetcher(Duration::from_secs(5), false)
                .fetch(&target)
                .await
                .unwrap();
            assert_eq!(visit.hops.len(), 2, "{host}");
            assert_eq!(
                fetched(&visit, port),
                [("/app/main.js".to_string(), "main()".to_string())],
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn allowing_private_addresses_lifts_the_guard() {
        let fetcher = fetcher_with(Options {
            allow_private: true,
            ..options(Duration::from_secs(5))
        });
        assert!(fetcher.public_only.is_none());
        for url in ["https://example.com/", "http://intranet.corp/"] {
            assert!(!fetcher.guards(&Target::parse(url).unwrap()), "{url}");
        }
    }

    #[test]
    fn a_target_is_the_users_choice_only_as_far_as_it_says_where_it_is() {
        let fetcher = fetcher(Duration::from_secs(5), false);
        let guards = |url: &str| fetcher.guards(&Target::parse(url).unwrap());
        // Written as a private address or as this machine, a target is
        // meant to be one.
        for url in [
            "http://127.0.0.1:8080/",
            "http://192.168.1.10/",
            "http://[::1]:3000/",
            "http://localhost:3000/",
            "http://app.localhost/",
        ] {
            assert!(!guards(url), "{url}");
        }
        // A name says nothing of where it resolves to. Its DNS does, and
        // could say this machine for a site on the public internet.
        for url in [
            "https://example.com/",
            "http://intranet.corp/",
            "http://router/",
            "https://1.1.1.1/",
        ] {
            assert!(guards(url), "{url}");
        }
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_a_private_address_is_not_connected_to() {
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let port = serve(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            response("200 OK", &[], "secret")
        })
        .await;
        // `localhost` stands for any name whose DNS says a private address,
        // visited the way every target but one written as private is.
        let target = Target::parse(&format!("http://localhost:{port}/")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);

        let failure = fetcher(Duration::from_secs(5), false)
            .visit(&target, true, deadline, None)
            .await
            .unwrap_err();

        assert_eq!(
            failure.message,
            "the name resolves to a private address (--allow-private scans it regardless)"
        );
        assert!(failure.private);
        assert!(!failure.retryable);
        assert_eq!(requests.load(Ordering::SeqCst), 0);
    }

    /// A fetcher that takes `proxy` for the proxy of the environment, and
    /// goes straight to the server all the same, as it would for a host
    /// that the environment exempts.
    fn fetcher_behind(proxy: &str) -> Fetcher {
        let options = options(Duration::from_secs(5));
        let proxies = Proxies::of([proxy.to_string()]);
        let guard = PublicOnly {
            proxies: proxies.clone(),
        };
        let mut fetcher = fetcher_with(Options { ..options });
        fetcher.public_only = Some(
            builder(&self::options(Duration::from_secs(5)), Some(guard), false)
                .build()
                .unwrap(),
        );
        fetcher.proxies = proxies;
        fetcher
    }

    #[tokio::test]
    async fn a_site_cannot_lead_the_scan_to_the_proxy_by_its_name() {
        // The proxy's name has to resolve to wherever the proxy is, and a
        // site that knows the name could send the scan there.
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let port = serve(move |request| {
            seen.fetch_add(1, Ordering::SeqCst);
            match path(request) {
                "/" => {
                    let asked = request.to_lowercase();
                    let asked = asked.split("host: ").nth(1).unwrap();
                    let port = asked.lines().next().unwrap().rsplit(':').next().unwrap();
                    let to = format!("http://localhost:{port}/admin");
                    response("302 Found", &[("Location", &to)], "")
                }
                _ => response("200 OK", &[], "admin"),
            }
        })
        .await;
        let deadline = Instant::now() + Duration::from_secs(5);

        let failure = fetcher_behind("http://localhost:3128")
            .visit(&target(port, "/"), true, deadline, None)
            .await
            .unwrap_err();

        assert_eq!(
            failure.message,
            format!(
                "the site redirects to a private address, http://localhost:{port}/admin, \
                 which was not followed (--allow-private follows it)"
            )
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        // Nor is the proxy's name a target to scan unasked.
        let named = Target::parse(&format!("http://localhost:{port}/")).unwrap();
        let failure = fetcher_behind("http://localhost:3128")
            .visit(&named, true, deadline, None)
            .await
            .unwrap_err();
        assert!(failure.private, "{}", failure.message);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn behind_a_proxy_the_address_an_answer_came_from_is_not_kept() {
        let port = serve(|_| response("200 OK", &[], "<p>hello</p>")).await;
        let deadline = Instant::now() + Duration::from_secs(5);

        let direct = fetcher(Duration::from_secs(5), false)
            .visit(&target(port, "/"), false, deadline, None)
            .await
            .unwrap();
        assert_eq!(
            direct.page().address.as_deref(),
            Some(format!("127.0.0.1:{port}").as_str())
        );

        // It would be the proxy's, and say where that is and not the site.
        let proxied = fetcher_behind("http://proxy.corp:3128")
            .visit(&target(port, "/"), false, deadline, None)
            .await
            .unwrap();
        assert_eq!(proxied.page().address, None);
    }

    /// A fetcher that follows up to `limit` of the API hosts a site names.
    fn following(limit: usize) -> Fetcher {
        fetcher_with(Options {
            follow_apis: Some(limit),
            ..options(Duration::from_secs(5))
        })
    }

    /// A server that answers every request with `answer`, and the paths it
    /// was asked for.
    async fn recording(answer: String) -> (u16, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let port = serve(move |request| {
            seen.lock().unwrap().push(path(request).to_string());
            answer.clone()
        })
        .await;
        (port, asked)
    }

    /// A site whose page loads one script, `app.js`, whose code is `code`.
    async fn site_running(code: String) -> u16 {
        serve(move |request| match path(request) {
            "/" => page_loading(&["app.js".to_string()]),
            "/app.js" => response("200 OK", &[], &code),
            _ => response("404 Not Found", &[], "no"),
        })
        .await
    }

    /// What a followed host sent.
    fn answer(followed: &Followed) -> &Snapshot {
        match &followed.outcome {
            Outcome::Answered(answer) => answer,
            Outcome::Failed(error) => panic!("{} was not reached: {error}", followed.url),
        }
    }

    #[tokio::test]
    async fn api_hosts_are_not_followed_unless_asked() {
        let (api, asked) = recording(response("200 OK", &[], "{}")).await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/v1/users")"#)).await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.apis, None);
        assert!(asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_api_host_named_in_a_script_is_followed() {
        let (api, asked) = recording(response(
            "404 Not Found",
            &[("X-Powered-By", "Express")],
            r#"<script src="/more.js"></script><pre>Cannot GET /</pre>"#,
        ))
        .await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/v1/users")"#)).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        // The site itself is scanned as it is without following.
        assert_eq!(visit.page().url, format!("http://127.0.0.1:{port}/"));
        assert_eq!(visit.scripts.len(), 1);

        let apis = visit.apis.unwrap();
        assert_eq!(apis.followed.len(), 1);
        let followed = &apis.followed[0];
        assert_eq!(followed.url, format!("http://127.0.0.1:{api}/"));
        assert_eq!(followed.named_in, "app.js");
        // Having nothing at its front page, the host still says what it is.
        let answer = answer(followed);
        assert_eq!(answer.page().status, 404);
        assert!(
            answer
                .page()
                .headers
                .contains(&("x-powered-by".into(), "Express".into()))
        );
        assert!(answer.body.ends_with("<pre>Cannot GET /</pre>"));
        // Only its front page is asked for, and nothing that page leads to.
        assert_eq!(*asked.lock().unwrap(), ["/"]);
        assert!(answer.scripts.is_empty());
        assert_eq!(answer.script_count, None);
        assert_eq!(answer.apis, None);
        assert_eq!((apis.over_limit, apis.refused), (0, 0));
        assert!(apis.elsewhere.is_empty());
    }

    #[tokio::test]
    async fn an_api_host_is_followed_without_reading_scripts_too() {
        let (api, asked) = recording(response("200 OK", &[], "{}")).await;
        let port = serve(move |request| match path(request) {
            "/" => response(
                "200 OK",
                &[],
                &format!(r#"<script>window.api = "http://127.0.0.1:{api}";</script>"#),
            ),
            _ => response("404 Not Found", &[], "no"),
        })
        .await;

        let visit = fetcher_with(Options {
            scripts: false,
            follow_apis: Some(3),
            ..options(Duration::from_secs(5))
        })
        .fetch(&target(port, "/"))
        .await
        .unwrap();

        let apis = visit.apis.unwrap();
        assert_eq!(apis.followed.len(), 1);
        assert_eq!(apis.followed[0].named_in, "the page");
        assert_eq!(*asked.lock().unwrap(), ["/"]);
    }

    #[tokio::test]
    async fn a_site_that_names_no_api_host_has_none_followed() {
        let port = site_running("render()".to_string()).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        // Asked for, and nothing found: not the same as not asked for.
        assert_eq!(visit.apis, Some(Apis::default()));
    }

    #[tokio::test]
    async fn an_api_host_that_redirects_is_followed_to_its_answer() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let api = serve(move |request| {
            seen.lock().unwrap().push(path(request).to_string());
            match path(request) {
                "/" => response("302 Found", &[("Location", "/docs")], ""),
                _ => response("200 OK", &[("Server", "widget")], "the docs"),
            }
        })
        .await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/api/items")"#)).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        let answer = answer(&apis.followed[0]);
        assert_eq!(answer.hops.len(), 2);
        assert_eq!(answer.page().url, format!("http://127.0.0.1:{api}/docs"));
        assert_eq!(answer.body, "the docs");
        assert_eq!(*asked.lock().unwrap(), ["/", "/docs"]);
    }

    #[tokio::test]
    async fn an_api_host_that_cannot_be_reached_does_not_fail_the_scan() {
        // Bound and released, so that nothing is listening on the port.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = closed.local_addr().unwrap().port();
        drop(closed);
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/api/items")"#)).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        assert_eq!(visit.page().status, 200);
        assert_eq!(visit.scripts.len(), 1);
        let apis = visit.apis.unwrap();
        assert_eq!(apis.followed.len(), 1);
        assert_eq!(apis.followed[0].url, format!("http://127.0.0.1:{api}/"));
        let Outcome::Failed(error) = &apis.followed[0].outcome else {
            panic!("a closed port answered");
        };
        assert!(!error.is_empty());
        assert_eq!(apis.refused, 0);
    }

    #[tokio::test]
    async fn an_api_host_that_never_answers_is_given_up_on_in_time() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/api/items")"#)).await;

        let started = Instant::now();
        let visit = fetcher_with(Options {
            follow_apis: Some(3),
            ..options(Duration::from_millis(500))
        })
        .fetch(&target(port, "/"))
        .await
        .unwrap();

        // The time allowed is for the target and all it leads to.
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(visit.scripts.len(), 1);
        let apis = visit.apis.unwrap();
        assert_eq!(
            apis.followed[0].outcome,
            Outcome::Failed("timed out after 0.5s (--timeout allows more)".into())
        );
    }

    #[tokio::test]
    async fn only_so_many_api_hosts_are_followed() {
        let (first, asked_first) = recording(response("200 OK", &[], "1")).await;
        let (second, asked_second) = recording(response("200 OK", &[], "2")).await;
        let (third, asked_third) = recording(response("200 OK", &[], "3")).await;
        let port = site_running(format!(
            r#"const a = "http://127.0.0.1:{first}/api", b = "http://127.0.0.1:{second}/api",
                     c = "http://127.0.0.1:{third}/api";"#
        ))
        .await;

        let visit = following(2).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        // In the order they are named, however soon each answered.
        let bodies: Vec<&str> = apis
            .followed
            .iter()
            .map(|followed| answer(followed).body.as_str())
            .collect();
        assert_eq!(bodies, ["1", "2"]);
        assert_eq!(apis.over_limit, 1);
        assert_eq!(asked_first.lock().unwrap().len(), 1);
        assert_eq!(asked_second.lock().unwrap().len(), 1);
        assert!(asked_third.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_the_start_of_what_an_api_host_sends_is_read() {
        let (api, _) = recording(response("200 OK", &[], &"x".repeat(MAX_SIDE_BODY + 1000))).await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/api/items")"#)).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        let answer = answer(&apis.followed[0]);
        assert_eq!(answer.body.len(), MAX_SIDE_BODY);
        assert_eq!(
            answer.incomplete.as_deref(),
            Some("only the first 256 KiB of the page were examined")
        );
    }

    #[tokio::test]
    async fn a_public_site_cannot_lead_the_scan_to_an_api_on_a_private_address() {
        let (api, asked) = recording(response("200 OK", &[], "secret")).await;
        // Named in the page: a script of this site would be refused itself,
        // being on a private address too.
        let port = serve(move |_| {
            response(
                "200 OK",
                &[],
                &format!(r#"<script>fetch("http://127.0.0.1:{api}/api/items")</script>"#),
            )
        })
        .await;

        let deadline = Instant::now() + Duration::from_secs(5);
        let visit = following(3)
            .visit(&target(port, "/"), true, deadline, None)
            .await
            .unwrap();

        assert_eq!(
            visit.apis,
            Some(Apis {
                refused: 1,
                ..Apis::default()
            })
        );
        assert!(asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_api_host_whose_name_resolves_to_a_private_address_is_refused() {
        // A local server cannot stand for a public site that names a host
        // of its own, so the page is made up and only the following is run.
        let (api, asked) = recording(response("200 OK", &[], "secret")).await;
        let mut page = crate::testing::snapshot(&[], "");
        page.hops[0].url = "http://localhost:1/".into();
        page.body = format!(r#"<script>fetch("http://localhost:{api}/items")</script>"#);
        let fetcher = fetcher(Duration::from_secs(5), false);
        let visit = |client: Client, guarded| Visit {
            client,
            guarded,
            proxies: Proxies::default(),
            deadline: Instant::now() + Duration::from_secs(5),
            timeout: Duration::from_secs(5),
            lookups: None,
            clearance: None,
        };

        let guarded = visit(fetcher.public_only.clone().unwrap(), true);
        let apis = follow_apis(&guarded, &page, 3, false).await;
        assert_eq!(
            apis,
            Apis {
                refused: 1,
                ..Apis::default()
            }
        );
        assert!(asked.lock().unwrap().is_empty());

        // As it is when the target itself is on a private address.
        let open = visit(fetcher.open.clone(), false);
        let apis = follow_apis(&open, &page, 3, false).await;
        assert_eq!(apis.followed.len(), 1);
        assert_eq!(answer(&apis.followed[0]).body, "secret");
    }

    #[tokio::test]
    async fn an_api_host_is_not_followed_to_another_host() {
        // Where an API host sends its visitors is the site or its
        // documentation, and neither is the API.
        let (docs, asked_docs) = recording(response("200 OK", &[("Server", "docs")], "docs")).await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let api = serve(move |request| {
            seen.lock().unwrap().push(path(request).to_string());
            match path(request) {
                "/" => response("302 Found", &[("Location", "/start")], ""),
                _ => response(
                    "301 Moved Permanently",
                    &[
                        ("Location", &format!("http://127.0.0.1:{docs}/api")),
                        ("X-Powered-By", "Express"),
                    ],
                    "moved",
                ),
            }
        })
        .await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/api/items")"#)).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        let answer = answer(&apis.followed[0]);
        // Within the host a redirect is followed; the one that leaves it is
        // the answer.
        assert_eq!(*asked.lock().unwrap(), ["/", "/start"]);
        assert_eq!(answer.hops.len(), 2);
        assert_eq!(answer.page().status, 301);
        assert_eq!(answer.page().url, format!("http://127.0.0.1:{api}/start"));
        assert!(
            answer
                .page()
                .headers
                .contains(&("location".into(), format!("http://127.0.0.1:{docs}/api")))
        );
        assert_eq!(answer.body, "moved");
        assert!(asked_docs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_target_itself_is_followed_to_whatever_host_it_leads() {
        let (other, asked_other) = recording(response("200 OK", &[], "the site")).await;
        let port = serve(move |_| {
            response(
                "302 Found",
                &[("Location", &format!("http://127.0.0.1:{other}/home"))],
                "",
            )
        })
        .await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        assert_eq!(visit.hops.len(), 2);
        assert_eq!(visit.body, "the site");
        assert_eq!(*asked_other.lock().unwrap(), ["/home"]);
    }

    /// A fetcher that asks for pages that are not there, and follows API
    /// hosts as well if `follow` says how many.
    fn digging(follow: Option<usize>) -> Fetcher {
        fetcher_with(Options {
            deep: true,
            follow_apis: follow,
            ..options(Duration::from_secs(5))
        })
    }

    /// A site that keeps what it was asked for: a page whose script is
    /// `code`, an API under `/api` that refuses like Express, and a refusal
    /// of its own for anything else.
    async fn site_with_an_api(code: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let port = serve(move |request| {
            let path = path(request);
            seen.lock().unwrap().push(path.to_string());
            match path {
                "/" => page_loading(&["app.js".to_string()]),
                "/app.js" => response("200 OK", &[], code),
                _ if path.starts_with("/api/") => response(
                    "404 Not Found",
                    &[("X-Powered-By", "Express")],
                    &format!("<pre>Cannot GET {path}</pre>"),
                ),
                _ => response("404 Not Found", &[("Server", "widget")], "nothing here"),
            }
        })
        .await;
        (port, asked)
    }

    /// The answer to a request for a missing page.
    fn refusal(probe: &Probe) -> &Snapshot {
        match &probe.outcome {
            Outcome::Answered(answer) => answer,
            Outcome::Failed(error) => panic!("{} was not answered: {error}", probe.url),
        }
    }

    #[tokio::test]
    async fn missing_pages_are_not_asked_for_unless_asked() {
        let (port, asked) = site_with_an_api("render()").await;

        let visit = fetch(port, "/").await.unwrap();

        assert_eq!(visit.probes, None);
        assert_eq!(*asked.lock().unwrap(), ["/", "/app.js"]);
    }

    #[tokio::test]
    async fn a_missing_page_is_asked_for_next_to_the_page_and_under_the_api() {
        let (port, asked) = site_with_an_api("render()").await;

        let visit = digging(None).fetch(&target(port, "/")).await.unwrap();

        // The page is scanned as it is without the asking.
        assert_eq!(visit.page().status, 200);
        assert_eq!(visit.scripts.len(), 1);
        assert_eq!(visit.apis, None);

        let probes = visit.probes.unwrap();
        assert_eq!(probes.len(), 2);
        assert_eq!(
            probes[0].url,
            format!("http://127.0.0.1:{port}/zss-missing-page")
        );
        assert_eq!((&probes[0].under, &probes[0].named_in), (&None, &None));
        let next_to_the_page = refusal(&probes[0]);
        assert_eq!(next_to_the_page.page().status, 404);
        assert!(
            next_to_the_page
                .page()
                .headers
                .contains(&("server".into(), "widget".into()))
        );
        assert_eq!(next_to_the_page.body, "nothing here");

        // The usual place for an API, which the code does not name.
        assert_eq!(
            probes[1].url,
            format!("http://127.0.0.1:{port}/api/zss-missing-page")
        );
        assert_eq!(probes[1].under.as_deref(), Some("/api"));
        assert_eq!(probes[1].named_in, None);
        let under_the_api = refusal(&probes[1]);
        assert_eq!(under_the_api.page().status, 404);
        assert!(
            under_the_api
                .page()
                .headers
                .contains(&("x-powered-by".into(), "Express".into()))
        );
        assert_eq!(
            under_the_api.body,
            "<pre>Cannot GET /api/zss-missing-page</pre>"
        );
        // An answer is one response and what came with it.
        assert!(under_the_api.scripts.is_empty());
        assert_eq!((&under_the_api.apis, &under_the_api.probes), (&None, &None));

        // After the page and its script, and one at a time.
        assert_eq!(
            *asked.lock().unwrap(),
            ["/", "/app.js", "/zss-missing-page", "/api/zss-missing-page"]
        );
    }

    #[tokio::test]
    async fn the_paths_the_code_names_are_asked_under() {
        let (port, asked) =
            site_with_an_api(r#"fetch("/graphql",{method:"POST"}); get("/api/v1/users")"#).await;

        let visit = digging(None).fetch(&target(port, "/")).await.unwrap();

        let probes = visit.probes.unwrap();
        let under: Vec<_> = probes
            .iter()
            .map(|probe| (probe.under.as_deref(), probe.named_in.as_deref()))
            .collect();
        assert_eq!(
            under,
            [
                (None, None),
                (Some("/graphql"), Some("app.js")),
                (Some("/api"), Some("app.js")),
            ]
        );
        assert!(
            asked
                .lock()
                .unwrap()
                .contains(&"/graphql/zss-missing-page".to_string())
        );
    }

    #[tokio::test]
    async fn missing_pages_are_asked_for_without_reading_scripts_too() {
        let (port, asked) = site_with_an_api(r#"fetch("/graphql")"#).await;

        let visit = fetcher_with(Options {
            scripts: false,
            deep: true,
            ..options(Duration::from_secs(5))
        })
        .fetch(&target(port, "/"))
        .await
        .unwrap();

        // What the script names is not known, so only the usual place.
        assert_eq!(visit.probes.unwrap().len(), 2);
        assert_eq!(
            *asked.lock().unwrap(),
            ["/", "/zss-missing-page", "/api/zss-missing-page"]
        );
    }

    #[tokio::test]
    async fn a_missing_page_is_asked_for_where_the_page_ended_up() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let port = serve(move |request| {
            seen.lock().unwrap().push(path(request).to_string());
            match path(request) {
                "/" => response("302 Found", &[("Location", "/app/")], ""),
                "/app/" => response("200 OK", &[], "<p>the application</p>"),
                _ => response("404 Not Found", &[], "no"),
            }
        })
        .await;

        let visit = digging(None).fetch(&target(port, "/")).await.unwrap();

        let urls: Vec<_> = visit
            .probes
            .unwrap()
            .into_iter()
            .map(|probe| {
                probe
                    .url
                    .rsplit_once(&port.to_string())
                    .unwrap()
                    .1
                    .to_string()
            })
            .collect();
        assert_eq!(urls, ["/app/zss-missing-page", "/api/zss-missing-page"]);
    }

    #[tokio::test]
    async fn a_missing_page_that_redirects_is_followed_within_the_host_only() {
        let (other, asked_other) = recording(response("200 OK", &[], "elsewhere")).await;
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let port = serve(move |request| {
            seen.lock().unwrap().push(path(request).to_string());
            match path(request) {
                "/" => response("200 OK", &[], "<p>hello</p>"),
                // A site that sends the lost to a page of its own.
                "/zss-missing-page" => response("302 Found", &[("Location", "/404")], ""),
                "/404" => response("404 Not Found", &[("Server", "widget")], "lost"),
                // And one part of it that sends them away.
                _ => response(
                    "301 Moved Permanently",
                    &[
                        ("Location", &format!("http://127.0.0.1:{other}/login")),
                        ("X-Powered-By", "Express"),
                    ],
                    "",
                ),
            }
        })
        .await;

        let visit = digging(None).fetch(&target(port, "/")).await.unwrap();

        let probes = visit.probes.unwrap();
        let within = refusal(&probes[0]);
        assert_eq!(within.hops.len(), 2);
        assert_eq!(within.page().status, 404);
        assert_eq!(within.body, "lost");
        let away = refusal(&probes[1]);
        assert_eq!(away.hops.len(), 1);
        assert_eq!(away.page().status, 301);
        assert!(
            away.page()
                .headers
                .contains(&("x-powered-by".into(), "Express".into()))
        );
        assert!(asked_other.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_missing_page_that_gets_no_answer_does_not_fail_the_scan() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    let answer = match path(&request) {
                        "/" => response("200 OK", &[("Connection", "close")], "<p>hello</p>"),
                        "/zss-missing-page" => {
                            response("404 Not Found", &[("Connection", "close")], "no")
                        }
                        // The connection is closed with nothing said.
                        _ => return,
                    };
                    let _ = stream.write_all(answer.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let started = Instant::now();
        let visit = digging(None).fetch(&target(port, "/")).await.unwrap();

        assert_eq!(visit.body, "<p>hello</p>");
        let probes = visit.probes.unwrap();
        assert_eq!(refusal(&probes[0]).page().status, 404);
        let Outcome::Failed(error) = &probes[1].outcome else {
            panic!("a closed connection answered");
        };
        assert!(!error.is_empty());
        // Refused outright, and not waited for.
        assert!(!error.starts_with("timed out"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn missing_pages_are_asked_for_within_the_time_allowed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            let mut first = true;
            while let Ok((mut stream, _)) = listener.accept().await {
                // The page is served, and nothing after it.
                if first && read_request(&mut stream).await.is_some() {
                    let page = response("200 OK", &[("Connection", "close")], "<p>hello</p>");
                    let _ = stream.write_all(page.as_bytes()).await;
                    let _ = stream.shutdown().await;
                    first = false;
                } else {
                    held.push(stream);
                }
            }
        });

        let started = Instant::now();
        let visit = fetcher_with(Options {
            deep: true,
            ..options(Duration::from_millis(600))
        })
        .fetch(&target(port, "/"))
        .await
        .unwrap();

        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(visit.body, "<p>hello</p>");
        let probes = visit.probes.unwrap();
        assert_eq!(probes.len(), 2);
        for probe in &probes {
            assert_eq!(
                probe.outcome,
                Outcome::Failed("timed out after 0.6s (--timeout allows more)".into()),
                "{}",
                probe.url
            );
        }
    }

    #[tokio::test]
    async fn a_followed_host_is_asked_for_a_missing_page_as_well() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        let api = serve(move |request| {
            seen.lock().unwrap().push(path(request).to_string());
            match path(request) {
                // Nothing at the front but the way to the documentation.
                "/" => response("302 Found", &[("Location", "https://docs.site.test/")], ""),
                other => response(
                    "404 Not Found",
                    &[("X-Powered-By", "Express")],
                    &format!("<pre>Cannot GET {other}</pre>"),
                ),
            }
        })
        .await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/v1/users")"#)).await;

        let visit = digging(Some(3)).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        let host = answer(&apis.followed[0]);
        assert_eq!(host.page().status, 302);
        let probes = host.probes.as_ref().unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(
            probes[0].url,
            format!("http://127.0.0.1:{api}/zss-missing-page")
        );
        assert_eq!((&probes[0].under, &probes[0].named_in), (&None, &None));
        assert_eq!(
            refusal(&probes[0]).body,
            "<pre>Cannot GET /zss-missing-page</pre>"
        );
        assert_eq!(*asked.lock().unwrap(), ["/", "/zss-missing-page"]);
        // The site was asked on its own account.
        assert_eq!(visit.probes.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_followed_host_is_asked_only_what_was_asked_for() {
        let (api, asked) = recording(response("404 Not Found", &[], "no")).await;
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/v1/users")"#)).await;

        let visit = following(3).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        assert_eq!(answer(&apis.followed[0]).probes, None);
        assert_eq!(*asked.lock().unwrap(), ["/"]);
        assert_eq!(visit.probes, None);
    }

    #[tokio::test]
    async fn a_followed_host_that_was_not_reached_is_not_asked_again() {
        // Bound and released, so that nothing is listening on the port.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = closed.local_addr().unwrap().port();
        drop(closed);
        let port = site_running(format!(r#"fetch("http://127.0.0.1:{api}/v1/users")"#)).await;

        let visit = digging(Some(3)).fetch(&target(port, "/")).await.unwrap();

        let apis = visit.apis.unwrap();
        assert!(matches!(apis.followed[0].outcome, Outcome::Failed(_)));
        assert_eq!(visit.probes.unwrap().len(), 2);
    }

    #[test]
    fn a_limit_grants_what_is_left_of_it() {
        let mut grant = limit(10);
        assert_eq!(grant(4), 4);
        assert_eq!(grant(4), 4);
        assert_eq!(grant(4), 2);
        assert_eq!(grant(4), 0);
    }

    // What the DNS is asked.

    /// A fetcher for a site whose hosts are all this machine, whatever the
    /// DNS would make of their names, and that asks `dns` about them,
    /// waiting `patience` for each answer.
    fn fetcher_among(
        options: Options,
        hosts: &[&str],
        dns: &NameServer,
        patience: Duration,
    ) -> Fetcher {
        // The site is on a private address, which is the test's own choice.
        let options = Options {
            allow_private: true,
            ..options
        };
        let mut client = builder(&options, None, false);
        for host in hosts {
            client = client.resolve(host, SocketAddr::from(([127, 0, 0, 1], 0)));
        }
        let mut fetcher = fetcher_with(options);
        fetcher.open = client.build().unwrap();
        fetcher.lookups = Some(Arc::new(Lookups::at(dns.address, patience)));
        fetcher
    }

    fn named_target(host: &str, port: u16) -> Target {
        Target::parse(&format!("http://{host}:{port}/")).unwrap()
    }

    /// The host a request is for, without its port.
    fn host(request: &str) -> &str {
        request
            .lines()
            .find_map(|line| line.strip_prefix("host: ").or(line.strip_prefix("Host: ")))
            .and_then(|host| host.split(':').next())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn the_dns_is_asked_about_the_host_that_sent_the_page() {
        let port = serve(|_| response("200 OK", &[], "<p>hello</p>")).await;
        let dns = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("site.test", "NS", "ns1.keeper.test."),
            ("site.test", "NS", "ns2.keeper.test."),
        ])
        .await;
        let fetcher = fetcher_among(
            options(Duration::from_secs(5)),
            &["www.site.test"],
            &dns,
            Duration::from_secs(3),
        );

        let visit = fetcher
            .fetch(&named_target("www.site.test", port))
            .await
            .unwrap();

        assert_eq!(visit.body, "<p>hello</p>");
        assert_eq!(
            visit.dns,
            Some(Dns {
                aliases: vec!["site.platform.test".into()],
                name_servers: vec!["ns1.keeper.test".into(), "ns2.keeper.test".into()],
                reverse: Vec::new(),
                failed: None,
            })
        );
        // The page came from this machine, whose address the DNS has no
        // name for, so that was not asked.
        assert_eq!(
            dns.asked(),
            [
                "CNAME site.platform.test",
                "CNAME www.site.test",
                "NS site.test"
            ]
        );
    }

    #[tokio::test]
    async fn the_host_a_redirect_leads_to_is_the_one_asked_about() {
        let port = serve(|request| match host(request) {
            "site.test" => {
                let port = request.split("site.test:").nth(1).unwrap_or_default();
                let port: String = port.chars().take_while(char::is_ascii_digit).collect();
                let location = format!("http://www.site.test:{port}/");
                response("301 Moved Permanently", &[("Location", &location)], "")
            }
            _ => response("200 OK", &[], "<p>hello</p>"),
        })
        .await;
        let dns = name_server(&[("www.site.test", "CNAME", "site.platform.test.")]).await;
        let fetcher = fetcher_among(
            options(Duration::from_secs(5)),
            &["site.test", "www.site.test"],
            &dns,
            Duration::from_secs(3),
        );

        let visit = fetcher
            .fetch(&named_target("site.test", port))
            .await
            .unwrap();

        assert_eq!(visit.hops.len(), 2);
        assert_eq!(visit.dns.unwrap().aliases, ["site.platform.test"]);
        assert!(!dns.asked().contains(&"CNAME site.test".to_string()));
    }

    #[tokio::test]
    async fn a_followed_host_is_asked_about_as_well() {
        let port = serve(|request| match host(request) {
            "api.site.test" => response("404 Not Found", &[("X-Powered-By", "Express")], "{}"),
            _ => {
                let port = request.split("www.site.test:").nth(1).unwrap_or_default();
                let port: String = port.chars().take_while(char::is_ascii_digit).collect();
                let page =
                    format!(r#"<script>fetch("http://api.site.test:{port}/v1/items")</script>"#);
                response("200 OK", &[], &page)
            }
        })
        .await;
        let dns = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("api.site.test", "CNAME", "backend.cloud.test."),
            ("site.test", "NS", "ns1.keeper.test."),
        ])
        .await;
        let fetcher = fetcher_among(
            Options {
                follow_apis: Some(3),
                ..options(Duration::from_secs(5))
            },
            &["www.site.test", "api.site.test"],
            &dns,
            Duration::from_secs(3),
        );

        let visit = fetcher
            .fetch(&named_target("www.site.test", port))
            .await
            .unwrap();

        let apis = visit.apis.unwrap();
        assert_eq!(apis.followed.len(), 1, "{apis:?}");
        let Outcome::Answered(api) = &apis.followed[0].outcome else {
            panic!("the API host did not answer: {:?}", apis.followed[0]);
        };
        // The host is in the domain of the page, whose name servers the
        // page's own record tells, and which are asked for once.
        assert_eq!(
            api.dns,
            Some(Dns {
                aliases: vec!["backend.cloud.test".into()],
                ..Dns::default()
            })
        );
        assert_eq!(visit.dns.unwrap().name_servers, ["ns1.keeper.test"]);
        let asked = dns.asked();
        assert_eq!(
            asked
                .iter()
                .filter(|asked| asked.starts_with("NS "))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn a_site_at_an_address_has_nothing_asked_about_it() {
        let port = serve(|_| response("200 OK", &[], "<p>hello</p>")).await;
        let dns = name_server(&[]).await;
        let fetcher = fetcher_among(
            options(Duration::from_secs(5)),
            &[],
            &dns,
            Duration::from_secs(3),
        );

        let visit = fetcher.fetch(&target(port, "/")).await.unwrap();

        assert_eq!(visit.dns, None);
        assert_eq!(dns.asked(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_dns_that_stays_silent_costs_the_page_nothing_but_the_wait() {
        let port = serve(|_| response("200 OK", &[("Server", "nginx")], "<p>hello</p>")).await;
        let dns =
            name_server(&[("www.site.test", "SILENT", ""), ("site.test", "SILENT", "")]).await;
        let fetcher = fetcher_among(
            options(Duration::from_secs(5)),
            &["www.site.test"],
            &dns,
            Duration::from_millis(150),
        );

        let started = Instant::now();
        let visit = fetcher
            .fetch(&named_target("www.site.test", port))
            .await
            .unwrap();

        assert_eq!(visit.body, "<p>hello</p>");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            visit.dns,
            Some(Dns {
                failed: Some("no name server answered in time".into()),
                ..Dns::default()
            })
        );
    }

    #[tokio::test]
    async fn the_dns_gets_no_more_time_than_the_visit_has() {
        let port = serve(|_| response("200 OK", &[], "<p>hello</p>")).await;
        let dns = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("site.platform.test", "SILENT", ""),
            ("site.test", "SILENT", ""),
        ])
        .await;
        // The name servers would be waited for much longer than the visit
        // may take.
        let fetcher = fetcher_among(
            options(Duration::from_millis(400)),
            &["www.site.test"],
            &dns,
            Duration::from_secs(30),
        );

        let started = Instant::now();
        let visit = fetcher
            .fetch(&named_target("www.site.test", port))
            .await
            .unwrap();

        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(visit.body, "<p>hello</p>");
        // What was learnt by the time the visit was over is kept.
        let dns = visit.dns.unwrap();
        assert_eq!(dns.aliases, ["site.platform.test"]);
        assert_eq!(
            dns.failed.as_deref(),
            Some("no name server answered in time")
        );
    }

    #[tokio::test]
    async fn the_dns_is_asked_only_when_that_is_wanted() {
        let asking = |dns| {
            fetcher_with(Options {
                dns,
                ..options(Duration::from_secs(5))
            })
        };
        assert!(asking(true).lookups.is_some());
        assert!(asking(false).lookups.is_none());

        let port = serve(|_| response("200 OK", &[], "<p>hello</p>")).await;
        let visit = asking(false).fetch(&target(port, "/")).await.unwrap();
        assert_eq!(visit.dns, None);
    }

    #[test]
    fn the_dns_is_asked_about_a_host_by_its_name_and_its_address() {
        let mut page = crate::testing::snapshot(&[], "");
        page.hops[0].url = "https://WWW.Site.test:8443/shop".into();
        page.hops[0].address = Some("34.9.8.7:8443".into());

        let asked = Asked::of(&page);
        assert_eq!(asked.host.as_deref(), Some("www.site.test"));
        assert_eq!(asked.address, Some("34.9.8.7".parse().unwrap()));

        // A site at an address has no name to ask about.
        page.hops[0].url = "https://[2001:db8::7]/".into();
        page.hops[0].address = Some("[2001:db8::7]:443".into());
        let asked = Asked::of(&page);
        assert_eq!(asked.host, None);
        assert_eq!(asked.address, Some("2001:db8::7".parse().unwrap()));
    }

    #[test]
    fn behind_a_proxy_the_dns_is_left_to_the_proxy() {
        let asking = |proxies| {
            let options = Options {
                dns: true,
                ..options(Duration::from_secs(5))
            };
            Fetcher::build(options, proxies).unwrap().lookups.is_some()
        };
        // Whatever the environment of the tests says, a fetcher that goes
        // past any proxy asks the DNS itself.
        assert!(asking(false));
        // One that goes by the environment asks only where no proxy is
        // named there.
        assert_eq!(asking(true), !Proxies::from_env().any());
    }
}
