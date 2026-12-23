//! Visiting a target and recording what the server showed along the way.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue, LOCATION};
use reqwest::redirect::Policy;
use reqwest::tls::TlsInfo;
use reqwest::{Client, Response, Url};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::cert::CertInfo;
use crate::guard::{self, PublicOnly};
use crate::page::Page;
use crate::snapshot::{Hop, Script, ScriptCount, Snapshot};
use crate::target::Target;

/// Most redirects followed on the way to a page.
const MAX_REDIRECTS: usize = 10;

/// Most of a page's body that is read, in bytes. What identifies a site sits
/// near the top of its page, and a server is free to send without end.
const MAX_BODY: usize = 2 * 1024 * 1024;

/// Most scripts fetched for one page.
const MAX_SCRIPTS: usize = 16;

/// Most that is read of one script, and of all of a page's scripts together,
/// in bytes.
const MAX_SCRIPT_BODY: usize = 4 * 1024 * 1024;
const MAX_SCRIPTS_TOTAL: usize = 16 * 1024 * 1024;

/// Scripts of one page fetched at the same time.
const SCRIPT_CONCURRENCY: usize = 6;

/// Most redirects followed on the way to a script.
const MAX_SCRIPT_REDIRECTS: usize = 3;

pub struct Options {
    /// Budget for one attempt at a target: every redirect, the page, and the
    /// page's scripts.
    pub timeout: Duration,
    pub user_agent: String,
    /// Visit servers whose certificate cannot be verified as well.
    pub insecure: bool,
    /// Fetch the scripts a page loads, to look inside them.
    pub scripts: bool,
    /// Let a site on the public internet lead to private addresses.
    pub allow_private: bool,
}

/// Why a target could not be visited.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    /// Whether another attempt might go better.
    pub retryable: bool,
}

pub struct Fetcher {
    /// Connects wherever it is asked to.
    open: Client,
    /// Connects to public addresses only. `None` when a public site may lead
    /// anywhere.
    public_only: Option<Client>,
    timeout: Duration,
    scripts: bool,
}

/// How one target is visited.
#[derive(Clone)]
struct Visit {
    client: Client,
    /// Whether what the site leads to is held to public addresses.
    guarded: bool,
    deadline: Instant,
}

impl Fetcher {
    pub fn new(options: Options) -> reqwest::Result<Self> {
        Self::build(options, true)
    }

    /// `proxies` says whether requests go through the proxy that the
    /// environment names, if it names one.
    fn build(options: Options, proxies: bool) -> reqwest::Result<Self> {
        let public_only = if options.allow_private {
            None
        } else {
            Some(client(&options, true, proxies)?)
        };
        Ok(Fetcher {
            open: client(&options, false, proxies)?,
            public_only,
            timeout: options.timeout,
            scripts: options.scripts,
        })
    }

    /// Requests the target's page, following redirects, and then the scripts
    /// the page loads.
    pub async fn fetch(&self, target: &Target) -> Result<Snapshot, Failure> {
        let deadline = Instant::now() + self.timeout;
        // A target on a private address is the user's own choice, and so is
        // what it leads to. For any other, the guard applies.
        let guarded = match &self.public_only {
            None => false,
            Some(_) => {
                let private = guard::reaches_private(&target.url);
                match timeout_at(deadline, private).await {
                    Ok(private) => !private,
                    Err(_) => return Err(self.timed_out()),
                }
            }
        };
        self.visit(target, guarded, deadline).await
    }

    async fn visit(
        &self,
        target: &Target,
        guarded: bool,
        deadline: Instant,
    ) -> Result<Snapshot, Failure> {
        let visit = Visit {
            client: match &self.public_only {
                Some(client) if guarded => client.clone(),
                _ => self.open.clone(),
            },
            guarded,
            deadline,
        };

        let mut url = target.url.clone();
        let mut hops = Vec::new();
        let response = loop {
            let request = visit.client.get(url.clone()).send();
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
                Err(_) => return Err(self.timed_out()),
            };
            hops.push(hop(&response));

            let Some(next) = redirect(&response) else {
                break response;
            };
            if hops.len() > MAX_REDIRECTS {
                return Err(Failure {
                    message: format!("gave up after {MAX_REDIRECTS} redirects"),
                    retryable: false,
                });
            }
            if visit.guarded && guard::names_private_address(&next) {
                return Err(private_redirect(&next));
            }
            url = next;
        };

        let page_url = response.url().clone();
        let certificate = response
            .extensions()
            .get::<TlsInfo>()
            .and_then(TlsInfo::peer_certificate)
            .and_then(|der| CertInfo::from_der(der, unix_now()).ok());
        let (body, end) = read(response, visit.deadline, limit(MAX_BODY)).await;
        let body = String::from_utf8_lossy(&body).into_owned();
        let incomplete = match end {
            End::Whole => None,
            End::Limit => Some(format!(
                "only the first {} MiB of the page were examined",
                MAX_BODY / (1024 * 1024)
            )),
            End::Broken(cause) => Some(format!(
                "the page arrived incomplete ({cause}), so only part of it was examined"
            )),
            End::TimedOut => Some(
                "the page did not finish arriving in time, so only part of it was examined"
                    .to_string(),
            ),
        };

        let (scripts, script_count) = if self.scripts {
            let (scripts, count) = fetch_scripts(&visit, &page_url, &body).await;
            (scripts, Some(count))
        } else {
            (Vec::new(), None)
        };

        Ok(Snapshot {
            hops,
            body,
            incomplete,
            certificate,
            scripts,
            script_count,
        })
    }

    fn timed_out(&self) -> Failure {
        Failure {
            message: format!(
                "timed out after {}s (--timeout allows more)",
                self.timeout.as_secs_f32()
            ),
            retryable: true,
        }
    }
}

fn client(options: &Options, public_only: bool, proxies: bool) -> reqwest::Result<Client> {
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
    if !proxies {
        builder = builder.no_proxy();
    }
    // Behind a proxy, the only name resolved here is the proxy's own, and
    // the proxy looks up the rest. Addresses written into a URL are still
    // checked.
    if public_only && !(proxies && proxied()) {
        builder = builder.dns_resolver(PublicOnly);
    }
    builder.build()
}

/// Whether the environment tells HTTP clients to go through a proxy.
fn proxied() -> bool {
    ["http_proxy", "https_proxy", "all_proxy"]
        .iter()
        .any(|name| {
            [name.to_string(), name.to_uppercase()]
                .iter()
                .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
        })
}

fn hop(response: &Response) -> Hop {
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
        address: response.remote_addr().map(|address| address.to_string()),
    }
}

/// Where `response` sends the visitor on to, if it is a redirect that can be
/// followed. One that cannot is treated as the page it stands in for.
fn redirect(response: &Response) -> Option<Url> {
    if !response.status().is_redirection() {
        return None;
    }
    let location = response.headers().get(LOCATION)?.to_str().ok()?;
    let next = response.url().join(location).ok()?;
    matches!(next.scheme(), "http" | "https").then_some(next)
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
        if visit.guarded && guard::names_private_address(&url) {
            return Err(Skipped::Private);
        }
        let request = visit.client.get(url.clone()).header(ACCEPT, "*/*").send();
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
            body: String::from_utf8_lossy(&body).into_owned(),
        });
    }
    Err(Skipped::Unread)
}

/// The target's name gave a public address when it was looked at and a
/// private one when it was connected to.
fn private_target() -> Failure {
    Failure {
        message: "the name resolves to a private address (--allow-private scans it regardless)"
            .to_string(),
        retryable: false,
    }
}

fn private_redirect(to: &Url) -> Failure {
    Failure {
        message: format!(
            "the site redirects to a private address, {to}, which was not followed \
             (--allow-private follows it)"
        ),
        retryable: false,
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
    use std::sync::Arc;

    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    use rustls::ServerConfig;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::testing::{read_request, response, serve, target};

    fn options(timeout: Duration) -> Options {
        Options {
            timeout,
            user_agent: "zss-test".into(),
            insecure: false,
            scripts: true,
            allow_private: false,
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
            .visit(&target(port, "/"), true, deadline)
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
            deadline: Instant::now() + Duration::from_secs(5),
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
    }

    #[test]
    fn a_limit_grants_what_is_left_of_it() {
        let mut grant = limit(10);
        assert_eq!(grant(4), 4);
        assert_eq!(grant(4), 4);
        assert_eq!(grant(4), 2);
        assert_eq!(grant(4), 0);
    }
}
