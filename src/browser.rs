//! Reading a page from a browser that a person sits at.
//!
//! A site that lets only browsers in, by a challenge that a browser has to
//! get past, shows zss the challenge and nothing else. A browser with its
//! remote debugging port open can be told to open a page and asked what it
//! got: the responses with their headers, the page, and the scripts that the
//! page loaded. The person at the browser gets past the challenge as they
//! would on any visit, and zss reads what arrives after it.
//!
//! zss opens a tab of its own, looks at nothing outside it, and closes it
//! when it is done. It asks the browser only for what was sent over the
//! network: nothing is run in the page, and nothing is done to make the tab
//! look as if no one was reading along. A site that turns such a browser
//! away is not got into.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};

use crate::fetch::{MAX_BODY, MAX_SCRIPT_BODY, MAX_SCRIPTS, MAX_SCRIPTS_TOTAL, text};
use crate::snapshot::{Hop, Script};

/// How long a person is given to get past a challenge in the browser.
const PATIENCE: Duration = Duration::from_secs(300);

/// How long the scripts that a page is still loading are waited for once
/// the page itself has loaded.
const SETTLE: Duration = Duration::from_millis(1500);

/// Time for a step that needs no person: opening the tab, connecting to it,
/// and the browser's answer to what it is asked.
const STEP: Duration = Duration::from_secs(10);

/// Largest message taken from the browser. A script arrives as one, written
/// out as JSON.
const MAX_MESSAGE: usize = 64 * 1024 * 1024;

/// Most scripts of a page that are kept track of while it loads.
const MAX_TRACKED: usize = 512;

/// Most requests whose headers are kept as they came over the wire.
const MAX_RAW: usize = 256;

/// A browser that answers at a debugging port.
pub struct Browser {
    /// Where it answers: an address or `localhost`, and the port.
    address: String,
    http: reqwest::Client,
    patience: Duration,
}

/// What a browser got of a page.
#[derive(Debug)]
pub struct Seen {
    /// Every response on the way to the page, and the page's own last.
    pub hops: Vec<Hop>,
    /// The page, as far as it is examined.
    pub body: String,
    /// Why `body` is not the whole page, when it is not.
    pub incomplete: Option<String>,
    /// The scripts that the page loaded and the browser still held.
    pub scripts: Vec<Script>,
    /// How many scripts the page loaded.
    pub listed: usize,
}

/// A tab that zss opened.
struct Opened {
    id: String,
    /// The path that the tab is talked to at.
    path: String,
}

impl Browser {
    /// The browser at `address`, which is `HOST:PORT` with an address or
    /// `localhost` for the host. A browser takes no other name for itself.
    pub fn at(address: &str) -> Result<Browser, String> {
        let wrong = || {
            format!(
                "{address:?} is not where a browser answers: give an address or localhost, \
                 and the port, as in 127.0.0.1:9222"
            )
        };
        let (host, port) = address.rsplit_once(':').ok_or_else(wrong)?;
        if !matches!(port.parse::<u16>(), Ok(port) if port > 0) {
            return Err(wrong());
        }
        let numbered = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .map_or_else(
                || host.parse::<std::net::Ipv4Addr>().is_ok(),
                |host| matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_))),
            );
        if !numbered && !host.eq_ignore_ascii_case("localhost") {
            return Err(wrong());
        }

        // The browser is where the user says it is, so nothing is put
        // between: no proxy, and no leading on to another place.
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(STEP)
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Browser {
            address: address.to_string(),
            http,
            patience: PATIENCE,
        })
    }

    /// The same browser, with another length of time for the person at it.
    #[cfg(test)]
    pub fn waiting(mut self, patience: Duration) -> Browser {
        self.patience = patience;
        self
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    /// How long the person at the browser is waited for.
    pub fn patience(&self) -> Duration {
        self.patience
    }

    /// Has the browser open `url` in a tab of its own, waits for the page
    /// that is no challenge, for as long as a person may take to get past
    /// one, and returns what the browser got of it. The page then has
    /// `allowed` to finish loading.
    pub async fn open(&self, url: &Url, allowed: Duration) -> Result<Seen, String> {
        let tab = self.new_tab().await?;
        let seen = self.read(&tab, url, allowed).await;
        // Whatever became of it, the tab was zss's and is not left behind.
        let close = format!("http://{}/json/close/{}", self.address, tab.id);
        let _ = self.http.get(close).send().await;
        seen
    }

    async fn new_tab(&self) -> Result<Opened, String> {
        let missing = |why: String| {
            format!(
                "no browser answers at {} ({why}): it has to run with its remote debugging \
                 port open, and the port has to be reachable from this machine",
                self.address
            )
        };
        // An empty tab first: what the page sends is watched from before
        // the page is asked for.
        let new = format!("http://{}/json/new?about:blank", self.address);
        let mut answer = self
            .http
            .put(&new)
            .send()
            .await
            .map_err(|error| missing(reason(&error)))?;
        // Browsers from before 2023 open a tab on a GET, and refuse a PUT.
        if !answer.status().is_success() {
            answer = self
                .http
                .get(&new)
                .send()
                .await
                .map_err(|error| missing(reason(&error)))?;
        }
        if !answer.status().is_success() {
            return Err(missing(format!("it answered {}", answer.status())));
        }
        let tab: Value = answer
            .bytes()
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(|| missing("what answers there is no browser".into()))?;

        let id = tab["id"].as_str().unwrap_or_default();
        // The browser says where the tab is talked to. Only the path is
        // taken from that, so that it leads nowhere but to the browser.
        let path = tab["webSocketDebuggerUrl"]
            .as_str()
            .and_then(|url| Url::parse(url).ok())
            .map(|url| url.path().to_string())
            .unwrap_or_default();
        let plain = |text: &str| {
            !text.is_empty()
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
        };
        if !plain(id) || id.contains('/') || !plain(&path) || !path.starts_with("/devtools/") {
            return Err(missing("what answers there is no browser".into()));
        }
        Ok(Opened {
            id: id.to_string(),
            path,
        })
    }

    async fn read(&self, tab: &Opened, url: &Url, allowed: Duration) -> Result<Seen, String> {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE))
            .max_frame_size(Some(MAX_MESSAGE));
        let address = format!("ws://{}{}", self.address, tab.path);
        let (socket, _) = timeout(STEP, connect_async_with_config(address, Some(config), true))
            .await
            .map_err(|_| "the browser did not let its tab be read in time".to_string())?
            .map_err(|error| format!("the browser did not let its tab be read: {error}"))?;
        let mut session = Session {
            socket,
            sent: 0,
            tab: Tab::default(),
        };

        let soon = || Instant::now() + STEP;
        session.call("Network.enable", json!({}), soon()).await?;
        session.call("Page.enable", json!({}), soon()).await?;
        let frames = session.call("Page.getFrameTree", json!({}), soon()).await?;
        session.tab.main_frame = frames["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or("the browser did not say which frame its tab shows")?
            .to_string();
        let went = session
            .call("Page.navigate", json!({ "url": url.as_str() }), soon())
            .await?;
        if let Some(error) = went["errorText"].as_str().filter(|error| !error.is_empty()) {
            return Err(format!("the browser could not open the page: {error}"));
        }

        // Until a page comes that is no challenge, it is the person who is
        // waited for. After that it is the page.
        let give_up = Instant::now() + self.patience;
        loop {
            let now = Instant::now();
            let until = match session.tab.arrived() {
                Some(document) => {
                    let limit = document.arrived + allowed;
                    let settled = document.loaded.map(|loaded| loaded + SETTLE);
                    let all_in = session.tab.scripts.iter().all(|script| script.finished);
                    if now >= limit || settled.is_some_and(|settled| all_in || now >= settled) {
                        break;
                    }
                    settled.map_or(limit, |settled| settled.min(limit))
                }
                None => {
                    if let Some(error) = session.tab.failed.take() {
                        return Err(format!("the browser could not load the page: {error}"));
                    }
                    if now >= give_up {
                        return Err(match session.tab.challenged() {
                            true => format!(
                                "the challenge was not got past in the browser within {}",
                                spell(self.patience)
                            ),
                            false => {
                                format!("the browser got no page within {}", spell(self.patience))
                            }
                        });
                    }
                    give_up
                }
            };
            session.take_in(until).await?;
        }

        session.gathered(allowed.max(STEP)).await
    }
}

/// A length of time in words, for a message.
pub(crate) fn spell(time: Duration) -> String {
    match time.as_secs() {
        seconds if seconds >= 120 => format!("{} minutes", seconds / 60),
        1 => "1 second".to_string(),
        0 => format!("{} ms", time.as_millis()),
        seconds => format!("{seconds} seconds"),
    }
}

/// Why a request to the browser failed, without the address, which the
/// message it goes into names.
fn reason(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "it did not answer in time".to_string()
    } else if error.is_connect() {
        "nothing listens there".to_string()
    } else {
        "the request failed".to_string()
    }
}

/// The connection to a tab, and what the tab has been seen to do.
struct Session {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    /// How many commands were sent. Each goes by its number.
    sent: u64,
    tab: Tab,
}

impl Session {
    /// Has the browser do `method`, and returns its answer. What the tab
    /// reports meanwhile is taken in.
    async fn call(&mut self, method: &str, params: Value, until: Instant) -> Result<Value, String> {
        self.sent += 1;
        let number = self.sent;
        let command = json!({ "id": number, "method": method, "params": params });
        let late = || format!("the browser did not answer {method} in time");
        timeout_at(until, self.socket.send(Message::text(command.to_string())))
            .await
            .map_err(|_| late())?
            .map_err(|error| format!("the connection to the browser failed: {error}"))?;
        loop {
            let mut message = self.next(until).await?.ok_or_else(late)?;
            if message["id"].as_u64() != Some(number) {
                self.tab.take_in(&message);
                continue;
            }
            if let Some(error) = message.get("error") {
                return Err(format!(
                    "the browser refused {method}: {}",
                    error["message"].as_str().unwrap_or("it did not say why")
                ));
            }
            return Ok(message["result"].take());
        }
    }

    /// Takes in what the tab reports next, if it reports anything before
    /// `until`.
    async fn take_in(&mut self, until: Instant) -> Result<(), String> {
        if let Some(message) = self.next(until).await? {
            self.tab.take_in(&message);
        }
        Ok(())
    }

    /// The next message from the browser, or `None` when `until` comes
    /// first.
    async fn next(&mut self, until: Instant) -> Result<Option<Value>, String> {
        loop {
            let message = match timeout_at(until, self.socket.next()).await {
                Err(_) => return Ok(None),
                Ok(None) | Ok(Some(Ok(Message::Close(_)))) => {
                    return Err("the browser closed the tab before the page was read".into());
                }
                Ok(Some(Err(error))) => {
                    return Err(format!("the connection to the browser failed: {error}"));
                }
                Ok(Some(Ok(message))) => message,
            };
            if let Message::Text(text) = message {
                return serde_json::from_str(text.as_str())
                    .map(Some)
                    .map_err(|_| "the browser sent what cannot be read".to_string());
            }
        }
    }

    /// What the browser holds of the page that has arrived and of its
    /// scripts, asked for within `allowed`.
    async fn gathered(mut self, allowed: Duration) -> Result<Seen, String> {
        let until = Instant::now() + allowed;
        let document = self
            .tab
            .document
            .take()
            .filter(|document| document.answer.is_some())
            .ok_or("the browser got no page")?;
        let mut hops = document.redirects;
        let mut page = document.answer.ok_or("the browser got no page")?;
        // Cookies are reported with the headers as they came over the wire,
        // and not always with the response.
        for (name, value) in self.tab.raw.remove(&document.request).unwrap_or_default() {
            if name == "set-cookie" && !page.headers.contains(&(name.clone(), value.clone())) {
                page.headers.push((name, value));
            }
        }
        hops.push(page);

        let (body, incomplete) = match self.body(&document.request, until).await {
            Some(bytes) if bytes.len() > MAX_BODY => (
                text(&bytes[..MAX_BODY]),
                Some(format!(
                    "only the first {} MiB of the page were examined",
                    MAX_BODY / (1024 * 1024)
                )),
            ),
            Some(bytes) => (text(&bytes), None),
            None => (
                String::new(),
                Some(
                    "the browser did not keep what the page says, so only its headers were \
                     examined"
                        .to_string(),
                ),
            ),
        };

        let listed = self.tab.listed;
        let mut scripts = Vec::new();
        let mut room = MAX_SCRIPTS_TOTAL;
        for loaded in std::mem::take(&mut self.tab.scripts) {
            if scripts.len() >= MAX_SCRIPTS || room == 0 {
                break;
            }
            if !loaded.finished {
                continue;
            }
            let Some(bytes) = self.body(&loaded.request, until).await else {
                continue;
            };
            let kept = bytes.len().min(MAX_SCRIPT_BODY).min(room);
            room -= kept;
            scripts.push(Script {
                url: loaded.url,
                body: text(&bytes[..kept]),
            });
        }

        Ok(Seen {
            hops,
            body,
            incomplete,
            scripts,
            listed,
        })
    }

    /// What the response to `request` said, when the browser still has it.
    async fn body(&mut self, request: &str, until: Instant) -> Option<Vec<u8>> {
        let held = self
            .call(
                "Network.getResponseBody",
                json!({ "requestId": request }),
                until,
            )
            .await
            .ok()?;
        let body = held["body"].as_str()?;
        match held["base64Encoded"].as_bool() {
            Some(true) => base64::engine::general_purpose::STANDARD.decode(body).ok(),
            _ => Some(body.as_bytes().to_vec()),
        }
    }
}

/// What a tab has been seen to do since it was told where to go.
#[derive(Default)]
struct Tab {
    /// The frame that shows the page. Others are frames inside it, and what
    /// they load is not the page's.
    main_frame: String,
    /// The request for what the tab shows now.
    document: Option<Document>,
    /// The scripts that what the tab shows now has loaded.
    scripts: Vec<Loaded>,
    /// How many scripts it has loaded, also when not all are kept track of.
    listed: usize,
    /// Headers as they came over the wire, by request.
    raw: HashMap<String, Vec<(String, String)>>,
    /// Why the page could not be loaded, when it could not.
    failed: Option<String>,
}

/// The request for a page.
struct Document {
    request: String,
    /// The responses that sent the browser on.
    redirects: Vec<Hop>,
    answer: Option<Hop>,
    /// When the answer came.
    arrived: Instant,
    /// When the page said that it has loaded.
    loaded: Option<Instant>,
}

/// A script that a page loaded.
struct Loaded {
    request: String,
    url: String,
    finished: bool,
}

impl Tab {
    /// The page that has arrived, when one has and it is no challenge.
    fn arrived(&self) -> Option<&Document> {
        self.document.as_ref().filter(|document| {
            document
                .answer
                .as_ref()
                .is_some_and(|answer| !answer.challenged())
        })
    }

    /// Whether what the tab shows is a challenge.
    fn challenged(&self) -> bool {
        self.document
            .as_ref()
            .and_then(|document| document.answer.as_ref())
            .is_some_and(Hop::challenged)
    }

    /// Takes in what the browser reports of the tab.
    fn take_in(&mut self, message: &Value) {
        let params = &message["params"];
        let request = params["requestId"].as_str().unwrap_or_default();
        let in_page = params["frameId"].as_str() == Some(self.main_frame.as_str());
        let of_page = self
            .document
            .as_ref()
            .is_some_and(|document| document.request == request);

        match message["method"].as_str().unwrap_or_default() {
            "Network.requestWillBeSent" => {
                if !in_page || params["type"].as_str() != Some("Document") {
                    return;
                }
                match (&mut self.document, params.get("redirectResponse")) {
                    // The same request, sent on to another place.
                    (Some(document), Some(redirect)) if of_page => {
                        document.redirects.push(hop(redirect));
                    }
                    // The tab goes somewhere else: to the page behind a
                    // challenge that was got past, for one. What it showed
                    // until now is no longer the page.
                    _ => {
                        self.document = Some(Document {
                            request: request.to_string(),
                            redirects: Vec::new(),
                            answer: None,
                            arrived: Instant::now(),
                            loaded: None,
                        });
                        self.scripts.clear();
                        self.listed = 0;
                        self.failed = None;
                    }
                }
            }
            "Network.responseReceived" => {
                let response = &params["response"];
                if of_page {
                    if let Some(document) = &mut self.document {
                        document.answer = Some(hop(response));
                        document.arrived = Instant::now();
                    }
                } else if in_page && params["type"].as_str() == Some("Script") {
                    self.listed += 1;
                    let fine = matches!(response["status"].as_u64(), Some(200..=299));
                    if fine && self.scripts.len() < MAX_TRACKED {
                        self.scripts.push(Loaded {
                            request: request.to_string(),
                            url: response["url"].as_str().unwrap_or_default().to_string(),
                            finished: false,
                        });
                    }
                }
            }
            "Network.responseReceivedExtraInfo" => {
                if self.raw.len() < MAX_RAW || self.raw.contains_key(request) {
                    self.raw
                        .insert(request.to_string(), headers(&params["headers"]));
                }
            }
            "Network.loadingFinished" => {
                if let Some(script) = self.scripts.iter_mut().find(|s| s.request == request) {
                    script.finished = true;
                }
            }
            "Network.loadingFailed" => {
                self.scripts.retain(|script| script.request != request);
                let unanswered = self
                    .document
                    .as_ref()
                    .is_some_and(|document| document.answer.is_none());
                if of_page && unanswered && params["canceled"].as_bool() != Some(true) {
                    self.failed = Some(
                        params["errorText"]
                            .as_str()
                            .unwrap_or("it did not say why")
                            .to_string(),
                    );
                }
            }
            "Page.loadEventFired" => {
                if let Some(document) = &mut self.document
                    && document.answer.is_some()
                {
                    document.loaded = Some(Instant::now());
                }
            }
            _ => {}
        }
    }
}

/// A response as the browser reports it.
fn hop(response: &Value) -> Hop {
    let address = match (
        response["remoteIPAddress"].as_str(),
        response["remotePort"].as_u64(),
    ) {
        (Some(address), Some(port)) if !address.is_empty() => {
            // An IPv6 address comes with or without its brackets.
            Some(match address.contains(':') && !address.starts_with('[') {
                true => format!("[{address}]:{port}"),
                false => format!("{address}:{port}"),
            })
        }
        _ => None,
    };
    Hop {
        url: response["url"].as_str().unwrap_or_default().to_string(),
        status: response["status"]
            .as_u64()
            .and_then(|status| u16::try_from(status).ok())
            .unwrap_or(0),
        headers: headers(&response["headers"]),
        address,
    }
}

/// Headers as the browser reports them: by name, with the values of a
/// header that came more than once on lines of their own.
fn headers(reported: &Value) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for (name, values) in reported.as_object().into_iter().flatten() {
        for value in values.as_str().unwrap_or_default().split('\n') {
            headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    headers
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;
    use crate::testing::{read_request, response};

    /// What a stand-in for a browser does when its tab is told to go
    /// somewhere.
    #[derive(Clone, Default)]
    pub struct Play {
        /// What it reports before it answers that it went.
        pub first: Vec<Value>,
        /// What it answers that.
        pub went: Option<Value>,
        /// What it reports afterwards, each after waiting so long.
        pub then: Vec<(Duration, Value)>,
        /// What it holds of each request: the text, and whether as base64.
        pub held: HashMap<String, (String, bool)>,
    }

    /// What a stand-in was asked: the paths over HTTP, and the commands in
    /// its tab.
    #[derive(Default)]
    pub struct Asked {
        pub paths: Vec<String>,
        pub commands: Vec<(String, Value)>,
    }

    /// A stand-in for a browser on a local port.
    pub async fn browser_playing(play: Play) -> (Browser, Arc<Mutex<Asked>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let asked = Arc::new(Mutex::new(Asked::default()));
        let record = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (play, record) = (play.clone(), record.clone());
                tokio::spawn(async move {
                    // Both kinds of request come to the one port, as with a
                    // browser, and are told apart by their first line.
                    let mut start = [0u8; 14];
                    while stream.peek(&mut start).await.unwrap_or(0) < start.len() {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    if &start == b"GET /devtools/" {
                        let socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                        tab(socket, play, record).await;
                        return;
                    }
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    let line = request.lines().next().unwrap_or_default().to_string();
                    record.lock().unwrap().paths.push(line.clone());
                    let answer = if line.starts_with("PUT /json/new?about:blank ") {
                        let tab = json!({
                            "id": "TAB-1",
                            "webSocketDebuggerUrl": "ws://elsewhere.example:1/devtools/page/TAB-1",
                        });
                        response("200 OK", &[], &tab.to_string())
                    } else if line.starts_with("GET /json/close/") {
                        response("200 OK", &[], "Target is closing")
                    } else {
                        response("404 Not Found", &[], "no")
                    };
                    let _ = stream.write_all(answer.as_bytes()).await;
                });
            }
        });
        (Browser::at(&address).unwrap(), asked)
    }

    /// The tab of a stand-in: answers what it is asked, and when it is told
    /// to go somewhere, plays its part.
    async fn tab(
        mut socket: WebSocketStream<tokio::net::TcpStream>,
        play: Play,
        record: Arc<Mutex<Asked>>,
    ) {
        async fn say(socket: &mut WebSocketStream<tokio::net::TcpStream>, message: Value) {
            let _ = socket.send(Message::text(message.to_string())).await;
        }
        while let Some(Ok(message)) = socket.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            let command: Value = serde_json::from_str(text.as_str()).unwrap();
            let id = command["id"].clone();
            let method = command["method"].as_str().unwrap().to_string();
            record
                .lock()
                .unwrap()
                .commands
                .push((method.clone(), command["params"].clone()));
            match method.as_str() {
                "Page.getFrameTree" => {
                    let frames = json!({ "frameTree": { "frame": { "id": "MAIN" } } });
                    say(&mut socket, json!({ "id": id, "result": frames })).await;
                }
                "Page.navigate" => {
                    for event in &play.first {
                        say(&mut socket, event.clone()).await;
                    }
                    let went = play.went.clone().unwrap_or(json!({ "frameId": "MAIN" }));
                    say(&mut socket, json!({ "id": id, "result": went })).await;
                    for (wait, event) in &play.then {
                        tokio::time::sleep(*wait).await;
                        say(&mut socket, event.clone()).await;
                    }
                }
                "Network.getResponseBody" => {
                    let request = command["params"]["requestId"].as_str().unwrap();
                    let answer = match play.held.get(request) {
                        Some((body, base64)) => json!({
                            "id": id,
                            "result": { "body": body, "base64Encoded": base64 },
                        }),
                        None => json!({
                            "id": id,
                            "error": { "code": -32000, "message": "No resource with given identifier found" },
                        }),
                    };
                    say(&mut socket, answer).await;
                }
                _ => say(&mut socket, json!({ "id": id, "result": {} })).await,
            }
        }
    }

    pub const NOW: Duration = Duration::ZERO;

    pub fn asked_for(request: &str, kind: &str, frame: &str, url: &str) -> Value {
        json!({
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": request, "frameId": frame, "type": kind,
                "request": { "url": url, "method": "GET" },
            },
        })
    }

    fn sent_on(request: &str, from: &str, status: u16, to: &str) -> Value {
        json!({
            "method": "Network.requestWillBeSent",
            "params": {
                "requestId": request, "frameId": "MAIN", "type": "Document",
                "request": { "url": to, "method": "GET" },
                "redirectResponse": {
                    "url": from, "status": status, "headers": { "Location": to },
                    "remoteIPAddress": "203.0.113.7", "remotePort": 80,
                },
            },
        })
    }

    pub fn answered(
        request: &str,
        kind: &str,
        frame: &str,
        url: &str,
        status: u16,
        headers: Value,
    ) -> Value {
        json!({
            "method": "Network.responseReceived",
            "params": {
                "requestId": request, "frameId": frame, "type": kind,
                "response": {
                    "url": url, "status": status, "headers": headers,
                    "remoteIPAddress": "203.0.113.7", "remotePort": 443,
                },
            },
        })
    }

    pub fn finished(request: &str) -> Value {
        json!({ "method": "Network.loadingFinished", "params": { "requestId": request } })
    }

    pub fn loaded() -> Value {
        json!({ "method": "Page.loadEventFired", "params": { "timestamp": 1.0 } })
    }

    /// A page at `https://site.test/` that loads one script, as a browser
    /// reports it, under the requests `page` and `script`.
    pub fn a_page(page: &str, script: &str) -> Vec<(Duration, Value)> {
        vec![
            (
                NOW,
                asked_for(page, "Document", "MAIN", "https://site.test/"),
            ),
            (
                NOW,
                answered(
                    page,
                    "Document",
                    "MAIN",
                    "https://site.test/",
                    200,
                    json!({ "Server": "nginx", "x-powered-by": "PHP/8.2.1" }),
                ),
            ),
            (NOW, finished(page)),
            (
                NOW,
                answered(
                    script,
                    "Script",
                    "MAIN",
                    "https://site.test/app.js",
                    200,
                    json!({}),
                ),
            ),
            (NOW, finished(script)),
            (NOW, loaded()),
        ]
    }

    pub fn held(of: &[(&str, &str)]) -> HashMap<String, (String, bool)> {
        of.iter()
            .map(|(request, body)| (request.to_string(), (body.to_string(), false)))
            .collect()
    }

    fn site() -> Url {
        Url::parse("https://site.test/").unwrap()
    }

    const ALLOWED: Duration = Duration::from_secs(5);

    #[test]
    fn a_browser_is_at_an_address_or_at_localhost() {
        for address in [
            "127.0.0.1:9222",
            "localhost:9222",
            "[::1]:9222",
            "10.0.0.5:1",
        ] {
            assert_eq!(Browser::at(address).unwrap().address(), address);
        }
        for wrong in [
            "",
            "9222",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "example.com:9222",
            "http://127.0.0.1:9222",
            "::1:9222",
            "[127.0.0.1]:9222",
            "127.0.0.1:9222/json",
        ] {
            let error = Browser::at(wrong).err().expect(wrong);
            assert!(error.contains("is not where a browser answers"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_page_is_read_from_the_browser_with_its_headers_and_its_scripts() {
        let mut then = a_page("PAGE", "APP");
        // The page says that it has loaded when all of this has come.
        let last = then.pop().unwrap();
        then.extend([
            // Cookies come with the headers as they were on the wire.
            (
                NOW,
                json!({
                    "method": "Network.responseReceivedExtraInfo",
                    "params": {
                        "requestId": "PAGE",
                        "headers": { "Set-Cookie": "PHPSESSID=abc; path=/\nlang=en", "server": "nginx" },
                    },
                }),
            ),
            // A script of a frame inside the page is not the page's, and
            // one that is not there has nothing to read.
            (
                NOW,
                answered("AD", "Script", "INNER", "https://ads.test/ad.js", 200, json!({})),
            ),
            (NOW, finished("AD")),
            (
                NOW,
                answered("GONE", "Script", "MAIN", "https://site.test/gone.js", 404, json!({})),
            ),
            (NOW, finished("GONE")),
        ]);
        then.push(last);
        // Told before the browser says that it went, as a browser does.
        let first = vec![then.remove(0).1];
        let (browser, asked) = browser_playing(Play {
            first,
            then,
            held: HashMap::from([
                ("PAGE".to_string(), ("<p>the site</p>".to_string(), false)),
                // "var app = 1;" as a browser gives what is not text.
                ("APP".to_string(), ("dmFyIGFwcCA9IDE7".to_string(), true)),
                ("AD".to_string(), ("var ad = 1;".to_string(), false)),
            ]),
            ..Play::default()
        })
        .await;

        let seen = browser.open(&site(), ALLOWED).await.unwrap();

        assert_eq!(seen.hops.len(), 1);
        let page = &seen.hops[0];
        assert_eq!(
            (page.url.as_str(), page.status),
            ("https://site.test/", 200)
        );
        assert_eq!(page.address.as_deref(), Some("203.0.113.7:443"));
        let mut headers = page.headers.clone();
        headers.sort();
        assert_eq!(
            headers,
            [
                ("server".to_string(), "nginx".to_string()),
                (
                    "set-cookie".to_string(),
                    "PHPSESSID=abc; path=/".to_string()
                ),
                ("set-cookie".to_string(), "lang=en".to_string()),
                ("x-powered-by".to_string(), "PHP/8.2.1".to_string()),
            ]
        );
        assert_eq!(seen.body, "<p>the site</p>");
        assert_eq!(seen.incomplete, None);
        let scripts: Vec<(&str, &str)> = seen
            .scripts
            .iter()
            .map(|script| (script.url.as_str(), script.body.as_str()))
            .collect();
        assert_eq!(scripts, [("https://site.test/app.js", "var app = 1;")]);
        assert_eq!(seen.listed, 2);

        // The tab was zss's own from the start, was sent to the page only
        // once it was watched, and is closed again.
        let asked = asked.lock().unwrap();
        assert_eq!(
            asked.paths,
            [
                "PUT /json/new?about:blank HTTP/1.1",
                "GET /json/close/TAB-1 HTTP/1.1"
            ]
        );
        let commands: Vec<&str> = asked
            .commands
            .iter()
            .map(|(method, _)| method.as_str())
            .collect();
        assert_eq!(
            commands,
            [
                "Network.enable",
                "Page.enable",
                "Page.getFrameTree",
                "Page.navigate",
                "Network.getResponseBody",
                "Network.getResponseBody",
            ]
        );
        assert_eq!(asked.commands[3].1["url"], "https://site.test/");
    }

    #[tokio::test]
    async fn a_challenge_in_the_browser_is_waited_out() {
        let challenge = json!({ "server": "cloudflare", "cf-mitigated": "challenge" });
        let mut then = vec![
            (
                NOW,
                asked_for("FIRST", "Document", "MAIN", "https://site.test/"),
            ),
            (
                NOW,
                answered(
                    "FIRST",
                    "Document",
                    "MAIN",
                    "https://site.test/",
                    403,
                    challenge,
                ),
            ),
            (
                NOW,
                answered(
                    "CHECK",
                    "Script",
                    "MAIN",
                    "https://site.test/cdn-cgi/check.js",
                    200,
                    json!({}),
                ),
            ),
            (NOW, finished("CHECK")),
            (NOW, loaded()),
        ];
        // The person gets past it, and the tab goes to the page.
        let mut page = a_page("PAGE", "APP");
        page[0].0 = Duration::from_millis(400);
        then.extend(page);
        let (browser, _) = browser_playing(Play {
            then,
            held: held(&[
                ("FIRST", "<title>Just a moment...</title>"),
                ("CHECK", "var check = 1;"),
                ("PAGE", "<p>the site</p>"),
                ("APP", "var app = 1;"),
            ]),
            ..Play::default()
        })
        .await;

        let started = Instant::now();
        let seen = browser.open(&site(), ALLOWED).await.unwrap();

        assert!(started.elapsed() >= Duration::from_millis(400));
        // Nothing of the challenge is taken for the page.
        assert_eq!(seen.hops.len(), 1);
        assert_eq!(seen.hops[0].status, 200);
        assert_eq!(seen.body, "<p>the site</p>");
        let scripts: Vec<&str> = seen.scripts.iter().map(|s| s.url.as_str()).collect();
        assert_eq!(scripts, ["https://site.test/app.js"]);
        assert_eq!(seen.listed, 1);
    }

    #[tokio::test]
    async fn a_challenge_that_nobody_gets_past_is_given_up_on() {
        let challenge = json!({ "cf-mitigated": "challenge" });
        let (mut browser, asked) = browser_playing(Play {
            then: vec![
                (
                    NOW,
                    asked_for("FIRST", "Document", "MAIN", "https://site.test/"),
                ),
                (
                    NOW,
                    answered(
                        "FIRST",
                        "Document",
                        "MAIN",
                        "https://site.test/",
                        403,
                        challenge,
                    ),
                ),
                (NOW, loaded()),
            ],
            ..Play::default()
        })
        .await;
        browser.patience = Duration::from_millis(300);

        let error = browser.open(&site(), ALLOWED).await.unwrap_err();

        assert_eq!(
            error,
            "the challenge was not got past in the browser within 300 ms"
        );
        // The tab is closed all the same.
        assert!(
            asked
                .lock()
                .unwrap()
                .paths
                .contains(&"GET /json/close/TAB-1 HTTP/1.1".to_string())
        );
    }

    #[tokio::test]
    async fn where_the_browser_was_sent_on_is_kept() {
        let mut then = vec![
            (
                NOW,
                asked_for("PAGE", "Document", "MAIN", "http://site.test/"),
            ),
            (
                NOW,
                sent_on("PAGE", "http://site.test/", 301, "https://site.test/"),
            ),
        ];
        then.extend(a_page("PAGE", "APP").split_off(1));
        let (browser, _) = browser_playing(Play {
            then,
            held: held(&[("PAGE", "<p>the site</p>"), ("APP", "var app = 1;")]),
            ..Play::default()
        })
        .await;

        let seen = browser.open(&site(), ALLOWED).await.unwrap();

        let hops: Vec<(u16, &str)> = seen
            .hops
            .iter()
            .map(|hop| (hop.status, hop.url.as_str()))
            .collect();
        assert_eq!(
            hops,
            [(301, "http://site.test/"), (200, "https://site.test/")]
        );
        assert_eq!(
            seen.hops[0].headers,
            [("location".to_string(), "https://site.test/".to_string())]
        );
        assert_eq!(seen.scripts.len(), 1);
    }

    #[tokio::test]
    async fn a_page_that_never_says_it_has_loaded_is_read_as_far_as_it_came() {
        let mut then = a_page("PAGE", "APP");
        then.pop();
        let (browser, _) = browser_playing(Play {
            then,
            held: held(&[("PAGE", "<p>the site</p>"), ("APP", "var app = 1;")]),
            ..Play::default()
        })
        .await;

        let started = Instant::now();
        let seen = browser
            .open(&site(), Duration::from_millis(300))
            .await
            .unwrap();

        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(seen.body, "<p>the site</p>");
        assert_eq!(seen.scripts.len(), 1);
    }

    #[tokio::test]
    async fn what_the_browser_no_longer_holds_is_said_to_be_missing() {
        let (browser, _) = browser_playing(Play {
            then: a_page("PAGE", "APP"),
            ..Play::default()
        })
        .await;

        let seen = browser.open(&site(), ALLOWED).await.unwrap();

        assert_eq!(seen.body, "");
        assert_eq!(
            seen.incomplete.as_deref(),
            Some("the browser did not keep what the page says, so only its headers were examined")
        );
        assert!(seen.scripts.is_empty());
        assert_eq!(seen.listed, 1);
        assert_eq!(seen.hops[0].status, 200);
    }

    #[tokio::test]
    async fn a_page_is_examined_only_so_far() {
        let long = "a".repeat(MAX_BODY + 10);
        let (browser, _) = browser_playing(Play {
            then: a_page("PAGE", "APP"),
            held: held(&[("PAGE", &long), ("APP", "var app = 1;")]),
            ..Play::default()
        })
        .await;

        let seen = browser.open(&site(), ALLOWED).await.unwrap();

        assert_eq!(seen.body.len(), MAX_BODY);
        assert_eq!(
            seen.incomplete.as_deref(),
            Some("only the first 2 MiB of the page were examined")
        );
    }

    #[tokio::test]
    async fn a_page_that_the_browser_cannot_open_is_an_error() {
        let (browser, _) = browser_playing(Play {
            went: Some(json!({ "frameId": "MAIN", "errorText": "net::ERR_NAME_NOT_RESOLVED" })),
            ..Play::default()
        })
        .await;
        assert_eq!(
            browser.open(&site(), ALLOWED).await.unwrap_err(),
            "the browser could not open the page: net::ERR_NAME_NOT_RESOLVED"
        );

        let (browser, _) = browser_playing(Play {
            then: vec![
                (
                    NOW,
                    asked_for("PAGE", "Document", "MAIN", "https://site.test/"),
                ),
                (
                    NOW,
                    json!({
                        "method": "Network.loadingFailed",
                        "params": { "requestId": "PAGE", "errorText": "net::ERR_CONNECTION_RESET" },
                    }),
                ),
            ],
            ..Play::default()
        })
        .await;
        assert_eq!(
            browser.open(&site(), ALLOWED).await.unwrap_err(),
            "the browser could not load the page: net::ERR_CONNECTION_RESET"
        );
    }

    #[tokio::test]
    async fn a_browser_that_is_not_there_is_said_to_be_missing() {
        // A port that nothing listens at.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        drop(listener);

        let error = Browser::at(&address)
            .unwrap()
            .open(&site(), ALLOWED)
            .await
            .unwrap_err();

        assert_eq!(
            error,
            format!(
                "no browser answers at {address} (nothing listens there): it has to run with \
                 its remote debugging port open, and the port has to be reachable from this \
                 machine"
            )
        );
    }

    #[tokio::test]
    async fn what_answers_and_is_no_browser_is_not_taken_for_one() {
        let port = crate::testing::serve(|_| response("200 OK", &[], "<p>hello</p>")).await;
        let error = Browser::at(&format!("127.0.0.1:{port}"))
            .unwrap()
            .open(&site(), ALLOWED)
            .await
            .unwrap_err();
        assert!(
            error.contains("what answers there is no browser"),
            "{error}"
        );

        // Nor one that names a place for its tab that is not a tab's.
        let port = crate::testing::serve(|_| {
            let tab =
                json!({ "id": "../x", "webSocketDebuggerUrl": "ws://127.0.0.1/json/close/all" });
            response("200 OK", &[], &tab.to_string())
        })
        .await;
        let error = Browser::at(&format!("127.0.0.1:{port}"))
            .unwrap()
            .open(&site(), ALLOWED)
            .await
            .unwrap_err();
        assert!(
            error.contains("what answers there is no browser"),
            "{error}"
        );
    }
}
