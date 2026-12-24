//! Hand-built snapshots and reports, a small local web server, and a
//! directory to write in, for tests.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{CNAME, NS, PTR};
use hickory_resolver::proto::rr::{Name, RData, Record};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::cert::CertInfo;
use crate::detect::Detection;
use crate::rules::Category;
use crate::scan::{Api, Report};
use crate::snapshot::{Hop, Outcome, Probe, Script, Snapshot};
use crate::target::Target;

/// A visit to `https://site.test/` that got `headers` and `body` in a single
/// response.
pub fn snapshot(headers: &[(&str, &str)], body: &str) -> Snapshot {
    Snapshot {
        hops: vec![Hop {
            url: "https://site.test/".into(),
            status: 200,
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            address: Some("192.0.2.10:443".into()),
        }],
        body: body.to_string(),
        incomplete: None,
        certificate: None,
        scripts: Vec::new(),
        script_count: None,
        apis: None,
        probes: None,
        dns: None,
        unverified: false,
        cleared: false,
        seen: false,
    }
}

/// The answer to a request for a page that is not there: next to the page
/// at `https://site.test/`, or under the API path `under`.
pub fn probe(under: Option<&str>, status: u16, headers: &[(&str, &str)], body: &str) -> Probe {
    let url = format!("https://site.test{}/zss-missing-page", under.unwrap_or(""));
    let mut answer = snapshot(headers, body);
    answer.hops[0].url = url.clone();
    answer.hops[0].status = status;
    Probe {
        url,
        under: under.map(str::to_string),
        named_in: under.map(|_| "app.js".to_string()),
        outcome: Outcome::Answered(Box::new(answer)),
    }
}

/// A script fetched from `url` whose code is `body`.
pub fn script(url: &str, body: &str) -> Script {
    Script {
        url: url.to_string(),
        body: body.to_string(),
    }
}

/// An HTML page with `head` and `body` as the contents of those elements.
pub fn page(head: &str, body: &str) -> String {
    format!("<!doctype html><html><head>{head}</head><body>{body}</body></html>")
}

/// A certificate for `site.test` issued by `issuer`, with 35 days left.
pub fn certificate(issuer: &str) -> CertInfo {
    CertInfo {
        subject: "CN=site.test".into(),
        common_name: Some("site.test".into()),
        issuer: issuer.to_string(),
        issuer_common_name: None,
        sans: vec!["site.test".into()],
        sans_unreadable: false,
        not_before: "2026-10-30T00:00:00Z".into(),
        not_after: "2027-01-27T23:59:59Z".into(),
        days_left: 35,
    }
}

/// A detection with one piece of evidence.
pub fn detection(
    name: &str,
    category: Category,
    version: Option<&str>,
    confidence: u8,
) -> Detection {
    Detection {
        name: name.to_string(),
        category,
        version: version.map(str::to_string),
        confidence,
        evidence: vec![format!("header x-made-with: {name}")],
    }
}

/// The report of a scan of `target` that found `technologies` on a page
/// answered with 200 and no redirects.
pub fn report_with(target: &str, technologies: Vec<Detection>) -> Report {
    let target = Target::parse(target).unwrap();
    Report {
        target: target.to_string(),
        url: Some(target.url.to_string()),
        final_url: Some(target.url.to_string()),
        status: Some(200),
        redirects: 0,
        address: Some("192.0.2.10:443".into()),
        technologies,
        hidden: 0,
        notes: Vec::new(),
        scripts: None,
        apis: None,
        probes: None,
        certificate: None,
        dns: None,
        error: None,
        challenged: false,
    }
}

/// A host followed from a site's code that answered with `technologies`.
pub fn api(url: &str, named_in: &str, technologies: Vec<Detection>) -> Api {
    Api {
        url: url.to_string(),
        named_in: named_in.to_string(),
        final_url: Some(url.to_string()),
        status: Some(200),
        redirects: 0,
        redirects_to: None,
        address: Some("192.0.2.20:443".to_string()),
        technologies,
        hidden: 0,
        probes: None,
        certificate: None,
        dns: None,
        error: None,
    }
}

/// The target for `path` on a local test server.
pub fn target(port: u16, path: &str) -> Target {
    Target::parse(&format!("http://127.0.0.1:{port}{path}")).unwrap()
}

/// An HTTP response, ready to be written to a connection that is then closed.
pub fn response(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    out
}

/// Reads one request, up to the end of its headers. `None` if the connection
/// ended first.
pub async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
    Some(String::from_utf8_lossy(&request).into_owned())
}

/// Serves HTTP on a local port until the test ends, answering each request
/// with what `respond` makes of it. Each character of the answer is sent as
/// one byte. A connection is held open after its answer until the client
/// closes it, so an answer that promises more than it sends leaves the client
/// waiting.
pub async fn serve(respond: impl Fn(&str) -> String + Send + Sync + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let respond = std::sync::Arc::new(respond);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let respond = respond.clone();
            tokio::spawn(async move {
                let Some(request) = read_request(&mut stream).await else {
                    return;
                };
                let answer: Vec<u8> = respond(&request).chars().map(|c| c as u8).collect();
                let _ = stream.write_all(&answer).await;
                let _ = stream.flush().await;
                let _ = stream.read(&mut [0u8; 1]).await;
            });
        }
    });
    port
}

/// A name server on a local port, and what it has been asked.
pub struct NameServer {
    pub address: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
}

impl NameServer {
    /// The questions that have arrived, each as the record's type and the
    /// name, such as `CNAME www.site.test`, sorted. One that was repeated
    /// for want of an answer is listed once.
    pub fn asked(&self) -> Vec<String> {
        let mut asked = self.asked.lock().unwrap().clone();
        asked.sort();
        asked.dedup();
        asked
    }
}

/// Answers DNS questions on a local port until the test ends, from
/// `records`: each a name, the type of a record there (`CNAME`, `NS` or
/// `PTR`) and the name that the record gives. A name that is not among them
/// does not exist. A question about a name with a record of the made-up
/// type `SILENT` gets no answer at all.
pub async fn name_server(records: &[(&str, &str, &str)]) -> NameServer {
    let records: Vec<(String, String, String)> = records
        .iter()
        .map(|(name, kind, value)| (name.to_lowercase(), kind.to_string(), value.to_string()))
        .collect();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let heard = asked.clone();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::from_vec(&buffer[..length]) else {
                continue;
            };
            let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
            answer.metadata.recursion_desired = query.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            let mut silent = false;
            for question in &query.queries {
                let name = question.name().to_ascii();
                let name = name.trim_end_matches('.').to_lowercase();
                let kind = question.query_type().to_string();
                heard.lock().unwrap().push(format!("{kind} {name}"));
                answer.add_query(question.clone());

                let known: Vec<_> = records.iter().filter(|record| record.0 == name).collect();
                silent |= known.iter().any(|record| record.1 == "SILENT");
                if known.is_empty() {
                    answer.metadata.response_code = ResponseCode::NXDomain;
                }
                for (_, _, value) in known.iter().filter(|record| record.1 == kind) {
                    let value = Name::from_ascii(value).unwrap();
                    let data = match kind.as_str() {
                        "CNAME" => RData::CNAME(CNAME(value)),
                        "NS" => RData::NS(NS(value)),
                        _ => RData::PTR(PTR(value)),
                    };
                    answer.add_answer(Record::from_rdata(question.name().clone(), 60, data));
                }
            }
            if !silent {
                let _ = socket.send_to(&answer.to_vec().unwrap(), from).await;
            }
        }
    });
    NameServer { address, asked }
}

/// A directory of a test's own, removed when the test ends.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zss-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// Writes a file into the directory and returns where it is.
    pub fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
