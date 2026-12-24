//! Keeping snapshots in files, so that a visit can be judged again later
//! without being made again: after the rules have changed, or to see how
//! they do on a set of sites that is known.
//!
//! A snapshot file is JSON and holds everything the server sent, including
//! the cookies it set.

use std::fmt;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use ::time::OffsetDateTime;
use ::time::format_description::well_known::Rfc3339;
use serde::{Deserialize, Serialize};

use crate::snapshot::{Outcome, Snapshot};
use crate::target::Target;

/// How the files are laid out. Raised when a change would make a newer file
/// mean something else to an older zss.
const FORMAT: u32 = 1;

/// Largest file read as a snapshot, in bytes, and so the largest that is
/// written. What a visit keeps stays well below this: a page of 2 MiB and
/// scripts of 16 MiB, which as JSON come to twice that at the very most.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// How often a name is tried for the file that a snapshot is first written
/// to, when someone else's file is in the way.
const MAX_TRIES: usize = 16;

/// Longest name given to a file, in bytes, without its extension. File
/// systems allow 255 with it.
const MAX_NAME: usize = 200;

/// A snapshot file, as written.
#[derive(Serialize)]
struct Written<'a> {
    format: u32,
    /// The version of zss that made the visit.
    zss: &'a str,
    /// When the visit was made, as RFC 3339.
    taken: String,
    /// The address that was asked for.
    url: &'a str,
    snapshot: &'a Snapshot,
}

/// A snapshot file, as read.
#[derive(Deserialize)]
struct Kept {
    url: String,
    snapshot: Snapshot,
}

/// The part of a snapshot file that says how to read the rest.
#[derive(Deserialize)]
struct Heading {
    format: u32,
}

/// A directory that snapshots are written to.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Makes `dir` if it is not there yet, for its owner alone: snapshots
    /// hold the cookies that sites set. A directory that is there already
    /// is left as it is.
    pub fn open(dir: &Path) -> io::Result<Store> {
        let mut made = fs::DirBuilder::new();
        made.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut made, 0o700);
        made.create(dir)?;
        Ok(Store {
            dir: dir.to_path_buf(),
        })
    }

    /// Writes what the visit to `target` showed to the target's file, in
    /// place of what an earlier visit left there. Returns the file.
    pub fn save(&self, target: &Target, snapshot: &Snapshot) -> io::Result<PathBuf> {
        let taken = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .ok()
            .and_then(|now| now.format(&Rfc3339).ok())
            .unwrap_or_default();
        let written = Written {
            format: FORMAT,
            zss: env!("CARGO_PKG_VERSION"),
            taken,
            url: target.url.as_str(),
            snapshot,
        };
        let mut json = serde_json::to_vec_pretty(&written).map_err(io::Error::other)?;
        json.push(b'\n');
        // A file that would not be read back is of no use to anyone.
        if json.len() as u64 > MAX_FILE {
            return Err(io::Error::other(format!(
                "the snapshot comes to {} MiB, and none of more than {} MiB is read back",
                json.len() / (1024 * 1024),
                MAX_FILE / (1024 * 1024)
            )));
        }

        let name = file_name(target);
        let path = self.dir.join(format!("{name}.json"));
        // Written under another name first, so that a run that is cut short
        // leaves the earlier file or none, and never half of one.
        let unfinished = self.unfinished(&name, &json)?;
        fs::rename(&unfinished, &path).inspect_err(|_| {
            let _ = fs::remove_file(&unfinished);
        })?;
        Ok(path)
    }

    /// Writes `json` to a new file next to where the snapshot `name` goes,
    /// and returns the file.
    ///
    /// The file is one that was not there, under a name that cannot be
    /// known ahead: a fixed name could be made a link by someone else who
    /// writes to the directory, to have the snapshot written over a file of
    /// the user's somewhere else, and two visits to the same target would
    /// write to it at once. It is for its owner alone, as the snapshot it
    /// becomes is.
    fn unfinished(&self, name: &str, json: &[u8]) -> io::Result<PathBuf> {
        static RUN: LazyLock<u64> = LazyLock::new(|| {
            std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish()
        });
        static WRITTEN: AtomicU64 = AtomicU64::new(0);

        let mut taken = None;
        for _ in 0..MAX_TRIES {
            let number = WRITTEN.fetch_add(1, Ordering::Relaxed);
            let unfinished = self
                .dir
                .join(format!("{name}.json.{:016x}-{number}.part", *RUN));
            let mut new = fs::OpenOptions::new();
            new.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut new, 0o600);
            match new.open(&unfinished) {
                Ok(mut file) => {
                    file.write_all(json).inspect_err(|_| {
                        let _ = fs::remove_file(&unfinished);
                    })?;
                    return Ok(unfinished);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => taken = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(taken.unwrap_or_else(|| io::Error::other("no file could be made")))
    }
}

/// The name of the file a target's snapshot goes to, without the extension:
/// the target as it is written, with `%XX` for every byte that is not a
/// letter, a digit, a dot, a hyphen or an underscore. Different targets get
/// different names, and no name leads out of the directory.
fn file_name(target: &Target) -> String {
    let written = target.to_string();
    let mut name = String::with_capacity(written.len());
    for (index, byte) in written.bytes().enumerate() {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_')
            // A leading dot would hide the file, or name the directory.
            || (byte == b'.' && index > 0);
        if plain {
            name.push(char::from(byte));
        } else {
            name.push_str(&format!("%{byte:02X}"));
        }
    }
    if name.len() <= MAX_NAME {
        return name;
    }
    // Too long for a file name: the start of it, and a number that stands
    // for the whole, after a mark that no shorter name has in it.
    let digest = written
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    let mut cut = MAX_NAME - 20;
    // Not in the middle of a `%XX`.
    while name.as_bytes()[cut - 1] == b'%' || name.as_bytes()[cut - 2] == b'%' {
        cut -= 1;
    }
    format!("{}~{digest:016x}", &name[..cut])
}

/// The snapshot files that `path` stands for: itself, or when it is a
/// directory, the `.json` files in it, in the order of their names.
pub fn files(path: &Path) -> io::Result<Vec<PathBuf>> {
    if !fs::metadata(path)?.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(path)? {
        let file = entry?.path();
        let is_json = file
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("json"));
        // Followed if it is a link, so that a set can be put together from
        // snapshots kept elsewhere.
        if is_json && fs::metadata(&file).is_ok_and(|metadata| metadata.is_file()) {
            files.push(file);
        }
    }
    files.sort();
    Ok(files)
}

/// Why a file was not read as a snapshot.
#[derive(Debug)]
pub enum Refused {
    /// It could not be read at all.
    Unread(io::Error),
    /// It was read, and is not a snapshot that can be judged.
    Unusable(String),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Unread(error) => write!(f, "{error}"),
            Refused::Unusable(reason) => f.write_str(reason),
        }
    }
}

impl From<String> for Refused {
    fn from(reason: String) -> Self {
        Refused::Unusable(reason)
    }
}

/// Reads the snapshot in `path`, with the target whose visit it records.
/// The file may have been written by anyone, so what cannot be a snapshot is
/// refused, with the reason.
pub fn load(path: &Path) -> Result<(Target, Snapshot), Refused> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE + 1).read_to_end(&mut bytes))
        .map_err(Refused::Unread)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(format!(
            "larger than {} MiB, which no snapshot is",
            MAX_FILE / (1024 * 1024)
        )
        .into());
    }
    // Editors on Windows start UTF-8 files with a byte order mark.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    Ok(read(bytes)?)
}

/// The snapshot that `bytes` hold, and its target.
fn read(bytes: &[u8]) -> Result<(Target, Snapshot), String> {
    let heading: Heading =
        serde_json::from_slice(bytes).map_err(|error| format!("not a snapshot: {error}"))?;
    if heading.format != FORMAT {
        return Err(format!(
            "written in format {}, and this zss reads format {FORMAT}",
            heading.format
        ));
    }
    let kept: Kept =
        serde_json::from_slice(bytes).map_err(|error| format!("not a snapshot: {error}"))?;

    let target = Target::parse(&kept.url)
        .map_err(|reason| format!("not a snapshot: its address cannot be scanned: {reason}"))?;
    let mut snapshot = kept.snapshot;
    tidy(&mut snapshot)?;
    tidy_probes(&mut snapshot)?;
    for followed in snapshot.apis.iter_mut().flat_map(|apis| &mut apis.followed) {
        if let Outcome::Answered(answer) = &mut followed.outcome {
            tidy(answer)?;
            tidy_probes(answer)?;
            // Following goes one step from the page, and no further.
            answer.apis = None;
        }
    }
    Ok((target, snapshot))
}

/// Puts what was read into the shape that zss writes, which the rest of the
/// program counts on. Fails if it cannot be.
fn tidy(snapshot: &mut Snapshot) -> Result<(), String> {
    if snapshot.hops.is_empty() {
        return Err("not a snapshot: it records no response".to_string());
    }
    // The rules look headers up by their names in lower case. A file put
    // together by hand may not have them so.
    for hop in &mut snapshot.hops {
        for (name, _) in &mut hop.headers {
            name.make_ascii_lowercase();
        }
    }
    Ok(())
}

/// The same for the answers to requests for pages that are not there. Such
/// an answer is one response and what came with it, and leads nowhere.
fn tidy_probes(snapshot: &mut Snapshot) -> Result<(), String> {
    for probe in snapshot.probes.iter_mut().flatten() {
        if let Outcome::Answered(answer) = &mut probe.outcome {
            tidy(answer)?;
            answer.apis = None;
            answer.probes = None;
            answer.dns = None;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{Apis, Dns, Followed, ScriptCount};
    use crate::testing::{Scratch, certificate, page, probe, script, snapshot};

    fn target(input: &str) -> Target {
        Target::parse(input).unwrap()
    }

    fn name(input: &str) -> String {
        file_name(&target(input))
    }

    /// A snapshot with something in every part of it.
    fn full() -> Snapshot {
        let mut visit = snapshot(
            &[
                ("server", "nginx/1.25.3"),
                ("set-cookie", "PHPSESSID=abc; path=/"),
            ],
            &page(
                r#"<script src="/app.js"></script>"#,
                "<p>caf\u{e9} \u{1b}[31m \u{0} \"quoted\" \\ </p>",
            ),
        );
        visit.hops.insert(
            0,
            crate::snapshot::Hop {
                url: "http://site.test/".into(),
                status: 301,
                headers: vec![("location".into(), "https://site.test/".into())],
                address: None,
            },
        );
        visit.incomplete = Some("only the first 2 MiB of the page were examined".into());
        visit.certificate = Some(certificate("C=US, O=Example CA"));
        visit.scripts = vec![script("https://site.test/app.js", "var a = '\u{2028}';")];
        visit.script_count = Some(ScriptCount {
            listed: 3,
            refused: 1,
        });
        visit.apis = Some(Apis {
            followed: vec![
                Followed {
                    url: "https://api.site.test/".into(),
                    named_in: "app.js".into(),
                    outcome: Outcome::Answered(Box::new(snapshot(
                        &[("x-powered-by", "Express")],
                        "Cannot GET /",
                    ))),
                },
                Followed {
                    url: "https://live.site.test/".into(),
                    named_in: "the page".into(),
                    outcome: Outcome::Failed("timed out after 10s".into()),
                },
            ],
            over_limit: 2,
            refused: 1,
            elsewhere: vec!["api.payments.test".into()],
        });
        let mut unanswered = probe(Some("/graphql"), 404, &[], "");
        unanswered.outcome = Outcome::Failed("timed out after 10s".into());
        visit.probes = Some(vec![
            probe(
                None,
                404,
                &[("server", "nginx")],
                "<hr><center>nginx</center>",
            ),
            probe(
                Some("/api"),
                404,
                &[("x-powered-by", "Express")],
                "<pre>Cannot GET /api/zss-missing-page</pre>",
            ),
            unanswered,
        ]);
        if let Some(apis) = &mut visit.apis
            && let Outcome::Answered(answer) = &mut apis.followed[0].outcome
        {
            answer.probes = Some(vec![probe(None, 404, &[], r#"{"detail":"Not Found"}"#)]);
            answer.dns = Some(Dns {
                aliases: vec!["backend.cloud.test".into()],
                ..Dns::default()
            });
        }
        visit.dns = Some(Dns {
            aliases: vec!["site.platform.test".into(), "edge.network.test".into()],
            name_servers: vec!["ns1.keeper.test".into(), "ns2.keeper.test".into()],
            reverse: vec!["7.8.9.34.bc.cloud.test".into()],
            failed: Some("no name server answered in time".into()),
        });
        visit
    }

    #[test]
    fn a_snapshot_comes_back_as_it_was_saved() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let visit = full();

        let path = store.save(&target("site.test/shop?x=1"), &visit).unwrap();
        let (read_target, read) = load(&path).unwrap();

        assert_eq!(read, visit);
        assert_eq!(read_target, target("site.test/shop?x=1"));
        assert_eq!(read_target.to_string(), "site.test/shop?x=1");
    }

    #[test]
    fn a_snapshot_file_says_what_it_is() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();

        let path = store.save(&target("site.test"), &full()).unwrap();

        assert_eq!(path, scratch.0.join("site.test.json"));
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.ends_with("}\n"));
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["format"], 1);
        assert_eq!(json["zss"], env!("CARGO_PKG_VERSION"));
        assert_eq!(json["url"], "https://site.test/");
        let taken = json["taken"].as_str().unwrap();
        assert!(
            taken.len() == 20 && taken.ends_with('Z') && taken.starts_with("20"),
            "{taken}"
        );
        assert_eq!(json["snapshot"]["hops"][1]["status"], 200);
        assert_eq!(
            json["snapshot"]["hops"][1]["headers"][0],
            serde_json::json!(["server", "nginx/1.25.3"])
        );
        assert_eq!(
            json["snapshot"]["scripts"][0]["url"],
            "https://site.test/app.js"
        );
        assert_eq!(json["snapshot"]["script_count"]["listed"], 3);
    }

    #[test]
    fn the_directory_is_made_when_it_is_not_there() {
        let scratch = Scratch::new();
        let dir = scratch.0.join("kept").join("today");

        let store = Store::open(&dir).unwrap();
        store.save(&target("site.test"), &full()).unwrap();

        assert!(dir.join("site.test.json").is_file());
    }

    #[test]
    fn a_later_visit_replaces_the_file_of_an_earlier_one() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();

        store.save(&target("site.test"), &full()).unwrap();
        let later = snapshot(&[("server", "caddy")], "<p>new</p>");
        let path = store.save(&target("site.test"), &later).unwrap();

        assert_eq!(load(&path).unwrap().1, later);
        // Nothing else is left behind.
        assert_eq!(files(&scratch.0).unwrap(), [path]);
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
    }

    #[test]
    fn a_snapshot_that_cannot_be_written_is_an_error() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        fs::remove_dir_all(&scratch.0).unwrap();

        assert!(store.save(&target("site.test"), &full()).is_err());

        // A directory cannot be made where a file is.
        let other = Scratch::new();
        let file = other.write("taken", "");
        assert!(Store::open(&file).is_err());
    }

    #[test]
    fn a_file_is_named_after_its_target() {
        assert_eq!(name("github.com"), "github.com");
        assert_eq!(name("https://GitHub.com/"), "github.com");
        assert_eq!(name("example.com:8443/app"), "example.com%3A8443%2Fapp");
        assert_eq!(name("http://intranet.corp"), "http%3A%2F%2Fintranet.corp");
        assert_eq!(name("localhost:3000"), "localhost%3A3000");
        assert_eq!(name("[::1]:8080"), "%5B%3A%3A1%5D%3A8080");
        assert_eq!(
            name("site.test/a_b-c.html?q=1&r=%20"),
            "site.test%2Fa_b-c.html%3Fq%3D1%26r%3D%2520"
        );
    }

    #[test]
    fn no_target_names_a_file_outside_the_directory() {
        for input in [
            "site.test/../../etc/passwd",
            "site.test/..%2F..%2Fx",
            "site.test/a\\..\\b",
            "site.test//",
            "site.test/~/.ssh",
            "site.test/caf\u{e9}",
        ] {
            let name = name(input);
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"%._-".contains(&b)),
                "{input}: {name}"
            );
            // Without a separator in it, a name is one file in the
            // directory, unless it is the directory or its parent.
            assert!(!name.starts_with('.'), "{input}: {name}");
        }
    }

    #[test]
    fn targets_that_differ_get_files_that_differ() {
        let inputs = [
            "site.test/a?b",
            "site.test/a_b",
            "site.test/a%3Fb",
            "site.test/a/b",
            "site.test/a%2Fb",
            "http://site.test/a?b",
            "site.test:8443/a?b",
        ];
        let names: std::collections::HashSet<String> = inputs.iter().map(|i| name(i)).collect();
        assert_eq!(names.len(), inputs.len(), "{names:?}");
    }

    #[test]
    fn a_long_target_gets_a_name_that_fits() {
        let long = format!("site.test/{}", "a/".repeat(400));
        let other = format!("site.test/{}b", "a/".repeat(400));

        let (first, second) = (name(&long), name(&other));

        assert!(
            first.len() <= MAX_NAME && second.len() <= MAX_NAME,
            "{}",
            first.len()
        );
        assert!(first.starts_with("site.test%2Fa%2Fa%2F"));
        // What tells them apart is past the cut.
        assert_ne!(first, second);
        // The cut does not leave half of an escape.
        let start = first.rsplit_once('~').unwrap().0;
        assert!(
            !start.ends_with('%') && !start[..start.len() - 1].ends_with('%'),
            "{start}"
        );
        assert_eq!(name(&long), first);
    }

    #[test]
    fn a_directory_stands_for_the_snapshots_in_it() {
        let scratch = Scratch::new();
        let b = scratch.write("b.json", "{}");
        let a = scratch.write("a.json", "{}");
        let upper = scratch.write("C.JSON", "{}");
        scratch.write("notes.txt", "not one");
        scratch.write("d.json.part", "unfinished");
        fs::create_dir(scratch.0.join("more.json")).unwrap();

        assert_eq!(files(&scratch.0).unwrap(), [upper, a.clone(), b]);
        // A file stands for itself, whatever it is called.
        assert_eq!(files(&a).unwrap(), [a]);
        let odd = scratch.write("notes.txt", "");
        assert_eq!(files(&odd).unwrap(), [odd]);
        assert!(files(&scratch.0.join("missing")).is_err());
    }

    /// Why `content` is not read as a snapshot.
    fn refused(content: &str) -> String {
        let scratch = Scratch::new();
        match load(&scratch.write("x.json", content)).unwrap_err() {
            Refused::Unusable(reason) => reason,
            Refused::Unread(error) => panic!("the file was not read: {error}"),
        }
    }

    fn saved_with(change: impl Fn(&mut serde_json::Value)) -> String {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let path = store.save(&target("site.test"), &full()).unwrap();
        let mut json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        change(&mut json);
        json.to_string()
    }

    #[test]
    fn what_is_not_a_snapshot_is_refused_with_the_reason() {
        assert!(refused("").starts_with("not a snapshot: EOF"));
        assert!(refused("<html>").starts_with("not a snapshot: expected value"));
        assert!(
            refused("[]").starts_with("not a snapshot: invalid length 0"),
            "{}",
            refused("[]")
        );
        assert!(refused("{}").starts_with("not a snapshot: missing field `format`"));
        assert!(
            refused(r#"{"format": 1}"#).starts_with("not a snapshot: missing field `url`"),
            "{}",
            refused(r#"{"format": 1}"#)
        );

        let no_hops = saved_with(|json| json["snapshot"]["hops"] = serde_json::json!([]));
        assert_eq!(refused(&no_hops), "not a snapshot: it records no response");

        let no_body = saved_with(|json| {
            json["snapshot"].as_object_mut().unwrap().remove("body");
        });
        assert!(refused(&no_body).starts_with("not a snapshot: missing field `body`"));

        let bad_status = saved_with(|json| json["snapshot"]["hops"][0]["status"] = 70000.into());
        assert!(refused(&bad_status).starts_with("not a snapshot: invalid value"));

        for url in [
            "ftp://site.test/",
            "not a url",
            "https://user:pw@site.test/",
        ] {
            let bad_url = saved_with(|json| json["url"] = url.into());
            assert!(
                refused(&bad_url).starts_with("not a snapshot: its address cannot be scanned: "),
                "{url}: {}",
                refused(&bad_url)
            );
        }
    }

    #[test]
    fn a_snapshot_in_a_format_from_the_future_is_refused_as_that() {
        let newer = saved_with(|json| {
            json["format"] = 2.into();
            json["snapshot"] = "laid out differently".into();
        });
        assert_eq!(
            refused(&newer),
            "written in format 2, and this zss reads format 1"
        );
    }

    #[test]
    fn a_file_that_is_missing_or_too_large_is_refused() {
        let scratch = Scratch::new();
        // A file that cannot be read is told apart from one that was read
        // and is no snapshot.
        let missing = load(&scratch.0.join("missing.json")).unwrap_err();
        assert!(matches!(missing, Refused::Unread(_)), "{missing:?}");
        let missing = missing.to_string();
        assert!(
            missing.contains("No such file") || missing.contains("cannot find"),
            "{missing}"
        );

        let path = scratch.0.join("huge.json");
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_FILE + 1).unwrap();
        let huge = load(&path).unwrap_err();
        assert!(matches!(huge, Refused::Unusable(_)), "{huge:?}");
        assert_eq!(huge.to_string(), "larger than 64 MiB, which no snapshot is");
    }

    #[test]
    fn a_snapshot_keeps_that_no_certificate_was_verified() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let mut visit = full();

        // Nothing is written of it where there is nothing to say, so that
        // the files stay as they were.
        let path = store.save(&target("site.test"), &visit).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("unverified"));
        assert!(!load(&path).unwrap().1.unverified);

        visit.unverified = true;
        let path = store.save(&target("site.test"), &visit).unwrap();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("\"unverified\": true")
        );
        assert_eq!(load(&path).unwrap().1, visit);
    }

    #[test]
    fn a_snapshot_keeps_that_a_clearance_was_passed_on() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let mut visit = full();
        let path = store.save(&target("site.test"), &visit).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("cleared"));
        assert!(!load(&path).unwrap().1.cleared);

        visit.cleared = true;
        let path = store.save(&target("site.test"), &visit).unwrap();
        let written = fs::read_to_string(&path).unwrap();
        assert!(written.contains("\"cleared\": true"), "{written}");
        assert_eq!(load(&path).unwrap().1, visit);
    }

    #[test]
    fn a_snapshot_keeps_that_its_page_was_read_from_a_browser() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let mut visit = full();
        let path = store.save(&target("site.test"), &visit).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("\"seen\""));
        assert!(!load(&path).unwrap().1.seen);

        visit.seen = true;
        let path = store.save(&target("site.test"), &visit).unwrap();
        let written = fs::read_to_string(&path).unwrap();
        assert!(written.contains("\"seen\": true"), "{written}");
        assert_eq!(load(&path).unwrap().1, visit);
    }

    #[test]
    fn a_snapshot_that_an_editor_marked_as_utf_8_is_read() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let path = store.save(&target("site.test"), &full()).unwrap();
        let saved = fs::read(&path).unwrap();
        fs::write(&path, [b"\xef\xbb\xbf", saved.as_slice()].concat()).unwrap();

        let (read_target, read) = load(&path).unwrap();
        assert_eq!(read_target, target("site.test"));
        assert_eq!(read, full());
    }

    #[test]
    fn a_snapshot_that_would_not_be_read_back_is_not_written() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        // Scripts within what is read of them, of a character that takes
        // six bytes in JSON for its one.
        let mut visit = full();
        visit.scripts = (0..12)
            .map(|at| {
                script(
                    &format!("https://site.test/{at}.js"),
                    &"\u{1}".repeat(1 << 20),
                )
            })
            .collect();

        let error = store.save(&target("site.test"), &visit).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the snapshot comes to 72 MiB, and none of more than 64 MiB is read back"
        );
        // Nothing is left of it, and an earlier snapshot would have stayed.
        assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 0);

        visit.scripts.truncate(10);
        let path = store.save(&target("site.test"), &visit).unwrap();
        assert_eq!(load(&path).unwrap().1, visit);
    }

    #[test]
    fn a_snapshot_is_written_to_a_file_of_its_own_before_it_takes_its_place() {
        let scratch = Scratch::new();
        let store = Store::open(&scratch.0).unwrap();
        let site = target("site.test");

        // Many visits to one target at once, as when it is listed twice:
        // each writes its own file, and the last to finish is the one kept.
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..20 {
                        store.save(&site, &full()).unwrap();
                    }
                });
            }
        });
        let left: Vec<String> = fs::read_dir(&scratch.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["site.test.json"]);
        assert_eq!(load(&scratch.0.join("site.test.json")).unwrap().1, full());
    }

    #[cfg(unix)]
    #[test]
    fn a_snapshot_is_not_written_through_a_link_that_someone_left() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let scratch = Scratch::new();
        let kept = scratch.0.join("kept");
        fs::create_dir(&kept).unwrap();
        let victim = scratch.write("victim", "the user's own file");
        // Links where a snapshot is known to be written, by anyone who may
        // write to the directory: the name that was used for the unfinished
        // file before, and the snapshot's own.
        symlink(&victim, kept.join("site.test.json.part")).unwrap();
        symlink(&victim, kept.join("site.test.json")).unwrap();

        let store = Store::open(&kept).unwrap();
        let path = store.save(&target("site.test"), &full()).unwrap();

        assert_eq!(fs::read_to_string(&victim).unwrap(), "the user's own file");
        // The link that was in the snapshot's place is replaced by the
        // snapshot, which is a file for its owner alone.
        let written = fs::symlink_metadata(&path).unwrap();
        assert!(written.is_file());
        assert_eq!(written.permissions().mode() & 0o777, 0o600);
        assert_eq!(load(&path).unwrap().1, full());
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_is_made_for_snapshots_is_for_its_owner_alone() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let made = scratch.0.join("a").join("b");
        Store::open(&made).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&made), 0o700);

        // One that is there already is the user's to decide about.
        let shared = scratch.0.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        Store::open(&shared).unwrap();
        assert_eq!(mode(&shared), 0o755);
    }

    #[test]
    fn a_snapshot_written_by_hand_is_read_like_one_that_was_saved() {
        let by_hand = r#"{
            "format": 1,
            "url": "https://site.test/",
            "note": "fields zss does not know are left alone",
            "snapshot": {
                "hops": [{
                    "url": "https://site.test/",
                    "status": 200,
                    "headers": [["Server", "nginx"], ["X-Powered-By", "Express"]],
                    "address": null
                }],
                "body": "<html></html>",
                "incomplete": null,
                "certificate": null,
                "scripts": [],
                "script_count": null
            }
        }"#;
        let scratch = Scratch::new();

        let (read_target, read) = load(&scratch.write("hand.json", by_hand)).unwrap();

        assert_eq!(read_target.to_string(), "site.test");
        assert_eq!(
            read.page().headers,
            [
                ("server".to_string(), "nginx".to_string()),
                ("x-powered-by".to_string(), "Express".to_string())
            ]
        );
        // Like a snapshot saved before hosts could be followed, it says
        // nothing of them, and like one saved before the DNS was asked,
        // nothing of that.
        assert_eq!(read.apis, None);
        assert_eq!(read.dns, None);
    }

    #[test]
    fn what_a_followed_host_sent_is_held_to_the_same_shape() {
        // Without a response, there is nothing to judge.
        let reason = refused(&saved_with(|json| {
            json["snapshot"]["apis"]["followed"][0]["outcome"]["answered"]["hops"] =
                serde_json::json!([]);
        }));
        assert_eq!(reason, "not a snapshot: it records no response");

        let scratch = Scratch::new();
        let content = saved_with(|json| {
            let answer = &mut json["snapshot"]["apis"]["followed"][0]["outcome"]["answered"];
            answer["hops"][0]["headers"] = serde_json::json!([["X-Powered-By", "Express"]]);
            // A file cannot make following go further than a scan does.
            answer["apis"] = serde_json::json!({
                "followed": [{
                    "url": "https://deeper.site.test/",
                    "named_in": "the page",
                    "outcome": {"failed": "never asked"}
                }],
                "over_limit": 0,
                "refused": 0,
                "elsewhere": []
            });
        });
        let (_, read) = load(&scratch.write("x.json", &content)).unwrap();

        let apis = read.apis.unwrap();
        let Outcome::Answered(answer) = &apis.followed[0].outcome else {
            panic!("the answer was lost");
        };
        assert_eq!(
            answer.page().headers,
            [("x-powered-by".to_string(), "Express".to_string())]
        );
        assert_eq!(answer.apis, None);
    }

    #[test]
    fn the_answer_to_a_request_for_a_missing_page_is_held_to_it_too() {
        // One asked of the site, and one asked of a host it led to.
        for place in [
            "/snapshot/probes/1/outcome/answered",
            "/snapshot/apis/followed/0/outcome/answered/probes/0/outcome/answered",
        ] {
            // Without a response, there is nothing to judge.
            let reason = refused(&saved_with(|json| {
                json.pointer_mut(place).unwrap()["hops"] = serde_json::json!([]);
            }));
            assert_eq!(reason, "not a snapshot: it records no response", "{place}");

            let scratch = Scratch::new();
            let content = saved_with(|json| {
                let answer = json.pointer_mut(place).unwrap();
                answer["hops"][0]["headers"] = serde_json::json!([["X-Powered-By", "Express"]]);
                // An answer leads nowhere, whatever a file says.
                answer["probes"] = serde_json::json!([{
                    "url": "https://site.test/deeper",
                    "under": null,
                    "named_in": null,
                    "outcome": {"failed": "never asked"}
                }]);
                answer["apis"] = serde_json::json!({
                    "followed": [], "over_limit": 9, "refused": 0, "elsewhere": []
                });
            });
            let (_, read) = load(&scratch.write("x.json", &content)).unwrap();

            let read = serde_json::json!({ "snapshot": read });
            let answer = read.pointer(place).unwrap();
            assert_eq!(
                answer["hops"][0]["headers"],
                serde_json::json!([["x-powered-by", "Express"]]),
                "{place}"
            );
            assert_eq!(answer["probes"], serde_json::Value::Null, "{place}");
            assert_eq!(answer["apis"], serde_json::Value::Null, "{place}");
        }
    }
}
