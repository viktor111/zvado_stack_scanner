//! What the DNS says of a host: the names it is an alias for, the name
//! servers of its domain, and the names of the address it is at.
//!
//! A site that sends no telling header still has to be found, and how it is
//! found often says where it is kept: a name that is an alias for
//! `cname.vercel-dns.com`, an address whose own name ends in
//! `compute.amazonaws.com`. The questions go to the name servers this
//! machine is set up to use, as the lookup of the host's address did. Nothing
//! is asked of the site.

use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

#[cfg(test)]
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::{Resolver, ResolverBuilder, TokioResolver};
use tokio::time::{Instant, timeout_at};

use crate::guard;
use crate::snapshot::Dns;

/// Longest chain of aliases that is followed. Name servers give up on longer
/// ones themselves.
const MAX_ALIASES: usize = 8;

/// Most name servers, and most names of an address, that are kept.
const MAX_NAMES: usize = 16;

/// How long a name server has to answer a question, and how often it is
/// asked.
const QUESTION_TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: usize = 2;

/// Time allowed for what is asked about a host's name: once for the names
/// it is an alias for, and once for its domain's name servers.
const NAME_BUDGET: Duration = Duration::from_secs(4);

/// Time allowed for asking what an address is called. Less than for a name,
/// since the servers that should know are often not there at all, and that
/// is then all there is to learn.
const ADDRESS_BUDGET: Duration = Duration::from_secs(2);

/// How many hosts in a row may go without any answer before the name
/// servers are left alone for the rest of the run: where they cannot be
/// reached, every further host would wait as long for nothing.
const GIVE_UP_AFTER: u32 = 3;

/// How long a question about a name has to have gone unanswered for that to
/// count against the name servers. A visit that was nearly out of time when
/// the DNS was asked says nothing of whether they can be reached.
const HEARD_OUT: Duration = Duration::from_secs(1);

/// Asks the DNS about hosts.
pub struct Lookups {
    /// What to ask through, or why nothing can be asked.
    resolver: Result<TokioResolver, String>,
    /// How many hosts in a row no name server has said anything about.
    silent: AtomicU32,
    /// Time allowed for a question about a name, and for one about an
    /// address.
    name_budget: Duration,
    address_budget: Duration,
}

impl Lookups {
    /// Asks the name servers that this machine is set up to use.
    pub fn system() -> Self {
        let resolver = Resolver::builder_tokio()
            .and_then(build)
            .map_err(|error| format!("the system's DNS settings could not be used: {error}"));
        Lookups {
            resolver,
            silent: AtomicU32::new(0),
            name_budget: NAME_BUDGET,
            address_budget: ADDRESS_BUDGET,
        }
    }

    /// Asks the name server at `server`, over UDP, and waits `budget` for
    /// each answer.
    #[cfg(test)]
    pub fn at(server: SocketAddr, budget: Duration) -> Self {
        let mut connection = ConnectionConfig::udp();
        connection.port = server.port();
        let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
            server.ip(),
            true,
            vec![connection],
        )]);
        let builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
        Lookups {
            resolver: build(builder).map_err(|error| error.to_string()),
            silent: AtomicU32::new(0),
            name_budget: budget,
            address_budget: budget,
        }
    }

    /// What the DNS says of `host` and of `address`, the address a page
    /// came from, as far as it is learnt by `deadline`. `None` when there
    /// is nothing to ask: the DNS knows no names without a dot, and a host
    /// that was given as an address has no name to ask about. An address
    /// is asked what it is called only for a host with a name, and only
    /// when it is a public one.
    ///
    /// With `name_servers`, those of the domain that `host` is in are asked
    /// for as well: of the name that was registered, which for
    /// `www.site.co.uk` is `site.co.uk`.
    pub async fn records(
        &self,
        host: Option<&str>,
        address: Option<IpAddr>,
        name_servers: bool,
        deadline: Instant,
    ) -> Option<Dns> {
        let known = |name: &&str| name.contains('.') && name.parse::<IpAddr>().is_err();
        let host = host.map(|host| host.trim_end_matches('.')).filter(known)?;
        let domain = name_servers.then(|| psl::domain_str(host).unwrap_or(host));
        // An IPv4 address is asked about as one, however it is carried.
        let address = address
            .map(|address| address.to_canonical())
            .filter(|address| guard::is_public(*address));

        let failed = |reason: &str| {
            Some(Dns {
                failed: Some(reason.to_string()),
                ..Dns::default()
            })
        };
        let resolver = match &self.resolver {
            Ok(resolver) => resolver,
            Err(reason) => return failed(reason),
        };
        if self.silent.load(Ordering::Relaxed) >= GIVE_UP_AFTER {
            return failed("no name server answered about earlier hosts, so none was asked");
        }
        let now = Instant::now();
        if deadline <= now {
            return failed("the time for the visit was up before the DNS could be asked");
        }

        // Each question has its own time, so that one that is slow to be
        // answered costs no more than its own answer, and none has longer
        // than the visit. What the others learnt by then is kept.
        let until = |budget: Duration| deadline.min(now + budget);
        let name_until = until(self.name_budget);
        let (aliases, name_servers, reverse) = tokio::join!(
            aliases(resolver, host, name_until),
            async {
                match domain {
                    Some(domain) => {
                        let found =
                            ask(resolver, absolute(domain), RecordType::NS, name_until).await;
                        names(found, |data| match data {
                            RData::NS(server) => Some(&server.0),
                            _ => None,
                        })
                    }
                    None => Answer::default(),
                }
            },
            async {
                match address {
                    Some(address) => {
                        let name = absolute(&Name::from(address).to_ascii());
                        let until = until(self.address_budget);
                        let found = ask(resolver, name, RecordType::PTR, until).await;
                        names(found, |data| match data {
                            RData::PTR(name) => Some(&name.0),
                            _ => None,
                        })
                    }
                    None => Answer::default(),
                }
            },
        );

        // One answer shows that the name servers can be reached, whatever
        // became of the other questions. Silence about the name counts
        // against them where they had the time to answer. Silence about an
        // address does not: it is the usual way for one to have no name,
        // since many are in a part of the DNS that nobody serves.
        let heard_out = name_until.duration_since(now) >= self.name_budget.min(HEARD_OUT);
        let silence = aliases.unanswered.is_some() || name_servers.unanswered.is_some();
        if [&aliases, &name_servers, &reverse]
            .iter()
            .any(|answer| answer.answered)
        {
            self.silent.store(0, Ordering::Relaxed);
        } else if silence && heard_out {
            self.silent.fetch_add(1, Ordering::Relaxed);
        }
        Some(Dns {
            aliases: aliases.names,
            name_servers: name_servers.names,
            reverse: reverse.names,
            failed: aliases.unanswered.or(name_servers.unanswered),
        })
    }
}

/// A resolver that asks each question for a short time and not for ever.
fn build(mut builder: ResolverBuilder<TokioRuntimeProvider>) -> Result<TokioResolver, NetError> {
    let options = builder.options_mut();
    options.timeout = QUESTION_TIMEOUT;
    options.attempts = ATTEMPTS;
    builder.build()
}

/// Puts one question, and waits for the answer until `until` at most.
async fn ask(
    resolver: &TokioResolver,
    name: String,
    record_type: RecordType,
    until: Instant,
) -> Result<Lookup, NetError> {
    match timeout_at(until, resolver.lookup(name, record_type)).await {
        Ok(answer) => answer,
        Err(_) => Err(NetError::Timeout),
    }
}

/// What came of a question.
#[derive(Default)]
struct Answer {
    names: Vec<String>,
    /// A name server said something, if only that there is nothing.
    answered: bool,
    /// Why there is no answer, when no name server gave one.
    unanswered: Option<String>,
}

impl Answer {
    /// The answer that `error` stands for. That there is no such record is
    /// an answer, and so is a refusal: the site may have nothing there, and
    /// many addresses have no name. Only silence is worth telling.
    fn of(error: &NetError) -> Answer {
        let silence = matches!(
            error,
            NetError::Timeout | NetError::NoConnections | NetError::Io(_)
        );
        Answer {
            names: Vec::new(),
            answered: !silence,
            unanswered: silence.then(|| match error {
                NetError::Timeout => "no name server answered in time".to_string(),
                other => format!("no name server could be asked: {other}"),
            }),
        }
    }
}

/// `name` as the DNS is asked for it: written out in full, so that no search
/// domain of this machine is tried after it.
fn absolute(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// A name as it is kept: in lower case, without the dot of the root.
fn kept(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_lowercase()
}

/// The names in the records of `lookup` that `pick` takes one from, sorted.
fn names(lookup: Result<Lookup, NetError>, pick: impl Fn(&RData) -> Option<&Name>) -> Answer {
    match lookup {
        Ok(lookup) => {
            let mut names: Vec<String> = lookup
                .answers()
                .iter()
                .filter_map(|record| pick(&record.data))
                .map(kept)
                .collect();
            names.sort();
            names.dedup();
            names.truncate(MAX_NAMES);
            Answer {
                names,
                answered: true,
                unanswered: None,
            }
        }
        Err(error) => Answer::of(&error),
    }
}

/// The names `host` is an alias for: what its CNAME record names, what that
/// name's CNAME record names, and so on, as far as is learnt by `until`.
async fn aliases(resolver: &TokioResolver, host: &str, until: Instant) -> Answer {
    let mut answer = Answer::default();
    let host = host.to_lowercase();
    let mut current = host.clone();
    while answer.names.len() < MAX_ALIASES {
        let lookup = match ask(resolver, absolute(&current), RecordType::CNAME, until).await {
            Ok(lookup) => lookup,
            Err(error) => {
                let end = Answer::of(&error);
                answer.answered |= end.answered;
                answer.unanswered = end.unanswered;
                break;
            }
        };
        answer.answered = true;
        let next = lookup
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::CNAME(alias) if kept(&record.name) == current => Some(kept(&alias.0)),
                _ => None,
            });
        match next {
            // A chain that comes back to where it has been ends there.
            Some(next) if next != host && !answer.names.contains(&next) => {
                answer.names.push(next.clone());
                current = next;
            }
            _ => break,
        }
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{NameServer, name_server};

    /// Lookups that give `server` a little while to answer.
    fn lookups(server: &NameServer) -> Lookups {
        Lookups::at(server.address, Duration::from_secs(3))
    }

    /// Lookups that do not wait long for an answer that is not coming.
    fn impatient(server: &NameServer) -> Lookups {
        Lookups::at(server.address, Duration::from_millis(150))
    }

    fn address(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    /// A time by which every answer has long come.
    fn later() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    #[tokio::test]
    async fn a_host_is_followed_through_the_names_it_is_an_alias_for() {
        let server = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("site.platform.test", "CNAME", "Edge-7.Network.Test."),
            ("edge-7.network.test", "NS", "unasked.test."),
        ])
        .await;

        let dns = lookups(&server)
            .records(Some("WWW.Site.test."), None, false, later())
            .await
            .unwrap();

        // In the order the DNS leads through them, and in lower case.
        assert_eq!(dns.aliases, ["site.platform.test", "edge-7.network.test"]);
        assert_eq!(dns.failed, None);
        assert!(dns.name_servers.is_empty() && dns.reverse.is_empty());
        assert_eq!(
            server.asked(),
            [
                "CNAME edge-7.network.test",
                "CNAME site.platform.test",
                "CNAME www.site.test"
            ]
        );
    }

    #[tokio::test]
    async fn a_host_that_is_no_alias_has_none() {
        let server = name_server(&[("site.test", "NS", "ns1.dns.test.")]).await;
        let dns = lookups(&server)
            .records(Some("site.test"), None, false, later())
            .await
            .unwrap();
        assert_eq!(dns, Dns::default());

        // Nor has a host that the DNS does not know.
        let dns = lookups(&server)
            .records(Some("gone.site.test"), None, true, later())
            .await
            .unwrap();
        assert_eq!(dns.aliases, Vec::<String>::new());
        assert_eq!(dns.failed, None);
    }

    #[tokio::test]
    async fn aliases_that_lead_in_a_circle_are_followed_once_round() {
        let server = name_server(&[
            ("a.site.test", "CNAME", "b.site.test."),
            ("b.site.test", "CNAME", "c.site.test."),
            ("c.site.test", "CNAME", "a.site.test."),
        ])
        .await;
        let dns = lookups(&server)
            .records(Some("a.site.test"), None, false, later())
            .await
            .unwrap();
        assert_eq!(dns.aliases, ["b.site.test", "c.site.test"]);
    }

    #[tokio::test]
    async fn a_long_chain_of_aliases_is_followed_only_so_far() {
        let chain: Vec<(String, String)> = (0..MAX_ALIASES + 4)
            .map(|step| {
                (
                    format!("n{step}.site.test"),
                    format!("n{}.site.test.", step + 1),
                )
            })
            .collect();
        let records: Vec<(&str, &str, &str)> = chain
            .iter()
            .map(|(from, to)| (from.as_str(), "CNAME", to.as_str()))
            .collect();
        let server = name_server(&records).await;

        let dns = lookups(&server)
            .records(Some("n0.site.test"), None, false, later())
            .await
            .unwrap();
        assert_eq!(dns.aliases.len(), MAX_ALIASES);
        assert_eq!(
            dns.aliases.last().unwrap(),
            &format!("n{MAX_ALIASES}.site.test")
        );
        assert_eq!(server.asked().len(), MAX_ALIASES);
    }

    #[tokio::test]
    async fn the_name_servers_are_those_of_the_domain_that_was_registered() {
        let server = name_server(&[
            ("site.co.uk", "NS", "ns2.keeper.test."),
            ("site.co.uk", "NS", "NS1.Keeper.test."),
            ("www.shop.site.co.uk", "CNAME", "shops.platform.test."),
        ])
        .await;

        let dns = lookups(&server)
            .records(Some("www.shop.site.co.uk"), None, true, later())
            .await
            .unwrap();
        assert_eq!(dns.name_servers, ["ns1.keeper.test", "ns2.keeper.test"]);
        assert_eq!(dns.aliases, ["shops.platform.test"]);
        assert!(server.asked().contains(&"NS site.co.uk".to_string()));
        assert!(
            !server
                .asked()
                .iter()
                .any(|asked| asked.starts_with("NS www"))
        );
    }

    #[tokio::test]
    async fn name_servers_are_asked_for_only_when_wanted() {
        let server = name_server(&[("site.test", "NS", "ns1.keeper.test.")]).await;
        let dns = lookups(&server)
            .records(Some("api.site.test"), None, false, later())
            .await
            .unwrap();
        assert!(dns.name_servers.is_empty());
        assert_eq!(server.asked(), ["CNAME api.site.test"]);
    }

    #[tokio::test]
    async fn an_address_is_asked_what_it_is_called() {
        let server = name_server(&[
            ("7.8.9.34.in-addr.arpa", "PTR", "7.8.9.34.bc.cloud.test."),
            (
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.3.0.6.2.ip6.arpa",
                "PTR",
                "Six.Edge.test.",
            ),
        ])
        .await;
        let lookups = lookups(&server);

        let called = async |at: &str| {
            let dns = lookups.records(Some("www.site.test"), address(at), false, later());
            dns.await.unwrap().reverse
        };
        assert_eq!(called("34.9.8.7").await, ["7.8.9.34.bc.cloud.test"]);
        assert_eq!(called("2603:fe80::1").await, ["six.edge.test"]);
        // An IPv4 address is asked about as one, however it is carried.
        assert_eq!(called("::ffff:34.9.8.7").await, ["7.8.9.34.bc.cloud.test"]);
        // An address may well have no name.
        assert_eq!(called("34.9.8.8").await, Vec::<String>::new());
        assert!(
            !server
                .asked()
                .iter()
                .any(|asked| asked.contains("ip6.arpa") && asked.contains("f.f.f.f")),
            "{:?}",
            server.asked()
        );
    }

    #[tokio::test]
    async fn nothing_is_asked_where_the_dns_has_nothing_to_say() {
        let server = name_server(&[]).await;
        let lookups = lookups(&server);

        // A name of this network, and an address in place of a name: a
        // target that was given as an address has nothing asked about it,
        // wherever the address is.
        for (host, at) in [
            (Some("localhost"), "127.0.0.1"),
            (Some("intranet"), "10.1.2.3"),
            (Some("192.168.1.20"), "192.168.1.20"),
            (Some("[::1]"), "::1"),
            (Some("34.9.8.7"), "34.9.8.7"),
            (None, "169.254.10.10"),
            (None, "34.9.8.7"),
            (None, "2603:fe80::1"),
        ] {
            let dns = lookups.records(host, address(at), true, later()).await;
            assert_eq!(dns, None, "{host:?} at {at}");
        }
        assert_eq!(lookups.records(None, None, true, later()).await, None);
        assert_eq!(server.asked(), Vec::<String>::new());

        // A host with a name is asked about, though its address is private.
        let dns = lookups
            .records(Some("build.corp.test"), address("10.1.2.3"), true, later())
            .await;
        assert_eq!(dns, Some(Dns::default()));
        assert_eq!(server.asked(), ["CNAME build.corp.test", "NS corp.test"]);
    }

    #[tokio::test]
    async fn a_question_left_unanswered_costs_only_its_own_answer() {
        let server = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("site.test", "NS", "ns1.keeper.test."),
            ("7.8.9.34.in-addr.arpa", "SILENT", ""),
        ])
        .await;

        let dns = impatient(&server)
            .records(Some("www.site.test"), address("34.9.8.7"), true, later())
            .await
            .unwrap();

        assert_eq!(dns.aliases, ["site.platform.test"]);
        assert_eq!(dns.name_servers, ["ns1.keeper.test"]);
        // Silence about an address is how most of them have no name.
        assert!(dns.reverse.is_empty());
        assert_eq!(dns.failed, None);
    }

    #[tokio::test]
    async fn silence_about_a_name_is_told() {
        let server = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("site.platform.test", "SILENT", ""),
            ("site.test", "NS", "ns1.keeper.test."),
        ])
        .await;

        let dns = impatient(&server)
            .records(Some("www.site.test"), None, true, later())
            .await
            .unwrap();

        // What was learnt before the silence is kept.
        assert_eq!(dns.aliases, ["site.platform.test"]);
        assert_eq!(dns.name_servers, ["ns1.keeper.test"]);
        assert_eq!(
            dns.failed.as_deref(),
            Some("no name server answered in time")
        );
    }

    #[tokio::test]
    async fn name_servers_that_stay_silent_are_left_alone_after_a_few_hosts() {
        let server = name_server(&[
            ("one.test", "SILENT", ""),
            ("two.test", "SILENT", ""),
            ("three.test", "SILENT", ""),
        ])
        .await;
        let lookups = impatient(&server);

        for host in ["one.test", "two.test", "three.test"] {
            let dns = lookups
                .records(Some(host), None, false, later())
                .await
                .unwrap();
            assert_eq!(
                dns.failed.as_deref(),
                Some("no name server answered in time")
            );
        }
        let asked = server.asked();
        assert_eq!(asked.len(), 3);

        let dns = lookups
            .records(Some("four.test"), None, true, later())
            .await
            .unwrap();
        assert_eq!(
            dns.failed.as_deref(),
            Some("no name server answered about earlier hosts, so none was asked")
        );
        assert_eq!(server.asked(), asked);
    }

    #[tokio::test]
    async fn what_was_learnt_when_the_visits_time_is_up_is_kept() {
        let server = name_server(&[
            ("www.site.test", "CNAME", "site.platform.test."),
            ("site.test", "SILENT", ""),
            ("7.8.9.34.in-addr.arpa", "PTR", "7.8.9.34.bc.cloud.test."),
        ])
        .await;
        // Patient lookups, in a visit that has not long to go: the time
        // that the one silent question would take is not there.
        let started = Instant::now();
        let deadline = started + Duration::from_millis(400);
        let dns = lookups(&server)
            .records(Some("www.site.test"), address("34.9.8.7"), true, deadline)
            .await
            .unwrap();

        assert_eq!(dns.aliases, ["site.platform.test"]);
        assert_eq!(dns.reverse, ["7.8.9.34.bc.cloud.test"]);
        assert!(dns.name_servers.is_empty());
        assert_eq!(
            dns.failed.as_deref(),
            Some("no name server answered in time")
        );
        let taken = started.elapsed();
        assert!(taken >= Duration::from_millis(350), "{taken:?}");
        assert!(taken < Duration::from_secs(2), "{taken:?}");
    }

    #[tokio::test]
    async fn a_visit_whose_time_is_up_asks_nothing() {
        let server = name_server(&[("www.site.test", "CNAME", "site.platform.test.")]).await;
        let dns = lookups(&server)
            .records(Some("www.site.test"), None, true, Instant::now())
            .await
            .unwrap();
        assert_eq!(
            dns.failed.as_deref(),
            Some("the time for the visit was up before the DNS could be asked")
        );
        assert_eq!(server.asked(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn silence_counts_against_the_name_servers_only_where_they_had_time() {
        let server = name_server(&[
            ("one.test", "SILENT", ""),
            ("two.test", "SILENT", ""),
            ("three.test", "SILENT", ""),
            ("four.test", "SILENT", ""),
            ("five.test", "SILENT", ""),
        ])
        .await;
        let lookups = impatient(&server);

        // Visits that were all but over when the DNS was asked: that
        // nothing came in so short a time does not show the name servers
        // to be out of reach, and the next host is asked about all the same.
        for host in ["one.test", "two.test", "three.test", "four.test"] {
            let deadline = Instant::now() + Duration::from_millis(40);
            let dns = lookups.records(Some(host), None, false, deadline).await;
            assert_eq!(
                dns.unwrap().failed.as_deref(),
                Some("no name server answered in time")
            );
        }
        assert_eq!(server.asked().len(), 4);
        assert_eq!(lookups.silent.load(Ordering::Relaxed), 0);

        // Given a second, three silences are enough, also in visits that
        // end before the questions would have been given up on.
        let lookups = Lookups::at(server.address, Duration::from_secs(5));
        let deadline = Instant::now() + HEARD_OUT + Duration::from_millis(200);
        let silent = |host: &'static str| lookups.records(Some(host), None, false, deadline);
        let started = Instant::now();
        tokio::join!(silent("one.test"), silent("two.test"), silent("three.test"));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(lookups.silent.load(Ordering::Relaxed), 3);

        let dns = lookups
            .records(Some("five.test"), None, false, later())
            .await;
        assert_eq!(
            dns.unwrap().failed.as_deref(),
            Some("no name server answered about earlier hosts, so none was asked")
        );
        assert!(!server.asked().contains(&"CNAME five.test".to_string()));
    }

    #[tokio::test]
    async fn silence_about_an_address_does_not_count_against_the_name_servers() {
        let server = name_server(&[
            ("7.8.9.34.in-addr.arpa", "SILENT", ""),
            ("www.site.test", "SILENT", ""),
        ])
        .await;
        let lookups = impatient(&server);

        // The name is answered for, if only with there being no such name.
        for _ in 0..4 {
            let dns = lookups.records(Some("gone.test"), address("34.9.8.7"), false, later());
            assert_eq!(dns.await.unwrap().failed, None);
        }
        assert_eq!(lookups.silent.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn an_answer_shows_that_the_name_servers_are_there() {
        let server = name_server(&[
            ("one.test", "SILENT", ""),
            ("two.test", "SILENT", ""),
            ("three.test", "SILENT", ""),
            ("www.site.test", "CNAME", "site.platform.test."),
        ])
        .await;
        let lookups = impatient(&server);

        // Two silences, an answer, and two silences more: never three in a
        // row, so the next host is still asked about.
        for host in [
            "one.test",
            "two.test",
            "www.site.test",
            "three.test",
            "one.test",
        ] {
            lookups
                .records(Some(host), None, false, later())
                .await
                .unwrap();
        }
        let dns = lookups
            .records(Some("www.site.test"), None, false, later())
            .await
            .unwrap();
        assert_eq!(dns.aliases, ["site.platform.test"]);
    }
}
