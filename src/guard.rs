//! Keeping a public site from steering the scan into a private network.
//!
//! A redirect says where to go next and a page names the scripts it loads, so
//! the server being scanned chooses where this tool connects. One on the
//! public internet could name an address that only this machine or its
//! network can reach, and a request alone can be enough to change something
//! there. Browsers refuse that step, and so does zss unless told otherwise.
//!
//! A target that is written as a private address, or as `localhost`, is the
//! user's own choice, and whatever it leads to is fetched as usual. A target
//! is not taken for that choice by what its name resolves to: whoever keeps
//! the name's DNS decides that, and could so have the guard taken off.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Host;

/// Whether `address` is one that any host on the internet may be at, as
/// opposed to this machine, its local network, or a range set aside for
/// other uses.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_documentation()
        // "This network", and the reserved block that ends in broadcast.
        || a == 0
        || a >= 240
        // Shared address space of carrier-grade NAT.
        || (a == 100 && (64..128).contains(&b))
        // Protocol assignments and benchmarking.
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b)))
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    match address.segments() {
        // An IPv4 address carried in an IPv6 one, by NAT64 or by 6to4, is
        // where the connection ends up, and is as public as that is.
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => is_public_v4(embedded(high, low)),
        [0x2002, high, low, ..] => is_public_v4(embedded(high, low)),
        // Protocol assignments, Teredo among them, and documentation.
        [0x2001, second, ..] if second < 0x0200 || second == 0x0db8 => false,
        [0x3fff, second, ..] if second < 0x1000 => false,
        // Hosts on the internet have their addresses from this one block.
        // Outside it are this machine, the local networks, multicast, and
        // the other ways of carrying an IPv4 address.
        [first, ..] => (first & 0xe000) == 0x2000,
    }
}

/// Whether `url` gives a private address in place of a host name.
pub fn names_private_address(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => !is_public_v4(address),
        Some(Host::Ipv6(address)) => !is_public(IpAddr::V6(address)),
        _ => false,
    }
}

/// Whether `url` says of itself that it is on this machine or its network:
/// by a private address written out, or by the name `localhost`. What other
/// names resolve to is not asked.
pub fn names_private_place(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => {
            let name = plain(name);
            name == "localhost" || name.ends_with(".localhost")
        }
        _ => names_private_address(url),
    }
}

/// The proxies that the environment tells HTTP clients to go through.
///
/// A proxy is commonly on the local network, and its own name has to
/// resolve there for anything to be fetched at all.
#[derive(Clone, Default)]
pub struct Proxies {
    named: bool,
    /// The proxies that are given by name, in lower case.
    hosts: Arc<HashSet<String>>,
}

impl Proxies {
    pub fn from_env() -> Self {
        let named = ["http_proxy", "https_proxy", "all_proxy"]
            .iter()
            .flat_map(|name| [name.to_string(), name.to_uppercase()])
            .filter_map(std::env::var_os)
            .filter(|value| !value.is_empty())
            .map(|value| value.to_string_lossy().into_owned());
        Self::of(named)
    }

    /// The proxies that `values`, as the environment would hold them, name.
    pub fn of(values: impl IntoIterator<Item = String>) -> Self {
        let mut named = false;
        let mut hosts = HashSet::new();
        for value in values {
            named = true;
            let value = value.trim();
            // A proxy may be given without a scheme, as `host:port`.
            let url = match value.contains("://") {
                true => Url::parse(value),
                false => Url::parse(&format!("http://{value}")),
            };
            if let Ok(url) = url
                && let Some(Host::Domain(name)) = url.host()
            {
                hosts.insert(plain(name));
            }
        }
        Proxies {
            named,
            hosts: Arc::new(hosts),
        }
    }

    /// Whether the environment names a proxy at all.
    pub fn any(&self) -> bool {
        self.named
    }

    fn has(&self, name: &str) -> bool {
        !self.hosts.is_empty() && self.hosts.contains(&plain(name))
    }

    /// Whether `url` is for a proxy's own host and that is on a private
    /// address. The name of a proxy is let through when it is resolved, so
    /// a site that knows the name could otherwise be led there directly.
    pub async fn reached_privately(&self, url: &Url) -> bool {
        match url.host() {
            Some(Host::Domain(name)) if self.has(name) => {
                match tokio::net::lookup_host((name, 0)).await {
                    Ok(mut addresses) => addresses.any(|address| !is_public(address.ip())),
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }
}

/// A host name as it is compared: in lower case, without the root's dot.
fn plain(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Why a connection was not made.
#[derive(Debug)]
pub struct PrivateAddress;

impl fmt::Display for PrivateAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the name resolves to a private address")
    }
}

impl std::error::Error for PrivateAddress {}

/// Whether `error` came from this module refusing a private address.
pub fn refused(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        // An I/O error shows what it wraps as itself, not as its source.
        let wrapped = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .is_some_and(|inner| inner.is::<PrivateAddress>());
        if wrapped || error.is::<PrivateAddress>() {
            return true;
        }
        cause = error.source();
    }
    false
}

/// Resolves host names to their public addresses only, so that a name cannot
/// be used to reach what an address written out would not be allowed to.
/// Checking here, at the moment of connecting, leaves a name no chance to
/// resolve differently between a check and its use.
///
/// The names of the proxies are resolved to wherever they are.
#[derive(Default)]
pub struct PublicOnly {
    pub proxies: Proxies,
}

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        let proxy = self.proxies.has(name.as_str());
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if proxy {
                return Ok(Box::new(found.into_iter()) as Addrs);
            }
            Ok(Box::new(public(found)?.into_iter()) as Addrs)
        })
    }
}

/// The public addresses among those a name resolved to. A name with none
/// but private ones is refused; one with none at all is left to fail as a
/// name that does not resolve.
fn public(found: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, PrivateAddress> {
    let public: Vec<SocketAddr> = found
        .iter()
        .copied()
        .filter(|address| is_public(address.ip()))
        .collect();
    if public.is_empty() && !found.is_empty() {
        return Err(PrivateAddress);
    }
    Ok(public)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    fn public(address: &str) -> bool {
        is_public(address.parse().unwrap())
    }

    #[test]
    fn addresses_on_the_internet_are_public() {
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "140.82.121.3",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2606:4700::6812:251",
            "2a00:1450:4001:81b::200e",
            "2001:4860:4860::8888",
            "2001:200::1",
            "3fff:1000::1",
            "::ffff:8.8.8.8",
            // A public IPv4 address as NAT64 and 6to4 carry it.
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(public(address), "{address} should count as public");
        }
    }

    #[test]
    fn this_machine_and_its_networks_are_not() {
        for address in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.8",
            "192.0.2.10",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "3fff::1",
            "3fff:fff::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:192.168.1.1",
        ] {
            assert!(!public(address), "{address} should count as private");
        }
    }

    #[test]
    fn a_private_address_is_no_more_public_for_being_carried_in_another() {
        for address in [
            // NAT64, of the metadata address of a cloud and of this machine.
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            // NAT64 with a prefix of the network's own, where the IPv4
            // address may sit anywhere.
            "64:ff9b:1::a9fe:a9fe",
            // 6to4.
            "2002:7f00:1::",
            "2002:a00:5::1",
            "2002:c0a8:101:1::1",
            // Teredo.
            "2001:0:7f00:1::1",
            "2001::1",
            // The retired way of writing an IPv4 address as an IPv6 one.
            "::127.0.0.1",
            "::10.0.0.5",
            "::808:808",
            // Nothing is handed out outside the one global block.
            "4000::1",
            "1::1",
            "e000::1",
        ] {
            assert!(!public(address), "{address} should count as private");
        }
    }

    #[test]
    fn an_address_written_into_a_url_is_judged_as_written() {
        let private = |url: &str| names_private_address(&Url::parse(url).unwrap());
        assert!(private("http://127.0.0.1:8080/admin"));
        assert!(private("http://192.168.1.1/"));
        assert!(private("https://[::1]/"));
        assert!(private("http://[::ffff:10.0.0.5]/"));
        // Other ways of writing 127.0.0.1, which the URL parser reads as such.
        assert!(private("http://2130706433/"));
        assert!(private("http://0x7f.1/"));
        assert!(!private("https://1.1.1.1/"));
        assert!(!private("https://[2606:4700::6812:251]/"));
        // A name is judged when it is resolved, not here.
        assert!(!private("http://localhost/"));
    }

    #[tokio::test]
    async fn a_name_for_this_machine_is_not_resolved() {
        let error = PublicOnly::default()
            .resolve(Name::from_str("localhost").unwrap())
            .await
            .err()
            .expect("localhost has no public address");

        assert!(refused(error.as_ref()));
        assert_eq!(error.to_string(), "the name resolves to a private address");
    }

    #[test]
    fn a_name_is_connected_to_at_its_public_addresses_only() {
        let at = |addresses: &[&str]| -> Vec<SocketAddr> {
            addresses
                .iter()
                .map(|address| SocketAddr::new(address.parse().unwrap(), 0))
                .collect()
        };

        // A name that mixes the two is one way to try the guard.
        let mixed = at(&["93.184.216.34", "127.0.0.1", "::1", "2606:4700::1"]);
        assert_eq!(
            super::public(mixed).unwrap(),
            at(&["93.184.216.34", "2606:4700::1"])
        );
        assert!(super::public(at(&["10.0.0.5", "169.254.169.254"])).is_err());
        assert!(super::public(at(&["64:ff9b::a9fe:a9fe"])).is_err());
        // A name that does not resolve fails as one, and not as private.
        assert_eq!(super::public(Vec::new()).unwrap(), Vec::new());
    }

    #[test]
    fn a_target_says_itself_when_it_is_on_this_machine_or_its_network() {
        let private = |url: &str| names_private_place(&Url::parse(url).unwrap());
        for url in [
            "http://localhost:3000/",
            "http://LOCALHOST./",
            "http://app.localhost:8080/",
            "http://127.0.0.1/",
            "http://192.168.1.1/",
            "https://[::1]/",
        ] {
            assert!(private(url), "{url}");
        }
        // What a name resolves to is its DNS's to say, and is not gone by.
        for url in [
            "https://1.1.1.1/",
            "https://example.com/",
            "http://intranet/",
            "http://localhost.example.com/",
            "http://notlocalhost/",
        ] {
            assert!(!private(url), "{url}");
        }
    }

    fn proxies(values: &[&str]) -> Proxies {
        Proxies::of(values.iter().map(|value| value.to_string()))
    }

    #[test]
    fn the_proxies_are_known_by_their_names() {
        let none = proxies(&[]);
        assert!(!none.any());
        assert!(!none.has("proxy.corp"));

        let named = proxies(&[
            "http://Proxy.Corp:3128",
            "squid.lan:8080",
            "http://user:secret@gate.example.com./",
            "socks5://tunnel.corp:1080",
            "http://10.0.0.1:3128",
            "not a proxy at all",
        ]);
        assert!(named.any());
        for name in [
            "proxy.corp",
            "PROXY.corp.",
            "squid.lan",
            "gate.example.com",
            "tunnel.corp",
        ] {
            assert!(named.has(name), "{name}");
        }
        // An address needs no resolving, and other names are other hosts.
        for name in ["10.0.0.1", "corp", "evil.proxy.corp", "user"] {
            assert!(!named.has(name), "{name}");
        }
    }

    #[tokio::test]
    async fn the_name_of_a_proxy_is_resolved_to_wherever_it_is() {
        let behind = PublicOnly {
            proxies: proxies(&["http://localhost:3128"]),
        };
        let found: Vec<SocketAddr> = behind
            .resolve(Name::from_str("localhost").unwrap())
            .await
            .expect("the proxy's own name resolves")
            .collect();
        assert!(!found.is_empty());
        assert!(found.iter().all(|address| address.ip().is_loopback()));
    }

    #[tokio::test]
    async fn a_site_cannot_be_reached_directly_at_the_proxys_own_name() {
        let named = proxies(&["http://localhost:3128"]);
        let private = |url: &'static str| {
            let named = named.clone();
            async move { named.reached_privately(&Url::parse(url).unwrap()).await }
        };
        assert!(private("http://localhost:8080/admin").await);
        assert!(private("https://LOCALHOST./").await);
        // Other hosts are judged when they are connected to.
        assert!(!private("http://example.com/").await);
        assert!(!private("http://127.0.0.1/").await);
        assert!(
            !proxies(&[])
                .reached_privately(&Url::parse("http://localhost/").unwrap())
                .await
        );
    }

    #[test]
    fn other_errors_are_not_taken_for_a_refusal() {
        let other = std::io::Error::other("connection reset");
        assert!(!refused(&other));
        let wrapped = std::io::Error::other(PrivateAddress);
        assert!(refused(&wrapped));
    }
}
