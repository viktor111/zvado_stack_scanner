//! Keeping a public site from steering the scan into a private network.
//!
//! A redirect says where to go next and a page names the scripts it loads, so
//! the server being scanned chooses where this tool connects. One on the
//! public internet could name an address that only this machine or its
//! network can reach, and a request alone can be enough to change something
//! there. Browsers refuse that step, and so does zss unless told otherwise.
//!
//! A target that is itself on a private address is the user's own choice, and
//! whatever it leads to is fetched as usual.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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
    let first = address.segments()[0];
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        // Unique local, link-local and the retired site-local addresses.
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first & 0xffc0) == 0xfec0
        // Documentation.
        || (first == 0x2001 && address.segments()[1] == 0x0db8))
}

/// Whether `url` gives a private address in place of a host name.
pub fn names_private_address(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(address)) => !is_public_v4(address),
        Some(Host::Ipv6(address)) => !is_public(IpAddr::V6(address)),
        _ => false,
    }
}

/// Whether the host of `url` is at a private address, going by what its name
/// resolves to here. A name that does not resolve is not known to be.
pub async fn reaches_private(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => match tokio::net::lookup_host((name, 0)).await {
            Ok(mut addresses) => addresses.any(|address| !is_public(address.ip())),
            Err(_) => false,
        },
        _ => names_private_address(url),
    }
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
pub struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let public: Vec<SocketAddr> = found
                .iter()
                .copied()
                .filter(|address| is_public(address.ip()))
                .collect();
            if public.is_empty() && !found.is_empty() {
                return Err(PrivateAddress.into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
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
            "::ffff:8.8.8.8",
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
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:192.168.1.1",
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
        let error = PublicOnly
            .resolve(Name::from_str("localhost").unwrap())
            .await
            .err()
            .expect("localhost has no public address");

        assert!(refused(error.as_ref()));
        assert_eq!(error.to_string(), "the name resolves to a private address");
    }

    #[tokio::test]
    async fn a_target_on_this_machine_is_known_to_be_private() {
        for url in [
            "http://localhost:3000/",
            "http://127.0.0.1/",
            "https://[::1]/",
        ] {
            assert!(reaches_private(&Url::parse(url).unwrap()).await, "{url}");
        }
        for url in ["https://1.1.1.1/", "https://name.invalid/"] {
            assert!(!reaches_private(&Url::parse(url).unwrap()).await, "{url}");
        }
    }

    #[test]
    fn other_errors_are_not_taken_for_a_refusal() {
        let other = std::io::Error::other("connection reset");
        assert!(!refused(&other));
        let wrapped = std::io::Error::other(PrivateAddress);
        assert!(refused(&wrapped));
    }
}
