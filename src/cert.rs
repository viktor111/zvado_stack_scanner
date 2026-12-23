//! Extraction of the fields zss uses from a DER-encoded X.509 certificate.

use std::net::{Ipv4Addr, Ipv6Addr};

use ::time::format_description::well_known::Rfc3339;
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;

const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertInfo {
    /// Full subject distinguished name.
    pub subject: String,
    pub common_name: Option<String>,
    /// Full issuer distinguished name.
    pub issuer: String,
    pub issuer_common_name: Option<String>,
    pub sans: Vec<String>,
    /// The certificate has subject alternative names, but they could not be
    /// decoded; `sans` is empty because of that, not because there are none.
    pub sans_unreadable: bool,
    /// Start of validity, RFC 3339.
    pub not_before: String,
    /// End of validity, RFC 3339.
    pub not_after: String,
    /// Whole days until `not_after`; negative once expired.
    pub days_left: i64,
}

impl CertInfo {
    /// Parses `der`, computing `days_left` relative to `now` (Unix seconds).
    pub fn from_der(der: &[u8], now: i64) -> Result<Self, String> {
        let (_, cert) = X509Certificate::from_der(der).map_err(|e| e.to_string())?;

        let (sans, sans_unreadable) = match cert.subject_alternative_name() {
            Ok(Some(ext)) => {
                let names = ext.value.general_names.iter().map(general_name);
                (names.collect(), false)
            }
            Ok(None) => (Vec::new(), false),
            Err(_) => (Vec::new(), true),
        };

        let validity = cert.validity();
        Ok(CertInfo {
            subject: cert.subject().to_string(),
            common_name: first_str(cert.subject().iter_common_name()),
            issuer: cert.issuer().to_string(),
            issuer_common_name: first_str(cert.issuer().iter_common_name())
                .or_else(|| first_str(cert.issuer().iter_organization())),
            sans,
            sans_unreadable,
            not_before: rfc3339(&validity.not_before),
            not_after: rfc3339(&validity.not_after),
            days_left: (validity.not_after.timestamp() - now).div_euclid(SECONDS_PER_DAY),
        })
    }
}

fn first_str<'a>(mut attrs: impl Iterator<Item = &'a AttributeTypeAndValue<'a>>) -> Option<String> {
    attrs.next()?.as_str().ok().map(str::to_string)
}

fn rfc3339(time: &ASN1Time) -> String {
    let datetime = time.to_datetime();
    datetime
        .format(&Rfc3339)
        .unwrap_or_else(|_| datetime.to_string())
}

fn general_name(name: &GeneralName) -> String {
    match name {
        GeneralName::DNSName(dns) => dns.to_string(),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => Ipv4Addr::from(<[u8; 4]>::try_from(*bytes).unwrap()).to_string(),
            16 => Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).unwrap()).to_string(),
            _ => format!("(invalid IP address, {} bytes)", bytes.len()),
        },
        GeneralName::RFC822Name(email) => format!("email:{email}"),
        GeneralName::URI(uri) => format!("uri:{uri}"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};

    use super::*;

    const SUBJECT_ALT_NAME: &[u64] = &[2, 5, 29, 17];

    /// DER for one element with a short (under 128 byte) body.
    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    /// A certificate whose subject alternative name extension is `names`,
    /// each given as its encoded element.
    fn with_raw_names(names: &[Vec<u8>]) -> CertInfo {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.custom_extensions = vec![CustomExtension::from_oid_content(
            SUBJECT_ALT_NAME,
            der(0x30, &names.concat()),
        )];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        CertInfo::from_der(cert.der(), 0).unwrap()
    }

    #[test]
    fn subject_and_issuer_are_read() {
        let mut params = CertificateParams::new(vec!["app.test".to_string()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Example Authority");
        params
            .distinguished_name
            .push(DnType::CommonName, "app.test");
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let info = CertInfo::from_der(cert.der(), 0).unwrap();

        assert_eq!(info.common_name.as_deref(), Some("app.test"));
        assert_eq!(info.issuer_common_name.as_deref(), Some("app.test"));
        assert!(
            info.issuer.contains("O=Example Authority"),
            "{}",
            info.issuer
        );
        assert_eq!(info.sans, ["app.test"]);
    }

    #[test]
    fn names_are_read_by_kind() {
        let cert = with_raw_names(&[
            der(0x82, b"example.com"),
            der(0x87, &[192, 0, 2, 7]),
            der(0x81, b"admin@example.com"),
        ]);

        assert_eq!(
            cert.sans,
            ["example.com", "192.0.2.7", "email:admin@example.com"]
        );
        assert!(!cert.sans_unreadable);
    }

    #[test]
    fn malformed_ip_name_is_described_not_dumped() {
        let cert = with_raw_names(&[der(0x82, b"example.com"), der(0x87, &[0xaa; 33])]);

        assert_eq!(cert.sans, ["example.com", "(invalid IP address, 33 bytes)"]);
    }

    #[test]
    fn undecodable_names_are_flagged_rather_than_reported_absent() {
        // The second element has a tag that is cut off before its length.
        let cert = with_raw_names(&[der(0x82, b"localhost"), vec![0x9f, 0x00]]);

        assert!(cert.sans.is_empty());
        assert!(cert.sans_unreadable);
    }

    #[test]
    fn days_left_are_measured_from_now() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let (_, parsed) = X509Certificate::from_der(cert.der()).unwrap();
        let at_expiry = parsed.validity().not_after.timestamp();

        let info = CertInfo::from_der(cert.der(), at_expiry - 90_000).unwrap();
        assert_eq!(info.days_left, 1);

        let info = CertInfo::from_der(cert.der(), at_expiry + 1).unwrap();
        assert_eq!(info.days_left, -1);
    }
}
