//! URL validation and IPv4 SSRF guard shared by `ircbot` and `ircbot-fetch`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use url::{Host, Url};

use crate::ipc::MAX_URL_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_s, prefix_s) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR '{s}': missing '/'"))?;
        let addr: Ipv4Addr = addr_s
            .parse()
            .map_err(|_| format!("invalid IPv4 address in CIDR '{s}'"))?;
        let prefix: u32 = prefix_s
            .parse()
            .map_err(|_| format!("invalid prefix length in CIDR '{s}'"))?;
        if prefix > 32 {
            return Err(format!("prefix > 32 in CIDR '{s}'"));
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Ok(Self {
            network: u32::from(addr) & mask,
            mask,
        })
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    TooLong,
    InvalidUrl,
    BadScheme,
    CredentialsDisallowed,
    NonStandardPort,
    Ipv6Rejected,
    PrivateIp,
    UplinkBlock,
    DnsRebind,
    RedirectPrivate,
    TooManyRedirects,
}

impl RefusalReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TooLong => "url_too_long",
            Self::InvalidUrl => "invalid_url",
            Self::BadScheme => "bad_scheme",
            Self::CredentialsDisallowed => "credentials_disallowed",
            Self::NonStandardPort => "non_standard_port",
            Self::Ipv6Rejected => "ipv6_rejected",
            Self::PrivateIp => "private_ip",
            Self::UplinkBlock => "uplink_block",
            Self::DnsRebind => "dns_rebind",
            Self::RedirectPrivate => "redirect_private",
            Self::TooManyRedirects => "too_many_redirects",
        }
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub is_https: bool,
    pub literal_ipv4: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Default)]
pub struct IpPolicy {
    /// Additional operator-configured blocked CIDRs (e.g. host uplink public block).
    pub blocked_cidrs: Vec<Ipv4Cidr>,
    /// Test-only exemptions (MUST remain empty in production configs).
    pub allow_test_cidrs: Vec<Ipv4Cidr>,
}

impl IpPolicy {
    pub fn check_ipv4(&self, ip: Ipv4Addr) -> Result<(), RefusalReason> {
        if self.allow_test_cidrs.iter().any(|c| c.contains(ip)) {
            return Ok(());
        }
        if self.blocked_cidrs.iter().any(|c| c.contains(ip)) {
            return Err(RefusalReason::UplinkBlock);
        }
        if is_non_public_ipv4(ip) {
            return Err(RefusalReason::PrivateIp);
        }
        Ok(())
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<Ipv4Addr, RefusalReason> {
        match ip {
            IpAddr::V4(v4) => {
                self.check_ipv4(v4)?;
                Ok(v4)
            }
            IpAddr::V6(_) => Err(RefusalReason::Ipv6Rejected),
        }
    }
}

/// Returns true for every non-globally-routable IPv4 address:
/// 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8 (loopback),
/// 169.254.0.0/16 (link-local / cloud metadata 169.254.169.254), 172.16.0.0/12,
/// 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24,
/// 203.0.113.0/24, 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved/broadcast).
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

/// Validate scheme, userinfo, port (80/443 only), and host (reject IPv6 & private IPv4).
pub fn validate_url(raw: &str, policy: &IpPolicy) -> Result<ValidatedUrl, RefusalReason> {
    if raw.len() > MAX_URL_BYTES {
        return Err(RefusalReason::TooLong);
    }
    let url = Url::parse(raw).map_err(|_| RefusalReason::InvalidUrl)?;
    let is_https = match url.scheme() {
        "http" => false,
        "https" => true,
        _ => return Err(RefusalReason::BadScheme),
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RefusalReason::CredentialsDisallowed);
    }
    let port = url
        .port_or_known_default()
        .ok_or(RefusalReason::NonStandardPort)?;
    if port != 80 && port != 443 {
        return Err(RefusalReason::NonStandardPort);
    }
    // Reject cross-scheme standard ports (http://...:443 or https://...:80) only if unusual?
    // Keeping 80/443 strictly matching scheme prevents protocol confusion.
    if (!is_https && port != 80) || (is_https && port != 443) {
        return Err(RefusalReason::NonStandardPort);
    }
    match url.host() {
        Some(Host::Ipv6(_)) => Err(RefusalReason::Ipv6Rejected),
        Some(Host::Ipv4(ip)) => {
            policy.check_ipv4(ip)?;
            Ok(ValidatedUrl {
                host: ip.to_string(),
                url,
                port,
                is_https,
                literal_ipv4: Some(ip),
            })
        }
        Some(Host::Domain(domain)) => {
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty() || d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local")
            {
                return Err(RefusalReason::PrivateIp);
            }
            Ok(ValidatedUrl {
                host: d,
                url,
                port,
                is_https,
                literal_ipv4: None,
            })
        }
        None => Err(RefusalReason::InvalidUrl),
    }
}

/// Canonical URL key for per-channel duplicate suppression (strips fragment, lowercases host).
pub fn canonical_url_key(raw: &str) -> Option<String> {
    let mut u = Url::parse(raw).ok()?;
    u.set_fragment(None);
    Some(u.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_loopback_metadata_and_ipv6() {
        let p = IpPolicy::default();
        for bad in [
            "http://10.10.10.230/",
            "http://10.10.10.224/",
            "http://10.10.30.2/",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.1/",
            "http://224.0.0.1/",
            "http://255.255.255.255/",
            "http://198.51.100.218/",
            "http://localhost/",
            "http://foo.localhost/",
        ] {
            assert_eq!(
                validate_url(bad, &p).unwrap_err(),
                RefusalReason::PrivateIp,
                "expected PrivateIp for {bad}"
            );
        }
        assert_eq!(
            validate_url("http://[::1]/", &p).unwrap_err(),
            RefusalReason::Ipv6Rejected
        );
    }

    #[test]
    fn rejects_bad_schemes_ports_and_userinfo() {
        let p = IpPolicy::default();
        assert_eq!(
            validate_url("file:///etc/passwd", &p).unwrap_err(),
            RefusalReason::BadScheme
        );
        assert_eq!(
            validate_url("gopher://1.1.1.1:70/", &p).unwrap_err(),
            RefusalReason::BadScheme
        );
        assert_eq!(
            validate_url("http://example.com:8080/", &p).unwrap_err(),
            RefusalReason::NonStandardPort
        );
        assert_eq!(
            validate_url("http://example.com:443/", &p).unwrap_err(),
            RefusalReason::NonStandardPort
        );
        assert_eq!(
            validate_url("https://user:pass@example.com/", &p).unwrap_err(),
            RefusalReason::CredentialsDisallowed
        );
    }

    #[test]
    fn enforces_custom_uplink_block_and_accepts_public() {
        let p = IpPolicy {
            blocked_cidrs: vec![Ipv4Cidr::parse("93.184.216.0/24").unwrap()],
            allow_test_cidrs: vec![],
        };
        assert_eq!(
            validate_url("https://93.184.216.34/", &p).unwrap_err(),
            RefusalReason::UplinkBlock
        );
        let ok = validate_url("https://example.com/watch?v=1", &p).unwrap();
        assert!(ok.is_https);
        assert_eq!(ok.port, 443);
        assert_eq!(ok.host, "example.com");
    }
}
