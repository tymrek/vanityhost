//! IRCv3 wire parser, CR/LF-safe line encoder, and SHA-256 leaf-cert-pinned TLS connector.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrcMessage {
    pub tags: BTreeMap<String, String>,
    pub prefix: Option<String>,
    pub command: String,
    pub params: Vec<String>,
}

impl IrcMessage {
    pub fn nick(&self) -> Option<&str> {
        let p = self.prefix.as_deref()?;
        Some(p.split('!').next().unwrap_or(p))
    }

    pub fn tag(&self, key: &str) -> Option<&str> {
        self.tags.get(key).map(String::as_str)
    }

    /// True if IRCv3 `+B` / `bot` tag marks this message as coming from another bot.
    pub fn is_bot_tagged(&self) -> bool {
        self.tags.contains_key("bot") || self.tags.contains_key("+B")
    }
}

/// Parse one IRCv3 wire line (trailing `\r\n` stripped).
pub fn parse_irc_line(raw: &str) -> Option<IrcMessage> {
    let mut s = raw.trim_end_matches(['\r', '\n']);
    if s.is_empty() {
        return None;
    }

    let mut tags = BTreeMap::new();
    if let Some(after_at) = s.strip_prefix('@') {
        let (tag_str, rest) = after_at.split_once(' ')?;
        for entry in tag_str.split(';') {
            if entry.is_empty() {
                continue;
            }
            if let Some((k, v)) = entry.split_once('=') {
                tags.insert(k.to_string(), unescape_tag_value(v));
            } else {
                tags.insert(entry.to_string(), String::new());
            }
        }
        s = rest.trim_start_matches(' ');
    }

    let prefix = if let Some(after_colon) = s.strip_prefix(':') {
        let (pfx, rest) = after_colon.split_once(' ')?;
        s = rest.trim_start_matches(' ');
        Some(pfx.to_string())
    } else {
        None
    };

    let (cmd, mut rest) = match s.split_once(' ') {
        Some((c, r)) => (c, r.trim_start_matches(' ')),
        None => (s, ""),
    };
    if cmd.is_empty() {
        return None;
    }

    let mut params = Vec::new();
    while !rest.is_empty() {
        if let Some(trailing) = rest.strip_prefix(':') {
            params.push(trailing.to_string());
            break;
        }
        match rest.split_once(' ') {
            Some((p, r)) => {
                params.push(p.to_string());
                rest = r.trim_start_matches(' ');
            }
            None => {
                params.push(rest.to_string());
                break;
            }
        }
    }

    Some(IrcMessage {
        tags,
        prefix,
        command: cmd.to_ascii_uppercase(),
        params,
    })
}

fn unescape_tag_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(':') => out.push(';'),
                Some('s') => out.push(' '),
                Some('\\') => out.push('\\'),
                Some('r') => {}
                Some('n') => {}
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Format an IRC line, refusing any embedded CR/LF/NUL to prevent command injection.
pub fn format_irc_line(command: &str, params: &[&str], trailing: Option<&str>) -> Result<String, String> {
    if command.is_empty() || command.bytes().any(|b| b <= 0x20) {
        return Err("invalid IRC command".into());
    }
    let mut out = String::from(command);
    for p in params {
        if p.is_empty() || p.bytes().any(|b| b <= 0x20 || b == b':') {
            return Err(format!("invalid IRC parameter '{p}'"));
        }
        out.push(' ');
        out.push_str(p);
    }
    if let Some(t) = trailing {
        if t.contains('\r') || t.contains('\n') || t.contains('\0') {
            return Err("IRC trailing text contains CR/LF/NUL".into());
        }
        out.push_str(" :");
        out.push_str(t);
    }
    out.push_str("\r\n");
    Ok(out)
}

/// Lowercase an IRC nick or channel (ASCII + RFC 1459 `[]\~` -> `{}|^`).
pub fn irc_lower(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' => c.to_ascii_lowercase(),
            '[' => '{',
            ']' => '}',
            '\\' => '|',
            '~' => '^',
            other => other,
        })
        .collect()
}

/// Parse an IRCv3 `@time=YYYY-MM-DDTHH:MM:SS(.sss)?Z` tag into Unix epoch seconds.
pub fn parse_iso_utc_epoch(ts: &str) -> Option<i64> {
    let clean = ts.strip_suffix('Z')?;
    let (date_part, time_part) = clean.split_once('T')?;
    let mut dp = date_part.split('-');
    let year: i32 = dp.next()?.parse().ok()?;
    let month: u8 = dp.next()?.parse().ok()?;
    let day: u8 = dp.next()?.parse().ok()?;
    let time_no_frac = time_part.split('.').next()?;
    let mut tp = time_no_frac.split(':');
    let hour: u8 = tp.next()?.parse().ok()?;
    let min: u8 = tp.next()?.parse().ok()?;
    let sec: u8 = tp.next()?.parse().ok()?;
    let m = time::Month::try_from(month).ok()?;
    let d = time::Date::from_calendar_date(year, m, day).ok()?;
    let t = time::Time::from_hms(hour, min, sec).ok()?;
    Some(d.with_time(t).assume_utc().unix_timestamp())
}

/// Custom rustls verifier: verifies handshake signatures AND checks the server leaf
/// certificate's DER SHA-256 digest against the operator-pinned fingerprint in constant time.
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if bool::from(digest.as_slice().ct_eq(&self.expected_sha256)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General("ZNC leaf certificate SHA-256 mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_pinned_tls_config(expected_sha256: [u8; 32]) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_sha256,
        provider: Arc::clone(&provider),
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Arc::new(cfg)
}

pub async fn connect_znc_tls(
    host: Ipv4Addr,
    port: u16,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<TlsStream<TcpStream>, String> {
    let addr = SocketAddr::V4(SocketAddrV4::new(host, port));
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect {addr}: {e}"))?;
    let server_name = ServerName::IpAddress(rustls::pki_types::IpAddr::V4(host.into()));
    TlsConnector::from(tls_config)
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("tls handshake {addr}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ircv3_tags_prefix_and_trailing() {
        let line = "@account=alice;time=2026-12-10T12:00:00.000Z :Alice!u@h PRIVMSG #ops :!bot status\r\n";
        let m = parse_irc_line(line).unwrap();
        assert_eq!(m.tag("account"), Some("alice"));
        assert_eq!(m.tag("time"), Some("2026-12-10T12:00:00.000Z"));
        assert_eq!(m.nick(), Some("Alice"));
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.params, vec!["#ops", "!bot status"]);
        assert_eq!(
            parse_iso_utc_epoch(m.tag("time").unwrap()),
            Some(1_796_904_000)
        );
    }

    #[test]
    fn refuses_crlf_injection_in_outbound_irc() {
        assert!(format_irc_line("PRIVMSG", &["#ops"], Some("hello\r\nQUIT :bye")).is_err());
        assert!(format_irc_line("PRIVMSG", &["#ops\n"], Some("hello")).is_err());
        assert_eq!(
            format_irc_line("PRIVMSG", &["#ops"], Some("ok")).unwrap(),
            "PRIVMSG #ops :ok\r\n"
        );
    }

    #[test]
    fn rfc1459_case_folding() {
        assert_eq!(irc_lower("Alice[BR]"), "alice{br}");
    }
}
