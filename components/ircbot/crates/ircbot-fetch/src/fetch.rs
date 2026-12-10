//! Pinned-IP HTTP/1.1 + rustls URL fetcher with multi-hop SSRF guards,
//! YouTube oEmbed support, decompression cap, and strict timeouts.

use flate2::read::{DeflateDecoder, GzDecoder};
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use hyper_util::rt::TokioIo;
use ircbot_proto::ipc::{FetchKind, FetchOutcome};
use ircbot_proto::sanitize::{extract_youtube_id, sanitize_irc_text};
use ircbot_proto::ssrf::{IpPolicy, RefusalReason, ValidatedUrl, validate_url};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::dns::StubResolver;
use crate::html::{MAX_TITLE_CHARS, extract_title};

pub const MAX_REDIRECTS: usize = 3;
pub const MAX_BODY_BYTES: usize = 512 * 1024;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Fetcher {
    pub resolver: StubResolver,
    pub ip_policy: IpPolicy,
    pub user_agent: String,
    pub tls_config: Arc<rustls::ClientConfig>,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_body_bytes: usize,
    /// Production: `"https://www.youtube.com/oembed"`. Overrideable in offline tests.
    pub youtube_oembed_base: String,
    /// Optional port override for localhost tests where binding 80/443 is unprivileged.
    pub test_port_override: Option<u16>,
}

impl Fetcher {
    pub fn new(resolver: StubResolver, ip_policy: IpPolicy, user_agent: String) -> Self {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

        Self {
            resolver,
            ip_policy,
            user_agent,
            tls_config: Arc::new(tls_config),
            connect_timeout: CONNECT_TIMEOUT,
            total_timeout: TOTAL_TIMEOUT,
            max_body_bytes: MAX_BODY_BYTES,
            youtube_oembed_base: "https://www.youtube.com/oembed".into(),
            test_port_override: None,
        }
    }

    pub async fn fetch(&self, id: u64, raw_url: &str) -> FetchOutcome {
        let start = Instant::now();
        let validated = match validate_url(raw_url, &self.ip_policy) {
            Ok(v) => v,
            Err(reason) => {
                log_refused(id, &reason, raw_url, "-", 0);
                return FetchOutcome::Refused {
                    reason: reason.as_str().into(),
                };
            }
        };

        let result = timeout(self.total_timeout, self.fetch_inner(id, validated)).await;
        match result {
            Ok(FetchOutcome::Ok { kind, title, author }) => {
                let ms = start.elapsed().as_millis();
                let kind_s = match kind {
                    FetchKind::Youtube => "youtube",
                    FetchKind::Web => "web",
                };
                let host = Url::parse(raw_url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_else(|| "-".into());
                eprintln!(
                    "FETCH-OK id={id} kind={kind_s} host={} ms={ms} bytes={}",
                    sanitize_log_field(&host),
                    title.len()
                );
                FetchOutcome::Ok {
                    kind,
                    title,
                    author,
                }
            }
            Ok(other) => other,
            Err(_) => FetchOutcome::Error {
                reason: "timeout".into(),
            },
        }
    }

    async fn fetch_inner(&self, id: u64, initial: ValidatedUrl) -> FetchOutcome {
        if let Some(yt_id) = extract_youtube_id(&initial.url) {
            return self.fetch_youtube_oembed(id, &yt_id).await;
        }

        let (body, content_type) = match self.fetch_with_redirects(id, initial).await {
            Ok(pair) => pair,
            Err(FetchFailure::Refused(reason)) => {
                return FetchOutcome::Refused {
                    reason: reason.as_str().into(),
                };
            }
            Err(FetchFailure::Error(reason)) => return FetchOutcome::Error { reason },
        };

        let ct_lower = content_type.to_ascii_lowercase();
        if !ct_lower.is_empty()
            && !ct_lower.contains("text/html")
            && !ct_lower.contains("application/xhtml")
        {
            return FetchOutcome::Error {
                reason: "not_html".into(),
            };
        }

        match extract_title(&body) {
            Some(title) => FetchOutcome::Ok {
                kind: FetchKind::Web,
                title,
                author: None,
            },
            None => FetchOutcome::Error {
                reason: "no_title".into(),
            },
        }
    }

    async fn fetch_youtube_oembed(&self, id: u64, yt_id: &str) -> FetchOutcome {
        let target = format!(
            "{}?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3D{yt_id}&format=json",
            self.youtube_oembed_base
        );
        let validated = match validate_url(&target, &self.ip_policy) {
            Ok(v) => v,
            Err(reason) => {
                log_refused(id, &reason, &target, "-", 0);
                return FetchOutcome::Refused {
                    reason: reason.as_str().into(),
                };
            }
        };
        let (body, _) = match self.fetch_with_redirects(id, validated).await {
            Ok(pair) => pair,
            Err(FetchFailure::Refused(reason)) => {
                return FetchOutcome::Refused {
                    reason: reason.as_str().into(),
                };
            }
            Err(FetchFailure::Error(reason)) => return FetchOutcome::Error { reason },
        };

        #[derive(Deserialize)]
        struct OEmbed {
            title: Option<String>,
            author_name: Option<String>,
        }

        let parsed: OEmbed = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return FetchOutcome::Error {
                    reason: "oembed_invalid_json".into(),
                };
            }
        };
        let title = parsed
            .title
            .map(|t| sanitize_irc_text(&t, MAX_TITLE_CHARS))
            .filter(|t| !t.is_empty());
        let author = parsed
            .author_name
            .map(|a| sanitize_irc_text(&a, 80))
            .filter(|a| !a.is_empty());

        match title {
            Some(title) => FetchOutcome::Ok {
                kind: FetchKind::Youtube,
                title,
                author,
            },
            None => FetchOutcome::Error {
                reason: "oembed_missing_title".into(),
            },
        }
    }

    async fn fetch_with_redirects(
        &self,
        id: u64,
        mut current: ValidatedUrl,
    ) -> Result<(Vec<u8>, String), FetchFailure> {
        for hop in 0..=MAX_REDIRECTS {
            let ip = self.resolve_and_check(id, &current, hop).await?;
            let resp = self.send_one(&current, ip).await?;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECTS {
                    log_refused(
                        id,
                        &RefusalReason::TooManyRedirects,
                        &current.host,
                        &ip.to_string(),
                        hop + 1,
                    );
                    return Err(FetchFailure::Refused(RefusalReason::TooManyRedirects));
                }
                let loc = resp
                    .location
                    .ok_or_else(|| FetchFailure::Error("redirect_missing_location".into()))?;
                let next_url = current
                    .url
                    .join(&loc)
                    .map_err(|_| FetchFailure::Refused(RefusalReason::InvalidUrl))?;
                current = validate_url(next_url.as_str(), &self.ip_policy).map_err(|r| {
                    let mapped = match r {
                        RefusalReason::PrivateIp | RefusalReason::UplinkBlock => {
                            RefusalReason::RedirectPrivate
                        }
                        other => other,
                    };
                    log_refused(id, &mapped, next_url.host_str().unwrap_or("-"), "-", hop + 1);
                    FetchFailure::Refused(mapped)
                })?;
                continue;
            }

            if !(200..300).contains(&resp.status) {
                return Err(FetchFailure::Error(format!("http_{}", resp.status)));
            }

            let decoded = decompress_capped(
                &resp.body,
                resp.content_encoding.as_deref(),
                self.max_body_bytes,
            )?;
            return Ok((decoded, resp.content_type));
        }
        Err(FetchFailure::Refused(RefusalReason::TooManyRedirects))
    }

    async fn resolve_and_check(
        &self,
        id: u64,
        target: &ValidatedUrl,
        hop: usize,
    ) -> Result<Ipv4Addr, FetchFailure> {
        if let Some(ip) = target.literal_ipv4 {
            return Ok(ip);
        }
        let ips = self
            .resolver
            .resolve_a(&target.host)
            .await
            .map_err(|e| FetchFailure::Error(format!("dns_failed:{e}")))?;

        // Every returned A record must be public (defeats mixed public+private DNS rebinding).
        for &ip in &ips {
            if let Err(r) = self.ip_policy.check_ipv4(ip) {
                let reason = if hop > 0 {
                    RefusalReason::RedirectPrivate
                } else if r == RefusalReason::PrivateIp {
                    RefusalReason::DnsRebind
                } else {
                    r
                };
                log_refused(id, &reason, &target.host, &ip.to_string(), hop);
                return Err(FetchFailure::Refused(reason));
            }
        }
        ips.into_iter()
            .next()
            .ok_or_else(|| FetchFailure::Error("dns_empty".into()))
    }

    async fn send_one(
        &self,
        target: &ValidatedUrl,
        ip: Ipv4Addr,
    ) -> Result<RawHttpResponse, FetchFailure> {
        let port = self.test_port_override.unwrap_or(target.port);
        let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
        let tcp = timeout(self.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| FetchFailure::Error("connect_timeout".into()))?
            .map_err(|e| FetchFailure::Error(format!("connect:{e}")))?;

        let path_and_query = match target.url.query() {
            Some(q) => format!("{}?{q}", target.url.path()),
            None => target.url.path().to_string(),
        };
        let req = Request::builder()
            .method("GET")
            .uri(if path_and_query.is_empty() {
                "/"
            } else {
                &path_and_query
            })
            .header(HOST, &target.host)
            .header(USER_AGENT, &self.user_agent)
            .header(ACCEPT, "text/html,application/xhtml+xml,application/json")
            .header(ACCEPT_ENCODING, "gzip, deflate")
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| FetchFailure::Error(format!("request_build:{e}")))?;

        let response = if target.is_https {
            let sni = ServerName::try_from(target.host.clone())
                .map_err(|_| FetchFailure::Refused(RefusalReason::InvalidUrl))?;
            let tls = TlsConnector::from(Arc::clone(&self.tls_config))
                .connect(sni, tcp)
                .await
                .map_err(|e| FetchFailure::Error(format!("tls:{e}")))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| FetchFailure::Error(format!("h1_handshake:{e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| FetchFailure::Error(format!("h1_send:{e}")))?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| FetchFailure::Error(format!("h1_handshake:{e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| FetchFailure::Error(format!("h1_send:{e}")))?
        };

        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let content_encoding = response
            .headers()
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        // Read response body incrementally up to max_body_bytes.
        let mut body_stream = response.into_body();
        let mut buf = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.map_err(|e| FetchFailure::Error(format!("body_read:{e}")))?;
            if let Some(chunk) = frame.data_ref() {
                let remaining = self.max_body_bytes.saturating_sub(buf.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= self.max_body_bytes {
                    break;
                }
            }
        }

        Ok(RawHttpResponse {
            status,
            location,
            content_type,
            content_encoding,
            body: buf,
        })
    }
}

struct RawHttpResponse {
    status: u16,
    location: Option<String>,
    content_type: String,
    content_encoding: Option<String>,
    body: Vec<u8>,
}

enum FetchFailure {
    Refused(RefusalReason),
    Error(String),
}

fn decompress_capped(
    raw: &[u8],
    encoding: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, FetchFailure> {
    let enc = encoding
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut out = Vec::new();
    match enc.as_str() {
        "" | "identity" => {
            let take = raw.len().min(max_bytes);
            out.extend_from_slice(&raw[..take]);
            Ok(out)
        }
        "gzip" | "x-gzip" => {
            let mut dec = GzDecoder::new(raw).take(max_bytes as u64);
            let _ = dec.read_to_end(&mut out);
            Ok(out)
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(raw).take(max_bytes as u64);
            let _ = dec.read_to_end(&mut out);
            Ok(out)
        }
        _ => Err(FetchFailure::Error("unsupported_encoding".into())),
    }
}

fn log_refused(id: u64, reason: &RefusalReason, host: &str, ip: &str, hop: usize) {
    if hop > 0 {
        eprintln!(
            "FETCH-REFUSED id={id} reason={} host={} ip={} hop={hop}",
            reason.as_str(),
            sanitize_log_field(host),
            sanitize_log_field(ip)
        );
    } else {
        eprintln!(
            "FETCH-REFUSED id={id} reason={} host={} ip={}",
            reason.as_str(),
            sanitize_log_field(host),
            sanitize_log_field(ip)
        );
    }
}

fn sanitize_log_field(s: &str) -> String {
    s.chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_graphic() && c != ' ' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use ircbot_proto::ssrf::Ipv4Cidr;
    use std::collections::HashMap;
    use std::io::Write as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    async fn spawn_mock_dns(records: HashMap<String, Ipv4Addr>) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                let domain = decode_qname(&buf[..n], 12);
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                if let Some(&ip) = records.get(&domain) {
                    resp[7] = 1;
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                    ]);
                    resp.extend_from_slice(&ip.octets());
                } else {
                    resp[3] = 0x83; // NXDOMAIN
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    fn decode_qname(pkt: &[u8], mut pos: usize) -> String {
        let mut labels = Vec::new();
        while pos < pkt.len() && pkt[pos] != 0 {
            let len = pkt[pos] as usize;
            pos += 1;
            if pos + len > pkt.len() {
                break;
            }
            labels.push(String::from_utf8_lossy(&pkt[pos..pos + len]).to_ascii_lowercase());
            pos += len;
        }
        labels.join(".")
    }

    async fn spawn_mock_http() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let n = s.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    match path {
                        "/ok" => {
                            let body = b"<html><head><meta property=\"og:title\" content=\"OG Win\"><title>Fallback</title></head></html>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                            let _ = s.write_all(body).await;
                        }
                        "/redir-rebind" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: http://rebind.test/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        "/redir-metadata" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        "/gzip-bomb" => {
                            // 4 MiB of zeros gzipped -> small wire payload, huge decompressed size
                            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                            enc.write_all(b"<html><head><title>Bomb</title></head>").unwrap();
                            enc.write_all(&vec![b'A'; 4 * 1024 * 1024]).unwrap();
                            let gz = enc.finish().unwrap();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                gz.len()
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                            let _ = s.write_all(&gz).await;
                        }
                        "/slow" => {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head>")
                                .await;
                            tokio::time::sleep(Duration::from_secs(10)).await;
                        }
                        _ => {
                            let _ = s
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_through_redirect_and_metadata() {
        let http_port = spawn_mock_http().await;
        let dns_addr = spawn_mock_dns(HashMap::from([
            ("public.test".into(), Ipv4Addr::new(127, 0, 0, 1)),
            ("rebind.test".into(), Ipv4Addr::new(10, 10, 10, 230)),
        ]))
        .await;

        let mut f = Fetcher::new(
            StubResolver::with_nameservers(vec![dns_addr], Duration::from_secs(2)),
            IpPolicy {
                blocked_cidrs: vec![],
                // Allow only 127.0.0.1 for our mock public server; 10.10.10.230 & 169.254.169.254 stay blocked!
                allow_test_cidrs: vec![Ipv4Cidr::parse("127.0.0.1/32").unwrap()],
            },
            "ircbot-test/0.1".into(),
        );
        f.test_port_override = Some(http_port);

        // Positive control: og:title extracted cleanly.
        assert_eq!(
            f.fetch(1, "http://public.test/ok").await,
            FetchOutcome::Ok {
                kind: FetchKind::Web,
                title: "OG Win".into(),
                author: None,
            }
        );

        // Redirect -> hostname resolving to private canary IP (DNS rebinding through redirect).
        assert_eq!(
            f.fetch(2, "http://public.test/redir-rebind").await,
            FetchOutcome::Refused {
                reason: "redirect_private".into(),
            }
        );

        // Redirect -> cloud metadata 169.254.169.254.
        assert_eq!(
            f.fetch(3, "http://public.test/redir-metadata").await,
            FetchOutcome::Refused {
                reason: "redirect_private".into(),
            }
        );
    }

    #[tokio::test]
    async fn caps_oversized_gzip_bomb_and_aborts_slow_server() {
        let http_port = spawn_mock_http().await;
        let dns_addr = spawn_mock_dns(HashMap::from([(
            "public.test".into(),
            Ipv4Addr::new(127, 0, 0, 1),
        )]))
        .await;

        let mut f = Fetcher::new(
            StubResolver::with_nameservers(vec![dns_addr], Duration::from_secs(2)),
            IpPolicy {
                blocked_cidrs: vec![],
                allow_test_cidrs: vec![Ipv4Cidr::parse("127.0.0.1/32").unwrap()],
            },
            "ircbot-test/0.1".into(),
        );
        f.test_port_override = Some(http_port);
        f.total_timeout = Duration::from_millis(400);

        // 4 MiB gzip bomb is capped at 512 KiB without OOM and still extracts <title>.
        assert_eq!(
            f.fetch(4, "http://public.test/gzip-bomb").await,
            FetchOutcome::Ok {
                kind: FetchKind::Web,
                title: "Bomb".into(),
                author: None,
            }
        );

        // Slow trickle server hits total_timeout cleanly.
        assert_eq!(
            f.fetch(5, "http://public.test/slow").await,
            FetchOutcome::Error {
                reason: "timeout".into(),
            }
        );
    }
}
