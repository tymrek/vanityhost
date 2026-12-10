//! Pure-Rust RFC 1035 IPv4 `A`-record stub resolver.
//!
//! Reads `/etc/resolv.conf` once at startup before Landlock drops all filesystem
//! access, enforces IPv4-only `A` lookups, and never calls glibc `getaddrinfo`
//! (eliminating `libnss_*` dlopen and post-sandbox file reads).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

static NEXT_TXID: AtomicU16 = AtomicU16::new(0x1337);

#[derive(Debug, Clone)]
pub struct StubResolver {
    pub nameservers: Vec<SocketAddr>,
    pub lookup_timeout: Duration,
}

impl StubResolver {
    pub fn from_resolv_conf(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("failed reading {path}: {e}"))?;
        let ns = parse_resolv_conf(&text);
        if ns.is_empty() {
            return Err(format!("no IPv4 nameservers found in {path}"));
        }
        Ok(Self {
            nameservers: ns,
            lookup_timeout: Duration::from_secs(3),
        })
    }

    #[cfg(test)]
    pub fn with_nameservers(nameservers: Vec<SocketAddr>, lookup_timeout: Duration) -> Self {
        Self {
            nameservers,
            lookup_timeout,
        }
    }

    /// Resolve IPv4 `A` records for `domain`. Returns `Err` if no valid `A` records exist.
    pub async fn resolve_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, String> {
        let txid = NEXT_TXID.fetch_add(1, Ordering::Relaxed);
        let query = encode_a_query(txid, domain)?;

        let mut last_err = "no nameservers configured".to_string();
        for &ns in &self.nameservers {
            match timeout(self.lookup_timeout, query_one(ns, txid, &query)).await {
                Ok(Ok(ips)) if !ips.is_empty() => return Ok(ips),
                Ok(Ok(_)) => last_err = format!("no A records from {ns}"),
                Ok(Err(e)) => last_err = format!("{ns}: {e}"),
                Err(_) => last_err = format!("{ns}: dns timeout"),
            }
        }
        Err(last_err)
    }
}

pub fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(addr_str) = parts.next()
            && let Ok(ip) = addr_str.parse::<Ipv4Addr>()
        {
            out.push(SocketAddr::V4(SocketAddrV4::new(ip, 53)));
        }
    }
    out
}

pub fn encode_a_query(txid: u16, domain: &str) -> Result<Vec<u8>, String> {
    let d = domain.trim_end_matches('.');
    if d.is_empty() || d.len() > 253 {
        return Err("invalid domain length".into());
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in '{domain}'"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(buf)
}

async fn query_one(ns: SocketAddr, txid: u16, query: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    sock.connect(ns)
        .await
        .map_err(|e| format!("udp connect: {e}"))?;
    sock.send(query)
        .await
        .map_err(|e| format!("udp send: {e}"))?;

    let mut resp = [0u8; 4096];
    let n = sock
        .recv(&mut resp)
        .await
        .map_err(|e| format!("udp recv: {e}"))?;
    let packet = &resp[..n];
    if packet.len() >= 12 && (packet[2] & 0x02) != 0 {
        // TC=1 (truncated): retry over TCP.
        return query_tcp(ns, txid, query).await;
    }
    parse_a_response(txid, packet)
}

async fn query_tcp(ns: SocketAddr, txid: u16, query: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    let mut stream = TcpStream::connect(ns)
        .await
        .map_err(|e| format!("tcp connect: {e}"))?;
    let qlen = u16::try_from(query.len()).map_err(|_| "query too large".to_string())?;
    stream
        .write_all(&qlen.to_be_bytes())
        .await
        .map_err(|e| format!("tcp write len: {e}"))?;
    stream
        .write_all(query)
        .await
        .map_err(|e| format!("tcp write: {e}"))?;
    let mut rlen_buf = [0u8; 2];
    stream
        .read_exact(&mut rlen_buf)
        .await
        .map_err(|e| format!("tcp read len: {e}"))?;
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    if !(12..=16384).contains(&rlen) {
        return Err(format!("invalid tcp dns response length {rlen}"));
    }
    let mut buf = vec![0u8; rlen];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("tcp read: {e}"))?;
    parse_a_response(txid, &buf)
}

pub fn parse_a_response(expected_txid: u16, msg: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    if msg.len() < 12 {
        return Err("dns packet shorter than header".into());
    }
    let txid = u16::from_be_bytes([msg[0], msg[1]]);
    if txid != expected_txid {
        return Err("dns txid mismatch".into());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 {
        return Err("dns QR bit unset".into());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("dns rcode={rcode}"));
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(msg, pos)?;
        if pos + 4 > msg.len() {
            return Err("truncated dns question".into());
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(msg, pos)?;
        if pos + 10 > msg.len() {
            return Err("truncated dns answer".into());
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return Err("truncated dns rdata".into());
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(
                msg[pos],
                msg[pos + 1],
                msg[pos + 2],
                msg[pos + 3],
            ));
        }
        pos += rdlen;
    }
    Ok(ips)
}

fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut steps = 0;
    loop {
        if pos >= msg.len() {
            return Err("truncated dns name".into());
        }
        let len = msg[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 2 > msg.len() {
                return Err("truncated dns pointer".into());
            }
            return Ok(pos + 2);
        }
        if (len & 0xc0) != 0 {
            return Err("invalid dns label flags".into());
        }
        pos += 1 + (len as usize);
        steps += 1;
        if steps > 128 {
            return Err("dns name too deep".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resolv_conf_ipv4_only() {
        let cfg = "# comment\nnameserver ::1\nnameserver 10.10.30.1 # br\nnameserver 1.1.1.1\n";
        let ns = parse_resolv_conf(cfg);
        assert_eq!(
            ns,
            vec![
                "10.10.30.1:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn encodes_and_parses_a_record() {
        let q = encode_a_query(0x4242, "example.com").unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[7] = 1; // ANCOUNT=1
        // Answer: pointer to offset 12, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 93.184.216.34
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        let ips = parse_a_response(0x4242, &resp).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }
}
