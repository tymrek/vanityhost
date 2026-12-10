//! Pure-Rust RFC 1035 IPv4 `A`-record stub resolver.
//!
//! Reads `/etc/resolv.conf` once at startup before Landlock drops all filesystem
//! access, enforces IPv4-only `A` lookups, and never calls glibc `getaddrinfo`
//! (eliminating `libnss_*` dlopen and post-sandbox file reads).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// Answer records parsed at most (a larger answer is refused, not truncated).
pub const MAX_ANSWERS: usize = 32;
/// A records returned at most.
pub const MAX_ADDRS: usize = 8;
/// CNAME hops followed at most from the question name.
pub const MAX_CNAME_CHAIN: usize = 8;

/// A fresh 16-bit transaction ID from the kernel CSPRNG (getrandom(2), allowed by the sandbox).
fn random_txid() -> Result<u16, String> {
    let mut b = [0u8; 2];
    getrandom::getrandom(&mut b).map_err(|e| format!("getrandom: {e}"))?;
    Ok(u16::from_ne_bytes(b))
}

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
    /// Every attempt uses a fresh random ID and a fresh socket (a kernel-chosen random source
    /// port); a reply counts only if it comes from the nameserver queried (connected socket),
    /// carries that ID and echoes the question exactly.
    pub async fn resolve_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, String> {
        let mut last_err = "no nameservers configured".to_string();
        for &ns in &self.nameservers {
            let txid = random_txid()?;
            let query = encode_a_query(txid, domain)?;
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
    // port 0: the kernel picks a random ephemeral source port (net.ipv4.ip_local_port_range)
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    // connected: the kernel drops datagrams from any other address or port
    sock.connect(ns)
        .await
        .map_err(|e| format!("udp connect: {e}"))?;
    sock.send(query)
        .await
        .map_err(|e| format!("udp send: {e}"))?;

    let mut resp = [0u8; 4096];
    // a datagram that isn't the answer (wrong ID, wrong question) is dropped and we keep
    // waiting: a spoofer can't end the lookup early (the caller's timeout bounds the wait)
    let mut ignored = 0u32;
    loop {
        let n = sock
            .recv(&mut resp)
            .await
            .map_err(|e| format!("udp recv: {e}"))?;
        let packet = &resp[..n];
        match check_header(txid, query, packet) {
            Ok(true) => return query_tcp(ns, txid, query).await, // TC=1: retry over TCP
            Ok(false) => return parse_a_response(txid, query, packet),
            Err(_) => {
                ignored += 1;
                if ignored > 16 {
                    return Err("too many mismatched dns replies".into());
                }
            }
        }
    }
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
    if check_header(txid, query, &buf)? {
        return Err("truncated dns reply over tcp".into());
    }
    parse_a_response(txid, query, &buf)
}

/// The reply's header and question match the query: ID, QR=1, opcode 0, one question that is
/// byte for byte ours (names compared case-insensitively). Ok(true) when TC is set.
pub fn check_header(expected_txid: u16, query: &[u8], msg: &[u8]) -> Result<bool, String> {
    if msg.len() < 12 {
        return Err("dns packet shorter than header".into());
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != expected_txid {
        return Err("dns txid mismatch".into());
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 {
        return Err("dns QR bit unset".into());
    }
    if (flags >> 11) & 0xf != 0 {
        return Err("dns opcode not QUERY".into());
    }
    if u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return Err("dns reply without exactly one question".into());
    }
    // our question is everything after the 12-byte header of the query
    let q = &query[12..];
    if msg.len() < 12 + q.len() || !msg[12..12 + q.len()].eq_ignore_ascii_case(q) {
        return Err("dns question mismatch".into());
    }
    Ok((flags & 0x0200) != 0)
}

/// The A records for the question's name, following CNAMEs from it (at most MAX_CNAME_CHAIN
/// hops); records for any other owner are ignored. Refuses more than MAX_ANSWERS answers.
pub fn parse_a_response(expected_txid: u16, query: &[u8], msg: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    if check_header(expected_txid, query, msg)? {
        return Err("truncated dns reply".into());
    }
    let rcode = u16::from_be_bytes([msg[2], msg[3]]) & 0x000f;
    if rcode != 0 {
        return Err(format!("dns rcode={rcode}"));
    }
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if ancount > MAX_ANSWERS {
        return Err(format!("dns reply with {ancount} answers (cap {MAX_ANSWERS})"));
    }
    let (qname, mut pos) = read_name(msg, 12)?;
    pos += 4; // QTYPE, QCLASS (checked equal to ours)

    // (owner, type, rdata name for CNAME / address for A)
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut addrs: Vec<(String, Ipv4Addr)> = Vec::new();
    for _ in 0..ancount {
        let (owner, p) = read_name(msg, pos)?;
        pos = p;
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
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            addrs.push((owner, Ipv4Addr::new(msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3])));
        } else if rclass == 1 && rtype == 5 {
            let (target, end) = read_name(msg, pos)?;
            if end > pos + rdlen {
                return Err("dns CNAME overruns its rdata".into());
            }
            cnames.push((owner, target));
        }
        pos += rdlen;
    }

    // the chain from the question's name
    let mut name = qname;
    let mut hops = 0;
    loop {
        let here: Vec<Ipv4Addr> = addrs.iter().filter(|(o, _)| *o == name).map(|(_, a)| *a).collect();
        if !here.is_empty() {
            return Ok(here.into_iter().take(MAX_ADDRS).collect());
        }
        match cnames.iter().find(|(o, _)| *o == name) {
            Some((_, t)) => {
                hops += 1;
                if hops > MAX_CNAME_CHAIN {
                    return Err(format!("dns CNAME chain longer than {MAX_CNAME_CHAIN}"));
                }
                name = t.clone();
            }
            None => return Ok(Vec::new()),
        }
    }
}

/// A (possibly compressed) name at POS: (lowercase dotted name, the position after it in the
/// record). Pointers must point backwards (no loops), at most 16 jumps, 255 octets in all.
fn read_name(msg: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    let mut name = String::new();
    let mut octets = 0usize;
    loop {
        let len = *msg.get(pos).ok_or("truncated dns name")? as usize;
        if len == 0 {
            return Ok((name, end.unwrap_or(pos + 1)));
        }
        match len & 0xc0 {
            0xc0 => {
                let lo = *msg.get(pos + 1).ok_or("truncated dns pointer")? as usize;
                let target = ((len & 0x3f) << 8) | lo;
                if target >= pos {
                    return Err("dns pointer not backwards".into());
                }
                end.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > 16 {
                    return Err("dns name: too many pointers".into());
                }
                pos = target;
            }
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + len).ok_or("truncated dns label")?;
                octets += len + 1;
                if octets > 255 {
                    return Err("dns name longer than 255 octets".into());
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
                pos += 1 + len;
            }
            _ => return Err("invalid dns label flags".into()),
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
        let ips = parse_a_response(0x4242, &q, &resp).unwrap();
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    fn reply(q: &[u8], answers: &[&[u8]]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for a in answers {
            r.extend_from_slice(a);
        }
        r
    }
    // owner = the question name (pointer to 12)
    const A_Q: &[u8] = &[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34];

    #[test]
    fn refuses_wrong_id_question_and_flags() {
        let q = encode_a_query(0x4242, "example.com").unwrap();
        let r = reply(&q, &[A_Q]);
        assert!(parse_a_response(0x4243, &q, &r).is_err(), "another ID");
        let other = encode_a_query(0x4242, "example.org").unwrap();
        assert!(parse_a_response(0x4242, &other, &r).is_err(), "another question");
        let mut upper = r.clone();
        upper[13] = b'E'; // 0x20 case: the same name
        assert!(parse_a_response(0x4242, &q, &upper).is_ok());
        let mut tc = r.clone();
        tc[2] |= 0x02;
        assert_eq!(check_header(0x4242, &q, &tc), Ok(true), "TC seen");
        assert!(parse_a_response(0x4242, &q, &tc).is_err(), "a truncated reply is never parsed");
        let mut two = r.clone();
        two[5] = 2;
        assert!(parse_a_response(0x4242, &q, &two).is_err(), "two questions");
    }

    #[test]
    fn a_records_only_for_the_question_or_its_cname_chain() {
        let q = encode_a_query(7, "example.com").unwrap();
        // an A record for another owner ("evil" + pointer to "com" at 12+8): ignored
        let other: &[u8] = &[4, b'e', b'v', b'i', b'l', 0xc0, 20, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1];
        assert_eq!(parse_a_response(7, &q, &reply(&q, &[other])).unwrap(), Vec::<Ipv4Addr>::new());
        // CNAME example.com -> www.example.com, then its A record (owner www + pointer to 12)
        let cname: &[u8] = &[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'w', b'w', b'w', 0xc0, 0x0c];
        let a_www: &[u8] = &[3, b'w', b'w', b'w', 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 1];
        let got = parse_a_response(7, &q, &reply(&q, &[other, cname, a_www])).unwrap();
        assert_eq!(got, vec![Ipv4Addr::new(198, 51, 100, 1)]);
    }

    #[test]
    fn caps_answers_chains_and_pointer_loops() {
        let q = encode_a_query(9, "example.com").unwrap();
        let many: Vec<&[u8]> = vec![A_Q; MAX_ANSWERS + 1];
        assert!(parse_a_response(9, &q, &reply(&q, &many)).is_err(), "too many answers");
        // a CNAME loop example.com -> example.com: the chain cap ends it
        let selfloop: &[u8] = &[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c];
        assert!(parse_a_response(9, &q, &reply(&q, &[selfloop])).is_err(), "CNAME loop");
        // a pointer to itself
        let mut r = reply(&q, &[]);
        r[7] = 1;
        let at = r.len() as u16;
        r.extend_from_slice(&[0xc0 | (at >> 8) as u8, at as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(parse_a_response(9, &q, &r).is_err(), "pointer loop");
    }

    #[test]
    fn transaction_ids_are_random() {
        let ids: std::collections::HashSet<u16> = (0..64).map(|_| random_txid().unwrap()).collect();
        assert!(ids.len() > 56, "{} distinct of 64", ids.len());
    }
}
