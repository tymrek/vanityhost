//! Configuration and secret loading for `ircbot` (read once before Landlock).

use serde::{Deserialize, Deserializer};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

fn de_string_or_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match OneOrMany::deserialize(d)? {
        OneOrMany::Many(v) => Ok(v),
        OneOrMany::One(s) => Ok(s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect()),
    }
}

fn de_bool_flexible<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrStr {
        B(bool),
        S(String),
    }
    match BoolOrStr::deserialize(d)? {
        BoolOrStr::B(b) => Ok(b),
        BoolOrStr::S(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" | "" => Ok(false),
            other => Err(serde::de::Error::custom(format!("invalid bool '{other}'"))),
        },
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    pub znc_host: Ipv4Addr,
    #[serde(default = "default_znc_port")]
    pub znc_port: u16,
    pub fetch_addr: SocketAddr,
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    pub nick: String,
    #[serde(deserialize_with = "de_string_or_vec")]
    pub channels: Vec<String>,
    #[serde(default, deserialize_with = "de_string_or_vec")]
    pub operator_accounts: Vec<String>,
    #[serde(default, deserialize_with = "de_string_or_vec")]
    pub ignore_nicks: Vec<String>,
    #[serde(default = "default_seen_retention_days")]
    pub seen_retention_days: u64,
    #[serde(default, deserialize_with = "de_bool_flexible")]
    pub seen_store_snippet: bool,
    #[serde(default = "default_memo_ttl_days")]
    pub memo_ttl_days: u64,
    #[serde(default = "default_true", deserialize_with = "de_bool_flexible")]
    pub url_titles_enabled: bool,
    #[serde(default = "default_max_urls")]
    pub max_urls_per_message: usize,
    /// Optional read-only reply for `!discord`. Empty disables the command.
    #[serde(default)]
    pub discord_link: String,
}

fn default_znc_port() -> u16 {
    6697
}
fn default_db_path() -> PathBuf {
    PathBuf::from("/var/lib/ircbot/bot.db")
}
fn default_seen_retention_days() -> u64 {
    180
}
fn default_memo_ttl_days() -> u64 {
    30
}
fn default_true() -> bool {
    true
}
fn default_max_urls() -> usize {
    1
}

impl BotConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.nick.is_empty()
            || self.nick.len() > 32
            || self
                .nick
                .bytes()
                .any(|b| b <= 0x20 || b == b':' || b == b'!' || b == b'@')
        {
            return Err(format!("invalid IRC nick '{}'", self.nick));
        }
        if self.channels.is_empty() {
            return Err("channels must contain at least one channel".into());
        }
        for ch in &self.channels {
            if !ch.starts_with('#') || ch.bytes().any(|b| b <= 0x20 || b == b',') {
                return Err(format!("invalid IRC channel '{ch}'"));
            }
        }
        if self.max_urls_per_message > 3 {
            return Err("max_urls_per_message must be <= 3".into());
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub znc_user: String,
    pub znc_network: String,
    pub znc_password: String,
    pub znc_cert_sha256: String,
}

impl AuthConfig {
    pub fn parsed_cert_sha256(&self) -> Result<[u8; 32], String> {
        parse_sha256_hex(&self.znc_cert_sha256)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.znc_user.is_empty() || self.znc_network.is_empty() || self.znc_password.is_empty() {
            return Err("znc_user, znc_network, and znc_password must be non-empty".into());
        }
        for (name, val) in [
            ("znc_user", &self.znc_user),
            ("znc_network", &self.znc_network),
            ("znc_password", &self.znc_password),
        ] {
            if val.contains('\r') || val.contains('\n') {
                return Err(format!("{name} must not contain CR/LF"));
            }
        }
        let _ = self.parsed_cert_sha256()?;
        Ok(())
    }
}

pub fn parse_sha256_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let clean: String = hex_str
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("znc_cert_sha256 must be 64 hex characters".into());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[2 * i..2 * i + 2], 16)
            .map_err(|_| "invalid hex byte in znc_cert_sha256".to_string())?;
    }
    Ok(out)
}
