//! `ircbot-fetch`: stateless URL title & YouTube oEmbed fetcher running on `private:ircbot`.
//!
//! Security model:
//! - Holds zero ZNC credentials, zero SQLite DB, zero channel/nick context.
//! - Binds exact `listen_addr` pre-sandbox; allows IPC strictly from `allow_peer_ip`
//!   (topology-enforced via `table bridge isolate` on `vhpircbot`, no extra keys).
//! - Activates Landlock (empty filesystem ruleset + TCP connect 80/443 only) + seccomp-bpf
//!   before accepting any IPC request.

mod dns;
mod fetch;
mod html;

use dns::StubResolver;
use fetch::Fetcher;
use ircbot_proto::ipc::{FetchRequest, FetchResponse, read_frame, write_frame};
use ircbot_proto::sandbox::{SandboxMode, SandboxProfile, apply_sandbox};
use ircbot_proto::ssrf::{IpPolicy, Ipv4Cidr};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

const MAX_CONCURRENT: usize = 8;
const IPC_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchConfig {
    listen_addr: SocketAddr,
    allow_peer_ip: Ipv4Addr,
    #[serde(default = "default_user_agent")]
    user_agent: String,
    #[serde(default)]
    blocked_cidrs: Vec<String>,
    #[serde(default)]
    allow_test_cidrs: Vec<String>,
    #[serde(default = "default_resolv_conf")]
    resolv_conf: String,
}

fn default_user_agent() -> String {
    "ircbot/0.1".into()
}

fn default_resolv_conf() -> String {
    "/etc/resolv.conf".into()
}

fn main() {
    let mut cfg_path = "/etc/ircbot-fetch/fetch.toml".to_string();
    let mut check_only = false;
    let mut sandbox_mode = SandboxMode::Strict;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                cfg_path = args.next().unwrap_or_else(|| {
                    eprintln!("--config requires a path");
                    std::process::exit(2);
                });
            }
            "--check-config" => check_only = true,
            "--linux-sandbox" => {
                let v = args.next().unwrap_or_else(|| {
                    eprintln!("--linux-sandbox requires strict|log|off");
                    std::process::exit(2);
                });
                sandbox_mode = SandboxMode::parse(&v).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(2);
                });
            }
            "--version" => {
                println!("ircbot-fetch {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let raw = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
        eprintln!("failed to read config {cfg_path}: {e}");
        std::process::exit(2);
    });
    let cfg: FetchConfig = toml::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("invalid config {cfg_path}: {e}");
        std::process::exit(2);
    });

    if cfg.listen_addr.ip().is_unspecified() {
        eprintln!("listen_addr must be a specific IPv4 address, never 0.0.0.0");
        std::process::exit(2);
    }

    let blocked_cidrs: Vec<Ipv4Cidr> = cfg
        .blocked_cidrs
        .iter()
        .map(|s| {
            Ipv4Cidr::parse(s).unwrap_or_else(|e| {
                eprintln!("blocked_cidrs: {e}");
                std::process::exit(2);
            })
        })
        .collect();
    let allow_test_cidrs: Vec<Ipv4Cidr> = cfg
        .allow_test_cidrs
        .iter()
        .map(|s| {
            Ipv4Cidr::parse(s).unwrap_or_else(|e| {
                eprintln!("allow_test_cidrs: {e}");
                std::process::exit(2);
            })
        })
        .collect();

    if check_only {
        println!("ircbot-fetch config ok");
        return;
    }

    // Load /etc/resolv.conf BEFORE Landlock drops all filesystem access.
    let resolver = StubResolver::from_resolv_conf(&cfg.resolv_conf).unwrap_or_else(|e| {
        eprintln!("resolver init failed: {e}");
        std::process::exit(1);
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime");

    rt.block_on(async move {
        // Bind IPC socket BEFORE Landlock/seccomp forbid bind/listen.
        let listener = TcpListener::bind(cfg.listen_addr).await.unwrap_or_else(|e| {
            eprintln!("bind {} failed: {e}", cfg.listen_addr);
            std::process::exit(1);
        });

        let sb_line = apply_sandbox(sandbox_mode, SandboxProfile::Fetch, None, &[80, 443])
            .unwrap_or_else(|e| {
                eprintln!("sandbox failed: {e}");
                std::process::exit(1);
            });
        eprintln!("{sb_line}");

        let fetcher = Arc::new(Fetcher::new(
            resolver,
            IpPolicy {
                blocked_cidrs,
                allow_test_cidrs,
            },
            cfg.user_agent,
        ));
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT));
        let allow_peer = IpAddr::V4(cfg.allow_peer_ip);

        loop {
            let (mut stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("IPC-ACCEPT-ERR err={e}");
                    continue;
                }
            };
            if peer.ip() != allow_peer {
                eprintln!("IPC-DENIED peer={}", peer.ip());
                drop(stream);
                continue;
            }
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let fetcher = Arc::clone(&fetcher);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(IPC_TIMEOUT, async move {
                    if let Ok(req) = read_frame::<_, FetchRequest>(&mut stream).await {
                        let outcome = fetcher.fetch(req.id, &req.url).await;
                        let resp = FetchResponse {
                            id: req.id,
                            outcome,
                        };
                        let _ = write_frame(&mut stream, &resp).await;
                    }
                })
                .await;
            });
        }
    });
}
