//! `ircbot`: sandboxed IRCv3 bot connecting strictly to ZNC over TLS on `backnet`.
//!
//! Security model:
//! - Reads `/etc/ircbot/ircbot.toml` and `/etc/ircbot/auth.toml` (`0600 ircbot:ircbot`)
//!   and opens SQLite `/var/lib/ircbot/bot.db` BEFORE activating Landlock + seccomp-bpf.
//! - Post-sandbox Landlock allows RW ONLY inside `/var/lib/ircbot` and TCP connect ONLY
//!   to `znc_port` (6697) and `fetch_addr.port()` (9100). Zero internet egress, zero DNS.

mod bot;
mod config;
mod db;
mod irc;
mod rate;

use bot::{BotAction, BotState, query_fetcher, unix_now};
use config::{AuthConfig, BotConfig};
use db::BotDb;
use irc::{build_pinned_tls_config, connect_znc_tls, format_irc_line, parse_irc_line};
use ircbot_proto::sandbox::{SandboxMode, SandboxProfile, apply_sandbox};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::time::interval;

fn main() {
    let mut cfg_path = "/etc/ircbot/ircbot.toml".to_string();
    let mut auth_path = "/etc/ircbot/auth.toml".to_string();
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
            "--auth" => {
                auth_path = args.next().unwrap_or_else(|| {
                    eprintln!("--auth requires a path");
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
                println!("ircbot {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let cfg_raw = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
        eprintln!("failed to read config {cfg_path}: {e}");
        std::process::exit(2);
    });
    let cfg: BotConfig = toml::from_str(&cfg_raw).unwrap_or_else(|e| {
        eprintln!("invalid config {cfg_path}: {e}");
        std::process::exit(2);
    });
    cfg.validate().unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(2);
    });

    if check_only {
        println!("ircbot config ok");
        return;
    }

    let auth_raw = std::fs::read_to_string(&auth_path).unwrap_or_else(|e| {
        eprintln!("failed to read auth {auth_path}: {e}");
        std::process::exit(2);
    });
    let auth: AuthConfig = toml::from_str(&auth_raw).unwrap_or_else(|e| {
        eprintln!("invalid auth {auth_path}: {e}");
        std::process::exit(2);
    });
    auth.validate().unwrap_or_else(|e| {
        eprintln!("auth error: {e}");
        std::process::exit(2);
    });

    let cert_sha256 = auth.parsed_cert_sha256().expect("validated cert sha256");
    let db = BotDb::open(&cfg.db_path).unwrap_or_else(|e| {
        eprintln!("database init failed: {e}");
        std::process::exit(1);
    });
    let db_dir = cfg
        .db_path
        .parent()
        .unwrap_or_else(|| Path::new("/var/lib/ircbot"));

    // The runtime before the sandbox: building it calls epoll_create1 (and eventfd2), which the
    // strict seccomp filter doesn't allow; afterwards it only uses epoll_ctl/epoll_pwait.
    // (Round 13 lab: built after the filter, the bot was killed at its first syscall, SIGSYS.)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime");

    let sb_line = apply_sandbox(
        sandbox_mode,
        SandboxProfile::Bot,
        Some(db_dir),
        &[cfg.znc_port, cfg.fetch_addr.port()],
    )
    .unwrap_or_else(|e| {
        eprintln!("sandbox failed: {e}");
        std::process::exit(1);
    });
    eprintln!("{sb_line}");

    let tls_config = build_pinned_tls_config(cert_sha256);

    rt.block_on(async move {
        let mut state = BotState::new(cfg, db, Instant::now());
        let mut attempt: u64 = 0;
        let mut backoff_s: u64 = 5;

        loop {
            match connect_znc_tls(state.cfg.znc_host, state.cfg.znc_port, tls_config.clone()).await
            {
                Ok(stream) => {
                    attempt = 0;
                    backoff_s = 5;
                    eprintln!(
                        "ZNC-CONNECTED host={} port={} cert_pinned=true",
                        state.cfg.znc_host, state.cfg.znc_port
                    );
                    let reason = run_session(&mut state, &auth, stream).await;
                    state.stats.reconnects += 1;
                    attempt += 1;
                    eprintln!(
                        "ZNC-DISCONNECT reason={reason} attempt={attempt} backoff_s={backoff_s}"
                    );
                }
                Err(err) => {
                    state.stats.reconnects += 1;
                    attempt += 1;
                    eprintln!(
                        "ZNC-CONNECT-FAIL reason={} attempt={attempt} backoff_s={backoff_s}",
                        err.replace(' ', "_")
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(backoff_s)).await;
            backoff_s = (backoff_s * 2).min(60);
        }
    });
}

async fn run_session(
    state: &mut BotState,
    auth: &AuthConfig,
    stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> &'static str {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();

    let pass_val = format!("{}/{}:{}", auth.znc_user, auth.znc_network, auth.znc_password);
    let reg_lines = [
        "CAP REQ :account-tag account-notify extended-join server-time\r\n".to_string(),
        format!("PASS :{pass_val}\r\n"),
        format!("NICK {}\r\n", state.cfg.nick),
        format!("USER {} 0 * :{}\r\n", state.cfg.nick, state.cfg.nick),
    ];
    for line in &reg_lines {
        if writer.write_all(line.as_bytes()).await.is_err() {
            return "write_reg";
        }
    }

    let mut flush_tick = interval(Duration::from_millis(250));
    let mut stats_tick = interval(Duration::from_secs(3600));
    let mut maint_tick = interval(Duration::from_secs(6 * 3600));
    // Skip immediate initial ticks for stats & maintenance.
    stats_tick.tick().await;
    maint_tick.tick().await;

    loop {
        tokio::select! {
            line_res = lines.next_line() => {
                match line_res {
                    Ok(Some(raw)) => {
                        let Some(msg) = parse_irc_line(&raw) else { continue };
                        let now = Instant::now();
                        let actions = state.handle_message(&msg, now, unix_now());
                        for act in actions {
                            match act {
                                BotAction::SendRaw(wire) => {
                                    if writer.write_all(wire.as_bytes()).await.is_err() {
                                        return "write_err";
                                    }
                                }
                                BotAction::Reply(rep) => {
                                    state.queue.push(rep);
                                }
                                BotAction::FetchUrl { id, channel, url } => {
                                    if let Some(outcome) = query_fetcher(state.cfg.fetch_addr, id, url).await
                                        && let Some(rep) = state.format_fetch_reply(&channel, outcome, Instant::now())
                                    {
                                        state.queue.push(rep);
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => return "eof",
                    Err(_) => return "read_err",
                }
            }
            _ = flush_tick.tick() => {
                if let Some(rep) = state.queue.pop_ready(Instant::now())
                    && let Ok(wire) = format_irc_line("PRIVMSG", &[&rep.target], Some(&rep.text))
                    && writer.write_all(wire.as_bytes()).await.is_err()
                {
                    return "write_err";
                }
            }
            _ = stats_tick.tick() => {
                eprintln!("{}", state.format_stats_line(unix_now()));
            }
            _ = maint_tick.tick() => {
                let _ = state.db.maintain(unix_now(), state.cfg.seen_retention_days);
            }
        }
    }
}
