//! Bot state machine, command dispatch, anti-loop guards, operator auth, and fake-ZNC test.

use crate::config::BotConfig;
use crate::db::{BotDb, MemoAddError};
use crate::irc::{IrcMessage, format_irc_line, irc_lower, parse_iso_utc_epoch};
use crate::rate::{OutboundQueue, OutboundReply, RateLimiter};
use ircbot_proto::ipc::{FetchKind, FetchOutcome, FetchRequest, FetchResponse, read_frame, write_frame};
use ircbot_proto::sanitize::{extract_urls, sanitize_irc_text};
use ircbot_proto::ssrf::canonical_url_key;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use time::macros::format_description;
use tokio::net::TcpStream;
use tokio::time::timeout;

const FETCH_IPC_TIMEOUT: Duration = Duration::from_secs(7);

#[derive(Debug, Default, Clone)]
pub struct BotStats {
    pub titles_ok: u64,
    pub youtube_ok: u64,
    pub fetch_refused: u64,
    pub seen_queries: u64,
    pub memos_delivered: u64,
    pub reconnects: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotAction {
    SendRaw(String),
    Reply(OutboundReply),
    FetchUrl {
        id: u64,
        channel: String,
        url: String,
    },
}

pub struct BotState {
    pub cfg: BotConfig,
    pub db: BotDb,
    pub rate: RateLimiter,
    pub queue: OutboundQueue,
    pub stats: BotStats,
    pub started_at: Instant,
    /// Tracked nick_lower -> verified IRCv3 account name (populated by extended-join / account-notify / account-tag).
    nick_accounts: HashMap<String, String>,
    /// Channel lower -> mute expiration Instant.
    muted_until: HashMap<String, Instant>,
    /// Channels currently joined (lowercased).
    pub joined: HashSet<String>,
    /// Static ignore set from config (lowercased).
    static_ignores: HashSet<String>,
    /// Operator account set (lowercased).
    op_accounts: HashSet<String>,
    next_fetch_id: u64,
}

impl BotState {
    pub fn new(cfg: BotConfig, db: BotDb, now: Instant) -> Self {
        let static_ignores = cfg.ignore_nicks.iter().map(|n| irc_lower(n)).collect();
        let op_accounts = cfg
            .operator_accounts
            .iter()
            .map(|a| a.to_ascii_lowercase())
            .collect();
        Self {
            cfg,
            db,
            rate: RateLimiter::new(),
            queue: OutboundQueue::new(now),
            stats: BotStats::default(),
            started_at: now,
            nick_accounts: HashMap::new(),
            muted_until: HashMap::new(),
            joined: HashSet::new(),
            static_ignores,
            op_accounts,
            next_fetch_id: 1,
        }
    }

    pub fn format_stats_line(&self, unix_now: i64) -> String {
        let pending = self
            .db
            .counts(unix_now)
            .map(|c| c.pending_memos)
            .unwrap_or(0);
        format!(
            "STATS period=1h titles_ok={} youtube_ok={} fetch_refused={} seen={} memos_delivered={} memos_pending={} reconnects={}",
            self.stats.titles_ok,
            self.stats.youtube_ok,
            self.stats.fetch_refused,
            self.stats.seen_queries,
            self.stats.memos_delivered,
            pending,
            self.stats.reconnects
        )
    }

    pub fn handle_message(
        &mut self,
        msg: &IrcMessage,
        now: Instant,
        unix_now: i64,
    ) -> Vec<BotAction> {
        let mut actions = Vec::new();

        // Update tracked account from IRCv3 @account tag whenever present.
        if let Some(nick) = msg.nick() {
            let nl = irc_lower(nick);
            if let Some(acct) = msg.tag("account") {
                if acct == "*" || acct.is_empty() {
                    self.nick_accounts.remove(&nl);
                } else {
                    self.nick_accounts.insert(nl, acct.to_ascii_lowercase());
                }
            }
        }

        match msg.command.as_str() {
            "PING" => {
                let token = msg.params.first().map(String::as_str).unwrap_or("");
                if let Ok(line) = format_irc_line("PONG", &[], Some(token)) {
                    actions.push(BotAction::SendRaw(line));
                }
            }
            "CAP" => {
                // CAP * ACK :... or CAP * NAK :... -> complete capability negotiation
                if matches!(msg.params.get(1).map(String::as_str), Some("ACK" | "NAK"))
                    && let Ok(line) = format_irc_line("CAP", &["END"], None)
                {
                    actions.push(BotAction::SendRaw(line));
                }
            }
            "001" => {
                // Registered on ZNC/IRC: join configured channels.
                for ch in &self.cfg.channels {
                    if let Ok(line) = format_irc_line("JOIN", &[ch], None) {
                        actions.push(BotAction::SendRaw(line));
                    }
                    self.joined.insert(irc_lower(ch));
                }
            }
            "ACCOUNT" => {
                if let (Some(nick), Some(acct)) = (msg.nick(), msg.params.first()) {
                    let nl = irc_lower(nick);
                    if acct == "*" || acct.is_empty() {
                        self.nick_accounts.remove(&nl);
                    } else {
                        self.nick_accounts.insert(nl, acct.to_ascii_lowercase());
                    }
                }
            }
            "JOIN" => {
                if let (Some(nick), Some(chan)) = (msg.nick(), msg.params.first()) {
                    let nl = irc_lower(nick);
                    let ch_lower = irc_lower(chan);
                    // extended-join: JOIN #chan <account> :<realname>
                    if let Some(acct) = msg.params.get(1) {
                        if acct == "*" || acct.is_empty() {
                            self.nick_accounts.remove(&nl);
                        } else {
                            self.nick_accounts
                                .insert(nl.clone(), acct.to_ascii_lowercase());
                        }
                    }
                    if nl == irc_lower(&self.cfg.nick) {
                        self.joined.insert(ch_lower);
                        return actions;
                    }
                    if self.is_playback(msg, unix_now) {
                        return actions;
                    }
                    let _ = self.db.record_seen(&ch_lower, &nl, nick, unix_now, "join", "");
                    self.deliver_memos(&ch_lower, chan, &nl, nick, now, unix_now, &mut actions);
                }
            }
            "PART" => {
                if let (Some(nick), Some(chan)) = (msg.nick(), msg.params.first()) {
                    let nl = irc_lower(nick);
                    if nl != irc_lower(&self.cfg.nick) && !self.is_playback(msg, unix_now) {
                        let _ = self
                            .db
                            .record_seen(&irc_lower(chan), &nl, nick, unix_now, "part", "");
                    }
                }
            }
            "QUIT" => {
                if let Some(nick) = msg.nick() {
                    let nl = irc_lower(nick);
                    self.nick_accounts.remove(&nl);
                    if nl != irc_lower(&self.cfg.nick) && !self.is_playback(msg, unix_now) {
                        for ch in &self.joined {
                            let _ = self.db.record_seen(ch, &nl, nick, unix_now, "quit", "");
                        }
                    }
                }
            }
            "NICK" => {
                if let (Some(old), Some(new_nick)) = (msg.nick(), msg.params.first()) {
                    let old_l = irc_lower(old);
                    let new_l = irc_lower(new_nick);
                    if let Some(acct) = self.nick_accounts.remove(&old_l) {
                        self.nick_accounts.insert(new_l.clone(), acct);
                    }
                    if old_l != irc_lower(&self.cfg.nick) && !self.is_playback(msg, unix_now) {
                        for ch in &self.joined {
                            let _ = self
                                .db
                                .record_seen(ch, &new_l, new_nick, unix_now, "nick", "");
                        }
                    }
                }
            }
            "PRIVMSG" => {
                self.handle_privmsg(msg, now, unix_now, &mut actions);
            }
            // RFC 1459: never reply to NOTICE.
            _ => {}
        }

        actions
    }

    fn is_playback(&self, msg: &IrcMessage, unix_now: i64) -> bool {
        msg.tag("time")
            .and_then(parse_iso_utc_epoch)
            .is_some_and(|t| unix_now.saturating_sub(t) > 30)
    }

    fn is_ignored_nick(&self, nick_lower: &str) -> bool {
        self.static_ignores.contains(nick_lower)
            || self.db.is_ignored(nick_lower).unwrap_or(false)
    }

    fn is_muted(&mut self, ch_lower: &str, now: Instant) -> bool {
        if let Some(&until) = self.muted_until.get(ch_lower) {
            if now < until {
                return true;
            }
            self.muted_until.remove(ch_lower);
        }
        false
    }

    fn verified_account(&self, msg: &IrcMessage, nick_lower: &str) -> Option<String> {
        if let Some(acct) = msg.tag("account") {
            if acct != "*" && !acct.is_empty() {
                return Some(acct.to_ascii_lowercase());
            }
            return None;
        }
        self.nick_accounts.get(nick_lower).cloned()
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_memos(
        &mut self,
        ch_lower: &str,
        chan_display: &str,
        nick_lower: &str,
        nick_display: &str,
        now: Instant,
        unix_now: i64,
        actions: &mut Vec<BotAction>,
    ) {
        if let Ok((delivered, remaining)) = self.db.pop_memos(ch_lower, nick_lower, unix_now) {
            for (idx, memo) in delivered.iter().enumerate() {
                let ago = format_age(unix_now.saturating_sub(memo.created_at));
                let suffix = if idx + 1 == delivered.len() && remaining > 0 {
                    format!(" (+{remaining} more; speak again)")
                } else {
                    String::new()
                };
                let text = format!(
                    "{nick_display}: memo from {} ({ago}): {}{suffix}",
                    memo.sender_nick, memo.body
                );
                if self.rate.allow_channel_reply(ch_lower, now) {
                    actions.push(BotAction::Reply(OutboundReply {
                        target: chan_display.to_string(),
                        text,
                        is_url_title: false,
                    }));
                    self.stats.memos_delivered += 1;
                }
            }
        }
    }

    fn handle_privmsg(
        &mut self,
        msg: &IrcMessage,
        now: Instant,
        unix_now: i64,
        actions: &mut Vec<BotAction>,
    ) {
        let (Some(nick), Some(target), Some(text)) =
            (msg.nick(), msg.params.first(), msg.params.get(1))
        else {
            return;
        };

        // Channel PRIVMSG only.
        if !target.starts_with('#') {
            return;
        }
        let nl = irc_lower(nick);
        if nl == irc_lower(&self.cfg.nick) {
            return;
        }
        // Ignore ZNC scrollback replay older than 30 s.
        if self.is_playback(msg, unix_now) {
            return;
        }
        // Ignore IRCv3 +B bots and CTCP (except recording ACTION in !seen).
        if msg.is_bot_tagged() {
            return;
        }

        let ch_lower = irc_lower(target);
        let is_ctcp = text.starts_with('\x01') && text.ends_with('\x01');
        let is_action = text.starts_with("\x01ACTION ") && text.ends_with('\x01');

        // Record !seen (snippet empty unless explicitly opted in).
        if !is_ctcp || is_action {
            let event = if is_action { "action" } else { "privmsg" };
            let snippet = if self.cfg.seen_store_snippet {
                let raw = if is_action {
                    &text[8..text.len() - 1]
                } else {
                    text.as_str()
                };
                sanitize_irc_text(raw, 160)
            } else {
                String::new()
            };
            let _ = self
                .db
                .record_seen(&ch_lower, &nl, nick, unix_now, event, &snippet);
        }

        if is_ctcp || self.is_ignored_nick(&nl) {
            return;
        }

        // Deliver pending memos before handling commands.
        self.deliver_memos(&ch_lower, target, &nl, nick, now, unix_now, actions);

        let trimmed = text.trim();

        // Operator commands: !bot ... (strict fail-closed @account auth, works even when muted).
        if let Some(rest) = trimmed.strip_prefix("!bot")
            && (rest.is_empty() || rest.starts_with(' '))
        {
            self.handle_operator_cmd(msg, &nl, nick, target, rest.trim(), now, unix_now, actions);
            return;
        }

        if self.is_muted(&ch_lower, now) {
            return;
        }

        if trimmed == "!help" {
            if self.rate.allow_nick_command(&nl, now) && self.rate.allow_channel_reply(&ch_lower, now) {
                let mut help = String::from(
                    "Commands: !seen <nick> · !tell <nick> <msg> · automatic URL titles",
                );
                if !self.cfg.discord_link.is_empty() {
                    help.push_str(" · !discord");
                }
                actions.push(BotAction::Reply(OutboundReply {
                    target: target.clone(),
                    text: help,
                    is_url_title: false,
                }));
            }
            return;
        }

        if trimmed == "!discord" && !self.cfg.discord_link.is_empty() {
            if self.rate.allow_nick_command(&nl, now) && self.rate.allow_channel_reply(&ch_lower, now) {
                actions.push(BotAction::Reply(OutboundReply {
                    target: target.clone(),
                    text: sanitize_irc_text(&self.cfg.discord_link, 200),
                    is_url_title: false,
                }));
            }
            return;
        }

        if let Some(arg) = trimmed.strip_prefix("!seen ") {
            if self.rate.allow_nick_command(&nl, now) && self.rate.allow_channel_reply(&ch_lower, now) {
                self.stats.seen_queries += 1;
                let query_nick = arg.split_whitespace().next().unwrap_or("");
                let clean_q = sanitize_irc_text(query_nick, 32);
                if clean_q.is_empty() {
                    return;
                }
                let ql = irc_lower(&clean_q);
                let reply = match self.db.lookup_seen(&ch_lower, &ql) {
                    Ok(Some(rec)) => {
                        let ago = format_age(unix_now.saturating_sub(rec.last_seen_at));
                        let ts = format_utc(rec.last_seen_at);
                        let verb = match rec.event.as_str() {
                            "privmsg" => "spoke",
                            "action" => "acted",
                            "join" => "joined",
                            "part" => "parted",
                            "quit" => "quit",
                            "nick" => "changed nick",
                            _ => "was active",
                        };
                        if self.cfg.seen_store_snippet && !rec.snippet.is_empty() {
                            format!(
                                "{ago} ({ts}), {} {verb} in {target}: {}",
                                rec.nick_display, rec.snippet
                            )
                        } else {
                            format!("{ago} ({ts}), {} {verb} in {target}", rec.nick_display)
                        }
                    }
                    _ => format!("{clean_q} was never seen in {target}."),
                };
                actions.push(BotAction::Reply(OutboundReply {
                    target: target.clone(),
                    text: reply,
                    is_url_title: false,
                }));
            }
            return;
        }

        if let Some(rest) = trimmed
            .strip_prefix("!tell ")
            .or_else(|| trimmed.strip_prefix("!memo "))
        {
            if self.rate.allow_nick_command(&nl, now) && self.rate.allow_channel_reply(&ch_lower, now) {
                let mut parts = rest.trim().splitn(2, char::is_whitespace);
                let recip_raw = parts.next().unwrap_or("").trim();
                let body_raw = parts.next().unwrap_or("").trim();
                let recip = sanitize_irc_text(recip_raw, 32);
                let body = sanitize_irc_text(body_raw, 240);
                let recip_l = irc_lower(&recip);

                let reply = if recip.is_empty() || body.is_empty() {
                    "Usage: !tell <nick> <message>".into()
                } else if recip_l == nl || recip_l == irc_lower(&self.cfg.nick) {
                    "Cannot leave a memo for yourself or the bot.".into()
                } else if self.is_ignored_nick(&recip_l) {
                    "Cannot leave a memo for an ignored nick.".into()
                } else {
                    match self.db.add_memo(
                        &ch_lower,
                        nick,
                        &recip_l,
                        &body,
                        unix_now,
                        self.cfg.memo_ttl_days,
                    ) {
                        Ok(Ok(())) => format!("Memo saved for {recip}."),
                        Ok(Err(MemoAddError::RecipientFull)) => {
                            format!("{recip} already has too many pending memos in {target}.")
                        }
                        Ok(Err(MemoAddError::SenderFull)) => {
                            "You have too many pending memos waiting for delivery.".into()
                        }
                        Ok(Err(MemoAddError::GlobalFull)) => {
                            "Memo storage is currently full.".into()
                        }
                        Err(_) => "Could not save memo.".into(),
                    }
                };
                actions.push(BotAction::Reply(OutboundReply {
                    target: target.clone(),
                    text: reply,
                    is_url_title: false,
                }));
            }
            return;
        }

        // Automatic URL expansion via ircbot-fetch.
        if self.cfg.url_titles_enabled && self.cfg.max_urls_per_message > 0 {
            for url in extract_urls(trimmed, self.cfg.max_urls_per_message) {
                let Some(canon) = canonical_url_key(&url) else {
                    continue;
                };
                if !self.rate.allow_nick_url(&nl, now) {
                    break;
                }
                if !self.rate.allow_url_in_channel(&ch_lower, &canon, now) {
                    continue;
                }
                let id = self.next_fetch_id;
                self.next_fetch_id = self.next_fetch_id.wrapping_add(1);
                actions.push(BotAction::FetchUrl {
                    id,
                    channel: target.clone(),
                    url,
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_operator_cmd(
        &mut self,
        msg: &IrcMessage,
        nick_lower: &str,
        nick_display: &str,
        chan_display: &str,
        args: &str,
        now: Instant,
        unix_now: i64,
        actions: &mut Vec<BotAction>,
    ) {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("help");
        let acct = self.verified_account(msg, nick_lower);
        let authorised = acct
            .as_deref()
            .is_some_and(|a| self.op_accounts.contains(a));

        if !authorised {
            let acct_log = acct.as_deref().unwrap_or("-");
            eprintln!(
                "OP-DENIED cmd={} nick={} account={} chan={}",
                sanitize_irc_text(sub, 24),
                sanitize_irc_text(nick_display, 32),
                sanitize_irc_text(acct_log, 32),
                sanitize_irc_text(chan_display, 32),
            );
            return;
        }

        let acct_name = acct.unwrap();
        eprintln!(
            "OP-OK cmd={} nick={} account={} chan={}",
            sanitize_irc_text(sub, 24),
            sanitize_irc_text(nick_display, 32),
            sanitize_irc_text(&acct_name, 32),
            sanitize_irc_text(chan_display, 32),
        );

        let reply: Option<String> = match sub {
            "status" => {
                let up = format_age(self.started_at.elapsed().as_secs() as i64);
                let c = self.db.counts(unix_now).ok();
                Some(format!(
                    "uptime={up} channels={} seen={} memos={} ignored={} titles={} refused={} reconnects={}",
                    self.joined.len(),
                    c.map_or(0, |x| x.seen_rows),
                    c.map_or(0, |x| x.pending_memos),
                    c.map_or(0, |x| x.ignored_nicks),
                    self.stats.titles_ok,
                    self.stats.fetch_refused,
                    self.stats.reconnects,
                ))
            }
            "stats" => Some(self.format_stats_line(unix_now)),
            "join" => {
                if let Some(ch) = parts.next().filter(|c| c.starts_with('#')) {
                    if let Ok(line) = format_irc_line("JOIN", &[ch], None) {
                        actions.push(BotAction::SendRaw(line));
                        self.joined.insert(irc_lower(ch));
                        Some(format!("Joining {ch}."))
                    } else {
                        Some("Invalid channel name.".into())
                    }
                } else {
                    Some("Usage: !bot join <#channel>".into())
                }
            }
            "part" => {
                if let Some(ch) = parts.next().filter(|c| c.starts_with('#')) {
                    if let Ok(line) = format_irc_line("PART", &[ch], None) {
                        actions.push(BotAction::SendRaw(line));
                        self.joined.remove(&irc_lower(ch));
                        Some(format!("Parting {ch}."))
                    } else {
                        Some("Invalid channel name.".into())
                    }
                } else {
                    Some("Usage: !bot part <#channel>".into())
                }
            }
            "mute" => {
                let target_ch = parts.next().filter(|c| c.starts_with('#')).unwrap_or(chan_display);
                let mins: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(60)
                    .clamp(1, 1440);
                self.muted_until
                    .insert(irc_lower(target_ch), now + Duration::from_secs(mins * 60));
                Some(format!("Muted {target_ch} for {mins}m."))
            }
            "unmute" => {
                let target_ch = parts.next().filter(|c| c.starts_with('#')).unwrap_or(chan_display);
                self.muted_until.remove(&irc_lower(target_ch));
                Some(format!("Unmuted {target_ch}."))
            }
            "ignore" => match parts.next() {
                Some("add") => {
                    if let Some(n) = parts.next() {
                        let clean = sanitize_irc_text(n, 32);
                        let _ = self.db.add_ignored(&irc_lower(&clean), &acct_name, unix_now);
                        Some(format!("Ignored {clean}."))
                    } else {
                        Some("Usage: !bot ignore add <nick>".into())
                    }
                }
                Some("del") => {
                    if let Some(n) = parts.next() {
                        let clean = sanitize_irc_text(n, 32);
                        let removed = self.db.remove_ignored(&irc_lower(&clean)).unwrap_or(false);
                        Some(if removed {
                            format!("Unignored {clean}.")
                        } else {
                            format!("{clean} was not ignored.")
                        })
                    } else {
                        Some("Usage: !bot ignore del <nick>".into())
                    }
                }
                Some("list") => {
                    let list = self.db.list_ignored().unwrap_or_default();
                    Some(if list.is_empty() {
                        "No dynamic ignored nicks.".into()
                    } else {
                        format!("Ignored: {}", list.join(", "))
                    })
                }
                _ => Some("Usage: !bot ignore add|del|list [nick]".into()),
            },
            _ => Some("Operator commands: status | stats | join | part | mute | unmute | ignore".into()),
        };

        if let Some(text) = reply {
            actions.push(BotAction::Reply(OutboundReply {
                target: chan_display.to_string(),
                text,
                is_url_title: false,
            }));
        }
    }

    pub fn format_fetch_reply(
        &mut self,
        channel: &str,
        outcome: FetchOutcome,
        now: Instant,
    ) -> Option<OutboundReply> {
        let ch_lower = irc_lower(channel);
        match outcome {
            FetchOutcome::Ok {
                kind,
                title,
                author,
            } => {
                self.stats.titles_ok += 1;
                let text = match kind {
                    FetchKind::Youtube => {
                        self.stats.youtube_ok += 1;
                        if let Some(a) = author {
                            format!("[YouTube] {title} — {a}")
                        } else {
                            format!("[YouTube] {title}")
                        }
                    }
                    FetchKind::Web => format!("↳ {title}"),
                };
                if self.rate.allow_channel_reply(&ch_lower, now) {
                    Some(OutboundReply {
                        target: channel.to_string(),
                        text: sanitize_irc_text(&text, 240),
                        is_url_title: true,
                    })
                } else {
                    None
                }
            }
            FetchOutcome::Refused { .. } => {
                self.stats.fetch_refused += 1;
                None
            }
            FetchOutcome::Error { .. } => None,
        }
    }
}

pub async fn query_fetcher(
    fetch_addr: SocketAddr,
    id: u64,
    url: String,
) -> Option<FetchOutcome> {
    timeout(FETCH_IPC_TIMEOUT, async move {
        let mut stream = TcpStream::connect(fetch_addr).await.ok()?;
        let req = FetchRequest { id, url };
        write_frame(&mut stream, &req).await.ok()?;
        let resp: FetchResponse = read_frame(&mut stream).await.ok()?;
        if resp.id == id {
            Some(resp.outcome)
        } else {
            None
        }
    })
    .await
    .ok()
    .flatten()
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_age(secs: i64) -> String {
    let s = secs.max(0) as u64;
    if s < 60 {
        format!("{s}s ago")
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else if s < 86_400 {
        format!("{}h {}m ago", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}d {}h ago", s / 86_400, (s % 86_400) / 3600)
    }
}

fn format_utc(epoch: i64) -> String {
    let fmt = format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    OffsetDateTime::from_unix_timestamp(epoch)
        .ok()
        .and_then(|dt| dt.format(&fmt).ok())
        .unwrap_or_else(|| format!("{epoch} UTC"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irc::parse_irc_line;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn test_cfg() -> BotConfig {
        BotConfig {
            znc_host: "127.0.0.1".parse().unwrap(),
            znc_port: 6697,
            fetch_addr: "127.0.0.1:9100".parse().unwrap(),
            db_path: "/tmp/unused.db".into(),
            nick: "vbot".into(),
            channels: vec!["#lab".into()],
            operator_accounts: vec!["adminacct".into()],
            ignore_nicks: vec!["otherbot".into()],
            seen_retention_days: 180,
            seen_store_snippet: false,
            memo_ttl_days: 30,
            url_titles_enabled: true,
            max_urls_per_message: 1,
            discord_link: "Discord: https://discord.example/invite".into(),
        }
    }

    #[test]
    fn command_dispatch_seen_memo_discord_and_op_auth() {
        let now = Instant::now();
        let unix = 1_796_904_000;
        let mut bot = BotState::new(test_cfg(), BotDb::open_in_memory().unwrap(), now);

        // Alice speaks -> recorded without snippet
        let m1 = parse_irc_line(":Alice!a@h PRIVMSG #lab :hello world").unwrap();
        assert!(bot.handle_message(&m1, now, unix).is_empty());

        // Bob asks !seen Alice in #lab -> timestamp only, no chat text
        let m2 = parse_irc_line(":Bob!b@h PRIVMSG #lab :!seen Alice").unwrap();
        let acts = bot.handle_message(&m2, now, unix + 120);
        assert_eq!(acts.len(), 1);
        let BotAction::Reply(r) = &acts[0] else {
            panic!("expected reply")
        };
        assert!(r.text.contains("2m ago"));
        assert!(!r.text.contains("hello world"));

        // !discord read-only reply
        let md = parse_irc_line(":Bob!b@h PRIVMSG #lab :!discord").unwrap();
        let acts = bot.handle_message(&md, now, unix + 121);
        assert_eq!(acts.len(), 1);
        let BotAction::Reply(rd) = &acts[0] else {
            panic!("expected reply")
        };
        assert!(rd.text.contains("https://discord.example/invite"));

        // Unauthenticated !bot status -> denied (zero reply)
        let m_unauth = parse_irc_line(":mallory!m@h PRIVMSG #lab :!bot status").unwrap();
        assert!(bot.handle_message(&m_unauth, now, unix + 122).is_empty());

        // Authenticated @account=adminacct !bot status -> succeeds
        let m_auth =
            parse_irc_line("@account=adminacct :ops!o@h PRIVMSG #lab :!bot status").unwrap();
        let acts = bot.handle_message(&m_auth, now, unix + 123);
        assert_eq!(acts.len(), 1);
        let BotAction::Reply(ro) = &acts[0] else {
            panic!("expected reply")
        };
        assert!(ro.text.contains("seen=4"));
    }

    #[test]
    fn anti_loop_ignores_notice_ctcp_bots_and_old_playback() {
        let now = Instant::now();
        let unix = 1_796_904_000;
        let mut bot = BotState::new(test_cfg(), BotDb::open_in_memory().unwrap(), now);

        for raw in [
            ":Alice!a@h NOTICE #lab :!help",
            ":Alice!a@h PRIVMSG #lab :\x01VERSION\x01",
            "@bot :HelperBot!b@h PRIVMSG #lab :!help",
            ":otherbot!o@h PRIVMSG #lab :!help",
            "@time=2026-12-10T11:00:00.000Z :Alice!a@h PRIVMSG #lab :!help",
        ] {
            let m = parse_irc_line(raw).unwrap();
            assert!(
                bot.handle_message(&m, now, unix).is_empty(),
                "expected no action for {raw}"
            );
        }
    }

    #[tokio::test]
    async fn fake_znc_localhost_end_to_end_session() {
        // Spawn a minimal fake ZNC on localhost TCP speaking IRCv3 + a mock fetcher IPC server.
        let znc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let znc_addr = znc.local_addr().unwrap();

        let fetcher = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fetch_addr = fetcher.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut s, _)) = fetcher.accept().await
                && let Ok(req) = read_frame::<_, FetchRequest>(&mut s).await
            {
                let resp = FetchResponse {
                    id: req.id,
                    outcome: FetchOutcome::Ok {
                        kind: FetchKind::Web,
                        title: "Example Domain".into(),
                        author: None,
                    },
                };
                let _ = write_frame(&mut s, &resp).await;
            }
        });

        let server_task = tokio::spawn(async move {
            let (stream, _) = znc.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();

            // Expect CAP REQ, PASS, NICK, USER
            let cap = lines.next_line().await.unwrap().unwrap();
            assert!(cap.starts_with("CAP REQ :"));
            let _pass = lines.next_line().await.unwrap().unwrap();
            let _nick = lines.next_line().await.unwrap().unwrap();
            let _user = lines.next_line().await.unwrap().unwrap();

            w.write_all(b":znc.local CAP * ACK :account-tag account-notify extended-join server-time\r\n")
                .await
                .unwrap();
            let cap_end = lines.next_line().await.unwrap().unwrap();
            assert_eq!(cap_end, "CAP END");

            w.write_all(b":znc.local 001 vbot :Welcome to fake ZNC\r\n")
                .await
                .unwrap();
            let join = lines.next_line().await.unwrap().unwrap();
            assert_eq!(join, "JOIN #lab");

            // Send a channel message with a URL -> expect expanded title reply
            w.write_all(b":alice!a@h PRIVMSG #lab :check https://example.com/page\r\n")
                .await
                .unwrap();
            let reply = lines.next_line().await.unwrap().unwrap();
            assert_eq!(reply, "PRIVMSG #lab :↳ Example Domain");
        });

        // Client side: drive BotState over the fake ZNC TCP stream.
        let mut cfg = test_cfg();
        cfg.fetch_addr = fetch_addr;
        let mut bot = BotState::new(cfg, BotDb::open_in_memory().unwrap(), Instant::now());

        let stream = TcpStream::connect(znc_addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();

        for reg in [
            "CAP REQ :account-tag account-notify extended-join server-time\r\n",
            "PASS user/net:secret\r\n",
            "NICK vbot\r\n",
            "USER vbot 0 * :vbot\r\n",
        ] {
            w.write_all(reg.as_bytes()).await.unwrap();
        }

        while let Ok(Some(line)) = lines.next_line().await {
            let Some(msg) = parse_irc_line(&line) else {
                continue;
            };
            let now = Instant::now();
            let actions = bot.handle_message(&msg, now, unix_now());
            for act in actions {
                match act {
                    BotAction::SendRaw(raw) => w.write_all(raw.as_bytes()).await.unwrap(),
                    BotAction::Reply(rep) => {
                        let wire = format_irc_line("PRIVMSG", &[&rep.target], Some(&rep.text))
                            .unwrap();
                        w.write_all(wire.as_bytes()).await.unwrap();
                    }
                    BotAction::FetchUrl { id, channel, url } => {
                        if let Some(out) = query_fetcher(fetch_addr, id, url).await
                            && let Some(rep) = bot.format_fetch_reply(&channel, out, Instant::now())
                        {
                            let wire =
                                format_irc_line("PRIVMSG", &[&rep.target], Some(&rep.text))
                                    .unwrap();
                            w.write_all(wire.as_bytes()).await.unwrap();
                            break;
                        }
                    }
                }
            }
            if bot.stats.titles_ok >= 1 {
                break;
            }
        }

        server_task.await.unwrap();
    }
}
