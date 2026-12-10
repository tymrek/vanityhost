//! Rate limiting: per-nick token buckets, per-channel buckets, canonical URL
//! cooldown, and bounded global outbound IRC reply queue.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl Bucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct RateLimiter {
    nick_cmd: HashMap<String, Bucket>,
    nick_url: HashMap<String, Bucket>,
    chan_reply: HashMap<String, Bucket>,
    url_cooldown: HashMap<(String, String), Instant>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            nick_cmd: HashMap::new(),
            nick_url: HashMap::new(),
            chan_reply: HashMap::new(),
            url_cooldown: HashMap::new(),
        }
    }

    /// Per-nick command bucket: burst 3, refill 1 / 10 s (3 / 30 s).
    pub fn allow_nick_command(&mut self, nick_lower: &str, now: Instant) -> bool {
        self.prune_if_needed(now);
        self.nick_cmd
            .entry(nick_lower.to_string())
            .or_insert_with(|| Bucket::new(3.0, 0.1, now))
            .take(now)
    }

    /// Per-nick URL fetch bucket: burst 2, refill 1 / 30 s (2 / 60 s).
    pub fn allow_nick_url(&mut self, nick_lower: &str, now: Instant) -> bool {
        self.prune_if_needed(now);
        self.nick_url
            .entry(nick_lower.to_string())
            .or_insert_with(|| Bucket::new(2.0, 1.0 / 30.0, now))
            .take(now)
    }

    /// Per-channel reply bucket: burst 6, refill 1 / 5 s (6 / 30 s).
    pub fn allow_channel_reply(&mut self, channel_lower: &str, now: Instant) -> bool {
        self.prune_if_needed(now);
        self.chan_reply
            .entry(channel_lower.to_string())
            .or_insert_with(|| Bucket::new(6.0, 0.2, now))
            .take(now)
    }

    /// Per-channel canonical URL cooldown: suppress duplicate URLs for 5 minutes.
    pub fn allow_url_in_channel(
        &mut self,
        channel_lower: &str,
        canonical_url: &str,
        now: Instant,
    ) -> bool {
        const COOLDOWN: Duration = Duration::from_secs(300);
        let key = (channel_lower.to_string(), canonical_url.to_string());
        if let Some(&prev) = self.url_cooldown.get(&key)
            && now.saturating_duration_since(prev) < COOLDOWN
        {
            return false;
        }
        self.url_cooldown.insert(key, now);
        true
    }

    fn prune_if_needed(&mut self, now: Instant) {
        if self.nick_cmd.len() > 512 {
            self.nick_cmd
                .retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(600));
        }
        if self.nick_url.len() > 512 {
            self.nick_url
                .retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(600));
        }
        if self.url_cooldown.len() > 1024 {
            self.url_cooldown
                .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(300));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundReply {
    pub target: String,
    pub text: String,
    pub is_url_title: bool,
}

/// Bounded 32-message global outbound queue with token bucket (1 msg / 1.5 s, burst 3).
pub struct OutboundQueue {
    queue: VecDeque<OutboundReply>,
    bucket: Bucket,
    cap: usize,
}

impl OutboundQueue {
    pub fn new(now: Instant) -> Self {
        Self {
            queue: VecDeque::with_capacity(32),
            bucket: Bucket::new(3.0, 1.0 / 1.5, now),
            cap: 32,
        }
    }

    pub fn push(&mut self, reply: OutboundReply) {
        if self.queue.len() >= self.cap {
            if let Some(pos) = self.queue.iter().position(|r| r.is_url_title) {
                self.queue.remove(pos);
            } else {
                self.queue.pop_front();
            }
        }
        self.queue.push_back(reply);
    }

    pub fn pop_ready(&mut self, now: Instant) -> Option<OutboundReply> {
        if self.queue.is_empty() {
            return None;
        }
        if self.bucket.take(now) {
            self.queue.pop_front()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_nick_command_and_url_cooldown() {
        let mut rl = RateLimiter::new();
        let t0 = Instant::now();
        assert!(rl.allow_nick_command("alice", t0));
        assert!(rl.allow_nick_command("alice", t0));
        assert!(rl.allow_nick_command("alice", t0));
        assert!(!rl.allow_nick_command("alice", t0));
        // After 10 s one token refills
        assert!(rl.allow_nick_command("alice", t0 + Duration::from_secs(10)));

        assert!(rl.allow_url_in_channel("#lab", "https://example.com/", t0));
        assert!(!rl.allow_url_in_channel(
            "#lab",
            "https://example.com/",
            t0 + Duration::from_secs(60)
        ));
        assert!(rl.allow_url_in_channel(
            "#other",
            "https://example.com/",
            t0 + Duration::from_secs(60)
        ));
        assert!(rl.allow_url_in_channel(
            "#lab",
            "https://example.com/",
            t0 + Duration::from_secs(301)
        ));
    }

    #[test]
    fn outbound_queue_drops_oldest_url_title_when_full() {
        let t0 = Instant::now();
        let mut q = OutboundQueue::new(t0);
        q.push(OutboundReply {
            target: "#lab".into(),
            text: "memo".into(),
            is_url_title: false,
        });
        q.push(OutboundReply {
            target: "#lab".into(),
            text: "title 1".into(),
            is_url_title: true,
        });
        for i in 0..30 {
            q.push(OutboundReply {
                target: "#lab".into(),
                text: format!("cmd {i}"),
                is_url_title: false,
            });
        }
        // Queue is at 32; next push should evict "title 1" instead of "memo"
        q.push(OutboundReply {
            target: "#lab".into(),
            text: "latest".into(),
            is_url_title: false,
        });
        assert_eq!(q.pop_ready(t0).unwrap().text, "memo");
        assert_eq!(q.pop_ready(t0).unwrap().text, "cmd 0");
    }
}
