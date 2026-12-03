//! Discord (REST only, no gateway) and ntfy delivery.

use crate::config::Secrets;
use serde_json::{json, Value};
use std::time::Duration;

const API: &str = "https://discord.com/api/v10";
const CHECK: &str = "%E2%9C%85"; // ✅ URL-encoded

pub enum Mention {
    None,
    User,
    Everyone,
}

pub struct Notifier {
    agent: ureq::Agent,
    s: Secrets,
    pub dry: bool,
}

impl Notifier {
    pub fn new(s: Secrets, dry: bool) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .user_agent("DiscordBot (https://www.example.com, 0.1)")
            .build();
        Notifier { agent, s, dry }
    }

    fn auth(&self) -> String {
        format!("Bot {}", self.s.discord_token)
    }

    pub fn user_tag(&self) -> String {
        format!("<@{}>", self.s.discord_user)
    }

    /// Post a message; returns its id. Adds a ✅ reaction itself so acknowledging is one tap.
    pub fn discord(&self, content: &str, mention: Mention, ack: bool) -> Option<String> {
        let content: String = content.chars().take(1990).collect();
        if self.dry {
            println!("[dry-run discord]\n{content}\n");
            return Some("dry".into());
        }
        let allowed = match mention {
            Mention::None => json!({ "parse": [] }),
            Mention::User => json!({ "parse": [], "users": [self.s.discord_user] }),
            Mention::Everyone => json!({ "parse": ["everyone"], "users": [self.s.discord_user] }),
        };
        let url = format!("{API}/channels/{}/messages", self.s.discord_channel);
        let res = self
            .agent
            .post(&url)
            .set("Authorization", &self.auth())
            .send_json(json!({ "content": content, "allowed_mentions": allowed }));
        let id = match res {
            Ok(r) => r.into_json::<Value>().ok()?["id"].as_str()?.to_string(),
            Err(e) => {
                eprintln!("defcon: discord post failed: {}", describe(e));
                return None;
            }
        };
        if ack {
            let url = format!("{API}/channels/{}/messages/{id}/reactions/{CHECK}/@me", self.s.discord_channel);
            if let Err(e) = self.agent.put(&url).set("Authorization", &self.auth()).send_bytes(&[]) {
                eprintln!("defcon: discord react failed: {}", describe(e));
            }
        }
        Some(id)
    }

    /// True if the configured user has reacted ✅ to the message.
    pub fn acked(&self, msg_id: &str) -> bool {
        if self.dry || msg_id == "dry" {
            return false;
        }
        let url = format!("{API}/channels/{}/messages/{msg_id}/reactions/{CHECK}", self.s.discord_channel);
        match self.agent.get(&url).set("Authorization", &self.auth()).call() {
            Ok(r) => r
                .into_json::<Vec<Value>>()
                .map(|users| users.iter().any(|u| u["id"].as_str() == Some(self.s.discord_user.as_str())))
                .unwrap_or(false),
            Err(e) => {
                eprintln!("defcon: discord ack poll failed: {}", describe(e));
                false
            }
        }
    }

    pub fn ntfy(&self, title: &str, body: &str, priority: u8, tags: &str) {
        if self.dry {
            println!("[dry-run ntfy p{priority}] {title}: {body}\n");
            return;
        }
        // Header values must be plain ASCII.
        let title: String = title.chars().filter(|c| c.is_ascii() && !c.is_ascii_control()).collect();
        let res = self
            .agent
            .post(&self.s.ntfy_url)
            .set("Title", &title)
            .set("Priority", &priority.to_string())
            .set("Tags", tags)
            .send_string(body);
        if let Err(e) = res {
            eprintln!("defcon: ntfy failed: {}", describe(e));
        }
    }
}

/// Error text without the URL (the ntfy URL is a secret).
fn describe(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, r) => {
            let body: String = r.into_string().unwrap_or_default().chars().take(200).collect();
            format!("HTTP {code} {body}")
        }
        ureq::Error::Transport(t) => format!("transport: {:?}", t.kind()),
    }
}
