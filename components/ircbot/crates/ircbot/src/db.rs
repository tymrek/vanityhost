//! SQLite storage for `!seen`, `!tell` memos, and dynamic `ignored_nicks`.

use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

pub const SEEN_MAX_ROWS: usize = 50_000;
pub const MEMOS_PER_RECIPIENT_CAP: usize = 5;
pub const MEMOS_PER_SENDER_CAP: usize = 10;
pub const MEMOS_GLOBAL_CAP: usize = 1_000;
pub const MEMO_DELIVERY_BURST: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRecord {
    pub channel: String,
    pub nick_display: String,
    pub last_seen_at: i64,
    pub event: String,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoRecord {
    pub id: i64,
    pub channel: String,
    pub sender_nick: String,
    pub body: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum MemoAddError {
    RecipientFull,
    SenderFull,
    GlobalFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbCounts {
    pub seen_rows: u64,
    pub pending_memos: u64,
    pub ignored_nicks: u64,
}

pub struct BotDb {
    conn: Connection,
}

impl BotDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("sqlite open: {e}"))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("sqlite mem: {e}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            PRAGMA secure_delete = ON;
            PRAGMA auto_vacuum = INCREMENTAL;
            PRAGMA max_page_count = 16384;

            CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                applied_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS seen (
                channel      TEXT    NOT NULL,
                nick_lower   TEXT    NOT NULL,
                nick_display TEXT    NOT NULL,
                last_seen_at INTEGER NOT NULL,
                event        TEXT    NOT NULL CHECK (event IN ('privmsg','action','join','part','quit','nick')),
                snippet      TEXT    NOT NULL DEFAULT '',
                PRIMARY KEY (channel, nick_lower)
            ) WITHOUT ROWID;

            CREATE INDEX IF NOT EXISTS idx_seen_last_seen_at ON seen (last_seen_at);

            CREATE TABLE IF NOT EXISTS memos (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                channel         TEXT    NOT NULL,
                sender_nick     TEXT    NOT NULL,
                recipient_lower TEXT    NOT NULL,
                body            TEXT    NOT NULL,
                created_at      INTEGER NOT NULL,
                expires_at      INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_memos_delivery ON memos (channel, recipient_lower, created_at);
            CREATE INDEX IF NOT EXISTS idx_memos_expires  ON memos (expires_at);

            CREATE TABLE IF NOT EXISTS ignored_nicks (
                nick_lower TEXT    PRIMARY KEY,
                added_by   TEXT    NOT NULL,
                added_at   INTEGER NOT NULL
            ) WITHOUT ROWID;

            INSERT OR IGNORE INTO schema_migrations (version, applied_at)
            VALUES (1, CAST(strftime('%s', 'now') AS INTEGER));
            ",
        )
        .map_err(|e| format!("sqlite schema init: {e}"))?;
        Ok(Self { conn })
    }

    pub fn record_seen(
        &self,
        channel_lower: &str,
        nick_lower: &str,
        nick_display: &str,
        now: i64,
        event: &str,
        snippet: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO seen (channel, nick_lower, nick_display, last_seen_at, event, snippet)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(channel, nick_lower) DO UPDATE SET
                   nick_display = excluded.nick_display,
                   last_seen_at = excluded.last_seen_at,
                   event        = excluded.event,
                   snippet      = excluded.snippet",
                params![channel_lower, nick_lower, nick_display, now, event, snippet],
            )
            .map_err(|e| format!("record_seen: {e}"))?;
        Ok(())
    }

    pub fn lookup_seen(
        &self,
        channel_lower: &str,
        nick_lower: &str,
    ) -> Result<Option<SeenRecord>, String> {
        self.conn
            .query_row(
                "SELECT channel, nick_display, last_seen_at, event, snippet
                 FROM seen WHERE channel = ?1 AND nick_lower = ?2",
                params![channel_lower, nick_lower],
                |row| {
                    Ok(SeenRecord {
                        channel: row.get(0)?,
                        nick_display: row.get(1)?,
                        last_seen_at: row.get(2)?,
                        event: row.get(3)?,
                        snippet: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("lookup_seen: {e}"))
    }

    pub fn add_memo(
        &self,
        channel_lower: &str,
        sender_nick: &str,
        recipient_lower: &str,
        body: &str,
        now: i64,
        ttl_days: u64,
    ) -> Result<Result<(), MemoAddError>, String> {
        let recip_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM memos
                 WHERE channel = ?1 AND recipient_lower = ?2 AND expires_at > ?3",
                params![channel_lower, recipient_lower, now],
                |r| r.get(0),
            )
            .map_err(|e| format!("memo count recip: {e}"))?;
        if recip_count as usize >= MEMOS_PER_RECIPIENT_CAP {
            return Ok(Err(MemoAddError::RecipientFull));
        }

        let sender_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM memos
                 WHERE LOWER(sender_nick) = LOWER(?1) AND expires_at > ?2",
                params![sender_nick, now],
                |r| r.get(0),
            )
            .map_err(|e| format!("memo count sender: {e}"))?;
        if sender_count as usize >= MEMOS_PER_SENDER_CAP {
            return Ok(Err(MemoAddError::SenderFull));
        }

        let global_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM memos WHERE expires_at > ?1",
                params![now],
                |r| r.get(0),
            )
            .map_err(|e| format!("memo count global: {e}"))?;
        if global_count as usize >= MEMOS_GLOBAL_CAP {
            return Ok(Err(MemoAddError::GlobalFull));
        }

        let expires_at = now.saturating_add((ttl_days as i64).saturating_mul(86_400));
        self.conn
            .execute(
                "INSERT INTO memos (channel, sender_nick, recipient_lower, body, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![channel_lower, sender_nick, recipient_lower, body, now, expires_at],
            )
            .map_err(|e| format!("insert memo: {e}"))?;
        Ok(Ok(()))
    }

    /// Pop up to `MEMO_DELIVERY_BURST` unexpired memos for `(channel, recipient)`,
    /// returning `(delivered, remaining_count)`.
    pub fn pop_memos(
        &mut self,
        channel_lower: &str,
        recipient_lower: &str,
        now: i64,
    ) -> Result<(Vec<MemoRecord>, usize), String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| format!("pop_memos tx: {e}"))?;

        tx.execute(
            "DELETE FROM memos WHERE expires_at <= ?1",
            params![now],
        )
        .map_err(|e| format!("pop_memos expire: {e}"))?;

        let all: Vec<MemoRecord> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id, channel, sender_nick, body, created_at
                     FROM memos
                     WHERE channel = ?1 AND recipient_lower = ?2 AND expires_at > ?3
                     ORDER BY created_at ASC, id ASC",
                )
                .map_err(|e| format!("pop_memos prep: {e}"))?;
            let rows = stmt
                .query_map(params![channel_lower, recipient_lower, now], |row| {
                    Ok(MemoRecord {
                        id: row.get(0)?,
                        channel: row.get(1)?,
                        sender_nick: row.get(2)?,
                        body: row.get(3)?,
                        created_at: row.get(4)?,
                    })
                })
                .map_err(|e| format!("pop_memos query: {e}"))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("pop_memos collect: {e}"))?
        };

        let take = all.len().min(MEMO_DELIVERY_BURST);
        let remaining = all.len().saturating_sub(take);
        let delivered = all.into_iter().take(take).collect::<Vec<_>>();
        for m in &delivered {
            tx.execute("DELETE FROM memos WHERE id = ?1", params![m.id])
                .map_err(|e| format!("pop_memos delete: {e}"))?;
        }
        tx.commit().map_err(|e| format!("pop_memos commit: {e}"))?;
        Ok((delivered, remaining))
    }

    pub fn is_ignored(&self, nick_lower: &str) -> Result<bool, String> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM ignored_nicks WHERE nick_lower = ?1",
                params![nick_lower],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("is_ignored: {e}"))?;
        Ok(exists.is_some())
    }

    pub fn add_ignored(&self, nick_lower: &str, added_by: &str, now: i64) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO ignored_nicks (nick_lower, added_by, added_at) VALUES (?1, ?2, ?3)",
                params![nick_lower, added_by, now],
            )
            .map_err(|e| format!("add_ignored: {e}"))?;
        Ok(())
    }

    pub fn remove_ignored(&self, nick_lower: &str) -> Result<bool, String> {
        let n = self
            .conn
            .execute(
                "DELETE FROM ignored_nicks WHERE nick_lower = ?1",
                params![nick_lower],
            )
            .map_err(|e| format!("remove_ignored: {e}"))?;
        Ok(n > 0)
    }

    pub fn list_ignored(&self) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT nick_lower FROM ignored_nicks ORDER BY nick_lower ASC")
            .map_err(|e| format!("list_ignored prep: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get(0))
            .map_err(|e| format!("list_ignored query: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("list_ignored collect: {e}"))
    }

    pub fn counts(&self, now: i64) -> Result<DbCounts, String> {
        let seen_rows: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM seen", [], |r| r.get(0))
            .map_err(|e| format!("counts seen: {e}"))?;
        let pending_memos: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM memos WHERE expires_at > ?1",
                params![now],
                |r| r.get(0),
            )
            .map_err(|e| format!("counts memos: {e}"))?;
        let ignored_nicks: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ignored_nicks", [], |r| r.get(0))
            .map_err(|e| format!("counts ignored: {e}"))?;
        Ok(DbCounts {
            seen_rows: seen_rows as u64,
            pending_memos: pending_memos as u64,
            ignored_nicks: ignored_nicks as u64,
        })
    }

    /// Periodic maintenance: prune expired memos, aged/excess seen rows, checkpoint WAL, vacuum.
    pub fn maintain(&self, now: i64, seen_retention_days: u64) -> Result<(), String> {
        let cutoff = now.saturating_sub((seen_retention_days as i64).saturating_mul(86_400));
        self.conn
            .execute("DELETE FROM memos WHERE expires_at <= ?1", params![now])
            .map_err(|e| format!("maintain memos: {e}"))?;
        self.conn
            .execute("DELETE FROM seen WHERE last_seen_at < ?1", params![cutoff])
            .map_err(|e| format!("maintain seen age: {e}"))?;
        self.conn
            .execute(
                "DELETE FROM seen WHERE (channel, nick_lower) IN (
                   SELECT channel, nick_lower FROM seen
                   ORDER BY last_seen_at DESC
                   LIMIT -1 OFFSET ?1
                 )",
                params![SEEN_MAX_ROWS as i64],
            )
            .map_err(|e| format!("maintain seen cap: {e}"))?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum(64);")
            .map_err(|e| format!("maintain pragma: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_is_channel_isolated_and_snippet_empty_by_default() {
        let db = BotDb::open_in_memory().unwrap();
        db.record_seen("#lab", "alice", "Alice", 1_700_000_000, "privmsg", "")
            .unwrap();
        let rec = db.lookup_seen("#lab", "alice").unwrap().unwrap();
        assert_eq!(rec.nick_display, "Alice");
        assert_eq!(rec.snippet, "");
        assert!(db.lookup_seen("#other", "alice").unwrap().is_none());
    }

    #[test]
    fn memo_quotas_burst_delivery_and_expiry() {
        let mut db = BotDb::open_in_memory().unwrap();
        let now = 1_700_000_000;
        for i in 0..MEMOS_PER_RECIPIENT_CAP {
            let res = db
                .add_memo("#lab", "alice", "bob", &format!("msg {i}"), now + i as i64, 30)
                .unwrap();
            assert_eq!(res, Ok(()));
        }
        // 6th memo for same (channel, recipient) is refused
        assert_eq!(
            db.add_memo("#lab", "alice", "bob", "overflow", now + 10, 30)
                .unwrap(),
            Err(MemoAddError::RecipientFull)
        );
        // Delivery pops at most 3 and reports 2 remaining
        let (batch1, rem1) = db.pop_memos("#lab", "bob", now + 20).unwrap();
        assert_eq!(batch1.len(), 3);
        assert_eq!(rem1, 2);
        // Next delivery pops the remaining 2
        let (batch2, rem2) = db.pop_memos("#lab", "bob", now + 25).unwrap();
        assert_eq!(batch2.len(), 2);
        assert_eq!(rem2, 0);
        // Nothing left in other channel
        let (other, _) = db.pop_memos("#other", "bob", now + 30).unwrap();
        assert!(other.is_empty());
    }
}
