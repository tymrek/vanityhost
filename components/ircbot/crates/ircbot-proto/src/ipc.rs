//! Length-prefixed JSON IPC between `ircbot` and `ircbot-fetch` over `private:ircbot`.
//!
//! Requests intentionally carry ONLY a numeric `id` and `url` — zero channel names,
//! nicks, or chat content ever cross into `ircbot-fetch`.

use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum single IPC frame size in bytes (4 KiB).
pub const MAX_FRAME_BYTES: usize = 4096;

/// Maximum URL length accepted in an IPC request.
pub const MAX_URL_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchRequest {
    pub id: u64,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum FetchOutcome {
    Ok {
        kind: FetchKind,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        author: Option<String>,
    },
    Refused {
        reason: String,
    },
    Error {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchKind {
    Youtube,
    Web,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchResponse {
    pub id: u64,
    pub outcome: FetchOutcome,
}

pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}

pub async fn read_frame<R, T>(reader: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid IPC frame length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_round_trip_and_unknown_field_rejected() {
        let req = FetchRequest {
            id: 7,
            url: "https://example.com/page".into(),
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &req).await.unwrap();
        let decoded: FetchRequest = read_frame(&mut &wire[..]).await.unwrap();
        assert_eq!(decoded, req);

        // Unknown fields must fail closed.
        let bad = br##"{"id":7,"url":"https://example.com","channel":"#ops"}"##;
        let mut bad_wire = (bad.len() as u32).to_be_bytes().to_vec();
        bad_wire.extend_from_slice(bad);
        assert!(read_frame::<_, FetchRequest>(&mut &bad_wire[..]).await.is_err());
    }

    #[tokio::test]
    async fn oversized_frame_rejected() {
        let fake_len = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
        assert!(read_frame::<_, FetchRequest>(&mut &fake_len[..]).await.is_err());
    }
}
