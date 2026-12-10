//! IRC text sanitisation, URL extraction, HTML entity decoding, and YouTube ID parsing.

use url::Url;

/// Sanitise arbitrary untrusted text into a safe single-line IRC string.
///
/// Strips CR, LF, NUL, mIRC color codes (`\x03[0-9]{1,2}(,[0-9]{1,2})?`),
/// hex colors (`\x04[0-9a-fA-F]{6}(,[0-9a-fA-F]{6})?`), IRC formatting controls,
/// all other C0/C1 control characters and Unicode bidi overrides, collapses
/// runs of whitespace into single ASCII spaces, trims, and truncates to `max_chars`.
pub fn sanitize_irc_text(input: &str, max_chars: usize) -> String {
    let bytes = input.as_bytes();
    let mut cleaned = String::with_capacity(input.len().min(max_chars.saturating_mul(2)));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // mIRC colour code: \x03 followed by optional 1-2 digits and optional ,1-2 digits
            0x03 => {
                i += 1;
                let mut digits = 0;
                while i < bytes.len() && bytes[i].is_ascii_digit() && digits < 2 {
                    i += 1;
                    digits += 1;
                }
                if digits > 0 && i < bytes.len() && bytes[i] == b',' {
                    let save = i;
                    i += 1;
                    let mut bg = 0;
                    while i < bytes.len() && bytes[i].is_ascii_digit() && bg < 2 {
                        i += 1;
                        bg += 1;
                    }
                    if bg == 0 {
                        i = save;
                    }
                }
            }
            // Hex colour code: \x04 + 6 hex digits (+ optional ,6 hex digits)
            0x04 => {
                i += 1;
                if i + 6 <= bytes.len() && bytes[i..i + 6].iter().all(u8::is_ascii_hexdigit) {
                    i += 6;
                    if i + 7 <= bytes.len()
                        && bytes[i] == b','
                        && bytes[i + 1..i + 7].iter().all(u8::is_ascii_hexdigit)
                    {
                        i += 7;
                    }
                }
            }
            // IRC formatting toggles / CTCP / CR / LF / NUL
            0x00..=0x08 | 0x0b..=0x1f | 0x7f => {
                i += 1;
            }
            // Tab / newline / carriage return -> space
            b'\t' | b'\n' => {
                cleaned.push(' ');
                i += 1;
            }
            _ => {
                let ch = input[i..].chars().next().unwrap();
                i += ch.len_utf8();
                if is_forbidden_unicode(ch) {
                    continue;
                }
                if ch.is_whitespace() {
                    cleaned.push(' ');
                } else {
                    cleaned.push(ch);
                }
            }
        }
    }

    let mut collapsed = String::with_capacity(cleaned.len().min(max_chars));
    let mut prev_space = true;
    let mut count = 0;
    for ch in cleaned.chars() {
        if ch == ' ' {
            if !prev_space && count < max_chars {
                collapsed.push(' ');
                count += 1;
                prev_space = true;
            }
        } else {
            if count >= max_chars {
                break;
            }
            collapsed.push(ch);
            count += 1;
            prev_space = false;
        }
    }
    while collapsed.ends_with(' ') {
        collapsed.pop();
    }
    collapsed
}

fn is_forbidden_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{0080}'..='\u{009f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Extract up to `limit` candidate `http://` / `https://` URLs from a chat line.
pub fn extract_urls(line: &str, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    if limit == 0 {
        return out;
    }
    for tok in line.split_whitespace() {
        let trimmed = tok
            .trim_start_matches(['<', '(', '[', '"', '\''])
            .trim_end_matches(['>', ')', ']', '"', '\'', '.', ',', ';', '!', '?']);
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            out.push(trimmed.to_string());
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// If `url` points to a YouTube video (`youtube.com/watch?v=`, `youtu.be/`,
/// `youtube.com/shorts/`), return its validated 11-character video ID.
pub fn extract_youtube_id(url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    let id = if host == "youtu.be" || host == "www.youtu.be" {
        url.path().trim_start_matches('/').split('/').next()?.to_string()
    } else if host == "youtube.com"
        || host == "www.youtube.com"
        || host == "m.youtube.com"
        || host == "music.youtube.com"
    {
        if url.path() == "/watch" {
            url.query_pairs()
                .find(|(k, _)| k == "v")
                .map(|(_, v)| v.into_owned())?
        } else {
            let rest = url.path().strip_prefix("/shorts/")?;
            rest.split('/').next()?.to_string()
        }
    } else {
        return None;
    };

    if id.len() == 11
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(id)
    } else {
        None
    }
}

/// Decode common named and numeric HTML entities (`&amp;`, `&#39;`, `&#x2014;`, ...).
pub fn decode_html_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';').filter(|&idx| idx <= 12) {
            let entity = &after[..semi];
            if let Some(decoded) = decode_one_entity(entity) {
                out.push_str(&decoded);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn decode_one_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".into()),
        "lt" => Some("<".into()),
        "gt" => Some(">".into()),
        "quot" => Some("\"".into()),
        "apos" => Some("'".into()),
        "nbsp" => Some(" ".into()),
        "mdash" => Some("—".into()),
        "ndash" => Some("–".into()),
        "hellip" => Some("…".into()),
        "laquo" => Some("«".into()),
        "raquo" => Some("»".into()),
        "lsquo" => Some("‘".into()),
        "rsquo" => Some("’".into()),
        "ldquo" => Some("“".into()),
        "rdquo" => Some("”".into()),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            let cp = u32::from_str_radix(&entity[2..], 16).ok()?;
            char::from_u32(cp).map(|c| c.to_string())
        }
        _ if entity.starts_with('#') => {
            let cp = entity[1..].parse::<u32>().ok()?;
            char::from_u32(cp).map(|c| c.to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_mirc_colors_and_crlf_injection() {
        let evil = "\x034,1EVIL\x02\r\nPRIVMSG #lab :INJECTED\t  title   here";
        let clean = sanitize_irc_text(evil, 200);
        assert_eq!(clean, "EVIL PRIVMSG #lab :INJECTED title here");
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
    }

    #[test]
    fn truncates_to_char_cap() {
        let long = "a".repeat(300);
        assert_eq!(sanitize_irc_text(&long, 200).chars().count(), 200);
    }

    #[test]
    fn extracts_youtube_ids_strictly() {
        assert_eq!(
            extract_youtube_id(&Url::parse("https://www.youtube.com/watch?v=dQw4w9WgXcQ").unwrap()),
            Some("dQw4w9WgXcQ".into())
        );
        assert_eq!(
            extract_youtube_id(&Url::parse("https://youtu.be/dQw4w9WgXcQ?t=42").unwrap()),
            Some("dQw4w9WgXcQ".into())
        );
        assert_eq!(
            extract_youtube_id(&Url::parse("https://youtube.com/shorts/dQw4w9WgXcQ").unwrap()),
            Some("dQw4w9WgXcQ".into())
        );
        assert_eq!(
            extract_youtube_id(&Url::parse("https://www.youtube.com/watch?v=bad").unwrap()),
            None
        );
    }

    #[test]
    fn decodes_html_entities() {
        assert_eq!(
            decode_html_entities("Rust &amp; Go &#8212; &#x27;Fast&#x27;"),
            "Rust & Go — 'Fast'"
        );
    }
}
