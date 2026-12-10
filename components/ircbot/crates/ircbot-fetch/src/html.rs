//! Safe, O(1)-memory HTML `<head>` title extractor.
//!
//! Extracts `og:title` first with `<title>` fallback (Decision #2), skips
//! comments, `<script>`, and `<style>`, stops immediately at `</head>`,
//! decodes HTML entities, and sanitises output for IRC.

use ircbot_proto::sanitize::{decode_html_entities, sanitize_irc_text};

pub const MAX_TITLE_CHARS: usize = 200;

/// Extract the best title from raw HTML bytes (`og:title` preferred, `<title>` fallback).
pub fn extract_title(html_bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(html_bytes);
    let mut og_title: Option<String> = None;
    let mut html_title: Option<String> = None;

    let bytes = text.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(lt_rel) = text[i..].find('<') else {
            break;
        };
        i += lt_rel;

        // HTML comment: <!-- ... -->
        if text[i..].starts_with("<!--") {
            if let Some(end_rel) = text[i + 4..].find("-->") {
                i += 4 + end_rel + 3;
                continue;
            }
            break;
        }

        // Find end of tag, respecting quoted attribute values.
        let Some(tag_end) = find_tag_end(&text[i..]) else {
            break;
        };
        let tag_inner = &text[i + 1..i + tag_end];
        i += tag_end + 1;

        let trimmed = tag_inner.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Closing </head> or opening <body>: stop scanning immediately.
        if let Some(closing) = trimmed.strip_prefix('/') {
            let name = first_word(closing);
            if name.eq_ignore_ascii_case("head") {
                break;
            }
            continue;
        }

        let tag_name = first_word(trimmed);
        if tag_name.eq_ignore_ascii_case("body") {
            break;
        }

        if tag_name.eq_ignore_ascii_case("script") || tag_name.eq_ignore_ascii_case("style") {
            if !trimmed.ends_with('/') {
                let close_pat = format!("</{}", tag_name.to_ascii_lowercase());
                if let Some(skip_end) = find_closing_tag_ci(&text[i..], &close_pat) {
                    i += skip_end;
                } else {
                    break;
                }
            }
            continue;
        }

        if tag_name.eq_ignore_ascii_case("meta") && og_title.is_none() {
            let attrs = parse_attrs(&trimmed[tag_name.len()..]);
            let is_og = attrs.iter().any(|(k, v)| {
                (k.eq_ignore_ascii_case("property") || k.eq_ignore_ascii_case("name"))
                    && v.eq_ignore_ascii_case("og:title")
            });
            if is_og
                && let Some((_, content)) = attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content"))
            {
                let decoded = decode_html_entities(content);
                let clean = sanitize_irc_text(&decoded, MAX_TITLE_CHARS);
                if !clean.is_empty() {
                    og_title = Some(clean);
                }
            }
            continue;
        }

        if tag_name.eq_ignore_ascii_case("title") && html_title.is_none() && !trimmed.ends_with('/')
        {
            if let Some(end_rel) = find_ci(&text[i..], "</title") {
                let raw_title = &text[i..i + end_rel];
                let decoded = decode_html_entities(raw_title);
                let clean = sanitize_irc_text(&decoded, MAX_TITLE_CHARS);
                if !clean.is_empty() {
                    html_title = Some(clean);
                }
                if let Some(gt_rel) = text[i + end_rel..].find('>') {
                    i += end_rel + gt_rel + 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }

    og_title.or(html_title)
}

fn first_word(s: &str) -> &str {
    let end = s
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(s.len());
    &s[..end]
}

fn find_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(idx);
        }
    }
    None
}

fn find_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    hb.windows(nb.len())
        .position(|w| w.iter().zip(nb).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

fn find_closing_tag_ci(haystack: &str, close_prefix_lower: &str) -> Option<usize> {
    let start = find_ci(haystack, close_prefix_lower)?;
    let gt = haystack[start..].find('>')?;
    Some(start + gt + 1)
}

fn parse_attrs(mut s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        s = s.trim_start();
        if s.is_empty() || s == "/" {
            break;
        }
        let name_end = s
            .find(|c: char| c.is_ascii_whitespace() || c == '=' || c == '/')
            .unwrap_or(s.len());
        if name_end == 0 {
            s = &s[1..];
            continue;
        }
        let name = s[..name_end].to_string();
        s = s[name_end..].trim_start();
        if let Some(after_eq) = s.strip_prefix('=') {
            s = after_eq.trim_start();
            let (val, rest) = if let Some(inner) = s.strip_prefix('"') {
                match inner.find('"') {
                    Some(end) => (&inner[..end], &inner[end + 1..]),
                    None => (inner, ""),
                }
            } else if let Some(inner) = s.strip_prefix('\'') {
                match inner.find('\'') {
                    Some(end) => (&inner[..end], &inner[end + 1..]),
                    None => (inner, ""),
                }
            } else {
                let end = s
                    .find(|c: char| c.is_ascii_whitespace() || c == '/')
                    .unwrap_or(s.len());
                (&s[..end], &s[end..])
            };
            out.push((name, val.to_string()));
            s = rest;
        } else {
            out.push((name, String::new()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_og_title_over_title() {
        let html = br#"<html><head>
            <title>Noisy Site | Article</title>
            <meta property="og:title" content="Clean OG &amp; Title">
        </head><body><title>Ignored</title></body></html>"#;
        assert_eq!(extract_title(html), Some("Clean OG & Title".into()));
    }

    #[test]
    fn falls_back_to_title_and_sanitizes_injection() {
        let html = b"<html><head><title>\x034EVIL\x02\r\nPRIVMSG #lab :INJECTED</title></head>";
        let got = extract_title(html).unwrap();
        assert_eq!(got, "EVIL PRIVMSG #lab :INJECTED");
        assert!(!got.contains('\r'));
        assert!(!got.contains('\n'));
    }

    #[test]
    fn skips_comments_and_scripts_and_stops_at_head_end() {
        let html = br#"<html><head>
            <!-- <title>Comment Title</title> -->
            <script>var s = "<title>Script Title</title>";</script>
        </head><body><title>Body Title</title></body></html>"#;
        assert_eq!(extract_title(html), None);
    }
}
