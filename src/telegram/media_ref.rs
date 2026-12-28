//! Telegram media URL parsing and Bot API file_id decoding.

use base64::{engine::general_purpose, Engine};

/// True when `dc_id` names a Telegram data centre grammers knows about.
pub fn is_valid_dc_id(dc_id: i32) -> bool {
    (1..=5).contains(&dc_id)
}

/// Decoded Bot API file_id structure.
#[derive(Debug, Clone)]
pub struct DecodedFileId {
    pub type_id: i32,
    pub dc_id: i32,
    pub id: i64,
    pub access_hash: i64,
    pub file_reference: Vec<u8>,
}

/// A parsed reference to a Telegram media file (legacy enum, kept for info handler).
#[derive(Debug, Clone)]
pub enum TelegramMediaRef {
    /// Public/private message: `t.me/c/{chat_id}/{msg_id}` or `t.me/{username}/{msg_id}`.
    Message { chat: TelegramChat, message_id: i64 },
    /// Bot API file ID.
    FileId(String),
}

#[derive(Debug, Clone)]
pub enum TelegramChat {
    /// Numeric (private) chat: channel ID or negative group ID.
    Id(i64),
    /// Username (public) channel/group.
    Username(String),
}

/// Parse a Telegram URL or file_id string into a `TelegramMediaRef` (legacy helper).
pub fn parse_telegram_url(url: &str) -> Option<TelegramMediaRef> {
    // Strip query/fragment before looking at path segments.
    let clean = url.split(['?', '#']).next().unwrap_or(url);
    let lower = clean.to_ascii_lowercase();
    let marker = ["t.me/", "telegram.me/"]
        .iter()
        .find_map(|m| lower.find(m).map(|i| (i, m.len())))
        .map(|(i, len)| i + len);

    if let Some(start) = marker {
        let rest = &clean[start..];
        let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            return None;
        }

        if segments[0].eq_ignore_ascii_case("c") {
            // Private: t.me/c/{chat_id}/{msg_id} or forum t.me/c/{chat_id}/{topic}/{msg_id}.
            let chat_id: i64 = segments.get(1)?.parse().ok()?;
            let msg_id: i64 = last_numeric_segment(&segments[2..])?;
            return Some(TelegramMediaRef::Message {
                chat: TelegramChat::Id(chat_id),
                message_id: msg_id,
            });
        }

        // Public: t.me/{username}/{msg_id} or t.me/{username}/{topic}/{msg_id}.
        let username = segments[0];
        let valid_username = username
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && username.len() >= 2
            && username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_username {
            return None;
        }
        let msg_id: i64 = last_numeric_segment(&segments[1..])?;
        return Some(TelegramMediaRef::Message {
            chat: TelegramChat::Username(username.to_string()),
            message_id: msg_id,
        });
    }

    // Treat anything else that looks like a Bot API file_id (base64url-ish).
    if !url.contains('/') && !url.contains('.') && url.len() > 20 {
        return Some(TelegramMediaRef::FileId(url.to_string()));
    }

    None
}

/// Return the last purely-numeric path segment as an i64.
///
/// Forum links carry a topic id before the message id, so the last numeric
/// segment is always the message id.
fn last_numeric_segment(segments: &[&str]) -> Option<i64> {
    let last = segments.last()?;
    if last.is_empty() || !last.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    last.parse().ok()
}

/// Decode a Bot API file_id into its components.
///
/// Ported from Python's `decode_file_id` in `mediaflow_proxy/utils/telegram.py`.
pub fn decode_file_id(file_id: &str) -> Option<DecodedFileId> {
    // Telegram uses URL-safe base64 without padding; try both with and without padding
    let decoded = general_purpose::URL_SAFE_NO_PAD
        .decode(file_id)
        .or_else(|_| general_purpose::URL_SAFE.decode(file_id))
        .ok()?;

    // RLE-decode the raw bytes
    let data = rle_decode(&decoded);

    if data.len() < 20 {
        return None;
    }

    let mut pos = 0usize;

    // type_id: 4 bytes little-endian i32
    let type_id_raw = i32::from_le_bytes(data[pos..pos + 4].try_into().ok()?);
    pos += 4;

    const TYPE_ID_FILE_REFERENCE_FLAG: i32 = 1 << 25;
    let has_reference = (type_id_raw & TYPE_ID_FILE_REFERENCE_FLAG) != 0;
    let type_id = type_id_raw & 0x00FF_FFFF;

    // dc_id: 4 bytes little-endian i32
    if pos + 4 > data.len() {
        return None;
    }
    let dc_id = i32::from_le_bytes(data[pos..pos + 4].try_into().ok()?);
    if !is_valid_dc_id(dc_id) {
        return None;
    }
    pos += 4;

    // Optional file_reference (TL byte-string)
    let file_reference = if has_reference {
        if pos >= data.len() {
            return None;
        }
        let (fref, consumed) = read_tl_bytes(&data[pos..])?;
        pos += consumed;
        fref
    } else {
        vec![]
    };

    // id: 8 bytes LE i64
    // access_hash: 8 bytes LE i64
    if pos + 16 > data.len() {
        return None;
    }
    let id = i64::from_le_bytes(data[pos..pos + 8].try_into().ok()?);
    pos += 8;
    let access_hash = i64::from_le_bytes(data[pos..pos + 8].try_into().ok()?);

    Some(DecodedFileId {
        type_id,
        dc_id,
        id,
        access_hash,
        file_reference,
    })
}

/// RLE-decode Telegram's file_id encoding.
///
/// `\x00\xNN` → `NN` zero bytes.
fn rle_decode(data: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == 0 && i + 1 < data.len() {
            let count = data[i + 1] as usize;
            result.extend(std::iter::repeat_n(0u8, count));
            i += 2;
        } else {
            result.push(data[i]);
            i += 1;
        }
    }
    result
}

/// Read a TL byte-string (length-prefixed) from a byte slice.
///
/// Returns `(bytes, bytes_consumed_from_slice)`.
fn read_tl_bytes(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    if data.is_empty() {
        return None;
    }
    let (len, header_size) = if data[0] == 254 {
        // Long format: next 3 bytes are the length, little-endian
        if data.len() < 4 {
            return None;
        }
        let len = u32::from_le_bytes([data[1], data[2], data[3], 0]) as usize;
        (len, 4)
    } else {
        (data[0] as usize, 1)
    };

    let end = header_size + len;
    if end > data.len() {
        return None;
    }
    let content = data[header_size..end].to_vec();

    // TL strings are padded to 4-byte alignment
    let padded = (end + 3) & !3;
    let consumed = if padded <= data.len() { padded } else { end };

    Some((content, consumed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_private_link() {
        let r = parse_telegram_url("https://t.me/c/1234567890/42");
        assert!(matches!(
            r,
            Some(TelegramMediaRef::Message {
                chat: TelegramChat::Id(1234567890),
                message_id: 42
            })
        ));
    }

    #[test]
    fn test_parse_public_link() {
        let r = parse_telegram_url("https://t.me/someChannel/100");
        assert!(matches!(
            r,
            Some(TelegramMediaRef::Message {
                chat: TelegramChat::Username(_),
                message_id: 100
            })
        ));
    }

    #[test]
    fn test_forum_links_use_last_message_id() {
        let r = parse_telegram_url("https://t.me/c/1234567890/5/678?single");
        assert!(matches!(
            r,
            Some(TelegramMediaRef::Message {
                chat: TelegramChat::Id(1234567890),
                message_id: 678
            })
        ));

        let public = parse_telegram_url("https://t.me/someChannel/7/99");
        assert!(matches!(
            public,
            Some(TelegramMediaRef::Message {
                chat: TelegramChat::Username(ref name),
                message_id: 99
            }) if name == "someChannel"
        ));
    }

    #[test]
    fn test_rle_decode_empty() {
        assert_eq!(rle_decode(&[]), Vec::<u8>::new());
    }

    #[test]
    fn test_rle_decode_run() {
        // \x00\x03 → three zero bytes
        assert_eq!(rle_decode(&[0x00, 0x03]), vec![0, 0, 0]);
    }

    #[test]
    fn test_is_valid_dc_id() {
        assert!(!is_valid_dc_id(0));
        assert!(!is_valid_dc_id(6));
        assert!(!is_valid_dc_id(99));
        assert!(!is_valid_dc_id(-1));
        for dc in 1..=5 {
            assert!(is_valid_dc_id(dc));
        }
    }

    fn encode_file_id(dc_id: i32) -> String {
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x0102_0304i32.to_le_bytes());
        raw.extend_from_slice(&dc_id.to_le_bytes());
        raw.extend_from_slice(&0x1111_1111_1111_1111i64.to_le_bytes());
        raw.extend_from_slice(&0x2222_2222_2222_2222i64.to_le_bytes());

        let mut rle = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == 0 {
                let mut run = 0u8;
                while i < raw.len() && raw[i] == 0 && run < u8::MAX {
                    run += 1;
                    i += 1;
                }
                rle.push(0);
                rle.push(run);
            } else {
                rle.push(raw[i]);
                i += 1;
            }
        }
        general_purpose::URL_SAFE_NO_PAD.encode(rle)
    }

    #[test]
    fn test_decode_file_id_dc_id_bounds() {
        for dc in 1..=5 {
            let decoded = decode_file_id(&encode_file_id(dc)).expect("valid dc should decode");
            assert_eq!(decoded.dc_id, dc);
        }
        for dc in [0, 6, 99, -1] {
            assert!(
                decode_file_id(&encode_file_id(dc)).is_none(),
                "dc {} must be rejected",
                dc
            );
        }
    }
}
