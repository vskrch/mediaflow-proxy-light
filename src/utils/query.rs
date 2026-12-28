//! Query-string helpers shared by middleware and handlers.
//!
//! Standard form decoding treats `+` as a space. Destination parameters (`d`
//! and `url`) are special: base64 payloads legitimately contain `+`, so for
//! those two keys `+` is preserved verbatim.

use std::borrow::Cow;

/// Decode one query-string value according to the key's rules.
pub fn decode_query_value(key: &str, raw: &str) -> String {
    let prepared: Cow<'_, str> = if key == "d" || key == "url" {
        Cow::Borrowed(raw)
    } else if raw.contains('+') {
        Cow::Owned(raw.replace('+', " "))
    } else {
        Cow::Borrowed(raw)
    };

    match urlencoding::decode(&prepared) {
        Ok(decoded) => decoded.into_owned(),
        Err(_) => prepared.into_owned(),
    }
}

/// Decode a raw query string into ordered key/value pairs.
pub fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let key = urlencoding::decode(key)
                .unwrap_or(Cow::Borrowed(key))
                .into_owned();
            if key.is_empty() {
                return None;
            }
            let value = decode_query_value(&key, value);
            Some((key, value))
        })
        .collect()
}

/// Look up a single decoded query parameter.
pub fn query_param(query: &str, wanted: &str) -> Option<String> {
    parse_query_pairs(query)
        .into_iter()
        .find(|(k, _)| k == wanted)
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plus_is_space_except_for_destination_params() {
        assert_eq!(
            decode_query_value("h_Authorization", "Bearer+tok"),
            "Bearer tok"
        );
        assert_eq!(decode_query_value("api_password", "a+b"), "a b");
        assert_eq!(decode_query_value("d", "http://x/a+b"), "http://x/a+b");
        assert_eq!(decode_query_value("url", "abc+def"), "abc+def");
        assert_eq!(decode_query_value("d", "abc%2Bdef"), "abc+def");
        assert_eq!(decode_query_value("h_Referer", "a%2Bb+c"), "a+b c");
    }

    #[test]
    fn parse_query_pairs_decodes_in_order() {
        let pairs = parse_query_pairs("d=abc+def&h_Authorization=Bearer+tok&url=xyz+123");
        assert_eq!(
            pairs,
            vec![
                ("d".to_string(), "abc+def".to_string()),
                ("h_Authorization".to_string(), "Bearer tok".to_string()),
                ("url".to_string(), "xyz+123".to_string()),
            ]
        );
    }
}
