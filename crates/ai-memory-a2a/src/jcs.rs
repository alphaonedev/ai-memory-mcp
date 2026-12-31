// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Strict RFC 8785 JSON Canonicalization Scheme (JCS) serializer for signed
//! A2A artifacts (CV-A4 Option B).
//!
//! All floating-point / non-integer JSON numbers are rejected fail-closed so
//! canonical bytes never depend on ECMAScript float formatting quirks or vary
//! across languages and SDKs.

use std::cmp::Ordering;
use std::fmt;

use serde::Serialize;
use serde_json::{Number, Value};

/// Maximum JSON container nesting depth accepted by [`canonical_jcs_bytes`].
pub const MAX_JCS_DEPTH: usize = 64;

/// Errors produced by [`canonical_jcs_bytes`] and [`to_jcs_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    /// A JSON number was floating-point or outside `i64`/`u64` integer range.
    NonIntegerNumber(String),
    /// Nesting depth exceeded [`MAX_JCS_DEPTH`].
    MaxDepthExceeded(usize),
    /// `serde_json::to_value` failed while converting a typed struct.
    Serialize(String),
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonIntegerNumber(n) => {
                write!(f, "JCS rejects non-integer JSON number: {n}")
            }
            Self::MaxDepthExceeded(max) => {
                write!(f, "JCS nesting depth exceeded maximum of {max}")
            }
            Self::Serialize(msg) => write!(f, "JCS serialization failed: {msg}"),
        }
    }
}

impl std::error::Error for JcsError {}

/// Canonicalize a serializable value into RFC 8785 JCS UTF-8 bytes, rejecting
/// any non-integer JSON number.
///
/// # Errors
///
/// Returns [`JcsError::Serialize`] if `value` fails to convert to JSON,
/// [`JcsError::MaxDepthExceeded`] if nesting exceeds [`MAX_JCS_DEPTH`], or
/// [`JcsError::NonIntegerNumber`] if any nested number is floating-point or
/// outside integer range.
pub fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, JcsError> {
    let json = serde_json::to_value(value).map_err(|e| JcsError::Serialize(e.to_string()))?;
    canonical_jcs_bytes(&json)
}

/// Canonicalize a [`Value`] into RFC 8785 JCS UTF-8 bytes:
/// - No insignificant whitespace.
/// - Object keys sorted by UTF-16 code unit sequence (RFC 8785 §3.2.3).
/// - Minimal JSON string escaping (RFC 8785 §3.2.2.2).
/// - Strictly integer numbers only (rejects all floats).
/// - Container nesting depth bounded at [`MAX_JCS_DEPTH`].
///
/// # Errors
///
/// Returns [`JcsError::MaxDepthExceeded`] when nesting exceeds
/// [`MAX_JCS_DEPTH`], or [`JcsError::NonIntegerNumber`] if any number in
/// `value` is not an exact `i64` or `u64` integer (including `1.0`, `1.5`,
/// `-0.0`, or `1e5`).
pub fn canonical_jcs_bytes(value: &Value) -> Result<Vec<u8>, JcsError> {
    let mut out = Vec::new();
    write_jcs_value(value, &mut out, 0)?;
    Ok(out)
}

/// Compare two JSON object keys by their UTF-16 code unit order (RFC 8785 §3.2.3).
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => match ca.cmp(&cb) {
                Ordering::Equal => {}
                ord => return ord,
            },
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}

fn write_jcs_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), JcsError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => write_jcs_number(n, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            if depth >= MAX_JCS_DEPTH {
                return Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH));
            }
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            if depth >= MAX_JCS_DEPTH {
                return Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH));
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| cmp_utf16(ka, kb));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs_value(v, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_number(n: &Number, out: &mut Vec<u8>) -> Result<(), JcsError> {
    if n.is_f64() {
        // `serde_json::Number::is_f64` is true only for numbers parsed/created
        // with a decimal point or exponent (e.g. `1.0`, `1.5`, `-0.0`, `1e5`).
        return Err(JcsError::NonIntegerNumber(n.to_string()));
    }
    if let Some(u) = n.as_u64() {
        out.extend_from_slice(u.to_string().as_bytes());
        Ok(())
    } else if let Some(i) = n.as_i64() {
        out.extend_from_slice(i.to_string().as_bytes());
        Ok(())
    } else {
        Err(JcsError::NonIntegerNumber(n.to_string()))
    }
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u8;
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(code >> 4) as usize]);
                out.push(HEX[(code & 0x0F) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_by_utf16_code_units() {
        // U+FB33 (BMP, UTF-16: 0xFB33) must sort AFTER U+1F600 (surrogate pair: 0xD83D 0xDE00),
        // which differs from UTF-8 / Unicode scalar value order.
        let v = json!({
            "\u{FB33}": 1,
            "\u{1F600}": 2,
            "b": 3,
            "a": 4,
            "\r": 5,
        });
        let got = String::from_utf8(canonical_jcs_bytes(&v).expect("jcs")).expect("utf8");
        assert_eq!(
            got,
            "{\"\\r\":5,\"a\":4,\"b\":3,\"\u{1F600}\":2,\"\u{FB33}\":1}"
        );
    }

    #[test]
    fn escapes_control_characters_minimally() {
        let v = json!("a\"b\\c\u{0008}d\u{000C}e\nf\rg\th\u{0001}i\u{001f}j/k");
        let got = String::from_utf8(canonical_jcs_bytes(&v).expect("jcs")).expect("utf8");
        assert_eq!(got, "\"a\\\"b\\\\c\\bd\\fe\\nf\\rg\\th\\u0001i\\u001fj/k\"");
    }

    #[test]
    fn rejects_all_floats_and_exponents() {
        for raw in ["1.0", "1.5", "-0.0", "1e5", "{\"a\":[0.25]}"] {
            let v: Value = serde_json::from_str(raw).expect("valid json");
            let err = canonical_jcs_bytes(&v).expect_err("must reject float");
            assert!(matches!(err, JcsError::NonIntegerNumber(_)));
            assert!(err.to_string().contains("non-integer"));
        }
    }

    #[test]
    fn accepts_integers_bools_null_and_arrays() {
        let v = json!({"z": true, "y": false, "x": null, "n": -42, "u": 0, "a": [1, 2, 3]});
        let got = String::from_utf8(canonical_jcs_bytes(&v).expect("jcs")).expect("utf8");
        assert_eq!(
            got,
            r#"{"a":[1,2,3],"n":-42,"u":0,"x":null,"y":false,"z":true}"#
        );
    }

    #[test]
    fn to_jcs_bytes_serializes_struct_and_reports_errors() {
        #[derive(Serialize)]
        struct Sample {
            b: i64,
            a: &'static str,
        }
        let bytes = to_jcs_bytes(&Sample { b: 7, a: "ok" }).expect("jcs");
        assert_eq!(bytes, br#"{"a":"ok","b":7}"#);

        let err = to_jcs_bytes(&1.25_f64).expect_err("float rejected");
        assert!(matches!(err, JcsError::NonIntegerNumber(_)));
    }

    #[test]
    fn rejects_nesting_beyond_max_jcs_depth() {
        let mut at_limit = Value::Null;
        for _ in 0..MAX_JCS_DEPTH {
            at_limit = Value::Array(vec![at_limit]);
        }
        assert!(canonical_jcs_bytes(&at_limit).is_ok());

        let too_deep = Value::Array(vec![at_limit]);
        let err = canonical_jcs_bytes(&too_deep).expect_err("depth 65 must fail");
        assert_eq!(err, JcsError::MaxDepthExceeded(MAX_JCS_DEPTH));
        assert!(err.to_string().contains("64"));
    }
}
