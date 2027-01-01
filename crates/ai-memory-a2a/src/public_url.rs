// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Public base URL validation and resolution for the Agent Card.

/// Env var naming the externally reachable base URL of this daemon (scheme and
/// authority, no path), advertised in the Agent Card. When it is unset or not
/// a valid base URL the card advertises the daemon's own scheme and bind
/// address instead. The request's `Host` and `X-Forwarded-Proto` headers are
/// NEVER consulted (they are caller-controlled).
pub const ENV_PUBLIC_URL: &str = "AI_MEMORY_PUBLIC_URL";
/// Longest accepted public base URL.
const MAX_PUBLIC_URL_LEN: usize = 255;

/// The valid form of a configured public base URL: `http://` or `https://`
/// authority only: a non-empty host and an optional port 1-65535; no path,
/// userinfo, query, fragment, whitespace, control characters or backslash;
/// at most 255 bytes; trailing slashes trimmed. `None` for anything else
/// (fail closed). The daemon serves A2A at its own fixed route; a path prefix
/// belongs to the reverse proxy in front of it, never to the advertised base.
///
/// decision: a non-empty RFC 3986 host and a canonical 1-65535 port over the
/// bare RFC 3986 authority because RFC 9110 requires a host for http(s) and an
/// empty host, a malformed host or an out-of-range port would make the card
/// advertise an unusable base.
#[must_use]
pub fn valid_public_url(raw: &str) -> Option<String> {
    let t = raw.trim().trim_end_matches('/');
    let rest = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))?;
    let ok = t.len() <= MAX_PUBLIC_URL_LEN
        && rest.chars().all(|c| {
            !c.is_whitespace() && !c.is_control() && !matches!(c, '@' | '?' | '#' | '\\' | '/')
        })
        && valid_authority(rest);
    ok.then(|| t.to_string())
}

/// `host[:port]` of a public base URL (RFC 3986 `host [ ":" port ]`). The
/// host is non-empty: a bracketed IPv6 literal (parsed as an
/// [`std::net::Ipv6Addr`], with an optional `%25` zone of unreserved or
/// percent-encoded characters), or a `reg-name` restricted to ALPHA, DIGIT,
/// `-._~`, and sub-delims (percent-escapes are refused fail-closed, #8681, so
/// WHATWG URL parsers never reject an advertised host). The port, when a colon
/// follows the host, is 1 to 5 digits in 1..=65535 with no leading zero, so the
/// published URL never echoes a non-canonical port.
///
/// decision: the RFC 3986 grammar over the earlier "any byte but a bracket"
/// predicate because a host with angle brackets, quotes or a non-ASCII letter
/// would make the card advertise an unusable base (sec r5 INFO-2).
fn valid_authority(authority: &str) -> bool {
    let (host_ok, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((literal, after)) = inner.split_once(']') else {
            return false;
        };
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return false,
        };
        (valid_ipv6_literal(literal), port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (valid_reg_name(host), Some(port)),
            None => (valid_reg_name(authority), None),
        }
    };
    host_ok && port.is_none_or(valid_port)
}

/// A port of 1 to 5 digits, 1..=65535, without a leading zero (zero-allocation
/// byte-level core verified by Kani `#10882`).
#[must_use]
pub(crate) fn valid_port_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 5 {
        return false;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return false;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return false;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    (1..=65535).contains(&acc)
}

/// A port of 1 to 5 digits, 1..=65535, without a leading zero.
fn valid_port(port: &str) -> bool {
    valid_port_bytes(port.as_bytes())
}

/// The text between the brackets of an IPv6 host: an address, optionally
/// followed by `%25` and a non-empty zone id (RFC 6874).
fn valid_ipv6_literal(literal: &str) -> bool {
    let (addr, zone) = match literal.split_once("%25") {
        Some((addr, zone)) => (addr, Some(zone)),
        None => (literal, None),
    };
    addr.parse::<std::net::Ipv6Addr>().is_ok()
        && zone.is_none_or(|z| !z.is_empty() && escaped_text(z, is_unreserved))
}

/// A non-empty host name safe for both RFC 3986 and WHATWG URL parsers
/// (zero-allocation byte-level core verified by Kani `#10882`).
#[must_use]
pub(crate) fn valid_reg_name_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    for &b in bytes {
        if !(is_unreserved(b) || is_sub_delim(b)) {
            return false;
        }
    }
    true
}

/// A non-empty host name safe for both RFC 3986 and WHATWG URL parsers:
/// unreserved and sub-delims ASCII bytes only. Percent-escapes are rejected
/// fail-closed (#8681) because WHATWG host parsing refuses forbidden host code
/// points and control bytes encoded as `%HH`.
fn valid_reg_name(host: &str) -> bool {
    valid_reg_name_bytes(host.as_bytes())
}

/// RFC 3986 `unreserved`: ALPHA, DIGIT and `-._~`.
const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 `sub-delims`.
const fn is_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// Every byte of `text` satisfies `allowed`, or is a `%` followed by two hex
/// digits. One pass, no allocation; a non-ASCII byte is never allowed.
fn escaped_text(text: &str, allowed: fn(u8) -> bool) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex_ok = bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
            if !hex_ok {
                return false;
            }
            i += 3;
        } else if allowed(b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// The base URL the Agent Card advertises: a valid configured `public_url`
/// wins; otherwise `{scheme}://{bind_addr}` where the scheme is `https` when
/// the daemon serves TLS. Pure: the caller supplies every input.
#[must_use]
pub fn resolve_card_base_url(public_url: Option<&str>, tls: bool, bind_addr: &str) -> String {
    if let Some(url) = public_url {
        if let Some(valid) = valid_public_url(url) {
            return valid;
        }
        tracing::warn!(
            target: "a2a",
            "{ENV_PUBLIC_URL} is not a valid http(s) base URL; advertising the bind address"
        );
    }
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{bind_addr}")
}
