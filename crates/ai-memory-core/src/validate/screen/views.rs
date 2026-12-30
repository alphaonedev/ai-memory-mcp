// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8855 round 2, invariants (d) and (e): the screen is fail closed by
//! construction, not by a list of forms.
//!
//! - (d) NESTING: a value that carries escapes (JSON / backslash), invisible
//!   format characters, fullwidth or homoglyph letters, or `%XX` escapes is
//!   screened again in its decoded *views*. The chain unescapes at most
//!   [`MAX_NESTED_SCREEN_DEPTH`] levels; a value that still decodes past the
//!   bound is a finding ([`KIND_DEPTH_BOUND`]). Views are built only for a
//!   text of at most [`MAX_VIEW_SCREEN_BYTES`]; a larger text that needs a
//!   view is a finding ([`KIND_SIZE_BOUND`]).
//! - (e) RE-SCREEN: after redaction the redacted copy is screened AGAIN, and
//!   so is every view of it. Anything other than clean adds
//!   [`KIND_RESIDUAL`] and the whole value becomes the placeholder; the
//!   write funnels refuse such a copy instead of storing it
//!   ([`super::ResidualRefusal`]).
//!
//! Every pass is linear: each view is one forward walk over its input and
//! the chain has a fixed length, so the cost is `O(depth * n)`.

use super::REDACTION_PLACEHOLDER;

/// Unescape levels the screen resolves (ruling (d)).
pub const MAX_NESTED_SCREEN_DEPTH: usize = 4;
/// Largest text, in bytes, the decoded views are built for (ruling (d)).
pub const MAX_VIEW_SCREEN_BYTES: usize = 1 << 20;

/// Added when the redacted copy, or a view of it, still screens as a hit.
pub const KIND_RESIDUAL: &str = "redaction_residual";
/// Added when a value still decodes past [`MAX_NESTED_SCREEN_DEPTH`].
pub const KIND_DEPTH_BOUND: &str = "nested_depth_bound";
/// Added when a text that needs a view is larger than [`MAX_VIEW_SCREEN_BYTES`].
pub const KIND_SIZE_BOUND: &str = "nested_size_bound";

/// One screen pass: the kinds it found and the redacted copy.
pub type Pass = fn(&str) -> (Vec<&'static str>, String);

/// The escape byte of JSON / C-family strings.
const ESCAPE: char = '\\';
/// The percent-encoding sigil.
const PERCENT: char = '%';
/// Hex digits of a `\uHHHH` escape.
const UNICODE_ESCAPE_DIGITS: usize = 4;
/// Distance from a fullwidth form (U+FF01..=U+FF5E) to its ASCII twin.
const FULLWIDTH_OFFSET: u32 = 0xFEE0;
const FULLWIDTH_FIRST: char = '\u{ff01}';
const FULLWIDTH_LAST: char = '\u{ff5e}';
/// Highest byte a `%XX` escape decodes to in a view (ASCII only, so a view
/// is always valid UTF-8).
const MAX_PERCENT_DECODED: u8 = 0x7f;

/// Invisible format characters a view drops (zero-width, bidi controls,
/// word joiners, BOM). Delegates to [`crate::yaml_frontmatter::is_hidden_text_char`]
/// (#9636 single hidden-character list).
const fn is_invisible_format(c: char) -> bool {
    crate::yaml_frontmatter::is_hidden_text_char(c)
}

/// Cyrillic and Greek letters that render as a Latin letter.
fn homoglyph(c: char) -> Option<char> {
    Some(match c {
        'а' | 'α' => 'a',
        'е' | 'ε' => 'e',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'ѕ' => 's',
        'і' | 'ι' => 'i',
        'ј' => 'j',
        'ԁ' => 'd',
        'ԝ' | 'ω' => 'w',
        'А' | 'Α' => 'A',
        'В' | 'Β' => 'B',
        'Е' | 'Ε' => 'E',
        'К' | 'Κ' => 'K',
        'М' | 'Μ' => 'M',
        'Н' | 'Η' => 'H',
        'О' | 'Ο' => 'O',
        'Р' | 'Ρ' => 'P',
        'С' => 'C',
        'Т' | 'Τ' => 'T',
        'Х' | 'Χ' => 'X',
        'Ѕ' => 'S',
        'І' | 'Ι' => 'I',
        _ => return None,
    })
}

fn hex_value(c: char) -> Option<u32> {
    c.to_digit(16)
}

/// `#10830` (`STD2-P2-2`) — bounded scan length for an HTML entity body
/// between `&` and `;` (allows HTML5 leading-zero padded numeric entities such
/// as `&#00000000065;` while bounding worst-case lookahead).
const MAX_HTML_ENTITY_BODY: usize = 32;

/// `#10830` (`STD2-P2-2`) — fold Mathematical Alphanumeric Symbols
/// (`U+1D400..=U+1D7FF`), BMP letterlike math exceptions, superscript/subscript
/// digits, and circled/compatibility Latin/digit forms (NFKC compatibility
/// decomposition to ASCII) so styled credential tokens cannot bypass screening.
fn fold_nfkc_math_alphanumeric(c: char) -> Option<char> {
    let cp = u32::from(c);
    // Mathematical Alphanumeric Latin blocks (13 styles of 26 upper + 26 lower).
    if (0x1D400..=0x1D6A3).contains(&cp) {
        let offset = (cp - 0x1D400) % 52;
        return if offset < 26 {
            char::from_u32(u32::from(b'A') + offset)
        } else {
            char::from_u32(u32::from(b'a') + (offset - 26))
        };
    }
    // Mathematical Alphanumeric Digits (5 styles of 10 digits: U+1D7CE..=U+1D7FF).
    if (0x1D7CE..=0x1D7FF).contains(&cp) {
        let digit = (cp - 0x1D7CE) % 10;
        return char::from_u32(u32::from(b'0') + digit);
    }
    // Circled ASCII letters (U+24B6..=U+24CF uppercase, U+24D0..=U+24E9 lowercase).
    if (0x24B6..=0x24CF).contains(&cp) {
        return char::from_u32(u32::from(b'A') + (cp - 0x24B6));
    }
    if (0x24D0..=0x24E9).contains(&cp) {
        return char::from_u32(u32::from(b'a') + (cp - 0x24D0));
    }
    // Subscript digits ₀..₉ (U+2080..=U+2089) and superscript ⁰, ⁴..⁹.
    if (0x2080..=0x2089).contains(&cp) {
        return char::from_u32(u32::from(b'0') + (cp - 0x2080));
    }
    if (0x2074..=0x2079).contains(&cp) {
        return char::from_u32(u32::from(b'0') + (cp - 0x2070));
    }
    // BMP Letterlike math exceptions & Latin-1 superscripts / math dotless.
    Some(match c {
        '\u{210E}' => 'h',
        '\u{212C}' => 'B',
        '\u{2130}' => 'E',
        '\u{2131}' => 'F',
        '\u{210B}' | '\u{210C}' | '\u{210D}' => 'H',
        '\u{2110}' | '\u{2111}' => 'I',
        '\u{2112}' => 'L',
        '\u{2133}' => 'M',
        '\u{211B}' | '\u{211C}' | '\u{211D}' => 'R',
        '\u{212F}' => 'e',
        '\u{210A}' => 'g',
        '\u{2134}' => 'o',
        '\u{2102}' | '\u{212D}' => 'C',
        '\u{2115}' => 'N',
        '\u{2119}' => 'P',
        '\u{211A}' => 'Q',
        '\u{2124}' | '\u{2128}' => 'Z',
        '\u{1D6A4}' => 'i',
        '\u{1D6A5}' => 'j',
        '\u{2070}' => '0',
        '\u{00B9}' => '1',
        '\u{00B2}' => '2',
        '\u{00B3}' => '3',
        '\u{207A}' | '\u{208A}' => '+',
        '\u{207B}' | '\u{208B}' | '\u{2212}' | '\u{2010}' | '\u{2011}' | '\u{2013}'
        | '\u{2014}' => '-',
        '\u{207C}' | '\u{208C}' => '=',
        '\u{207D}' | '\u{208D}' => '(',
        '\u{207E}' | '\u{208E}' => ')',
        '\u{207F}' => 'n',
        '\u{2071}' => 'i',
        _ => return None,
    })
}

/// `#10830` (`STD2-P2-2`) — expand ASCII Latin typographic ligatures (NFKC).
fn fold_nfkc_ligature(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{FB00}' => "ff",
        '\u{FB01}' => "fi",
        '\u{FB02}' => "fl",
        '\u{FB03}' => "ffi",
        '\u{FB04}' => "ffl",
        '\u{FB05}' | '\u{FB06}' => "st",
        _ => return None,
    })
}

/// `#10830` (`STD2-P2-2`) — decode a single HTML entity starting immediately
/// after `&` (named `&amp;`/`&lt;`/`&gt;`/`&quot;`/`&apos;`/`&colon;`/`&sol;`/`&num;`
/// or numeric `&#NN;` / `&#xHH;`). Advances `chars` past `;` only on match.
fn decode_html_entity(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    let mut probe = chars.clone();
    let mut body = String::with_capacity(MAX_HTML_ENTITY_BODY);
    let mut closed = false;
    for ch in probe.by_ref() {
        if ch == ';' {
            closed = true;
            break;
        }
        if body.len() >= MAX_HTML_ENTITY_BODY || !ch.is_ascii() {
            return None;
        }
        body.push(ch);
    }
    if !closed || body.is_empty() {
        return None;
    }
    let decoded = if let Some(num) = body.strip_prefix('#') {
        let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let trimmed = hex.trim_start_matches('0');
            if trimmed.is_empty() {
                0
            } else if trimmed.len() > 6 {
                return None;
            } else {
                u32::from_str_radix(trimmed, 16).ok()?
            }
        } else {
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let trimmed = num.trim_start_matches('0');
            if trimmed.is_empty() {
                0
            } else if trimmed.len() > 7 {
                return None;
            } else {
                trimmed.parse::<u32>().ok()?
            }
        };
        char::from_u32(code)?
    } else {
        match body.to_ascii_lowercase().as_str() {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            "colon" => ':',
            "sol" => '/',
            "num" => '#',
            "equals" => '=',
            "plus" => '+',
            "lowbar" => '_',
            "hyphen" | "dash" => '-',
            _ => return None,
        }
    };
    *chars = probe;
    Some(decoded)
}

/// The canonical view: invisible format characters dropped, fullwidth forms,
/// NFKC/math-alphanumeric symbols, ligatures, and homoglyphs folded to ASCII,
/// and `%XX` / HTML entity escapes decoded. One forward walk.
fn canonical(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if is_invisible_format(c) {
            continue;
        }
        if (FULLWIDTH_FIRST..=FULLWIDTH_LAST).contains(&c)
            && let Some(ascii) = char::from_u32(u32::from(c) - FULLWIDTH_OFFSET)
        {
            out.push(ascii);
            continue;
        }
        if let Some(folded) = fold_nfkc_math_alphanumeric(c) {
            out.push(folded);
            continue;
        }
        if let Some(lig) = fold_nfkc_ligature(c) {
            out.push_str(lig);
            continue;
        }
        if let Some(latin) = homoglyph(c) {
            out.push(latin);
            continue;
        }
        if c == '&'
            && let Some(decoded) = decode_html_entity(&mut chars)
        {
            if !is_invisible_format(decoded) {
                if let Some(folded) = fold_nfkc_math_alphanumeric(decoded) {
                    out.push(folded);
                } else if let Some(latin) = homoglyph(decoded) {
                    out.push(latin);
                } else {
                    out.push(decoded);
                }
            }
            continue;
        }
        if c == PERCENT {
            let mut probe = chars.clone();
            if let (Some(hi), Some(lo)) = (
                probe.next().and_then(hex_value),
                probe.next().and_then(hex_value),
            ) && let Ok(byte) = u8::try_from(hi * 16 + lo)
                && byte <= MAX_PERCENT_DECODED
            {
                out.push(char::from(byte));
                chars = probe;
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// One level of backslash unescaping (`\" \\ \/ \' \n \t \r \b \f \uHHHH`).
/// An escape that is not one of these, and a `\u` that names no scalar
/// value, is kept as written. One forward walk.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != ESCAPE {
            out.push(c);
            continue;
        }
        let decoded = match chars.peek().copied() {
            Some(q @ ('"' | '\\' | '/' | '\'')) => Some(q),
            Some('n') => Some('\n'),
            Some('t') => Some('\t'),
            Some('r') => Some('\r'),
            Some('b') => Some('\u{8}'),
            Some('f') => Some('\u{c}'),
            Some('u') => {
                let mut probe = chars.clone();
                probe.next();
                let mut value = 0u32;
                let mut digits = 0usize;
                while digits < UNICODE_ESCAPE_DIGITS {
                    match probe.next().and_then(hex_value) {
                        Some(d) => value = value * 16 + d,
                        None => break,
                    }
                    digits += 1;
                }
                match char::from_u32(value) {
                    Some(ch) if digits == UNICODE_ESCAPE_DIGITS => {
                        out.push(ch);
                        chars = probe;
                        continue;
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        match decoded {
            Some(d) => {
                out.push(d);
                chars.next();
            }
            None => out.push(c),
        }
    }
    out
}

/// The screen: one pass, then the re-screen of the redacted copy and of its
/// decoded views. Returns the sorted, deduplicated kinds and the redacted
/// copy; any residual makes the whole copy the placeholder (ruling (e)).
pub fn screen_with_views(content: &str, pass: Pass) -> (Vec<&'static str>, String) {
    let (mut kinds, redacted) = pass(content);
    let mut residual: Vec<&'static str> = Vec::new();
    // (e) the redacted copy itself is screened again.
    if !kinds.is_empty() {
        residual.extend(pass(&redacted).0);
    }
    // (d) the decoded views of the redacted copy, at most
    // MAX_NESTED_SCREEN_DEPTH unescapes deep.
    let first = canonical(&redacted);
    if first != redacted || redacted.contains(ESCAPE) {
        if redacted.len() > MAX_VIEW_SCREEN_BYTES {
            residual.push(KIND_SIZE_BOUND);
        } else {
            if first != redacted {
                residual.extend(pass(&first).0);
            }
            let mut level = first;
            let mut depth = 0usize;
            loop {
                let next = canonical(&unescape(&level));
                if next == level {
                    break;
                }
                if depth == MAX_NESTED_SCREEN_DEPTH {
                    residual.push(KIND_DEPTH_BOUND);
                    break;
                }
                depth += 1;
                residual.extend(pass(&next).0);
                level = next;
            }
        }
    }
    if !residual.is_empty() {
        kinds.extend(residual);
        kinds.push(KIND_RESIDUAL);
    }
    kinds.sort_unstable();
    kinds.dedup();
    if kinds.contains(&KIND_RESIDUAL) {
        return (kinds, REDACTION_PLACEHOLDER.to_string());
    }
    (kinds, redacted)
}

#[cfg(test)]
mod tests_8855_r2 {
    //! Ruling (e) in isolation: a pass that reports a hit but leaves the
    //! secret in its redacted copy (an incomplete detector) must not yield a
    //! storable copy. Mutating the re-screen away turns
    //! `e_rescreen_refuses_incomplete_redaction_8855` red.

    use super::{KIND_RESIDUAL, REDACTION_PLACEHOLDER, screen_with_views};

    /// The kind the synthetic passes report.
    const KIND_SYNTHETIC: &str = "synthetic_hit";
    /// The marker the synthetic passes treat as credential material.
    const MARKER: &str = "MARKER";
    /// Text around the marker.
    const INPUT: &str = "before MARKER after";

    /// Reports a hit and returns the text unchanged (the redaction misses).
    fn leaky_pass(text: &str) -> (Vec<&'static str>, String) {
        let kinds = if text.contains(MARKER) {
            vec![KIND_SYNTHETIC]
        } else {
            Vec::new()
        };
        (kinds, text.to_string())
    }

    /// Reports a hit and masks the marker (a complete redaction).
    fn complete_pass(text: &str) -> (Vec<&'static str>, String) {
        if text.contains(MARKER) {
            (
                vec![KIND_SYNTHETIC],
                text.replace(MARKER, REDACTION_PLACEHOLDER),
            )
        } else {
            (Vec::new(), text.to_string())
        }
    }

    #[test]
    fn e_rescreen_refuses_incomplete_redaction_8855() {
        let (kinds, copy) = screen_with_views(INPUT, leaky_pass);
        assert_eq!(kinds, vec![KIND_RESIDUAL, KIND_SYNTHETIC]);
        assert_eq!(copy, REDACTION_PLACEHOLDER);
    }

    #[test]
    fn e_rescreen_keeps_a_complete_redaction_8855() {
        let (kinds, copy) = screen_with_views(INPUT, complete_pass);
        assert_eq!(kinds, vec![KIND_SYNTHETIC]);
        assert_eq!(copy, INPUT.replace(MARKER, REDACTION_PLACEHOLDER));
    }

    #[test]
    fn views_homoglyphs_nfkc_entities_escapes_and_bounds_cov() {
        use super::*;

        // Exercise all homoglyphs (Cyrillic + Greek lowercase & uppercase)
        for c in "аαеεоорρсухѕіιјԁԝωАΑВΒЕΕКΚМΜНΗОΟРРССТΤХΧЅІΙ".chars()
        {
            assert!(homoglyph(c).is_some(), "expected homoglyph for {c}");
        }
        assert!(homoglyph('z').is_none());

        // Exercise NFKC math alphanumeric, digits, circled, subscript, superscript, BMP letterlike, ligatures
        for c in [
            '\u{1D400}',
            '\u{1D41A}',
            '\u{1D7CE}',
            '\u{24B6}',
            '\u{24D0}',
            '\u{2080}',
            '\u{2074}',
            '\u{210E}',
            '\u{212C}',
            '\u{2130}',
            '\u{2131}',
            '\u{210B}',
            '\u{2110}',
            '\u{2112}',
            '\u{2133}',
            '\u{211B}',
            '\u{212F}',
            '\u{210A}',
            '\u{2134}',
            '\u{2102}',
            '\u{2115}',
            '\u{2119}',
            '\u{211A}',
            '\u{2124}',
            '\u{1D6A4}',
            '\u{1D6A5}',
            '\u{2070}',
            '\u{00B9}',
            '\u{00B2}',
            '\u{00B3}',
            '\u{207A}',
            '\u{207B}',
            '\u{207C}',
            '\u{207D}',
            '\u{207E}',
            '\u{207F}',
            '\u{2071}',
        ] {
            assert!(fold_nfkc_math_alphanumeric(c).is_some(), "nfkc {c:?}");
        }
        assert!(fold_nfkc_math_alphanumeric('a').is_none());
        for c in [
            '\u{FB00}', '\u{FB01}', '\u{FB02}', '\u{FB03}', '\u{FB04}', '\u{FB05}', '\u{FB06}',
        ] {
            let _ = fold_nfkc_ligature(c);
        }

        // Exercise canonical + unescape views (fullwidth, invisible, %XX, \uHHHH, \xHH, HTML entities)
        let mixed =
            "\u{FF2D}A\u{200B}R%4B\\u0045&#82; &#x41; &amp; &lt; &gt; &quot; &apos; \u{FB01}";
        let (k1, _) = screen_with_views(mixed, complete_pass);
        assert!(k1.contains(&KIND_SYNTHETIC));

        // Exercise nesting depth bound (> MAX_NESTED_SCREEN_DEPTH layers of %25 encoding)
        let mut deeply_encoded = "MARKER".to_string();
        for _ in 0..=MAX_NESTED_SCREEN_DEPTH + 1 {
            deeply_encoded = deeply_encoded.replace('%', "%25").replace('M', "%4D");
        }
        let (k_depth, _) = screen_with_views(&deeply_encoded, complete_pass);
        assert!(k_depth.contains(&KIND_DEPTH_BOUND));

        // Exercise size bound (> MAX_VIEW_SCREEN_BYTES needing a view)
        let big = format!("{}%4D", "a".repeat(MAX_VIEW_SCREEN_BYTES + 16));
        let (k_size, _) = screen_with_views(&big, complete_pass);
        assert!(k_size.contains(&KIND_SIZE_BOUND));
    }
}
