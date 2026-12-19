// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Terminal print funnel and JSON escaping for `verify-reflection-chain` (#9636).

// ─────────────────────────────────────────────────────────────────────
// #9636 — the one print funnel for stored values
// ─────────────────────────────────────────────────────────────────────

/// #9636 — most characters one stored field may put on a text line. Long
/// enough for every value the verb itself produces (a mismatch detail is
/// about 220 characters); a longer stored value is cut and marked.
pub const MAX_PRINTED_FIELD_CHARS: usize = 512;

/// Edge ids are shown by this many leading characters.
pub(super) const EDGE_ID_PREFIX_CHARS: usize = 8;

/// Shown in place of a swept row id that does not decode itself.
pub(super) const UNREADABLE_ID_LABEL: &str = "<id unreadable>";

/// A character no stored value may put on a stream as itself: a control
/// character, or one on the crate's one hidden-character list
/// ([`crate::yaml_frontmatter::is_hidden_text_char`]: every Unicode format
/// control plus the line and paragraph separators). The list is not
/// repeated here; the `hidden_char_list_ratchet_9636` cell fails if a second
/// copy appears under `src/`.
pub(super) fn needs_escape(c: char) -> bool {
    c.is_control() || crate::yaml_frontmatter::is_hidden_text_char(c)
}

/// #9636 — a stored value as it may appear on a text line: every control or
/// hidden character is written as `\u{..}`, and the output stops at
/// `max_chars` characters with a `...(+N chars)` marker. Linear in the
/// value. Every stored field the text renderer and the stderr lines print
/// goes through it, so no stored byte can forge a line or drive a terminal.
pub struct Printed<'a> {
    value: &'a str,
    max_chars: usize,
    mark_cut: bool,
}

impl<'a> Printed<'a> {
    /// A whole stored field, bounded by [`MAX_PRINTED_FIELD_CHARS`].
    #[must_use]
    pub const fn field(value: &'a str) -> Self {
        Self {
            value,
            max_chars: MAX_PRINTED_FIELD_CHARS,
            mark_cut: true,
        }
    }

    /// The leading `chars` characters of a value, cut on a char boundary
    /// and unmarked (an abbreviated id).
    #[must_use]
    pub const fn prefix(value: &'a str, chars: usize) -> Self {
        Self {
            value,
            max_chars: chars,
            mark_cut: false,
        }
    }
}

impl std::fmt::Display for Printed<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut written = 0usize;
        let mut chars = self.value.chars();
        while let Some(c) = chars.next() {
            let escape = needs_escape(c).then(|| c.escape_unicode());
            let width = escape.as_ref().map_or(1, ExactSizeIterator::len);
            if written.saturating_add(width) > self.max_chars {
                if self.mark_cut {
                    let rest = 1 + chars.count();
                    write!(f, "...(+{rest} chars)")?;
                }
                return Ok(());
            }
            match escape {
                Some(escaped) => write!(f, "{escaped}")?,
                None => write!(f, "{c}")?,
            }
            written += width;
        }
        Ok(())
    }
}

/// #9636 — a serialised JSON document as it may reach a terminal: a control
/// or hidden character inside a string (the encoder leaves DEL, C1 controls
/// and bidi characters raw) is written as its backslash-u JSON escape (four hex digits), so the
/// document parses to the same value and no raw such character is printed.
/// The line feeds of the pretty layout are kept.
pub(super) fn json_for_terminal(payload: &str) -> Result<String, std::fmt::Error> {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(payload.len());
    for c in payload.chars() {
        if c != '\n' && needs_escape(c) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                write!(out, "\\u{unit:04x}")?;
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}
