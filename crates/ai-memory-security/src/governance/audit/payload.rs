// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Forensic record envelope, allowlisted payload builder, and HMAC commitment helpers.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A single signed forensic decision record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicDecision {
    pub ts: String,
    pub actor: String,
    pub decision: String,
    pub kind: String,
    pub rule_id: String,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub sig: String,
}

impl ForensicDecision {
    /// Canonical bytes for hashing AND signing — `sig` zeroed.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut clone = self.clone();
        clone.sig.clear();
        serde_json::to_vec(&clone).expect("ForensicDecision always serialises")
    }

    /// Hex-encoded sha256 of the canonical bytes.
    #[must_use]
    pub fn self_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.canonical_bytes());
        hex_encode(&h.finalize())
    }
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    static HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Sink — process-wide writer + chain head
// ---------------------------------------------------------------------------

pub(super) static SINK: OnceLock<Mutex<Option<ForensicSink>>> = OnceLock::new();

pub(super) fn sink() -> &'static Mutex<Option<ForensicSink>> {
    SINK.get_or_init(|| Mutex::new(None))
}

/// The per-process part of the sink: what is needed to RENDER a row's
/// fields. The chain head, the signing key and the file live in
/// [`ChainWriter`] (#4304), behind the cross-process forensic lock.
pub(super) struct ForensicSink {
    /// The forensic directory (read by the watermark and outage helpers).
    pub(super) dir: PathBuf,
    /// #3647 — commitment key derived once from the signing key; `None` when
    /// the sink is unsigned (commitments are then withheld).
    pub(super) commitment_key: Option<zeroize::Zeroizing<[u8; 32]>>,
}

// ---------------------------------------------------------------------------
// #3647 — allowlisted forensic payloads
// ---------------------------------------------------------------------------

/// Longest identifier kept verbatim in a forensic row; longer values become a
/// commitment.
pub(super) const FORENSIC_IDENT_MAX_LEN: usize = 256;

/// Punctuation an identifier may carry verbatim, beyond ASCII alphanumerics:
/// agent ids (`ai:x@host`), namespaces (`a/b/*`), rule ids (`#3464`), env names,
/// uuids and standard base64 public keys (`+/=`). No whitespace, quotes, braces
/// or control characters, so JSON, prose, commands and queries cannot pass.
const FORENSIC_IDENT_PUNCT: &[u8] = b"_-:@./*#+=~";

/// Prefix of a rendered keyed commitment: `hmac-sha256:<64 hex>`.
pub const FORENSIC_COMMITMENT_PREFIX: &str = "hmac-sha256:";

/// Rendered in place of a commitment when the sink has no signing key, so
/// there is no secret to key it with. An unkeyed hash of low-entropy content
/// (a short command, a title) could be confirmed by guessing, so none is
/// written.
pub const FORENSIC_COMMITMENT_WITHHELD: &str = "withheld:unsigned";

/// HKDF domain-separation label for the commitment key, derived from the
/// sink's Ed25519 signing key so the signing key itself is never reused as a
/// MAC key.
const FORENSIC_COMMITMENT_HKDF_INFO: &[u8] = b"ai-memory:forensic-commitment:v1";

/// Payload key of the whole-content commitment written for agent actions.
pub const FORENSIC_CONTENT_KEY: &str = "content_mac";

/// Payload key / value marking a row whose content is commitment-only.
const FORENSIC_SENSITIVE_FIELDS_KEY: &str = "sensitive_fields";
const FORENSIC_SENSITIVE_FIELDS_HASH_ONLY: &str = "hash_only";

/// One payload value. `Commitment` holds the preimage in memory only; the sink
/// renders it (keyed, or withheld) and the preimage is never written.
#[derive(Debug, Clone)]
pub(super) enum ForensicField {
    Value(serde_json::Value),
    Commitment(Vec<u8>),
    Array(Vec<ForensicField>),
}

/// The payload of a governance decision row (#3647).
///
/// Fields are private and every constructor accepts only counts, flags,
/// compile-time labels, sanitised identifiers, operator filesystem paths
/// (credential spans masked) or commitments. There is no way to put free-form
/// text, request content or arbitrary JSON into a forensic row: free text goes
/// through [`ForensicPayload::commit`] and is written as a keyed commitment.
///
/// ```compile_fail
/// // A raw JSON value is no longer a forensic payload.
/// ai_memory::governance::audit::record_decision(
///     "agent", "allow", "kind", "", serde_json::json!({"secret": "x"}),
/// );
/// ```
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct ForensicPayload {
    fields: Vec<(&'static str, ForensicField)>,
}

impl ForensicPayload {
    /// An empty payload.
    pub fn new() -> Self {
        Self::default()
    }

    /// A payload committing to `content` as a whole (an agent action and its
    /// decision, say): `{content_mac, sensitive_fields: "hash_only"}`.
    ///
    /// # Errors
    /// Returns an error when `content` cannot be serialised. There is no
    /// plaintext fallback: the caller emits no row.
    pub fn content(content: &impl Serialize) -> Result<Self> {
        // Normalise key order through `Value` before committing, matching the
        // `signed_events` governance.check canonical shape.
        let value = serde_json::to_value(content).context("building forensic commitment")?;
        let bytes = serde_json::to_vec(&value).context("serialising forensic commitment")?;
        Ok(Self::new()
            .push(FORENSIC_CONTENT_KEY, ForensicField::Commitment(bytes))
            .label(
                FORENSIC_SENSITIVE_FIELDS_KEY,
                FORENSIC_SENSITIVE_FIELDS_HASH_ONLY,
            ))
    }

    pub(super) fn push(mut self, key: &'static str, field: ForensicField) -> Self {
        self.fields.push((key, field));
        self
    }

    /// A number (count, sequence, threshold).
    pub fn number(self, key: &'static str, n: impl Into<serde_json::Number>) -> Self {
        self.push(
            key,
            ForensicField::Value(serde_json::Value::Number(n.into())),
        )
    }

    /// An optional number; `None` renders `null`.
    pub fn opt_number(self, key: &'static str, n: Option<impl Into<serde_json::Number>>) -> Self {
        let value = n.map_or(serde_json::Value::Null, |n| {
            serde_json::Value::Number(n.into())
        });
        self.push(key, ForensicField::Value(value))
    }

    /// A boolean.
    pub fn flag(self, key: &'static str, b: bool) -> Self {
        self.push(key, ForensicField::Value(serde_json::Value::Bool(b)))
    }

    /// A compile-time label from a closed vocabulary (an outcome token, a
    /// mode). Being `'static`, it cannot carry request data.
    pub fn label(self, key: &'static str, label: &'static str) -> Self {
        self.push(key, ForensicField::Value(label.into()))
    }

    /// An optional label; `None` renders `null`.
    pub fn opt_label(self, key: &'static str, label: Option<&'static str>) -> Self {
        self.push(
            key,
            ForensicField::Value(label.map_or(serde_json::Value::Null, Into::into)),
        )
    }

    /// An identifier (id, namespace, agent id, public key, fingerprint). Kept
    /// verbatim when it is identifier-shaped and carries no credential,
    /// otherwise written as a commitment.
    ///
    /// #3739 — `ident` is a DECLARATION: the call site says this value IS an
    /// identifier. The runtime fallback to a commitment stays (a value that
    /// trips the secret screen is never written verbatim), but under
    /// `debug_assertions` a downgrade is loud — it panics naming the key and
    /// the failing property — so the test suite is the detector for a call
    /// site whose value is not what it declared. A call site that genuinely
    /// cannot know declares that with [`Self::ident_or_commit`] instead.
    pub fn ident(self, key: &'static str, id: &str) -> Self {
        self.push(key, ident_field_declared(key, id))
    }

    /// An optional identifier; `None` renders `null`. Declared like
    /// [`Self::ident`] (#3739).
    pub fn opt_ident(self, key: &'static str, id: Option<&str>) -> Self {
        let field = id.map_or(ForensicField::Value(serde_json::Value::Null), |id| {
            ident_field_declared(key, id)
        });
        self.push(key, field)
    }

    /// A list of identifiers, each declared as [`Self::ident`] (#3739).
    pub fn idents<I, S>(self, key: &'static str, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let items = ids
            .into_iter()
            .map(|s| ident_field_declared(key, s.as_ref()))
            .collect();
        self.push(key, ForensicField::Array(items))
    }

    /// #3739 — a value that MAY be an identifier: kept verbatim when it is
    /// identifier-shaped and carries no credential, otherwise written as a
    /// commitment, and the call site declares that it knows either can
    /// happen. This is the honest name for the runtime router; it never
    /// panics. Prefer [`Self::ident`] (the value is an identifier) or
    /// [`Self::commit`] (the value is free text) when the call site knows.
    pub fn ident_or_commit(self, key: &'static str, value: &str) -> Self {
        self.push(key, ident_field(value))
    }

    /// #3774 — the optional twin of [`Self::ident_or_commit`]: `None` renders
    /// `null`, `Some(value)` is routed by shape, nothing declared.
    pub fn opt_ident_or_commit(self, key: &'static str, value: Option<&str>) -> Self {
        let field = value.map_or(ForensicField::Value(serde_json::Value::Null), ident_field);
        self.push(key, field)
    }

    /// #3739 — the list twin of [`Self::ident_or_commit`]: each item routed
    /// by shape, none declared.
    pub fn idents_or_commit<I, S>(self, key: &'static str, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let items = values
            .into_iter()
            .map(|s| ident_field(s.as_ref()))
            .collect();
        self.push(key, ForensicField::Array(items))
    }

    /// An optional list of identifiers; `None` renders `null`, `Some(list)`
    /// renders as [`Self::idents`] would (an empty list renders `[]`).
    ///
    /// #3372 — the optional twin of [`Self::idents`], so a row that records a
    /// prior value only when something changed can render the key EVERY
    /// time: `null` for "nothing was replaced" and `[]` for "the prior list
    /// was empty" are distinct, and neither is confusable with a row written
    /// before the key existed (which has no key at all). Its scalar sibling is
    /// [`Self::opt_ident`]; a payload that carries one optional prior field
    /// as `null` and omits the other cannot be read by a compliance reader.
    pub fn opt_idents<I, S>(self, key: &'static str, ids: Option<I>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        match ids {
            Some(ids) => self.idents(key, ids),
            None => self.push(key, ForensicField::Value(serde_json::Value::Null)),
        }
    }

    /// An operator filesystem path, rendered lossily with every detected
    /// credential span masked.
    pub fn path(self, key: &'static str, path: &Path) -> Self {
        let text = path.to_string_lossy();
        let rendered = match crate::secret_screen::screen(&text) {
            crate::secret_screen::ScreenOutcome::Clean => text.into_owned(),
            crate::secret_screen::ScreenOutcome::Hit { redacted, .. } => redacted,
        };
        self.push(key, ForensicField::Value(rendered.into()))
    }

    /// Free-form text (a reason, an error message, a title), written only as
    /// a keyed commitment.
    pub fn commit(self, key: &'static str, text: &str) -> Self {
        self.push(key, ForensicField::Commitment(text.as_bytes().to_vec()))
    }

    /// PR 9390 L1 — an identifier the caller CLAIMED and did not prove,
    /// recorded as data next to the actor that really acted (never as the
    /// actor). See [`claimed_ident_field`]; `None` renders `null`.
    pub fn opt_claimed_ident(self, key: &'static str, claimed: Option<&str>) -> Self {
        let field = claimed.map_or(
            ForensicField::Value(serde_json::Value::Null),
            claimed_ident_field,
        );
        self.push(key, field)
    }

    /// Optional free-form text as a commitment; `None` renders `null`.
    pub fn opt_commit(self, key: &'static str, text: Option<&str>) -> Self {
        let field = text.map_or(ForensicField::Value(serde_json::Value::Null), |t| {
            ForensicField::Commitment(t.as_bytes().to_vec())
        });
        self.push(key, field)
    }

    /// Render for the signed row. `mac_key` is `None` when the sink is
    /// unsigned.
    pub(super) fn render(&self, mac_key: Option<&[u8; 32]>) -> serde_json::Value {
        let mut map = serde_json::Map::with_capacity(self.fields.len());
        for (key, field) in &self.fields {
            map.insert((*key).to_string(), render_field(field, mac_key));
        }
        serde_json::Value::Object(map)
    }
}

fn render_field(field: &ForensicField, mac_key: Option<&[u8; 32]>) -> serde_json::Value {
    match field {
        ForensicField::Value(v) => v.clone(),
        ForensicField::Commitment(preimage) => render_commitment(preimage, mac_key).into(),
        ForensicField::Array(items) => items
            .iter()
            .map(|item| render_field(item, mac_key))
            .collect(),
    }
}

/// `true` when `s` may be written verbatim as an identifier: empty, or at most
/// [`FORENSIC_IDENT_MAX_LEN`] bytes of ASCII alphanumerics and
/// [`FORENSIC_IDENT_PUNCT`], with no detected credential.
fn is_forensic_ident(s: &str) -> bool {
    s.len() <= FORENSIC_IDENT_MAX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || FORENSIC_IDENT_PUNCT.contains(&b))
        && matches!(
            crate::secret_screen::screen(s),
            crate::secret_screen::ScreenOutcome::Clean
        )
}

/// Marker ending a claimed identifier that [`escape_claimed_ident`] cut.
pub const FORENSIC_CLAIMED_CUT_MARKER: &str = "...(cut)";

/// PR 9390 L1 — `claimed` as written to a forensic row: every control byte,
/// newline, quote, backslash and non-ASCII character escaped with
/// `char::escape_default` (so the result is printable ASCII and one line),
/// cut on an escape boundary so the result is at most
/// [`FORENSIC_IDENT_MAX_LEN`] bytes, a cut ending with
/// [`FORENSIC_CLAIMED_CUT_MARKER`]. Linear in the bytes kept: it stops
/// reading at the first char that would pass the limit.
#[must_use]
pub fn escape_claimed_ident(claimed: &str) -> String {
    let budget = FORENSIC_IDENT_MAX_LEN - FORENSIC_CLAIMED_CUT_MARKER.len();
    let mut out = String::with_capacity(claimed.len().min(FORENSIC_IDENT_MAX_LEN));
    // The length of `out` at the last char boundary that still leaves room
    // for the cut marker.
    let mut cut_at = 0;
    for c in claimed.chars() {
        let piece = c.escape_default();
        if out.len() + piece.len() > FORENSIC_IDENT_MAX_LEN {
            // `out` is ASCII, so every byte offset is a char boundary.
            out.truncate(cut_at);
            out.push_str(FORENSIC_CLAIMED_CUT_MARKER);
            return out;
        }
        out.extend(piece);
        if out.len() <= budget {
            cut_at = out.len();
        }
    }
    out
}

/// The field for a claimed identifier: the [`escape_claimed_ident`] text,
/// or a commitment when that text trips the secret screen (a credential
/// pasted into an id field is never written verbatim).
fn claimed_ident_field(claimed: &str) -> ForensicField {
    let escaped = escape_claimed_ident(claimed);
    match crate::secret_screen::screen(&escaped) {
        crate::secret_screen::ScreenOutcome::Clean => ForensicField::Value(escaped.into()),
        crate::secret_screen::ScreenOutcome::Hit { .. } => {
            ForensicField::Commitment(claimed.as_bytes().to_vec())
        }
    }
}

pub(super) fn ident_field(s: &str) -> ForensicField {
    if is_forensic_ident(s) {
        ForensicField::Value(s.into())
    } else {
        ForensicField::Commitment(s.as_bytes().to_vec())
    }
}

/// Marker every #3739 downgrade panic starts with (tests match on it).
#[cfg(debug_assertions)]
const FORENSIC_IDENT_DOWNGRADE: &str = "forensic ident downgrade";

/// #3739 — [`ident_field`] for a value the call site DECLARED an identifier.
///
/// Release builds: byte-identical to [`ident_field`] (the fallback stays; an
/// audit sink must never take the daemon down). Debug builds: a value that
/// would be downgraded to a commitment panics naming the key and the failing
/// property — never the value, which may be the credential the screen found.
/// The existing test suite thereby detects every call site whose value is not
/// what it declared, with no enumeration to keep in sync.
fn ident_field_declared(key: &'static str, s: &str) -> ForensicField {
    #[cfg(debug_assertions)]
    {
        if let Some(why) = ident_downgrade_reason(s) {
            panic!(
                "{FORENSIC_IDENT_DOWNGRADE}: key {key:?} was declared ident() but its value \
                 would be written as a commitment ({why}); declare commit() for free text, \
                 ident_or_commit() when either is possible, or fix the value"
            );
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = key;
    ident_field(s)
}

/// #3739 — WHY `s` is not a forensic identifier, as a property (length, the
/// first illegal byte's offset, the secret-screen kinds), or `None` when it
/// is one. The value itself is never part of the answer.
#[cfg(debug_assertions)]
pub(super) fn ident_downgrade_reason(s: &str) -> Option<String> {
    if s.len() > FORENSIC_IDENT_MAX_LEN {
        return Some(format!(
            "too long ({} > {FORENSIC_IDENT_MAX_LEN} bytes)",
            s.len()
        ));
    }
    if let Some((offset, byte)) = s
        .bytes()
        .enumerate()
        .find(|(_, b)| !(b.is_ascii_alphanumeric() || FORENSIC_IDENT_PUNCT.contains(b)))
    {
        return Some(format!("illegal byte 0x{byte:02x} at offset {offset}"));
    }
    if let crate::secret_screen::ScreenOutcome::Hit { kinds, .. } = crate::secret_screen::screen(s)
    {
        return Some(format!("secret-screened ({})", kinds.join(",")));
    }
    None
}

/// Render a commitment: `hmac-sha256:<hex>` under `mac_key`, or
/// [`FORENSIC_COMMITMENT_WITHHELD`] when there is no key.
fn render_commitment(preimage: &[u8], mac_key: Option<&[u8; 32]>) -> String {
    use hmac::{Hmac, Mac};
    let Some(key) = mac_key else {
        return FORENSIC_COMMITMENT_WITHHELD.to_string();
    };
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts a key of any length");
    mac.update(preimage);
    format!(
        "{FORENSIC_COMMITMENT_PREFIX}{}",
        hex_encode(&mac.finalize().into_bytes())
    )
}

/// Derive the forensic commitment key from the sink's signing key.
pub(super) fn forensic_commitment_key(signing_key: &SigningKey) -> zeroize::Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<Sha256>::new(None, &signing_key.to_bytes());
    let mut okm = zeroize::Zeroizing::new([0u8; 32]);
    // `expand` errors only above 255 * HashLen bytes; 32 is far below it.
    hk.expand(FORENSIC_COMMITMENT_HKDF_INFO, okm.as_mut())
        .expect("HKDF expand of 32 bytes is within the 255*HashLen limit");
    okm
}

/// Recompute the commitment a sink signed with `signing_key` wrote for
/// `preimage` — the verification primitive for an operator who holds the
/// key and wants to confirm what a row committed to.
#[must_use]
pub fn forensic_commitment(signing_key: &SigningKey, preimage: &[u8]) -> String {
    let key = forensic_commitment_key(signing_key);
    render_commitment(preimage, Some(&key))
}

/// Sanitise a row-level string field (`actor`, `decision`, `rule_id`) at the
/// sink: identifier-shaped values pass, anything else becomes a commitment.
pub(super) fn sanitize_row_field(s: &str, mac_key: Option<&[u8; 32]>) -> String {
    if is_forensic_ident(s) {
        s.to_string()
    } else {
        render_commitment(s.as_bytes(), mac_key)
    }
}

/// Forensic directory of the live sink, if [`super::init`] has run.
pub(super) fn live_sink_dir() -> Option<PathBuf> {
    let guard = sink().lock().ok()?;
    guard.as_ref().map(|s| s.dir.clone())
}
