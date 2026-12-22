//! #10040 (GA standard 3, "every write is signed and attributable"): the
//! `row_attestations` side table, its canonical row encoding, the signed
//! attestation preimage and the one completeness verifier.
//!
//! 3-agent vote (71472661) V1-10040: ONE additive side table on both
//! backends, ONE seal funnel, ONE verifier; insert, update, state transition
//! and delete are each attested and no base table gets a signature column.
//! 3-agent vote (71472661) V1-10052-ENVELOPE: memory rows are attested over
//! (id, tags, priority, tier, content digest, and per NOTICE 4a metadata
//! (which carries scope), `expires_at` and confidence), with a `baseline`
//! attestation for rows that exist at cutover.
//!
//! Backend-neutral by construction: the encoder takes [`Cell`] values (the
//! storage class a backend read), the verifier takes [`LiveRow`] and
//! [`Attestation`] lists, so `SQLite` and `PostgreSQL` share every byte of
//! the format. The `SQLite` funnel (TEMP triggers plus one scalar function)
//! lives in [`sqlite`].

pub mod anchor;
pub mod seal;
pub mod sqlite;
mod stream;
pub use stream::Count;
#[cfg(any(test, feature = "test-support"))]
pub mod probe {
    pub use super::stream::{get, reset, set_ceiling};
}

use crate::models::field_names;
use crate::storage::schema_integrity;
use sha2::{Digest, Sha256};

/// Domain tag of every attestation preimage (C-1).
pub const DOMAIN_TAG: &[u8] = b"ai-memory/row-attestation\0";
/// Digest-format version bound into every preimage (C-1, C-3).
pub const FORMAT_VERSION: i64 = 1;

/// The schema version that introduced `row_attestations` (v103).
pub const ROW_ATTEST_SCHEMA_VERSION: i64 = 104;
/// The `table_name` of the one store-identity row.
pub const STORE_ROW_TABLE: &str = "__store__";
/// Zero digest: the `prior_digest` of a row's first attestation.
pub const ZERO_DIGEST: [u8; 32] = [0_u8; 32];

/// C-8: attestation rows allowed per 10,000 `memory_recall` calls. Each
/// recall writes at most one observation per returned memory and the
/// supersede rule keeps one attestation per live observation key, so the
/// table grows by at most the live observation count (one per key) plus the
/// table head; the bound is that count for a default `limit` of 10.
pub const MAX_ATTESTATIONS_PER_10K_RECALLS: u64 = 100_000;
/// C-8: p95 budget (microseconds) the funnel may add to one `memory_recall`.
pub const RECALL_ATTEST_P95_BUDGET_US: u64 = 25_000;
/// C-8: p95 budget (microseconds) the funnel may add to one lease renew.
pub const LEASE_RENEW_ATTEST_P95_BUDGET_US: u64 = 5_000;

/// Logical column type: how a stored cell is canonicalized (C-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    /// UTF-8 text.
    Text,
    /// 64-bit integer.
    Int,
    /// IEEE-754 double (canonical by bit pattern).
    Real,
    /// Boolean stored as 0/1 (`SQLite`) or BOOLEAN (`PostgreSQL`).
    Bool,
    /// Opaque bytes.
    Blob,
    /// RFC 3339 timestamp, canonical UTC microseconds.
    Ts,
    /// JSON document, canonical sorted keys.
    Json,
    /// JSON array of tag strings, canonical sorted (E-4).
    Tags,
    /// Text represented by its SHA-256 (the memory content digest).
    Sha,
}

/// How a table's attestations are kept (C-8, E-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// Every attestation is kept; the per-row chain is contiguous.
    Append,
    /// Only the latest attestation per row key is kept (operational rows).
    Supersede,
}

/// One attested table: its columns (key columns included), key and policy.
#[derive(Debug)]
pub struct TableSpec {
    /// Table name.
    pub table: &'static str,
    /// Covered columns in canonical order with their logical type.
    pub cols: &'static [(&'static str, Ty)],
    /// Primary-key columns, in canonical order.
    pub key: &'static [&'static str],
    /// Column whose change makes an update a `transition`.
    pub transition: Option<&'static str>,
    /// Retention rule.
    pub retention: Retention,
}

impl TableSpec {
    /// The covered column list as bound into the preimage.
    #[must_use]
    pub fn covered(&self) -> String {
        self.cols
            .iter()
            .map(|(c, _)| *c)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Index of `col` in [`Self::cols`].
    #[must_use]
    pub fn index_of(&self, col: &str) -> Option<usize> {
        self.cols.iter().position(|(c, _)| *c == col)
    }
}

use Retention::{Append, Supersede};
use Ty::{Blob, Bool, Int, Json, Real, Sha, Tags, Text, Ts};

/// The 13 side tables of #10012 plus `memories` (14 attested tables).
pub const TABLES: &[TableSpec] = &[
    TableSpec {
        table: "memories",
        cols: &[
            ("id", Text),
            ("tags", Tags),
            ("priority", Int),
            ("tier", Text),
            ("content", Sha),
            // NOTICE 4a: scope rides in `metadata.scope` (`scope_idx` is its
            // generated projection), so covering metadata covers scope.
            // Canonical byte form: `canonical_json` (sorted keys, no
            // whitespace, serde_json scalar spelling); NULL keeps TAG_NULL.
            ("metadata", Json),
            (field_names::EXPIRES_AT, Ts),
            ("confidence", Real),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: "entity_aliases",
        cols: &[
            ("entity_id", Text),
            ("alias", Text),
            (field_names::CREATED_AT, Ts),
        ],
        key: &["entity_id", "alias"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: schema_integrity::TABLE_NAMESPACE_META,
        cols: &[
            ("namespace", Text),
            ("standard_id", Text),
            (field_names::UPDATED_AT, Ts),
            ("parent_namespace", Text),
        ],
        key: &["namespace"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: schema_integrity::TABLE_PENDING_ACTIONS,
        cols: &[
            ("id", Text),
            ("action_type", Text),
            ("memory_id", Text),
            ("namespace", Text),
            ("payload", Json),
            ("requested_by", Text),
            ("requested_at", Ts),
            ("status", Text),
            ("decided_by", Text),
            ("decided_at", Ts),
            ("approvals", Json),
            ("default_timeout_seconds", Int),
            ("expired_at", Ts),
        ],
        key: &["id"],
        transition: Some("status"),
        retention: Append,
    },
    TableSpec {
        table: field_names::SUBSCRIPTIONS,
        cols: &[
            ("id", Text),
            ("url", Text),
            ("events", Text),
            (field_names::SECRET_HASH, Text),
            ("namespace_filter", Text),
            ("agent_filter", Text),
            ("created_by", Text),
            (field_names::CREATED_AT, Ts),
            ("last_dispatched_at", Ts),
            (field_names::DISPATCH_COUNT, Int),
            (field_names::FAILURE_COUNT, Int),
            ("event_types", Json),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: field_names::SUBSCRIPTION_EVENTS,
        cols: &[
            ("id", Int),
            ("subscription_id", Text),
            (field_names::CORRELATION_ID, Text),
            (field_names::EVENT_TYPE, Text),
            ("payload", Json),
            (field_names::DELIVERED_AT, Ts),
            ("delivery_status", Text),
        ],
        key: &["id"],
        transition: Some("delivery_status"),
        retention: Append,
    },
    TableSpec {
        table: "subscription_dlq",
        cols: &[
            ("id", Int),
            ("subscription_id", Text),
            (field_names::CORRELATION_ID, Text),
            (field_names::EVENT_TYPE, Text),
            ("payload", Json),
            ("retry_count", Int),
            ("last_error", Text),
            ("first_failed_at", Ts),
            ("last_failed_at", Ts),
        ],
        key: &["id"],
        transition: None,
        retention: Supersede,
    },
    TableSpec {
        table: field_names::MEMORY_TRANSCRIPTS,
        cols: &[
            ("id", Text),
            ("namespace", Text),
            (field_names::CREATED_AT, Ts),
            (field_names::EXPIRES_AT, Ts),
            ("compressed_size", Int),
            ("original_size", Int),
            ("zstd_level", Int),
            ("content_blob", Blob),
            ("archived_at", Ts),
        ],
        key: &["id"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: "memory_transcript_links",
        cols: &[
            ("memory_id", Text),
            ("transcript_id", Text),
            ("span_start", Int),
            ("span_end", Int),
        ],
        key: &["memory_id", "transcript_id"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: "recall_observations",
        cols: &[
            ("recall_id", Text),
            ("memory_id", Text),
            ("retriever", Text),
            ("rank", Int),
            ("score", Real),
            ("consumed", Bool),
            ("observed_at", Ts),
            (field_names::CONSUMED_AT, Ts),
            ("consumed_by_memory_id", Text),
            ("folded", Bool),
            ("agent_id", Text),
            ("namespace", Text),
        ],
        key: &["recall_id", "memory_id"],
        transition: None,
        retention: Supersede,
    },
    TableSpec {
        table: "actions",
        cols: &[
            ("id", Text),
            ("namespace", Text),
            ("kind", Text),
            ("state", Text),
            ("title", Text),
            ("payload", Json),
            ("priority", Int),
            ("agent_id", Text),
            ("claimed_by", Text),
            ("vector_clock", Json),
            ("metadata", Json),
            (field_names::CREATED_AT, Int),
            (field_names::UPDATED_AT, Int),
        ],
        key: &["id"],
        transition: Some("state"),
        retention: Append,
    },
    TableSpec {
        table: "action_edges",
        cols: &[
            (field_names::COL_FROM_ACTION, Text),
            ("to_action", Text),
            ("edge_type", Text),
            (field_names::CREATED_AT, Int),
        ],
        key: &[field_names::COL_FROM_ACTION, "to_action", "edge_type"],
        transition: None,
        retention: Append,
    },
    TableSpec {
        table: "leases",
        cols: &[
            ("action_id", Text),
            ("holder", Text),
            ("acquired_at", Int),
            (field_names::EXPIRES_AT, Int),
            ("heartbeat_at", Int),
        ],
        key: &["action_id"],
        transition: None,
        retention: Supersede,
    },
    TableSpec {
        table: "routine_runs",
        cols: &[
            ("id", Text),
            (field_names::COL_ROUTINE_ID, Text),
            ("namespace", Text),
            ("arguments", Json),
            ("state", Text),
            (field_names::CREATED_ACTION_IDS, Json),
            ("started_at", Int),
            ("finished_at", Int),
            ("error", Text),
            ("metadata", Json),
        ],
        key: &["id"],
        transition: Some("state"),
        retention: Append,
    },
];

/// The spec of `table`, if it is attested.
#[must_use]
pub fn spec_for(table: &str) -> Option<&'static TableSpec> {
    TABLES.iter().find(|s| s.table == table)
}

/// One stored cell as a backend read it, before canonicalization.
#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    /// SQL NULL.
    Null,
    /// Integer storage class.
    Int(i64),
    /// Real storage class.
    Real(f64),
    /// Text storage class.
    Text(String),
    /// Blob storage class.
    Blob(Vec<u8>),
    /// A boolean (`PostgreSQL` BOOLEAN).
    Bool(bool),
    /// A JSON value read natively (`PostgreSQL` JSONB).
    Json(serde_json::Value),
}

// Canonical value tags. A value whose storage class does not fit its logical
// type keeps a distinct tag, so it can never collide with a well-typed one.
const TAG_NULL: u8 = 0;
const TAG_INT: u8 = 1;
const TAG_REAL: u8 = 2;
const TAG_TEXT: u8 = 3;
const TAG_BLOB: u8 = 4;
const TAG_TS: u8 = 5;
const TAG_JSON: u8 = 6;
const TAG_TAGS: u8 = 7;
const TAG_SHA: u8 = 8;
const TAG_RAW_TEXT: u8 = 9;

fn put_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    // A cell larger than u32::MAX bytes cannot be stored by either backend;
    // saturate rather than wrap so the encoding stays injective in practice.
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Canonical UTC-microsecond spelling of an RFC 3339 / `SQLite` timestamp.
#[must_use]
pub fn canonical_ts(raw: &str) -> Option<String> {
    let parsed = chrono::DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&chrono::Utc))
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f").map(|n| n.and_utc())
        })
        .ok()?;
    Some(parsed.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())
}

/// Canonical JSON: objects with sorted keys, no whitespace.
#[must_use]
pub fn canonical_json(v: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json(v, &mut out);
    out
}

fn write_json(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String((*k).clone()).to_string());
                out.push(':');
                if let Some(child) = map.get(*k) {
                    write_json(child, out);
                }
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// A JSON parse that refuses a repeated object key (#10092). serde's own
/// `Value` keeps the last of two equal keys while `SQLite` `json_extract`
/// (and so `scope_idx`) takes the first: a parse that silently picks one
/// would give two texts the product reads differently one digest.
struct StrictJson<'a> {
    dup: &'a std::cell::RefCell<Option<String>>,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictJson<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictJson<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        // serde_json never yields a non-finite number from text.
        Ok(serde_json::Number::from_f64(v).map_or(serde_json::Value::Null, Into::into))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(v) = seq.next_element_seed(StrictJson { dup: self.dup })? {
            items.push(v);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut obj = serde_json::Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if obj.contains_key(&k) {
                let reason = format!("duplicate JSON key {k:?}");
                *self.dup.borrow_mut() = Some(reason.clone());
                return Err(serde::de::Error::custom(reason));
            }
            let v = map.next_value_seed(StrictJson { dup: self.dup })?;
            obj.insert(k, v);
        }
        Ok(serde_json::Value::Object(obj))
    }
}

/// The typed JSON value of `cell` (#10092): `Ok(None)` when the cell is not
/// JSON at all (encoded raw, byte for byte), `Err(reason)` when it is JSON
/// with no single meaning (a repeated key).
fn json_of(cell: &Cell) -> Result<Option<serde_json::Value>, String> {
    use serde::de::DeserializeSeed as _;
    match cell {
        Cell::Text(t) => {
            let dup = std::cell::RefCell::new(None);
            let mut de = serde_json::Deserializer::from_str(t);
            let parsed = StrictJson { dup: &dup }
                .deserialize(&mut de)
                .and_then(|v| de.end().map(|()| v));
            match (parsed, dup.into_inner()) {
                (_, Some(reason)) => Err(reason),
                (Ok(v), None) => Ok(Some(v)),
                (Err(_), None) => Ok(None),
            }
        }
        Cell::Json(v) => Ok(Some(v.clone())),
        _ => Ok(None),
    }
}

/// Why a stored row has no canonical encoding (#10092): it is refused at
/// write and reported as a defect at verify, never digested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonCanonical {
    /// Table.
    pub table: &'static str,
    /// The column with no canonical form.
    pub column: &'static str,
    /// The exact reason.
    pub reason: String,
}

impl std::fmt::Display for NonCanonical {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}.{} is not canonical: {}",
            self.table, self.column, self.reason
        )
    }
}

impl std::error::Error for NonCanonical {}

/// A row in its one canonical encoding (#10092). Built only by
/// [`CanonicalRow::parse`], the canonicalising parser; the only input of
/// [`row_digest`], so no digest is ever computed over stored bytes that
/// were not parsed into their typed value first.
#[derive(Debug, Clone)]
pub struct CanonicalRow<'s> {
    spec: &'s TableSpec,
    key: Vec<u8>,
    enc: Vec<u8>,
}

impl<'s> CanonicalRow<'s> {
    /// Parse `cells` (spec order) once into the canonical encoding.
    ///
    /// # Errors
    ///
    /// [`NonCanonical`] naming the first column with no canonical form.
    pub fn parse(spec: &'s TableSpec, cells: &[Cell]) -> Result<Self, NonCanonical> {
        let mut enc = Vec::new();
        for (i, (col, ty)) in spec.cols.iter().enumerate() {
            encode_cell(*ty, cells.get(i).unwrap_or(&Cell::Null), &mut enc).map_err(|reason| {
                NonCanonical {
                    table: spec.table,
                    column: col,
                    reason: reason.0,
                }
            })?;
        }
        Ok(Self {
            spec,
            key: encode_key(spec, cells),
            enc,
        })
    }

    /// The canonical key encoding.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The canonical encoding of every covered column, in spec order.
    #[must_use]
    pub fn encoding(&self) -> &[u8] {
        &self.enc
    }
}

/// Typed error for [`encode_cell`].
#[derive(Debug, PartialEq, Eq)]
struct CellEncodeError(String);

impl From<String> for CellEncodeError {
    fn from(reason: String) -> Self {
        Self(reason)
    }
}

/// Append the canonical encoding of `cell` read as logical type `ty`.
///
/// `Err(reason)` when the stored value has no single meaning (#10092).
fn encode_cell(ty: Ty, cell: &Cell, out: &mut Vec<u8>) -> Result<(), CellEncodeError> {
    if matches!(cell, Cell::Null) {
        out.push(TAG_NULL);
        return Ok(());
    }
    match ty {
        Ty::Text => match cell {
            Cell::Text(t) => {
                out.push(TAG_TEXT);
                put_len_bytes(out, t.as_bytes());
            }
            other => encode_raw(other, out),
        },
        Ty::Int | Ty::Bool => match cell {
            Cell::Int(i) => {
                out.push(TAG_INT);
                out.extend_from_slice(&i.to_be_bytes());
            }
            Cell::Bool(b) => {
                out.push(TAG_INT);
                out.extend_from_slice(&i64::from(*b).to_be_bytes());
            }
            other => encode_raw(other, out),
        },
        Ty::Real => match cell {
            Cell::Real(f) => {
                out.push(TAG_REAL);
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            Cell::Int(i) => {
                // SQLite REAL affinity stores an integral score as an integer.
                #[allow(clippy::cast_precision_loss)]
                let f = *i as f64;
                out.push(TAG_REAL);
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            other => encode_raw(other, out),
        },
        Ty::Blob => match cell {
            Cell::Blob(b) => {
                out.push(TAG_BLOB);
                put_len_bytes(out, b);
            }
            other => encode_raw(other, out),
        },
        // #10092: the exact stored spelling. `SQLite` compares timestamps as
        // text (`expires_at > ?now`), so two spellings of one instant are two
        // values to the product and never share a digest.
        Ty::Ts => match cell {
            Cell::Text(t) if canonical_ts(t).is_some() => {
                out.push(TAG_TS);
                put_len_bytes(out, t.as_bytes());
            }
            other => encode_raw(other, out),
        },
        Ty::Json => match json_of(cell)? {
            Some(v) => {
                out.push(TAG_JSON);
                put_len_bytes(out, canonical_json(&v).as_bytes());
            }
            None => encode_raw(cell, out),
        },
        Ty::Tags => match json_of(cell)? {
            Some(serde_json::Value::Array(items))
                if items.iter().all(serde_json::Value::is_string) =>
            {
                let mut tags: Vec<String> = items
                    .iter()
                    .filter_map(|t| t.as_str().map(str::to_string))
                    .collect();
                tags.sort();
                let canon = serde_json::Value::Array(
                    tags.into_iter().map(serde_json::Value::String).collect(),
                );
                out.push(TAG_TAGS);
                put_len_bytes(out, canonical_json(&canon).as_bytes());
            }
            _ => encode_raw(cell, out),
        },
        Ty::Sha => match cell {
            Cell::Text(t) => {
                out.push(TAG_SHA);
                out.extend_from_slice(&Sha256::digest(t.as_bytes()));
            }
            other => encode_raw(other, out),
        },
    }
    Ok(())
}

/// A cell whose storage class does not match its logical type.
fn encode_raw(cell: &Cell, out: &mut Vec<u8>) {
    out.push(TAG_RAW_TEXT);
    let text = match cell {
        Cell::Null => String::new(),
        Cell::Int(i) => format!("i:{i}"),
        Cell::Real(f) => format!("r:{:016x}", f.to_bits()),
        Cell::Text(t) => format!("t:{t}"),
        Cell::Blob(b) => format!("b:{}", hex::encode(b)),
        Cell::Bool(b) => format!("o:{b}"),
        Cell::Json(v) => format!("j:{}", canonical_json(v)),
    };
    put_len_bytes(out, text.as_bytes());
}

/// Canonical encoding of the key columns of a row (`cells` in spec order).
#[must_use]
pub fn encode_key(spec: &TableSpec, cells: &[Cell]) -> Vec<u8> {
    let mut out = Vec::new();
    for k in spec.key {
        if let Some(i) = spec.index_of(k) {
            let (_, ty) = spec.cols[i];
            let cell = cells.get(i).unwrap_or(&Cell::Null);
            let mark = out.len();
            // A key column is never JSON-typed; should one ever fail to
            // encode, its exact bytes stand in (injective, never merged).
            if encode_cell(ty, cell, &mut out).is_err() {
                out.truncate(mark);
                encode_raw(cell, &mut out);
            }
        }
    }
    out
}

/// Canonical digest of a full row (C-2). The only input is a
/// [`CanonicalRow`], so a row with no canonical form has no digest (#10092).
#[must_use]
pub fn row_digest(row: &CanonicalRow<'_>) -> [u8; 32] {
    let spec = row.spec;
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG);
    h.update(b"row\0");
    let mut framed = Vec::new();
    put_len_bytes(&mut framed, spec.table.as_bytes());
    put_len_bytes(&mut framed, spec.covered().as_bytes());
    put_len_bytes(&mut framed, &row.enc);
    h.update(&framed);
    h.finalize().into()
}

/// The accumulator term of one live row.
#[must_use]
pub fn acc_term(table: &str, key: &[u8], digest: &[u8; 32]) -> [u8; 32] {
    let mut framed = Vec::new();
    put_len_bytes(&mut framed, table.as_bytes());
    put_len_bytes(&mut framed, key);
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG);
    h.update(b"acc\0");
    h.update(&framed);
    h.update(digest);
    h.finalize().into()
}

/// `a + b mod 2^256` (big-endian).
#[must_use]
pub fn acc_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut carry = 0_u16;
    for i in (0..32).rev() {
        let s = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = s.to_be_bytes()[1];
        carry = s >> 8;
    }
    out
}

/// `a - b mod 2^256` (big-endian).
#[must_use]
pub fn acc_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut borrow = 0_i16;
    for i in (0..32).rev() {
        let mut d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if d < 0 {
            d += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = u8::try_from(d).unwrap_or(0);
    }
    out
}

/// What an attestation records (C-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// A row was inserted.
    Insert,
    /// A covered column changed.
    Update,
    /// The table's state column changed.
    Transition,
    /// A row was deleted (tombstone, no row digest).
    Delete,
    /// The signed per-table watermark at cutover (C-6).
    Cutover,
    /// State observed at cutover for a pre-existing row of any attested
    /// table (E-1, #10095), never authorship.
    Baseline,
    /// The store-identity row.
    Store,
}

impl Op {
    /// Every variant (exhaustive tables in tests).
    pub const ALL_OPS: [Self; 7] = [
        Self::Insert,
        Self::Update,
        Self::Transition,
        Self::Delete,
        Self::Cutover,
        Self::Baseline,
        Self::Store,
    ];

    /// Stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Transition => {
                const TAG: &str = "transition";
                TAG
            }
            Self::Delete => "delete",
            Self::Cutover => "cutover",
            Self::Baseline => "baseline",
            Self::Store => "store",
        }
    }

    /// Parse the stored spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL_OPS.into_iter().find(|o| o.as_str() == s)
    }
}

/// One `row_attestations` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// Row id (insertion order).
    pub id: i64,
    /// Attested table.
    pub table: String,
    /// Canonical row key.
    pub row_key: Vec<u8>,
    /// Per-row sequence (1-based; 0 for cutover and store rows).
    pub seq: i64,
    /// Operation.
    pub op: String,
    /// Canonical row digest (None for a delete, cutover or store row).
    pub row_digest: Option<Vec<u8>>,
    /// Digest of the previous attestation of the same row key.
    pub prior_digest: Vec<u8>,
    /// The acting agent (E-4), never the row owner.
    pub agent_id: String,
    /// SHA-256 (hex) of the acting agent's public key.
    pub key_id: String,
    /// Attestation time (canonical UTC).
    pub attested_at: String,
    /// Digest-format version.
    pub format_version: i64,
    /// Covered column list.
    pub covered_columns: String,
    /// Store identity.
    pub store_id: String,
    /// Per-table sequence (the table head is the max).
    pub table_seq: i64,
    /// Per-table accumulator over live rows after this attestation.
    pub table_acc: Vec<u8>,
    /// Ed25519 signature over [`preimage`] (None while a cutover is unsigned).
    pub signature: Option<Vec<u8>>,
    /// SHA-256 of preimage plus signature.
    pub attestation_digest: Vec<u8>,
}

/// SHA-256 (hex) of a public key: the `key_id` bound into a preimage.
pub use crate::identity::row_attest_anchor::key_id_of;

/// The signed bytes of one attestation (C-1).
#[must_use]
pub fn preimage(a: &Attestation) -> Vec<u8> {
    let mut out = Vec::from(DOMAIN_TAG);
    out.extend_from_slice(&a.format_version.to_be_bytes());
    put_len_bytes(&mut out, a.covered_columns.as_bytes());
    put_len_bytes(&mut out, a.store_id.as_bytes());
    put_len_bytes(&mut out, a.table.as_bytes());
    put_len_bytes(&mut out, &a.row_key);
    put_len_bytes(&mut out, a.op.as_bytes());
    put_len_bytes(&mut out, a.row_digest.as_deref().unwrap_or(&[]));
    put_len_bytes(&mut out, a.agent_id.as_bytes());
    put_len_bytes(&mut out, a.key_id.as_bytes());
    put_len_bytes(&mut out, a.attested_at.as_bytes());
    out.extend_from_slice(&a.seq.to_be_bytes());
    put_len_bytes(&mut out, &a.prior_digest);
    out.extend_from_slice(&a.table_seq.to_be_bytes());
    put_len_bytes(&mut out, &a.table_acc);
    out
}

/// SHA-256 over the preimage and the signature.
#[must_use]
pub fn attestation_digest(a: &Attestation) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(preimage(a));
    h.update(a.signature.as_deref().unwrap_or(&[]));
    h.finalize().to_vec()
}

/// Sign `a` in place with `signing` (sets signature and digest).
pub fn sign(a: &mut Attestation, signing: &ed25519_dalek::SigningKey) {
    use ed25519_dalek::Signer;
    let sig = signing.sign(&preimage(a));
    a.signature = Some(sig.to_bytes().to_vec());
    a.attestation_digest = attestation_digest(a);
}

/// One live base-table row as the verifier sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRow {
    /// Table.
    pub table: String,
    /// Canonical key.
    pub key: Vec<u8>,
    /// Canonical row digest.
    pub digest: [u8; 32],
}

/// Per-table outcome of [`verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableVerdict {
    /// Live rows whose latest attestation verifies.
    pub verified: u64,
    /// Attestation rows held.
    pub attestations: u64,
}

/// The anchor the verifier ran against, named in its output (A-9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorStatus {
    /// Signatures were checked against this out-of-database anchor.
    Anchored {
        /// The key directory.
        source: std::path::PathBuf,
        /// [`anchor::ANCHOR_LAYOUT_VERSION`].
        layout_version: u32,
        /// `(agent_id, key_id, retired)` of every anchored key.
        keys: Vec<(String, String, bool)>,
    },
    /// No anchor: no signature could be checked (A-3).
    Unanchored(anchor::Unanchored),
}

impl AnchorStatus {
    fn of(load: &anchor::AnchorLoad) -> Self {
        match load {
            anchor::AnchorLoad::Anchored(a) => Self::Anchored {
                source: a.source().to_path_buf(),
                layout_version: anchor::ANCHOR_LAYOUT_VERSION,
                keys: a.fingerprints(),
            },
            anchor::AnchorLoad::Unanchored(why) => Self::Unanchored(why.clone()),
        }
    }
}

/// The one verify outcome (A-3, C-5). Precedence: a defect outranks an
/// unanchored run, which is never clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Anchored, every signature and the completeness checks pass.
    Clean,
    /// No trust anchor: signatures could not be checked.
    Unanchored(anchor::Unanchored),
    /// At least one defect; `first` is the first one found.
    Defective {
        /// Number of defects.
        count: usize,
        /// The first defect.
        first: String,
    },
}

impl Outcome {
    /// Stable machine name of the outcome (the JSON field value, A-3).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Unanchored(_) => "unanchored",
            Self::Defective { .. } => "defective",
        }
    }

    /// Process exit code of `ai-memory audit verify-rows` (A-3): only
    /// [`Outcome::Clean`] is 0, and an unanchored run has its own code so
    /// automation never reads "could not check" as "checked".
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Clean => VERIFY_EXIT_CLEAN,
            Self::Defective { .. } => VERIFY_EXIT_DEFECTIVE,
            Self::Unanchored(_) => VERIFY_EXIT_UNANCHORED,
        }
    }
}

/// Exit code of a clean verify (A-3).
pub const VERIFY_EXIT_CLEAN: i32 = 0;
/// Exit code of a verify that found a defect (A-3); 2 as `audit verify`.
pub const VERIFY_EXIT_DEFECTIVE: i32 = 2;
/// Exit code of a verify with no trust anchor (A-3); never 0.
pub const VERIFY_EXIT_UNANCHORED: i32 = 3;

/// The completeness verifier's report (C-5, E-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The anchor the run used (A-9).
    pub anchor: AnchorStatus,
    /// Per-table counts, keyed by table name.
    pub tables: std::collections::BTreeMap<String, TableVerdict>,
    /// Every defect found, one line each; empty means the store verifies.
    pub defects: Vec<String>,
    /// Memory ids whose attestation does not verify (E-3).
    pub unverified_memories: std::collections::BTreeSet<String>,
    /// #10094: the defects that cannot be pinned on one live row (a
    /// signature, the store identity, a chain, the tail, the seal, a table
    /// head the row drifts do not explain). Empty while every defect is a
    /// row drift, so one unattested write fails only the rows it wrote.
    pub store_defects: Vec<String>,
}

impl Report {
    /// The one outcome of the run (A-3).
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        if let Some(first) = self.defects.first() {
            return Outcome::Defective {
                count: self.defects.len(),
                first: first.clone(),
            };
        }
        match &self.anchor {
            AnchorStatus::Anchored { .. } => Outcome::Clean,
            AnchorStatus::Unanchored(why) => Outcome::Unanchored(why.clone()),
        }
    }

    /// True only for [`Outcome::Clean`]: an unanchored run is never ok.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.outcome() == Outcome::Clean
    }

    /// #10094: the per-row verdict. A memory row verifies when the
    /// signatures were checked against an anchor, no defect is store-wide
    /// and no row-local defect names it. A row drift written outside an
    /// armed connection fails only the rows it wrote; any other defect
    /// still fails every row (fail closed).
    pub fn memory_verified(&self, id: &str) -> bool {
        matches!(self.anchor, AnchorStatus::Anchored { .. })
            && self.store_defects.is_empty()
            && !self.unverified_memories.contains(id)
    }
}

/// Inputs the verifier needs beside rows and attestations.
pub struct VerifyInput<'a> {
    /// Every live row of every attested table.
    pub live: &'a [LiveRow],
    /// Every `row_attestations` row, any order.
    pub attestations: &'a [Attestation],
    /// The out-of-database trust anchor (A-2): the only key source.
    pub anchor: &'a anchor::AnchorLoad,
    /// The id high-water mark of `row_attestations` (`SQLite`
    /// `sqlite_sequence`, `PostgreSQL` sequence `last_value`); `None` when
    /// the table never held a row.
    pub id_high_water: Option<i64>,
    /// Decode a memories key to its id (for [`Report::unverified_memories`]).
    pub memory_id_of_key: &'a dyn Fn(&[u8]) -> Option<String>,
    /// Live rows with no canonical form (#10092): each is a defect, and its
    /// [`LiveRow`] carries [`ZERO_DIGEST`] so it never matches an attestation.
    pub non_canonical: &'a [NonCanonical],
    /// The anchored seal of this database (#10087, #10088): marks a direct
    /// file writer cannot lower.
    pub seal: &'a seal::SealState,
}

/// The defect prefix when the newest attestation id is below the seal.
pub const DEFECT_SEAL_ROLLED_BACK: &str = "row_attestations rolled back below the anchored seal";
/// The defect text after `<table>: ` when a table head is below the seal.
pub const DEFECT_SEAL_HEAD_ROLLED_BACK: &str = "table sequence rolled back below the anchored seal";

fn sig_defect(a: &Attestation, anchor: &anchor::AnchorLoad) -> Option<String> {
    stream::tick(stream::Count::Sig);
    let Some(sig) = a.signature.as_deref() else {
        return Some(format!("attestation {} ({}) is unsigned", a.id, a.table));
    };
    // Unanchored: no key is trusted, so no signature is checked; the run's
    // outcome is `Unanchored`, never clean (A-3). No fallback to a key the
    // database holds.
    let anchor::AnchorLoad::Anchored(anchor) = anchor else {
        return None;
    };
    let public = match anchor.key_for(&a.agent_id, &a.key_id, &a.attested_at) {
        Ok(k) => k,
        Err(why) => return Some(key_refusal_defect(a, &why)),
    };
    if key_id_of(public) != a.key_id {
        return Some(format!(
            "attestation {} key_id is not {}'s anchored key",
            a.id, a.agent_id
        ));
    }
    let Ok(sig) = ed25519_dalek::Signature::from_slice(sig) else {
        return Some(format!("attestation {} signature is malformed", a.id));
    };
    // verify_strict refuses small-order keys and a non-canonical signature
    // (NOTICE 4b); the plain `verify` accepts both.
    if public.verify_strict(&preimage(a), &sig).is_err() {
        return Some(format!("attestation {} signature does not verify", a.id));
    }
    if attestation_digest(a) != a.attestation_digest {
        return Some(format!("attestation {} digest does not recompute", a.id));
    }
    None
}

/// The exact defect line of an anchor refusal (A-6, A-7).
fn key_refusal_defect(a: &Attestation, why: &anchor::KeyRefusal) -> String {
    match why {
        anchor::KeyRefusal::UnknownAgent => format!(
            "attestation {} names agent {} with no key in the trust anchor",
            a.id, a.agent_id
        ),
        anchor::KeyRefusal::UnknownKey => format!(
            "attestation {} key_id {} of agent {} is not in the trust anchor",
            a.id, a.key_id, a.agent_id
        ),
        anchor::KeyRefusal::OtherAgent(owner) => format!(
            "attestation {} key_id {} is anchored to agent {owner}, not {}",
            a.id, a.key_id, a.agent_id
        ),
        anchor::KeyRefusal::BadTime => format!(
            "attestation {} attested_at {:?} is not a timestamp",
            a.id, a.attested_at
        ),
        anchor::KeyRefusal::OutOfRange {
            valid_from,
            valid_to,
        } => format!(
            "attestation {} key_id {} used outside its anchored validity (from {valid_from:?} \
             to {valid_to:?})",
            a.id, a.key_id
        ),
    }
}

/// The ONE completeness verifier (C-5): every attestation signature, the
/// store identity, every per-row chain, every live row against its latest
/// attestation, every table head against the recomputed accumulator, and the
/// id high-water mark (tail truncation).
#[must_use]
pub fn verify(input: &VerifyInput<'_>) -> Report {
    // #10116: the slice adapter of the one streaming verifier.
    let mut src = stream::SliceSource::new(input);
    let ctx = stream::Ctx {
        anchor: input.anchor,
        memory_id_of_key: input.memory_id_of_key,
        seal: input.seal,
    };
    match stream::run(&mut src, &ctx) {
        Ok((report, _)) => report,
        Err(never) => match never {},
    }
}

/// Decode a memories key (one canonical Text cell) to the id.
#[must_use]
pub fn memory_id_of_key(key: &[u8]) -> Option<String> {
    let (&tag, rest) = key.split_first()?;
    if tag != TAG_TEXT || rest.len() < 4 {
        return None;
    }
    let (len, body) = rest.split_at(4);
    let len = usize::try_from(u32::from_be_bytes(len.try_into().ok()?)).ok()?;
    (body.len() == len).then(|| String::from_utf8(body.to_vec()).ok())?
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod probe_for_test {
    pub use super::stream::{Count, get, reset};
}

#[cfg(test)]
mod tests;
