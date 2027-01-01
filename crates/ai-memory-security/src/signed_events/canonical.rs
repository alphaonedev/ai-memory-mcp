//! Core `signed_events` row type, canonical framing, domain-separated hashing,
//! genesis DB identity, chain-head reader, and row decoders.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

/// Tracing target for signed-events chain emission/verification log
/// lines across the storage backends (#1558 tracing-target SSOT).
/// Distinct from the `signed_events` SQL table name, which stays
/// embedded in the SQL strings that reference it.
pub const SIGNED_EVENTS_TRACE_TARGET: &str = "signed_events";

pub use crate::models::signed_event::SignedEvent;

/// v0.7.0 #1099 (SR-1 #4, HIGH) — build a `SignedEvent` that
/// consults the process-wide daemon audit signing key (installed
/// at boot via [`crate::governance::audit::init`]) and applies it
/// to `payload_hash`. When a key is installed, the returned row
/// carries `signature: Some(sig_bytes)` + `attest_level:
/// "daemon_signed"`; when no key is installed, falls back to
/// `signature: None, attest_level: "unsigned"`.
///
/// Homogenises every production audit-row writer (pending_action
/// approve/reject/timeout, federation.quota_refused on both
/// sqlite + postgres paths, governance.check) so a downstream
/// auditor sees per-row signatures matching the daemon's
/// `VerifyingKey` and the cross-row chain head together.
///
/// The other chain columns (`prev_hash`, `sequence`) are left at
/// their defaults — [`crate::signed_events::append_signed_event`] fills them at INSERT
/// time. Callers MUST NOT pre-populate them.
///
/// # v73 (#1822, G5a) — cause-binding
///
/// `cause_hash` binds the TRIGGERING CAUSE of the write (see
/// [`compute_cause_hash`]). When `Some`, the daemon signs the
/// cause-folded digest `SHA-256(payload_hash || 0x1F || cause)`
/// (via [`signing_input_bytes`]) so the signature commits to the
/// cause as well as the payload; the value is also carried into the
/// row's `cause_hash` column (and thus [`canonical_chain_bytes`]).
/// When `None`, the daemon signs `payload_hash` verbatim exactly as
/// before — every legacy caller passing `None` produces a
/// byte-identical signing input and row.
#[must_use]
pub fn with_daemon_signature(
    payload_hash: Vec<u8>,
    agent_id: String,
    event_type: String,
    timestamp: String,
    cause_hash: Option<&[u8]>,
) -> SignedEvent {
    let signing_input = signing_input_bytes(&payload_hash, cause_hash);
    let (signature, attest_level) = match crate::governance::daemon_signer::sign(
        crate::governance::daemon_signer::DaemonDomain::EventPayload,
        &signing_input,
    ) {
        Some((sig_bytes, tag)) => (Some(sig_bytes), tag.to_string()),
        None => (
            None,
            crate::models::AttestLevel::Unsigned.as_str().to_string(),
        ),
    };
    let key_id = if signature.is_some()
        && attest_level == crate::models::AttestLevel::DaemonSigned.as_str()
    {
        crate::governance::audit::resolve_daemon_verifying_key()
            .map(|vk| crate::identity::row_attest_anchor::key_id_of(&vk))
    } else {
        None
    };
    SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id,
        event_type,
        payload_hash,
        signature,
        attest_level,
        timestamp,
        cause_hash: cause_hash.map(<[u8]>::to_vec),
        key_id,
        ..SignedEvent::default()
    }
}

/// All-zeros 32-byte digest used as `prev_hash` for the first row.
pub const ZERO_HASH: [u8; 32] = [0u8; 32];

/// S3-P0-1 (#10830) — opt-out env toggle for rolling-upgrade v1 chain-hash
/// emission. Default (`false` / unset): new rows emit transitive v2 chain
/// hashes ([`canonical_chain_bytes_v2`]) and v2 daemon signatures
/// ([`daemon_row_signing_input_v2`]), both committing to `prev_hash`. Setting
/// `AI_MEMORY_CHAIN_HASH_V1_COMPAT=1` temporarily emits v1 during a mixed-fleet
/// upgrade before all verifiers are upgraded.
pub const CHAIN_HASH_V1_COMPAT_ENV: &str = "AI_MEMORY_CHAIN_HASH_V1_COMPAT";

/// Returns `true` when new `signed_events` and `memory_revisions` rows should
/// emit transitive v2 chain hashes and v2 daemon row signatures (the default).
///
/// Under `asi-hard` (`AI_MEMORY_SECURITY_PROFILE=asi-hard`), truthy
/// `AI_MEMORY_CHAIN_HASH_V1_COMPAT` is refused (ignored with a warning) so a
/// hardened node can never downgrade its hash chain to non-transitive v1.
#[must_use]
pub fn chain_hash_v2_enabled() -> bool {
    let compat_requested = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env(CHAIN_HASH_V1_COMPAT_ENV)
            .is_some_and(crate::security_profile::is_truthy)
    })
    .unwrap_or_else(|| {
        std::env::var(CHAIN_HASH_V1_COMPAT_ENV)
            .ok()
            .as_deref()
            .is_some_and(crate::security_profile::is_truthy)
    });
    let is_asi_hard = crate::security_profile::is_asi_hard();
    let v2 = ai_memory_core::trust_kernel::audit_chain::chain_hash_v2_enabled_policy(
        compat_requested,
        is_asi_hard,
    );
    if compat_requested && is_asi_hard {
        tracing::warn!(
            target: SIGNED_EVENTS_TRACE_TARGET,
            env = CHAIN_HASH_V1_COMPAT_ENV,
            "refusing AI_MEMORY_CHAIN_HASH_V1_COMPAT under asi-hard security profile; keeping transitive v2 chain hashes enabled"
        );
    }
    v2
}

/// S3-P0-1 (#10830) — domain-separation prefix for transitive v2
/// `signed_events` chain-hash bytes ([`canonical_chain_bytes_v2`]).
const CHAIN_BYTES_V2_DOMAIN: &[u8] = b"ai-memory/signed-events/chain-v2\0";

/// SQL that reads the `signed_events` chain HEAD — the highest surviving
/// `sequence` in the whole table (`NULL`/empty → 0). Shared SSOT so the
/// sqlite `verify_audit_trail`, the postgres twin, the #1946 open-time
/// rollback check, and the `audit restore-attest` CLI all read the head
/// identically (pm-v3.1 literal de-dup). Bind-parameter-free (no `?`/`$1`).
pub const CHAIN_HEAD_SQL: &str =
    "SELECT COALESCE(MAX(sequence), 0) FROM signed_events WHERE sequence IS NOT NULL";

/// Field separator formerly used by [`canonical_chain_bytes`]. ASCII 0x1F
/// ("Unit Separator"). RETAINED as the delimiter of the v73 cause pre-image
/// ([`compute_cause_hash`] / [`signing_input_bytes`]), where every joined
/// field is a fixed-width digest or short identifier — NOT for the chain
/// encoding, which was migrated to length-prefixing by #1930 (see below).
const FIELD_SEP: u8 = 0x1F;

/// #1930 (CWE-345) — append a length-prefixed field (u64 big-endian length
/// then the raw bytes) to the chain-hash input. Length-prefixing makes the
/// encoding INJECTIVE: no data byte inside a `payload_hash`/`signature` BLOB
/// (which are arbitrary 32-/64-byte values that DO contain 0x1F ~1/256 of the
/// time) can be confused with a structural delimiter, so two distinct column
/// tuples can never collide to the same canonical bytes. Mirrors
/// `ReplayCache::fingerprint`'s discipline (`src/identity/replay.rs`).
fn push_len_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    ai_memory_core::trust_kernel::audit_chain::push_lp_u64_be(out, field);
}

/// Canonical bytes used as the chain-hash input.
///
/// Commits to every column that identifies the row's content —
/// `id`, `agent_id`, `event_type`, `payload_hash`, `signature`,
/// `attest_level`, `timestamp`, `sequence`, and (present-only) `cause_hash` —
/// each **length-prefixed** (u64-BE length, then bytes) so the concatenation
/// is unambiguous WITHOUT relying on a separator byte that could collide with
/// arbitrary BLOB data (#1930, CWE-345). `sequence` is a fixed-width 8-byte
/// big-endian integer; the present-only `cause_hash` is preceded by a single
/// `1`/`0` presence tag so a `None` cause and an empty-`Some` cause stay
/// distinct.
///
/// Each row's `prev_hash` is `SHA-256(canonical_chain_bytes(prev_row))`,
/// or [`ZERO_HASH`] for the first row. A future hash-agility migration can
/// change the digest in one place; the encoding is byte-stable so an auditor
/// can replay the chain from the stored columns alone.
///
/// NOTE (#1930 migration): this length-prefixed encoding is NOT byte-identical
/// to the pre-#1930 0x1F-separated encoding, so a chain grown across the
/// upgrade re-anchors from the first row appended by the new binary. The
/// encoding is shared verbatim by the sqlite writer/verifier, the postgres
/// twin, and the v34 backfill, so all of them move in lockstep.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // field lengths fit u64 on every supported target
pub fn canonical_chain_bytes(event: &SignedEvent) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(
        event.id.len()
            + event.agent_id.len()
            + event.event_type.len()
            + event.payload_hash.len()
            + event.signature.as_ref().map_or(0, Vec::len)
            + event.attest_level.len()
            + event.timestamp.len()
            + 8 // sequence
            + 8 * 8 // eight u64 length prefixes
            + 1 // cause presence tag
            + event.cause_hash.as_ref().map_or(0, |c| 8 + c.len()),
    );
    push_len_prefixed(&mut out, event.id.as_bytes());
    push_len_prefixed(&mut out, event.agent_id.as_bytes());
    push_len_prefixed(&mut out, event.event_type.as_bytes());
    push_len_prefixed(&mut out, &event.payload_hash);
    push_len_prefixed(&mut out, event.signature.as_deref().unwrap_or(&[]));
    push_len_prefixed(&mut out, event.attest_level.as_bytes());
    push_len_prefixed(&mut out, event.timestamp.as_bytes());
    out.extend_from_slice(&event.sequence.to_be_bytes());
    // v73 (#1822, G5a) — present-only cause fold, now with an explicit
    // presence tag so `None` (tag 0) and `Some(&[])` (tag 1, len 0) are
    // distinguishable and no separator ambiguity can arise.
    match event.cause_hash.as_deref() {
        Some(cause) => {
            out.push(1);
            push_len_prefixed(&mut out, cause);
        }
        None => out.push(0),
    }
    out
}

/// S3-P0-1 (#10830) — transitive v2 canonical chain-hash bytes for a
/// `signed_events` row.
///
/// Domain-separated (`ai-memory/signed-events/chain-v2\0`) and fully
/// length-prefixed over every v1 column PLUS `prev_hash` (32 bytes on every
/// valid row). Committing `prev_hash` into the row's own hash makes the
/// `signed_events` chain cryptographically transitive: a single head hash at
/// sequence `N` transitively commits to every row `1..=N`, so rewriting any
/// interior row changes the head hash even if row `N`'s own payload columns
/// are left untouched.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // field lengths fit u64 on every supported target
pub fn canonical_chain_bytes_v2(event: &SignedEvent) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(
        CHAIN_BYTES_V2_DOMAIN.len()
            + event.id.len()
            + event.agent_id.len()
            + event.event_type.len()
            + event.payload_hash.len()
            + event.signature.as_ref().map_or(0, Vec::len)
            + event.attest_level.len()
            + event.timestamp.len()
            + 8 // sequence
            + 9 * 8 // nine u64 length prefixes
            + 1 // cause presence tag
            + event.cause_hash.as_ref().map_or(0, |c| 8 + c.len())
            + event.prev_hash.len(),
    );
    out.extend_from_slice(CHAIN_BYTES_V2_DOMAIN);
    push_len_prefixed(&mut out, event.id.as_bytes());
    push_len_prefixed(&mut out, event.agent_id.as_bytes());
    push_len_prefixed(&mut out, event.event_type.as_bytes());
    push_len_prefixed(&mut out, &event.payload_hash);
    push_len_prefixed(&mut out, event.signature.as_deref().unwrap_or(&[]));
    push_len_prefixed(&mut out, event.attest_level.as_bytes());
    push_len_prefixed(&mut out, event.timestamp.as_bytes());
    out.extend_from_slice(&event.sequence.to_be_bytes());
    match event.cause_hash.as_deref() {
        Some(cause) => {
            out.push(1);
            push_len_prefixed(&mut out, cause);
        }
        None => out.push(0),
    }
    push_len_prefixed(&mut out, &event.prev_hash);
    out
}

/// Domain-separation prefix for the audit cause-binding pre-image
/// ([`compute_cause_hash`]). The trailing NUL byte keeps the prefix
/// unambiguous against any `caller_agent_id` that begins with the same
/// ASCII bytes. Versioned (`-v1`) so a future pre-image change is a
/// distinct domain rather than a silent collision.
const CAUSE_PREIMAGE_DOMAIN: &[u8] = b"audit-cause-v1\0";

/// v73 (#1822, v0.9.0 G5a) — compute the `cause_hash` binding the
/// TRIGGERING CAUSE of an audit-bearing write.
///
/// Returns the 32-byte SHA-256 over
/// `CAUSE_PREIMAGE_DOMAIN || caller_agent_id || 0x1F || action_kind ||
///  0x1F || action_id || 0x1F || input_digest`, where `input_digest`
/// is itself SHA-256 over the SECRET-SCREENED `input_args`.
///
/// # K4 — credential-leak guard (load-bearing)
///
/// `input_args` is run through [`crate::secret_screen::screen`] BEFORE
/// it enters the pre-image. On a [`Hit`](crate::secret_screen::ScreenOutcome::Hit)
/// only the REDACTED form is folded — the raw credential bytes never
/// reach the hash input — so a screened AWS key / PEM block / JWT is
/// unrecoverable from the stored `cause_hash`. A
/// [`Clean`](crate::secret_screen::ScreenOutcome::Clean) input passes
/// through verbatim. The digest is one-way regardless, so the stored
/// column reveals nothing about the args even on a Clean input.
///
/// # K5 — low-entropy pre-image residual (decision)
///
/// We KEEP `input_digest` rather than dropping the cause to
/// identity-only (`agent || kind || id`). The cause-binding's security
/// goal is tamper-EVIDENCE — committing the cause into the append-only
/// chain — not confidentiality of the (already non-secret, post-screen)
/// args. The accepted residual: an offline dictionary attack could
/// recover a LOW-entropy screened-args pre-image from `input_digest`.
/// That is tolerated because (a) the args are identity-derived and
/// carry no secret after screening, and (b) recovering them yields
/// nothing an auditor holding table-read access cannot already read
/// from the row's other identity columns. A future callsite feeding
/// genuinely sensitive inputs should pass identity-only args (empty
/// `input_args`) so no residual exists.
#[must_use]
pub fn compute_cause_hash(
    caller_agent_id: &str,
    action_kind: &str,
    action_id: &str,
    input_args: &str,
) -> Vec<u8> {
    // K4: screen first; fold only the redacted form on a Hit.
    let screened = match crate::secret_screen::screen(input_args) {
        crate::secret_screen::ScreenOutcome::Clean => input_args.to_string(),
        crate::secret_screen::ScreenOutcome::Hit { redacted, .. } => redacted,
    };
    let input_digest = payload_hash(screened.as_bytes());

    let mut hasher = Sha256::new();
    hasher.update(CAUSE_PREIMAGE_DOMAIN);
    hasher.update(caller_agent_id.as_bytes());
    hasher.update([FIELD_SEP]);
    hasher.update(action_kind.as_bytes());
    hasher.update([FIELD_SEP]);
    hasher.update(action_id.as_bytes());
    hasher.update([FIELD_SEP]);
    hasher.update(&input_digest);
    hasher.finalize().to_vec()
}

/// Domain-separation prefix for the #2370 per-database identity pre-image
/// ([`db_id_from_genesis_parts`]). Trailing NUL + `-v1` version, mirroring
/// [`CAUSE_PREIMAGE_DOMAIN`]'s discipline.
const DB_ID_PREIMAGE_DOMAIN: &[u8] = b"audit-db-id-v1\0";

/// SQL that reads the GENESIS (`sequence = 1`) `signed_events` row's STABLE
/// STORED columns for the #2370 per-database identity. Bind-parameter-free
/// (no `?`/`$1`) so the ONE string serves both the sqlite reader
/// ([`genesis_db_id`]) and the postgres witness-emission twin (pm-v3.1
/// literal de-dup).
pub const GENESIS_ROW_SQL: &str =
    "SELECT id, agent_id, payload_hash FROM signed_events WHERE sequence = 1";

/// v1.0.0 #2370 — derive the per-DATABASE identity from the genesis
/// (`sequence = 1`) `signed_events` row's stable stored columns.
///
/// Returns lowercase-hex SHA-256 over the domain-tagged, LENGTH-PREFIXED
/// pre-image `DB_ID_PREIMAGE_DOMAIN || lp(id) || lp(agent_id) ||
/// lp(payload_hash)` (`lp` = u64-BE length then bytes, the #1930 injective
/// encoding). Deliberately NOT over `canonical_chain_bytes` (its encoding
/// changed at #1930, so a cross-upgrade db-id would silently rotate) and
/// deliberately EXCLUDING the row's timestamp (a postgres `TIMESTAMPTZ`
/// readback renders differently than the stored text — the #2203 drift class
/// — so a timestamp fold would make the two backends mint different ids for
/// the same row). The three folded columns are immutable, backend-identical
/// TEXT/BLOB values.
#[must_use]
pub fn db_id_from_genesis_parts(id: &str, agent_id: &str, genesis_payload_hash: &[u8]) -> String {
    let mut pre = Vec::with_capacity(
        DB_ID_PREIMAGE_DOMAIN.len() + id.len() + agent_id.len() + genesis_payload_hash.len() + 24,
    );
    pre.extend_from_slice(DB_ID_PREIMAGE_DOMAIN);
    push_len_prefixed(&mut pre, id.as_bytes());
    push_len_prefixed(&mut pre, agent_id.as_bytes());
    push_len_prefixed(&mut pre, genesis_payload_hash);
    hex_lower(&payload_hash(&pre))
}

/// v1.0.0 #2370 — read this database's genesis-derived identity
/// ([`db_id_from_genesis_parts`]) from the sqlite `signed_events` table.
/// `Ok(None)` when the chain is empty (no `sequence = 1` row) — a fresh
/// database has no identity yet.
///
/// # Errors
/// Propagates the `rusqlite` query error (e.g. the table is absent on a
/// pre-migration legacy schema); callers on degrade-tolerant paths flatten
/// it to `None`, which is the CONSERVATIVE count-every-anchor posture.
pub fn genesis_db_id(conn: &Connection) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    let row: Option<(String, String, Vec<u8>)> = conn
        .query_row(GENESIS_ROW_SQL, [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()
        .context("read signed_events genesis row for db-id")?;
    Ok(row.map(|(id, agent_id, ph)| db_id_from_genesis_parts(&id, &agent_id, &ph)))
}

/// v73 (#1822, G5a) — the exact bytes the daemon Ed25519 key signs for
/// a `signed_events` row. When a cause is bound the signature commits
/// to BOTH the payload and the triggering cause via
/// `SHA-256(payload_hash || 0x1F || cause_hash)`; otherwise it is the
/// `payload_hash` verbatim (legacy rows sign byte-identically to
/// pre-v73). Shared by [`SignedEvent::with_daemon_signature`] (signing)
/// and [`verify_chain`] (verification) so the two never drift.
#[must_use]
pub fn signing_input_bytes(payload_hash: &[u8], cause_hash: Option<&[u8]>) -> Vec<u8> {
    match cause_hash {
        Some(cause) => {
            let mut hasher = Sha256::new();
            hasher.update(payload_hash);
            hasher.update([FIELD_SEP]);
            hasher.update(cause);
            hasher.finalize().to_vec()
        }
        None => payload_hash.to_vec(),
    }
}

/// #1925 (CWE-347) — domain tag for the per-row daemon identity-bound
/// signature pre-image. Versioned so a future pre-image change is a distinct
/// domain rather than a silent collision.
const DAEMON_ROW_SIG_DOMAIN: &[u8] = b"ai-memory/signed-events/row-v1\0";

/// #1925 (CWE-347) — the identity-bearing bytes the daemon audit key signs for
/// a `signed_events` row, so the per-row signature commits to the FULL
/// attribution tuple (`id`, `agent_id`, `event_type`, `attest_level`,
/// `timestamp`, `sequence`, `payload_hash`, and present-only `cause_hash`) —
/// not `payload_hash` alone.
///
/// Pre-#1925 the daemon signature bound only `payload_hash`, so a co-tenant
/// with write access to the local `ai-memory.db` file could rewrite the
/// chain-HEAD row's `agent_id` / `event_type` / `timestamp` / `attest_level`
/// (the head has no successor row whose `prev_hash` would catch the edit) and
/// [`super::chain_verify::verify_chain`] still passed all three checks. Binding the identity tuple
/// makes any such single-row mutation invalidate the row's OWN signature,
/// independent of the cross-row hash chain — mirroring the JSONL forensic
/// sink, which already signs the full canonical row.
///
/// Length-prefixed (the #1930 injectivity discipline) so no field value can be
/// confused with another. Returns the 32-byte SHA-256 the Ed25519 key signs.
///
/// Public so an external auditor (or a forensic tool) can recompute the exact
/// bytes the daemon key signed for a `signed_events` row and re-verify it — the
/// same input [`crate::signed_events::append_signed_event`] signs and [`super::row_signature::classify_row_signature`]
/// verifies (sign/verify symmetry).
#[must_use]
#[allow(clippy::cast_possible_truncation)] // field lengths fit u64 on every supported target
pub fn daemon_row_signing_input(event: &SignedEvent) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(DAEMON_ROW_SIG_DOMAIN);
    for field in [
        event.id.as_bytes(),
        event.agent_id.as_bytes(),
        event.event_type.as_bytes(),
        event.attest_level.as_bytes(),
        event.timestamp.as_bytes(),
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field);
    }
    h.update(event.sequence.to_be_bytes());
    h.update((event.payload_hash.len() as u64).to_be_bytes());
    h.update(&event.payload_hash);
    match event.cause_hash.as_deref() {
        Some(c) => {
            h.update([1u8]);
            h.update((c.len() as u64).to_be_bytes());
            h.update(c);
        }
        None => h.update([0u8]),
    }
    h.finalize().to_vec()
}

/// S3-P0-1 (#10830) — domain tag for the transitive v2 daemon per-row
/// signature input committing to `prev_hash`.
const DAEMON_ROW_SIG_V2_DOMAIN: &[u8] = b"ai-memory/signed-events/row-v2\0";

/// S3-P0-1 (#10830) — transitive v2 daemon row signing input: commits to the
/// full attribution tuple (`id`, `agent_id`, `event_type`, `attest_level`,
/// `timestamp`, `sequence`, `payload_hash`, `cause_hash`) AND length-prefixed
/// `prev_hash` (32 bytes on every valid row). Mutating `prev_hash` (or any
/// interior row whose hash feeds `prev_hash`) invalidates this row's Ed25519
/// signature directly.
#[must_use]
pub fn daemon_row_signing_input_v2(event: &SignedEvent) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(DAEMON_ROW_SIG_V2_DOMAIN);
    for field in [
        event.id.as_bytes(),
        event.agent_id.as_bytes(),
        event.event_type.as_bytes(),
        event.attest_level.as_bytes(),
        event.timestamp.as_bytes(),
    ] {
        h.update(u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(field);
    }
    h.update(event.sequence.to_be_bytes());
    h.update(
        u64::try_from(event.payload_hash.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    h.update(&event.payload_hash);
    match event.cause_hash.as_deref() {
        Some(c) => {
            h.update([1u8]);
            h.update(u64::try_from(c.len()).unwrap_or(u64::MAX).to_be_bytes());
            h.update(c);
        }
        None => h.update([0u8]),
    }
    h.update(
        u64::try_from(event.prev_hash.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    h.update(&event.prev_hash);
    h.finalize().to_vec()
}

/// Read the chain head — `(max_sequence, prev_canonical_hash)`.
///
/// Returns `(0, ZERO_HASH)` for an empty table. The "previous"
/// canonical hash is the SHA-256 over the canonical bytes of the
/// row with the highest sequence; the next inserted row's
/// `prev_hash` is exactly this value.
///
/// # Cluster-C COR-9 (issue #767): NULL-sequence diagnostic
///
/// Prior to this fix the query was
/// `SELECT … COALESCE(sequence, 0) … ORDER BY COALESCE(sequence, 0) DESC`,
/// which silently treated a row whose `sequence IS NULL` (a
/// pre-v34 row that the v34 backfill missed) as sequence == 0 and
/// would then issue `next_seq = 1`, colliding with the legitimately-
/// backfilled first row on the UNIQUE index. The mask hid a real
/// migration-needed state behind a misleading SQLITE_CONSTRAINT_UNIQUE.
///
/// We now restrict the head SELECT to `WHERE sequence IS NOT NULL`,
/// and issue a SEPARATE diagnostic SELECT that asserts no
/// `sequence IS NULL` rows exist. If any are found post-v34 the
/// function returns a clear error and emits `tracing::error!` so an
/// operator can run `ai-memory migrate` (or invoke
/// `migrate_v34_backfill_chain` directly) to repair the chain.
pub fn read_chain_head(conn: &Connection) -> Result<(i64, [u8; 32])> {
    // COR-9 diagnostic: hard-fail on NULL-sequence rows so a
    // partially-migrated DB never silently produces a duplicate
    // sequence. The v34 backfill is idempotent — operators recovering
    // from this error re-run the migration ladder.
    let null_seq_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE sequence IS NULL",
            [],
            |row| row.get(0),
        )
        .context("read_chain_head: null-sequence diagnostic")?;
    if null_seq_count > 0 {
        tracing::error!(
            null_sequence_rows = null_seq_count,
            "signed_events: found {null_seq_count} row(s) with sequence IS NULL — \
             v34 chain backfill is incomplete. Re-run the migration ladder \
             (`ai-memory migrate` or restart with the current binary) to \
             stamp prev_hash + sequence on the unmigrated rows; refusing to \
             append further audit rows until the chain is repaired."
        );
        anyhow::bail!(
            "read_chain_head: {null_seq_count} signed_events row(s) have sequence IS NULL — \
             v34 chain backfill incomplete; re-run `ai-memory migrate`"
        );
    }

    // Pull the column shape that `canonical_chain_bytes` needs,
    // ordered by sequence DESC so the head is the first row. Restrict
    // to non-NULL sequences (the diagnostic above guarantees this
    // matches every row, but the WHERE makes the read itself robust
    // against a TOCTOU window if a concurrent unmigrated INSERT
    // landed between the diagnostic and this query).
    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, sequence, cause_hash, prev_hash \
             FROM signed_events \
             WHERE sequence IS NOT NULL \
             ORDER BY sequence DESC, rowid DESC \
             LIMIT 1",
        )
        .context("read_chain_head: prepare")?;
    let head: Option<SignedEvent> = stmt
        .query_map([], |row| {
            Ok(SignedEvent {
                id: row.get(0)?,
                agent_id: row.get(1)?,
                event_type: row.get(2)?,
                payload_hash: row.get(3)?,
                signature: row.get(4)?,
                attest_level: row.get(5)?,
                timestamp: row.get(6)?,
                sequence: row.get(7)?,
                // v73: read the head's cause so the next row's prev_hash
                // commits to it (present-only in the canonical bytes).
                cause_hash: row.get::<_, Option<Vec<u8>>>(8)?,
                // S3-P0-1: read the head's prev_hash so v2 chain bytes commit
                // transitively to the full history.
                prev_hash: row.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                key_id: None,
                suite_id: 0,
            })
        })
        .context("read_chain_head: query_map")?
        .next()
        .transpose()
        .context("read_chain_head: collect")?;
    match head {
        None => Ok((0, ZERO_HASH)),
        Some(prev) => {
            let max_seq = prev.sequence;
            let canon = if chain_hash_v2_enabled() {
                canonical_chain_bytes_v2(&prev)
            } else {
                canonical_chain_bytes(&prev)
            };
            let mut hasher = Sha256::new();
            hasher.update(&canon);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&hasher.finalize());
            Ok((max_seq, digest))
        }
    }
}

/// S3-P0-1 (#10830) — recompute BOTH the transitive v2 hash
/// (`SHA-256(canonical_chain_bytes_v2(row))`) and legacy v1 hash
/// (`SHA-256(canonical_chain_bytes(row))`) as lowercase hex for the surviving
/// `signed_events` row at `sequence`, or `None` when absent.
pub fn recompute_signed_row_hashes_at(
    conn: &Connection,
    sequence: i64,
) -> Result<Option<(String, String)>> {
    use rusqlite::OptionalExtension;
    let event: Option<SignedEvent> = conn
        .query_row(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, sequence, cause_hash, prev_hash \
             FROM signed_events \
             WHERE sequence = ?1 \
             LIMIT 1",
            params![sequence],
            |row| {
                Ok(SignedEvent {
                    id: row.get(0)?,
                    agent_id: row.get(1)?,
                    event_type: row.get(2)?,
                    payload_hash: row.get(3)?,
                    signature: row.get(4)?,
                    attest_level: row.get(5)?,
                    timestamp: row.get(6)?,
                    sequence: row.get(7)?,
                    cause_hash: row.get::<_, Option<Vec<u8>>>(8)?,
                    prev_hash: row.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                    key_id: None,
                    suite_id: 0,
                })
            },
        )
        .optional()
        .context("recompute_signed_row_hashes_at: read row at sequence")?;
    Ok(event.map(|ev| {
        let mut h2 = Sha256::new();
        h2.update(canonical_chain_bytes_v2(&ev));
        let v2_hex = hex_lower(h2.finalize().as_slice());
        let mut h1 = Sha256::new();
        h1.update(canonical_chain_bytes(&ev));
        let v1_hex = hex_lower(h1.finalize().as_slice());
        (v2_hex, v1_hex)
    }))
}

/// #10074 — the full-row projection shared by the cutoff resolver and the
/// mint, in [`read_signed_event_row`] column order.
pub(super) const SIGNED_EVENT_ROW_COLUMNS: &str = "id, agent_id, event_type, payload_hash, signature, \
     attest_level, timestamp, prev_hash, COALESCE(sequence, 0), cause_hash";

/// #10074 — map one [`SIGNED_EVENT_ROW_COLUMNS`] row.
pub(super) fn read_signed_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SignedEvent> {
    Ok(SignedEvent {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        event_type: row.get(2)?,
        payload_hash: row.get(3)?,
        signature: row.get(4)?,
        attest_level: row.get(5)?,
        timestamp: row.get(6)?,
        prev_hash: row.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
        sequence: row.get(8)?,
        cause_hash: row.get::<_, Option<Vec<u8>>>(9)?,
        key_id: None,
        suite_id: 0,
    })
}

/// SHA-256 helper. Centralised so every audit-row producer commits
/// to the same digest; a future hash-agility migration changes one
/// line here, not every call site.
#[must_use]
pub fn payload_hash(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

/// `#10521` Phase 3 — compute a `signed_events` row's chain-link digest under
/// an explicit [`crate::identity::hash_alg::HashAlgorithm`] (`Sha256`,
/// `Sha384`, or `Sha512`) over either transitive v2 (`v2 == true`) or legacy
/// v1 canonical chain bytes.
#[must_use]
pub fn chain_digest_with_alg(
    event: &SignedEvent,
    alg: crate::identity::hash_alg::HashAlgorithm,
    v2: bool,
) -> Vec<u8> {
    let bytes = if v2 {
        canonical_chain_bytes_v2(event)
    } else {
        canonical_chain_bytes(event)
    };
    alg.digest(&bytes)
}

/// `#10521` Phase 3 — compute an algorithm-tagged audit chain link digest
/// (`sha256:<hex>`, `sha384:<hex>`, or `sha512:<hex>`).
#[must_use]
pub fn chain_hash_tagged_with_alg(
    event: &SignedEvent,
    alg: crate::identity::hash_alg::HashAlgorithm,
    v2: bool,
) -> String {
    let digest = chain_digest_with_alg(event, alg, v2);
    format!("{}{}", alg.tag_prefix(), hex_lower(&digest))
}

/// `#10521` Phase 3 — parse an algorithm-tagged audit chain link digest
/// (`sha256:<hex>`, `sha384:<hex>`, `sha512:<hex>`) OR a legacy untagged
/// 64-hex SHA-256 chain link digest.
///
/// # Errors
/// Returns [`crate::identity::hash_alg::HashTagError`] fail-closed on unknown
/// algorithm prefixes, non-hex characters, or wrong digest lengths.
pub fn parse_chain_hash_tagged(
    raw: &str,
) -> Result<
    (crate::identity::hash_alg::HashAlgorithm, Vec<u8>),
    crate::identity::hash_alg::HashTagError,
> {
    crate::identity::hash_alg::parse_tagged_hex(raw)
}

/// Lowercase-hex encode a byte slice. Centralised so the #1850 watermark
/// hash and any future hex producer share one stable rendering.
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // `write!` to a String is infallible.
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(super) fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<SignedEvent> {
    Ok(SignedEvent {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        event_type: row.get(2)?,
        payload_hash: row.get(3)?,
        signature: row.get(4)?,
        attest_level: row.get(5)?,
        timestamp: row.get(6)?,
        prev_hash: row.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
        sequence: row.get(8)?,
        cause_hash: row.get::<_, Option<Vec<u8>>>(9)?,
        key_id: row.get::<_, Option<String>>(10)?,
        suite_id: 0,
    })
}
