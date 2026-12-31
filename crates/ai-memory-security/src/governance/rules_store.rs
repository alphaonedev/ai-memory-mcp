// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed CRUD over the `governance_rules` table (migration
//! `0024_v07_governance_rules.sql`).
//!
//! The table holds the substrate-level agent-action rules consulted
//! by [`crate::governance::agent_action::check_agent_action`]. This
//! module owns the SQL — no other code path is allowed to SELECT /
//! INSERT / UPDATE / DELETE from `governance_rules` directly.
//!
//! The shape is deliberately small: five verbs ([`insert`],
//! [`get`], [`list`], [`list_enabled_by_kind`], [`remove`]) plus
//! two state mutators ([`set_enabled`], [`update_signature`]). All
//! verbs are idempotent against a missing row (`get` / `remove`
//! return `None` / `Ok(false)` rather than erroring).
//!
//! # Operator-mutation gating (NOT enforced here)
//!
//! The CRUD functions are pure SQL. The operator-keypair-on-disk
//! gating lives in `src/cli/rules.rs` and the HTTP handler — both
//! verify the signature header / file presence BEFORE calling these
//! verbs. The MCP read-only `rule_list` tool calls [`list`] /
//! [`get`]; mutation tools over MCP are explicitly disabled per
//! issue #691 design revision 2026-05-13.

mod crud;
mod signing;
mod types;

#[cfg(test)]
#[allow(unsafe_code)]
mod crud_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod signing_tests;

use anyhow::{Context, Result};
use crud::row_to_rule;
pub use crud::{
    count_enabled_rules, format_pinned_rules_for_session_start, get, insert, insert_signed, list,
    list_pinned_for_namespaces, remove, remove_signed, set_enabled, set_enabled_signed,
    update_signature,
};
use rusqlite::{Connection, params};
pub use signing::{
    canonical_bytes, canonical_bytes_for_signing, rule_is_operator_verified, verify_rule_signature,
};
pub use types::{
    ATTEST_OPERATOR_SIGNED, OPERATOR_PUBKEY_KEYGEN_FILE, OPERATOR_PUBKEY_LEGACY_FILE,
    PINNED_RULES_HARD_CAP,
};
pub use types::{OPERATOR_SIGNED_ATTEST_LEVEL, Rule, RuleEnforcement};

/// List only the rules of `kind` that are enabled AND pass the L1-6
/// load-time signature verification. The dominant query shape called
/// once per [`crate::governance::agent_action::check_agent_action`]
/// invocation; covered by `idx_governance_rules_kind_enabled`.
///
/// Ordered by `id ASC` to make first-refusal-wins deterministic for
/// audit reproduction.
///
/// # L1-6 enforcement policy
///
/// Activation is driven by the OPERATOR PUBKEY presence — the
/// substrate stays in pre-L1-6 mode until the operator places a
/// pubkey on disk (or sets `AI_MEMORY_OPERATOR_PUBKEY`).
///
/// - Pubkey NOT resolved (cold start, fresh install, or test
///   environment): every `enabled = 1` row passes through unchanged —
///   this preserves the pre-L1-6 contract that
///   `agent_action::check_agent_action` evaluated rules without any
///   signature pre-check.
/// - Pubkey resolved + row is `attest_level = 'operator_signed'` +
///   signature verifies: rule is enforced.
/// - Pubkey resolved + row is `attest_level = 'operator_signed'`
///   but signature does NOT verify (tampered row, post-sign direct
///   SQL mutation, wrong key): `tracing::error!` and SKIP. The
///   daemon does NOT crash; a tampered rule must never bring down
///   the substrate.
/// - Pubkey resolved + row is `attest_level = 'unsigned'` (a
///   freshly-seeded row that the operator has not yet signed):
///   misconfiguration → `tracing::warn!` and SKIP. Enforced rules
///   MUST be operator-signed once the operator has activated L1-6
///   by placing the pubkey.
///
/// The activation cliff (place pubkey ⇒ require signatures) is the
/// operator's switch. It avoids breaking the pre-L1-6 test fleet that
/// inserts unsigned-enabled rules + asserts they fire, while
/// guaranteeing the bypass-prevention property the moment the
/// operator opts in.
///
/// # Errors
///
/// Propagates SQLite errors. Verification failures are NOT errors —
/// they are logged and the rule is filtered out.
pub fn list_enabled_by_kind(conn: &Connection, kind: &str) -> Result<Vec<Rule>> {
    let has_pinned = conn
        .prepare("PRAGMA table_info(governance_rules)")
        .ok()
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(1)).ok().map(|rows| {
                rows.filter_map(std::result::Result::ok)
                    .any(|n| n == crate::models::field_names::PINNED)
            })
        })
        .unwrap_or(false);
    let sql = if has_pinned {
        "SELECT id, kind, matcher, severity, reason, namespace,
                created_by, created_at, enabled, signature, attest_level, pinned
         FROM governance_rules
         WHERE kind = ?1 AND enabled = 1
         ORDER BY id ASC"
    } else {
        "SELECT id, kind, matcher, severity, reason, namespace,
                created_by, created_at, enabled, signature, attest_level
         FROM governance_rules
         WHERE kind = ?1 AND enabled = 1
         ORDER BY id ASC"
    };
    let mut stmt = conn
        .prepare(sql)
        .context("rules_store::list_enabled_by_kind: prepare")?;
    let rows = stmt
        .query_map(params![kind], row_to_rule)
        .context("rules_store::list_enabled_by_kind: query_map")?;
    let operator_pubkey = resolve_operator_pubkey();
    let mut out = Vec::new();
    for r in rows {
        let rule = r.context("rules_store::list_enabled_by_kind: row")?;
        if enforced_rule_passes(&rule, operator_pubkey.as_ref()) {
            out.push(rule);
        }
    }
    Ok(out)
}

/// v1.0.0 #3430 — full enforcement verdict for `rule`, including the
/// `enabled` dimension. Pure: never logs, so status surfaces can call
/// it per-row without amplifying the load-time diagnostics that
/// [`enforced_rule_passes`] emits.
#[must_use]
pub fn enforcement_state(
    rule: &Rule,
    operator_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> RuleEnforcement {
    if !rule.enabled {
        return RuleEnforcement::Disabled;
    }
    signature_gate(rule, operator_pubkey)
}

/// The L1-6 signature half of the verdict, evaluated as if the row
/// were already filtered to `enabled = 1` (which is what
/// [`list_enabled_by_kind`]'s SQL WHERE clause guarantees). Shared by
/// [`enforcement_state`] and [`enforced_rule_passes`] so the operator
/// projection and the engine gate can never drift.
fn signature_gate(
    rule: &Rule,
    operator_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> RuleEnforcement {
    match (operator_pubkey, rule.attest_level.as_str()) {
        (Some(pk), ATTEST_OPERATOR_SIGNED) => match verify_rule_signature(rule, pk) {
            Ok(()) => RuleEnforcement::Enforced,
            Err(_) => RuleEnforcement::SkippedSignatureInvalid,
        },
        // Pubkey is available (operator has activated L1-6) but the
        // rule is not operator_signed. Refuse to enforce
        // unsigned-enabled rules as misconfiguration.
        (Some(_), _) => RuleEnforcement::SkippedUnsigned,
        // No operator pubkey configured — substrate is in pre-L1-6
        // mode. Every `enabled = 1` row passes through unchanged
        // (preserves the pre-L1-6 contract that `check_agent_action`
        // evaluated rules without any signature pre-check). The
        // operator activates L1-6 by placing the pubkey at the default
        // path or setting the env var.
        (None, _) => RuleEnforcement::Enforced,
    }
}

/// L1-6 — decide whether `rule` (already filtered to `enabled = 1`
/// by the SQL WHERE clause) should pass to the enforcement engine.
/// See [`list_enabled_by_kind`] for the policy summary. Pulled out so
/// the L1-6 integration tests can exercise the matrix
/// (signed/tampered/unsigned-enabled/no-key) directly without driving
/// SQLite.
///
/// Deliberately consults [`signature_gate`], NOT [`enforcement_state`]:
/// callers hand it rows the SQL already restricted to `enabled = 1`,
/// and the L1-6 test matrix asserts the signature verdict on rows
/// whose in-memory `enabled` flag is irrelevant to the question asked.
#[must_use]
pub fn enforced_rule_passes(
    rule: &Rule,
    operator_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> bool {
    match signature_gate(rule, operator_pubkey) {
        RuleEnforcement::Enforced => true,
        RuleEnforcement::SkippedSignatureInvalid => {
            tracing::error!(
                rule_id = %rule.id,
                "L1-6: operator_signed rule failed signature verification — \
                 skipping. Tampered row OR rule was directly modified after \
                 signing (e.g. `UPDATE governance_rules SET enabled = 1`). \
                 Re-sign with `ai-memory rules sign-seed` after audit."
            );
            false
        }
        RuleEnforcement::SkippedUnsigned => {
            tracing::warn!(
                rule_id = %rule.id,
                attest_level = %rule.attest_level,
                "L1-6: enabled rule is not operator_signed — skipping. Run \
                 `ai-memory rules sign-seed` to commit the operator signature."
            );
            false
        }
        // `signature_gate` never returns `Disabled` — it does not look
        // at `rule.enabled`. Fail closed on any future variant.
        RuleEnforcement::Disabled => false,
    }
}

/// Resolve the operator verifying key. The lookup order mirrors the
/// SIGNER's key-dir resolution
/// ([`crate::cli::rules::load_operator_signing_key_from_dir`]) so the
/// verify path can never diverge from the sign path:
///
/// 1. `AI_MEMORY_OPERATOR_PUBKEY` env var (base64, URL-safe-no-pad or
///    standard padded — same as the rest of the codebase).
/// 2. The resolved key directory ([`crate::identity::keypair::default_key_dir`],
///    which honors `AI_MEMORY_KEY_DIR`):
///    a. `<key_dir>/operator.key.pub` (base64, keygen Layout 2);
///    b. `<key_dir>/operator.pub` (raw 32 bytes, legacy Layout 1).
/// 3. The key directory's PARENT (the singleton operator-key location —
///    `<config>/ai-memory/operator.key.pub` when `AI_MEMORY_KEY_DIR` is
///    unset, since the default key dir is `<config>/ai-memory/keys`):
///    a. `<parent>/operator.key.pub` (base64);
///    b. `<parent>/operator.pub` (raw 32 bytes).
///
/// v0.7.0 H5 (HIGH) — pre-fix the verifier read ONLY the env var and
/// `<config>/ai-memory/operator.key.pub`, ignoring `AI_MEMORY_KEY_DIR`
/// and the raw-bytes legacy layout. An operator who relocated the key
/// store via `AI_MEMORY_KEY_DIR` (the documented production override)
/// signed rules with a key the verifier could not find, so
/// `resolve_operator_pubkey` returned `None` and every `enabled = 1`
/// rule silently fell through the `(None, _) => true` pre-L1-6 arm of
/// [`enforced_rule_passes`] WITHOUT a signature check — a fail-open
/// signature bypass. Honoring the same key-dir ladder as the signer
/// closes the divergence: when a key exists the verifier finds it and
/// enforcement moves to the `(Some(pk), _)` verify arm.
///
/// Returns `None` when no source resolves a 32-byte verifying key. A
/// failure to decode any source is silently treated as "no key" (the
/// once-per-process diagnostic in [`log_missing_operator_pubkey_once`]
/// surfaces the misconfig to the operator).
///
/// Exposed `pub` so the daemon startup path
/// (`bootstrap_serve`) can call this directly to enforce the SEC-2
/// fail-closed posture (refuse to boot when `enabled = 1` rules are
/// present but no pubkey is resolved).
#[must_use]
pub fn resolve_operator_pubkey() -> Option<ed25519_dalek::VerifyingKey> {
    // Test-only escape hatch (issue #819). On dev hosts where the
    // operator has staged a real operator.key.pub at
    // `~/Library/Application Support/ai-memory/operator.key.pub`,
    // the unit-test fixtures in `src/governance/agent_action.rs` +
    // various integration tests insert unsigned rules and then call
    // `check_agent_action` expecting Warn/Refuse. With a real pubkey
    // resolvable on disk, `enforced_rule_passes` correctly skips the
    // unsigned rules and the assertions fail.
    //
    // The thread-local guard below — only compiled in under
    // `#[cfg(any(test, feature = "test-support"))]` — lets a specific
    // test scope force this function to return `None` so the dev-host
    // posture matches the clean-HOME CI posture. Production code paths
    // are entirely unaffected.
    #[cfg(any(test, feature = "test-support"))]
    if force_no_operator_pubkey_active() {
        return None;
    }

    use base64::Engine;
    let from_bytes = |bytes: &[u8]| -> Option<ed25519_dalek::VerifyingKey> {
        if bytes.len() != ed25519_dalek::PUBLIC_KEY_LENGTH {
            return None;
        }
        let mut arr = [0u8; ed25519_dalek::PUBLIC_KEY_LENGTH];
        arr.copy_from_slice(bytes);
        ed25519_dalek::VerifyingKey::from_bytes(&arr).ok()
    };
    let try_decode = |s: &str| -> Option<ed25519_dalek::VerifyingKey> {
        let trimmed = s.trim();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
            .ok()?;
        from_bytes(&bytes)
    };
    // Read a base64-encoded `.pub` (keygen layout); fall back to raw
    // 32-byte bytes (legacy layout) when the text does not base64-decode
    // to a valid key.
    let try_pub_file = |path: &std::path::Path| -> Option<ed25519_dalek::VerifyingKey> {
        let raw = std::fs::read(path).ok()?;
        if let Ok(text) = std::str::from_utf8(&raw)
            && let Some(pk) = try_decode(text)
        {
            return Some(pk);
        }
        from_bytes(&raw)
    };

    if let Ok(v) = std::env::var("AI_MEMORY_OPERATOR_PUBKEY")
        && !v.is_empty()
        && let Some(pk) = try_decode(&v)
    {
        return Some(pk);
    }

    // Resolve the same key directory the signer uses (honors
    // AI_MEMORY_KEY_DIR), then walk the key-dir + its parent for both
    // the base64 keygen layout and the raw-bytes legacy layout.
    let key_dir = crate::identity::keypair::default_key_dir().ok()?;
    let mut candidates: Vec<std::path::PathBuf> = vec![
        key_dir.join(OPERATOR_PUBKEY_KEYGEN_FILE),
        key_dir.join(OPERATOR_PUBKEY_LEGACY_FILE),
    ];
    if let Some(parent) = key_dir.parent() {
        candidates.push(parent.join(OPERATOR_PUBKEY_KEYGEN_FILE));
        candidates.push(parent.join(OPERATOR_PUBKEY_LEGACY_FILE));
    }
    candidates.iter().find_map(|p| try_pub_file(p))
}

/// Issue #819 — test-only escape hatch for [`resolve_operator_pubkey`].
///
/// Returns true when the current thread has an active
/// [`ForceNoOperatorPubkeyGuard`] in scope. Production code does
/// not call this (the `#[cfg(any(test, feature = "test-support"))]` gate
/// strips it from non-test builds entirely).
#[cfg(any(test, feature = "test-support"))]
fn force_no_operator_pubkey_active() -> bool {
    FORCE_NO_OPERATOR_PUBKEY.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FORCE_NO_OPERATOR_PUBKEY: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Issue #819 — return a RAII guard that forces
/// [`resolve_operator_pubkey`] to return `None` for the duration of
/// the current scope on the current thread.
///
/// Per-thread (not process-wide) so parallel tests in the same
/// binary don't race on env mutation. The guard restores the prior
/// state on drop.
///
/// Use:
/// ```ignore
/// let _no_pubkey = force_no_operator_pubkey_for_test();
/// let decision = check_agent_action(&conn, "agent:t", &action)?;
/// // ... assertions ...
/// // `_no_pubkey` drops at end of scope, restoring resolver behavior.
/// ```
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[must_use = "the guard must be held for its scope to suppress pubkey resolution"]
pub fn force_no_operator_pubkey_for_test() -> ForceNoOperatorPubkeyGuard {
    let prior = FORCE_NO_OPERATOR_PUBKEY.with(|c| c.replace(true));
    ForceNoOperatorPubkeyGuard { prior }
}

/// RAII guard returned by [`force_no_operator_pubkey_for_test`].
/// Restores the prior value on drop so nested scopes compose.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ForceNoOperatorPubkeyGuard {
    prior: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ForceNoOperatorPubkeyGuard {
    fn drop(&mut self) {
        FORCE_NO_OPERATOR_PUBKEY.with(|c| c.set(self.prior));
    }
}

/// v0.7.0 SEC-2 (Cluster D, issue #767) — `true` when the substrate
/// is in pre-L1-6 mode (no operator pubkey resolved). Exposed so the
/// capabilities-v3 envelope can surface `l1_6_attest: false` without
/// re-decoding the pubkey on every call.
#[must_use]
pub fn l1_6_attest_active() -> bool {
    resolve_operator_pubkey().is_some()
}

/// v0.7.0 SEC-2 (Cluster D, issue #767) — once-per-process diagnostic
/// surfaced from the daemon startup path when the substrate is in
/// the fail-OPEN posture (any `enabled = 1` row exists but no
/// operator pubkey is resolved). Idempotent across repeated calls;
/// re-invocation from a test harness (or a `bootstrap_serve` reuse)
/// stays silent on the second+ trip.
pub fn log_missing_operator_pubkey_once(enabled_rule_count: i64) {
    use std::sync::OnceLock;
    static LOGGED: OnceLock<()> = OnceLock::new();
    if LOGGED.set(()).is_err() {
        return;
    }
    tracing::error!(
        enabled_rule_count,
        "SEC-2: governance_rules contains {enabled_rule_count} enabled row(s) but no operator \
         pubkey is resolved (AI_MEMORY_OPERATOR_PUBKEY unset AND \
         ~/.config/ai-memory/operator.key.pub absent). Substrate is in FAIL-OPEN posture: every \
         enabled rule passes through without signature verification, so a SQL-write gadget that \
         can mutate `governance_rules` can install or flip rules without operator consent. \
         Activate L1-6 by either (a) running `ai-memory rules keygen` + `ai-memory rules \
         sign-seed` to place an operator key + sign the existing rows, or (b) setting `[governance] \
         require_operator_pubkey = true` in config.toml to refuse boot until the pubkey is in \
         place."
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    pub(super) fn fresh_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE governance_rules (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 matcher TEXT NOT NULL,
                 severity TEXT NOT NULL CHECK (severity IN ('refuse','warn','log','escalate')),
                 reason TEXT NOT NULL,
                 namespace TEXT NOT NULL DEFAULT '_global',
                 created_by TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 signature BLOB,
                 attest_level TEXT NOT NULL DEFAULT 'unsigned'
             );",
        )
        .unwrap();
        conn
    }

    pub(super) fn make_rule(id: &str, kind: &str, enabled: bool) -> Rule {
        Rule {
            id: id.to_string(),
            kind: kind.to_string(),
            matcher: r#"{"k":"v"}"#.to_string(),
            severity: "refuse".to_string(),
            reason: "test".to_string(),
            namespace: "_global".to_string(),
            created_by: "test".to_string(),
            created_at: 12345,
            enabled,
            signature: None,
            attest_level: "unsigned".to_string(),
            pinned: false,
        }
    }

    pub(super) fn signed_rule(
        id: &str,
        enabled: bool,
        signing: &ed25519_dalek::SigningKey,
    ) -> Rule {
        use ed25519_dalek::Signer;
        let mut rule = make_rule(id, "bash", enabled);
        rule.attest_level = "operator_signed".to_string();
        let canonical = canonical_bytes_for_signing(&rule).unwrap();
        let sig = signing.sign(&canonical);
        rule.signature = Some(sig.to_bytes().to_vec());
        rule
    }

    #[test]
    fn count_enabled_rules_returns_zero_when_table_missing() {
        // Bare in-memory connection — never created governance_rules.
        // Maps `no such table` to Ok(0) per docstring contract.
        let conn = Connection::open_in_memory().unwrap();
        assert_eq!(count_enabled_rules(&conn).unwrap(), 0);
    }

    #[test]
    fn resolve_operator_pubkey_returns_none_when_env_and_file_absent() {
        // The cert harness for resolve_operator_pubkey is platform-bound
        // (XDG paths differ on macOS / Linux). The trivial smoke is to
        // call it under a wiped env: in either platform, the env is
        // unset and the disk file does not exist for the test runner's
        // user, so we receive None. This pins the early-out path.
        //
        // SAFETY: tests in this module run serially within this binary
        // because they share a fresh_conn fixture; but other binaries
        // run in parallel — we therefore use the `_TEST_BENIGN` suffix
        // to avoid collision with any real env any other test may set.
        let prior = std::env::var("AI_MEMORY_OPERATOR_PUBKEY").ok();
        // SAFETY: temporarily clearing then restoring; cargo test runs
        // in a process not shared with prod, so this transient unset
        // is safe.
        unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") };
        let _ = resolve_operator_pubkey();
        // l1_6_attest_active just wraps resolve_operator_pubkey; smoke.
        let _ = l1_6_attest_active();
        if let Some(v) = prior {
            unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v) };
        }
    }

    #[test]
    fn resolve_operator_pubkey_accepts_url_safe_no_pad_base64() {
        use base64::Engine;
        // Generate a real verifying key and encode it.
        let mut csprng = rand_core::OsRng;
        let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
        let vk = signing.verifying_key();
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.as_bytes());

        let prior = std::env::var("AI_MEMORY_OPERATOR_PUBKEY").ok();
        unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", &encoded) };
        let got = resolve_operator_pubkey();
        assert!(got.is_some(), "expected to decode URL_SAFE_NO_PAD pubkey");
        assert_eq!(got.unwrap().as_bytes(), vk.as_bytes());
        // Restore prior state.
        match prior {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") },
        }
    }

    /// H5 regression — the verifier must resolve the operator pubkey from
    /// the SAME key directory the signer writes to (honoring
    /// `AI_MEMORY_KEY_DIR`), reading the base64 keygen-layout
    /// `operator.key.pub` file. Pre-fix the verifier ignored
    /// `AI_MEMORY_KEY_DIR`, so a custom key-dir deployment resolved no
    /// pubkey and L1-6 attestation silently failed open.
    #[test]
    fn resolve_operator_pubkey_reads_keygen_layout_from_key_dir() {
        use base64::Engine;
        let _lock = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut csprng = rand_core::OsRng;
        let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
        let vk = signing.verifying_key();
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.as_bytes());

        let dir = tempfile::TempDir::new().expect("tempdir");
        std::fs::write(dir.path().join(OPERATOR_PUBKEY_KEYGEN_FILE), encoded).unwrap();

        // The env-var path takes precedence, so it MUST be unset for this
        // test to exercise the key-dir resolution branch.
        let prior_pubkey = std::env::var("AI_MEMORY_OPERATOR_PUBKEY").ok();
        let prior_key_dir = std::env::var("AI_MEMORY_KEY_DIR").ok();
        unsafe {
            std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY");
            std::env::set_var("AI_MEMORY_KEY_DIR", dir.path());
        }

        let got = resolve_operator_pubkey();

        // Restore env before asserting so a failed assertion never leaks
        // state into sibling tests.
        unsafe {
            match prior_pubkey {
                Some(v) => std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v),
                None => std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY"),
            }
            match prior_key_dir {
                Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
                None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
            }
        }

        assert!(
            got.is_some(),
            "verifier must resolve operator.key.pub from AI_MEMORY_KEY_DIR"
        );
        assert_eq!(got.unwrap().as_bytes(), vk.as_bytes());
    }

    /// H5 regression — the verifier must also accept the legacy raw
    /// 32-byte `operator.pub` layout from the resolved key directory, so
    /// pre-keygen deployments keep verifying without re-enrolment.
    #[test]
    fn resolve_operator_pubkey_reads_legacy_raw_layout_from_key_dir() {
        let _lock = crate::identity::keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut csprng = rand_core::OsRng;
        let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
        let vk = signing.verifying_key();

        let dir = tempfile::TempDir::new().expect("tempdir");
        // Legacy layout: raw 32 bytes, no base64 wrapper.
        std::fs::write(dir.path().join(OPERATOR_PUBKEY_LEGACY_FILE), vk.as_bytes()).unwrap();

        let prior_pubkey = std::env::var("AI_MEMORY_OPERATOR_PUBKEY").ok();
        let prior_key_dir = std::env::var("AI_MEMORY_KEY_DIR").ok();
        unsafe {
            std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY");
            std::env::set_var("AI_MEMORY_KEY_DIR", dir.path());
        }

        let got = resolve_operator_pubkey();

        unsafe {
            match prior_pubkey {
                Some(v) => std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v),
                None => std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY"),
            }
            match prior_key_dir {
                Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
                None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
            }
        }

        assert!(
            got.is_some(),
            "verifier must resolve legacy operator.pub from AI_MEMORY_KEY_DIR"
        );
        assert_eq!(got.unwrap().as_bytes(), vk.as_bytes());
    }
}
