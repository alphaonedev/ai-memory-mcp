// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #1961 (R23/R7) — the `asi-hard` hardened, no-disable security
//! posture.
//!
//! A **security posture** is a single named knob an operator selects for a
//! hardened deployment (`AI_MEMORY_SECURITY_PROFILE=asi-hard`) that PINS the
//! individual fail-closed security knobs ON and REFUSES any attempt to
//! loosen them. It is the opposite of the per-knob escape hatches scattered
//! across the env table: instead of the operator having to know and set
//! every hardening flag correctly, one posture pins the whole set.
//!
//! ## Resolution
//!
//! `AI_MEMORY_SECURITY_PROFILE` env > compiled default [`SecurityPosture::Standard`].
//! `standard` / unset keeps every knob at its own default (byte-identical
//! legacy). `asi-hard` engages the pin-and-refuse enforcement in
//! [`enforce_at_boot`].
//!
//! ## Enforcement contract (the "no-disable" guarantee)
//!
//! For each pinned knob, at daemon boot under `asi-hard`:
//!
//! - **unset** → the daemon PINS it to the hard value (overrides the
//!   per-knob default so every downstream read site honours the hard
//!   posture without any change at the read site);
//! - **already at-or-above the hard floor** → accepted unchanged;
//! - **set to a value BELOW the hard floor** (an attempt to loosen) →
//!   the daemon REFUSES to boot (fail-closed) with a clear error naming
//!   the offending knob.
//!
//! This is the "REFUSES to disable them" contract from the issue: under
//! `asi-hard` you cannot run with a weakened security knob — either it is
//! at the hard floor or the daemon will not start.
//!
//! ## Configured federation peers (#3582)
//!
//! In addition to the fixed knob pins, the read-only evaluator in
//! [`crate::federation::peer_posture`] requires valid
//! `AI_MEMORY_FED_PEER_ATTESTATION` under `asi-hard` whenever outbound
//! peers or explicit inbound bindings are configured. Valid `{}` denies all peers
//! and permits boot; malformed configuration refuses `asi-hard` boot. Standard
//! warns. Shared identity key enrollment and its read errors only warn in both
//! postures; unreadable explicit bindings still refuse `asi-hard` boot.
//! Namespace scope is default-required even without an allowlist; only
//! Standard permits the existing explicit require-scope opt-out (`0`).
//! Ordinary doctor remains runnable and marks remote argv unobservable;
//! capabilities v2/v3 reports the daemon's completed boot snapshot.
//! This conditional check adds no fixed knob pin or environment mutation.
//!
//! ## Pinned knobs (the documented hardened set)
//!
//! | Env knob | Hard floor | What it forces |
//! |---|---|---|
//! | `AI_MEMORY_SECRET_SCREEN_MODE` | `refuse` | pre-write credential screen refuses secrets (not `off`/`redact`) |
//! | `AI_MEMORY_ALLOW_SCHEMA_AHEAD` | (unset) | the #2445 schema-downgrade hatch is refused — an older binary may not open/write a newer database |
//! | `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` | `1` | unsigned direct writes refused on EVERY surface |
//! | `AI_MEMORY_FED_REQUIRE_WRITE_SIG` | `1` | inbound relayed memories must carry a verified per-write signature |
//! | `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG` | `1` | inbound relayed signals must verify against the enrolled author key |
//! | `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG` | `1` | inbound relayed lifecycle transitions must verify against the enrolled author key |
//! | `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` | `1` | inbound relayed checkpoints must verify against the enrolled author key |
//! | `AI_MEMORY_FED_REQUIRE_SIG` | `1` | inbound federation requests must carry a verified per-message Ed25519 signature (#3033 outer-transport gate) |
//! | `AI_MEMORY_FED_REQUIRE_NONCE` | `1` | inbound federation requests must carry a fresh per-message nonce (#3033 outer-transport gate) |
//! | `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` | `1` | an inbound peer's `X-Peer-Id` must resolve to an enrolled Ed25519 key (#3033 outer-transport gate) |
//! | `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` | `1` | inbound `/sync/push` writes are confined to the peer's declared `allowed_namespaces` (#3033 outer-transport gate) |
//! | `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` | `1` | provenance-less inbound writes are quarantined, not accepted-visible |
//! | `AI_MEMORY_CID_ENFORCE` | `1` | content-id mismatch is WARN-enforced, not detect-only |
//! | `AI_MEMORY_REQUIRE_ROLLBACK_CHECK` | `1` | open-time rollback-evidence check fail-closed |
//! | `AI_MEMORY_REQUIRE_WITNESS` | `1` | audit-head witness required (fail-closed) |
//! | `AI_MEMORY_REQUIRE_CAUSE_BINDING` | `1` | audit rows must carry a bound cause |
//! | `AI_MEMORY_REQUIRE_ROLE_SEPARATION` | `1` | three-key governance role separation required |
//! | `AI_MEMORY_REQUIRE_IDENTITY_LINEAGE` | `1` | identity-lineage succession chain required |
//! | `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY` | `1` | outbound federation TLS must verify the PEER SERVER cert — `--insecure-skip-server-verify` is refused (#2448) |
//! | `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` | *(unset)* | the plaintext-peer hatch is NOT in force — an `http://` peer on a non-loopback host is refused (#2477) |
//! | `AI_MEMORY_DB_SYNCHRONOUS` | `FULL` | power-loss durability (fsync every commit) — #1961 part C |
//! | `AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES` | `1` | a migration REFUSES to stamp a schema version whose ladder-created core relations were lost, instead of warning (#3113) |
//! | `AI_MEMORY_PERMISSIONS_MODE` | `enforce` | the K3/K9 governance gate is ON — `off`/`advisory` refuse boot (#3168). Certified deployments already required this; plain `asi-hard` was the hole |
//! | `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` | *(unset)* | PERMISSIVE-shaped: the fail-OPEN hatch is NOT in force — a rule-consultation error stays fail-CLOSED (#3168) |
//! | `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT` | `1` | inbound federated push with a DETECTED-stale `policy_version` is refused (#3168; live name `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT` — the unprefixed `REQUIRE_POLICY_CURRENT` does not exist) |
//! | `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` | *(unset)* | PERMISSIVE-shaped: the unenrolled-peer hatch of the already-pinned `REQUIRE_PEER_ENROLLMENT` is NOT in force (#3201) |
//! | `AI_MEMORY_FED_CERT_PEER_BINDING` | `enforce` | mTLS cert↔`X-Peer-Id` cross-check mode is `enforce`; `off`/`warn` refuse boot. Inert without `AI_MEMORY_FED_CERT_PEER_BINDING_MAP`. The documented `standard` unset default stays `warn` (#3201 / #3289) |
//! | `AI_MEMORY_UNSTAMPED_MUTATION` | `refuse` | a caller-scoped mutation of an UNSTAMPED (legacy-unowned) row is refused on every funnel of both backends; `warn` refuses boot. The documented `standard` default stays `warn` (#3124) |
//! | `AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS` | *(unset)* | PERMISSIVE-shaped: the store-url file lax-perms hatch is refused — a group/world-readable `AI_MEMORY_STORE_URL_FILE` is never silently accepted (#1927/#3813) |
//! | `AI_MEMORY_AGENT_API_KEY_FILE_ALLOW_LAX_PERMS` | *(unset)* | PERMISSIVE-shaped: the per-agent api-key file lax-perms hatch is refused — a group/world-readable `AI_MEMORY_AGENT_API_KEY_FILE` is never silently accepted (#3781/#3813); the MCP forwarder's read of the same file (#9367) never honours the hatch |
//! | `AI_MEMORY_REQUIRE_FORENSIC_SINK` | `1` | a forensic log whose chain tail cannot be established refuses boot instead of running without the forensic sink (#4199) |
//! | `AI_MEMORY_MTLS_AGENT_BINDING` | `enforce` | mTLS client-certificate↔agent binding is `enforce`; `off`/`warn` refuse boot. Fails closed on mTLS listeners (`--mtls-allowlist`) without `AI_MEMORY_MTLS_AGENT_BINDING_MAP`; inert on non-mTLS listeners so standalone `asi-hard` daemons do not brick (#8357 / #10719) |
//! | `AI_MEMORY_FED_TRUST_BODY_AGENT_ID` | *(unset)* | PERMISSIVE-shaped: the legacy body-`agent_id` trust bypass on `/sync/push` is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_FED_SYNC_TRUST_PEER` | *(unset)* | PERMISSIVE-shaped: the legacy `/sync/since` scope allowlist bypass is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS` | *(unset)* | PERMISSIVE-shaped: the passphrase-file lax-perms hatch is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_CAPABILITY_FILE_ALLOW_LAX_PERMS` | *(unset)* | PERMISSIVE-shaped: the capability-file lax-perms hatch is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_ALLOW_LINEAGE_REGRESSION` | *(unset)* | PERMISSIVE-shaped: the `#3172` append-only lineage high-water regression bypass is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL` | *(unset)* | PERMISSIVE-shaped: the webhook/federation SSRF DNS fail-open hatch is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS` | *(unset)* | PERMISSIVE-shaped: the loopback webhook SSRF opt-in is refused under `asi-hard` (#10830 `STD5-P1-5`) |
//! | `AI_MEMORY_REQUIRE_API_KEY` | `1` | HTTP daemon refuses keyless bind on every address including loopback (#10830 `STD5-P2-12`) |
//! | `AI_MEMORY_INFERENCE_EGRESS` | `loopback-only` | outbound inference egress cannot be `allow`; must be `loopback-only`, `internal-only`, or `deny` (#10830 `STD5-P2-12`) |
//!
//! In addition, `asi-hard` forces the config-backed governance knob
//! `[governance].require_operator_pubkey` to `true` (see
//! [`is_asi_hard`], consulted at the governance boot check).
//!
//! The federation transition + checkpoint signature knobs
//! (`AI_MEMORY_FED_REQUIRE_TRANSITION_SIG`, `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`)
//! already default fail-closed (`1`); `asi-hard` still refuses a loosening
//! override on them so the posture is complete.
//!
//! The four OUTER federation-transport gates (`AI_MEMORY_FED_REQUIRE_SIG`,
//! `AI_MEMORY_FED_REQUIRE_NONCE`, `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT`,
//! `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE`) likewise default ON;
//! `asi-hard` pins them so the "no-disable" contract covers the outermost
//! network access-control gates, not only the inner per-object attestation
//! (#3033). Because these gates use the DEFAULT-ON grammar (enabled unless an
//! explicit falsy token), their `meets_floor` predicates delegate to the same
//! value-level readers the runtime resolves through
//! ([`crate::federation::receive_auth::flag_value_default_on`] /
//! [`crate::handlers::federation_signing_check::peer_enrollment_value_enabled`]),
//! never a re-derived truthy grammar that would false-refuse a boot the live
//! gate treats as compliant.
//!
//! ## Call site (#2386 — pre-runtime ONLY)
//!
//! The environment-MUTATING enforcement ([`enforce_at_boot`], via
//! [`enforce_at_boot_pre_runtime`]) runs in the synchronous,
//! still-single-threaded phase of the binary's `fn main()` — BEFORE the
//! tracing appender worker or any tokio runtime worker thread exists —
//! because `std::env::set_var` on a live multi-threaded process is a data
//! race (the closed-#1889 class). The async dispatch body
//! (`daemon_runtime::run`) consumes the READ-ONLY [`runtime_boot_report`]
//! to log the posture; it never mutates the environment.

mod floors;
mod posture;
#[cfg(test)]
#[allow(unsafe_code)]
mod tests_doc_ssot;
#[cfg(test)]
#[allow(unsafe_code)]
mod tests_enforcement;

use std::sync::OnceLock;

use anyhow::{Result, bail};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[must_use]
pub fn is_truthy_for_test(v: &str) -> bool {
    is_truthy(v)
}
use floors::{
    cert_peer_binding_meets_floor, exact_one_hatch_meets_floor,
    governance_fail_open_hatch_meets_floor, inference_egress_meets_floor,
    lax_perms_hatch_meets_floor, mtls_agent_binding_meets_floor, permissions_mode_meets_floor,
    plaintext_peers_hatch_meets_floor, schema_ahead_hatch_meets_floor, secret_screen_meets_floor,
    synchronous_meets_floor, truthy_hatch_meets_floor, unenrolled_peers_hatch_meets_floor,
    unstamped_mutation_meets_floor,
};
pub use floors::{is_falsy, is_truthy};
pub use posture::{
    ASI_HARD_REFUSAL_PREFIX, ENV_SECURITY_PROFILE, PinAction, PinReport, SecurityPosture,
    is_asi_hard,
};

/// One pinned knob: its env var, the hard-floor value the posture pins it
/// to, and a predicate that answers "does `current` already meet-or-exceed
/// the hard floor?" (so an operator who has ALREADY set the knob to the
/// hard value — or something stronger — is accepted unchanged).
pub(crate) struct KnobSpec {
    pub(crate) env: &'static str,
    pub(crate) hard_value: &'static str,
    /// True iff `current` (the operator-set value) satisfies the hard floor.
    pub(crate) meets_floor: fn(&str) -> bool,
}

/// The pinned-knob table. SSOT for the module docs table above and the
/// [`pinned_knobs`] accessor; the `asi_hard_pins_documented_set` test pins
/// the two in agreement.
pub(crate) const KNOBS: &[KnobSpec] = &[
    KnobSpec {
        env: "AI_MEMORY_SECRET_SCREEN_MODE",
        hard_value: "refuse",
        meets_floor: secret_screen_meets_floor,
    },
    KnobSpec {
        env: crate::models::vocab::ENV_ALLOW_SCHEMA_AHEAD,
        hard_value: "",
        meets_floor: schema_ahead_hatch_meets_floor,
    },
    KnobSpec {
        env: "AI_MEMORY_REQUIRE_AGENT_ATTESTATION",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_FED_REQUIRE_WRITE_SIG",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_FED_REQUIRE_SIGNAL_SIG",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_FED_REQUIRE_TRANSITION_SIG",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    // #3033 — the FOUR OUTER federation-TRANSPORT gates. The sig-lane rows
    // above pin the INNER per-object attestation (write/signal/transition/
    // checkpoint); these pin the gates the receive path applies to the
    // request ITSELF before any object is inspected: per-message Ed25519
    // signature + nonce freshness, enrolled-peer identity, and inbound-write
    // namespace confinement. All FOUR already default fail-closed (ON) at
    // v1.0.0, so pinning them is a NO-OP for a compliant deployment — it only
    // removes the ability to DISABLE them under `asi-hard`, closing the
    // #3033 defect where the "no-disable" contract silently excluded the
    // outermost network access-control gates.
    //
    // Each `meets_floor` delegates to the SAME value-level grammar helper the
    // live runtime reader uses (NOT `is_truthy`, which would false-RED a value
    // the live default-ON gate treats as enabled — the NB1 lesson): the three
    // `env_flag_default_on` gates share
    // `receive_auth::flag_value_default_on` (case-sensitive), and the
    // peer-enrollment gate shares
    // `federation_signing_check::peer_enrollment_value_enabled`
    // (case-insensitive) — the identical predicate
    // `require_sig`/`require_nonce`/`require_push_namespace_scope_enabled`/
    // `require_peer_enrollment_enabled` resolve through.
    KnobSpec {
        env: crate::models::security_floor_flags::REQUIRE_SIG_ENV,
        hard_value: "1",
        meets_floor: crate::models::security_floor_flags::flag_value_default_on,
    },
    KnobSpec {
        env: crate::models::security_floor_flags::REQUIRE_NONCE_ENV,
        hard_value: "1",
        meets_floor: crate::models::security_floor_flags::flag_value_default_on,
    },
    KnobSpec {
        env: crate::models::security_floor_flags::REQUIRE_PEER_ENROLLMENT_ENV,
        hard_value: "1",
        meets_floor: crate::models::security_floor_flags::peer_enrollment_value_enabled,
    },
    KnobSpec {
        env: crate::models::security_floor_flags::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
        hard_value: "1",
        meets_floor: crate::models::security_floor_flags::flag_value_default_on,
    },
    KnobSpec {
        env: "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_CID_ENFORCE",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_REQUIRE_ROLLBACK_CHECK",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_REQUIRE_WITNESS",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_REQUIRE_CAUSE_BINDING",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_REQUIRE_ROLE_SEPARATION",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: "AI_MEMORY_REQUIRE_IDENTITY_LINEAGE",
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: crate::tls::FED_REQUIRE_SERVER_VERIFY_ENV,
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV,
        hard_value: "",
        meets_floor: plaintext_peers_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::models::security_floor_flags::ENV_DB_SYNCHRONOUS,
        hard_value: "FULL",
        meets_floor: synchronous_meets_floor,
    },
    // #3113 — the migration ladder's core-relation gate. The sqlite ladder's
    // existence-probe arms SKIP a relation that is absent and the tail stamps
    // the tip regardless, so a POPULATED database that LOST a core relation
    // (corruption / partial file-level restore / operator DROP) "upgrades
    // successfully" with the integrity controls that stamp implies never
    // applied. Detection is unconditional in every posture; this pin makes a
    // CERTIFIED deployment REFUSE the stamp rather than warn — the #3033
    // "asi-hard no-disable" contract applied to schema integrity.
    //
    // Safe to pin ON: refusal treats `Some(0)` (empty corpus) as no-brick, so
    // a fresh or archive-less hardened deployment is never refused, and the
    // refusal itself mutates nothing — it rolls the ladder back and leaves
    // the database readable at its old version. An *unreadable* corpus
    // (`None` / failed COUNT) does refuse under this pin (#3246).
    KnobSpec {
        env: crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES,
        hard_value: "1",
        meets_floor: is_truthy,
    },
    // #3168 — three residual #3033 knobs that #3094 left un-pinned.
    // Certified deployments already refuse them via
    // `enterprise_federation_posture` (checks #7 / #8 / #18) when
    // `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` is set; plain
    // `asi-hard` is the hole: `PERMISSIONS_MODE=off` boots with
    // `db::enforce_governance` OFF, `GOVERNANCE_FAIL_OPEN_ON_ERROR` can
    // arm fail-OPEN, and `FED_REQUIRE_POLICY_CURRENT` can be disabled.
    // Each `meets_floor` delegates to the SAME grammar the live reader
    // uses (NB1 / #3033 lesson — never a naive `is_truthy`).
    KnobSpec {
        env: crate::config::AppConfig::ENV_PERMISSIONS_MODE,
        hard_value: "enforce",
        meets_floor: permissions_mode_meets_floor,
    },
    KnobSpec {
        env: crate::models::security_floor_flags::ENV_GOVERNANCE_FAIL_OPEN,
        hard_value: "",
        meets_floor: governance_fail_open_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::models::security_floor_flags::REQUIRE_POLICY_CURRENT_ENV,
        hard_value: "1",
        meets_floor: crate::models::security_floor_flags::flag_value_default_on,
    },
    // #3201 — two federation escape hatches that the already-pinned
    // outer-transport gates do not cover. `REQUIRE_PEER_ENROLLMENT` is
    // pinned ON, but `ALLOW_UNENROLLED_PEERS=1` still opens the
    // `(None,None)` arm (`require_peer_enrollment_enabled() &&
    // !allow_unenrolled_peers_enabled()`). `FED_CERT_PEER_BINDING` still
    // defaulted to Warn and fail-opened to Warn on a typo. Certified
    // deployments refuse the unenrolled hatch via
    // `enterprise_federation_posture` check #3 only when
    // `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` is set; plain
    // `asi-hard` is the hole. The documented `standard` unset default
    // for cert-peer-binding stays Warn — only this pin tightens it.
    KnobSpec {
        env: crate::models::security_floor_flags::ALLOW_UNENROLLED_PEERS_ENV,
        hard_value: "",
        meets_floor: unenrolled_peers_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::tls::FED_CERT_PEER_BINDING_ENV,
        hard_value: "enforce",
        meets_floor: cert_peer_binding_meets_floor,
    },
    // #3124 — the unstamped (legacy-unowned) row mutation posture. The
    // standard default is `warn` (every funnel keeps its pre-#3124 outcome,
    // admissions WARN); a hardened deployment refuses a caller-scoped
    // mutation of a row with no provable owner on every funnel of both
    // backends (T9 5-agent vote, step 4).
    KnobSpec {
        env: crate::identity::owner_stamp::ENV_UNSTAMPED_MUTATION,
        hard_value: crate::identity::owner_stamp::MODE_REFUSE,
        meets_floor: unstamped_mutation_meets_floor,
    },
    // #3813 — the two secret-FILE lax-perms escape hatches. PERMISSIVE-shaped:
    // the hatch must be ABSENT/non-truthy under `asi-hard`, so a
    // group/world-readable store-url file or per-agent api-key token file can
    // never be silently accepted (a truthy token refuses boot, fail-loud).
    KnobSpec {
        env: crate::store_url::STORE_URL_FILE_ALLOW_LAX_PERMS_ENV,
        hard_value: "",
        meets_floor: lax_perms_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::agent_key_file::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV,
        hard_value: "",
        meets_floor: lax_perms_hatch_meets_floor,
    },
    // #4199 (5-agent vote 4d3ea1c5) — a forensic log whose chain tail cannot
    // be established REFUSES boot instead of running without the forensic
    // sink. `standard` degrades (no sink, ERROR, metric, doctor Critical, a
    // signed outage row); `asi-hard` does not run without its forensic trail.
    KnobSpec {
        env: crate::governance::audit::REQUIRE_FORENSIC_SINK_ENV,
        hard_value: "1",
        meets_floor: is_truthy,
    },
    // #8357 / #10719 — mTLS client-certificate-to-agent binding posture.
    // Pins `AI_MEMORY_MTLS_AGENT_BINDING=enforce` so an mTLS listener under
    // `asi-hard` cannot disable or weaken certificate-to-agent binding;
    // non-mTLS listeners (no `--mtls-allowlist`) treat it as INERT at boot so
    // standalone `asi-hard` daemons are never bricked.
    KnobSpec {
        env: crate::mtls_agent_binding::MTLS_AGENT_BINDING_ENV,
        hard_value: "enforce",
        meets_floor: mtls_agent_binding_meets_floor,
    },
    // #10830 (`STD5-P1-5`) — pin all 7 remaining security escape hatches so
    // `asi-hard` cannot boot with any bypass or lax-perms hatch open.
    KnobSpec {
        env: "AI_MEMORY_FED_TRUST_BODY_AGENT_ID",
        hard_value: "",
        meets_floor: exact_one_hatch_meets_floor,
    },
    KnobSpec {
        env: "AI_MEMORY_FED_SYNC_TRUST_PEER",
        hard_value: "",
        meets_floor: exact_one_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::config::ENV_PASSPHRASE_FILE_ALLOW_LAX_PERMS,
        hard_value: "",
        meets_floor: lax_perms_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::governance::capability::CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV,
        hard_value: "",
        meets_floor: lax_perms_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::config::ENV_ALLOW_LINEAGE_REGRESSION,
        hard_value: "",
        meets_floor: truthy_hatch_meets_floor,
    },
    KnobSpec {
        env: crate::config::ENV_SSRF_GUARD_ALLOW_DNS_FAIL,
        hard_value: "",
        meets_floor: truthy_hatch_meets_floor,
    },
    KnobSpec {
        env: "AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS",
        hard_value: "",
        meets_floor: truthy_hatch_meets_floor,
    },
    // #10830 (`STD5-P2-12`) — bridge API-key strictness and non-allow
    // inference egress directly into `asi-hard`.
    KnobSpec {
        env: crate::config::ENV_REQUIRE_API_KEY,
        hard_value: "1",
        meets_floor: is_truthy,
    },
    KnobSpec {
        env: crate::egress::ENV_INFERENCE_EGRESS,
        hard_value: crate::egress::MODE_LOOPBACK_ONLY,
        meets_floor: inference_egress_meets_floor,
    },
];

/// The number of env knobs `asi-hard` pins — ONE named SSOT for a count that
/// the module doc table, `docs/deploy/asi-hard.env`, the enterprise-federation
/// certification doc, `scripts/check-bootstrap-cert-gate.sh` and
/// `src/enterprise_federation_posture.rs` all quote in prose.
///
/// Derived from [`KNOBS`], so adding a knob moves it automatically. The prose
/// sites cannot derive it, which is exactly how they drifted (the table sat two
/// rows behind for an entire release); `scripts/check-docs-vs-ssot.sh` resolves
/// this same count from source and fails the build when a prose site disagrees.
pub const PINNED_KNOB_COUNT: usize = KNOBS.len();

/// The pinned-knob set as `(env, hard_value)` pairs — for docs / tests /
/// operator tooling that wants to enumerate the hardened posture.
#[must_use]
pub fn pinned_knobs() -> Vec<(&'static str, &'static str)> {
    KNOBS.iter().map(|k| (k.env, k.hard_value)).collect()
}

/// v1.0.0 §5.3 (3x7 cutline ruling, `docs/audit/3x7-v1-cutline-ruling-2026-08-01.md`)
/// — READ-ONLY enumeration of pinned `asi-hard` knobs currently set BELOW
/// their hard floor. An unset knob is never reported here (it is
/// compliant-by-pin-on-boot under [`enforce_at_boot`]; a caller that
/// needs "is asi-hard actually engaged AND every knob compliant" should
/// pair this with [`is_asi_hard`]).
///
/// Deliberately does **not** mutate the environment — unlike
/// [`enforce_at_boot`], which may only run in the synchronous
/// pre-runtime phase of `fn main()` (#2386), this is safe to call from
/// any live process (e.g. `ai-memory doctor --posture
/// enterprise-federation`, which reuses this as ONE SSOT for the 41
/// `asi-hard` pinned knobs rather than re-deriving the KNOBS table).
///
/// Returns `(env, current_value, hard_value)` triples.
#[must_use]
pub fn asi_hard_below_floor() -> Vec<(&'static str, String, &'static str)> {
    if let Some(below) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        asi_hard_below_floor_with(|name| p.effective_env(name).map(str::to_owned))
    }) {
        return below;
    }
    asi_hard_below_floor_with(|name| std::env::var(name).ok())
}

/// Pure helper shared by [`asi_hard_below_floor`] and
/// [`crate::enterprise_federation_posture::evaluate_with_policy`].
#[must_use]
pub fn asi_hard_below_floor_with(
    get: impl Fn(&str) -> Option<String>,
) -> Vec<(&'static str, String, &'static str)> {
    KNOBS
        .iter()
        .filter_map(|k| match get(k.env) {
            Some(current) if !(k.meets_floor)(&current) => Some((k.env, current, k.hard_value)),
            _ => None,
        })
        .collect()
}

/// Enforce the resolved posture at daemon boot.
///
/// Under [`SecurityPosture::Standard`] this is a no-op returning an empty
/// report. Under [`SecurityPosture::AsiHard`] it applies the
/// pin-and-refuse contract described in the module docs and returns the
/// per-knob [`PinReport`]s (for the boot log). A loosening attempt (a knob
/// set BELOW its hard floor) is a hard error — the daemon must not boot.
///
/// # Errors
/// - The posture token is unrecognised (fail-loud).
/// - Under `asi-hard`, any pinned knob is set to a value below its hard
///   floor (the "no-disable" refusal).
pub fn enforce_at_boot() -> Result<(SecurityPosture, Vec<PinReport>)> {
    let posture = SecurityPosture::resolve()?;
    if posture == SecurityPosture::Standard {
        return Ok((posture, Vec::new()));
    }
    let mut reports = Vec::with_capacity(KNOBS.len());
    for knob in KNOBS {
        match std::env::var(knob.env) {
            Ok(current) => {
                if (knob.meets_floor)(&current) {
                    reports.push(PinReport {
                        env: knob.env,
                        effective: knob.hard_value,
                        action: PinAction::AlreadyCompliant,
                    });
                } else {
                    // The "no-disable" refusal — an operator selected the
                    // hardened posture AND tried to loosen a pinned knob.
                    // Fail CLOSED: refuse to boot rather than silently
                    // honour either the weak value or override it.
                    return Err(loosening_refusal(knob, &current));
                }
            }
            Err(_) => {
                // #10749 — pure validation + virtual overlay: never mutate the
                // process environment (`std::env::set_var`). Production boot
                // installs the pinned values via `EffectivePolicy::resolve`.
                reports.push(PinReport {
                    env: knob.env,
                    effective: knob.hard_value,
                    action: PinAction::PinnedFromUnset,
                });
            }
        }
    }
    Ok((posture, reports))
}

/// The "no-disable" refusal for a pinned knob set below its hard floor.
/// Single message-construction site shared by [`enforce_at_boot`] and the
/// read-only [`runtime_boot_report`] re-derivation so the operator-facing
/// refusal text cannot drift between the two paths (#2386).
pub(crate) fn loosening_refusal(knob: &KnobSpec, current: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{ASI_HARD_REFUSAL_PREFIX} refuses to disable {knob}: \
         it is set to {current:?} which is below the required hard \
         floor {hard:?}. Remove the {knob} override (asi-hard pins \
         it) or raise it to {hard:?}.",
        knob = knob.env,
        current = current,
        hard = knob.hard_value,
    )
}

/// The boot enforcement outcome stashed by [`enforce_at_boot_pre_runtime`]
/// so the async dispatch body can LOG it without re-running the
/// environment-mutating enforcement on the live runtime (#2386).
static BOOT_ENFORCEMENT: OnceLock<(SecurityPosture, Vec<PinReport>)> = OnceLock::new();

/// Pre-runtime entry point for posture enforcement (#2386 / #10749).
///
/// Validates the resolved posture and stashes the boot report for
/// [`runtime_boot_report`]. Pure with respect to the process environment (never
/// calls `std::env::set_var`).
///
/// **Fail-closed contract (#2386 / #10749):** under [`SecurityPosture::AsiHard`],
/// if any knob in [`KNOBS`] is unset in the process environment, this function
/// REFUSES unless an `AsiHard` [`crate::effective_policy::EffectivePolicy`] has
/// already been installed via `EffectivePolicy::resolve` +
/// `EffectivePolicy::install_global` (which holds the virtual pin overlay). A
/// direct caller that invokes `enforce_at_boot_pre_runtime()` without installing
/// `EffectivePolicy` can therefore never bypass the #2386 fail-closed guard.
///
/// # Errors
/// - Unrecognised or non-UTF-8 posture token.
/// - Under `asi-hard`, any pinned knob set below its hard floor.
/// - Under `asi-hard`, any pinned knob unset without an installed `AsiHard`
///   [`crate::effective_policy::EffectivePolicy`].
pub fn enforce_at_boot_pre_runtime() -> Result<()> {
    if let Some(report) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        (p.posture, p.pin_reports.clone())
    }) {
        let _ = BOOT_ENFORCEMENT.set(report);
        return Ok(());
    }
    let report = enforce_at_boot()?;
    if report.0 == SecurityPosture::AsiHard
        && let Some(unset_knob) = report
            .1
            .iter()
            .find(|r| r.action == PinAction::PinnedFromUnset)
    {
        bail!(
            "{ASI_HARD_REFUSAL_PREFIX} requires {knob} to be pinned via \
             EffectivePolicy::resolve + EffectivePolicy::install_global before \
             enforce_at_boot_pre_runtime() runs, or set {knob}={hard:?} explicitly \
             in the environment (#2386 / #10749).",
            knob = unset_knob.env,
            hard = unset_knob.effective,
        );
    }
    let _ = BOOT_ENFORCEMENT.set(report);
    Ok(())
}

/// READ-ONLY posture report for the async dispatch body (#2386 / #10749).
///
/// Returns the posture + pin reports from the installed
/// [`crate::effective_policy::EffectivePolicy`] when booted through `fn main()`.
/// When no `EffectivePolicy` is active, only accepts a stashed
/// `BOOT_ENFORCEMENT` report if it requires no virtual pins (i.e. `Standard`, or
/// every `asi-hard` knob was `AlreadyCompliant` in the process environment);
/// otherwise re-derives read-only and fails CLOSED on any unset `asi-hard` knob.
///
/// # Errors
/// - The posture token is unrecognised or non-UTF-8 (fail-loud).
/// - Under `asi-hard`, a pinned knob is set below its hard floor.
/// - Under `asi-hard`, a pinned knob is UNSET and no `EffectivePolicy` was
///   installed to pin it.
pub fn runtime_boot_report() -> Result<(SecurityPosture, Vec<PinReport>)> {
    if let Some(report) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        (p.posture, p.pin_reports.clone())
    }) {
        return Ok(report);
    }
    if let Some((posture, pins)) = BOOT_ENFORCEMENT.get() {
        let has_unbacked_pin = *posture == SecurityPosture::AsiHard
            && pins.iter().any(|r| r.action == PinAction::PinnedFromUnset);
        if !has_unbacked_pin {
            return Ok((*posture, pins.clone()));
        }
    }
    let posture = SecurityPosture::resolve()?;
    if posture == SecurityPosture::Standard {
        return Ok((posture, Vec::new()));
    }
    let mut reports = Vec::with_capacity(KNOBS.len());
    for knob in KNOBS {
        match std::env::var(knob.env) {
            Ok(current) if (knob.meets_floor)(&current) => reports.push(PinReport {
                env: knob.env,
                effective: knob.hard_value,
                action: PinAction::AlreadyCompliant,
            }),
            Ok(current) => return Err(loosening_refusal(knob, &current)),
            Err(_) => bail!(
                "{ASI_HARD_REFUSAL_PREFIX} requires {knob} to be pinned before \
                 the async runtime starts, but the pre-runtime enforcement never ran \
                 (direct `daemon_runtime::run` caller?). Boot through the ai-memory \
                 binary, or set {knob}={hard:?} explicitly before starting (#2386).",
                knob = knob.env,
                hard = knob.hard_value,
            ),
        }
    }
    Ok((posture, reports))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[must_use]
pub fn expected_loosening_refusal_for_test(env_key: &str, bad_val: &str) -> String {
    let knob = KNOBS
        .iter()
        .find(|k| k.env == env_key)
        .unwrap_or_else(|| panic!("knob {env_key} missing from KNOBS"));
    loosening_refusal(knob, bad_val).to_string()
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    /// Serialize env mutations against every other `AI_MEMORY_*`-mutating
    /// test in the crate, not just this module's own tests (#2159, residual
    /// of the #1998→#2115→#2127 env-isolation class). Delegates to the single
    /// crate-canonical [`crate::config::test_env_lock`].
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::config::test_env_lock()
    }

    /// Clear every knob env var + the profile selector so a test starts
    /// from a known-unset baseline.
    ///
    /// # Safety
    /// Caller must hold [`env_lock`].
    unsafe fn clear_all() {
        unsafe {
            std::env::remove_var(ENV_SECURITY_PROFILE);
            for (env, _) in pinned_knobs() {
                std::env::remove_var(env);
            }
        }
    }

    /// RAII guard: on drop, clears every knob + the profile selector (#2159).
    /// Must be declared BEFORE the `env_lock()` guard in [`EnvSession`] so it
    /// drops (and clears) BEFORE the lock releases.
    struct KnobsGuard;
    impl Drop for KnobsGuard {
        fn drop(&mut self) {
            // SAFETY: constructed only while the caller holds `env_lock()`.
            unsafe { clear_all() };
        }
    }

    /// Safe RAII test-environment handle keeping all raw `std::env::set_var` /
    /// `remove_var` and `unsafe` blocks inside this root file under the
    /// crate-canonical `test_env_lock()`.
    pub(super) struct EnvSession {
        /// Declared first so `clear_all()` runs before `_lock` releases.
        _cleanup: KnobsGuard,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    pub(super) fn assert_env_unset_noop(env: &str) {
        assert!(std::env::var(env).is_err(), "{env} must remain unset");
    }

    impl EnvSession {
        pub(super) fn acquire_clean() -> Self {
            let lock = env_lock();
            // SAFETY: `lock` holds `crate::config::test_env_lock()`.
            unsafe { clear_all() };
            Self {
                _cleanup: KnobsGuard,
                _lock: lock,
            }
        }

        pub(super) fn set_profile_asi_hard(&mut self) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(ENV_SECURITY_PROFILE, "asi-hard");
            }
        }

        pub(super) fn set_secret_screen_mode(&mut self, value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var("AI_MEMORY_SECRET_SCREEN_MODE", value);
            }
        }

        pub(super) fn set_db_synchronous(&mut self, value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var("AI_MEMORY_DB_SYNCHRONOUS", value);
            }
        }

        pub(super) fn set_require_witness(&mut self, value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var("AI_MEMORY_REQUIRE_WITNESS", value);
            }
        }

        pub(super) fn set_outer_transport_gate(&mut self, env: &str, disabling_value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(ENV_SECURITY_PROFILE, "asi-hard");
                std::env::set_var(env, disabling_value);
            }
        }

        pub(super) fn set_governance_knob(&mut self, env: &str, disabling_value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(ENV_SECURITY_PROFILE, "asi-hard");
                std::env::set_var(env, disabling_value);
            }
        }

        pub(super) fn set_permissions_mode(&mut self, value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(crate::config::AppConfig::ENV_PERMISSIONS_MODE, value);
            }
        }

        pub(super) fn set_governance_fail_open(&mut self, value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(
                    crate::models::security_floor_flags::ENV_GOVERNANCE_FAIL_OPEN,
                    value,
                );
            }
        }

        pub(super) fn set_require_policy_current(&mut self, value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(
                    crate::models::security_floor_flags::REQUIRE_POLICY_CURRENT_ENV,
                    value,
                );
            }
        }

        pub(super) fn set_federation_hatch(&mut self, env: &str, disabling_value: &str) {
            // SAFETY: `&mut self` proves `env_lock()` is held.
            unsafe {
                std::env::set_var(ENV_SECURITY_PROFILE, "asi-hard");
                std::env::set_var(env, disabling_value);
            }
        }
    }
}
