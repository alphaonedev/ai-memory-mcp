// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Environment-variable policy flags and rollout defaults for federation receive auth.
//!
//! Leaf module with zero imports from sibling federation modules.

/// Env knob gating the inbound action-transition signature requirement
/// (`require_sig` fed to [`authorize_remote_transition`]).
pub const REQUIRE_TRANSITION_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_TRANSITION_SIG";

/// Whether inbound action transitions must be cryptographically attested.
///
/// **Default fail-closed (`true`)** per the #1718 5-agent vote (`4d3ea1c5`) —
/// a transition is an authority-granting write, so an unsigned / non-enrolled
/// one is refused unless the operator opts out for a rollout window by setting
/// `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG` to a falsy value (`0`/`false`/`no`/
/// `off`). Mirrors the escape-hatch shape of `AI_MEMORY_FED_REQUIRE_SIG`
/// (envelope signatures) — a *forged* signature is still rejected
/// unconditionally regardless of this knob (see [`authorize_remote_transition`]).
#[must_use]
pub fn require_transition_sig_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_transition_sig)
    {
        return v;
    }
    env_flag_default_on(REQUIRE_TRANSITION_SIG_ENV)
}

/// FED-RQ-01 (#1936) — env knob gating the inbound checkpoint-RESOLUTION
/// signature requirement (`require_sig` fed to
/// [`authorize_remote_checkpoint_resolution`]).
pub const REQUIRE_CHECKPOINT_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG";

/// Whether inbound federated checkpoint resolutions must be cryptographically
/// attested to the resolver's enrolled key.
///
/// **Default fail-closed (`true`)** — a resolved commit-checkpoint is an
/// authority-granting write (the separation-of-duties freeze anchor the
/// epoch-apply verify-only consumer #1878 later trusts), so it shares the
/// authority-lane posture of [`require_transition_sig_enabled`] (#1718) rather
/// than the permissive DATA-lane default of [`require_write_sig_enabled`] (#1464)
/// / [`require_signal_sig_enabled`] (#1843). An unsigned / non-enrolled inbound
/// resolution is refused unless the operator opts out for a rollout window by
/// setting `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` to a falsy value
/// (`0`/`false`/`no`/`off`). A *forged* signature is still rejected
/// unconditionally regardless of this knob (see
/// [`authorize_remote_checkpoint_resolution`]). FED-RQ-01 format spine votes:
/// `4d3ea1c5` (authority-write fail-closed) + #1947 decision `00d599ec`
/// (head-entanglement rides checkpoint resolutions over this transport).
#[must_use]
pub fn require_checkpoint_sig_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_checkpoint_sig)
    {
        return v;
    }
    env_flag_default_on(REQUIRE_CHECKPOINT_SIG_ENV)
}

/// Shared grammar for federation security knobs that default **ON**
/// (fail-closed): the flag is disabled only by an explicit falsy token
/// (`0`/`false`/`no`/`off`, case- and whitespace-trimmed); every other value
/// — including the empty string or an unknown word — keeps it enabled.
///
/// Centralising this parsing (#1914) stops sibling knobs from diverging, e.g.
/// `require_sig()` historically disabled only on the literal `"0"`, so
/// `AI_MEMORY_FED_REQUIRE_SIG=false` silently stayed ON — an operator footgun.
#[must_use]
pub fn env_flag_default_on(name: &str) -> bool {
    if let Some(Some(v)) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        match p.lookup_retained_env(name) {
            crate::effective_policy::RetainedEnv::Present(val) => Some(flag_value_default_on(val)),
            crate::effective_policy::RetainedEnv::Unset => Some(true),
            crate::effective_policy::RetainedEnv::NotRetained => None,
        }
    }) {
        return v;
    }
    std::env::var(name)
        .ok()
        .is_none_or(|v| flag_value_default_on(&v))
}

/// Value-level half of the [`env_flag_default_on`] grammar: given an
/// already-resolved value, is a default-ON federation knob still ENABLED?
/// A trimmed value is DISABLED only by an explicit falsy token
/// (`0`/`false`/`no`/`off`, case- and whitespace-SENSITIVE per #1914); every
/// other value — empty string or unknown word — keeps it enabled.
///
/// Split out of [`env_flag_default_on`] (#3033) as the ONE grammar SSOT both
/// the live receive gate AND the `asi-hard` KNOBS `meets_floor` predicate
/// share: the boot-refusal floor for `AI_MEMORY_FED_REQUIRE_SIG` /
/// `_NONCE` / `_PUSH_NAMESPACE_SCOPE` must answer "does this value keep the
/// gate enabled?" using the EXACT same parse the runtime uses, never a
/// re-derived truthy grammar — the NB1 false-red class
/// (`src/enterprise_federation_posture.rs` check #4 docs) that treats e.g.
/// `FED_REQUIRE_SIG=FALSE` (case-mismatched, so the live gate stays ON) as a
/// loosening and bricks a compliant boot.
#[must_use]
pub fn flag_value_default_on(v: &str) -> bool {
    !matches!(v.trim(), "0" | "false" | "no" | "off")
}

/// **Secure default for the federation per-write CONTENT-signature lane**
/// (#1464, env-table row 94), flipped `false → true` at v1.0.0 (#1801→#1954,
/// 5-agent vote `w9mr01vi8`). v0.10.0 shipped the one-cycle deprecation WARN
/// ([`warn_fed_sig_default_flip_once`]); v1.0.0 lands the flip because
/// **federation inbound IS the network surface** per ruling `9e9c3cf2`
/// condition (7). Split out of the former single `FED_REQUIRE_SIG_DEFAULT`
/// (item 5) so the write and signal lanes flip — and revert — independently.
/// The opt-out `AI_MEMORY_FED_REQUIRE_WRITE_SIG=0` keeps working post-flip
/// because an explicit env value always wins over this default.
pub const FED_REQUIRE_WRITE_SIG_DEFAULT: bool = true;

/// **Secure default for the federation per-signal AUTHOR-signature lane**
/// (#1843, env-table row 96), flipped `false → true` at v1.0.0 (#1801→#1954,
/// item 5). The signal sibling of [`FED_REQUIRE_WRITE_SIG_DEFAULT`]; kept a
/// distinct const so the two lanes are independently revertable.
pub const FED_REQUIRE_SIGNAL_SIG_DEFAULT: bool = true;

/// Resolve a DATA-lane fed-sig requirement against its (flip-ready) default:
///
/// - an explicit FALSY token (`0`/`false`/`no`/`off`, trimmed) is the
///   escape-hatch opt-out (permissive) — this is the `=0` bridge named in the
///   flip WARN and the docs;
/// - an explicit TRUTHY token (`1`/`true`/`yes`/`on`) opts in (required);
/// - any OTHER set value, or UNSET, falls through to `default_on` — so a typo
///   never silently WEAKENS a fail-closed default below its floor.
///
/// Explicit env always wins over the default (precedence intact, item 6);
/// under the v1.0.0 flip `default_on = true`, so unset ⇒ required.
/// Pure value-level helper shared by [`resolve_fed_sig_flag`] and
/// [`crate::effective_policy::EffectivePolicy::resolve`].
#[must_use]
pub(crate) fn resolve_fed_sig_flag_value(raw: Option<&str>, default_on: bool) -> bool {
    match raw {
        Some(v) => match v.trim() {
            "0" | "false" | "no" | "off" => false,
            "1" | "true" | "yes" | "on" => true,
            _ => default_on,
        },
        None => default_on,
    }
}

fn resolve_fed_sig_flag(name: &str, default_on: bool) -> bool {
    let raw = std::env::var(name).ok();
    resolve_fed_sig_flag_value(raw.as_deref(), default_on)
}

/// Env knob gating the inbound per-write CONTENT-signature requirement on
/// relayed memories (#1464) — the DATA-lane sibling of
/// [`REQUIRE_TRANSITION_SIG_ENV`].
pub const REQUIRE_WRITE_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_WRITE_SIG";

/// Whether HONORED third-party relayed memory writes must carry a valid
/// per-write content signature.
///
/// **Default fail-closed (`true`)** as of the v1.0.0 flip
/// ([`FED_REQUIRE_WRITE_SIG_DEFAULT`], #1801→#1954, 5-agent vote `w9mr01vi8`):
/// federation inbound IS the network surface (ruling `9e9c3cf2` condition 7),
/// so an UNSET env resolves STRICT (v0.10.0 shipped the one-cycle deprecation
/// WARN via [`FED_REQUIRE_WRITE_SIG_FLIP_WARNING`]). Under the flip a HONORED
/// third-party relayed claim (`attribute_agent != sender`) without a valid
/// signature is refused; the staged-rollout opt-out
/// `AI_MEMORY_FED_REQUIRE_WRITE_SIG=0` reverts to the permissive
/// accept-and-flag posture (`attest_level=claimed`) during peer key-enrollment.
/// Self-authored relays (`attribute_agent == sender`, already gated by the
/// #238 envelope attestation + #29 signature + #30 nonce + #43 enrollment)
/// stay faith-based, so the flip never bricks self-authored replication. A
/// *forged* signature is rejected unconditionally regardless of this knob (the
/// [`crate::identity::verify::attest_write`] gate). Contrast the authority lane
/// [`require_transition_sig_enabled`] (also fail-closed); the signal sibling is
/// [`require_signal_sig_enabled`].
#[must_use]
pub fn require_write_sig_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_write_sig)
    {
        return v;
    }
    resolve_fed_sig_flag(REQUIRE_WRITE_SIG_ENV, FED_REQUIRE_WRITE_SIG_DEFAULT)
}

/// Env knob gating the inbound per-signal AUTHOR-signature requirement on
/// relayed signals (#1843) — the DATA-lane sibling of [`REQUIRE_WRITE_SIG_ENV`]
/// (#1464) for the signal subcollection.
pub const REQUIRE_SIGNAL_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_SIGNAL_SIG";

/// Whether an inbound relayed signal must be cryptographically signed by its
/// `from_agent`'s locally-**enrolled** key.
///
/// **Default fail-closed (`true`)** as of the v1.0.0 flip
/// ([`FED_REQUIRE_SIGNAL_SIG_DEFAULT`], #1801→#1954 item 5): an UNSET env
/// resolves STRICT and an explicit `=0`/falsy token is the staged-rollout
/// opt-out during peer key-enrollment. The always-on base gate (Layer 1, in
/// the `/sync/push` signal loop) already binds `from_agent` to the enrolled
/// peer's authorship allowlist under an enrolled posture; this knob adds the
/// per-signal enrolled-key verification. Contrast the authority lane
/// [`require_transition_sig_enabled`] (also fail-closed).
///
/// When enabled (the v1.0.0 default; or an explicit `1`/`true`/`yes`/`on`), an inbound signal is
/// applied only when `signal.signature` verifies against `from_agent`'s
/// locally-enrolled Ed25519 key (binds `from_agent → enrolled key`; the wire
/// `sender_pubkey` is NOT trusted for this check — verifying against it would
/// let a relayer forge identity). An unenrolled / unverified `from_agent` is
/// skipped per-signal (the batch survives). A *forged* signature (present but
/// invalid against its own wire key) is rejected unconditionally by the
/// existing `crate::signals::verify` check regardless of this knob. Mirrors the
/// secure-opt-in shape of [`require_write_sig_enabled`] (#1464).
#[must_use]
pub fn require_signal_sig_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_signal_sig)
    {
        return v;
    }
    resolve_fed_sig_flag(REQUIRE_SIGNAL_SIG_ENV, FED_REQUIRE_SIGNAL_SIG_DEFAULT)
}

/// v1.0.0 Gate-1' (#1954, #1801→#1954) — one-shot boot NOTICE emitted when
/// `AI_MEMORY_FED_REQUIRE_WRITE_SIG` is UNSET, announcing that the v1.0.0
/// default flip of [`FED_REQUIRE_WRITE_SIG_DEFAULT`] (`false → true`) is now
/// ACTIVE for the #1464 memory data lane. Federation inbound IS the network
/// surface (ruling `9e9c3cf2` condition 7). Names the `=0` opt-out so an
/// operator staging peer key-enrollment can keep the permissive posture
/// explicitly during rollout.
pub const FED_REQUIRE_WRITE_SIG_FLIP_WARNING: &str = "AI_MEMORY_FED_REQUIRE_WRITE_SIG is UNSET: as of the v1.0.0 flip the default \
     for inbound relayed per-write content signatures is now REQUIRED (#1464/#1801→#1954) \
     — federation inbound IS the network surface (ruling 9e9c3cf2 condition 7). An honored \
     third-party relayed write whose ORIGIN author has no locally-enrolled key is refused. \
     Set AI_MEMORY_FED_REQUIRE_WRITE_SIG=0 to keep the permissive accept-and-flag opt-out \
     during peer key-enrollment rollout, or enroll each author's key at every receiving node.";

/// v1.0.0 Gate-1' (#1954, #1801→#1954) — one-shot boot NOTICE emitted when
/// `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG` is UNSET, announcing that the v1.0.0
/// default flip of [`FED_REQUIRE_SIGNAL_SIG_DEFAULT`] (`false → true`) is now
/// ACTIVE for the #1843 signal data lane.
pub const FED_REQUIRE_SIGNAL_SIG_FLIP_WARNING: &str = "AI_MEMORY_FED_REQUIRE_SIGNAL_SIG is UNSET: as of the v1.0.0 flip the default \
     for inbound relayed signals is now REQUIRED (#1843/#1801→#1954) — federation inbound \
     IS the network surface (ruling 9e9c3cf2 condition 7). A relayed signal whose from_agent \
     has no locally-enrolled key is skipped. Set AI_MEMORY_FED_REQUIRE_SIGNAL_SIG=0 to keep \
     the permissive opt-out during peer key-enrollment rollout.";

/// Notice gate for [`FED_REQUIRE_WRITE_SIG_FLIP_WARNING`]: `Some` iff the env
/// knob is UNSET. An explicit opt-in OR opt-out suppresses the flip WARN — the
/// operator has already chosen. Testable without touching the process-wide
/// one-shot latch (#1972 E).
#[must_use]
pub fn write_sig_flip_notice() -> Option<&'static str> {
    if let Some(unset) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env(REQUIRE_WRITE_SIG_ENV).is_none()
    }) {
        return unset.then_some(FED_REQUIRE_WRITE_SIG_FLIP_WARNING);
    }
    std::env::var(REQUIRE_WRITE_SIG_ENV)
        .is_err()
        .then_some(FED_REQUIRE_WRITE_SIG_FLIP_WARNING)
}

/// Notice gate for [`FED_REQUIRE_SIGNAL_SIG_FLIP_WARNING`]: `Some` iff the env
/// knob is UNSET (see [`write_sig_flip_notice`]).
#[must_use]
pub fn signal_sig_flip_notice() -> Option<&'static str> {
    if let Some(unset) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env(REQUIRE_SIGNAL_SIG_ENV).is_none()
    }) {
        return unset.then_some(FED_REQUIRE_SIGNAL_SIG_FLIP_WARNING);
    }
    std::env::var(REQUIRE_SIGNAL_SIG_ENV)
        .is_err()
        .then_some(FED_REQUIRE_SIGNAL_SIG_FLIP_WARNING)
}

/// v0.10.0 Gate-1' (#1954) — emit the write-sig + signal-sig default-flip
/// WARNs at most once per process, each only when its env knob is UNSET.
/// Called from the daemon boot path
/// ([`crate::daemon_runtime::bootstrap_serve`]); federation inbound is served
/// through the HTTP daemon.
pub fn warn_fed_sig_default_flip_once() {
    use std::sync::atomic::AtomicBool;
    static WRITE_WARNED: AtomicBool = AtomicBool::new(false);
    static SIGNAL_WARNED: AtomicBool = AtomicBool::new(false);
    if write_sig_flip_notice().is_some() && crate::config::one_shot_latch_take(&WRITE_WARNED) {
        tracing::warn!("{FED_REQUIRE_WRITE_SIG_FLIP_WARNING}");
    }
    if signal_sig_flip_notice().is_some() && crate::config::one_shot_latch_take(&SIGNAL_WARNED) {
        tracing::warn!("{FED_REQUIRE_SIGNAL_SIG_FLIP_WARNING}");
    }
}

/// Env knob gating the v1.0.0 R19/A3 (#1948) route-IN quarantine of
/// provenance-less inbound federation-receive memory writes.
pub const FED_QUARANTINE_UNATTRIBUTED_ENV: &str = "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED";

/// Whether a provenance-less inbound relayed memory should be **quarantined**
/// (stored with `lifecycle_state='quarantined'`, structurally hidden from
/// every read/egress lane by the fail-closed
/// [`crate::models::lifecycle_visible_clause`] allow-list) rather than landing
/// visible.
///
/// **Posture is shape-scoped (#2967).** Off on the `singleton` and `team`
/// shapes (the #1948 decision, `560c8007`, 2×5-voted: a relayed memory is
/// *data* (replication) — the bytes converge (CRDT-safe) regardless, and only
/// this node's LOCAL VIEW differs), unless an operator opts in with
/// `1`/`true`/`yes`/`on` (or selects `asi-hard`). Forced on for the
/// `federated` and `hive` shapes (a FLOOR: an explicit non-truthy value is
/// refused at boot), and pinned on for `production` when unset (an explicit
/// non-truthy value is refused by the always-engaged `asi-hard` floor). This
/// reader and the floor evaluator share [`crate::security_profile::is_truthy`].
///
/// "Provenance-less" here means an inbound write the receive path could NOT
/// attribute to an author with a verified per-write content signature — i.e.
/// it would land `attest_level=claimed` (never `agent_attested`). Honest
/// caveat: a quarantined row does not relay onward (black-hole until
/// dequarantine via the route-out attest / operator paths).
#[must_use]
pub fn quarantine_unattributed_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_quarantine_unattributed)
    {
        return v;
    }
    std::env::var(FED_QUARANTINE_UNATTRIBUTED_ENV)
        .ok()
        .is_some_and(|v| crate::security_profile::is_truthy(&v))
}

// ---------------------------------------------------------------------------
// FED-RQ-03 (#1947) — cross-node governance policy_version REFUSE-STALE gate.
//
// A federated push is *governed* by the sender's committed governance
// `policy_version` at push time. When that version is STALE — strictly behind
// the RECEIVER's committed governance policy — accepting the push would apply
// a write under an outdated governance regime the receiver has already moved
// past. This is a receive-path REFUSAL (reject-before-apply): it is decided at
// the push boundary and never reaches any MemoryStore apply path, so it stays
// postgres-clean and backend-identical.
//
// Wire mechanism (design gap, ratified minimal — vote wd8wtmg0n): the
// AUTHORITATIVE, attested source of a peer's policy epoch is the *signed*
// `SignableEpochManifest` (`policy_seq`/`policy_digest_hex`), but
// epoch-manifest-DOC federation is DEFERRED to v1.x (see ADR-002). The
// federated `EpochAdvance` checkpoint that rides the #1936 transport carries
// only `content_hash` on the wire — no policy epoch to derive from today. So
// the minimal correct mechanism is a single ADDITIVE, backward-compatible
// `/sync/push` wire field (`sender_policy_seq`, `#[serde(default)]` → `None`
// on pre-#1947 peers). Attested advertising rides the deferred manifest
// federation; this gate refuses an HONEST peer that advertises a stale epoch.
//
// ROLLOUT SAFETY (there is NO prior v0.10.0 WARN carrier for this gate):
// "fail-closed" means refuse ONLY a DETECTED-stale value. An ABSENT /
// undeterminable epoch is fail-OPEN (accept — staleness cannot be determined),
// so a peer that does not (yet) advertise a policy_version is NEVER hard-
// refused and existing federation is not broken by an un-warned flip. The
// DETECTED-stale refusal itself defaults ON (this is the GA-hard requirement)
// and is gated behind `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT` (default ON, the
// receive_auth knob precedent) so an operator can opt out for a deliberate
// heterogeneous-policy rollout window.
// ---------------------------------------------------------------------------

/// FED-RQ-03 (#1947) — env knob gating the cross-node governance
/// policy_version REFUSE-STALE gate. Default **ON** (fail-closed for a
/// DETECTED-stale value) via the shared [`env_flag_default_on`] grammar,
/// mirroring [`REQUIRE_TRANSITION_SIG_ENV`] / [`REQUIRE_CHECKPOINT_SIG_ENV`].
pub const REQUIRE_POLICY_CURRENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_POLICY_CURRENT";

/// Whether an inbound federated push governed by a DETECTED-stale governance
/// `policy_version` is refused.
///
/// **Default ON (fail-closed for the detected-stale case)** — this is the
/// GA-hard FED-RQ-03 requirement (T3 security/governance posture). It does NOT
/// mean absent→refuse: [`evaluate_inbound_policy_freshness`] reserves refusal
/// for a sender epoch STRICTLY BEHIND local, and an absent epoch is always
/// fail-OPEN. An operator running a deliberate heterogeneous-policy rollout
/// window opts out with a falsy token (`0`/`false`/`no`/`off`), mirroring the
/// escape-hatch shape of [`require_checkpoint_sig_enabled`] (#1936).
#[must_use]
pub fn require_policy_current_enabled() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_policy_current)
    {
        return v;
    }
    env_flag_default_on(REQUIRE_POLICY_CURRENT_ENV)
}

// ---------------------------------------------------------------------------
// #2447 (CWE-284) — namespace confinement for the inbound WRITE lane.
// ---------------------------------------------------------------------------

/// Env knob gating the STRICT (default-deny) posture of the #2447 inbound
/// write-lane namespace scope check — the write-lane sibling of
/// [`REQUIRE_SIGNAL_SIG_ENV`] (#1843 Layer 2).
pub const REQUIRE_PUSH_NAMESPACE_SCOPE_ENV: &str = "AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE";

/// Whether an inbound `/sync/push` `memories[]` write from an ENROLLED peer
/// that declares NO `allowed_namespaces` must be REFUSED — full default-deny
/// parity with the `/sync/since` pull lane, where an empty list already means
/// "may pull nothing" (`PeerScope::allowed_namespaces`).
///
/// **Default fail-closed (`true`)**, via the shared [`env_flag_default_on`]
/// grammar every `AI_MEMORY_FED_REQUIRE_*` knob uses (#87/#94/#96/#125/#132 are
/// 7-for-7 default-ON at v1.0.0 — federation inbound IS the network surface,
/// ruling `9e9c3cf2` condition 7). An explicit falsy token
/// (`0`/`false`/`no`/`off`) is the staged-rollout opt-out.
///
/// #3582: absent allowlists also refuse under this default-on requirement.
/// With a configured allowlist, anonymous and unknown peers remain refused
/// unconditionally; the opt-out only relaxes an enrolled peer's empty scope.
/// With no allowlist, an explicit Standard-posture opt-out preserves legacy
/// replication. `asi-hard` pins this requirement on.
///
/// ## AVAILABILITY NOTE — a falsy value is NOT a general rollout hatch (#2497)
///
/// Because the unconditional refusal lives in the SHARED Layer 2, it applies to
/// every lane that reaches the verdict — not only `deletions[]`. For the
/// `{allowlist configured} × {header-less legacy peer} × {this knob = 0}`
/// combination, `memories[]` / `archives[]` / `restores[]` entries that were
/// APPLIED before #2497 are REFUSED now. That is the correct direction, but an
/// operator sitting on exactly the posture this knob exists to serve loses
/// writes as well as deletes on upgrade — silently, inside an HTTP 200, with no
/// DLQ enqueue (#2498) — so the loss is not retried and not surfaced as an error.
///
/// The remedy is to make the peer IDENTIFIABLE (enroll it, `["**"]` for a
/// deliberate per-peer allow-all) or to remove the allowlist entirely for the
/// zero-config posture AND explicitly opt out of the scope requirement. For a
/// header-LESS push, "enroll the peer" is
/// not an actionable remedy at all: a per-peer scope cannot be applied to a peer
/// that cannot be identified.
///
/// Two recoveries, both without a restart-blocking rewrite: declare the peer's
/// real scope (or `["**"]` for deliberate allow-all — the PER-PEER escape,
/// [`crate::federation::peer_attestation::namespace_allowed_test_glob`] treats
/// `**` as unconditional match-all), or set this knob falsy for a fleet-wide
/// rollout window. Note `AI_MEMORY_FED_SYNC_TRUST_PEER=1` does NOT rescue this
/// case and never did: `namespace_allowed` consults that bypass only in the
/// `scope_for(peer) == None` arm, so an enrolled peer's declared allowlist
/// always wins over the legacy override.
///
/// 3x3 adversarial vote (`4d3ea1c5` protocol): the permissive-default variant
/// was ranked LAST by both voting lenses — grammar-illegal under a
/// `FED_REQUIRE_*` name, and it would leave the write lane unbounded for a
/// config that already confines reads and deletes.
#[must_use]
pub fn require_push_namespace_scope_enabled() -> bool {
    if let Some(v) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.fed_require_push_namespace_scope
    }) {
        return v;
    }
    env_flag_default_on(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV)
}
