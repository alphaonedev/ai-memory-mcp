// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 security-floor env-var names, flag-value parsers, `SynchronousLevel`,
//! and eligible required-hook event declarations (`#10749` Wave 4).
//!
//! Lifted out of L1–L5 modules (`daemon_runtime`, `federation`, `handlers`,
//! `hooks`, `storage`) with `pub use` compatibility shims preserved at every
//! original path so L1 `security_profile`, `config`, and `effective_policy`
//! never import upward. Zero I/O, zero `std::env`, zero `rusqlite`/`sqlx`.

use super::config_section_types::HookEvent;

/// Env var gating `PRAGMA synchronous` durability level (`#3553`).
pub const ENV_DB_SYNCHRONOUS: &str = "AI_MEMORY_DB_SYNCHRONOUS";

/// The compiled-default `PRAGMA synchronous` level. `NORMAL` keeps the
/// #1579 B7 performance posture byte-for-byte for deployments that do not
/// opt into power-loss durability.
pub const DEFAULT_DB_SYNCHRONOUS: &str = "NORMAL";

/// v1.0.0 #3553 — the four `PRAGMA synchronous` levels, numbered as SQLite
/// numbers them (`PRAGMA synchronous` answers `0`/`1`/`2`/`3`). ONE SSOT for
/// the token grammar, the certified floor, and the durability class each
/// level buys, shared by the open funnels, `security_profile::KNOBS`, the
/// `doctor` Storage section and the `doctor --posture` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SynchronousLevel {
    /// `0` — no fsync at all; the OS decides when bytes reach the platter.
    Off,
    /// `1` — under WAL, fsync at each CHECKPOINT, not each commit (the
    /// compiled #1579 B7 default).
    Normal,
    /// `2` — fsync the WAL at every commit; an acknowledged write survives a
    /// power cut on honest hardware.
    Full,
    /// `3` — `FULL` plus an fsync of the directory after every commit in
    /// DELETE mode; under WAL it behaves as `FULL`.
    Extra,
}

impl SynchronousLevel {
    /// The canonical upper-case token (`OFF` / `NORMAL` / `FULL` / `EXTRA`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
            Self::Extra => "EXTRA",
        }
    }

    /// Parse an operator token (case-insensitive, trimmed). `None` for
    /// anything outside the four-token grammar so a typo can never resolve
    /// to a level — callers fall through to the compiled default.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_uppercase().as_str() {
            "OFF" => Some(Self::Off),
            "NORMAL" => Some(Self::Normal),
            "FULL" => Some(Self::Full),
            "EXTRA" => Some(Self::Extra),
            _ => None,
        }
    }

    /// Map the integer `PRAGMA synchronous` answers back to a level. `None`
    /// for anything outside `0..=3` (never observed from SQLite; kept total
    /// rather than panicking on a hostile or future engine — ERRORS-08).
    #[must_use]
    pub const fn from_pragma(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::Normal),
            2 => Some(Self::Full),
            3 => Some(Self::Extra),
            _ => None,
        }
    }

    /// The certified SQLite envelope (standard §0.1 / §5; the `asi-hard`
    /// pin): `FULL` or the stronger `EXTRA`.
    #[must_use]
    pub const fn meets_certified_floor(self) -> bool {
        matches!(self, Self::Full | Self::Extra)
    }

    /// When an acknowledged commit reaches stable storage under WAL.
    #[must_use]
    pub const fn fsync_cadence(self) -> &'static str {
        match self {
            Self::Off => crate::write_receipt::FSYNC_CADENCE_OFF,
            Self::Normal => "per-checkpoint",
            Self::Full | Self::Extra => crate::write_receipt::FSYNC_CADENCE_PER_COMMIT,
        }
    }

    /// The recovery-point objective on a POWER LOSS (not a process crash —
    /// WAL crash-consistency holds at every level; see PERFORMANCE.md
    /// §"Power-loss durability"), stated as what an acknowledged write may
    /// lose.
    #[must_use]
    pub const fn rpo_on_power_loss(self) -> &'static str {
        match self {
            Self::Off => "every acknowledged commit not yet written back by the OS",
            Self::Normal => "acknowledged commits since the last WAL checkpoint",
            Self::Full | Self::Extra => "none (each acknowledged commit is fsync'd)",
        }
    }
}

impl std::fmt::Display for SynchronousLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// #1455 legacy fail-open opt-out env var — one spelling shared by the
/// reader and operator-facing log hints (#1558).
pub(crate) const ENV_GOVERNANCE_FAIL_OPEN: &str = "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR";

/// Value-level half of `governance_fail_open_on_error`. Trimmed-independent
/// exact `"1"` or case-insensitive `"true"` arms fail-open; everything else
/// stays fail-closed.
#[must_use]
pub(crate) fn governance_fail_open_value_enabled(v: &str) -> bool {
    v == "1" || v.eq_ignore_ascii_case("true")
}

/// Env var requiring signed federation requests (`#791`).
pub const REQUIRE_SIG_ENV: &str = "AI_MEMORY_FED_REQUIRE_SIG";

/// Env var requiring per-message nonces on signed federation requests (`#922`).
pub const REQUIRE_NONCE_ENV: &str = "AI_MEMORY_FED_REQUIRE_NONCE";

/// Env var quarantining unattributed inbound relayed memories.
pub const FED_QUARANTINE_UNATTRIBUTED_ENV: &str = "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED";

/// Env var refusing inbound federated pushes governed by a detected-stale
/// governance `policy_version`.
pub const REQUIRE_POLICY_CURRENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_POLICY_CURRENT";

/// Env var refusing inbound `/sync/push` writes from an enrolled peer that
/// declares no `allowed_namespaces`.
pub const REQUIRE_PUSH_NAMESPACE_SCOPE_ENV: &str = "AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE";

/// Case-sensitive default-ON federation boolean flag parser (`0`/`false`/`no`/`off`
/// trimmed disables; everything else keeps the secure default ON).
#[must_use]
pub fn flag_value_default_on(v: &str) -> bool {
    !matches!(v.trim(), "0" | "false" | "no" | "off")
}

/// Env var gating peer-enrollment enforcement (`#1789`).
pub(crate) const REQUIRE_PEER_ENROLLMENT_ENV: &str = "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT";

/// Value-level half of `require_peer_enrollment_enabled`: explicit falsy
/// values (`0`/`false`/`no`/`off`, case-insensitive, trimmed) return `false`;
/// everything else keeps the secure default ON.
#[must_use]
pub(crate) fn peer_enrollment_value_enabled(v: &str) -> bool {
    let t = v.trim();
    !(t.eq_ignore_ascii_case("0")
        || t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("no")
        || t.eq_ignore_ascii_case("off"))
}

/// Env var gating the unenrolled-peer rollout escape hatch (`#1789`).
pub(crate) const ALLOW_UNENROLLED_PEERS_ENV: &str = "AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS";

/// Value-level half of `allow_unenrolled_peers_enabled`: trimmed `"1"` or
/// case-insensitive `"true"`/`"yes"`/`"on"` arms the hatch; every other token
/// keeps it closed.
#[must_use]
pub(crate) fn allow_unenrolled_peers_value_enabled(v: &str) -> bool {
    let t = v.trim();
    t == "1"
        || t.eq_ignore_ascii_case("true")
        || t.eq_ignore_ascii_case("yes")
        || t.eq_ignore_ascii_case("on")
}

/// The pre-* mutation / governance events eligible to appear in
/// `[hooks].required_events`. A `required_events` entry naming any other
/// event (a post-* event or `OnIndexEviction`) is a validation error: a
/// post-event `Deny` is log-only, so "required presence → deny" is
/// meaningless there.
pub const ELIGIBLE_REQUIRED_EVENTS: &[HookEvent] = &[
    HookEvent::PreStore,
    HookEvent::PreDelete,
    HookEvent::PrePromote,
    HookEvent::PreLink,
    HookEvent::PreConsolidate,
    HookEvent::PreGovernanceDecision,
    HookEvent::PreReflect,
    HookEvent::PreSignalSend,
    HookEvent::PreCompaction,
];

/// `true` when `event` may legally be declared a required event.
#[must_use]
pub fn is_eligible_required_event(event: HookEvent) -> bool {
    ELIGIBLE_REQUIRED_EVENTS.contains(&event)
}
