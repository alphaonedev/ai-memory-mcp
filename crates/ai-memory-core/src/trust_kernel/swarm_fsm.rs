// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pillar 3 (`#10874` / `#10646 G-01`): Pure `SwarmGuard` Circuit Breaker
//! Finite-State Machine (`Closed -> Tripped -> HalfOpen -> Closed`).
//!
//! Called directly by `ai-memory-security::swarm_guard::SwarmGuard` so the
//! exact Kani-proved transition functions govern live swarm circuit breaking.

/// Pure breaker state representation for formal verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmFsmState {
    /// Normal operation: writes admitted.
    Closed,
    /// Breaker tripped until `cooldown_until_secs`; all writes refused until
    /// `now >= cooldown_until_secs`.
    Tripped {
        /// Epoch second at which cooldown expires.
        cooldown_until_secs: u64,
    },
    /// Single-probe recovery state after cooldown expiry.
    HalfOpen {
        /// Whether a single recovery probe is currently in flight.
        probe_in_flight: bool,
        /// Epoch second when the active probe started.
        probe_started_at_secs: u64,
    },
}

/// Outcome of evaluating write admission against [`SwarmFsmState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmAdmission {
    /// Admitted in `Closed` state (no half-open probe slot consumed).
    AllowClosed,
    /// Admitted as the single `HalfOpen` recovery probe (`probe_in_flight = true`).
    AllowHalfOpenProbe {
        /// Updated state (`HalfOpen { probe_in_flight: true, probe_started_at_secs: now }`).
        next_state: SwarmFsmState,
    },
    /// Refused fail-closed with the cooldown/lease deadline.
    Deny {
        /// Effective retry-after / cooldown epoch second.
        retry_after_secs: u64,
    },
}

/// Pure admission gate matching `SwarmGuard::acquire_write_probe_for_batch_at`.
///
/// Guarantees:
/// - `Closed` always admits (`AllowClosed`).
/// - `Tripped` with `now < cooldown_until_secs` ALWAYS denies.
/// - `Tripped` with `now >= cooldown_until_secs` refuses bulk batches
///   (`batch_count > 1`) fail-closed without consuming the probe slot, and
///   admits a single probe (`batch_count <= 1`) transitioning to `HalfOpen`.
/// - `HalfOpen` refuses bulk batches (`batch_count > 1`) AND refuses any
///   second concurrent probe while `now.saturating_sub(probe_started_at_secs) < probe_lease_secs`.
#[must_use]
pub const fn evaluate_swarm_admission(
    state: SwarmFsmState,
    batch_count: usize,
    now: u64,
    probe_lease_secs: u64,
) -> SwarmAdmission {
    match state {
        SwarmFsmState::Closed => SwarmAdmission::AllowClosed,
        SwarmFsmState::Tripped {
            cooldown_until_secs,
        } => {
            if now < cooldown_until_secs || batch_count > 1 {
                SwarmAdmission::Deny {
                    retry_after_secs: cooldown_until_secs,
                }
            } else {
                SwarmAdmission::AllowHalfOpenProbe {
                    next_state: SwarmFsmState::HalfOpen {
                        probe_in_flight: true,
                        probe_started_at_secs: now,
                    },
                }
            }
        }
        SwarmFsmState::HalfOpen {
            probe_in_flight,
            probe_started_at_secs,
        } => {
            let lease_expired = now.saturating_sub(probe_started_at_secs) >= probe_lease_secs;
            if (probe_in_flight && !lease_expired) || batch_count > 1 {
                SwarmAdmission::Deny {
                    retry_after_secs: probe_started_at_secs.saturating_add(probe_lease_secs),
                }
            } else {
                SwarmAdmission::AllowHalfOpenProbe {
                    next_state: SwarmFsmState::HalfOpen {
                        probe_in_flight: true,
                        probe_started_at_secs: now,
                    },
                }
            }
        }
    }
}

/// Which threshold (if any) tripped on a write/contradiction update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmTripTrigger {
    /// `write_count > max_writes`.
    WriteBurst,
    /// `token_sum > max_tokens`.
    TokenBurnVelocity,
    /// `contradiction_count > max_contradictions`.
    ContradictionStorm,
}

/// Post-write state transition for `SwarmGuard::record_write_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwarmPostWriteOutcome {
    /// Threshold breached -> transition unconditionally to `Tripped`.
    Trip {
        /// Primary trigger reason.
        trigger: SwarmTripTrigger,
        /// Next state (`Tripped { cooldown_until_secs }`).
        next_state: SwarmFsmState,
    },
    /// Within limits and `was_half_open` -> recover cleanly to `Closed`.
    CloseFromHalfOpen,
    /// Within limits -> remain unchanged (`Closed`).
    RemainClosed,
}

/// Pure threshold evaluation for `SwarmGuard::record_write_at` / contradiction check.
///
/// Guarantees that ANY breach (`write_count > max_writes || token_sum > max_tokens
/// || contradiction_count > max_contradictions`) unconditionally produces `Trip`
/// with `cooldown_until_secs = now.saturating_add(cooldown_secs)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_swarm_thresholds(
    write_count: usize,
    max_writes: usize,
    token_sum: u64,
    max_tokens: u64,
    contradiction_count: usize,
    max_contradictions: usize,
    was_half_open: bool,
    now: u64,
    cooldown_secs: u64,
) -> SwarmPostWriteOutcome {
    let cooldown_until_secs = now.saturating_add(cooldown_secs);
    if write_count > max_writes {
        return SwarmPostWriteOutcome::Trip {
            trigger: SwarmTripTrigger::WriteBurst,
            next_state: SwarmFsmState::Tripped {
                cooldown_until_secs,
            },
        };
    }
    if token_sum > max_tokens {
        return SwarmPostWriteOutcome::Trip {
            trigger: SwarmTripTrigger::TokenBurnVelocity,
            next_state: SwarmFsmState::Tripped {
                cooldown_until_secs,
            },
        };
    }
    if contradiction_count > max_contradictions {
        return SwarmPostWriteOutcome::Trip {
            trigger: SwarmTripTrigger::ContradictionStorm,
            next_state: SwarmFsmState::Tripped {
                cooldown_until_secs,
            },
        };
    }
    if was_half_open {
        SwarmPostWriteOutcome::CloseFromHalfOpen
    } else {
        SwarmPostWriteOutcome::RemainClosed
    }
}
