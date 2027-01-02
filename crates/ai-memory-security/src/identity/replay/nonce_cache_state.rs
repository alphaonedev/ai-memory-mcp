// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Bounded per-key nonce cache state and in-flight settle-race tracking (#9192, #10778).

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;

/// Provenance of a cached `(key_fp, nonce_fp)` entry (#10778).
///
/// While another caller for the same key is in flight, an `AlreadyClaimed`
/// answer must not mask that caller's unsettled `Claimed` answer. Once the
/// last in-flight caller drains (or immediately when uncontended),
/// `AlreadyClaimed` promotes to `Claimed` so a later lost-row `Claimed`
/// answer (e.g. restored DB) is still refused as a replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClaimOrigin {
    Claimed,
    AlreadyClaimed,
}

/// One signing key's cached nonces (FIFO order for the per-key bound).
#[derive(Debug, Default)]
pub(super) struct KeyNonceSlot {
    pub(super) seen: HashMap<[u8; 32], ClaimOrigin>,
    pub(super) order: VecDeque<[u8; 32]>,
    pub(super) last_touch: u64,
}

/// Mutable state guarded by `FederationNonceCache::state`.
#[derive(Debug, Default)]
pub(super) struct NonceCacheState {
    pub(super) slots: HashMap<[u8; 32], KeyNonceSlot>,
    /// Active callers per `(key_fp, nonce_fp)`; entries exist only while in flight.
    pub(super) in_flight: HashMap<([u8; 32], [u8; 32]), usize>,
    pub(super) touch: u64,
}

impl NonceCacheState {
    /// Increment the active caller count for `pair`.
    pub(super) fn enter(&mut self, pair: ([u8; 32], [u8; 32])) {
        let count = self.in_flight.entry(pair).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Decrement the active caller count for `pair`; when it reaches zero,
    /// promote any still-cached `AlreadyClaimed` entry to `Claimed`.
    pub(super) fn leave(&mut self, pair: &([u8; 32], [u8; 32])) {
        let cur = self.in_flight.get(pair).copied().unwrap_or(0);
        let (remaining, promote) =
            ai_memory_core::trust_kernel::replay_and_backoff::evaluate_nonce_leave(cur);
        if remaining > 0 {
            if let Some(count) = self.in_flight.get_mut(pair) {
                *count = remaining;
            }
        } else {
            self.in_flight.remove(pair);
        }
        if promote
            && let Some(slot) = self.slots.get_mut(&pair.0)
            && let Some(origin) = slot.seen.get_mut(&pair.1)
        {
            *origin = ClaimOrigin::Claimed;
        }
    }

    /// Whether a caller other than the current one is active for `pair`.
    pub(super) fn has_other_in_flight(
        &self,
        pair: &([u8; 32], [u8; 32]),
        caller_counted: bool,
    ) -> bool {
        let count = self.in_flight.get(pair).copied().unwrap_or(0);
        ai_memory_core::trust_kernel::replay_and_backoff::evaluate_has_other_in_flight(
            count,
            caller_counted,
        )
    }

    /// Insert or upgrade `(key_fp, nonce_fp)`, returning `true` if a cold peer
    /// slot was evicted to respect `max_peers`.
    pub(super) fn fill(
        &mut self,
        key_fp: &[u8; 32],
        nonce_fp: &[u8; 32],
        cap: NonZeroUsize,
        max_peers: usize,
        origin: ClaimOrigin,
    ) -> bool {
        self.touch = self.touch.saturating_add(1);
        let touch = self.touch;
        let mut evicted = false;
        if !self.slots.contains_key(key_fp) && self.slots.len() >= max_peers {
            let coldest = self
                .slots
                .iter()
                .min_by_key(|(_, slot)| slot.last_touch)
                .map(|(fp, _)| *fp);
            if let Some(coldest) = coldest {
                self.slots.remove(&coldest);
                evicted = true;
            }
        }
        let slot = self.slots.entry(*key_fp).or_default();
        slot.last_touch = touch;
        if slot.seen.insert(*nonce_fp, origin).is_none() {
            slot.order.push_back(*nonce_fp);
        }
        while slot.order.len() > cap.get() {
            if let Some(oldest) = slot.order.pop_front() {
                slot.seen.remove(&oldest);
            }
        }
        evicted
    }
}
