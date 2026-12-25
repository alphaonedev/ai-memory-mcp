// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9996 (review #10026 C-F3) — re-exports the single process-local push-DLQ
//! cap refusal counter owned by L3a [`ai_memory_sal::federation_dlq::cap`]
//! (`#10830` `ARCH-05`) so both SQLite and PostgreSQL DLQ sinks share one
//! series with zero duplicate statics.

pub use ai_memory_sal::federation_dlq::cap::{
    CAP_OVERFLOW_LABEL, CapRefusals, MAX_CAP_LABEL_BYTES, MAX_CAP_SERIES, cap_refusals,
    cap_refusals_for, label_of, record_cap_refusal,
};

#[cfg(test)]
mod tests {
    use super::{
        CAP_OVERFLOW_LABEL, MAX_CAP_LABEL_BYTES, cap_refusals, cap_refusals_for, label_of,
        record_cap_refusal,
    };

    #[test]
    fn label_cut_keeps_char_boundary_9996() {
        // 'é' is 2 bytes; 127 ASCII bytes then 'é' straddles the 128 cut.
        let long = format!("{}é{}", "a".repeat(MAX_CAP_LABEL_BYTES - 1), "b".repeat(8));
        let cut = label_of(&long);
        assert_eq!(cut.len(), MAX_CAP_LABEL_BYTES - 1);
        assert_eq!(cut, "a".repeat(MAX_CAP_LABEL_BYTES - 1));
        let exact = "c".repeat(MAX_CAP_LABEL_BYTES);
        assert_eq!(label_of(&exact), exact);
    }

    #[test]
    fn refusal_moves_its_peer_by_exactly_one_9996() {
        let peer = "push-dlq-cap-unit-peer-9996";
        let before = cap_refusals_for(peer);
        record_cap_refusal(peer);
        assert_eq!(cap_refusals_for(peer), before + 1);
        assert!(
            cap_refusals()
                .iter()
                .any(|r| r.peer_id == peer && r.count == before + 1)
        );
        assert_ne!(peer, CAP_OVERFLOW_LABEL);
    }
}
