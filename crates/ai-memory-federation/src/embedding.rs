// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Source-side shipped embedding sanitization (#1566 / #1584) and causal
//! inbound memory apply ordering (#3699).
//!
//! Leaf module with zero imports from sibling federation modules.

/// #1566 / #1579 B1 — embed-once-replicate-vector. A source-side
/// embedding shipped alongside its memory row in the federation
/// `/sync/push` payload (wire key [`crate::models::field_names::EMBEDDINGS`]).
///
/// ## Wire contract
///
/// - The array rides INSIDE the JSON body that `sync::post_once`
///   serialises once and signs (`X-Memory-Sig` over the exact body
///   bytes, nonce-bound per #922), so the vector's TRANSIT integrity is
///   covered by the same Ed25519 signature + replay protection as the
///   memory rows themselves: a vector altered IN FLIGHT invalidates the
///   signature.
///
///   **Trust boundary (#1584).** The signature attests the SENDER and
///   that the bytes were not altered in transit — it does NOT attest
///   that the f32 values are a well-formed embedding, nor that the
///   vector honestly embeds the shipped `(title, content)`. The
///   content↔vector honesty is an inherent limit of shipping
///   sender-computed vectors (the receiver trusts the enrolled peer not
///   to mislabel). The VALUE DOMAIN, however, is receiver-enforced:
///   [`sanitize_shipped_vector`] rejects non-finite components and
///   L2-normalizes the rest before storage, so a peer cannot poison
///   cosine ranking with a NaN/±Inf or high-magnitude vector. (Non-finite
///   components additionally cannot cross the JSON wire at all — serde
///   serialises them to `null` and the strict `Vec<f32>` decoder rejects
///   it with `400`.)
/// - Decode is TOLERANT of absence: the receiver's `SyncPushBody`
///   field defaults to an empty vec, so pushes from older peers (no
///   `embeddings` key) and pushes to older peers (unknown fields are
///   ignored — request structs are deliberately permissive per #1052)
///   both interoperate. The fleet swaps as one, but the protocol must
///   not hard-require the field.
///
/// ## Receive contract
///
/// The receiver stores `vector` directly ONLY when `dim` matches its
/// own configured embedder dimensionality (the same dim-safety
/// property recall's H7 `CosineComparison::DimensionMismatch` exists
/// for). On mismatch — or when no vector was shipped — the row falls
/// back to the deferred background-embed path; either way the
/// receiver acks after commit WITHOUT a synchronous embed (~1s/row
/// via ollama pre-#1566, which rode inside the sender's quorum-ack
/// window and drove the `deadline_exceeded` → DLQ cascade).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ShippedEmbedding {
    /// Id of the memory row (in the same push) this vector belongs to.
    pub memory_id: String,
    /// Id of the model that produced the vector (sender's
    /// [`crate::embeddings::Embedder::model_description`]). #2168 — this is
    /// LOAD-BEARING at the receive gate, not observability: the receiver
    /// canonicalises it via
    /// [`crate::embeddings::embedding_space_fingerprint`] and compares it
    /// against its OWN configured embedder fingerprint before storing the
    /// vector verbatim. A same-dimension vector from a DIFFERENT model
    /// lives in a different coordinate space, so the dim gate alone is
    /// insufficient — a fingerprint mismatch routes the row to the
    /// deferred local re-embed instead of poisoning the local space.
    pub model: String,
    /// Dimensionality the sender claims for `vector`. Receivers verify
    /// `dim == vector.len()` AND `dim == local embedder dim` before
    /// storing the vector directly.
    pub dim: usize,
    /// The embedding vector itself.
    pub vector: Vec<f32>,
}

impl ShippedEmbedding {
    /// Build a shipped embedding for `memory_id` from a freshly
    /// computed vector; `dim` is derived from the vector length so the
    /// two can never disagree on the sender side.
    #[must_use]
    pub fn new(memory_id: String, model: String, vector: Vec<f32>) -> Self {
        Self {
            memory_id,
            model,
            dim: vector.len(),
            vector,
        }
    }
}

/// #1584 (SEC) — tolerance band around unit L2 norm within which a
/// peer-shipped vector is accepted as-is (already normalized by the
/// sender's embedder). Outside the band the receiver re-normalizes; a
/// zero / non-finite norm is rejected entirely.
pub const SHIPPED_VECTOR_NORM_TOLERANCE: f32 = 1e-3;

/// #1584 (SEC, MED) — validate + L2-normalize a peer-shipped embedding
/// before it is stored as a memory's embedding on the #1579 B1
/// embed-ship receive path.
///
/// **Threat.** B1 stores the SENDER's vector directly (no receiver
/// re-embed) once the dimension gate (`dim == vector.len() == local
/// embedder dim`) passes. The Ed25519 envelope signature proves the
/// bytes came from the holder of the peer key and were not altered in
/// transit — it does NOT prove the f32 values are a well-formed
/// embedding, and it does NOT prove the vector honestly embeds the
/// shipped `(title, content)` (that content↔vector honesty is an
/// inherent limit of shipping sender-computed vectors; the receiver
/// trusts the enrolled peer not to mislabel). What the receiver CAN
/// and MUST enforce is the value domain:
///
/// - **Non-finite components** (NaN / ±Inf) silently corrupt cosine
///   ordering: NaN is unordered under `partial_cmp`, so a single
///   poisoned row perturbs the ranking of an entire candidate set.
/// - **Non-unit-norm vectors** break the cosine assumption: the HNSW
///   distance (`1.0 - dot`, [`crate::hnsw`]) and the linear-scan paths
///   assume L2-normalized operands, so a high-magnitude vector inflates
///   its dot product against every query and ranks itself artificially
///   high across all recalls — the cheapest ranking-manipulation
///   primitive on this surface, needing no NaN trickery.
///
/// Returns `Some(v)` — a finite, L2-normalized vector safe to store —
/// or `None` when the vector is unusable (any non-finite component, or
/// a zero / non-finite norm), in which case the caller falls back to a
/// local re-embed of the row's text (the SAME fallback the dim-mismatch
/// arm already uses). Locally-computed embeddings are normalized at
/// embed time, so a well-behaved peer's vector lands inside
/// [`SHIPPED_VECTOR_NORM_TOLERANCE`] and is stored byte-for-byte.
#[must_use]
pub fn sanitize_shipped_vector(vector: &[f32]) -> Option<Vec<f32>> {
    if vector.is_empty() || vector.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let norm_sq: f32 = vector.iter().map(|x| x * x).sum();
    if !norm_sq.is_finite() || norm_sq <= 0.0 {
        return None;
    }
    let norm = norm_sq.sqrt();
    if (norm - 1.0).abs() <= SHIPPED_VECTOR_NORM_TOLERANCE {
        return Some(vector.to_vec());
    }
    let inv = 1.0 / norm;
    Some(vector.iter().map(|x| x * inv).collect())
}

/// v1.0.0 #3699 (5-agent vote 4d3ea1c5, option (a)) — the order a receiver
/// APPLIES one push body's `memories[]`: CAUSAL, `updated_at` ascending with
/// the `id` tiebreak — the very order `/sync/since` emits and the newer-wins
/// SQL compares, applied on the RECEIVE side so it holds for every sender,
/// including the push-DLQ replay that re-POSTs a captured body and the
/// retry paths that could reorder it.
///
/// Why: the `(title, namespace)` newer-wins merge folds an inbound row whose
/// title is held locally by a DIFFERENT live id into that row (the intended
/// dedup for two nodes that independently stored the same title). Delivered
/// out of causal order — a new memory W arriving BEFORE the consolidation
/// tombstone that freed its title (#3690 / v100) — W is folded into the
/// still-live source A, and when A's tombstone arrives it loses by-id to the
/// merged row: the peer keeps A live carrying W's text and never creates W,
/// permanently. In causal order the tombstone lands first (by id, A hidden),
/// so W lands beside it as its own row and both replicas agree on ids.
///
/// Scope, stated honestly: this closes reordering WITHIN one push body. A
/// tombstone and a W split across two pushes (the DLQ replays one captured
/// body per row) is not ordered by this and stays a documented residual; the
/// cross-id merge itself is counted (`ai_memory_fed_cross_id_title_merge_total`)
/// and WARNed at the merge site so it is never silent inside a 200.
///
/// Stable: rows with equal `(updated_at, id)` keep their wire order. Every
/// row is returned exactly once, paired with its WIRE position, so counters
/// and the quota short-circuit see the same multiset the sender shipped and
/// the per-item response arrays (`attestation_rejections`) are rendered back
/// in wire order — the sender's contract is positional; only the APPLY order
/// changes, and the applied prefix before a 429 is then causally closed
/// rather than arbitrary.
#[must_use]
pub fn causal_apply_order(
    memories: &[crate::models::Memory],
) -> Vec<(usize, &crate::models::Memory)> {
    let mut ordered: Vec<(usize, &crate::models::Memory)> = memories.iter().enumerate().collect();
    ordered.sort_by(|(_, a), (_, b)| {
        // #10403 — by instant (the one `models::write_clock` key), then id.
        use crate::models::write_clock::clock_key;
        (clock_key(&a.updated_at), a.id.as_str()).cmp(&(clock_key(&b.updated_at), b.id.as_str()))
    });
    ordered
}

#[cfg(test)]
mod causal_apply_order_tests {
    use super::causal_apply_order;
    use crate::models::Memory;

    fn row(id: &str, updated_at: &str) -> Memory {
        Memory {
            id: id.to_string(),
            updated_at: updated_at.to_string(),
            ..Memory::default()
        }
    }

    /// #3699 — a body carrying W (newer) before the tombstone A (older)
    /// applies A first; equal stamps fall back to the id; nothing is lost.
    #[test]
    fn orders_by_updated_at_then_id_and_keeps_every_row_3699() {
        let body = vec![
            row("w-new", "2026-09-15T10:00:02Z"),
            row("a-tombstone", "2026-09-15T10:00:01Z"),
            row("b", "2026-09-15T10:00:02Z"),
            row("a-tombstone-dup", "2026-09-15T10:00:01Z"),
        ];
        let ordered = causal_apply_order(&body);
        let ids: Vec<&str> = ordered.iter().map(|(_, m)| m.id.as_str()).collect();
        assert_eq!(ids, ["a-tombstone", "a-tombstone-dup", "b", "w-new"]);
        let wire: Vec<usize> = ordered.iter().map(|(i, _)| *i).collect();
        assert_eq!(wire, [1, 3, 2, 0], "each row keeps its wire position");
        assert_eq!(ids.len(), body.len());
        assert!(causal_apply_order(&[]).is_empty());
    }
}

#[cfg(test)]
mod sanitize_shipped_vector_tests {
    use super::sanitize_shipped_vector;

    /// #1584 — a non-finite component (NaN / ±Inf) rejects the vector
    /// so the caller re-embeds locally instead of poisoning ranking.
    #[test]
    fn rejects_non_finite_components() {
        assert!(sanitize_shipped_vector(&[0.6, f32::NAN, 0.8]).is_none());
        assert!(sanitize_shipped_vector(&[f32::INFINITY, 0.0]).is_none());
        assert!(sanitize_shipped_vector(&[1.0, f32::NEG_INFINITY]).is_none());
    }

    /// #1584 — a zero vector (zero norm) and an empty vector are
    /// rejected (no meaningful direction to store).
    #[test]
    fn rejects_zero_and_empty() {
        assert!(sanitize_shipped_vector(&[]).is_none());
        assert!(sanitize_shipped_vector(&[0.0, 0.0, 0.0]).is_none());
    }

    /// #1584 — an already-unit-norm vector is stored byte-for-byte
    /// (well-behaved peers pay no perturbation).
    #[test]
    fn unit_norm_vector_passes_through() {
        let v = vec![0.6_f32, 0.8]; // norm = 1.0 exactly
        let out = sanitize_shipped_vector(&v).expect("unit-norm accepted");
        assert_eq!(out, v);
    }

    /// #1584 — a high-magnitude (non-normalized) vector is
    /// L2-normalized before storage, neutralizing the "rank myself high
    /// everywhere" dot-product-inflation primitive.
    #[test]
    fn high_magnitude_vector_is_normalized() {
        let v = vec![30.0_f32, 40.0]; // norm = 50
        let out = sanitize_shipped_vector(&v).expect("finite vector normalized");
        let norm: f32 = out.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!(
            (norm - 1.0).abs() < 1e-6,
            "normalized to unit norm; got {norm}"
        );
        // Direction preserved: 30/50, 40/50.
        assert!((out[0] - 0.6).abs() < 1e-6 && (out[1] - 0.8).abs() < 1e-6);
    }
}
