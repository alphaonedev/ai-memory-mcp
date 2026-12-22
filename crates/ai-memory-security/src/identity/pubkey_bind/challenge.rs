// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Challenge payload, domain-separated transcript, signing, and nonce minting
//! for agent public-key possession proofs (#3464).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Domain tag for the bind-challenge transcript. Distinct from every other
/// signing domain in the substrate, so a signature minted for a write, a
/// link, a lineage record or a sub-key cert can never be replayed as a
/// possession proof (and vice versa).
pub const BIND_CHALLENGE_V1_DOMAIN: &str = "ai-memory/bind-pubkey/v1";

/// Lifetime of an issued bind challenge, in seconds. Short enough that a
/// leaked-but-unanswered nonce ages out quickly, long enough for an operator
/// to move the transcript to an offline signer.
pub const BIND_CHALLENGE_TTL_SECS: i64 = 300;

/// Byte length of the random nonce a challenge carries (256 bits).
pub const BIND_CHALLENGE_NONCE_LEN: usize = 32;

/// A server-issued, single-use bind challenge.
///
/// Deliberately the exact set of SIGNED-TRANSCRIPT inputs and nothing more.
/// The durable row's `challenge_id` is storage identity — it is not signed and
/// verification never reads it — so it stays inside the storage layer rather
/// than becoming a field every client would have to invent when it rebuilds a
/// challenge from the wire.
///
/// Every field is part of the signed transcript, so the candidate key
/// commits to the exact agent, the exact key, and the exact expiry the
/// daemon issued — not merely to an opaque nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindChallenge {
    /// URL-safe-no-pad base64 of [`BIND_CHALLENGE_NONCE_LEN`] random bytes.
    pub nonce_b64: String,
    /// The agent whose key is being bound.
    pub agent_id: String,
    /// The CANDIDATE key, exactly as it will be bound.
    pub pubkey_b64: String,
    /// RFC3339 expiry. At or after this instant the challenge is refused.
    pub expires_at: String,
}

/// Build the exact bytes a candidate key must sign to prove possession.
///
/// Domain-separated and length-prefixed — see the module docs for the layout
/// and why both properties are load-bearing.
#[must_use]
pub fn bind_challenge_transcript(
    agent_id: &str,
    pubkey_b64: &str,
    nonce_b64: &str,
    expires_at: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        BIND_CHALLENGE_V1_DOMAIN.len()
            + 16
            + agent_id.len()
            + pubkey_b64.len()
            + nonce_b64.len()
            + expires_at.len(),
    );
    out.extend_from_slice(BIND_CHALLENGE_V1_DOMAIN.as_bytes());
    for field in [agent_id, pubkey_b64, nonce_b64, expires_at] {
        // PERF-07 — the length rides as a fixed-width big-endian u32; a field
        // longer than u32::MAX cannot occur (every input is a validated id,
        // base64 key, nonce or RFC3339 stamp) but saturate rather than wrap so
        // there is no silent truncation path even in principle.
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Sign a bind challenge with the candidate key's private half, returning the
/// URL-safe-no-pad base64 proof.
///
/// The operator-side half of the handshake: used by the CLI when the operator
/// supplies the key file, and by the SDK/test helpers.
#[must_use]
pub fn sign_bind_challenge(
    signing_key: &ed25519_dalek::SigningKey,
    challenge: &BindChallenge,
) -> String {
    use ed25519_dalek::Signer as _;
    let transcript = bind_challenge_transcript(
        &challenge.agent_id,
        &challenge.pubkey_b64,
        &challenge.nonce_b64,
        &challenge.expires_at,
    );
    URL_SAFE_NO_PAD.encode(signing_key.sign(&transcript).to_bytes())
}

/// Mint a fresh challenge row id.
#[must_use]
pub fn new_challenge_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Mint a fresh random nonce for a bind challenge.
#[must_use]
pub fn new_challenge_nonce() -> String {
    use rand_core::RngCore as _;
    let mut buf = [0u8; BIND_CHALLENGE_NONCE_LEN];
    // The platform CSPRNG, the same source `keypair::generate` draws from.
    rand_core::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}
