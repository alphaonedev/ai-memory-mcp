// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Stateless macaroon token wire types, caveat chain, mint, attenuate, and verify.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    CAPABILITY_VERSION, CapabilityConfig, MAX_TOKEN_B64_LEN, NAMESPACE_PREFIX_LABEL, OpLevel,
    TOKEN_PREFIX, op_level_of, resolve_capability_issuer_pubkey,
};

// Domain-separation discriminator baked into the RootBlock CBOR. The key set
// below ({dom, v, issuer, root_id, caveats}) is DISTINCT from SignableLink
// ({src_id,dst_id,relation,observed_by,valid_from,valid_until}), the Write
// payload, and the Signal payload — so an Ed25519 signature over a RootBlock
// can never be replayed as a signature over one of those protocols (or vice
// versa). The explicit domain string is belt-and-suspenders on top of the
// distinct key set.
const KEY_DOMAIN: &str = "cap_dom";
const KEY_V: &str = "cap_v";
const KEY_ISSUER: &str = "cap_issuer";
const KEY_ROOT_ID: &str = "cap_root_id";
const KEY_ROOT_CAVEATS: &str = "cap_root_caveats";
const KEY_MAC_ALG: &str = "cap_mac_alg";
const DOMAIN_ROOT: &str = "ai-memory/capability-root/v1";

// ---------------------------------------------------------------------------
// Caveat — a first-party restriction predicate
// ---------------------------------------------------------------------------

/// A first-party caveat: a predicate that must independently hold at
/// [`verify`] time. Caveats only ever *restrict* — see the module docs on
/// attenuation-only.
///
/// `#[non_exhaustive]`: new caveat kinds may be added; an *older* verifier
/// that cannot parse a newer caveat fails closed at [`CapabilityToken::from_wire`]
/// (the CBOR decode rejects the unknown variant), never silently ignoring it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Caveat {
    /// The request namespace must equal `p` or be a `/`-delimited descendant.
    NamespacePrefix(String),
    /// The request operation level must be `<=` this ceiling.
    OpCeiling(OpLevel),
    /// The request action name must equal this string.
    Action(String),
    /// The request agent id must equal this string.
    Agent(String),
    /// `now` must be `<=` this unix-seconds bound (mandatory in practice).
    ExpiresAt(i64),
    /// `now` must be `>=` this unix-seconds bound.
    NotBefore(i64),
}

impl Caveat {
    /// Deterministic CBOR value for this caveat: a fixed `[tag, payload]`
    /// array. Used both inside the root block and as the fold input for the
    /// HMAC chain, so the byte layout is frozen.
    fn to_value(&self) -> ciborium::Value {
        let (tag, payload): (i64, ciborium::Value) = match self {
            Caveat::NamespacePrefix(s) => (0, ciborium::Value::Text(s.clone())),
            Caveat::OpCeiling(l) => (1, ciborium::Value::Integer(l.wire_ord().into())),
            Caveat::Action(s) => (2, ciborium::Value::Text(s.clone())),
            Caveat::Agent(s) => (3, ciborium::Value::Text(s.clone())),
            Caveat::ExpiresAt(t) => (4, ciborium::Value::Integer((*t).into())),
            Caveat::NotBefore(t) => (5, ciborium::Value::Integer((*t).into())),
        };
        ciborium::Value::Array(vec![ciborium::Value::Integer(tag.into()), payload])
    }

    /// Canonical CBOR bytes for the HMAC chain fold.
    ///
    /// # Errors
    /// Propagates a CBOR encoding error (unreachable for the fixed shapes
    /// above; surfaced rather than panicked).
    fn canonical_cbor(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        ciborium::ser::into_writer(&self.to_value(), &mut out)
            .context("capability: encode caveat")?;
        Ok(out)
    }
}

/// Whether a caveat slice carries at least one [`Caveat::ExpiresAt`]. The CLI
/// `mint` path uses this for its mandatory-expiry lint (reject unbounded
/// tokens).
#[must_use]
pub fn caveats_have_expiry(caveats: &[Caveat]) -> bool {
    caveats.iter().any(|c| matches!(c, Caveat::ExpiresAt(_)))
}

// ---------------------------------------------------------------------------
// RootBlock — the domain-separated, signed + HMAC-anchored root grant
// ---------------------------------------------------------------------------

/// The root grant of a token: version + issuer + a unique `root_id` + the
/// caveats bound at mint. Its canonical CBOR is the message for BOTH the
/// issuer Ed25519 signature (attribution) AND the initial HMAC tag (authority).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBlock {
    /// Envelope version.
    pub v: u16,
    /// Issuer id (attribution; resolved against the closed allowlist).
    pub issuer: String,
    /// Unique id for this root grant (for audit/attribution).
    pub root_id: String,
    /// Caveats bound at mint time under `root_secret`.
    pub root_caveats: Vec<Caveat>,
    /// Optional algorithm-tagged HMAC algorithm (`None` = legacy `sha256`;
    /// `Some("sha384")` / `Some("sha512")` for CNSA 2.0 #10521 Phase 3).
    /// Committed inside the canonical CBOR when `Some` so an attacker cannot
    /// downgrade or strip the MAC algorithm without invalidating `root_sig`.
    pub mac_alg: Option<String>,
}

impl RootBlock {
    /// Canonical, domain-separated CBOR bytes for signing + HMAC anchoring.
    ///
    /// # Errors
    /// Propagates a CBOR encoding error (unreachable for the fixed shape).
    fn canonical_cbor(&self) -> Result<Vec<u8>> {
        let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
        map.insert(KEY_DOMAIN, ciborium::Value::Text(DOMAIN_ROOT.to_string()));
        map.insert(KEY_V, ciborium::Value::Integer(i64::from(self.v).into()));
        map.insert(KEY_ISSUER, ciborium::Value::Text(self.issuer.clone()));
        map.insert(KEY_ROOT_ID, ciborium::Value::Text(self.root_id.clone()));
        map.insert(
            KEY_ROOT_CAVEATS,
            ciborium::Value::Array(self.root_caveats.iter().map(Caveat::to_value).collect()),
        );
        if let Some(alg) = &self.mac_alg {
            map.insert(KEY_MAC_ALG, ciborium::Value::Text(alg.clone()));
        }
        // BTreeMap iteration is lexicographic key order — canonical.
        let entries: Vec<(ciborium::Value, ciborium::Value)> = map
            .into_iter()
            .map(|(k, val)| (ciborium::Value::Text(k.to_string()), val))
            .collect();
        let mut out = Vec::with_capacity(128);
        ciborium::ser::into_writer(&ciborium::Value::Map(entries), &mut out)
            .context("capability: encode root block")?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// CapabilityToken — the wire object
// ---------------------------------------------------------------------------

/// A stateless macaroon capability token.
///
/// `Debug` is implemented manually (below) to REDACT `root_sig` and
/// `tag`: the token is a BEARER credential and now rides inside
/// `CallerContext` (whose `Debug` is derived), so a debug-logged
/// request context must never emit enough bytes to reconstruct a
/// presentable token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityToken {
    /// Envelope version (== [`CAPABILITY_VERSION`]).
    pub v: u16,
    /// Issuer id (attribution).
    pub issuer: String,
    /// Unique root grant id.
    pub root_id: String,
    /// Caveats bound at mint under `root_secret`.
    pub root_caveats: Vec<Caveat>,
    /// Ed25519 signature over the [`RootBlock`] canonical CBOR — ATTRIBUTION
    /// ONLY (confers no authority; `root_secret` is the mint gate).
    pub root_sig: Vec<u8>,
    /// Attenuation caveats appended keyless via [`attenuate`].
    pub ext_caveats: Vec<Caveat>,
    /// The HMAC chain tag authenticating the whole token.
    pub tag: Vec<u8>,
    /// Optional algorithm-tagged HMAC identifier (`None` = legacy `HMAC-SHA256`;
    /// `Some("sha384")` / `Some("sha512")` for CNSA 2.0 #10521 Phase 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_alg: Option<String>,
}

impl std::fmt::Debug for CapabilityToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the authenticating bytes — a bearer token in a
        // debug log is a credential leak (mirrors `IssuerConfig`'s
        // `root_secret` redaction).
        f.debug_struct("CapabilityToken")
            .field("v", &self.v)
            .field("issuer", &self.issuer)
            .field("root_id", &self.root_id)
            .field("root_caveats", &self.root_caveats)
            .field("root_sig", &crate::REDACTED_PLACEHOLDER)
            .field("ext_caveats", &self.ext_caveats)
            .field("tag", &crate::REDACTED_PLACEHOLDER)
            .field("mac_alg", &self.mac_alg)
            .finish()
    }
}

impl CapabilityToken {
    /// The root block view of this token.
    #[must_use]
    fn root_block(&self) -> RootBlock {
        RootBlock {
            v: self.v,
            issuer: self.issuer.clone(),
            root_id: self.root_id.clone(),
            root_caveats: self.root_caveats.clone(),
            mac_alg: self.mac_alg.clone(),
        }
    }

    /// Resolve the token's declared [`crate::identity::hash_alg::HashAlgorithm`].
    /// `None` maps to legacy [`HashAlgorithm::Sha256`]; unknown tags fail closed.
    ///
    /// # Errors
    /// [`CapReject::Malformed`] on an unrecognised `mac_alg` string.
    pub fn resolved_mac_algorithm(
        &self,
    ) -> std::result::Result<crate::identity::hash_alg::HashAlgorithm, CapReject> {
        match self.mac_alg.as_deref() {
            None => Ok(crate::identity::hash_alg::HashAlgorithm::Sha256),
            Some(name) => crate::identity::hash_alg::HashAlgorithm::from_name(name)
                .ok_or(CapReject::Malformed),
        }
    }

    /// Encode to the `cap1:<base64url-no-pad>` wire form.
    ///
    /// # Errors
    /// Propagates a CBOR encoding error.
    pub fn to_wire(&self) -> Result<String> {
        let mut buf = Vec::with_capacity(256);
        ciborium::ser::into_writer(self, &mut buf).context("capability: encode token")?;
        Ok(format!(
            "{TOKEN_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
        ))
    }

    /// Parse from the `cap1:<base64url-no-pad>` wire form. Fails closed
    /// ([`CapReject::Malformed`]) on a missing prefix, oversize payload, bad
    /// base64, bad CBOR, or an unknown caveat variant (fail-closed on
    /// forward-incompatible tokens).
    ///
    /// # Errors
    /// [`CapReject::Malformed`] on any structural problem.
    pub fn from_wire(s: &str) -> std::result::Result<Self, CapReject> {
        let b64 = s.strip_prefix(TOKEN_PREFIX).ok_or(CapReject::Malformed)?;
        if b64.len() > MAX_TOKEN_B64_LEN {
            return Err(CapReject::Malformed);
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| CapReject::Malformed)?;
        ciborium::de::from_reader(&bytes[..]).map_err(|_| CapReject::Malformed)
    }
}

// ---------------------------------------------------------------------------
// CapReject — the fail-closed verify verdict
// ---------------------------------------------------------------------------

/// Why a token was rejected. Every non-`Ok` outcome leaves the base gate
/// decision UNCHANGED (fail-closed) and is auditable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapReject {
    /// Envelope version is not [`CAPABILITY_VERSION`].
    UnsupportedVersion,
    /// Issuer is not in the closed allowlist.
    UnknownIssuer,
    /// The issuer Ed25519 attribution signature did not verify.
    BadRootSig,
    /// The recomputed HMAC chain tag did not match (tamper / reorder /
    /// forge-by-removal / wrong `root_secret`).
    BadChain,
    /// A time caveat rejected the request: token expired.
    Expired,
    /// A time caveat rejected the request: not yet valid.
    NotYetValid,
    /// A first-party caveat (or the issuer ceiling) rejected the request. The
    /// static reason names which predicate failed.
    Caveat(&'static str),
    /// The token could not be parsed / re-encoded.
    Malformed,
}

impl std::fmt::Display for CapReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapReject::UnsupportedVersion => write!(f, "unsupported capability version"),
            CapReject::UnknownIssuer => write!(f, "unknown capability issuer"),
            CapReject::BadRootSig => write!(f, "bad capability root signature"),
            CapReject::BadChain => write!(f, "bad capability caveat chain"),
            CapReject::Expired => write!(f, "capability expired"),
            CapReject::NotYetValid => write!(f, "capability not yet valid"),
            CapReject::Caveat(reason) => write!(f, "capability caveat unmet: {reason}"),
            CapReject::Malformed => write!(f, "malformed capability token"),
        }
    }
}

impl std::error::Error for CapReject {}

/// Machine label for a reject, for audit rows (single site each — no literal
/// duplication across production paths).
impl CapReject {
    /// A stable snake_case code for audit rows.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            CapReject::UnsupportedVersion => "unsupported_version",
            CapReject::UnknownIssuer => "unknown_issuer",
            CapReject::BadRootSig => "bad_root_sig",
            CapReject::BadChain => "bad_chain",
            CapReject::Expired => "expired",
            CapReject::NotYetValid => "not_yet_valid",
            CapReject::Caveat(_) => "caveat",
            CapReject::Malformed => "malformed",
        }
    }
}

// ---------------------------------------------------------------------------
// CapRequest / VerifiedGrant — verify input & output
// ---------------------------------------------------------------------------

/// The in-flight operation a token is asked to authorise.
#[derive(Debug, Clone)]
pub struct CapRequest {
    /// Coarse governance action name (mapped via [`op_level_of`]).
    pub action: String,
    /// Target namespace.
    pub namespace: String,
    /// The effective principal the request runs as (bound by
    /// [`Caveat::Agent`] — see the impersonation-seam note on [`verify`]).
    pub agent_id: String,
    /// Current unix-seconds time (for the time caveats).
    pub now: i64,
}

/// A successfully verified grant. `op_level` is the effective granted level
/// after clamping to the issuer ceiling; `namespace_prefix` is the most
/// specific namespace constraint that held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    /// The authorising token's root id (for the audit row).
    pub root_id: String,
    /// The issuer id (for the audit row).
    pub issuer: String,
    /// Effective granted op level (clamped to the issuer ceiling).
    pub op_level: OpLevel,
    /// Effective namespace prefix that authorised the request.
    pub namespace_prefix: String,
}

// ---------------------------------------------------------------------------
// mint / attenuate — construction
// ---------------------------------------------------------------------------

fn hmac_with_alg(
    alg: crate::identity::hash_alg::HashAlgorithm,
    key: &[u8],
    data: &[u8],
) -> Vec<u8> {
    alg.hmac_bytes(key, data)
}

/// Mint a fresh root capability token given the issuer's mint `root_secret`
/// using the default legacy `HMAC-SHA256` (`mac_alg: None`, byte-identical
/// to v1.0.0 `cap1:` wire tokens).
///
/// # Errors
/// Propagates a CBOR encoding error while building the root block.
pub fn mint_with_secret(
    issuer_key: &SigningKey,
    root_secret: &[u8],
    issuer: &str,
    root_id: &str,
    root_caveats: Vec<Caveat>,
) -> Result<CapabilityToken> {
    mint_with_secret_internal(issuer_key, root_secret, issuer, root_id, root_caveats, None)
}

/// `#10521` Phase 3 — mint a fresh root capability token with an explicit
/// algorithm-tagged HMAC (`Sha256`, `Sha384`, or `Sha512`) committed inside
/// the signed [`RootBlock`] CBOR.
///
/// # Errors
/// Propagates a CBOR encoding error or missing-expiry rejection.
pub fn mint_with_secret_and_alg(
    issuer_key: &SigningKey,
    root_secret: &[u8],
    issuer: &str,
    root_id: &str,
    root_caveats: Vec<Caveat>,
    mac_alg: crate::identity::hash_alg::HashAlgorithm,
) -> Result<CapabilityToken> {
    mint_with_secret_internal(
        issuer_key,
        root_secret,
        issuer,
        root_id,
        root_caveats,
        Some(mac_alg),
    )
}

fn mint_with_secret_internal(
    issuer_key: &SigningKey,
    root_secret: &[u8],
    issuer: &str,
    root_id: &str,
    root_caveats: Vec<Caveat>,
    explicit_alg: Option<crate::identity::hash_alg::HashAlgorithm>,
) -> Result<CapabilityToken> {
    // #10830 (`SEC-P2-3`) — refuse to mint an unbounded (immortal) macaroon
    // lacking a `Caveat::ExpiresAt` bound.
    if !caveats_have_expiry(&root_caveats) {
        anyhow::bail!("capability token requires at least one Caveat::ExpiresAt");
    }
    let alg = explicit_alg.unwrap_or(crate::identity::hash_alg::HashAlgorithm::Sha256);
    let mac_alg = explicit_alg.map(|a| a.as_str().to_string());
    let root = RootBlock {
        v: CAPABILITY_VERSION,
        issuer: issuer.to_string(),
        root_id: root_id.to_string(),
        root_caveats: root_caveats.clone(),
        mac_alg: mac_alg.clone(),
    };
    let root_bytes = root.canonical_cbor()?;
    let root_sig = issuer_key.sign(&root_bytes).to_bytes().to_vec();
    let tag = hmac_with_alg(alg, root_secret, &root_bytes);
    Ok(CapabilityToken {
        v: CAPABILITY_VERSION,
        issuer: issuer.to_string(),
        root_id: root_id.to_string(),
        root_caveats,
        root_sig,
        ext_caveats: Vec::new(),
        tag,
        mac_alg,
    })
}

/// Attenuate a token by appending `caveat`. **Keyless** (needs only the
/// current tag, not `root_secret`) and **append-only** — the returned token
/// is strictly narrower than `token`. Preserves the token's `mac_alg`.
///
/// # Errors
/// Propagates a CBOR encoding error or an unrecognised `mac_alg`.
pub fn attenuate(token: &CapabilityToken, caveat: Caveat) -> Result<CapabilityToken> {
    let alg = token
        .resolved_mac_algorithm()
        .map_err(|e| anyhow::anyhow!("capability attenuate: {e}"))?;
    let cav_bytes = caveat.canonical_cbor()?;
    let new_tag = hmac_with_alg(alg, &token.tag, &cav_bytes);
    let mut out = token.clone();
    out.ext_caveats.push(caveat);
    out.tag = new_tag;
    Ok(out)
}

// ---------------------------------------------------------------------------
// verify — the fail-closed authority check (steps 1–7)
// ---------------------------------------------------------------------------

/// Verify a token against `cfg` and the in-flight `req`, returning the
/// effective [`VerifiedGrant`] on success or a fail-closed [`CapReject`].
///
/// Steps: (1) version; (2) known variants (guaranteed by
/// [`CapabilityToken::from_wire`]); (3) resolve issuer pubkey via the closed
/// allowlist; (4) `verify_strict` the root signature (attribution); (5)
/// recompute the HMAC-SHA256 caveat chain from `root_secret` and
/// constant-time compare against `token.tag`; (6) enforce every caveat
/// (`root_caveats` then `ext_caveats`) against `req`; (7) clamp to the issuer
/// ceiling and assert the request op ⊆ the granted op.
///
/// **Impersonation seam.** A [`Caveat::Agent`] binds against `req.agent_id`,
/// which callers MUST set to the *effective principal* the request runs as
/// (the same identity the coarse gate authorises), NOT a caller-supplied
/// label — otherwise a token scoped to agent A could be presented on a
/// request effectively running as B. The wiring layer is responsible for
/// passing the effective principal here.
///
/// # Errors
/// Returns the specific [`CapReject`] for the first failing step.
pub fn verify(
    token: &CapabilityToken,
    cfg: &CapabilityConfig,
    req: &CapRequest,
) -> std::result::Result<VerifiedGrant, CapReject> {
    verify_with_min_mac_alg(
        token,
        cfg,
        req,
        crate::identity::hash_alg::HashAlgorithm::Sha256,
    )
}

/// `#10521` Phase 3 — verify a capability token while enforcing a minimum
/// [`crate::identity::hash_alg::HashAlgorithm`] floor (`min_mac_alg`, e.g.
/// `HashAlgorithm::Sha384` in CNSA 2.0 deployments).
///
/// # Errors
/// Returns [`CapReject`] fail-closed if the token's MAC algorithm is unknown,
/// weaker than `min_mac_alg`, or fails any cryptographic/caveat check.
pub fn verify_with_min_mac_alg(
    token: &CapabilityToken,
    cfg: &CapabilityConfig,
    req: &CapRequest,
    min_mac_alg: crate::identity::hash_alg::HashAlgorithm,
) -> std::result::Result<VerifiedGrant, CapReject> {
    // 1. version — fail closed on v=2/unknown.
    if token.v != CAPABILITY_VERSION {
        return Err(CapReject::UnsupportedVersion);
    }
    let alg = token.resolved_mac_algorithm()?;
    if alg < min_mac_alg {
        return Err(CapReject::BadChain);
    }

    // 3. issuer pubkey via the CLOSED allowlist (never the agent registry).
    let issuer_cfg = cfg
        .issuers
        .get(&token.issuer)
        .ok_or(CapReject::UnknownIssuer)?;
    let pubkey =
        resolve_capability_issuer_pubkey(cfg, &token.issuer).ok_or(CapReject::UnknownIssuer)?;

    // 4. verify_strict the root signature (attribution).
    let root_bytes = token
        .root_block()
        .canonical_cbor()
        .map_err(|_| CapReject::Malformed)?;
    let sig_arr: [u8; 64] = token
        .root_sig
        .as_slice()
        .try_into()
        .map_err(|_| CapReject::BadRootSig)?;
    pubkey
        .verify_strict(&root_bytes, &Signature::from_bytes(&sig_arr))
        .map_err(|_| CapReject::BadRootSig)?;

    // 5. recompute the HMAC chain from root_secret + fold ext_caveats.
    let mut tag = hmac_with_alg(alg, &issuer_cfg.root_secret, &root_bytes);
    for c in &token.ext_caveats {
        let cav = c.canonical_cbor().map_err(|_| CapReject::Malformed)?;
        tag = hmac_with_alg(alg, &tag, &cav);
    }
    if tag.ct_eq(&token.tag).unwrap_u8() != 1 {
        return Err(CapReject::BadChain);
    }

    // 6. per-caveat enforcement (AND semantics) over root ++ ext caveats.
    let req_op = op_level_of(&req.action);
    // Start permissive; each OpCeiling / NamespacePrefix narrows.
    let mut op_ceiling = OpLevel::Admin;
    let mut ns_prefix: Option<String> = None;
    let mut has_expiry = false;

    for c in token.root_caveats.iter().chain(token.ext_caveats.iter()) {
        match c {
            Caveat::NamespacePrefix(p) => {
                if !namespace_under(&req.namespace, p) {
                    return Err(CapReject::Caveat(NAMESPACE_PREFIX_LABEL));
                }
                // Track the most specific (longest) prefix that held.
                if ns_prefix.as_ref().is_none_or(|cur| p.len() > cur.len()) {
                    ns_prefix = Some(p.clone());
                }
            }
            Caveat::OpCeiling(l) => {
                let fits = ai_memory_core::trust_kernel::quorum_and_cap::op_level_fits_ceiling(
                    u8::try_from(req_op.wire_ord()).unwrap_or(u8::MAX),
                    u8::try_from(l.wire_ord()).unwrap_or(0),
                    u8::MAX,
                );
                if !fits {
                    return Err(CapReject::Caveat("op_ceiling"));
                }
                op_ceiling = op_ceiling.min(*l);
            }
            Caveat::Action(a) => {
                if !ai_memory_core::trust_kernel::quorum_and_cap::attenuate_caveat_step(
                    true,
                    req.action == *a,
                ) {
                    return Err(CapReject::Caveat("action"));
                }
            }
            Caveat::Agent(a) => {
                if !ai_memory_core::trust_kernel::quorum_and_cap::attenuate_caveat_step(
                    true,
                    req.agent_id == *a,
                ) {
                    return Err(CapReject::Caveat("agent"));
                }
            }
            Caveat::ExpiresAt(t) => {
                has_expiry = true;
                if !ai_memory_core::trust_kernel::quorum_and_cap::attenuate_caveat_step(
                    true,
                    req.now <= *t,
                ) {
                    return Err(CapReject::Expired);
                }
            }
            Caveat::NotBefore(t) => {
                if !ai_memory_core::trust_kernel::quorum_and_cap::attenuate_caveat_step(
                    true,
                    req.now >= *t,
                ) {
                    return Err(CapReject::NotYetValid);
                }
            }
        }
    }

    // #10830 (`SEC-P2-3`) — every verified macaroon MUST carry at least one
    // `Caveat::ExpiresAt` bound (fail closed on unbounded legacy/crafted tokens).
    if !ai_memory_core::trust_kernel::quorum_and_cap::attenuate_caveat_step(true, has_expiry) {
        return Err(CapReject::Caveat(crate::models::field_names::EXPIRES_AT));
    }

    // 7. issuer ceiling ∩ clamp. The request op must fit under BOTH the
    // caveat-accumulated ceiling AND the issuer's configured max — delegated
    // directly to the Kani/Lean-proved `op_level_fits_ceiling` kernel (#10874).
    if !ai_memory_core::trust_kernel::quorum_and_cap::op_level_fits_ceiling(
        u8::try_from(req_op.wire_ord()).unwrap_or(u8::MAX),
        u8::try_from(op_ceiling.wire_ord()).unwrap_or(0),
        u8::try_from(issuer_cfg.max_op.wire_ord()).unwrap_or(0),
    ) {
        return Err(CapReject::Caveat("issuer_ceiling"));
    }
    if let Some(issuer_ns) = issuer_cfg.namespace_prefix.as_ref() {
        if !namespace_under(&req.namespace, issuer_ns) {
            return Err(CapReject::Caveat("issuer_namespace"));
        }
        if ns_prefix
            .as_ref()
            .is_none_or(|cur| issuer_ns.len() > cur.len())
        {
            ns_prefix = Some(issuer_ns.clone());
        }
    }

    let effective_op = op_ceiling.min(issuer_cfg.max_op);

    Ok(VerifiedGrant {
        root_id: token.root_id.clone(),
        issuer: token.issuer.clone(),
        op_level: effective_op,
        namespace_prefix: ns_prefix.unwrap_or_default(),
    })
}

/// Whether `namespace` is `prefix` itself or a `/`-delimited descendant.
///
/// Delegates directly to the Kani/Lean-proved Trust Kernel predicate
/// (`namespace_subtree_contains_bytes`), rejecting empty `prefix == ""`
/// fail-closed with zero heap allocation (#10874 audit).
#[must_use]
fn namespace_under(namespace: &str, prefix: &str) -> bool {
    ai_memory_core::trust_kernel::visibility_iso::namespace_subtree_contains_bytes(
        prefix.as_bytes(),
        namespace.as_bytes(),
    )
}
