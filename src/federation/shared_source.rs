// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10059 — the one shared source of the federation peer list and of the
//! outbound scope under the enterprise-federation posture (3-agent vote
//! (71472661) V2-10059, option A).
//!
//! Before this module the peer list existed only as the `serve --quorum-peers`
//! argument, so a fresh `doctor --posture enterprise-federation` process could
//! not see it and check #23 could never pass. Under the posture both the
//! daemon and a fresh doctor now read the same two keys of the existing
//! federation env family through ONE parse function,
//! [`BoundFederationSource::from_values`]:
//!
//! * [`PEERS_ENV`] (`AI_MEMORY_FED_QUORUM_PEERS`): the comma-separated https
//!   peer URLs, split by [`canonical_peer_list`], the same splitter applied to
//!   the `--quorum-peers` value when the two are compared;
//! * `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`: the per-peer outbound scope
//!   (unchanged contract, `super::outbound_scope`).
//!
//! The daemon is bound to the source: [`resolve_with`] returns
//! [`ServePeerSet::Bound`] only when the `--quorum-peers` value names exactly
//! the source's peers, and `serve` builds its federation config from the bound
//! value. A [`BoundFederationSource`] has private fields and no other
//! constructor, so a posture daemon cannot federate with a peer set the doctor
//! did not judge. Outside the posture nothing changes: the flag alone is used
//! ([`ServePeerSet::Unbound`]), and a fresh doctor fails check #23 with
//! [`SharedSourceError::PostureAbsent`].
//!
//! The source proves the BOOT configuration: an edit after boot applies only
//! after a restart. The daemon logs [`BoundFederationSource::digest_line`] at
//! boot and the doctor prints the same digest, so an edit is detectable.
//!
//! #10065 — the digest and the flag comparison take one canonical value,
//! [`BindingKey`], built only by its constructor. It holds exactly what the
//! daemon acts on, per peer: the URL it dials ([`BindingUrl`]: the push URL in
//! the URL parser's form, so scheme and host fold case and userinfo and path
//! keep it), the outbound patterns as a sorted, de-duplicated set (`None` for
//! deny), and the `peer_ids` that select the pull scope, as a sorted set. Two
//! sources have one digest if and only if they dial the same URLs and serve
//! the same push and pull scopes. The digest is SHA-256 over that key; it is
//! printed as hex only, so no URL or credential is ever shown.

use super::outbound_scope::{
    self as scope, OutboundScopeConfigEntry, OutboundScopeConfigError, PeerOutboundScope,
};
use crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;

/// The shared peer list key: comma-separated https peer URLs, the same value
/// `serve --quorum-peers` takes.
pub const PEERS_ENV: &str = "AI_MEMORY_FED_QUORUM_PEERS";

/// Largest accepted [`PEERS_ENV`] value, in bytes.
pub const MAX_PEERS_ENV_BYTES: usize = 64 * 1024;

/// Most peers [`PEERS_ENV`] may name.
pub const MAX_PEERS: usize = 256;

/// The long name of the `serve` peer-list flag; the clap definition
/// (`daemon_runtime::ServeArgs::quorum_peers`) takes it from here.
pub const SERVE_PEERS_FLAG: &str = "quorum-peers";

/// The long name of the `sync-daemon` peer-list flag; the clap definition
/// (`cli::sync::SyncDaemonArgs::peers`) takes it from here.
pub const SYNC_DAEMON_PEERS_FLAG: &str = "peers";

/// Domain separator of the source digest (version 2 of its input layout:
/// dialled URL, pattern set and pull-side peer ids, #10065).
const DIGEST_DOMAIN: &[u8] = b"ai-memory/federation-shared-source/v2\n";

/// Digest input tag of a denied (unscoped) peer.
const DIGEST_TAG_DENY: u8 = 0;

/// Digest input tag of a peer with namespace patterns.
const DIGEST_TAG_NAMESPACES: u8 = 1;

/// The fix every peer-list refusal names (rendered through [`fmt::Display`]
/// so the flag names come from the same constants as the clap definitions).
struct PeersFix;

impl fmt::Display for PeersFix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "set it to the comma-separated https peer URLs (the exact --{SERVE_PEERS_FLAG} / \
             --{SYNC_DAEMON_PEERS_FLAG} value) and restart"
        )
    }
}

const PEERS_FIX: PeersFix = PeersFix;

/// Split peer list items on `,`, trim each part and drop empty parts. The one
/// splitter for both the [`PEERS_ENV`] value and the daemon's peer flag value
/// when the two are compared.
#[must_use]
pub fn canonical_peer_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .flat_map(|item| item.split(','))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// Why the shared source does not bind (serve refuses, doctor FAILs check 23).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharedSourceError {
    /// The posture signal is not armed; the source binds only under it.
    PostureAbsent,
    /// [`PEERS_ENV`] is not set.
    Absent,
    /// [`PEERS_ENV`] is not valid UTF-8.
    NotUnicode,
    /// [`PEERS_ENV`] is over [`MAX_PEERS_ENV_BYTES`] or [`MAX_PEERS`].
    TooLarge,
    /// [`PEERS_ENV`] names no peer.
    Empty,
    /// A peer entry is not a usable https URL, or is listed twice. The reason
    /// names the peer by origin only.
    Malformed(String),
    /// The outbound scope value is refused.
    Scope(OutboundScopeConfigError),
    /// An outbound scope key (a stable peer id) names no peer of the list.
    UnknownScopeKey(String),
    /// The daemon's peer flag names a different set of dialled URLs from the
    /// source.
    Divergent {
        /// The long name of the flag that diverged ([`SERVE_PEERS_FLAG`] or
        /// [`SYNC_DAEMON_PEERS_FLAG`]).
        flag_name: &'static str,
        /// Peers the flag names.
        flag: usize,
        /// Peers the source names.
        source: usize,
    },
}

impl fmt::Display for SharedSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PostureAbsent => write!(
                f,
                "{ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE} is not armed: the federation peer \
                 list and outbound scope bind to {PEERS_ENV} only under the enterprise-federation \
                 posture; arm it, set {PEERS_ENV} and restart"
            ),
            Self::Absent => write!(
                f,
                "{PEERS_ENV} is not set: under the enterprise-federation posture the peer list is \
                 read from it; {PEERS_FIX}"
            ),
            Self::NotUnicode => write!(f, "{PEERS_ENV} is not valid UTF-8; {PEERS_FIX}"),
            Self::TooLarge => write!(
                f,
                "{PEERS_ENV} is over {MAX_PEERS_ENV_BYTES} bytes or {MAX_PEERS} peers; {PEERS_FIX}"
            ),
            Self::Empty => write!(f, "{PEERS_ENV} names no peer; {PEERS_FIX}"),
            Self::Malformed(reason) => write!(f, "{PEERS_ENV}: {reason}; {PEERS_FIX}"),
            Self::Scope(e) => write!(f, "{e}"),
            Self::UnknownScopeKey(id) => write!(
                f,
                "{}: key {id} names no peer of {PEERS_ENV}; list the peer there or remove the \
                 key, then restart",
                scope::OUTBOUND_SCOPE_ENV
            ),
            Self::Divergent {
                flag_name,
                flag,
                source,
            } => write!(
                f,
                "--{flag_name} names {flag} peer(s) that differ from the {source} peer(s) of \
                 {PEERS_ENV}: under the enterprise-federation posture the daemon federates only \
                 with that key's peers; set --{flag_name} to exactly the {PEERS_ENV} value and \
                 restart"
            ),
        }
    }
}

impl std::error::Error for SharedSourceError {}

/// The URL the daemon dials for one peer: the peer URL with its trailing
/// slashes trimmed and the push path appended (as `peer::build` forms it),
/// in the URL parser's serialisation (the form the HTTP client sends:
/// scheme and host lowercased, a default port dropped, userinfo and path
/// as written). Private field; the only constructor is [`Self::new`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingUrl(String);

impl BindingUrl {
    /// The dialled URL of the peer URL `raw`.
    ///
    /// # Errors
    ///
    /// [`SharedSourceError::Malformed`], naming the peer by origin and path
    /// only, when the push URL does not parse.
    pub fn new(raw: &str) -> Result<Self, SharedSourceError> {
        let trimmed = raw.trim_end_matches('/');
        let push = format!("{trimmed}{}", super::peer::SYNC_PUSH_PATH);
        reqwest::Url::parse(&push)
            .map(|url| Self(url.into()))
            .map_err(|_| {
                SharedSourceError::Malformed(format!(
                    "peer {} is not a URL",
                    crate::url_display::url_origin_and_path(raw)
                ))
            })
    }
}

impl fmt::Debug for BindingUrl {
    /// Origin and path only: the URL may carry a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("BindingUrl")
            .field(&crate::url_display::url_origin_and_path(&self.0))
            .finish()
    }
}

/// What the daemon serves one peer: the outbound patterns as a sorted,
/// de-duplicated set (`None` = denied) and the pull-side `peer_ids` as a
/// sorted set.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PeerBinding {
    patterns: Option<BTreeSet<String>>,
    peer_ids: BTreeSet<String>,
}

/// The canonical binding of a shared source: per dialled URL, what the
/// daemon serves that peer. The digest and the flag comparison take only
/// this value. Private field; the only constructor is [`Self::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingKey {
    peers: BTreeMap<BindingUrl, PeerBinding>,
}

impl BindingKey {
    /// The key of `peers` (already scheme-validated, unique by stable id)
    /// under the parsed scope `entries` (keyed by stable peer id).
    ///
    /// # Errors
    ///
    /// [`SharedSourceError::Malformed`] when a peer URL does not parse or two
    /// peers dial the same URL.
    fn new(
        peers: &[String],
        entries: &BTreeMap<String, OutboundScopeConfigEntry>,
    ) -> Result<Self, SharedSourceError> {
        let mut out = BTreeMap::new();
        for peer in peers {
            let url = BindingUrl::new(peer)?;
            let binding = match entries.get(&super::peer::stable_peer_id(peer)) {
                None => PeerBinding {
                    patterns: None,
                    peer_ids: BTreeSet::new(),
                },
                Some(entry) => PeerBinding {
                    patterns: match &entry.scope {
                        PeerOutboundScope::Deny => None,
                        PeerOutboundScope::Namespaces(list) => Some(list.iter().cloned().collect()),
                    },
                    peer_ids: entry.peer_ids.iter().cloned().collect(),
                },
            };
            if out.insert(url, binding).is_some() {
                return Err(SharedSourceError::Malformed(format!(
                    "peer {} is listed twice",
                    crate::url_display::url_origin_and_path(peer)
                )));
            }
        }
        Ok(Self { peers: out })
    }

    /// SHA-256 over the domain, then per dialled URL in sorted order: the
    /// URL, a tag, the pattern set and the peer id set, every string and
    /// every count length-prefixed (so no two keys share an input).
    fn digest(&self) -> String {
        use sha2::Digest as _;
        // A length always fits u64 on every supported target; saturate
        // rather than truncate if it ever did not (per PERF-07).
        fn count(hasher: &mut sha2::Sha256, len: usize) {
            hasher.update(u64::try_from(len).unwrap_or(u64::MAX).to_le_bytes());
        }
        fn put(hasher: &mut sha2::Sha256, bytes: &[u8]) {
            count(hasher, bytes.len());
            hasher.update(bytes);
        }
        let mut hasher = sha2::Sha256::new();
        hasher.update(DIGEST_DOMAIN);
        for (url, binding) in &self.peers {
            put(&mut hasher, url.0.as_bytes());
            match &binding.patterns {
                Some(patterns) => {
                    hasher.update([DIGEST_TAG_NAMESPACES]);
                    count(&mut hasher, patterns.len());
                    for pattern in patterns {
                        put(&mut hasher, pattern.as_bytes());
                    }
                }
                None => hasher.update([DIGEST_TAG_DENY]),
            }
            count(&mut hasher, binding.peer_ids.len());
            for id in &binding.peer_ids {
                put(&mut hasher, id.as_bytes());
            }
        }
        hex::encode(hasher.finalize())
    }
}

/// The peer list and outbound scope a posture daemon federates with, as the
/// shared source names them. Private fields; the only constructor is
/// [`Self::from_values`] (and its env reader [`Self::load`]), so holding one
/// means the source parsed, every scope key names a listed peer, and the
/// digest is of exactly its [`BindingKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct BoundFederationSource {
    peers: Vec<String>,
    scopes: BTreeMap<String, PeerOutboundScope>,
    key: BindingKey,
    digest: String,
}

impl fmt::Debug for BoundFederationSource {
    /// Peer count and digest only: a peer URL may carry a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundFederationSource")
            .field("peers", &self.peers.len())
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl BoundFederationSource {
    /// THE parse function of the shared source, called by `serve`,
    /// `sync-daemon` and a fresh doctor: `peers_raw` is the [`PEERS_ENV`]
    /// value and `scope_raw` the outbound scope value (`None` = unset).
    ///
    /// # Errors
    ///
    /// The [`SharedSourceError`] for an absent, non-UTF-8, oversized, empty
    /// or malformed peer list, a refused scope value, or a scope key that
    /// names no listed peer.
    pub fn from_values(
        peers_raw: Option<OsString>,
        scope_raw: Option<OsString>,
    ) -> Result<Self, SharedSourceError> {
        let raw = peers_raw
            .ok_or(SharedSourceError::Absent)?
            .into_string()
            .map_err(|_| SharedSourceError::NotUnicode)?;
        if raw.len() > MAX_PEERS_ENV_BYTES {
            return Err(SharedSourceError::TooLarge);
        }
        let peers = canonical_peer_list(std::slice::from_ref(&raw));
        if peers.is_empty() {
            return Err(SharedSourceError::Empty);
        }
        if peers.len() > MAX_PEERS {
            return Err(SharedSourceError::TooLarge);
        }
        let mut ids = BTreeSet::new();
        for peer in &peers {
            crate::tls::validate_peer_url_scheme(peer).map_err(SharedSourceError::Malformed)?;
            if !ids.insert(super::peer::stable_peer_id(peer)) {
                return Err(SharedSourceError::Malformed(format!(
                    "peer {} is listed twice",
                    crate::url_display::url_origin_and_path(peer)
                )));
            }
        }
        let entries = match scope_raw {
            None => BTreeMap::new(),
            Some(value) => {
                let text = value
                    .into_string()
                    .map_err(|_| SharedSourceError::Scope(OutboundScopeConfigError::NotUnicode))?;
                scope::parse_entries(&text).map_err(SharedSourceError::Scope)?
            }
        };
        if let Some(key) = entries.keys().find(|key| !ids.contains(*key)) {
            return Err(SharedSourceError::UnknownScopeKey(key.clone()));
        }
        let key = BindingKey::new(&peers, &entries)?;
        let digest = key.digest();
        let scopes = entries
            .into_iter()
            .map(|(id, entry)| (id, entry.scope))
            .collect();
        Ok(Self {
            peers,
            scopes,
            key,
            digest,
        })
    }

    /// [`Self::from_values`] over this process's environment.
    ///
    /// # Errors
    ///
    /// As [`Self::from_values`].
    pub fn load() -> Result<Self, SharedSourceError> {
        Self::from_values(
            std::env::var_os(PEERS_ENV),
            std::env::var_os(scope::OUTBOUND_SCOPE_ENV),
        )
    }

    /// The peer URLs, in source order, as given (a URL may carry a
    /// credential: never print one; use `url_display`).
    #[must_use]
    pub fn peers(&self) -> &[String] {
        &self.peers
    }

    /// The outbound scope of each listed peer that has one, keyed by stable
    /// peer id; a listed peer without a key is denied.
    #[must_use]
    pub fn scopes(&self) -> &BTreeMap<String, PeerOutboundScope> {
        &self.scopes
    }

    /// The digest as printed by the daemon at boot and by the doctor:
    /// `sha256:<64 hex>`.
    #[must_use]
    pub fn digest_line(&self) -> String {
        format!("sha256:{}", self.digest)
    }
}

/// The peer set a daemon starts federation with.
#[derive(Clone, PartialEq, Eq)]
#[must_use]
pub enum ServePeerSet {
    /// Outside the posture: the flag value, unchanged, and the outbound
    /// scope from its env key as before #10059.
    Unbound(Vec<String>),
    /// Under the posture: the shared source, which the flag matches.
    Bound(BoundFederationSource),
}

impl ServePeerSet {
    /// The peer URLs federation is built from.
    #[must_use]
    pub fn peers(&self) -> &[String] {
        match self {
            Self::Unbound(peers) => peers,
            Self::Bound(source) => source.peers(),
        }
    }
}

impl fmt::Debug for ServePeerSet {
    /// Peer counts and the digest only: a peer URL may carry a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unbound(peers) => f.debug_tuple("Unbound").field(&peers.len()).finish(),
            Self::Bound(source) => f.debug_tuple("Bound").field(source).finish(),
        }
    }
}

/// Bind the daemon's peer list: outside the posture (`posture` false) the
/// flag value unchanged; under it the shared source, which the flag (named
/// `flag_name` in a refusal) must name exactly: the same dialled URLs
/// ([`BindingUrl`]), each once.
///
/// # Errors
///
/// Under the posture, the source's [`SharedSourceError`], or
/// [`SharedSourceError::Divergent`] when the flag differs from it.
pub fn resolve_with(
    posture: bool,
    flag_name: &'static str,
    flag: &[String],
    peers_raw: Option<OsString>,
    scope_raw: Option<OsString>,
) -> Result<ServePeerSet, SharedSourceError> {
    if !posture {
        return Ok(ServePeerSet::Unbound(flag.to_vec()));
    }
    let source = BoundFederationSource::from_values(peers_raw, scope_raw)?;
    let flag_peers = canonical_peer_list(flag);
    let divergent = SharedSourceError::Divergent {
        flag_name,
        flag: flag_peers.len(),
        source: source.key.peers.len(),
    };
    // A flag entry that does not parse dials no source URL: divergent. The
    // list is sorted, not de-duplicated, so a repeated peer diverges too.
    let mut flag_urls = flag_peers
        .iter()
        .map(|url| BindingUrl::new(url))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| divergent.clone())?;
    flag_urls.sort_unstable();
    if !flag_urls.iter().eq(source.key.peers.keys()) {
        return Err(divergent);
    }
    Ok(ServePeerSet::Bound(source))
}

/// [`resolve_with`] over this process's posture signal and environment; the
/// entry `serve` and `sync-daemon` call before federation starts, each with
/// its own flag name ([`SERVE_PEERS_FLAG`], [`SYNC_DAEMON_PEERS_FLAG`]).
///
/// # Errors
///
/// As [`resolve_with`].
pub fn resolve_peers(
    flag_name: &'static str,
    flag: &[String],
) -> Result<ServePeerSet, SharedSourceError> {
    resolve_with(
        crate::enterprise_federation_posture::enterprise_federation_posture_required(),
        flag_name,
        flag,
        std::env::var_os(PEERS_ENV),
        std::env::var_os(scope::OUTBOUND_SCOPE_ENV),
    )
}

/// Pure value-taking implementation of [`load_for_doctor`] so unit tests can
/// exercise the posture-signal gate without mutating process env (#10065 M1).
fn load_for_doctor_from(
    posture_armed: bool,
    peers_raw: Option<OsString>,
    scope_raw: Option<OsString>,
) -> Result<BoundFederationSource, SharedSourceError> {
    if !posture_armed {
        return Err(SharedSourceError::PostureAbsent);
    }
    BoundFederationSource::from_values(peers_raw, scope_raw)
}

/// The shared source as a fresh doctor reads it: the posture signal first
/// (the same one `serve` binds on), then [`BoundFederationSource::load`].
///
/// # Errors
///
/// [`SharedSourceError::PostureAbsent`] when the posture is not armed, else
/// as [`BoundFederationSource::from_values`].
pub fn load_for_doctor() -> Result<BoundFederationSource, SharedSourceError> {
    load_for_doctor_from(
        crate::enterprise_federation_posture::enterprise_federation_posture_required(),
        std::env::var_os(PEERS_ENV),
        std::env::var_os(scope::OUTBOUND_SCOPE_ENV),
    )
}

/// `serve` boot: apply the bound peer set's outbound scope to the built
/// federation config and record its boot rows. [`ServePeerSet::Unbound`] keeps
/// the pre-#10059 path ([`scope::install_for_serve`]); [`ServePeerSet::Bound`]
/// applies the scope the shared source parsed, so the daemon serves exactly
/// what a fresh doctor judges.
///
/// # Errors
///
/// A scope key that names no configured peer, or the unbound path's error.
pub fn install_for_serve(
    config: Option<super::config::FederationConfig>,
    set: &ServePeerSet,
) -> anyhow::Result<Option<super::config::FederationConfig>> {
    let ServePeerSet::Bound(source) = set else {
        return scope::install_for_serve(config);
    };
    let Some(mut cfg) = config else {
        return Ok(None);
    };
    scope::apply(&mut cfg, source.scopes().clone()).map_err(|e| anyhow::anyhow!("{e}"))?;
    scope::record_boot_scopes(
        cfg.peers
            .iter()
            .map(|p| (p.id.as_str(), p.sync_push_url.as_str(), &p.outbound_scope)),
    );
    Ok(Some(cfg))
}

/// `sync-daemon` boot: the scope of each peer URL, in order. Unbound keeps
/// [`scope::sync_daemon_scopes`]; bound resolves the source's own scope map.
///
/// # Errors
///
/// A scope key that names no URL.
pub fn sync_daemon_scopes(
    set: &ServePeerSet,
) -> anyhow::Result<Vec<std::sync::Arc<PeerOutboundScope>>> {
    let ServePeerSet::Bound(source) = set else {
        return scope::sync_daemon_scopes(set.peers());
    };
    let urls = source.peers();
    let scopes =
        scope::resolve_for_urls(urls, source.scopes()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let ids: Vec<String> = urls
        .iter()
        .map(|u| super::peer::stable_peer_id(u))
        .collect();
    scope::record_boot_scopes(
        ids.iter()
            .zip(urls)
            .zip(&scopes)
            .map(|((id, url), s)| (id.as_str(), url.as_str(), s)),
    );
    Ok(scopes.into_iter().map(std::sync::Arc::new).collect())
}

/// The boot line `serve` and `sync-daemon` print when bound: the peer count
/// and the digest a fresh doctor prints for the same source.
#[must_use]
pub fn boot_line(source: &BoundFederationSource) -> String {
    format!(
        "ai-memory: INFO federation shared source bound: {} peer(s), digest {} (#10059)",
        source.peers().len(),
        source.digest_line()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER_A: &str = "https://user:pw@peer-a.example.org:9077/fed";
    const PEER_B: &str = "https://peer-b.example.org:9077";
    const FIX: &str = "set it to the comma-separated https peer URLs (the exact --quorum-peers \
                       / --peers value) and restart";

    fn os(s: &str) -> Option<OsString> {
        Some(OsString::from(s))
    }

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn scope_for(url: &str, patterns: &str) -> String {
        format!(r#"{{"{url}": {{"allowed_namespaces": [{patterns}]}}}}"#)
    }

    fn not_unicode() -> Option<OsString> {
        use std::os::unix::ffi::OsStringExt as _;
        Some(OsString::from_vec(vec![0x66, 0xff, 0x6f]))
    }

    #[test]
    fn canonical_list_splits_trims_and_drops_empty_10059() {
        let cases: [(&[&str], &[&str]); 5] = [
            (&[], &[]),
            (&[""], &[]),
            (&[" , ,"], &[]),
            (&[" a , b,,c "], &["a", "b", "c"]),
            (&["a", "b,c"], &["a", "b", "c"]),
        ];
        for (input, want) in cases {
            assert_eq!(canonical_peer_list(&list(input)), list(want), "{input:?}");
        }
    }

    /// C-5: every degenerate source refuses with its exact text.
    #[test]
    fn degenerate_sources_refuse_with_exact_text_10059() {
        let shown_b = crate::url_display::url_origin_and_path(PEER_B);
        let dup = format!("{PEER_B},{PEER_B}/");
        let too_big = "a".repeat(MAX_PEERS_ENV_BYTES + 1);
        let too_many = vec![PEER_B; MAX_PEERS + 1].join(",");
        let bad_scope = scope::parse("not json").unwrap_err();
        let unknown_id = super::super::peer::stable_peer_id(PEER_A);
        let cases: Vec<(Option<OsString>, Option<OsString>, String)> = vec![
            (
                None,
                None,
                format!(
                    "AI_MEMORY_FED_QUORUM_PEERS is not set: under the enterprise-federation \
                     posture the peer list is read from it; {FIX}"
                ),
            ),
            (
                not_unicode(),
                None,
                format!("AI_MEMORY_FED_QUORUM_PEERS is not valid UTF-8; {FIX}"),
            ),
            (
                os(&too_big),
                None,
                format!("AI_MEMORY_FED_QUORUM_PEERS is over 65536 bytes or 256 peers; {FIX}"),
            ),
            (
                os(&too_many),
                None,
                format!("AI_MEMORY_FED_QUORUM_PEERS is over 65536 bytes or 256 peers; {FIX}"),
            ),
            (
                os(""),
                None,
                format!("AI_MEMORY_FED_QUORUM_PEERS names no peer; {FIX}"),
            ),
            (
                os(" , "),
                None,
                format!("AI_MEMORY_FED_QUORUM_PEERS names no peer; {FIX}"),
            ),
            (
                os(&dup),
                None,
                format!("AI_MEMORY_FED_QUORUM_PEERS: peer {shown_b} is listed twice; {FIX}"),
            ),
            (os(PEER_B), os("not json"), bad_scope.to_string()),
            (
                os(PEER_B),
                not_unicode(),
                OutboundScopeConfigError::NotUnicode.to_string(),
            ),
            (
                os(PEER_B),
                os(&scope_for(PEER_A, r#""ops""#)),
                format!(
                    "AI_MEMORY_FED_PEER_OUTBOUND_SCOPE: key {unknown_id} names no peer of \
                     AI_MEMORY_FED_QUORUM_PEERS; list the peer there or remove the key, then \
                     restart"
                ),
            ),
        ];
        for (peers, scope_raw, want) in cases {
            let err = BoundFederationSource::from_values(peers.clone(), scope_raw).unwrap_err();
            assert_eq!(err.to_string(), want, "{peers:?}");
            assert!(
                !err.to_string().contains("pw"),
                "error must not echo credential"
            );
        }
        // A plaintext or scheme-less peer: the scheme validator's own reason.
        for bad in ["http://peer-b.example.org:9077", "peer-b.example.org:9077"] {
            let reason = crate::tls::validate_peer_url_scheme(bad).unwrap_err();
            assert_eq!(
                BoundFederationSource::from_values(os(bad), None).unwrap_err(),
                SharedSourceError::Malformed(reason),
                "{bad}"
            );
        }
    }

    /// C-6: the digest is stable under order and URL spelling, changes with
    /// any scope edit, and its printed form holds no URL or credential.
    #[test]
    fn digest_tracks_the_source_and_holds_no_secret_10059() {
        let scopes = format!(
            r#"{{"{PEER_A}": {{"allowed_namespaces": ["team/*"]}}, "{PEER_B}": {{"allowed_namespaces": ["ops"]}}}}"#
        );
        let ab = BoundFederationSource::from_values(os(&format!("{PEER_A},{PEER_B}")), os(&scopes))
            .unwrap();
        let ba = BoundFederationSource::from_values(
            os(&format!(" {}/ , {PEER_A}", PEER_B.to_ascii_uppercase())),
            os(&scopes),
        )
        .unwrap();
        assert_eq!(ab.digest_line(), ba.digest_line());
        let line = ab.digest_line();
        assert_eq!(line.len(), "sha256:".len() + 64, "{line}");
        assert!(line.starts_with("sha256:"));
        for secret in ["pw", "user", "peer-a", "example"] {
            assert!(
                !line.contains(secret),
                "digest line must not leak URL or credential"
            );
        }
        let edited = scopes.replace("\"ops\"", "\"ops/*\"");
        let changed =
            BoundFederationSource::from_values(os(&format!("{PEER_A},{PEER_B}")), os(&edited))
                .unwrap();
        assert_ne!(changed.digest_line(), line);
        // A same-length edit changes the digest too: the pattern bytes are
        // hashed, not only their lengths.
        let same_len = scopes.replace("\"ops\"", "\"dev\"");
        let renamed =
            BoundFederationSource::from_values(os(&format!("{PEER_A},{PEER_B}")), os(&same_len))
                .unwrap();
        assert_ne!(renamed.digest_line(), line);
        let deny_b =
            BoundFederationSource::from_values(os(&format!("{PEER_A},{PEER_B}")), None).unwrap();
        assert_ne!(deny_b.digest_line(), line);
        // Pattern boundaries are part of the input: ["a,b"] is not ["a","b"].
        let one =
            BoundFederationSource::from_values(os(PEER_B), os(&scope_for(PEER_B, r#""a,b""#)))
                .unwrap();
        let two =
            BoundFederationSource::from_values(os(PEER_B), os(&scope_for(PEER_B, r#""a","b""#)))
                .unwrap();
        assert_ne!(one.digest_line(), two.digest_line());
    }

    /// C-2, C-8, C-9: posture off keeps the flag; posture on binds the source
    /// and refuses a flag that differs from it.
    #[test]
    fn resolve_binds_under_the_posture_only_10059() {
        let scopes = scope_for(PEER_B, r#""ops""#);
        // C-8: outside the posture the flag is used unchanged, source or not.
        for (peers_raw, flag) in [
            (None, list(&[PEER_B])),
            (os(PEER_A), list(&[PEER_B, " "])),
            (None, list(&[])),
        ] {
            assert_eq!(
                resolve_with(false, SERVE_PEERS_FLAG, &flag, peers_raw, os(&scopes)).unwrap(),
                ServePeerSet::Unbound(flag.clone())
            );
        }
        // C-9: a matching flag binds (order and spelling free).
        let bound = resolve_with(
            true,
            SERVE_PEERS_FLAG,
            &list(&[&format!("{PEER_B}/")]),
            os(PEER_B),
            os(&scopes),
        )
        .unwrap();
        let ServePeerSet::Bound(source) = &bound else {
            panic!("bound expected: {bound:?}");
        };
        assert_eq!(source.peers(), list(&[PEER_B]).as_slice());
        assert_eq!(bound.peers(), list(&[PEER_B]).as_slice());
        // C-2: a flag that differs from the source, or peers with no source.
        let divergent = |flag: usize, source: usize| {
            format!(
                "--quorum-peers names {flag} peer(s) that differ from the {source} peer(s) of \
                 AI_MEMORY_FED_QUORUM_PEERS: under the enterprise-federation posture the daemon \
                 federates only with that key's peers; set --quorum-peers to exactly the \
                 AI_MEMORY_FED_QUORUM_PEERS value and restart"
            )
        };
        let cases: [(Vec<String>, Option<OsString>, String); 4] = [
            (list(&[PEER_A]), os(PEER_B), divergent(1, 1)),
            (list(&[PEER_A, PEER_B]), os(PEER_B), divergent(2, 1)),
            (list(&[]), os(PEER_B), divergent(0, 1)),
            (list(&[PEER_B]), None, SharedSourceError::Absent.to_string()),
        ];
        for (flag, peers_raw, want) in cases {
            let err =
                resolve_with(true, SERVE_PEERS_FLAG, &flag, peers_raw, os(&scopes)).unwrap_err();
            assert_eq!(err.to_string(), want, "{flag:?}");
        }
    }

    /// The source peer of the #10065 tables: userinfo and a path, both with
    /// case that the daemon sends as written.
    const CASED: &str = "https://user:pw@peer-a.example.org:9077/fed";

    /// The binding (sorted patterns or `None` for deny, sorted peer ids) of
    /// the one peer of a source.
    fn only_binding(source: &BoundFederationSource) -> (Option<Vec<&str>>, Vec<&str>) {
        assert_eq!(source.key.peers.len(), 1, "one peer");
        let binding = source.key.peers.values().next().expect("one peer");
        (
            binding
                .patterns
                .as_ref()
                .map(|set| set.iter().map(String::as_str).collect()),
            binding.peer_ids.iter().map(String::as_str).collect(),
        )
    }

    /// #10067: the binding URL is the URL the daemon dials. Scheme and host
    /// fold case (DNS and the URL parser fold them); userinfo and path keep
    /// it. Expected forms are written out, not computed.
    #[test]
    fn binding_url_folds_scheme_and_host_only_10065() {
        let cases: [(&str, &str); 6] = [
            (
                CASED,
                "https://user:pw@peer-a.example.org:9077/fed/api/v1/sync/push",
            ),
            (
                "HTTPS://user:pw@PEER-A.Example.ORG:9077/fed",
                "https://user:pw@peer-a.example.org:9077/fed/api/v1/sync/push",
            ),
            (
                "https://User:pw@peer-a.example.org:9077/fed",
                "https://User:pw@peer-a.example.org:9077/fed/api/v1/sync/push",
            ),
            (
                "https://user:PW@peer-a.example.org:9077/fed",
                "https://user:PW@peer-a.example.org:9077/fed/api/v1/sync/push",
            ),
            (
                "https://user:pw@peer-a.example.org:9077/FED/",
                "https://user:pw@peer-a.example.org:9077/FED/api/v1/sync/push",
            ),
            (
                "https://peer-b.example.org:443//",
                "https://peer-b.example.org/api/v1/sync/push",
            ),
        ];
        for (raw, want) in cases {
            assert_eq!(BindingUrl::new(raw).unwrap().0, want, "{raw}");
        }
        // The Debug form never holds the credential.
        let shown = format!("{:?}", BindingUrl::new(CASED).unwrap());
        assert!(
            !shown.contains("pw") && !shown.contains("user"),
            "Debug form must not leak credential"
        );
    }

    /// #10067: a flag that differs from the source only in path or userinfo
    /// case dials a different URL, so it is Divergent; a scheme, host or
    /// trailing-slash spelling dials the same URL and binds.
    #[test]
    fn case_only_path_and_userinfo_variants_are_divergent_10065() {
        let divergent = SharedSourceError::Divergent {
            flag_name: SERVE_PEERS_FLAG,
            flag: 1,
            source: 1,
        };
        let cases: [(&str, Option<&SharedSourceError>); 7] = [
            (CASED, None),
            ("HTTPS://user:pw@PEER-A.EXAMPLE.ORG:9077/fed", None),
            ("https://user:pw@peer-a.example.org:9077/fed/", None),
            (
                "https://user:pw@peer-a.example.org:9077/FED",
                Some(&divergent),
            ),
            (
                "https://user:pw@peer-a.example.org:9077/Fed",
                Some(&divergent),
            ),
            (
                "https://User:pw@peer-a.example.org:9077/fed",
                Some(&divergent),
            ),
            (
                "https://user:PW@peer-a.example.org:9077/fed",
                Some(&divergent),
            ),
        ];
        for (flag, want) in cases {
            let got = resolve_with(true, SERVE_PEERS_FLAG, &list(&[flag]), os(CASED), None);
            match want {
                None => assert!(matches!(got, Ok(ServePeerSet::Bound(_))), "{flag}: {got:?}"),
                Some(err) => assert_eq!(got.as_ref().err(), Some(err), "{flag}"),
            }
        }
        // The source side too: a path-case edit of the source changes the
        // digest, a host-case edit does not.
        let base = BoundFederationSource::from_values(os(CASED), None).unwrap();
        let path = BoundFederationSource::from_values(
            os("https://user:pw@peer-a.example.org:9077/FED"),
            None,
        )
        .unwrap();
        let host = BoundFederationSource::from_values(
            os("https://user:pw@PEER-A.example.org:9077/fed"),
            None,
        )
        .unwrap();
        assert_ne!(base.digest_line(), path.digest_line());
        assert_eq!(base.digest_line(), host.digest_line());
        // A flag that repeats a peer is not the source's set.
        assert_eq!(
            resolve_with(
                true,
                SERVE_PEERS_FLAG,
                &list(&[CASED, CASED]),
                os(CASED),
                None
            )
            .unwrap_err(),
            SharedSourceError::Divergent {
                flag_name: SERVE_PEERS_FLAG,
                flag: 2,
                source: 1
            }
        );
    }

    /// #10077: reordered and duplicated pattern lists are one set, so one
    /// binding and one digest; a different set is a different digest.
    #[test]
    fn reordered_and_duplicated_patterns_give_one_digest_10065() {
        let same: [(&str, &[&str]); 4] = [
            (r#""a","b""#, &["a", "b"]),
            (r#""b","a""#, &["a", "b"]),
            (r#""a","a","b""#, &["a", "b"]),
            (r#""b","a","b","a""#, &["a", "b"]),
        ];
        let mut digests = BTreeSet::new();
        for (patterns, want) in same {
            let source =
                BoundFederationSource::from_values(os(PEER_B), os(&scope_for(PEER_B, patterns)))
                    .unwrap();
            assert_eq!(
                only_binding(&source),
                (Some(want.to_vec()), vec![]),
                "{patterns}"
            );
            digests.insert(source.digest_line());
        }
        assert_eq!(digests.len(), 1, "{digests:?}");
        for other in [r#""a""#, r#""a","c""#, r#""a","b","c""#] {
            let source =
                BoundFederationSource::from_values(os(PEER_B), os(&scope_for(PEER_B, other)))
                    .unwrap();
            assert!(!digests.contains(&source.digest_line()), "{other}");
        }
    }

    /// #10076: `peer_ids` select the pull scope a peer is served, so a
    /// change of them is a different binding and a different digest; an
    /// order change is not.
    #[test]
    fn peer_ids_change_gives_a_different_digest_10065() {
        let with_ids = |ids: &str| {
            format!(r#"{{"{PEER_B}": {{"allowed_namespaces": ["ops"], "peer_ids": [{ids}]}}}}"#)
        };
        let cases: [(String, &[&str]); 5] = [
            (scope_for(PEER_B, r#""ops""#), &[]),
            (with_ids(r#""node-x""#), &["node-x"]),
            (with_ids(r#""node-y""#), &["node-y"]),
            (with_ids(r#""node-x","node-y""#), &["node-x", "node-y"]),
            (with_ids(r#""node-y","node-x""#), &["node-x", "node-y"]),
        ];
        let mut keys = Vec::new();
        for (scope_raw, want) in &cases {
            let source = BoundFederationSource::from_values(os(PEER_B), os(scope_raw)).unwrap();
            assert_eq!(
                only_binding(&source),
                (Some(vec!["ops"]), want.to_vec()),
                "{scope_raw}"
            );
            keys.push((source.key.clone(), source.digest_line()));
        }
        // Rows 0..=3 are four different bindings: each pair is Divergent.
        for i in 0..4 {
            for j in (i + 1)..4 {
                assert_ne!(keys[i].0, keys[j].0, "rows {i} {j}");
                assert_ne!(keys[i].1, keys[j].1, "rows {i} {j}");
            }
        }
        // Row 4 is row 3 reordered: the same binding.
        assert_eq!(keys[3], keys[4]);
    }

    /// #10079: the divergence text names the flag of the entry point that
    /// refused, written out here so it cannot drift from the clap spelling.
    #[test]
    fn divergence_names_the_flag_of_each_entry_point_10065() {
        let text = |flag: &str| {
            format!(
                "{flag} names 1 peer(s) that differ from the 1 peer(s) of \
                 AI_MEMORY_FED_QUORUM_PEERS: under the enterprise-federation posture the daemon \
                 federates only with that key's peers; set {flag} to exactly the \
                 AI_MEMORY_FED_QUORUM_PEERS value and restart"
            )
        };
        let cases: [(&'static str, &str); 2] = [
            (SERVE_PEERS_FLAG, "--quorum-peers"),
            (SYNC_DAEMON_PEERS_FLAG, "--peers"),
        ];
        for (flag_name, shown) in cases {
            let err =
                resolve_with(true, flag_name, &list(&[PEER_A]), os(PEER_B), None).unwrap_err();
            assert_eq!(err.to_string(), text(shown), "{flag_name}");
        }
        // The clap definitions take their long names from the same constants.
        use clap::Args as _;
        let longs = |cmd: clap::Command| -> Vec<String> {
            cmd.get_arguments()
                .filter_map(|a| a.get_long().map(str::to_string))
                .collect()
        };
        let sync = longs(crate::cli::sync::SyncDaemonArgs::augment_args(
            clap::Command::default(),
        ));
        assert!(sync.contains(&"peers".to_string()), "{sync:?}");
        let serve = longs(crate::daemon_runtime::ServeArgs::augment_args(
            clap::Command::default(),
        ));
        assert!(serve.contains(&"quorum-peers".to_string()), "{serve:?}");
    }

    #[test]
    fn posture_absent_text_names_the_signal_and_the_key_10059() {
        assert_eq!(
            SharedSourceError::PostureAbsent.to_string(),
            "AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE is not armed: the federation peer \
             list and outbound scope bind to AI_MEMORY_FED_QUORUM_PEERS only under the \
             enterprise-federation posture; arm it, set AI_MEMORY_FED_QUORUM_PEERS and restart"
        );
    }

    /// C-3: a fresh doctor reads the posture signal first (pure value-taking
    /// unit test; real-env subprocess coverage lives in
    /// `tests/doctor_shared_source_10059.rs`, #10065 M1).
    #[test]
    fn doctor_load_needs_the_posture_signal_10059() {
        assert_eq!(
            load_for_doctor_from(false, Some(PEER_B.into()), None),
            Err(SharedSourceError::PostureAbsent)
        );
        assert_eq!(
            load_for_doctor_from(true, Some(PEER_B.into()), None).map(|s| s.peers().to_vec()),
            Ok(list(&[PEER_B]))
        );
    }
}
