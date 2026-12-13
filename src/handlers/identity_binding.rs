// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2044 (v1.0.0, #2032-A) — HTTP-surface per-agent-key principal binding.
//!
//! Closes the two highest findings of the #2032 adversarial assessment, which
//! share ONE root cause: on the HTTP surface the `X-Agent-Id` header is a
//! SELF-ASSERTED principal while the `api_key` is only a SHARED transport
//! credential. So any api-key-bearing caller could
//!
//!   * **H1 (IDOR/BOLA)** set `X-Agent-Id: <victim>` and read/mutate another
//!     agent's `scope=private` rows on `GET/PUT/DELETE/promote /memories/{id}`;
//!   * **M1 (admin spoof)** set `X-Agent-Id: <admin>` and pass the
//!     [`crate::handlers::admin_role::require_admin`] allowlist gate.
//!
//! The fix is **per-agent-key principal binding**: a request asserting
//! `X-Agent-Id: X` must prove control of agent `X`'s enrolled per-agent api-key
//! (a server-held secret in the `agent_api_keys` table, `sha256(token) →
//! agent_id`) before the header identity is honored on the IDOR-sensitive
//! read/mutate and admin paths. The principal is keyed to a server-held secret,
//! NEVER a header (the #1570/#1582 lesson). Per the #1950 read-path freeze this
//! introduces NO new signed request envelope — it reuses the presented
//! per-agent key.
//!
//! #8590 also admits an active verified client-certificate mapping to the
//! effective caller. [`IdentityHeaders`] carries that typed request context;
//! copying wire headers alone never grants certificate authority.
//!
//! The [`crate::handlers::api_key_auth`] middleware BINDS the presented per-agent
//! key's `agent_id` onto the `X-Agent-Id` header; the IDOR/admin gates re-derive
//! the caller's [`AuthLevel`] self-containedly from the enrolled map + presented
//! `X-API-Key` ([`resolve_auth_level`]) and consume it. Posture is the tri-state
//! [`crate::config::HttpIdentityMode`] (`off`/`advisory`/`enforce`, default
//! `advisory`).

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::config::HttpIdentityMode;

/// Request headers together with certificate provenance from the TLS acceptor.
///
/// #8590: plain HTTP headers cannot carry trusted certificate identity. This
/// extractor preserves the typed extension through the legacy IDOR/admin gates
/// (ERRORS-09). Constructing it from headers alone supplies no certificate proof.
#[derive(Clone, Debug, Default)]
pub struct IdentityHeaders {
    headers: axum::http::HeaderMap,
    cert_agent: Option<String>,
}

impl From<axum::http::HeaderMap> for IdentityHeaders {
    fn from(headers: axum::http::HeaderMap) -> Self {
        Self {
            headers,
            cert_agent: None,
        }
    }
}

impl std::ops::Deref for IdentityHeaders {
    type Target = axum::http::HeaderMap;

    fn deref(&self) -> &Self::Target {
        &self.headers
    }
}

impl std::ops::DerefMut for IdentityHeaders {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.headers
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for IdentityHeaders {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let cert_agent = parts
            .extensions
            .get::<crate::mtls_agent_binding::ClientCertAgentBinding>()
            .and_then(crate::mtls_agent_binding::ClientCertAgentBinding::effective_agent_id)
            .map(str::to_owned);
        let headers = axum::http::HeaderMap::from_request_parts(parts, state).await?;
        Ok(Self {
            headers,
            cert_agent,
        })
    }
}

/// The legacy credential-strength category for the HTTP caller's `agent_id`.
///
/// Re-derived per request by [`resolve_auth_level`] and consumed by the
/// IDOR/admin gates (via [`enforce_sensitive_identity`]). Certificate provenance
/// remains distinct in [`crate::identity::authority::Binding::ClientCert`]; this
/// legacy category records gate eligibility, not the full identity ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthLevel {
    /// Self-asserted `X-Agent-Id` only — proven possession of the SHARED
    /// transport credential (or a keyless bind), NOT of this principal. The
    /// spoofable level the #2044 fix distrusts on sensitive paths.
    Claimed,
    /// An active verified client-certificate binding matches this principal,
    /// or the presented `X-API-Key` is an enrolled PER-AGENT key whose
    /// `sha256(token)` resolved to this `agent_id` (`agent_api_keys` table).
    /// Cryptographic-secret possession of this principal.
    KeyAuthenticated,
    /// Reserved — a per-request Ed25519 `SignableWrite` attestation. NOT
    /// produced by this train (#1950 froze the read/mutate request envelope);
    /// the additive `ai-memory/recall-attestation/v1` lands post-v1.0.
    SignatureAttested,
}

impl AuthLevel {
    /// Lowercase wire tag for audit surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::KeyAuthenticated => "key_authenticated",
            Self::SignatureAttested => "signature_attested",
        }
    }

    /// `true` when the level proves cryptographic-secret possession of the
    /// principal (i.e. NOT merely `Claimed`). This is the bar the `enforce`
    /// posture requires on IDOR-sensitive read/mutate + admin paths.
    #[must_use]
    pub fn is_key_bound(self) -> bool {
        matches!(self, Self::KeyAuthenticated | Self::SignatureAttested)
    }
}

/// Lowercase hex `sha256` of an api-key token — the stored `agent_api_keys`
/// lookup key. The raw token is NEVER persisted (only its digest), so a DB read
/// cannot recover the bearer secret.
#[must_use]
pub fn api_key_sha256_hex(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        // `write!` into a `String` is infallible.
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// v1.0.0 #3418 — the LIVE enrolled per-agent api-key registry.
///
/// # The defect this closes
///
/// The enrolled map used to be an `Arc<HashMap<..>>` captured ONCE at boot and
/// cloned into `AppState` + `ApiKeyState`. Everything downstream was correct;
/// the map itself was a photograph. Three consequences, and the third is a
/// security defect rather than an ergonomic one:
///
/// * a swarm/hive that mints agents dynamically could never bind them without
///   restarting the data-tier daemon per enrollment, so the only workable
///   posture for a live fleet was `advisory` — self-asserted identity, which is
///   exactly what the enforce mode exists to refuse;
/// * enrollment on the certified postgres tier appeared unreachable;
/// * **a REVOKED key stayed valid until the next restart.** Revocation that
///   does not revoke is the worst failure mode a credential control has: the
///   operator has been told the key is dead and it is not.
///
/// # The control
///
/// One swappable snapshot behind an `RwLock`. Readers take the lock only long
/// enough to bump an `Arc` refcount and release it, so the hot auth path stays
/// allocation-free and lock-free in the contended sense, and NO guard is ever
/// held across an `.await` (CONCURRENCY-20). Writers install a whole new map;
/// there is no partial state a reader can observe, so a refresh can never leave
/// the registry half-updated — a reader sees either the old map or the new one.
///
/// `generation` increments on every INSTALLED change, so boot, doctor and the
/// refresh loop can report "the posture actually moved" rather than "we asked".
///
/// # Loads are ordered against mutations and against each other (v1.0.0 #4066)
///
/// Whole-map replacement alone does not order a store READ against the
/// publication of its result. A refresh that read the key set BEFORE a revoke
/// committed could publish that set AFTER the revoke narrowed the map, and so
/// re-arm a credential the revoke response had just called dead. Three rules
/// close that, all enforced under the ONE write lock that publishes the map:
///
/// * every MUTATION ([`Self::mutate`], and the bind path's crate-internal
///   `mutate_if_current`) bumps a mutation `epoch` in the same critical
///   section that publishes its map, so a transform is an atomic
///   read-modify-write rather than a clone that a concurrent writer can
///   overwrite;
/// * every LOAD goes through [`refresh_agent_keys`], the ONLY load funnel
///   reachable from outside this module: it takes the load ticket BEFORE it
///   calls the closure that starts the store read, and publishes through a
///   private install that DISCARDS a read a mutation has overtaken (epoch
///   moved). The ticket type, the ticket mint and the install are not public,
///   so no caller outside this module can mint a ticket after its read;
/// * the ticket also carries a load sequence number, and a load whose ticket
///   is not NEWER than the newest load already published is discarded too, so
///   two concurrent loads cannot install an older set over a newer one and
///   one ticket cannot publish twice.
///
/// A discarded load is a degrade (the registry keeps the newer map, which
/// already reflects the durable write) — never a resurrection. The sequence is
/// taken before the read starts, so it orders when reads BEGAN: a later-begun
/// read that is slow to start is discarded in favour of an earlier-begun one
/// that published first, and the next periodic refresh reads again.
#[derive(Debug)]
pub struct EnrolledAgentKeys {
    inner: std::sync::RwLock<Published>,
    /// The next load sequence number `begin_load` hands out.
    next_load_seq: std::sync::atomic::AtomicU64,
    generation: std::sync::atomic::AtomicU64,
    pub(crate) monitoring: super::monitoring::MonitoringConfig,
    pub(crate) monitoring_tls: bool,
}

/// The first load sequence number handed out. Published state starts at
/// [`NO_LOAD_PUBLISHED`], strictly below it, so the first load is never
/// mistaken for an older one.
const FIRST_LOAD_SEQ: u64 = 1;

/// `Published::last_load_seq` before any load has published.
const NO_LOAD_PUBLISHED: u64 = 0;

/// The sequence a ticket carries once `next_load_seq` cannot advance
/// (PERF-02: `checked_add`, never a silent wrap). It is never handed out as a
/// live sequence — the counter stops AT it — and every ticket carrying it is
/// refused by both the load install and the bind insert, so exhaustion
/// fails CLOSED: loads and optimistic binds stop publishing, while revokes
/// (plain mutations) keep narrowing the map.
const LOAD_SEQ_EXHAUSTED: u64 = u64::MAX;

/// #8588 — whether the in-memory `EnrolledAgentKeys` snapshot reflects an
/// authoritative store load or a failed boot load (CBC-02).
///
/// Before #8588, a failed `list_agent_api_keys` at boot installed
/// `EnrolledAgentKeys::empty()`, indistinguishable from a genuinely empty
/// store. `require_key_bound_admin` then allowed `AI_MEMORY_ADMIN_HEADER_TRUST`
/// bootstrap until a refresh succeeded. An explicit enum separates "known
/// empty" (`Loaded` + empty map) from "unknown because boot load failed"
/// (`LoadFailed`), so `LoadFailed` fails closed on credential routes until an
/// authoritative refresh transitions it to `Loaded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryLoadState {
    /// Populated by a successful boot load, explicit construction, or refresh.
    Loaded,
    /// Boot load failed and no subsequent refresh has succeeded yet; an empty
    /// map in this state is UNKNOWN, never "known empty".
    LoadFailed,
}

/// The published registry state: the map, its load-state provenance (#8588),
/// the mutation epoch it was published at, and the sequence of the newest load
/// that published. Kept behind ONE lock so every ticket comparison, snapshot
/// read, and publication are a single critical section (#4066, #8588).
#[derive(Debug)]
struct Published {
    map: std::sync::Arc<std::collections::HashMap<String, String>>,
    load_state: RegistryLoadState,
    epoch: u64,
    last_load_seq: u64,
}

/// Proof of WHEN a registry load began: the mutation epoch observed and the
/// load sequence number taken before the store read started (v1.0.0 #4066).
///
/// What the code enforces (round-1 review of #9302):
///
/// * the type is crate-private and its fields are module-private, so only
///   `EnrolledAgentKeys::begin_load` (visible to `crate::handlers` only, for
///   the bind path's pre-write ticket) mints one;
/// * a LOAD ticket is only ever minted inside [`refresh_agent_keys`], before
///   its read closure is called, so no code outside this module can pair a
///   ticket with a read that began earlier;
/// * it is neither `Copy` nor `Clone`, and the install and the bind insert
///   take it BY VALUE, so one ticket is spent at most once; the install also
///   refuses a sequence that is not newer than the last published load, so a
///   ticket rebuilt inside this module cannot publish twice either.
#[derive(Debug)]
#[must_use = "a load ticket only protects a load that publishes through it"]
pub(crate) struct LoadTicket {
    epoch: u64,
    seq: u64,
}

/// What `EnrolledAgentKeys::install_loaded` did with a loaded map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadInstall {
    /// The loaded map differed and is now published.
    Installed,
    /// The loaded map equals the published one; nothing changed.
    Unchanged,
    /// A mutation, or a load that began later, was published after this
    /// load's ticket was taken, so the read may predate a durable revoke. It
    /// was DISCARDED (#4066).
    Superseded,
}

impl EnrolledAgentKeys {
    /// Seed the registry from an already-loaded map (generation 0,
    /// [`RegistryLoadState::Loaded`]).
    #[must_use]
    pub fn from_map(map: std::collections::HashMap<String, String>) -> Self {
        Self::with_state(map, RegistryLoadState::Loaded)
    }

    fn with_state(
        map: std::collections::HashMap<String, String>,
        load_state: RegistryLoadState,
    ) -> Self {
        Self {
            inner: std::sync::RwLock::new(Published {
                map: std::sync::Arc::new(map),
                load_state,
                epoch: 0,
                last_load_seq: NO_LOAD_PUBLISHED,
            }),
            next_load_seq: std::sync::atomic::AtomicU64::new(FIRST_LOAD_SEQ),
            generation: std::sync::atomic::AtomicU64::new(0),
            monitoring: super::monitoring::MonitoringConfig::default(),
            monitoring_tls: false,
        }
    }

    /// Assign health-only scopes and actual listener TLS posture before sharing.
    /// Scope assignments remain fixed while enrolled keys refresh/revoke live.
    #[must_use]
    pub fn with_monitoring(
        mut self,
        scopes: super::monitoring::MonitoringConfig,
        tls: bool,
    ) -> Self {
        self.monitoring = scopes;
        self.monitoring_tls = tls;
        self
    }

    /// An EMPTY registry with [`RegistryLoadState::Loaded`] — genuine empty
    /// bootstrap posture.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_map(std::collections::HashMap::new())
    }

    /// #8588 — an EMPTY registry whose boot load FAILED
    /// ([`RegistryLoadState::LoadFailed`]).
    ///
    /// Credential routes treat this state as UNKNOWN and refuse
    /// `AI_MEMORY_ADMIN_HEADER_TRUST` bootstrap fail-closed until an
    /// authoritative [`refresh_agent_keys`] succeeds and transitions the
    /// registry to [`RegistryLoadState::Loaded`].
    #[must_use]
    pub fn load_failed() -> Self {
        Self::with_state(
            std::collections::HashMap::new(),
            RegistryLoadState::LoadFailed,
        )
    }

    /// Cheap read: bump the `Arc` refcount and drop the lock immediately.
    ///
    /// A poisoned lock recovers via `into_inner` rather than panicking — this
    /// sits on the request auth path, and taking the whole surface down because
    /// some unrelated writer panicked would convert a bug into an outage
    /// (CONCURRENCY-18).
    #[must_use]
    pub fn snapshot(&self) -> std::sync::Arc<std::collections::HashMap<String, String>> {
        self.snapshot_with_state().0
    }

    /// #8588 / #3418 single-snapshot read: atomically return BOTH the enrolled
    /// key map and its [`RegistryLoadState`] under one read lock, so callers
    /// never observe a torn pair across a refresh boundary.
    #[must_use]
    pub fn snapshot_with_state(
        &self,
    ) -> (
        std::sync::Arc<std::collections::HashMap<String, String>>,
        RegistryLoadState,
    ) {
        match self.inner.read() {
            Ok(g) => (std::sync::Arc::clone(&g.map), g.load_state),
            Err(poisoned) => {
                let g = poisoned.into_inner();
                (std::sync::Arc::clone(&g.map), g.load_state)
            }
        }
    }

    /// Current [`RegistryLoadState`] (`Loaded` vs `LoadFailed`, #8588).
    #[must_use]
    pub fn load_state(&self) -> RegistryLoadState {
        self.snapshot_with_state().1
    }

    /// `true` ONLY when the registry is [`RegistryLoadState::Loaded`] AND has
    /// zero enrolled keys (#8588). A [`RegistryLoadState::LoadFailed`] registry
    /// always returns `false` (unknown is never known-empty).
    #[must_use]
    pub fn is_known_empty(&self) -> bool {
        let (map, state) = self.snapshot_with_state();
        match state {
            RegistryLoadState::Loaded => map.is_empty(),
            RegistryLoadState::LoadFailed => false,
        }
    }

    /// The publication lock, recovering from poison (CONCURRENCY-18: the auth
    /// path must not turn an unrelated panic into an outage).
    fn write_published(&self) -> std::sync::RwLockWriteGuard<'_, Published> {
        match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Publish `map` under an already-held write guard and bump the epoch.
    /// Returns whether the contents changed. The epoch moves even when they
    /// did not: a mutation is ordered against in-flight loads by the fact that
    /// it HAPPENED, not by whether this process's view moved (#4066).
    ///
    /// The epoch only ever needs inequality with a ticket taken earlier, so it
    /// wraps (PERF-04): 2^64 mutations between one ticket and its install is
    /// not reachable.
    fn publish_mutation(
        &self,
        mut guard: std::sync::RwLockWriteGuard<'_, Published>,
        map: std::collections::HashMap<String, String>,
    ) -> bool {
        guard.epoch = guard.epoch.wrapping_add(1);
        if *guard.map == map {
            return false;
        }
        guard.map = std::sync::Arc::new(map);
        drop(guard);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        true
    }

    /// Atomic read-modify-write of the published map (#4066).
    ///
    /// `transform` runs on a copy of the CURRENT map while the publication lock
    /// is held, so two concurrent transforms serialise instead of each cloning
    /// the same snapshot and the later install silently undoing the earlier
    /// one. Keep `transform` short and non-blocking: it runs under the lock the
    /// request auth path reads through.
    ///
    /// A mutation is not a LOAD: it carries no store read, so it cannot
    /// publish a stale read. It bumps the epoch, which supersedes every load
    /// whose ticket predates it. Returns `true` when the contents actually
    /// CHANGED, so callers can log a real transition.
    pub fn mutate(
        &self,
        transform: impl FnOnce(&mut std::collections::HashMap<String, String>),
    ) -> bool {
        let guard = self.write_published();
        let mut next = (*guard.map).clone();
        transform(&mut next);
        self.publish_mutation(guard, next)
    }

    /// [`Self::mutate`], but only when no mutation has been published since
    /// `ticket` was taken. Returns `None` (nothing applied) when one has.
    ///
    /// This is the WIDENING form: a bind takes its ticket BEFORE its durable
    /// write, and applies its insert here afterwards. If a revoke's transform
    /// landed in between, the insert could re-arm a key the revoke already
    /// removed, so it is refused and the caller falls back to an
    /// authoritative load instead. An exhausted ticket
    /// ([`LOAD_SEQ_EXHAUSTED`]) is refused too: fail closed, never widen.
    pub(super) fn mutate_if_current(
        &self,
        ticket: LoadTicket,
        transform: impl FnOnce(&mut std::collections::HashMap<String, String>),
    ) -> Option<bool> {
        let guard = self.write_published();
        if ticket.seq == LOAD_SEQ_EXHAUSTED || guard.epoch != ticket.epoch {
            return None;
        }
        let mut next = (*guard.map).clone();
        transform(&mut next);
        Some(self.publish_mutation(guard, next))
    }

    /// Take a [`LoadTicket`]. MUST be called before the store read or durable
    /// write it guards starts. Inside this module only [`refresh_agent_keys`]
    /// calls it for a load (before its read closure runs); outside it, the
    /// one caller family is the bind path in `agent_api_key.rs`, which takes
    /// its ticket before the durable bind and can only spend it on
    /// `mutate_if_current` — it cannot publish a load.
    ///
    /// The sequence number is unique per ticket: one atomic
    /// read-modify-write (CONCURRENCY-09) with `checked_add` (PERF-02). At
    /// `u64::MAX` the counter stays put and the ticket carries
    /// [`LOAD_SEQ_EXHAUSTED`], which every consumer refuses (fail closed).
    pub(super) fn begin_load(&self) -> LoadTicket {
        let seq = match self.next_load_seq.try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |seq| seq.checked_add(1),
        ) {
            Ok(seq) => seq,
            Err(_) => {
                tracing::error!(
                    target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                    "#4066: per-agent api-key load sequence exhausted; refusing every \
                     load and optimistic bind until restart (revokes still apply)"
                );
                LOAD_SEQ_EXHAUSTED
            }
        };
        let epoch = match self.inner.read() {
            Ok(g) => g.epoch,
            Err(poisoned) => poisoned.into_inner().epoch,
        };
        LoadTicket { epoch, seq }
    }

    /// Publish a LOADED map, unless a mutation or a load that began no
    /// earlier already published (#4066).
    ///
    /// The ticket is compared under the same write lock that publishes, so no
    /// mutation or load can slip between the check and the install. A load
    /// does not bump the epoch: it reports the store, it does not change it.
    /// `<=` (not `<`) refuses a sequence that already published, so a ticket
    /// installs at most once; an exhausted ticket is refused outright.
    fn install_loaded(
        &self,
        ticket: LoadTicket,
        map: std::collections::HashMap<String, String>,
    ) -> LoadInstall {
        let mut guard = self.write_published();
        if ticket.seq == LOAD_SEQ_EXHAUSTED
            || guard.epoch != ticket.epoch
            || ticket.seq <= guard.last_load_seq
        {
            return LoadInstall::Superseded;
        }
        guard.last_load_seq = ticket.seq;
        // #8588: a successful authoritative load transitions `LoadFailed` ->
        // `Loaded` even when the store is genuinely empty (where `*guard.map ==
        // map` would otherwise have left `load_state` stuck at `LoadFailed`).
        let recovered_from_failed_load = matches!(guard.load_state, RegistryLoadState::LoadFailed);
        guard.load_state = RegistryLoadState::Loaded;
        if !recovered_from_failed_load && *guard.map == map {
            return LoadInstall::Unchanged;
        }
        guard.map = std::sync::Arc::new(map);
        drop(guard);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        LoadInstall::Installed
    }

    /// Number of currently enrolled keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    /// `true` when no per-agent key is enrolled — the fully-inert posture.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.snapshot().is_empty()
    }

    /// How many times an actual change has been installed since boot.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Run ONE ordered registry refresh: take the load ticket, THEN start the
/// store read, then publish through the one result-to-state funnel (#4066).
///
/// `load` is a closure returning the read future rather than the future
/// itself, so the read cannot have begun before the ticket exists — the
/// ordering the staleness check depends on is structural, not a convention.
/// This is the ONLY way to publish a load from outside this module: the
/// ticket mint, the ticket type and the install are not public. Every
/// refresh path (the background loop on both backends, the admin handlers
/// and the tests) goes through here.
pub async fn refresh_agent_keys<E, F, Fut>(registry: &EnrolledAgentKeys, load: F) -> AgentKeyRefresh
where
    E: std::fmt::Display,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<(String, String)>, E>>,
{
    let ticket = registry.begin_load();
    let loaded = load().await;
    apply_agent_key_refresh(registry, ticket, loaded)
}

/// Env var resolving how often the daemon re-reads `agent_api_keys`.
///
/// Named here rather than in `config.rs` because the VALUE is identity-binding
/// policy: it is the upper bound on how long a REVOKED key keeps working.
pub const ENV_AGENT_KEY_REFRESH_SECS: &str = "AI_MEMORY_AGENT_KEY_REFRESH_SECS";

/// Compiled default refresh cadence, in seconds.
///
/// 15s is chosen as the revocation window an operator can reason about: short
/// enough that "I revoked that key" is true within a quarter-minute, long
/// enough that a 1000-daemon fleet polling one postgres tier costs one trivial
/// indexed read per daemon per 15s. The read is `SELECT token_sha256, agent_id`
/// over a table sized by ENROLLED AGENTS, not by memories.
pub const DEFAULT_AGENT_KEY_REFRESH_SECS: u64 = 15;

/// Resolve the refresh cadence from [`ENV_AGENT_KEY_REFRESH_SECS`].
///
/// `0` DISABLES the loop and pins the pre-#3418 restart-required behaviour —
/// an operator may legitimately want that on a single-operator box. It is
/// returned as `None` so the caller can say so at boot rather than silently
/// running with a photograph.
///
/// An unparseable or negative value falls back to the default with a WARN: an
/// unrecognised token must NEVER silently widen a security window (the #131 /
/// FBL-14 rule), and "the operator meant to tighten this and got the default"
/// is recoverable, while "the operator meant to tighten this and got infinity"
/// is not.
#[must_use]
pub fn resolve_agent_key_refresh_interval() -> Option<std::time::Duration> {
    let raw = match std::env::var(ENV_AGENT_KEY_REFRESH_SECS) {
        Ok(v) => v,
        Err(_) => {
            return Some(std::time::Duration::from_secs(
                DEFAULT_AGENT_KEY_REFRESH_SECS,
            ));
        }
    };
    match raw.trim().parse::<u64>() {
        Ok(0) => None,
        Ok(secs) => Some(std::time::Duration::from_secs(secs)),
        Err(_) => {
            tracing::warn!(
                target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                "{ENV_AGENT_KEY_REFRESH_SECS}={raw:?} is not a whole number of seconds \
                 — falling back to the {DEFAULT_AGENT_KEY_REFRESH_SECS}s default rather \
                 than widening the per-agent-key revocation window"
            );
            Some(std::time::Duration::from_secs(
                DEFAULT_AGENT_KEY_REFRESH_SECS,
            ))
        }
    }
}

/// The boot line describing the live-refresh posture, so an operator can read
/// their revocation window off the log instead of inferring it.
#[must_use]
pub fn refresh_posture_note(interval: Option<std::time::Duration>) -> String {
    match interval {
        Some(d) => format!(
            "per-agent api-key registry refreshes every {}s (#3418): enrollment and \
             REVOCATION take effect within that window with no daemon restart",
            d.as_secs()
        ),
        None => format!(
            "per-agent api-key live refresh is DISABLED ({ENV_AGENT_KEY_REFRESH_SECS}=0): \
             the enrolled set is a boot snapshot, so an enrollment will not be honoured \
             and a REVOKED key will keep authenticating until this daemon restarts"
        ),
    }
}

/// What one pass of the live-refresh loop DID — the observable outcome of
/// [`refresh_agent_keys`].
///
/// Returned (rather than only logged) so the refresh contract is testable
/// without standing up a daemon: "a failed read keeps the last known set" is a
/// security property, and a property that only exists inside a `tokio::spawn`
/// body is a property no regression test can pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKeyRefresh {
    /// The store returned a DIFFERENT set; it is now installed. Carries the
    /// new enrolled count.
    Installed(usize),
    /// The store returned the same set; nothing was installed. Carries the
    /// unchanged enrolled count.
    Unchanged(usize),
    /// The read FAILED. The previous snapshot is retained; carries the count
    /// that is still armed.
    KeptLastKnown(usize),
    /// The read was overtaken: a mutation (a revoke, a rotation, a bind) or a
    /// load that began later published after this read began, so the read may
    /// predate a durable change. It was DISCARDED and the newer map kept
    /// (#4066). Carries the count that is still armed.
    Superseded(usize),
}

/// The ONE place a refresh result becomes registry state.
///
/// Both the sqlite and the postgres refresh paths funnel through here, so the
/// degrade rule is stated once rather than per backend:
///
/// **A failed read KEEPS the last known snapshot.** Installing an empty map on
/// a transient store error would silently disarm the identity gate — an empty
/// registry makes [`enforce_for_request`] inert in EVERY mode (the #1985
/// unsatisfiable-default rule), so a blip on the data tier would quietly
/// downgrade an `enforce` deployment to self-asserted identity. Staleness is a
/// bounded, observable degrade; disarming is a silent one. Degrade, never
/// corrupt.
///
/// **A read that a later publication overtook is DISCARDED** (#4066): `ticket`
/// must have been taken before the read began ([`refresh_agent_keys`], its
/// only caller, does that), and `EnrolledAgentKeys::install_loaded` refuses
/// it once a mutation or a load that began no earlier has published. A stale
/// read can therefore never re-arm a key a revoke or rotation already
/// removed. Private: a caller outside this module cannot pair a ticket with a
/// read it started earlier (round-1 review of #9302).
fn apply_agent_key_refresh<E: std::fmt::Display>(
    registry: &EnrolledAgentKeys,
    ticket: LoadTicket,
    loaded: Result<Vec<(String, String)>, E>,
) -> AgentKeyRefresh {
    match loaded {
        Ok(rows) => {
            let map: std::collections::HashMap<String, String> = rows.into_iter().collect();
            let count = map.len();
            match registry.install_loaded(ticket, map) {
                LoadInstall::Installed => {
                    tracing::info!(
                        target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                        "#3418: per-agent api-key registry refreshed — {count} enrolled \
                         (generation {})",
                        registry.generation()
                    );
                    AgentKeyRefresh::Installed(count)
                }
                LoadInstall::Unchanged => AgentKeyRefresh::Unchanged(count),
                LoadInstall::Superseded => {
                    let kept = registry.len();
                    tracing::debug!(
                        target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                        "#4066: per-agent api-key load overtaken by a newer publication; \
                         discarded, keeping the newer enrolled set ({kept} keys)"
                    );
                    AgentKeyRefresh::Superseded(kept)
                }
            }
        }
        Err(e) => {
            let kept = registry.len();
            tracing::warn!(
                target: crate::handlers::HTTP_AUTH_TRACE_TARGET,
                "#3418: per-agent api-key refresh failed ({e}); KEEPING the last known \
                 enrolled set ({kept} keys) rather than disarming the identity gate"
            );
            AgentKeyRefresh::KeptLastKnown(kept)
        }
    }
}

impl Default for EnrolledAgentKeys {
    fn default() -> Self {
        Self::empty()
    }
}

/// Re-derive the caller's [`AuthLevel`] from trusted certificate context or
/// the presented `X-API-Key` and live enrolled per-agent-key map.
///
/// Returns [`AuthLevel::KeyAuthenticated`] when an active certificate binding
/// from the typed request extension matches `caller`, or the presented api-key is an
/// enrolled per-agent key whose bound `agent_id` EQUALS `caller` (the header the
/// [`crate::handlers::api_key_auth`] middleware already bound to the key-derived
/// principal). Otherwise [`AuthLevel::Claimed`] — a shared-transport-key or
/// keyless caller whose `X-Agent-Id` is self-asserted. This is the level the
/// IDOR/admin gates consume; deriving it here (rather than trusting a header or
/// a caller-controlled field) keeps the principal keyed to a server-held secret.
#[must_use]
pub fn resolve_auth_level(
    enrolled: &EnrolledAgentKeys,
    headers: &IdentityHeaders,
    caller: &str,
) -> AuthLevel {
    // #8590 / ERRORS-09: equality is required even after middleware binding.
    // No wire header, inactive mapping or absent extension can establish proof.
    if headers.cert_agent.as_deref() == Some(caller) {
        return AuthLevel::KeyAuthenticated;
    }
    // #3418 — ONE snapshot for this decision. Taking it once (rather than
    // consulting the registry twice) means a concurrent refresh cannot make
    // the emptiness check and the lookup disagree.
    resolve_auth_level_in(&enrolled.snapshot(), headers, caller)
}

/// [`resolve_auth_level`] over an already-taken registry snapshot, so a caller
/// that also needs the registry's emptiness (the #7707 admin-elevation gate and
/// the #8574 credential-route gate) decides from the SAME view (#3418
/// single-snapshot rule). An empty map resolves to [`AuthLevel::Claimed`]
/// (nothing is enrolled, so nothing can be key-attested); callers that need to
/// distinguish "inert" from "claimed" use [`attested_level_snapshot`].
#[must_use]
pub fn resolve_auth_level_in(
    enrolled: &std::collections::HashMap<String, String>,
    headers: &axum::http::HeaderMap,
    caller: &str,
) -> AuthLevel {
    if enrolled.is_empty() {
        return AuthLevel::Claimed;
    }
    // #8590 — a mapped mTLS certificate proved THIS principal at the
    // authority chokepoint; it is a server-verified secret like the key.
    if cert_proven_principal_is(caller) {
        return AuthLevel::KeyAuthenticated;
    }
    let token = headers
        .get(crate::HEADER_API_KEY)
        .and_then(|v| v.to_str().ok());
    let Some(token) = token else {
        return AuthLevel::Claimed;
    };
    let hash = api_key_sha256_hex(token);
    match enrolled.get(&hash) {
        Some(agent_id) if agent_id == caller => AuthLevel::KeyAuthenticated,
        _ => AuthLevel::Claimed,
    }
}

/// #7707 — emptiness AND level from ONE snapshot of the enrolled map.
///
/// Returns `None` when no per-agent key is enrolled (the inert, keyless
/// single-operator posture) and `Some(level)` otherwise. Because both facts
/// come from the same `Arc` snapshot, a live refresh that enrols the first keys
/// mid-request cannot make the emptiness check see an empty map while the level
/// lookup sees an armed one (or the reverse): the request is decided against
/// exactly one registry state (#3418).
#[must_use]
pub fn attested_level_snapshot(
    enrolled: &EnrolledAgentKeys,
    headers: &axum::http::HeaderMap,
    caller: &str,
) -> Option<AuthLevel> {
    let map = enrolled.snapshot();
    if map.is_empty() {
        return None;
    }
    Some(resolve_auth_level_in(&map, headers, caller))
}

/// #7707 (HIGH, authorization) — the ONE decision both admin-admission paths
/// ([`crate::handlers::admin_role::is_admin_caller_trusted`] and
/// [`crate::handlers::admin_role::require_admin`]) share.
///
/// `true` when admin elevation may be granted on this identity:
///
///   * no per-agent key is enrolled (inert, keyless daemon: unchanged), or
///   * the caller is key-attested ([`AuthLevel::is_key_bound`]).
///
/// `false` when keys are enrolled and the caller is only `Claimed`. This is
/// independent of [`HttpIdentityMode`]: `advisory` keeps its WARN-only
/// behaviour for ordinary identity decisions, but admin elevation is never
/// granted on a self-asserted identity once the operator enrolled keys.
#[must_use]
pub fn admin_identity_attested(
    enrolled: &EnrolledAgentKeys,
    headers: &axum::http::HeaderMap,
    caller: &str,
) -> bool {
    attested_level_snapshot(enrolled, headers, caller).is_none_or(AuthLevel::is_key_bound)
}

/// #2044 / #7707 — the closed-vocabulary 403 for an unattested named principal
/// on non-admin IDOR-sensitive surfaces (consumed by
/// [`enforce_sensitive_identity`] under `enforce`). Admin admission in
/// [`crate::handlers::admin_role::require_admin`] uses
/// [`admin_identity_attested`] and returns the generic
/// `403 {"error":"admin role required"}` instead so callers cannot enumerate
/// the admin allowlist (#7707 r2 S1).
#[must_use]
pub fn attested_identity_required_response(endpoint: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "attested_identity_required",
            "message": "X-Agent-Id is self-asserted; present the agent's \
                        enrolled per-agent api-key (X-API-Key) to act as \
                        this principal",
            "endpoint": endpoint,
        })),
    )
        .into_response()
}

tokio::task_local! {
    /// #8590 — the principal a mapped mTLS client certificate proved for the
    /// request now running. Set ONLY by
    /// [`crate::handlers::authority::authority_layer`] (via
    /// [`with_cert_proven_principal`]) from the verified certificate binding;
    /// no request header or body can reach it.
    static CERT_PROVEN_PRINCIPAL: String;
}

/// Run `fut` (the rest of the request) with `principal` recorded as proven
/// by a mapped client certificate.
pub(crate) async fn with_cert_proven_principal<F: std::future::Future>(
    principal: String,
    fut: F,
) -> F::Output {
    CERT_PROVEN_PRINCIPAL.scope(principal, fut).await
}

/// `true` iff a mapped client certificate proved exactly `caller` for the
/// running request. Outside a scoped request (MCP, CLI, tests) it is `false`.
fn cert_proven_principal_is(caller: &str) -> bool {
    CERT_PROVEN_PRINCIPAL
        .try_with(|p| p == caller)
        .unwrap_or(false)
}

/// #2044 — convenience wrapper: re-derive the caller's [`AuthLevel`] from the
/// request + enrolled map ([`resolve_auth_level`]) and apply the posture gate
/// ([`enforce_sensitive_identity`]) in one call. Returns `Some(403)` to refuse.
/// This is the single line every non-admin IDOR-sensitive read/mutate handler
/// invokes (`require_admin` and `is_admin_caller_trusted` consume
/// [`admin_identity_attested`] instead per #7707).
///
/// **Fully inert when no per-agent keys are enrolled** (in EVERY mode): the
/// feature is off until an operator opts in by enrolling keys. This is what
/// keeps `advisory` (the v1.0.0 default) zero-WARN for a single-operator
/// deployment AND stops `enforce` from bricking every named caller when nobody
/// could possibly be key-attested (the #1985 unsatisfiable-default trap).
/// This per-handler gate (advisory WARN / enforce 403) only engages once at
/// least one per-agent key exists. Since #9341 B-1 (3-agent vote (71472661))
/// the authority-layer funnel refuses an unproven named caller under
/// `enforce` with zero keys enrolled, before any handler runs.
#[must_use]
pub fn enforce_for_request(
    enrolled: &EnrolledAgentKeys,
    mode: HttpIdentityMode,
    headers: &IdentityHeaders,
    caller: &str,
    endpoint: &str,
) -> Option<Response> {
    // #7707 — emptiness and level from ONE snapshot.
    let level = attested_level_snapshot(enrolled, headers, caller)?;
    enforce_sensitive_identity(mode, level, caller, endpoint)
}

/// #3155 (v1.0.0, security) — boot-time verdict on whether an `enforce`
/// identity gate is actually ARMED.
///
/// [`enforce_for_request`] (the per-handler gate) returns `None` on an EMPTY
/// enrolled map in every mode. Since #9341 (3-agent vote (71472661) B-1) the
/// authority-layer funnel refuses an unproven named caller under `enforce`
/// with zero keys enrolled too, so this posture serves only the anonymous
/// principal and certificate-mapped callers. #3155 made the posture visible
/// at boot; the verdict now says what the posture does.
///
/// Returns `Some(reason)` only for the `enforce` + zero enrolled per-agent
/// keys combination. The caller decides severity by
/// posture: WARN under the default (this changes NO request-path behaviour and
/// must not silently tighten a documented contract), REFUSE under `asi-hard`,
/// whose contract is that no security control may be disabled. Pure, so the
/// wiring and its tests share one decision.
#[must_use]
pub fn inert_enforce_boot_reason(mode: HttpIdentityMode, enrolled_count: usize) -> Option<String> {
    if mode != HttpIdentityMode::Enforce || enrolled_count > 0 {
        return None;
    }
    Some(format!(
        "{}=enforce is set but ZERO per-agent api-keys are enrolled, so no caller can prove \
         a named identity with a key: every request that names a principal (X-Agent-Id) \
         without a mapped client certificate is refused 403 attested_identity_required, and \
         only the anonymous principal (which owns nothing) is served (#9341). Enrol keys \
         with `ai-memory agents bind-api-key --agent-id <agent-id> --token-file <0600 path>`, \
         map client certificates, or set {}=advisory to serve and report named callers \
         instead (#3155).",
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
        crate::config::ENV_HTTP_ATTESTED_IDENTITY,
    ))
}

/// #2044 (v1.0.0, #2032-A / H1 IDOR) — the one-line IDOR gate for the
/// object-level read/mutate handlers (`GET/PUT/DELETE/promote /memories/{id}`).
/// Resolves the caller from the (middleware-bound) `X-Agent-Id` header and
/// applies [`enforce_for_request`]. Under `enforce`, a `Claimed` (shared-key)
/// caller acting as a NAMED principal is refused BEFORE the ownership /
/// visibility check — closing the cross-tenant IDOR where a shared-key holder
/// sets `X-Agent-Id: <victim>` to read/edit the victim's `scope=private` rows.
#[must_use]
pub fn enforce_idor_identity(
    enrolled: &EnrolledAgentKeys,
    mode: HttpIdentityMode,
    headers: &IdentityHeaders,
    endpoint: &str,
) -> Option<Response> {
    admit_idor_identity(enrolled, mode, headers, endpoint).err()
}

/// #8947 (v1.0.0, security) — [`enforce_idor_identity`] that also hands back
/// the principal it judged.
///
/// A handler that gates on the header and then re-reads the raw header string
/// for its visibility caller acts as a DIFFERENT principal than the one the
/// gate admitted: an empty `X-Agent-Id` is resolved to the anonymous request id
/// for the gate, but the raw read yields `""`. One resolution point cannot
/// disagree with itself, so the caller a handler acts as comes from here.
///
/// # Errors
///
/// The refusal [`Response`] of [`enforce_for_request`] (403 under `enforce`
/// for a shared-key caller acting as a named principal).
#[must_use = "the Ok principal is the only caller the gate judged; an Err is a refusal to return"]
pub fn admit_idor_identity(
    enrolled: &EnrolledAgentKeys,
    mode: HttpIdentityMode,
    headers: &IdentityHeaders,
    endpoint: &str,
) -> Result<String, Response> {
    let caller = crate::handlers::caller_identity::http_caller(headers)?;
    match enforce_for_request(enrolled, mode, headers, &caller, endpoint) {
        Some(refusal) => Err(refusal),
        None => Ok(caller),
    }
}

/// #2044 — the shared IDOR identity gate.
///
/// Consumed at the top of every non-admin IDOR-sensitive read/mutate handler
/// (admin admission in [`crate::handlers::admin_role::require_admin`] and
/// [`crate::handlers::admin_role::is_admin_caller_trusted`] uses
/// [`admin_identity_attested`] directly per #7707). Given the resolved posture,
/// the caller's re-derived [`AuthLevel`] (see [`resolve_auth_level`]), and the
/// `caller` id the handler is about to act as, returns:
///
///   * `None` — proceed (identity is acceptable for this posture);
///   * `Some(403)` — refuse (`enforce` posture, the caller is only `Claimed`
///     for an identity that is not the trivially-safe anonymous request id).
///
/// Under `advisory` (the v1.0.0 default) a `Claimed` sensitive caller is
/// ALLOWED but WARNed — inert + silent for a single-operator deployment because
/// `resolve_auth_level` returns `Claimed` and the anonymous/`==caller`
/// short-circuits fire. Under `off` the gate is a no-op.
#[must_use]
pub fn enforce_sensitive_identity(
    mode: HttpIdentityMode,
    level: AuthLevel,
    caller: &str,
    endpoint: &str,
) -> Option<Response> {
    if mode == HttpIdentityMode::Off {
        return None;
    }
    // A credential-bound caller (per-agent API key or active verified client
    // certificate mapping to this caller) has proved control of the principal.
    if level.is_key_bound() {
        return None;
    }
    // An anonymous caller is not an assertion of another agent's identity — it
    // only ever sees non-private rows and owns nothing durable, so it is never an
    // IDOR/admin lever. Carve out EVERY HTTP anonymous form so the gate is
    // consistent regardless of which resolver produced the caller string
    // (`enforce_idor_identity` → `anonymous:req-…` on absent/invalid header;
    // `http_caller_ctx` → `anonymous:invalid` on a resolve error) — #2095 MINOR
    // sentinel-divergence alignment. Mirrors the create-path anonymous carve-out.
    if caller.starts_with(crate::identity::sentinels::ANONYMOUS_REQ_PREFIX)
        || caller == crate::identity::sentinels::ANONYMOUS_INVALID
    {
        return None;
    }
    match mode {
        HttpIdentityMode::Off => None,
        HttpIdentityMode::Advisory => {
            tracing::warn!(
                target: crate::handlers::AUTHZ_TRACE_TARGET,
                endpoint,
                caller,
                "#2044 advisory: request acts as named principal {caller:?} on \
                 {endpoint} without a per-agent-key attestation (X-Agent-Id is \
                 self-asserted). Enroll a per-agent api-key + set \
                 AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce to refuse this."
            );
            None
        }
        HttpIdentityMode::Enforce => {
            tracing::warn!(
                target: crate::handlers::AUTHZ_TRACE_TARGET,
                endpoint,
                caller,
                "#2044 enforce: refused unattested named principal {caller:?} on {endpoint}"
            );
            Some(attested_identity_required_response(endpoint))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_is_stable_and_hex() {
        let h = api_key_sha256_hex("hunter2");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        // Stable across calls.
        assert_eq!(h, api_key_sha256_hex("hunter2"));
        assert_ne!(h, api_key_sha256_hex("hunter3"));
    }

    #[tokio::test]
    async fn attested_identity_required_response_message_is_single_spaced() {
        // #7707 r2 (L1): the wire text must stay the single-spaced base string.
        let resp = attested_identity_required_response("run_gc");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["message"],
            "X-Agent-Id is self-asserted; present the agent's enrolled per-agent api-key \
             (X-API-Key) to act as this principal"
        );
        assert!(!v["message"].as_str().unwrap().contains("  "));
        assert_eq!(v["error"], "attested_identity_required");
        assert_eq!(v["endpoint"], "run_gc");
        assert_eq!(bytes.len(), 183, "body length is the base 183 B");
    }

    #[test]
    fn auth_level_ordering_and_key_bound() {
        assert!(AuthLevel::Claimed < AuthLevel::KeyAuthenticated);
        assert!(AuthLevel::KeyAuthenticated < AuthLevel::SignatureAttested);
        assert!(!AuthLevel::Claimed.is_key_bound());
        assert!(AuthLevel::KeyAuthenticated.is_key_bound());
        assert!(AuthLevel::SignatureAttested.is_key_bound());
    }

    fn headers_with(api_key: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(crate::HEADER_API_KEY, api_key.parse().unwrap());
        h
    }

    #[test]
    fn attested_level_snapshot_reads_emptiness_and_level_from_one_map() {
        // #7707 (f): empty map is inert (None), never `Some(Claimed)`.
        let empty = EnrolledAgentKeys::empty();
        assert_eq!(
            attested_level_snapshot(&empty, &headers_with("k"), "root"),
            None
        );
        assert!(admin_identity_attested(&empty, &headers_with("k"), "root"));

        let mut map = std::collections::HashMap::new();
        map.insert(api_key_sha256_hex("root-key"), "root".to_string());
        let armed = EnrolledAgentKeys::from_map(map);
        // Bound key for this caller -> key-authenticated.
        assert_eq!(
            attested_level_snapshot(&armed, &headers_with("root-key"), "root"),
            Some(AuthLevel::KeyAuthenticated)
        );
        // Shared / unknown key, or another principal's key -> claimed, not attested.
        assert_eq!(
            attested_level_snapshot(&armed, &headers_with("shared"), "root"),
            Some(AuthLevel::Claimed)
        );
        assert_eq!(
            attested_level_snapshot(&armed, &headers_with("root-key"), "other"),
            Some(AuthLevel::Claimed)
        );
        assert_eq!(
            attested_level_snapshot(&armed, &axum::http::HeaderMap::new(), "root"),
            Some(AuthLevel::Claimed)
        );
        assert!(admin_identity_attested(
            &armed,
            &headers_with("root-key"),
            "root"
        ));
        assert!(!admin_identity_attested(
            &armed,
            &headers_with("shared"),
            "root"
        ));
    }

    #[test]
    fn enforce_for_request_follows_the_single_snapshot_decision() {
        // #7707: empty -> inert in every mode; armed + claimed -> mode decides.
        let empty = EnrolledAgentKeys::empty();
        let h: IdentityHeaders = headers_with("shared").into();
        for mode in [
            HttpIdentityMode::Off,
            HttpIdentityMode::Advisory,
            HttpIdentityMode::Enforce,
        ] {
            assert!(enforce_for_request(&empty, mode, &h, "root", "ep").is_none());
        }
        let mut map = std::collections::HashMap::new();
        map.insert(api_key_sha256_hex("root-key"), "root".to_string());
        let armed = EnrolledAgentKeys::from_map(map);
        assert!(
            enforce_for_request(&armed, HttpIdentityMode::Advisory, &h, "root", "ep").is_none()
        );
        assert!(enforce_for_request(&armed, HttpIdentityMode::Enforce, &h, "root", "ep").is_some());
    }

    #[test]
    fn off_mode_is_noop() {
        assert!(
            enforce_sensitive_identity(HttpIdentityMode::Off, AuthLevel::Claimed, "alice", "ep")
                .is_none()
        );
    }

    #[test]
    fn advisory_allows_claimed_named_principal() {
        // H1/M1 advisory posture: WARN but allow (default; inert for single-op).
        assert!(
            enforce_sensitive_identity(
                HttpIdentityMode::Advisory,
                AuthLevel::Claimed,
                "alice",
                "ep"
            )
            .is_none()
        );
    }

    #[test]
    fn enforce_refuses_claimed_named_principal() {
        // M1 regression: an unattested named principal is refused under enforce.
        assert!(
            enforce_sensitive_identity(
                HttpIdentityMode::Enforce,
                AuthLevel::Claimed,
                "alice",
                "ep"
            )
            .is_some()
        );
    }

    #[test]
    fn enforce_allows_key_bound_caller() {
        assert!(
            enforce_sensitive_identity(
                HttpIdentityMode::Enforce,
                AuthLevel::KeyAuthenticated,
                "alice",
                "ep"
            )
            .is_none()
        );
    }

    #[test]
    fn enforce_allows_anonymous_request_id() {
        let anon = format!(
            "{}deadbeef",
            crate::identity::sentinels::ANONYMOUS_REQ_PREFIX
        );
        assert!(
            enforce_sensitive_identity(HttpIdentityMode::Enforce, AuthLevel::Claimed, &anon, "ep")
                .is_none()
        );
    }

    #[test]
    fn resolve_auth_level_empty_map_is_claimed() {
        // #3418 — the registry, not a bare map; empty is still the inert posture.
        let map = EnrolledAgentKeys::empty();
        let headers = axum::http::HeaderMap::new();
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "alice"),
            AuthLevel::Claimed
        );
    }

    #[test]
    fn resolve_auth_level_matches_enrolled_key() {
        let mut seed = std::collections::HashMap::new();
        seed.insert(api_key_sha256_hex("alice-token"), "alice".to_string());
        let map = EnrolledAgentKeys::from_map(seed);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            crate::HEADER_API_KEY,
            axum::http::HeaderValue::from_static("alice-token"),
        );
        // Key bound to alice, acting as alice → KeyAuthenticated.
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "alice"),
            AuthLevel::KeyAuthenticated
        );
        // Same key, acting as bob → Claimed (cannot borrow alice's attestation).
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "bob"),
            AuthLevel::Claimed
        );
    }

    #[test]
    fn resolve_auth_level_shared_key_is_claimed() {
        let mut seed = std::collections::HashMap::new();
        seed.insert(api_key_sha256_hex("alice-token"), "alice".to_string());
        let map = EnrolledAgentKeys::from_map(seed);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            crate::HEADER_API_KEY,
            axum::http::HeaderValue::from_static("shared-global-key"),
        );
        assert_eq!(
            resolve_auth_level(&map, &headers.clone().into(), "alice"),
            AuthLevel::Claimed
        );
    }

    fn one_key(token: &str, agent: &str) -> std::collections::HashMap<String, String> {
        std::iter::once((api_key_sha256_hex(token), agent.to_string())).collect()
    }

    /// #4066 X-3/F3 — a ticket installs AT MOST ONCE. A second install that
    /// presents the same (epoch, seq) is a replay of an already-published
    /// load, so it must be refused even though no mutation and no later load
    /// intervened. The struct literal is only writable inside this module;
    /// outside it the ticket is consumed by value and cannot be copied.
    #[test]
    fn a_load_ticket_installs_at_most_once_4066() {
        let registry = EnrolledAgentKeys::empty();
        let first = registry.begin_load();
        let replay = LoadTicket {
            epoch: first.epoch,
            seq: first.seq,
        };
        assert_eq!(
            registry.install_loaded(first, one_key("tok-a", "agent-a")),
            LoadInstall::Installed
        );
        assert_eq!(
            registry.install_loaded(replay, one_key("tok-z", "agent-z")),
            LoadInstall::Superseded,
            "a replayed ticket must not publish a second set"
        );
        let published = registry.snapshot();
        assert!(published.contains_key(&api_key_sha256_hex("tok-a")));
        assert!(!published.contains_key(&api_key_sha256_hex("tok-z")));
    }

    /// #4066 X-4/F4 — the load sequence never wraps. With the counter at
    /// `u64::MAX` the next ticket is EXHAUSTED: it can neither publish a load
    /// nor apply a bind's optimistic insert, and the counter stays put rather
    /// than wrapping to a value every later ticket would compare below.
    #[test]
    fn an_exhausted_load_sequence_fails_closed_4066() {
        let registry = EnrolledAgentKeys::from_map(one_key("tok-a", "agent-a"));
        registry
            .next_load_seq
            .store(u64::MAX, std::sync::atomic::Ordering::Release);

        let load = registry.begin_load();
        assert_eq!(
            registry.install_loaded(load, one_key("tok-z", "agent-z")),
            LoadInstall::Superseded,
            "an exhausted ticket must not publish a load"
        );
        let bind = registry.begin_load();
        assert_eq!(
            registry.mutate_if_current(bind, |m| {
                m.insert(api_key_sha256_hex("tok-y"), "agent-y".to_string());
            }),
            None,
            "an exhausted ticket must not widen the map"
        );
        assert_eq!(
            registry
                .next_load_seq
                .load(std::sync::atomic::Ordering::Acquire),
            u64::MAX,
            "the sequence must not wrap"
        );
        assert_eq!(*registry.snapshot(), one_key("tok-a", "agent-a"));
        assert_eq!(registry.generation(), 0, "nothing was published");

        // A MUTATION still applies: the revoke direction never depends on the
        // sequence, so exhaustion cannot keep a revoked key alive.
        assert!(registry.mutate(|m| m.retain(|_, a| a != "agent-a")));
        assert!(registry.is_empty());
    }

    /// #4066 — a bind's optimistic insert carries a ticket taken BEFORE its
    /// durable write. A revoke published in between makes it refuse (`None`):
    /// the insert could otherwise re-arm a key the revoke just removed. Lives
    /// here since round 1 of #9302: the ticket mint is not public.
    #[test]
    fn a_bind_ticket_older_than_a_revoke_does_not_rearm_4066() {
        let registry = EnrolledAgentKeys::from_map(one_key("tok-b", "agent-b"));
        let ticket = registry.begin_load();
        registry.mutate(|m| m.retain(|_, a| a != "agent-a"));
        let applied = registry.mutate_if_current(ticket, |m| {
            m.insert(api_key_sha256_hex("tok-a"), "agent-a".to_string());
        });
        assert_eq!(applied, None, "a stale bind ticket must not apply");
        assert!(
            !registry
                .snapshot()
                .contains_key(&api_key_sha256_hex("tok-a"))
        );

        // A current ticket applies.
        let ticket = registry.begin_load();
        let applied = registry.mutate_if_current(ticket, |m| {
            m.insert(api_key_sha256_hex("tok-a"), "agent-a".to_string());
        });
        assert_eq!(applied, Some(true));
        assert!(
            registry
                .snapshot()
                .contains_key(&api_key_sha256_hex("tok-a"))
        );
    }
}
