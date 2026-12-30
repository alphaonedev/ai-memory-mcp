// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Live enrolled per-agent api-key registry and ordered refresh loop
//! (#3418, #4066, #8588).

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
    pub(crate) monitoring: crate::handlers::monitoring::MonitoringConfig,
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
            monitoring: crate::handlers::monitoring::MonitoringConfig::default(),
            monitoring_tls: false,
        }
    }

    /// Assign health-only scopes and actual listener TLS posture before sharing.
    /// Scope assignments remain fixed while enrolled keys refresh/revoke live.
    #[must_use]
    pub fn with_monitoring(
        mut self,
        scopes: crate::handlers::monitoring::MonitoringConfig,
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
    /// Internal mutation helper for the authoritative admin enroll/revoke path
    /// inside `ai-memory-http` (`#9336`).
    pub(crate) fn mutate_internal(
        &self,
        transform: impl FnOnce(&mut std::collections::HashMap<String, String>),
    ) -> bool {
        let guard = self.write_published();
        let mut next = (*guard.map).clone();
        transform(&mut next);
        self.publish_mutation(guard, next)
    }

    /// Test-only mutation seam (sealed in production builds per `#9336`).
    #[cfg(any(test, feature = "test-support"))]
    pub fn mutate(
        &self,
        transform: impl FnOnce(&mut std::collections::HashMap<String, String>),
    ) -> bool {
        self.mutate_internal(transform)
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
    pub(crate) fn mutate_if_current(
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
    pub(crate) fn begin_load(&self) -> LoadTicket {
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
/// Internal ordered refresh funnel (`#4066` / `#9336`): takes a load ticket,
/// runs the authoritative backend query, and publishes through the single
/// staleness-checked state transition. Not `pub` outside `ai-memory-http` in
/// production so external callers cannot supply stale pre-read rows (`#9336`).
pub(crate) async fn refresh_agent_keys_internal<E, F, Fut>(
    registry: &EnrolledAgentKeys,
    load: F,
) -> AgentKeyRefresh
where
    E: std::fmt::Display,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<(String, String)>, E>>,
{
    let ticket = registry.begin_load();
    let loaded = load().await;
    apply_agent_key_refresh(registry, ticket, loaded)
}

/// `#9336` — Sealed production refresh from SQLite `agent_api_keys`: acquires
/// the load ticket FIRST and reads directly from `db` inside the ticket window,
/// making stale pre-read row injection unrepresentable at the API boundary.
pub async fn refresh_agent_keys_from_sqlite(
    registry: &EnrolledAgentKeys,
    db: &crate::Db,
) -> AgentKeyRefresh {
    refresh_agent_keys_internal(registry, || async {
        let guard = db.lock().await;
        crate::db::list_agent_api_keys(&guard.0).map_err(|e| e.to_string())
    })
    .await
}

/// `#9336` — Sealed production refresh from SAL [`crate::store::MemoryStore`]:
/// acquires the load ticket FIRST and reads directly from `store` inside the
/// ticket window, making stale pre-read row injection unrepresentable.
#[cfg(feature = "sal")]
pub async fn refresh_agent_keys_from_store(
    registry: &EnrolledAgentKeys,
    store: &dyn crate::store::MemoryStore,
) -> AgentKeyRefresh {
    refresh_agent_keys_internal(registry, || async {
        store.list_agent_api_keys().await.map_err(|e| e.to_string())
    })
    .await
}

/// Test-only closure-taking refresh seam retained for `#4066` interleaving
/// tests (sealed in production builds per `#9336`).
#[cfg(any(test, feature = "test-support"))]
pub async fn refresh_agent_keys<E, F, Fut>(registry: &EnrolledAgentKeys, load: F) -> AgentKeyRefresh
where
    E: std::fmt::Display,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<(String, String)>, E>>,
{
    refresh_agent_keys_internal(registry, load).await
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
/// registry makes [`super::enforce_for_request`] inert in EVERY mode (the #1985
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::identity_binding::types::api_key_sha256_hex;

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
