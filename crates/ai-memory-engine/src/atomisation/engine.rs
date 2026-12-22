// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Atomisation engine and swappable-LLM builders.

use std::sync::Arc;

use chrono::Utc;
use rusqlite::Connection;

use crate::identity::keypair::AgentKeypair;
use crate::models::Memory;
use crate::storage as db;

use super::curator::{self, Curator};
use super::types::{AtomiseError, AtomiseResult, AtomiserConfig};
use super::{
    MAX_ATOMISATION_DEPTH, archive_source, compute_atom_span, emit_atomisation_complete_event,
    enter_atomisation_pass, list_atoms_of, read_atomised_into, write_atom,
};

/// The atomisation engine.
///
/// Holds the curator (trait object so tests inject a mock), an
/// optional signing keypair (matches the curator pass surface;
/// `None` means writes land unsigned), the substrate connection
/// (`Arc<Mutex<...>>`-wrapped at higher levels — the substrate
/// expects a `&Connection` per call), and the tunables.
///
/// Re-uses `crate::storage::insert` / `crate::storage::create_link_signed`
/// rather than reaching into the DB directly so the substrate-level
/// hook layer (pre_store / post_store / pre_link / post_link) fires
/// for every atom and every `derives_from` edge.
pub struct Atomiser {
    curator: Box<dyn Curator>,
    keypair: Option<Arc<AgentKeypair>>,
    config: AtomiserConfig,
    /// Tier the substrate is running at. When `Keyword`, every
    /// `atomise` call is short-circuited with [`AtomiseError::TierLocked`]
    /// before the source is even loaded. Matches the WT-1-B brief
    /// ("keyword → TierLocked"); other tiers proceed.
    tier: crate::config::FeatureTier,
    /// v0.7.0 (issue #1244) — the resolved curator model name. Stamped
    /// verbatim into the `atomisation_complete` signed-event payload's
    /// `curator_model` field so a downstream auditor walking
    /// `signed_events` can attribute the decomposition to the model
    /// that ACTUALLY ran on this deployment. Defaults to `"unknown"`
    /// (the "truly unresolvable" fallback per the issue) when the
    /// caller doesn't thread the model name through; production sites
    /// call [`Self::with_curator_model`] with the resolved LLM model
    /// id (`OllamaClient::model_name()` etc.) at construction.
    ///
    /// Pre-#1244 the payload field was hardcoded to `"gemma4"`,
    /// surfacing the wrong provenance on every non-gemma deployment
    /// (grok-4.3, claude-opus-4.7, etc. via the post-#1067 path).
    curator_model: String,
}

/// #8753 — map [`crate::identity::owner_stamp::admit_derived_source_for_mutation`]
/// onto the atomise error contract and audit the refusal of an EXISTING row
/// (the caller is `Some` whenever a refusal is possible). The wire answer for
/// a hidden row is the absent-id answer.
fn admit_atomise_source(source: &Memory, read_caller: Option<&str>) -> Result<(), AtomiseError> {
    use crate::identity::owner_stamp::admit_derived_source_for_mutation;
    use crate::visibility::DerivedSourceDenial;
    let site = crate::identity::owner_stamp::MutationSite::sqlite(
        crate::identity::owner_stamp::funnel::ATOMISE,
    );
    let Err(denial) = admit_derived_source_for_mutation(source, read_caller, site) else {
        return Ok(());
    };
    let reason = match denial {
        DerivedSourceDenial::Hidden => "source memory is not readable by this caller",
        DerivedSourceDenial::NotOwned => crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
    };
    if let Some(c) = read_caller {
        crate::governance::audit::record_decision(
            c,
            "refuse",
            crate::models::tool_names::MEMORY_ATOMISE,
            "",
            crate::governance::audit::ForensicPayload::new()
                .ident(crate::models::mcp_names::MEMORY_ID, &source.id)
                .label("reason", reason),
        );
    }
    Err(match denial {
        DerivedSourceDenial::Hidden => AtomiseError::NotFound,
        DerivedSourceDenial::NotOwned => AtomiseError::GovernanceRefused(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_owned(),
        ),
    })
}

impl Atomiser {
    /// Construct an atomiser. `curator` is the LLM-facing surface
    /// (production: [`curator::LlmCurator`]; tests: a mock). `keypair`
    /// is the daemon's Ed25519 identity — when `None`, links land
    /// `unsigned` (mirror of `create_link_signed`'s contract).
    /// `tier` is the resolved feature tier; the keyword tier short-
    /// circuits atomise calls immediately.
    pub fn new(
        curator: Box<dyn Curator>,
        keypair: Option<Arc<AgentKeypair>>,
        config: AtomiserConfig,
        tier: crate::config::FeatureTier,
    ) -> Self {
        Self {
            curator,
            keypair,
            config,
            tier,
            // v0.7.0 (#1244) — "unknown" is the documented fallback
            // for callers (and tests with mock curators) that don't
            // resolve a model. Production sites chain
            // `.with_curator_model(llm.model_name())` after `::new`.
            curator_model: "unknown".to_string(),
        }
    }

    /// v0.7.0 (issue #1244) — builder method that stamps the resolved
    /// curator model name into the atomiser. Threaded into the
    /// `atomisation_complete` signed-event payload as the
    /// `curator_model` field so downstream auditors see the model that
    /// actually ran on this deployment (grok-4.3, claude-opus-4.7,
    /// gemma3:4b, etc.), not the pre-#1244 hardcoded `"gemma4"`.
    ///
    /// Production wiring sites pass `llm_client.model_name()` (from
    /// `crate::llm::OllamaClient`). The model id passes through
    /// verbatim — no normalisation, no defaulting beyond the
    /// `"unknown"` fallback applied by [`Self::new`].
    #[must_use]
    pub fn with_curator_model(mut self, curator_model: impl Into<String>) -> Self {
        let resolved = curator_model.into();
        if !resolved.trim().is_empty() {
            self.curator_model = resolved;
        }
        self
    }

    /// v0.7.0 (issue #1244) — accessor for the resolved curator model.
    /// Exposed for the regression test that pins the
    /// `atomisation_complete` payload's `curator_model` field reflects
    /// the model threaded in at construction.
    #[must_use]
    pub fn curator_model(&self) -> &str {
        &self.curator_model
    }

    /// Cluster-F PERF-5 — accessor for the configured Synchronous-mode
    /// curator retry budget. Used by the `pre_store::auto_atomise.rs`
    /// hook to honour `AtomiserConfig::sync_curator_max_retries`
    /// (compiled default `1`) when the namespace policy has no
    /// explicit `auto_atomise_max_retries` override.
    #[must_use]
    pub fn sync_curator_max_retries(&self) -> u32 {
        self.config.sync_curator_max_retries
    }

    /// Atomise the memory named by `source_id`.
    ///
    /// `max_atom_tokens` overrides the per-call token budget; pass 0
    /// to defer to `config.default_max_atom_tokens`.
    ///
    /// `force` skips the idempotency check (use to re-atomise after
    /// a curator-prompt change). Old atoms are retained and
    /// `atomised_into` is updated to the fresh count.
    ///
    /// # Errors
    ///
    /// See [`AtomiseError`] for the closed enum of failure modes.
    ///
    /// # Async note
    ///
    /// The function is `async` to match the WT-1-B brief signature
    /// even though the substrate body is fully synchronous (sqlite
    /// is blocking; tiktoken is blocking; the curator LLM call is
    /// blocking-on-HTTP-thread). The async signature exists so
    /// callers in tokio-runtime contexts (the MCP server, the
    /// autonomy scheduler) can `await` it without spawning a
    /// blocking task themselves.
    pub async fn atomise(
        &self,
        conn: &Connection,
        source_id: &str,
        max_atom_tokens: u32,
        force: bool,
        calling_agent_id: &str,
    ) -> Result<AtomiseResult, AtomiseError> {
        self.atomise_sync(conn, source_id, max_atom_tokens, force, calling_agent_id)
    }

    /// Sync entry-point — body of [`Self::atomise`]. Exposed for tests
    /// that prefer to call without tokio scaffolding. Uses the
    /// configured `curator_max_retries` (deferred-path default).
    pub fn atomise_sync(
        &self,
        conn: &Connection,
        source_id: &str,
        max_atom_tokens: u32,
        force: bool,
        calling_agent_id: &str,
    ) -> Result<AtomiseResult, AtomiseError> {
        self.atomise_sync_with_retries(
            conn,
            source_id,
            max_atom_tokens,
            force,
            calling_agent_id,
            self.config.curator_max_retries,
        )
    }

    /// Cluster-F PERF-5 — variant of [`Self::atomise_sync`] that takes
    /// an explicit per-call `max_retries` override. The Synchronous
    /// `pre_store` path uses this with `sync_curator_max_retries`
    /// (default 1) so the operator's `memory_store` envelope is not
    /// inflated by the full deferred-path retry budget. Per-namespace
    /// override via `GovernancePolicy::auto_atomise_max_retries`
    /// flows through this entry-point.
    ///
    /// # Errors
    ///
    /// See [`AtomiseError`] for the closed enum.
    pub fn atomise_sync_with_retries(
        &self,
        conn: &Connection,
        source_id: &str,
        max_atom_tokens: u32,
        force: bool,
        calling_agent_id: &str,
        max_retries: u32,
    ) -> Result<AtomiseResult, AtomiseError> {
        // Trusted entry (CLI operator, `pre_store` auto-atomise hook): no
        // per-caller source gate, the `None` trust-all posture.
        self.atomise_core(
            conn,
            source_id,
            max_atom_tokens,
            force,
            calling_agent_id,
            max_retries,
            None,
        )
    }

    /// #8753 — the CALLER-BOUND entry for a request surface (MCP
    /// `memory_atomise`). Identical to [`Self::atomise_sync`] except the
    /// loaded source must pass
    /// [`crate::visibility::admit_derived_source`] with a mutating use for
    /// `read_caller` BEFORE the idempotency read, the curator round-trip or
    /// the archive: a row `memory_get` hides answers exactly like an absent
    /// id ([`AtomiseError::NotFound`]); a readable row the caller does not
    /// own answers [`AtomiseError::GovernanceRefused`] with
    /// [`crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY`]. Both leave the
    /// source untouched and send nothing to the curator. `None` keeps the
    /// documented single-tenant trust-all posture.
    ///
    /// # Errors
    ///
    /// See [`AtomiseError`] for the closed enum.
    pub fn atomise_sync_as_caller(
        &self,
        conn: &Connection,
        source_id: &str,
        max_atom_tokens: u32,
        force: bool,
        calling_agent_id: &str,
        read_caller: Option<&str>,
    ) -> Result<AtomiseResult, AtomiseError> {
        self.atomise_core(
            conn,
            source_id,
            max_atom_tokens,
            force,
            calling_agent_id,
            self.config.curator_max_retries,
            read_caller,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn atomise_core(
        &self,
        conn: &Connection,
        source_id: &str,
        max_atom_tokens: u32,
        force: bool,
        calling_agent_id: &str,
        max_retries: u32,
        read_caller: Option<&str>,
    ) -> Result<AtomiseResult, AtomiseError> {
        // ARCH-5 (FX-6) — atomisation-pass cycle-depth guard. Acquire
        // the per-thread depth guard BEFORE any substrate work so a
        // nested atomise triggered by a `pre_store` / `post_store` hook
        // on a freshly-minted atom observes the higher depth and
        // refuses on entry. The guard is bound to `_depth_guard` (a
        // named binding) so Rust retains the RAII drop until the full
        // atomise body completes; a bare `let _ = ...` would drop the
        // guard at the end of the statement and let nested calls
        // escape the cap. Mirrors the discipline in
        // `crate::synthesis::enter_synthesis_pass` (issue #1240).
        let (_depth, _depth_guard) = enter_atomisation_pass();
        if _depth > MAX_ATOMISATION_DEPTH {
            tracing::warn!(
                target: "atomisation",
                source_id = %source_id,
                attempted = _depth,
                cap = MAX_ATOMISATION_DEPTH,
                "atomisation.depth_exceeded",
            );
            return Err(AtomiseError::DepthExceeded {
                attempted: _depth,
                cap: MAX_ATOMISATION_DEPTH,
            });
        }

        // Step 3 — tier check (pulled forward of step 1 so we don't burn
        // a DB read when the daemon is on keyword tier).
        if self.tier == crate::config::FeatureTier::Keyword {
            return Err(AtomiseError::TierLocked);
        }

        let budget = if max_atom_tokens == 0 {
            self.config.default_max_atom_tokens
        } else {
            max_atom_tokens
        };

        // Step 1 — load source memory.
        let source = db::get(conn, source_id)
            .map_err(|e| AtomiseError::DbError(e.to_string()))?
            .ok_or(AtomiseError::NotFound)?;
        // #8753 — gate the SAME loaded row (no second read, no TOCTOU) before
        // anything observes or changes it; the idempotency answer below would
        // otherwise leak a hidden row's atom ids.
        admit_atomise_source(&source, read_caller)?;

        // Step 2 — idempotency check.
        if !force {
            if let Some(atomised_into) = read_atomised_into(conn, source_id)
                .map_err(|e| AtomiseError::DbError(e.to_string()))?
            {
                if atomised_into > 0 {
                    let existing = list_atoms_of(conn, source_id)
                        .map_err(|e| AtomiseError::DbError(e.to_string()))?;
                    return Err(AtomiseError::AlreadyAtomised {
                        source_id: source_id.to_string(),
                        existing_atom_ids: existing,
                    });
                }
            }
        }

        // Step 4 — pre-flight token count. Sources at or under the
        // budget can never produce a useful split.
        let source_tokens = db::count_tokens_cl100k(&source.content);
        if source_tokens <= budget as usize {
            return Err(AtomiseError::SourceTooSmall);
        }

        // Step 5 + 6 — curator round-trip. `max_retries` is the
        // per-call override (Cluster-F PERF-5): the deferred path
        // passes `config.curator_max_retries` (3 by default), the
        // Synchronous `pre_store` path passes
        // `config.sync_curator_max_retries` (1 by default).
        // #8443 (arXiv 2610.38209) - the owner named to the curator is the
        // stored row's agent_id (store-resolved, never read from content).
        //
        // A source the calling agent did not write is foreign content: the
        // curator gets no owner, the text is labelled with its principal,
        // and each atom inherits that principal (the atom's own agent_id is
        // the caller, so without the stamp the split would launder it).
        // A substrate caller (a reserved writer id) is not the owner: the
        // owner is then the namespace owner or the bound principal, never
        // guessed from the source's author (#8443 C-L1, invariant 1).
        let (store_owner, principals) = if crate::validate::RESERVED_AGENT_IDS
            .contains(&calling_agent_id)
        {
            let ns_owner =
                crate::storage::namespace_owner(conn, &source.namespace).unwrap_or_else(|e| {
                    crate::role_grounding::warn_owner_lookup_failed(&source.namespace, &e);
                    None
                });
            let hint = crate::role_grounding::substrate_owner_hint(ns_owner, &source.namespace);
            crate::role_grounding::effective_principals_with(
                &[&source.metadata],
                hint.as_deref(),
                Some(calling_agent_id),
            )
        } else {
            crate::role_grounding::effective_principals(&[&source.metadata], Some(calling_agent_id))
        };
        let source_principal = principals.into_iter().next().flatten();
        let (grounded_owner, curator_text) = match source_principal.as_ref() {
            None => (store_owner.as_deref(), source.content.clone()),
            Some(p) => {
                // The label line carries a per-prompt random boundary the
                // content cannot know (#8443); a collision refuses.
                let boundary = crate::role_grounding::pick_boundary(
                    &[source.title.as_str(), source.content.as_str()],
                    &mut crate::role_grounding::FrameBoundary::generate,
                )
                .map_err(|e| AtomiseError::CuratorFailed(e.to_string()))?;
                let labelled =
                    crate::role_grounding::label_source(&source.title, &source.content, Some(p)).1;
                (
                    None,
                    crate::role_grounding::bind_frame_label(&labelled, &boundary),
                )
            }
        };
        let atoms = self
            .curator
            .decompose_grounded(grounded_owner, &curator_text, budget, max_retries)
            .map_err(|e| match e {
                curator::CuratorError::LlmUnavailable(d)
                | curator::CuratorError::MalformedResponse(d) => AtomiseError::CuratorFailed(d),
            })?;

        // Step 7 — empty atoms = "cannot decompose" → SourceTooSmall.
        if atoms.is_empty() {
            return Err(AtomiseError::SourceTooSmall);
        }

        // Cap the count to the brief's [2..=10] envelope. The prompt
        // pins this, but a misbehaving LLM could return e.g. 50; clamp
        // here so the substrate never writes outside the contract.
        let atom_count = atoms.len().min(self.config.max_atoms_per_source);
        if atom_count < self.config.min_atoms_per_source {
            return Err(AtomiseError::SourceTooSmall);
        }
        let atoms: Vec<curator::Atom> = atoms.into_iter().take(atom_count).collect();

        // Step 8 — per-atom transactional write. We iterate atom-by-atom
        // so the hook layer fires per atom (the brief's "atoms are
        // first-class memory_store ops" contract). A governance refusal
        // mid-batch surfaces with the atom index; PRIOR atoms remain
        // committed (they were valid writes by themselves).
        //
        // v0.7.0 Form 4 (issue #757) — atom-grain span fact-provenance.
        // We compute a `SourceSpan` byte-range for each atom into the
        // parent source body. The substring search advances a running
        // cursor so duplicate prefixes across atoms (e.g. two atoms
        // that both quote the same phrase) get assigned non-overlapping
        // spans in the order the curator emitted them. Atoms whose
        // text cannot be located fall back to `None` for the span
        // (curator may have paraphrased) — the substrate still records
        // `source_uri = doc:<parent>` so the lineage edge is preserved
        // even when the byte-range is unrecoverable.
        let mut atom_ids: Vec<String> = Vec::with_capacity(atom_count);
        let mut search_cursor: usize = 0;
        for (idx, atom) in atoms.iter().enumerate() {
            let span = compute_atom_span(&source.content, &atom.text, &mut search_cursor);
            let atom_id = write_atom(
                conn,
                &source,
                atom,
                span,
                calling_agent_id,
                source_principal.as_ref(),
                self.keypair.as_deref(),
            )
            .map_err(|e| {
                if let Some(refusal) = e.downcast_ref::<crate::storage::GovernanceRefusal>() {
                    AtomiseError::GovernanceRefused(format!("atom[{idx}]: {}", refusal.reason))
                } else {
                    AtomiseError::DbError(format!("atom[{idx}]: {e}"))
                }
            })?;
            atom_ids.push(atom_id);
        }

        // Step 9 — archive the source in a SEPARATE transaction. The
        // per-atom hooks have already fired by this point, so the
        // source is still live during those hook callbacks (the WT-1-C
        // resolver can switch over only after this commit lands).
        let archived_at = Utc::now().to_rfc3339();
        let atom_count_i64 = i64::try_from(atom_count).unwrap_or(i64::MAX);
        archive_source(conn, source_id, atom_count_i64, &archived_at)
            .map_err(|e| AtomiseError::DbError(e.to_string()))?;

        // Step 10 — emit the atomisation_complete signed_event.
        emit_atomisation_complete_event(
            conn,
            source_id,
            &atom_ids,
            atom_count,
            calling_agent_id,
            &archived_at,
            self.keypair.as_deref(),
            &self.curator_model,
        )
        .map_err(|e| AtomiseError::DbError(e.to_string()))?;

        Ok(AtomiseResult {
            source_id: source_id.to_string(),
            atom_ids,
            atom_count,
            archived_at,
        })
    }
}

// ---------------------------------------------------------------------------
// v1.0.0 #2983/#2984 — shared atomiser construction.
//
// Two production surfaces build an atomiser from the SAME resolved
// `[llm]` client, and both must stamp the LIVE `curator_model` so the
// signed `atomisation_complete` payload attests the model that actually
// ran (#1244 / #2172). Keeping ONE builder here means the HTTP worker
// cannot drift from the MCP handler.
// ---------------------------------------------------------------------------

/// Adapter letting the HTTP daemon's swappable-LLM snapshot
/// (`Arc<Option<OllamaClient>>`, the #2166 shape) drive the curator
/// WITHOUT cloning the client. The snapshot is captured at DRAIN time,
/// so the atomiser this yields can never outlive the operator's
/// currently-resolved vendor by more than one job.
struct SwappedLlmCurator(Arc<Option<crate::llm::OllamaClient>>);

impl curator::LlmGenerate for SwappedLlmCurator {
    fn generate(
        &self,
        prompt: &str,
        system: Option<&str>,
    ) -> Result<String, curator::CuratorError> {
        let Some(c) = self.0.as_ref().as_ref() else {
            return Err(curator::CuratorError::LlmUnavailable(
                "LLM client was swapped away between enqueue and drain".to_string(),
            ));
        };
        crate::llm::OllamaClient::generate(c, prompt, system)
            .map_err(|e| curator::CuratorError::LlmUnavailable(e.to_string()))
    }

    fn generate_with_tools(
        &self,
        prompt: &str,
        system: Option<&str>,
        tools: &[crate::llm::ToolDef],
    ) -> Result<crate::llm::ChatOutcome, curator::CuratorError> {
        let Some(c) = self.0.as_ref().as_ref() else {
            return Err(curator::CuratorError::LlmUnavailable(
                "LLM client was swapped away between enqueue and drain".to_string(),
            ));
        };
        crate::llm::OllamaClient::generate_with_tools(c, prompt, system, tools)
            .map_err(|e| curator::CuratorError::LlmUnavailable(e.to_string()))
    }
}

/// Build an [`Atomiser`] over any [`curator::LlmGenerate`] surface,
/// stamping `curator_model` so the signed `atomisation_complete` payload
/// names the model that actually ran.
#[must_use]
pub fn build_atomiser<L: curator::LlmGenerate + Send + Sync + 'static>(
    llm: L,
    curator_model: &str,
    tier: crate::config::FeatureTier,
    keypair: Option<&AgentKeypair>,
) -> Arc<Atomiser> {
    let curator: Box<dyn Curator> = Box::new(curator::LlmCurator::new(llm));
    Arc::new(
        Atomiser::new(
            curator,
            keypair.map(|kp| Arc::new(kp.clone())),
            AtomiserConfig::default(),
            tier,
        )
        .with_curator_model(curator_model.to_string()),
    )
}

/// v1.0.0 #2984/#2986 — resolve the CURRENT atomiser from the HTTP
/// daemon's swappable `[llm]` handle.
///
/// Returns `None` when no LLM is wired (keyword/semantic tier,
/// inference egress refused, or a disabling `[llm]` reload landed) —
/// which the background worker reports as
/// `skipped_no_curator`, never as a silent success. Called at DRAIN
/// time, never at boot: that is what makes a stale, revoked-vendor
/// atomiser structurally impossible (the #2172 lesson).
#[must_use]
pub fn build_atomiser_from_swappable(
    llm: &crate::reload::SwappableLlm,
    tier: crate::config::FeatureTier,
    keypair: Option<&AgentKeypair>,
) -> Option<Arc<Atomiser>> {
    let snapshot = llm.current();
    let model = snapshot.as_ref().as_ref()?.model_name().to_string();
    Some(build_atomiser(
        SwappedLlmCurator(snapshot),
        &model,
        tier,
        keypair,
    ))
}
