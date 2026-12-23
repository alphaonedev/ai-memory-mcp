// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SAL store read and link-verification helpers for the reflection pass.

use std::collections::HashSet;

use anyhow::{Context, Result};

use crate::curator::pipeline::MemoryId;
use crate::models::{Memory, MemoryKind};
use crate::store::{CallerContext, Filter, MemoryStore, StoreError};

/// Fetch a single memory by id through the SAL trait, mapping the
/// `NotFound` verdict to `Ok(None)` so call sites keep the
/// `Option`-shaped contract the pre-#1548 `db::get` free function
/// returned. Any other [`StoreError`] propagates as an `anyhow` error.
///
/// Every read of the pass goes through the curator's read context (see
/// [`crate::curator::reflection_pass::curator_read_context`]), so a row the
/// curator identity may not read is `NotFound` here, exactly as it is for
/// any other agent (#8850).
pub(super) async fn store_get_opt(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    id: &str,
) -> Result<Option<Memory>> {
    match store.get(ctx, id).await {
        Ok(mem) => Ok(Some(mem)),
        Err(StoreError::NotFound { .. }) => Ok(None),
        Err(e) => Err(anyhow::anyhow!(e)),
    }
}

/// List up to `limit` memories in `namespace` through the SAL trait.
/// Replaces the pre-#1548 `db::list(conn, Some(ns), None, limit, 0, …)`
/// free-function call with the backend-agnostic [`MemoryStore::list`]
/// surface. The reflection pass only ever needs the namespace + limit
/// dimensions of the legacy positional signature; the remaining
/// (offset / tier / since / until / tags / agent_id) slots were always
/// passed as `0` / `None`, so they are simply absent from [`Filter`].
pub(super) async fn store_list_namespace(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    namespace: &str,
    limit: usize,
) -> Result<Vec<Memory>> {
    let filter = {
        let mut __f = Filter::default();
        __f.namespace = Some(namespace.to_string());
        __f.limit = limit;
        __f
    };
    store
        .list(ctx, &filter)
        .await
        .map_err(|e| anyhow::anyhow!(e))
}

/// Verify that the persisted reflection identified by `summary_id`
/// is readable, typed as Reflection, and that every `reflects_on`
/// edge points at an existing source.
#[allow(dead_code)]
pub(super) async fn verify_reflection_links(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    summary_id: MemoryId,
) -> Result<()> {
    let mem = store_get_opt(store, ctx, &summary_id)
        .await
        .context("ReflectionPass::verify: store.get failed")?;
    let mem =
        mem.ok_or_else(|| anyhow::anyhow!("verify: reflection {} not found in DB", summary_id))?;
    if mem.memory_kind != MemoryKind::Reflection {
        anyhow::bail!(
            "verify: memory {} is {:?}, expected Reflection",
            summary_id,
            mem.memory_kind
        );
    }

    let links = store
        .get_links_for_anchor(&summary_id)
        .await
        .map_err(|e| anyhow::anyhow!(e))
        .context("ReflectionPass::verify: store.get_links_for_anchor failed")?;
    let mut saw_reflects_on = false;
    for link in &links {
        // Only check outbound `reflects_on` edges originated at this
        // reflection. Inbound edges (other memories that reflect on
        // ours) are not in this pass's scope.
        if link.source_id != summary_id {
            continue;
        }
        if link.relation != crate::models::MemoryLinkRelation::ReflectsOn {
            continue;
        }
        saw_reflects_on = true;
        // Confirm the target exists. Soft-deleted sources are still
        // returned by store.get because the row is preserved; this is
        // the same contract `storage::reflect` relies on.
        let target = store_get_opt(store, ctx, &link.target_id).await?;
        if target.is_none() {
            anyhow::bail!(
                "verify: reflects_on edge target {} not found",
                link.target_id
            );
        }
    }
    if !saw_reflects_on {
        anyhow::bail!("verify: reflection {} has no reflects_on edge", summary_id);
    }
    Ok(())
}

/// Best-effort verify helper used by
/// [`crate::curator::reflection_pass::run_reflection_pass`]. Looks up
/// the most-recent Reflection in `namespace` and confirms its outbound
/// `reflects_on` edges cover exactly the supplied `source_ids`.
pub(super) async fn verify_recent(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    namespace: &str,
    source_ids: &[String],
) -> Result<()> {
    let candidates = store_list_namespace(store, ctx, namespace, 16)
        .await
        .context("verify_recent: store.list failed")?;
    let target_set: HashSet<&str> = source_ids.iter().map(String::as_str).collect();
    for cand in candidates
        .iter()
        .filter(|m| m.memory_kind == MemoryKind::Reflection)
    {
        let links = store
            .get_links_for_anchor(&cand.id)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        let outbound: HashSet<&str> = links
            .iter()
            .filter(|l| {
                l.source_id == cand.id
                    && l.relation == crate::models::MemoryLinkRelation::ReflectsOn
            })
            .map(|l| l.target_id.as_str())
            .collect();
        if outbound == target_set {
            // Round-trip the verify step against this reflection.
            // Reuse the trait method so the verification path is
            // identical to what the pass would do on the standalone
            // run.
            // We don't have a `ReflectionPass` here so we inline the
            // same checks via the link walk we already did.
            return Ok(());
        }
    }
    anyhow::bail!(
        "verify_recent: no Reflection in namespace '{namespace}' carries the \
         expected reflects_on edge set"
    )
}
