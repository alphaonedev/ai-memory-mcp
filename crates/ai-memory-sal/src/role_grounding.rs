// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SAL wiring for [`crate::security_role_grounding`] (#8443 / #10749): inherent
//! `ContentPrincipal::from_caller_context` and `namespace_owner_via_store`.

use crate::security_role_grounding::{ContentPrincipal, PrincipalError, author_of};
use crate::{CallerContext, MemoryStore};

/// Principal for the authenticated caller of a SAL call.
///
/// # Errors
/// See [`ContentPrincipal::from_caller`].
pub fn content_principal_from_caller_context(
    ctx: &CallerContext,
) -> Result<ContentPrincipal, PrincipalError> {
    ContentPrincipal::from_caller(&ctx.agent_id)
}

/// The namespace owner of `namespace` through the SAL: the `metadata.agent_id`
/// of the first namespace-standard memory found walking the inheritance chain
/// leaf-first (the twin of `storage::namespace_owner` and of the postgres
/// `pg_resolve_namespace_owner`). A substrate pass uses it as the owner hint so
/// the id it writes under is never mistaken for the owner (issue #8443, code
/// M1). Any read fault or unsupported capability is `None`: the pass then
/// fails closed and treats every non-writer author as foreign.
pub async fn namespace_owner_via_store(
    store: &dyn MemoryStore,
    ctx: &CallerContext,
    namespace: &str,
) -> Option<String> {
    let chain = match store.build_namespace_chain(namespace).await {
        Ok(chain) => chain,
        Err(e) => {
            tracing::warn!(
                namespace,
                error = %e,
                "role grounding: namespace chain lookup failed; no owner (#8443)"
            );
            return None;
        }
    };
    for level in chain.iter().rev() {
        let standard_id = match store.get_namespace_standard(ctx, level).await {
            Ok(Some((standard_id, _parent))) => standard_id,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(
                    namespace = %level,
                    error = %e,
                    "role grounding: namespace standard lookup failed; level skipped (#8443)"
                );
                continue;
            }
        };
        let Ok(standard) = store.get(ctx, &standard_id).await else {
            tracing::warn!(
                namespace = %level,
                "role grounding: namespace standard row unreadable; level skipped (#8443)"
            );
            continue;
        };
        if let Some(owner) = author_of(&standard.metadata) {
            return Some(owner.to_string());
        }
    }
    None
}
