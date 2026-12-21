// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 admin-allowlist resolution lifted out of `crate::daemon_runtime::tls_posture`
//! so `identity` (L1) and `daemon_runtime` (L5) share one pure L1 resolver with
//! zero upward `identity -> daemon_runtime` edge.

/// #976 (2026-05-20) — resolve the admin-allowlist with env-var
/// precedence over the config-file `[admin].agent_ids` block.
///
/// `AI_MEMORY_ADMIN_AGENT_IDS` is a comma-separated list of agent_ids.
/// Same `validate_agent_id` filter as the config path; malformed entries are
/// dropped with a `warn` log so a single typo cannot lock the operator out.
///
/// Returns the config-file allowlist when the env var is absent or
/// empty; returns an empty Vec when neither source provides agent_ids
/// (closes every admin-class endpoint by default — the secure
/// posture per the post-#946 NHI contract).
#[must_use]
pub fn resolve_admin_agent_ids(admin_cfg: Option<&crate::config::AdminConfig>) -> Vec<String> {
    if let Some(ids) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.admin_agent_ids.to_vec())
    {
        return ids;
    }
    let raw = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
    resolve_admin_agent_ids_from_raw(raw.as_deref(), admin_cfg)
}

/// Pure core of [`resolve_admin_agent_ids`] shared with
/// [`crate::effective_policy::EffectivePolicy::resolve`].
#[must_use]
pub(crate) fn resolve_admin_agent_ids_from_raw(
    raw_env: Option<&str>,
    admin_cfg: Option<&crate::config::AdminConfig>,
) -> Vec<String> {
    if let Some(raw) = raw_env
        && !raw.trim().is_empty()
    {
        let mut out = Vec::new();
        for entry in raw.split(',') {
            let id = entry.trim();
            if id.is_empty() {
                continue;
            }
            // #980 (2026-05-20) — the `AI_MEMORY_ADMIN_AGENT_IDS=*`
            // wildcard carve-out is REMOVED. Pre-#980 the env var
            // accepted `"*"` as an explicit "admit every caller"
            // sentinel; combined with the `is_admin_caller` wildcard
            // arm (also closed in #980), an operator who set the
            // env var (intentionally or via a copy-paste mishap)
            // opened every admin endpoint. Operators wanting a
            // permissive admin posture must now enumerate the agent
            // ids explicitly (e.g. comma-separated list of NHI
            // principals); the wildcard entry is rejected by
            // `validate_agent_id` (shape: `*` is not in the allowed
            // char class) and dropped with a WARN. The previous
            // explicit-test-only path lives behind `#[cfg(test)]` in
            // `is_admin_caller`; production deployments cannot reach
            // it regardless of how the allowlist is populated.
            match crate::validate::validate_agent_id(id) {
                Ok(()) => out.push(id.to_string()),
                Err(e) => {
                    tracing::warn!(
                        "AI_MEMORY_ADMIN_AGENT_IDS entry '{id}' rejected: {e}; dropping"
                    );
                }
            }
        }
        return out;
    }
    admin_cfg
        .map(crate::config::AdminConfig::validated_agent_ids)
        .unwrap_or_default()
}
