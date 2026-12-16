// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boot-time TLS material resolution, bind guards, passphrase loading, and
//! security-posture helpers for [`crate::daemon_runtime`]. Leaf module.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::tls;

/// #3065 (Wave-2 Cluster B, cert-core) — resolve the LIVE `ADMIN_HEADER_TRUST`
/// identity boot-gate inputs and apply the refusal. Extracted from [`run`] so
/// the daemon-side WIRING (posture / header-trust env reads, mTLS-allowlist file
/// load + fingerprint count, [`crate::handlers::admin_role::AdminHeaderTrustBootInputs`]
/// assembly, and the refusal → boot-abort) is unit-testable end-to-end — the
/// pure verdict fn `admin_header_trust_boot_refusal` is separately tested, but
/// the wiring that feeds it live config is what this covers.
///
/// `run` calls this ONCE at boot with the resolved HTTP identity-binding mode,
/// the enrolled per-agent api-key count, and the `--mtls-allowlist` path.
/// `Ok(())` permits boot; `Err` refuses (the daemon aborts) — either the pure
/// `admin_header_trust_boot_refusal` reason (dangerous header-trust topology) or
/// a fail-closed mTLS-allowlist read error.
///
/// Cheap short-circuit: the allowlist file is only read when the gate could
/// actually bite (certified/asi-hard posture engaged AND header-trust on); the
/// pure verdict fn re-checks both defensively. Absent `--mtls-allowlist` ⇒ 0
/// fingerprints (which the `!= 1` boundary refuses under the dangerous combo).
///
/// # Errors
/// Returns the refusal reason for the dangerous header-trust topology, or the
/// mTLS-allowlist read error (fail-closed — the same file
/// `load_mtls_rustls_config` would reject moments later).
pub(crate) async fn enforce_admin_header_trust_boot_gate(
    http_identity_mode: crate::config::HttpIdentityMode,
    agent_api_key_count: usize,
    mtls_allowlist: Option<&std::path::Path>,
) -> Result<()> {
    let posture_engaged = crate::security_profile::is_asi_hard()
        || crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()?;
    if !(posture_engaged && crate::handlers::admin_role::admin_header_trust_enabled()) {
        return Ok(());
    }
    let mtls_allowlist_len = match mtls_allowlist {
        Some(path) => crate::tls::load_fingerprint_allowlist(path)
            .await
            .with_context(|| {
                format!(
                    "#3065 admin-header-trust boot gate: cannot read the inbound mTLS \
                     allowlist {}",
                    path.display()
                )
            })?
            .len(),
        None => 0,
    };
    let inputs = crate::handlers::admin_role::AdminHeaderTrustBootInputs {
        posture_engaged,
        header_trust_enabled: true,
        mtls_allowlist_len,
        attested_identity_enforced: http_identity_mode == crate::config::HttpIdentityMode::Enforce,
        agent_api_key_count,
    };
    if let Some(reason) = crate::handlers::admin_role::admin_header_trust_boot_refusal(inputs) {
        anyhow::bail!(reason);
    }
    Ok(())
}

/// #7707 — boot signal for allowlisted admin ids that cannot be key-attested.
///
/// Applies [`crate::handlers::admin_role::unattested_admin_boot_reason`]: a WARN
/// by default, and a boot REFUSAL under the certified / asi-hard posture, the
/// same posture test [`enforce_admin_header_trust_boot_gate`] (#3065) uses. The
/// reason is operator log text, never caller-facing.
///
/// # Errors
/// Returns the reason when the posture is engaged and an admin id is unkeyed.
pub(crate) fn enforce_unattested_admin_boot_gate(
    http_identity_mode: crate::config::HttpIdentityMode,
    enrolled: &std::collections::HashMap<String, String>,
    admin_ids: &[String],
) -> Result<()> {
    let Some(reason) = crate::handlers::admin_role::unattested_admin_boot_reason(
        http_identity_mode,
        enrolled,
        admin_ids,
    ) else {
        return Ok(());
    };
    let posture_engaged = crate::security_profile::is_asi_hard()
        || crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()?;
    crate::handlers::admin_role::unattested_admin_boot_decision(Some(reason), posture_engaged)
}

/// Read the `SQLCipher` passphrase from `path`. Strips a single trailing
/// newline / CRLF; rejects an empty passphrase (post-strip) with an error;
/// preserves all other internal whitespace.
///
/// v0.7.0 #1055 (Agent-2 #5) — on Unix, the function rejects the
/// passphrase file when its mode allows ANY group or world access
/// (`mode & 0o077 != 0`). Pre-#1055 the function accepted
/// world-readable / group-readable files even though CLAUDE.md and
/// the doc comment at `src/storage/connection.rs:139-141` promise the
/// passphrase file is mode 0400. Any local user with read access to
/// the configured path could read the `SQLCipher` passphrase and
/// decrypt the on-disk DB offline. Operators with a legitimate need
/// for the legacy permissive posture (shared-container deploys where
/// the secret is already gated upstream by the orchestrator) can opt
/// back in via `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1`. The
/// unsafe override is logged at WARN on every fire.
///
/// # Errors
///
/// - The file cannot be read (e.g. missing, permission denied).
/// - The passphrase, after stripping the trailing newline, is empty.
/// - (Unix only, post-#1055) the file's mode allows group or world
///   access without the env-var escape hatch.
pub fn passphrase_from_file(path: &Path) -> Result<String> {
    // #1790 finding 2 (parity) — open the file ONCE and perform the #1055
    // permission check on THAT handle (`f.metadata()` = fstat), then read the
    // bytes from the SAME handle. The pre-fix form did `fs::metadata(path)`
    // then `fs::read_to_string(path)` — two path lookups, so a local attacker
    // could swap a 0400 decoy past the gate and have the real, lax-mode
    // passphrase file read instead (TOCTOU): the fail-closed gate no longer
    // bound the bytes actually read. `identity::keypair::load_keypair_from_disk`
    // (.priv), `encryption` (master KEK) and `governance::capability`
    // (.caproot) were all fixed to the single-handle form by #1790; this
    // secret-file loader was the one that was missed.
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("reading passphrase file {}", path.display()))?;
    // v0.7.0 #1055 — Unix permission check. We use the `mode & 0o077`
    // bitmask which fires on any group or world rwx bit. Windows
    // has no equivalent file-mode ACL primitive; the check is
    // compile-conditional so the function still works on cross-
    // platform builds.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f.metadata().with_context(|| {
            format!(
                "stat passphrase file {} for permission check (#1055)",
                path.display()
            )
        })?;
        let mode = meta.permissions().mode();
        let lax_bits = mode & 0o077;
        if lax_bits != 0 {
            let fail_open = std::env::var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS")
                .map(|v| crate::security_profile::is_truthy(&v))
                .unwrap_or(false);
            if fail_open {
                tracing::warn!(
                    target: "ai_memory::daemon_runtime",
                    path = %path.display(),
                    mode = format!("{:o}", mode & 0o777),
                    "passphrase_from_file: file is group/world-readable; \
                     AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1 — accepting \
                     (UNSAFE, legacy posture). Tighten with `chmod 0400 <path>` \
                     and clear the env var."
                );
            } else {
                anyhow::bail!(
                    "passphrase file {} has lax permissions (mode {:o}, group/world bits set); \
                     tighten with `chmod 0400 {}` OR set \
                     AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1 to opt out (#1055)",
                    path.display(),
                    mode & 0o777,
                    path.display(),
                );
            }
        }
    }
    let mut raw = String::new();
    {
        use std::io::Read as _;
        f.read_to_string(&mut raw)
            .with_context(|| format!("reading passphrase file {}", path.display()))?;
    }
    let passphrase = raw.trim_end_matches(['\n', '\r']).to_string();
    // #1258 — zeroize the intermediate `raw` buffer so the secret bytes
    // do not linger on the heap after we hand the trimmed copy to the
    // caller. The returned String is moved into process-private `OnceLock`
    // state (`storage::set_db_passphrase`) and is not zeroized — it lives
    // for the process lifetime by design (#3213).
    {
        use zeroize::Zeroize;
        raw.zeroize();
    }
    if passphrase.is_empty() {
        anyhow::bail!("passphrase file {} is empty", path.display());
    }
    Ok(passphrase)
}

/// #976 (2026-05-20) — resolve the admin-allowlist with env-var
/// precedence over the config-file `[admin].agent_ids` block.
///
/// `AI_MEMORY_ADMIN_AGENT_IDS` is a comma-separated list of agent_ids.
/// The wildcard `*` is honoured (every authenticated caller becomes
/// admin — appropriate for test daemons + container deploys that
/// receive the admin allowlist from orchestration secrets instead of a
/// shipped config.toml). Same `validate_agent_id` filter as the config
/// path; malformed entries are dropped with a `warn` log so a single
/// typo cannot lock the operator out.
///
/// Returns the config-file allowlist when the env var is absent or
/// empty; returns an empty Vec when neither source provides agent_ids
/// (closes every admin-class endpoint by default — the secure
/// posture per the post-#946 NHI contract).
#[must_use]
pub fn resolve_admin_agent_ids(admin_cfg: Option<&crate::config::AdminConfig>) -> Vec<String> {
    if let Ok(raw) = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS")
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

/// #1458 (SEC, MED) — operator opt-in: when `AI_MEMORY_REQUIRE_API_KEY`
/// is truthy, the daemon hard-refuses to start without an `api_key` on
/// ANY bind host (including loopback). This is the hardened posture for
/// deployments that front the daemon with a reverse proxy /
/// `--network=host` container / `socat` forward — the loopback host
/// string the daemon sees does not reflect off-host reachability, so the
/// string-match loopback guard alone cannot protect them.
pub(super) fn require_api_key_strict() -> bool {
    require_api_key_strict_value(std::env::var("AI_MEMORY_REQUIRE_API_KEY").ok().as_deref())
}

/// Pure parser for the [`require_api_key_strict`] env value — truthy on
/// `"1"` / `"true"` (case-insensitive), false otherwise (including absent).
///
/// Factored out so the parse behaviour is unit-testable WITHOUT mutating the
/// process-global `AI_MEMORY_REQUIRE_API_KEY`. The pre-#2567 test set/removed
/// that var directly, which under the DEFAULT multi-threaded test harness (the
/// SAL-only feature gate — the `--test-threads=1` coverage/postgres gates
/// serialise and so never saw it) RACED any concurrently-running test that
/// reads it through the boot path (`serve` → [`api_key_bind_guard`] →
/// `require_api_key_strict`), causing a spurious #1458 API-key refusal in
/// `serve_bootstrap_failure_returns_typed_fatal_shutdown`.
pub(super) fn require_api_key_strict_value(value: Option<&str>) -> bool {
    value
        .map(|v| crate::security_profile::is_truthy(v))
        .unwrap_or(false)
}

/// #2032 M2 (class-a, 5-agent vote `4d3ea1c5`) — env name for the
/// "TLS terminated upstream" acknowledgement escape hatch. When truthy the
/// operator asserts a reverse proxy / service-mesh sidecar terminates TLS in
/// front of the daemon, so a non-loopback bind without in-process TLS is an
/// accepted posture.
///
/// #3705 removed this hatch: a truthy value now refuses boot as a downgrade
/// path ([`allow_plaintext_nonloopback_enabled`]); it never permits a
/// plaintext bind (#4006).
pub const ENV_ALLOW_PLAINTEXT_NONLOOPBACK: &str = "AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK";

/// #2032 M2 (class-a, 5-agent vote `4d3ea1c5`) — env name for the
/// fail-closed-now TLS opt-in. When truthy the operator demands in-process
/// TLS on every bind; a plaintext bind is refused.
///
/// Since #3705 the floor is always in force ([`require_tls_enabled`]); a
/// falsy or unrecognised value refuses boot rather than making TLS optional
/// (#4006).
pub const ENV_REQUIRE_TLS: &str = "AI_MEMORY_REQUIRE_TLS";

/// #2032 M2 → #3705 — the `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` hatch is a
/// REMOVED downgrade path: it can never open a plaintext bind again. A
/// truthy value refuses boot
/// ([`crate::transit_encryption::enforce_no_downgrade_paths`]); this
/// resolver therefore always answers `false`.
#[must_use]
pub fn allow_plaintext_nonloopback_enabled() -> bool {
    false
}

/// #2032 M2 → #3705 — in-process TLS is a FLOOR on every bind, so the
/// requirement is always in force. The `AI_MEMORY_REQUIRE_TLS` token is
/// validated through the ONE truthy grammar by
/// [`crate::transit_encryption::enforce_require_tls_token`]: unset and every
/// canonical truthy token affirm the floor; a falsy or unrecognised token
/// refuses boot instead of silently leaving TLS optional.
#[must_use]
pub fn require_tls_enabled() -> bool {
    true
}

/// #1458 (SEC, MED) — decide whether the daemon may bind given the
/// configured api_key, the bind `host`, and the `strict` opt-in.
///
/// Returns:
///   - `Ok(None)` — safe to bind silently (api_key is set);
///   - `Ok(Some(warning))` — bind permitted but emit `warning` (keyless
///     loopback, default single-tenant posture);
///   - `Err(reason)` — refuse to bind (keyless non-loopback, or keyless
///     under the `strict` opt-in).
///
/// Pulled out of `bootstrap_serve` so all three outcomes are unit
/// testable without standing up a daemon.
pub(super) fn api_key_bind_guard(
    api_key_present: bool,
    host: &str,
    strict: bool,
) -> std::result::Result<Option<String>, String> {
    if api_key_present {
        return Ok(None);
    }
    if strict {
        return Err(format!(
            "refusing to start without an API key: AI_MEMORY_REQUIRE_API_KEY is set, which \
             mandates `api_key` on every bind (requested host {host:?}). A reverse proxy, \
             --network=host container, or socat forward can present loopback to the daemon \
             while exposing it off-host, so the loopback guard alone is insufficient. \
             Set top-level `api_key = \"...\"` in config (or --api-key on the CLI), or unset \
             AI_MEMORY_REQUIRE_API_KEY to fall back to the loopback-only default. (#1458)"
        ));
    }
    if !host_is_loopback(host) {
        return Err(format!(
            "refusing to bind to non-loopback address {host:?} without an API key: \
             the daemon's api_key is unset (default-off auth would expose every \
             privileged endpoint to any caller that can reach the bind address). \
             Either set top-level `api_key = \"...\"` in config (or --api-key on the CLI) and rebind, \
             or rebind to 127.0.0.1 / ::1 / localhost for a single-tenant deployment. \
             (v0.7.0 fix campaign S5-C1, 2026-05-13. Note: api_key is a TOP-LEVEL \
             AppConfig field per src/config.rs:2283; [api] subsection is silently ignored by serde.)"
        ));
    }
    Ok(Some(format!(
        "API key NOT configured — daemon bound to loopback {host:?}. \
         Privileged endpoints (POST /memories, /links, /agents, /subscriptions) \
         accept any caller that reaches this listener. #1458: a reverse proxy, \
         --network=host container, or socat forward presents loopback to the daemon \
         while exposing it off-host, re-opening this keyless write surface — set \
         top-level `api_key = \"...\"` (or AI_MEMORY_REQUIRE_API_KEY=1 to hard-require it) \
         for any deployment that is not strictly single-tenant on this host. \
         /approve and /reject remain HMAC-gated regardless."
    )))
}

/// Same loopback host set [`api_key_bind_guard`] recognises. Factored so the
/// posture-warning matrix below shares one definition with the bind guard.
/// #2477 — delegates to the shared SSOT in [`crate::tls::host_is_loopback`]
/// so the inbound bind guard and the outbound federation peer-scheme guard
/// can never drift apart on what "loopback" means.
pub(super) fn host_is_loopback(host: &str) -> bool {
    crate::tls::host_is_loopback(host)
}

/// R-04 / R-12 (#1798 full-spectrum review) — boot-time security-posture
/// warnings for a NON-LOOPBACK bind. Mirrors the [`api_key_bind_guard`]
/// precedent: pure + unit-testable, returning the warning strings (the caller
/// emits each via `tracing::warn!`). Loopback binds (the single-tenant default
/// posture) return an empty vec — these are off-host-reachability concerns.
///
/// - **R-04** — permissions mode resolves to `Enforce` but ZERO permission
///   rules are configured: the operator opted into enforcement, yet with no
///   rules the pipeline gates nothing (allow-on-silence default), so writes
///   are effectively ungated. Surfacing this prevents a false sense of
///   protection.
/// - **R-12** — agent attestation is permissive (the default): writes land
///   `attest_level = claimed` with unverified caller identity — a notable
///   posture for an off-host / multi-tenant listener.
pub(super) fn boot_security_posture_warnings(
    host: &str,
    permissions_mode: crate::config::PermissionsMode,
    permission_rule_count: usize,
    attestation_required: bool,
) -> Vec<String> {
    if host_is_loopback(host) {
        return Vec::new();
    }
    let mut warnings = Vec::new();
    if permissions_mode == crate::config::PermissionsMode::Enforce && permission_rule_count == 0 {
        warnings.push(format!(
            "SECURITY POSTURE (#1798 R-04): daemon bound to non-loopback {host:?} with \
             permissions mode=enforce but ZERO permission rules configured — the permissions \
             pipeline then gates nothing (allow-on-silence default), so privileged writes are \
             effectively UNGATED despite enforce mode. Add `[[permissions.rules]]` (or attach a \
             namespace standard) to actually gate writes; otherwise enforce mode is a false \
             sense of protection."
        ));
    }
    if !attestation_required {
        warnings.push(format!(
            "SECURITY POSTURE (#1798 R-12): daemon bound to non-loopback {host:?} with agent \
             attestation PERMISSIVE (explicit AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0 opt-out; \
             required is the v0.9 default, #1751) — writes from any reachable caller land \
             attest_level=claimed with unverified identity. For off-host / multi-tenant \
             deployments remove the opt-out so unsigned writes are rejected."
        ));
    }
    warnings
}

/// #2032 M2 → #3705 — decide whether a bind may proceed. Since the
/// "only encrypted data in transit" mandate the decision has ONE input:
/// in-process TLS (`--tls-cert` + `--tls-key` both set) is present, or the
/// bind is refused. There is no loopback exemption (loopback is shared by
/// every local process on a multi-agent host — *peer is loopback* is not
/// *peer is trusted*, the #2502 ruling), no upstream-termination
/// acknowledgement, and no opt-in: the pre-#3705 `AI_MEMORY_REQUIRE_TLS`
/// opt-in that defaulted OFF was fail-OPEN with respect to the mandate.
///
/// Pulled out of `bootstrap_serve` (the [`api_key_bind_guard`] precedent) so
/// the outcome is unit-testable without standing up a daemon. The refusal
/// names the plaintext path being refused.
///
/// # Errors
///
/// No in-process TLS material for the bind (the QUAL-7 shape: a typed
/// `anyhow` refusal the caller propagates, not a stringly-typed unit result).
pub(super) fn tls_bind_guard(tls_present: bool, host: &str, port: u16) -> anyhow::Result<()> {
    if tls_present {
        return Ok(());
    }
    anyhow::bail!(crate::transit_encryption::plaintext_listener_refusal(
        host, port,
    ))
}

/// #2045 L6 — boot-time posture warnings for the mTLS cert↔X-Peer-Id
/// cross-check. Returns the operator-facing WARN lines (empty ⇒ silent) so
/// the logic is unit-testable independent of the tracing sink (the
/// [`tls_bind_guard`] pattern).
///
/// Two silent-footgun states are surfaced:
/// - **INERT posture** — `enforce`/`warn` is selected but nothing feeds the
///   check (mTLS not configured, or no binding map), so the operator BELIEVES
///   the control is on while it is a no-op.
/// - **OPEN L6 WINDOW** — `AI_MEMORY_FED_REQUIRE_SIG=0` (the permissive
///   opt-out this control compensates for) while the cross-check is not
///   `enforce`: the exact still-spoofable state #2032 L6 described.
pub(super) fn cert_peer_binding_boot_warnings(
    mode: tls::CertPeerBindingMode,
    mtls_configured: bool,
    binding_map_present: bool,
    fed_require_sig: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if mode != tls::CertPeerBindingMode::Off {
        if !mtls_configured {
            out.push(
                "AI_MEMORY_FED_CERT_PEER_BINDING is set but mTLS is not configured (no \
                 --mtls-allowlist) — the cert↔x-peer-id cross-check is INERT (peer certs exist \
                 only under mTLS). (#2045 L6)"
                    .to_string(),
            );
        } else if !binding_map_present {
            out.push(
                "AI_MEMORY_FED_CERT_PEER_BINDING is set but AI_MEMORY_FED_CERT_PEER_BINDING_MAP \
                 provides no fingerprint→peer-id bindings — the cross-check is INERT. Point it at \
                 a `<sha256-hex> <peer-id>` file. (#2045 L6)"
                    .to_string(),
            );
        }
    }
    if !fed_require_sig && mode != tls::CertPeerBindingMode::Enforce {
        out.push(
            "AI_MEMORY_FED_REQUIRE_SIG=0 with cert↔x-peer-id binding NOT enforcing \
             (AI_MEMORY_FED_CERT_PEER_BINDING != enforce) — the #2032 L6 peer-id spoof window is \
             OPEN on the mTLS /sync path: any holder of an allowlisted client cert can assert any \
             x-peer-id. Set AI_MEMORY_FED_CERT_PEER_BINDING=enforce (with a binding map) to close \
             it. (#2045 L6)"
                .to_string(),
        );
    }
    out
}

/// v1.0.0 #3705/#3709 — the certificate + key a listener serves with.
#[derive(Clone, Debug)]
pub struct TlsMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// `true` when the material is the installation's own local CA-issued
    /// certificate (zero-config first boot): the daemon renews it.
    pub managed: bool,
    /// The local CA certificate path when `managed` (for operators and the
    /// bundled clients); `None` for operator-supplied material.
    pub ca_cert_path: Option<PathBuf>,
}

/// v1.0.0 #3709 item 1 — resolve the listener's TLS material: the operator's
/// pair when both flags are given; otherwise the local CA-issued certificate
/// in the key directory, generated on first boot and renewed inside the
/// window. A half-configured pair, or any generation/renewal failure, is a
/// refusal that names its fix — never a plaintext fallback.
///
/// # Errors
/// A half-configured `--tls-cert`/`--tls-key` pair, or the key directory /
/// generation / renewal failing.
pub fn resolve_tls_material(
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    bind_host: &str,
    port: u16,
    declared: crate::config::shape::DeploymentShape,
) -> Result<TlsMaterial> {
    // #3709 (3x7 audit ruling, #3700 ruling): the local CA is for the
    // DECLARED singleton shape only. Every other declared shape (team,
    // production, federated, hive) without operator material is refused with
    // the bring-your-own-certificate flow; nothing is minted. The shape is
    // the operator's declaration (`[deployment] shape`), never something the
    // node observed at runtime — promotion is an operator act.
    // #3709 item 2 (review F1/F2/F6) — with no flags the decision is the
    // ONE listener verdict (`tls_bootstrap::listener_verdict`, the predicate
    // `tls status` and `doctor` render): operator material installed by
    // `ai-memory tls import` under `<key_dir>/tls/` IS enterprise PKI and
    // satisfies every shape; a fleet shape without it refuses; a corrupt
    // installed leaf is its own typed refusal, never folded into "absent".
    if tls_cert.is_none() && tls_key.is_none() {
        let key_dir = crate::identity::keypair::default_key_dir().with_context(|| {
            format!(
                "{}: no --tls-cert/--tls-key given and the key directory for the local \
                 certificate is unusable. Fix: {}",
                crate::transit_encryption::ISSUE_TAG,
                crate::transit_encryption::REMEDY_SUPPLY_TLS
            )
        })?;
        let status = crate::tls_bootstrap::leaf_status(&key_dir).with_context(|| {
            format!(
                "{}: the installed certificate under {} cannot be read — refusing to bind \
                 rather than guess what it is. Fix: re-install it with `ai-memory tls import \
                 --cert <fullchain.pem> --key <key.pem>` or remove the file",
                crate::transit_encryption::ISSUE_TAG,
                key_dir.join(crate::tls_bootstrap::TLS_SUBDIR).display()
            )
        })?;
        match crate::tls_bootstrap::listener_verdict(&status, declared) {
            crate::tls_bootstrap::ListenerVerdict::RefusesFleetNeedsPki { .. } => {
                anyhow::bail!(
                    crate::transit_encryption::fleet_needs_enterprise_pki_refusal(
                        bind_host, port, declared
                    )
                );
            }
            // #3709 F7 — a broken installed pair (cert without key, or key
            // without cert) REFUSES here rather than falling through to
            // `resolve_local_material`, which would mint a local certificate
            // OVER the installed one and serve it `managed` while the verdict
            // attests the installed certificate is served (a false attestation).
            verdict @ (crate::tls_bootstrap::ListenerVerdict::RefusesOperatorExpired { .. }
            | crate::tls_bootstrap::ListenerVerdict::RefusesCertWithoutKey
            | crate::tls_bootstrap::ListenerVerdict::RefusesKeyWithoutCert) => {
                anyhow::bail!(
                    "{}: refusing to bind {bind_host}:{port}: {}",
                    crate::transit_encryption::ISSUE_TAG,
                    verdict.render(declared)
                );
            }
            _ => {}
        }
        return resolve_local_material(&key_dir, bind_host);
    }
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => Ok(TlsMaterial {
            cert_path: cert.to_path_buf(),
            key_path: key.to_path_buf(),
            managed: false,
            ca_cert_path: None,
        }),
        _ => anyhow::bail!(
            "{}: refusing to bind on {bind_host}: only one of --tls-cert/--tls-key was given \
             (both are needed). Fix: {}",
            crate::transit_encryption::ISSUE_TAG,
            crate::transit_encryption::REMEDY_SUPPLY_TLS
        ),
    }
}

/// The no-flags arm of [`resolve_tls_material`] after the listener verdict
/// admitted the boot: mint / renew / reuse the local leaf, or hand back the
/// operator-supplied pair as unmanaged.
pub(super) fn resolve_local_material(key_dir: &Path, bind_host: &str) -> Result<TlsMaterial> {
    let (local, report) = crate::tls_bootstrap::ensure_local_tls_reported(key_dir, bind_host)
        .with_context(|| {
            format!(
                "{}: could not generate or renew the local TLS certificate in {} — \
                         refusing to bind rather than serve plaintext. Fix: {}",
                crate::transit_encryption::ISSUE_TAG,
                key_dir.join(crate::tls_bootstrap::TLS_SUBDIR).display(),
                crate::transit_encryption::REMEDY_SUPPLY_TLS
            )
        })?;
    // #10292 — the material is complete on disk; serve it and say it is not
    // confirmed durable (no control is disabled by serving it).
    if !report.is_empty() {
        tracing::warn!(
            target: crate::transit_encryption::TRACING_TARGET,
            "#3709: the local TLS material is written but not confirmed durable: {report}; \
             serving it (#10214)"
        );
    }
    match &local.outcome {
        crate::tls_bootstrap::Outcome::OperatorSupplied => {
            tracing::info!(
                target: crate::transit_encryption::TRACING_TARGET,
                cert = %local.cert_path.display(),
                days_remaining = local.leaf_days_remaining,
                "#3709: using the operator-supplied certificate installed by `ai-memory \
                 tls import` (not renewed by the daemon)"
            );
            return Ok(TlsMaterial {
                cert_path: local.cert_path,
                key_path: local.key_path,
                managed: false,
                ca_cert_path: local.ca_cert_path.exists().then_some(local.ca_cert_path),
            });
        }
        crate::tls_bootstrap::Outcome::Generated => tracing::warn!(
            target: crate::transit_encryption::TRACING_TARGET,
            ca = %local.ca_cert_path.display(),
            cert = %local.cert_path.display(),
            days_valid = local.leaf_days_remaining,
            "#3709: first boot — generated a local CA and server certificate; \
             the bundled clients trust this CA; federation peers never do (peer \
             trust is explicit)"
        ),
        crate::tls_bootstrap::Outcome::Renewed { reason } => tracing::warn!(
            target: crate::transit_encryption::TRACING_TARGET,
            reason = %reason,
            days_valid = local.leaf_days_remaining,
            "#3709: renewed the local server certificate"
        ),
        crate::tls_bootstrap::Outcome::Reused => tracing::info!(
            target: crate::transit_encryption::TRACING_TARGET,
            days_remaining = local.leaf_days_remaining,
            "#3709: using the local CA-issued server certificate"
        ),
    }
    Ok(TlsMaterial {
        cert_path: local.cert_path,
        key_path: local.key_path,
        managed: true,
        ca_cert_path: Some(local.ca_cert_path),
    })
}
