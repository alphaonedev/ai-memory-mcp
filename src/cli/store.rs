// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_store` migration. Handler writes through `CliOutput` so unit
//! tests can capture stdout/stderr into `Vec<u8>` buffers.

use crate::cli::CliOutput;
use crate::cli::governance::{GovernanceOutcome, enforce as enforce_governance};
use crate::{config, db, identity, models};
use anyhow::Result;
use std::path::Path;

mod args;
mod attest;
mod input;
mod output;

pub use args::StoreArgs;
pub use attest::{bind_key_command, sign_unbound_refusal, sign_unbound_warning};
// Preserves the `crate::cli::store::resolve_content` re-export for non-test builds.
#[allow(unused_imports)]
pub(crate) use input::resolve_content;

/// `store` handler. Mirrors `cmd_store` from main.rs verbatim except
/// every emit routes through `out.stdout` / `out.stderr` instead of
/// `println!` / `eprintln!`.
///
/// # Errors
///
/// Propagates validation, attestation, substrate and I/O failures. A
/// governance Deny exits the process; a Pending returns `Ok(())`.
pub fn run(
    db_path: &Path,
    args: StoreArgs,
    json_out: bool,
    app_config: &config::AppConfig,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    run_with_curator(db_path, args, json_out, app_config, cli_agent_id, out, None)
}

/// v1.0.0 #3402 — visible-for-test entry point. Production goes through
/// [`run`], which passes `atomiser_override = None` so the curator is
/// resolved lazily (and never at all for a namespace that did not opt
/// in); the unit tests inject a deterministic mock so the CLI-vs-MCP
/// parity assertions never need a live LLM. Mirrors the
/// `curator_override` seam `cli::commands::atomise::run_with_curator`
/// has carried since v0.7.0.
///
/// # Errors
///
/// See [`run`].
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) fn run_with_curator(
    db_path: &Path,
    args: StoreArgs,
    json_out: bool,
    app_config: &config::AppConfig,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
    atomiser_override: Option<&std::sync::Arc<crate::atomisation::Atomiser>>,
) -> Result<()> {
    // v1.0.0 #2572 — REFUSE this write on a Postgres store (see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "store", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    let resolved_ttl = app_config.effective_ttl();
    crate::cli::helpers::opportunistic_gc(&conn, app_config.effective_archive_on_gc());

    let input::PreparedStore {
        mut mem,
        agent_id,
        scope,
        sign,
        allow_claimed,
        write_v2,
        capability,
        capability_file,
        on_conflict,
    } = input::prepare_store(args, &resolved_ttl, cli_agent_id)?;

    // `#3035` — Apply `--on-conflict` (`merge` | `error` | `version`) BEFORE
    // attestation signing so `--on-conflict version` signs the actual versioned
    // title and `--on-conflict error` fails fast on existing `(title, namespace)`.
    match on_conflict {
        crate::mcp::tools::OnConflictMode::Error => {
            if let Some(existing_id) =
                db::find_by_title_namespace(&conn, &mem.title, &mem.namespace, None)?
            {
                anyhow::bail!(
                    "CONFLICT: memory with title '{}' already exists in namespace '{}' (existing id: {existing_id})",
                    mem.title,
                    mem.namespace
                );
            }
        }
        crate::mcp::tools::OnConflictMode::Version => {
            let versioned = db::next_versioned_title(&conn, &mem.title, &mem.namespace)?;
            if write_v2.is_some() && versioned != mem.title {
                anyhow::bail!(
                    "{}",
                    crate::identity::signed_store_policy::SIGNED_VERSION_CONFLICT_REFUSAL
                );
            }
            mem.title = versioned;
        }
        crate::mcp::tools::OnConflictMode::Merge => {}
    }

    // #626 Layer-3 (Task 1.3 / C5) — agent attestation gate. When
    // `--sign` is set, load the agent's local keypair and sign the
    // attestable surface; the gate then stamps `metadata.attest_level =
    // "agent_attested"`. #1985 — the CLI surface default is PERMISSIVE, so
    // an unsigned write takes the no-stamp `claimed` path; the gate is only
    // additionally invoked (with no signature) when the operator forces
    // strict via `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`.
    // v1.0.0 crypto-core stage 3 (#1942/#1941) — a `--write-v2` envelope takes
    // precedence over the v1 `--sign` path and runs the mandatory §2.3
    // cert→write→suite chain; an invalid/forged envelope is REJECTED. Absent
    // → the v1 attestation path below runs unchanged.
    if let Some(v2_path) = write_v2.as_ref() {
        attest::apply_write_v2(&conn, v2_path, &mut mem, &agent_id)?;
    } else {
        let signature: Option<Vec<u8>> = if sign {
            Some(attest::prepare_v1_signature(
                &conn,
                &mut mem,
                &agent_id,
                allow_claimed,
                out.stderr,
            )?)
        } else {
            None
        };
        // #1985 — CLI is the operator-as-actor surface (WriteSurface::Cli): its
        // compiled default is PERMISSIVE, so an unsigned `ai-memory store` lands
        // `claimed` unless the operator forces strict with
        // `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`. `--sign` still upgrades to
        // `agent_attested`; a forged signature is rejected regardless.
        // #3018 — stamp `attest_level` UNCONDITIONALLY (not only when
        // `--sign`/strict), so the permissive path lands an explicit
        // `attest_level="claimed"` and an attestation census
        // (`metadata.attest_level='claimed'`) is truthful. `stamp_attestation_sync`
        // resolves the require flag internally: permissive unsigned → `claimed`;
        // global-strict unsigned → refuse; a valid `--sign` signature →
        // `agent_attested`.
        let level = crate::storage::attest_admission::stamp_attestation_sync(
            &conn,
            &mut mem,
            &agent_id,
            signature.as_deref(),
            identity::attest::WriteSurface::Cli,
        )?;
        // v1.0.0 #3409 — belt and braces: `--sign` without `--allow-claimed`
        // never lands anything below `agent_attested`, whatever the gate's
        // permissive default resolved to.
        if sign && !allow_claimed && level != identity::verify::AttestLevel::AgentAttested {
            anyhow::bail!("{}", sign_unbound_refusal(&agent_id));
        }
        attest::finalize_v1_signature(&mut mem, level, signature.as_deref());
    }

    // W5b/C5: governance enforcement routes through `cli::governance::enforce`
    // so the print-side of Pending/Deny is covered by `cli::governance::tests`.
    // Caller still owns the `process::exit(1)` on Deny.
    {
        use models::GovernedAction;
        let payload = serde_json::to_value(&mem).unwrap_or_default();
        // v0.9.0 G10.1 (#1827) — edge-parse the optional capability token
        // ONCE; inert unless `[capabilities].enabled`. Resolved through the
        // NON-argv channels first (`--capability-file` /
        // `AI_MEMORY_CAPABILITY_FILE`, a 0600 file) so the macaroon need
        // never sit in `/proc/<pid>/cmdline`; `--capability` still works and
        // warns. A named-but-unreadable/lax-mode file is a hard error, never
        // a silent downgrade to "no token".
        let presented_capability = crate::governance::capability::resolve_capability(
            capability.as_deref(),
            capability_file.as_deref(),
        )?;
        let capability = crate::governance::capability::parse_presented_token(
            presented_capability.as_deref(),
            &agent_id,
        )
        .map_err(|rej| anyhow::anyhow!(crate::governance::capability::edge_reject_message(&rej)))?;
        match enforce_governance(
            &conn,
            GovernedAction::Store,
            &mem.namespace,
            &agent_id,
            None,
            None,
            &payload,
            capability.as_ref(),
            json_out,
            out,
        )? {
            GovernanceOutcome::Allow => {}
            GovernanceOutcome::Deny => {
                std::process::exit(1);
            }
            GovernanceOutcome::Pending => {
                return Ok(());
            }
        }
    }
    // #3712 — CLI is operator-as-actor: trust-all (`None`), like every CLI
    // read lane.
    let contradictions =
        db::find_contradictions(&conn, &mem.title, &mem.namespace, None).unwrap_or_default();
    let actual_id = match on_conflict {
        crate::mcp::tools::OnConflictMode::Error => db::insert_no_overwrite(&conn, &mem)?,
        crate::mcp::tools::OnConflictMode::Merge | crate::mcp::tools::OnConflictMode::Version => {
            db::insert(&conn, &mem)?
        }
    };

    // PR-5 (issue #487): security audit trail. No-op when disabled.
    // Built once so both arms share the same actor (the write already
    // happened; the trail must not go silent on a failed read-back).
    let store_actor = crate::audit::actor(
        agent_id.clone(),
        cli_agent_id.map_or(crate::audit::synthesis_sources::DEFAULT_FALLBACK, |_| {
            crate::audit::synthesis_sources::EXPLICIT
        }),
        scope.clone(),
    );

    // #3025 — re-read the persisted row so the response (AND the audit
    // target) reflects what the DB ACTUALLY stored, never the
    // requested-but-not-persisted values. On a `(title, namespace)`
    // upsert `db::insert` merges onto the existing row: tier stays
    // monotonic-max (a `--tier short` upsert over a `long` row stays
    // `long`), `version` bumps, and `expires_at` follows the persisted
    // tier — so echoing `mem` would report a downgrade / expiry /
    // version that never happened (the #2444 reports-success-doing-
    // nothing / honesty class). FAIL CLOSED on a failed read-back —
    // see `read_back_persisted`. MCP precedent:
    // `src/mcp/tools/store/mod.rs` `echo_tier`.
    //
    // Audit is emitted in BOTH arms: Allow + persisted target on
    // success; Error + `verification_failed` + requested target on
    // the fail-closed path (the row is already committed; PR-5
    // forbids a silent write).
    let persisted = match read_back_persisted(&conn, &actual_id) {
        Ok(p) => {
            crate::audit::emit(crate::audit::EventBuilder::new(
                crate::audit::AuditAction::Store,
                store_actor,
                crate::audit::target_memory(
                    actual_id.clone(),
                    p.namespace.clone(),
                    Some(p.title.clone()),
                    Some(p.tier.to_string()),
                    scope.clone(),
                ),
            ));
            p
        }
        Err(e) => {
            crate::audit::emit(
                crate::audit::EventBuilder::new(
                    crate::audit::AuditAction::Store,
                    store_actor,
                    crate::audit::target_memory(
                        actual_id.clone(),
                        mem.namespace.clone(),
                        Some(mem.title.clone()),
                        Some(mem.tier.to_string()),
                        scope.clone(),
                    ),
                )
                .error(format!("verification_failed: {e}")),
            );
            return Err(e);
        }
    };

    // v1.0.0 #3403 — subscription/webhook fan-out for a CLI-originated
    // store. Pre-fix no CLI write verb dispatched anything, so every
    // subscriber was structurally blind to CLI writes while seeing the
    // byte-identical MCP write. Same shared funnel the MCP twin calls
    // (`crate::write_events`), fired on the PERSISTED namespace + the
    // resolved agent, and placed BEFORE the atomisation pass so the two
    // surfaces emit in the same order.
    crate::write_events::store(
        &conn,
        db_path,
        &actual_id,
        &persisted.namespace,
        Some(&agent_id),
    );

    // v1.0.0 #3402 — POST-INSERT namespace-policy funnel.
    //
    // Pre-fix this handler called `db::insert` and stopped, so a
    // namespace standard's `auto_atomise` half was silently dropped on
    // the CLI while its ACL half (the `enforce_governance` gate above)
    // WAS enforced — one policy meaning two different things depending
    // on which surface the operator used. The CLI is now a CALLER of the
    // SAME `hooks::pre_store::run_auto_atomise` funnel the MCP twin
    // calls (`src/mcp/tools/store/mod.rs`); only the wiring (how a
    // one-shot process gets a curator and drains a deferred job) is
    // surface-specific, and it lives in `cli::post_store`.
    //
    // Ordering: this runs AFTER the #3025 read-back on purpose. A
    // synchronous atomise pass ARCHIVES the parent row, so verifying the
    // durable write FIRST keeps that fail-closed read-back meaningful
    // instead of tripping on the row the policy legitimately archived.
    // The echoed values therefore describe the row exactly as it was
    // persisted, which is what #3025 promises.
    //
    // The policy is resolved against the PERSISTED namespace (the DB's
    // truth), never the requested one.
    // #4043 — optional feature knob (auto-atomise): an unreadable policy leaves it OFF.
    let ns_policy = db::resolve_governance_policy_for_optional_feature(&conn, &persisted.namespace);
    let atomise_disposition = crate::cli::post_store::run_auto_atomise_for_cli(
        &conn,
        db_path,
        &persisted,
        &actual_id,
        &agent_id,
        &ns_policy,
        app_config,
        atomiser_override,
    );

    output::write_response(
        &conn,
        json_out,
        &persisted,
        &actual_id,
        &mem.id,
        &contradictions,
        &atomise_disposition,
        out,
    )
}

/// #3025 — read back the row `db::insert` just committed, so the response can
/// report what the DB ACTUALLY stored rather than what the caller requested.
///
/// Lives BELOW `run` so `#[allow(clippy::too_many_lines)]` and `run`'s
/// doc-comment attach to `run` (not this helper).
///
/// **Fails closed (ERRORS-19).** The guarantee this fix exists to make is
/// "the response reports the STORED values, not the requested ones". A
/// verification read that fails and then falls back to echoing the REQUESTED
/// values breaks exactly that guarantee on the error path, and does it
/// invisibly: the caller cannot tell a verified echo from an unverified one,
/// which is the same reports-success-doing-nothing class (#2444) the fix was
/// written to close. So both failure modes are errors:
///
/// * `Err` — the read itself failed (transient / IO).
/// * `Ok(None)` — an INVARIANT VIOLATION: `db::insert` returned this id, so the
///   row must be readable. Never a silent fallback.
///
/// Both messages state that the WRITE ALREADY HAPPENED and name the id, so an
/// operator reading the failure knows the row exists and only its verification
/// failed — the exit code must not be read as "nothing was stored".
fn read_back_persisted(conn: &rusqlite::Connection, actual_id: &str) -> Result<models::Memory> {
    match db::get(conn, actual_id) {
        Ok(Some(persisted)) => Ok(persisted),
        Ok(None) => anyhow::bail!(
            "memory {actual_id} WAS STORED, but the read-back that verifies what was persisted \
             found no such row; refusing to report the requested values as if they were stored"
        ),
        Err(e) => anyhow::bail!(
            "memory {actual_id} WAS STORED, but the read-back that verifies what was persisted \
             failed: {e}; refusing to report the requested values as if they were stored"
        ),
    }
}

#[cfg(test)]
mod tests_atomise;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_helpers;

#[cfg(test)]
mod tests {
    use super::tests_helpers::{default_args, locked_env};
    use super::*;
    use crate::cli::test_utils::TestEnv;

    // #626 Layer-3 (Task 1.3 / C5) — `--sign` attestation gate coverage.
    //
    // These three tests mutate process env (`AI_MEMORY_KEY_DIR`,
    // `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`) so they serialize on
    // `ENV_LOCK` and restore the prior values on exit, per the
    // env-test discipline. Key material lives under a `tempfile::tempdir()`
    // (never `/tmp` directly — the OS temp root is fine for the OS-created
    // dir; the project no-/tmp rule covers agent-AUTHORED scratch paths).

    /// RAII restore of an env var to its pre-test value.
    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }
    impl EnvVarGuard {
        fn set(key: &'static str, val: &std::ffi::OsStr) -> Self {
            let prev = std::env::var_os(key);
            unsafe { std::env::set_var(key, val) };
            Self { key, prev }
        }
    }
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    /// #9730 — point `AI_MEMORY_KEY_DIR` at `dir` for one test, robustly.
    ///
    /// The process-wide key-dir sandbox binds `AI_MEMORY_KEY_DIR` to itself on
    /// its FIRST `install()`, overwriting whatever a test set earlier. Under
    /// `cargo test` a sibling had already triggered that; under nextest (one
    /// process per test) the first `default_key_dir()` call inside `run` did,
    /// redirecting the signing load to the sandbox where the test's key is
    /// absent. Install the sandbox FIRST (idempotent), then set the override,
    /// so the test's own value is the one that stays in force. The caller
    /// holds [`locked_env`]. Every sign test goes through this helper; the
    /// structural guard `tests/key_dir_bind_guard_9730.rs` pins this helper and
    /// each of its call sites by name (#9730, #9786).
    fn bind_key_dir(dir: &std::path::Path) -> EnvVarGuard {
        let _ = crate::identity::test_key_dir::install();
        EnvVarGuard::set("AI_MEMORY_KEY_DIR", dir.as_os_str())
    }

    #[test]
    fn test_store_sign_with_bound_key_stamps_agent_attested() {
        let _lock = locked_env();
        // #7259 — install the process-wide key-dir sandbox BEFORE pinning the env: a fresh
        // process (nextest) otherwise lets `TestEnv::fresh()` overwrite the pin below.
        crate::cli::test_utils::ensure_no_config_env();
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        let _kd = bind_key_dir(key_dir.path());
        // #1751 — pin "0" (never clear): clearing would open a strict
        // required-default window that leaks into concurrent unsigned
        // store tests in this parallel lib-test binary.
        let _req = EnvVarGuard::set(
            "AI_MEMORY_REQUIRE_AGENT_ATTESTATION",
            std::ffi::OsStr::new("0"),
        );

        // Persist the agent's keypair on disk so `--sign` can load + sign.
        let kp = crate::identity::keypair::generate("test-agent").unwrap();
        crate::identity::keypair::save(&kp, key_dir.path()).unwrap();

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        // Register the agent + bind its pubkey so the gate resolves a bound
        // key matching the presented signature → AgentAttested.
        {
            let conn = db::open(&db).unwrap();
            db::register_agent(&conn, "test-agent", "ai:claude-opus-4.7", &[]).unwrap();
            db::bind_agent_pubkey_with_keypair(&conn, "test-agent", &kp).unwrap();
        }

        let cfg = config::AppConfig::default();
        let mut args = default_args();
        args.sign = true;
        {
            let mut out = env.output();
            run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(
            v["metadata"]["attest_level"].as_str().unwrap(),
            "agent_attested"
        );
    }

    /// #3409 — a local keypair whose public key is NOT bound in the store
    /// used to land `claimed` with `Ok(())`: the caller asked for a signed
    /// write and got an unsigned one. Now `--sign` REFUSES, names the bind
    /// command and the deliberate override, and inserts nothing. On the
    /// pre-fix head this test FAILS at `unwrap_err()` (the run succeeds).
    #[test]
    fn store_sign_without_bound_key_refuses_3409() {
        let _lock = locked_env();
        // #7259 — install the process-wide key-dir sandbox BEFORE pinning the env: a fresh
        // process (nextest) otherwise lets `TestEnv::fresh()` overwrite the pin below.
        crate::cli::test_utils::ensure_no_config_env();
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        let _kd = bind_key_dir(key_dir.path());
        let _req = EnvVarGuard::set(
            "AI_MEMORY_REQUIRE_AGENT_ATTESTATION",
            std::ffi::OsStr::new("0"),
        );
        let kp = crate::identity::keypair::generate("ai:signer-3409").unwrap();
        crate::identity::keypair::save(&kp, key_dir.path()).unwrap();

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        // Registered (so a bind WOULD be possible) but never bound.
        {
            let conn = db::open(&db).unwrap();
            db::register_agent(&conn, "ai:signer-3409", "ai:test", &[]).unwrap();
        }
        let cfg = config::AppConfig::default();
        let mut args = default_args();
        args.sign = true;
        let err = {
            let mut out = env.output();
            run(&db, args, true, &cfg, Some("ai:signer-3409"), &mut out).unwrap_err()
        };
        let msg = err.to_string();
        assert!(msg.contains("#3409"), "got: {msg}");
        assert!(msg.contains("no public key is bound"), "got: {msg}");
        assert!(
            msg.contains("agents bind-key --agent-id ai:signer-3409"),
            "got: {msg}"
        );
        assert!(msg.contains("--allow-claimed"), "got: {msg}");
        let conn = db::open(&db).unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = 'test-ns'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0, "a refused --sign write must insert nothing");
    }

    /// #3409 — the deliberate override: `--allow-claimed` stores the row as
    /// `claimed` and says so on stderr.
    #[test]
    fn store_sign_with_allow_claimed_stores_claimed_and_warns_3409() {
        let _lock = locked_env();
        // #7259 — install the process-wide key-dir sandbox BEFORE pinning the env: a fresh
        // process (nextest) otherwise lets `TestEnv::fresh()` overwrite the pin below.
        crate::cli::test_utils::ensure_no_config_env();
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        let _kd = bind_key_dir(key_dir.path());
        let _req = EnvVarGuard::set(
            "AI_MEMORY_REQUIRE_AGENT_ATTESTATION",
            std::ffi::OsStr::new("0"),
        );
        let kp = crate::identity::keypair::generate("ai:signer-3409").unwrap();
        crate::identity::keypair::save(&kp, key_dir.path()).unwrap();

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = config::AppConfig::default();
        let mut args = default_args();
        args.sign = true;
        args.allow_claimed = true;
        {
            let mut out = env.output();
            run(&db, args, true, &cfg, Some("ai:signer-3409"), &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(v["metadata"]["attest_level"].as_str().unwrap(), "claimed");
        let stderr = env.stderr_str();
        assert!(stderr.contains("#3409"), "stderr: {stderr}");
        assert!(stderr.contains("stored as `claimed`"), "stderr: {stderr}");
        assert!(stderr.contains("agents bind-key"), "stderr: {stderr}");
    }

    /// #3409 — positive control: a bound key still lands `agent_attested`
    /// with no override and no WARN.
    #[test]
    fn store_sign_with_bound_key_is_agent_attested_3409() {
        let _lock = locked_env();
        // #7259 — install the process-wide key-dir sandbox BEFORE pinning the env: a fresh
        // process (nextest) otherwise lets `TestEnv::fresh()` overwrite the pin below.
        crate::cli::test_utils::ensure_no_config_env();
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        let _kd = bind_key_dir(key_dir.path());
        let _req = EnvVarGuard::set(
            "AI_MEMORY_REQUIRE_AGENT_ATTESTATION",
            std::ffi::OsStr::new("0"),
        );
        let kp = crate::identity::keypair::generate("ai:signer-3409").unwrap();
        crate::identity::keypair::save(&kp, key_dir.path()).unwrap();

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let conn = db::open(&db).unwrap();
            db::register_agent(&conn, "ai:signer-3409", "ai:test", &[]).unwrap();
            db::bind_agent_pubkey_with_keypair(&conn, "ai:signer-3409", &kp).unwrap();
        }
        let cfg = config::AppConfig::default();
        let mut args = default_args();
        args.sign = true;
        {
            let mut out = env.output();
            run(&db, args, true, &cfg, Some("ai:signer-3409"), &mut out).unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
        assert_eq!(
            v["metadata"]["attest_level"].as_str().unwrap(),
            "agent_attested"
        );
        assert!(!env.stderr_str().contains("#3409"));
    }

    /// #3409 — the refusal and the WARN name a real, complete command.
    #[test]
    fn sign_refusal_names_the_bind_command_3409() {
        let cmd = bind_key_command("ai:x");
        assert!(cmd.contains("ai-memory agents register --agent-id ai:x"));
        assert!(cmd.contains("ai-memory agents bind-key --agent-id ai:x"));
        assert!(cmd.contains("ai-memory identity export-pub --agent-id ai:x"));
        assert!(sign_unbound_refusal("ai:x").contains(&cmd));
        assert!(sign_unbound_warning("ai:x").contains(&cmd));
    }

    #[test]
    fn test_store_sign_without_local_keypair_errors() {
        let _lock = locked_env();
        // #7259 — install the process-wide key-dir sandbox BEFORE pinning the env: a fresh
        // process (nextest) otherwise lets `TestEnv::fresh()` overwrite the pin below.
        crate::cli::test_utils::ensure_no_config_env();
        // Empty key dir — no `<agent_id>.priv` to load.
        let key_dir = crate::identity::test_key_dir::private_tempdir();
        let _kd = bind_key_dir(key_dir.path());
        // #1751 — pin "0" (never clear); see the sibling test above.
        let _req = EnvVarGuard::set(
            "AI_MEMORY_REQUIRE_AGENT_ATTESTATION",
            std::ffi::OsStr::new("0"),
        );

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = config::AppConfig::default();
        let mut args = default_args();
        args.sign = true;
        let mut out = env.output();
        let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
        assert!(
            err.to_string().contains("--sign requires a local keypair"),
            "got: {err}"
        );
    }

    // #1609 — the strict-require rejection case (`test_store_require_
    // attestation_rejects_unsigned`) used to live here, SETTING the
    // process-global `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` under
    // `locked_env()`. The lock covers fellow MUTATORS, but the gate's
    // READERS (`require_agent_attestation_for` callers in
    // `mcp::tools::store` / `handlers::create` tests) run lock-free in
    // the same parallel lib-test process, so the set-window leaked into
    // any sibling store test scheduled concurrently (narrow-filter
    // repro: `cargo test --lib 'store::tests'`). The case now drives
    // the compiled binary with child-process env in
    // `tests/agent_attestation_integrity.rs::
    // cli_require_attestation_rejects_unsigned_store` — same coverage,
    // zero process-global mutation. Per the design rule documented in
    // `src/mcp/tools/store/tests.rs` (#626 section header): the
    // parallel lib-test binary must NEVER set the require flag.

    // EnvVarGuard Drop with a pre-existing value → Some-arm restore (set_var)
    // rather than the None-arm remove. Pins the RAII restore contract.
    #[test]
    fn env_var_guard_restores_previous_value_on_drop() {
        let _lock = locked_env();
        // #7259 — install the process-wide key-dir sandbox BEFORE pinning the env: a fresh
        // process (nextest) otherwise lets `TestEnv::fresh()` overwrite the pin below.
        crate::cli::test_utils::ensure_no_config_env();
        let prior = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("AI_MEMORY_KEY_DIR", prior.path().as_os_str()) };
        {
            let other = tempfile::tempdir().unwrap();
            let _g = EnvVarGuard::set("AI_MEMORY_KEY_DIR", other.path().as_os_str());
            assert_eq!(
                std::env::var_os("AI_MEMORY_KEY_DIR").as_deref(),
                Some(other.path().as_os_str())
            );
            // _g drops here → Some-arm restore of `prior`.
        }
        assert_eq!(
            std::env::var_os("AI_MEMORY_KEY_DIR").as_deref(),
            Some(prior.path().as_os_str())
        );
        unsafe { std::env::remove_var("AI_MEMORY_KEY_DIR") };
    }

    /// #3025 (fail-closed half) — the read-back that verifies what was
    /// persisted must ERROR when the row cannot be read, never fall back to
    /// echoing the REQUESTED values. The fallback was the original shape and
    /// it broke the fix's own contract on the error path: the caller could not
    /// distinguish a verified echo from an unverified one, which is the very
    /// reports-success-doing-nothing class (#2444) #3025 exists to close.
    ///
    /// `Ok(None)` is the invariant-violation arm: `db::insert` returned the id,
    /// so the row must be readable. The happy path (this helper returning the
    /// PERSISTED row) is the positive control in
    /// `test_store_upsert_json_reports_persisted_not_requested_3025`, which
    /// drives `run()` end-to-end through this gate — so the two tests below
    /// cannot pass by rejecting everything.
    #[test]
    fn read_back_persisted_errors_when_row_is_missing_3025() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let conn = db::open(tmp.path()).unwrap();

        let err = read_back_persisted(&conn, "no-such-id-3025")
            .expect_err("a missing row must be an error, never a silent fallback");
        let msg = err.to_string();
        assert!(
            msg.contains("no-such-id-3025"),
            "the error must name the id so the operator can find the row: {msg}"
        );
        assert!(
            msg.contains("WAS STORED"),
            "the error must say the write already happened, so a non-zero exit \
             is not misread as 'nothing was stored': {msg}"
        );
    }

    /// The `Err` arm of the same gate: a read-back that FAILS (here: the
    /// `memories` table dropped out from under the reader, standing in for a
    /// transient/IO failure) is an error too, carrying the same
    /// write-already-happened wording and the id.
    #[test]
    fn read_back_persisted_errors_when_read_fails_3025() {
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let conn = db::open(tmp.path()).unwrap();
        conn.execute_batch("DROP TABLE memories;")
            .expect("drop table to force a read failure");

        let err = read_back_persisted(&conn, "id-read-fails-3025")
            .expect_err("a failed read-back must be an error, never a silent fallback");
        let msg = err.to_string();
        assert!(
            msg.contains("id-read-fails-3025") && msg.contains("WAS STORED"),
            "the error must name the id and say the write already happened: {msg}"
        );
    }

    /// The 1:1 parity assertion the issue asks for: the SAME namespace
    /// standard, the SAME body, one store through the CLI funnel and one
    /// through the MCP twin — same atom count, same disposition tokens.
    /// This is what "one store funnel" has to mean observationally.
    ///
    /// Kept in `src/cli/store.rs` so the single pinned
    /// `test-agent-id-reader-baseline.txt` entry for this file stays exact.
    #[test]
    fn cli_and_mcp_store_agree_on_an_auto_atomise_namespace_3402() {
        use super::tests_helpers::{
            atom_count, over_threshold_body, seed_atomise_policy, two_atom_atomiser,
        };
        use crate::hooks::pre_store::auto_atomise as atomise_hook;
        use crate::models::AutoAtomiseMode;

        let _lock = locked_env();
        let mut env = crate::cli::test_utils::TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let conn = db::open(&db).unwrap();
            seed_atomise_policy(&conn, "parity-ns-3402", Some(AutoAtomiseMode::Synchronous));
        }
        let atomiser = two_atom_atomiser();
        let body = over_threshold_body();
        let cfg = config::AppConfig::default();

        let mut args = default_args();
        args.namespace = Some("parity-ns-3402".to_string());
        args.title = "parity cli".to_string();
        args.content = body.clone();
        {
            let mut out = env.output();
            run_with_curator(
                &db,
                args,
                true,
                &cfg,
                Some("test-agent"),
                &mut out,
                Some(&atomiser),
            )
            .expect("cli store must succeed");
        }
        let cli: serde_json::Value =
            serde_json::from_str(env.stdout_str().trim()).expect("cli store must emit JSON");

        let conn = db::open(&db).unwrap();
        let mcp = crate::mcp::tools::handle_store_with_atomise_for_tests(
            &conn,
            &db,
            &serde_json::json!({
                "title": "parity mcp",
                "content": body,
                "namespace": "parity-ns-3402",
            }),
            None,
            None,
            None,
            &cfg.effective_ttl(),
            false,
            None,
            None,
            crate::hooks::pre_store::AtomiseWiring::new(Some(&atomiser), None),
        )
        .expect("mcp store must succeed");

        assert_eq!(
            cli[atomise_hook::FIELD_ATOMISE_MODE],
            mcp[atomise_hook::FIELD_ATOMISE_MODE],
            "the two surfaces must report the same mode for one policy"
        );
        assert_eq!(
            cli[atomise_hook::FIELD_ATOMISE_OUTCOME],
            mcp[atomise_hook::FIELD_ATOMISE_OUTCOME],
            "the two surfaces must report the same outcome for one policy"
        );
        let cli_id = cli["id"].as_str().expect("cli id");
        let mcp_id = mcp["id"].as_str().expect("mcp id");
        assert_eq!(atom_count(&conn, cli_id), atom_count(&conn, mcp_id));
        assert_eq!(atom_count(&conn, cli_id), 2);
    }
}
