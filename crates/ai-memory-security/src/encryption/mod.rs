// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 (issue #228) — per-node at-rest memory content encryption.
//!
//! Per-agent X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305 AEAD for `content`.
//! `0x02`/`0x03` are **NOT** end-to-end across federation (#1809); `0x05`
//! ([`scope`], #8278) is (`docs/design/E2E_FEDERATION_ENCRYPTION.md`).
//! Modules: `envelope` (`0x02` [`Envelope`]), `keypair` (lifecycle, `#3718`),
//! `seal` (activation, `0x03`, erase), [`escrow`] (#3717), [`scope`] (#8278).

use std::sync::atomic::{AtomicBool, Ordering};

mod envelope;
/// `#10521` Phase 2 — post-quantum Envelope v3 (`0x06`: ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM).
pub mod envelope_v3;
/// v1.0.0 #3717 — recovery escrow of the per-agent at-rest key.
pub mod escrow;
mod keypair;
/// `#10521` Phase 2 — pluggable KMS/HSM KEM keystore trait boundary (`KemKeyStore`).
pub mod keystore;
/// `#10521` Phase 2 — per-agent ML-KEM-1024 keypair lifecycle and `0600` persistence.
pub mod mlkem_keypair;
/// v1.0.0 #8278 — the `0x05` end-to-end scope envelope and scope-key store.
pub mod scope;
mod seal;

pub use envelope::{
    AEAD_KEY_LEN, ENVELOPE_VERSION, Envelope, NONCE_LEN, PUBKEY_LEN, TAG_LEN, decrypt, encrypt,
};
pub(crate) use envelope::{decrypt_bytes, encrypt_bytes};
pub use envelope_v3::{
    ENVELOPE_V3_LOGICAL_VERSION, ENVELOPE_V3_VERSION, EnvelopeV3, EnvelopeV3Binding,
    EnvelopeV3Error, SUITE_MLKEM1024_HKDF_SHA384_AES256GCM, V3_KEY_LEN, V3_NONCE_LEN, V3_TAG_LEN,
    V3_WRAPPED_DEK_LEN, decrypt_v3, encrypt_v3, envelope_v3_error, open_content_v3,
    open_content_v3_from_disk, open_content_v3_in, open_content_v3_with_store,
    reseal_agent_envelope_to_v3_in, reseal_agent_envelope_to_v3_with_store, reseal_v2_to_v3,
    seal_content_v3, seal_content_v3_with_store,
};
pub use keypair::{
    ISSUE_TAG, KeyAbsent, KeyGenerationGap, Keypair, SealRefusedSealedRowsExist, TRACING_TARGET,
    agent_encryption_key_fingerprint, evict_cached_keypair, get_or_create_keypair, key_absent,
    key_generation_gap, load_keypair, read_failure_detail, seal_refusal_for_sealed_rows,
    seal_refused_sealed_rows_exist,
};
use keypair::{X25519_KEY_LEN, fingerprint_public_bytes, key_absent_error, keypair_persist_dir};
#[cfg(test)]
use keypair::{X25519_PRIV_SUFFIX, X25519_PUB_SUFFIX};
pub(crate) use keypair::{
    X25519_PRIVATE_WHAT, X25519_PUBLIC_WHAT, get_or_create_keypair_in, load_keypair_in,
    x25519_key_paths,
};
pub use mlkem_keypair::{
    MLKEM1024_CT_LEN, MLKEM1024_PRIV_LEN, MLKEM1024_PRIV_SUFFIX, MLKEM1024_PUB_LEN,
    MLKEM1024_PUB_SUFFIX, MLKEM1024_SS_LEN, MlKemKeypair, MlKemPublicKey, MlKemSecretKey,
    evict_cached_mlkem_keypair, get_or_create_mlkem_keypair, get_or_create_mlkem_keypair_in,
    get_or_create_mlkem_public_key_in, load_mlkem_keypair, load_mlkem_keypair_in,
    load_mlkem_public_key_in, load_mlkem_secret_key_in, mlkem_key_paths,
};
pub use scope::{RecordBinding, SCOPE_ENVELOPE_VERSION};
use seal::RECORD_DEK_LEN;
pub use seal::{
    ENV_ENCRYPT_AT_REST, ENV_ENVELOPE_VERSION, SealPreflight, active_envelope_v3_enabled,
    crypto_erasable_envelope_version_codes, encryption_enabled, envelope_is_erased,
    seal_content_bound, seal_content_per_record, seal_content_with_preflight, seal_preflight_bound,
    seal_would_mint,
};
pub use seal::{open_content, seal_content};

/// v1.0.0 (#1956 \[P1\]\[R56\]) — the per-record ENVELOPE-KEY scheme marker.
///
/// A `0x03` `encrypted_envelope` carries a per-record Data Encryption Key
/// (DEK) instead of sealing the content directly to the per-agent key. The
/// content is encrypted under a random per-record DEK; the DEK is then
/// WRAPPED (via the `0x02` ECDH scheme) under the per-agent X25519 key —
/// which serves as the master Key-Encryption-Key (KEK) — and the wrapped
/// DEK is embedded in the same `encrypted_envelope` BLOB. The wire layout
/// is:
///
/// ```text
/// version         (1 byte  = 0x03)
/// wrapped_dek_len (2 bytes — u16 big-endian)
/// wrapped_dek     (wrapped_dek_len bytes — a 0x02 [`Envelope`] of the 32-byte DEK)
/// inner_nonce     (12 bytes — ChaCha20-Poly1305 nonce for the content)
/// inner_ciphertext(variable — AEAD ciphertext + 16-byte tag over the content)
/// ```
///
/// This makes CRYPTO-ERASE real at record granularity: destroying the
/// wrapped DEK (rewriting the envelope to [`ERASED_ENVELOPE_VERSION`])
/// renders the inner ciphertext permanently unrecoverable — the random
/// DEK existed ONLY in wrapped form, so even a holder of the master KEK
/// cannot recover it. The legacy `0x02` per-agent scheme has NO per-record
/// key to destroy, so `0x02` rows are NOT crypto-erasable (they can only
/// be row-deleted + tombstoned — the honest boundary documented on
/// [`envelope_is_crypto_erasable`]). `0x03` is one member of the erasable
/// set; [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] is the authority for which
/// envelope versions a crypto erase destroys (`0x03` and the `0x05` scope
/// envelope today, #8278).
pub const RECORD_ENVELOPE_VERSION: u8 = 0x03;

/// v1.0.0 (#1956 \[P1\]\[R56\]) — the CRYPTO-ERASED tombstone marker. A
/// `crypto_erase` rewrites an `encrypted_envelope` whose version is in
/// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] (the `0x03` per-record and the
/// `0x05` scope envelope today, #8278) to the single byte `[0x04]`: the
/// wrapped per-record DEK is destroyed, so the prior
/// ciphertext is unrecoverable. A read of a `0x04` envelope fails-closed
/// with a clear "crypto-erased" error rather than a generic decrypt
/// failure. Distinct from a NULL envelope (never-encrypted / plaintext row).
pub const ERASED_ENVELOPE_VERSION: u8 = 0x04;

/// Process-wide snapshot of `[encryption].at_rest = true` from config.toml,
/// seeded at boot by [`set_config_at_rest`] (Wave-2 B3). Default `false`
/// so tests and the compiled default stay encryption-off until opted in.
/// Atomic (not `OnceLock`) so tests can reset it; production seeds once
/// from `apply_startup_env` and never writes the env (the #2905 leak class).
static CONFIG_AT_REST: AtomicBool = AtomicBool::new(false);

/// Seed `[encryption].at_rest` from resolved config. Called from
/// [`crate::daemon_runtime::apply_startup_env`]. `true` opts in; `false`
/// clears a previous seed (test isolation). Does **not** `set_var` the
/// env (ERRORS-09 / #3213).
pub fn set_config_at_rest(enabled: bool) {
    CONFIG_AT_REST.store(enabled, Ordering::Relaxed);
}

/// #1956 \[R56\] — is this `encrypted_envelope` one whose embedded wrapped DEK
/// can be DESTROYED to crypto-erase the record?
///
/// `true` exactly for the versions in [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`]
/// (the `0x03` per-record and the `0x05` scope envelope today). Legacy
/// `0x02` per-agent rows (content sealed directly to the shared agent key —
/// no per-record key to destroy) return `false`: they are the HONEST-LIMIT
/// case (row-delete + tombstone only, NOT crypto-erasable). An empty /
/// already-erased (`0x04`) envelope also returns `false`.
///
/// #8278 — a `0x05` scope envelope is erasable too: its per-record DEK exists
/// only wrapped inside the envelope, so the `0x04` rewrite destroys it even
/// for a holder of the namespace scope key. The version set is
/// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`], the one source both backends read
/// (ruling R16).
#[must_use]
pub fn envelope_is_crypto_erasable(envelope_bytes: &[u8]) -> bool {
    envelope_bytes
        .first()
        .is_some_and(|version| CRYPTO_ERASABLE_ENVELOPE_VERSIONS.contains(version))
}

/// #8278 R16 (code review r2 C1) + #10521 Phase 2 — the envelope version bytes
/// whose per-record DEK a `0x04` rewrite destroys: `0x03` classical per-record,
/// `0x05` scope, and `0x06` post-quantum Envelope v3 (ML-KEM-1024 + HKDF-SHA-384
/// + AES-256-GCM). The one source of truth for [`envelope_is_crypto_erasable`]
/// (SQLite) and the Postgres erase predicates, so the signed erasure kind of a
/// row never depends on the backend.
pub const CRYPTO_ERASABLE_ENVELOPE_VERSIONS: [u8; 3] = [
    RECORD_ENVELOPE_VERSION,
    SCOPE_ENVELOPE_VERSION,
    HYBRID_RECORD_ENVELOPE_VERSION,
];

/// #10521 (`PQC-P1-4` -> Phase 2) — wire version byte (`0x06`) for post-quantum
/// Envelope v3 (`ML-KEM-1024 -> HKDF-SHA-384 -> AES-256-GCM`, per-record DEK).
/// Retained under this constant name alongside [`ENVELOPE_V3_VERSION`] for
/// source compatibility.
pub const HYBRID_RECORD_ENVELOPE_VERSION: u8 = 0x06;

/// #10521 (`PQC-P1-4`) — reserved envelope version for future post-quantum
/// end-to-end scope envelopes (`0x07`). Readers fail closed with
/// [`ReservedEnvelopeVersionError`].
pub const HYBRID_SCOPE_ENVELOPE_VERSION: u8 = 0x07;

/// #10521 (`PQC-P1-4` -> Phase 2) — envelope version bytes still reserved for
/// future PQC scope envelopes (`0x07`). `0x06` is live as [`ENVELOPE_V3_VERSION`].
pub const RESERVED_PQC_ENVELOPE_VERSIONS: [u8; 1] = [HYBRID_SCOPE_ENVELOPE_VERSION];

/// True iff `version` is a still-reserved PQC envelope byte (`0x07`).
#[must_use]
pub const fn is_reserved_pqc_envelope_version(version: u8) -> bool {
    matches!(version, HYBRID_SCOPE_ENVELOPE_VERSION)
}

/// Typed fail-closed error returned when a `v1.0.5` reader encounters a
/// reserved `0x06` or `0x07` hybrid post-quantum envelope (#10521, `PQC-P1-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedEnvelopeVersionError {
    /// The reserved leading version byte (`0x06` or `0x07`).
    pub version: u8,
}

impl std::fmt::Display for ReservedEnvelopeVersionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unknown envelope version 0x{:02x}: reserved for hybrid PQC encryption (#10521, \
             v1.1.0); upgrade ai-memory to open this record",
            self.version
        )
    }
}

impl std::error::Error for ReservedEnvelopeVersionError {}

/// Downcast an error chain to [`ReservedEnvelopeVersionError`].
#[must_use]
pub fn reserved_envelope_version_error(
    err: &anyhow::Error,
) -> Option<&ReservedEnvelopeVersionError> {
    err.downcast_ref::<ReservedEnvelopeVersionError>()
}

/// #1956 \[R56\] — the CRYPTO-ERASED envelope marker (`[0x04]`). Destroying the
/// wrapped DEK makes the prior ciphertext permanently unrecoverable.
#[must_use]
pub fn crypto_erase_marker() -> Vec<u8> {
    vec![ERASED_ENVELOPE_VERSION]
}

/// #8278 — `open_content` for callers that know the row identity (`0x05`
/// opens via [`scope::open_content_scoped`]; reserved `0x06`/`0x07` fail
/// closed with [`ReservedEnvelopeVersionError`]; all others dispatch as `open_content`).
///
/// # Errors
/// As `open_content`, plus [`scope::ScopeEnvelopeError`],
/// [`scope::store::ScopeKeyStoreError`], and [`ReservedEnvelopeVersionError`].
pub fn open_content_bound(
    envelope_bytes: &[u8],
    agent_id: &str,
    binding: RecordBinding<'_>,
) -> anyhow::Result<String> {
    let dispatch = ai_memory_core::trust_kernel::envelope_crypto::classify_envelope_version(
        envelope_bytes.first().copied(),
    );
    if !ai_memory_core::trust_kernel::envelope_crypto::bound_open_admitted(dispatch) {
        return match dispatch {
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ReservedPqc => {
                let version = envelope_bytes.first().copied().unwrap_or(0);
                Err(anyhow::Error::new(ReservedEnvelopeVersionError { version }))
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Erased
            | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Unknown => {
                open_content(envelope_bytes, agent_id)
            }
            _ => Err(anyhow::anyhow!("envelope version refused on bound read")),
        };
    }
    match dispatch {
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::PqcV3 => {
            envelope_v3::open_content_v3_from_disk(envelope_bytes, agent_id, binding.memory_id)
        }
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ScopeBound => {
            scope::open_content_scoped(envelope_bytes, agent_id, binding)
        }
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::LegacyAgent
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::PerRecord => {
            open_content(envelope_bytes, agent_id)
        }
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Erased
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ReservedPqc
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Unknown => {
            open_content(envelope_bytes, agent_id)
        }
    }
}

#[cfg(test)]
mod pqc_prep_tests;
#[cfg(test)]
mod pqc_v3_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{EnvGuard, env_lock};

    mod unit_tests;

    /// The one key-directory fixture for this module (#8316): a private temp
    /// dir created `0o700` (mkdir mode, no later chmod) whatever the ambient
    /// umask. `tempfile::tempdir()` on its own inherits the umask, so under
    /// `umask 0002` it comes out `0775`
    /// and the #3198 chain check correctly refuses it; the two #228 tests
    /// below used it directly and went red on every `0002` host (#8316).
    /// Delegates to the crate-wide #3705 fixture so there is a single owner.
    fn secure_tmp_key_dir() -> tempfile::TempDir {
        crate::identity::test_key_dir::private_tempdir()
    }

    /// #8316 — the fixture directory is `0o700` even when the process umask
    /// is `0002`, and the loader accepts it. Pins the fix for the two tests
    /// above: under `umask 0002` a bare `tempfile::tempdir()` is `0775`, the
    /// #3198 chain check refuses it, and both tests went red for the wrong
    /// reason. The umask is process-wide, so it is set ONLY in a re-launched
    /// child copy of this test binary running this one test (the pattern of
    /// `journal_spool_creation_is_private_with_permissive_umask`); the
    /// multi-threaded parent never changes its own umask, so no sibling test
    /// can observe it (#8331 class).
    #[cfg(unix)]
    #[test]
    fn keypair_fixture_dir_is_0700_under_umask_0002_8316() {
        use std::os::unix::fs::PermissionsExt;

        const ROLE_ENV: &str = "AI_MEMORY_TEST_KEYPAIR_UMASK_ROLE";
        const MARKER_ENV: &str = "AI_MEMORY_TEST_KEYPAIR_UMASK_MARKER";
        const TEST_PATH: &str =
            "encryption::tests::keypair_fixture_dir_is_0700_under_umask_0002_8316";

        let mode_of = |path: &std::path::Path| {
            std::fs::metadata(path)
                .expect("stat dir")
                .permissions()
                .mode()
                & 0o777
        };

        if std::env::var_os(ROLE_ENV).is_some() {
            // Child: a single-test process, so the umask change has no sibling.
            // SAFETY: `umask` has no preconditions, cannot fail and only sets
            // this process's file-mode creation mask.
            #[allow(unsafe_code)]
            unsafe {
                libc::umask(0o002);
            }
            let control = tempfile::tempdir().expect("control tempdir");
            assert_eq!(
                mode_of(control.path()),
                0o775,
                "#8316 precondition: umask 0002 is in force, so a bare tempdir is 0775 \
                 (a failure here means the temp parent carries a POSIX default ACL \
                 that overrides the umask, not that the fixture is wrong)"
            );
            let dir = secure_tmp_key_dir();
            assert_eq!(
                mode_of(dir.path()),
                0o700,
                "#8316: the fixture dir must be 0700 whatever the umask"
            );
            let agent = "umask-0002-agent-8316";
            let minted = get_or_create_keypair_in(agent, dir.path())
                .expect("#8316: mint + persist into a fixture dir created under umask 0002");
            unit_tests::clear_keypair_cache();
            let loaded = load_keypair_in(agent, dir.path())
                .expect("#8316: the #3198 chain check accepts the 0700 fixture dir")
                .expect("#8316: the persisted keypair is found");
            assert!(
                minted.secret.to_bytes() == loaded.secret.to_bytes(),
                "#8316: the keypair round-trips from a fixture dir created under umask 0002"
            );
            let marker = std::env::var_os(MARKER_ENV).expect("marker path");
            std::fs::write(marker, b"ran").expect("write child-ran marker");
            return;
        }

        let sandbox = crate::test_support::TestSandbox::new();
        let marker = sandbox.work().join("child-ran");
        let output = crate::test_support::SandboxedTestChild::new(
            "encryption::umask_0002_child_8316",
            &sandbox,
        )
        .args(["--exact", TEST_PATH, "--nocapture"])
        .env(ROLE_ENV, "child")
        .env(MARKER_ENV, &marker)
        .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, TEST_PATH)
        .expect("re-launch the test binary");
        assert!(
            output.status.success(),
            "#8316: the umask-0002 child run failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            marker.exists(),
            "#8316: the child must run the test body, not match zero tests"
        );
    }

    #[test]
    fn encryption_enabled_config_flag_wins() {
        // Serialise against sibling env-mutating tests; `env` restores the
        // prior value on Drop (panic-safe), so this can never leak the at-rest
        // gate into a sibling test (#3301, #2905 class).
        let _lock = env_lock();
        let env = EnvGuard::capture(ENV_ENCRYPT_AT_REST);
        env.unset();
        set_config_at_rest(false);
        assert!(encryption_enabled(Some(true)));
        assert!(!encryption_enabled(Some(false)));
        assert!(!encryption_enabled(None));
        env.set("1");
        assert!(encryption_enabled(None));
        assert!(encryption_enabled(Some(true)));
        // `env` restores `AI_MEMORY_ENCRYPT_AT_REST` on Drop.
        set_config_at_rest(false);
    }

    #[test]
    fn encryption_enabled_config_toml_seed_opts_in_b3() {
        // Wave-2 B3 — `[encryption].at_rest = true` must opt in without
        // exporting the env (the #2905 leak class).
        let _lock = env_lock();
        let env = EnvGuard::capture(ENV_ENCRYPT_AT_REST);
        env.unset();
        set_config_at_rest(false);
        assert!(!encryption_enabled(None));
        set_config_at_rest(true);
        assert!(encryption_enabled(None), "config seed must opt in");
        assert!(
            std::env::var(ENV_ENCRYPT_AT_REST).is_err(),
            "config seed must not export {ENV_ENCRYPT_AT_REST}"
        );
        set_config_at_rest(false);
        assert!(!encryption_enabled(None), "clearing the seed must opt out");
    }

    #[test]
    fn seal_content_returns_none_when_encryption_disabled() {
        // #228 Commit B — the default (encryption-off) path: seal_content
        // is a no-op so the caller stores content verbatim with a NULL
        // envelope (byte-identical to pre-wiring behaviour). This test is
        // hermetic — it never sets the env var, relying on the default
        // disabled gate. Hold `env_lock()` for the whole body so a sibling
        // env-mutating test cannot flip the at-rest gate ON between the
        // `encryption_enabled(None)` check and the `seal_content` call below
        // — the TOCTOU that reddened `Check (macos-fed)` / coverage (#3301,
        // #2905 class). The remaining ambient-env skip guards the case where
        // the process was launched with the var already set.
        let _lock = env_lock();
        if encryption_enabled(None) {
            // Another test left the var set in this process; skip rather
            // than assert a false negative. The env-guarded integration
            // suite (tests/encryption_at_rest.rs) covers the enabled path.
            return;
        }
        let sealed = seal_content("plaintext content", "agent-seal-off").expect("seal");
        assert!(
            sealed.is_none(),
            "encryption disabled => seal_content must return None (verbatim store)"
        );
    }

    #[test]
    fn seal_content_produces_per_record_envelope_when_enabled() {
        // #1956 — the storage-facing seal_content helper now emits 0x03
        // envelopes when at-rest encryption is enabled. Serialise against
        // sibling env-mutating tests; `env` restores the prior value on Drop
        // (panic-safe), so a panic mid-body cannot leak the at-rest gate into
        // a sibling test (#3301, #2905 class).
        let _lock = env_lock();
        let env = EnvGuard::capture(ENV_ENCRYPT_AT_REST);
        env.set("1");
        let sealed = seal_content("hello per-record", "r56-seal-enabled").expect("seal");
        let (bytes, placeholder) = sealed.expect("encryption enabled => Some");
        assert_eq!(placeholder, "");
        assert_eq!(bytes[0], RECORD_ENVELOPE_VERSION);
        assert!(envelope_is_crypto_erasable(&bytes));
    }

    /// The seal path refuses to mint over archived material of a prior
    /// generation; the caller-facing rendering carries the class and never
    /// a path, the operator line carries every archived path.
    #[test]
    fn get_or_create_refuses_over_archived_material_3718() {
        let dir = secure_tmp_key_dir();
        let agent = format!("unit-3718-gap-{}", uuid::Uuid::new_v4().simple());
        let archived = dir
            .path()
            .join(format!("{agent}{X25519_PUB_SUFFIX}.1757000000"));
        std::fs::write(&archived, [1u8; 32]).expect("plant archive");
        let err = get_or_create_keypair_in(&agent, dir.path())
            .expect_err("archived material + no live key refuses the mint");
        let gap = key_generation_gap(&err).expect("typed KeyGenerationGap");
        assert_eq!(gap.archived, vec![archived.clone()]);
        let caller = format!("{err}");
        assert!(caller.contains(KeyGenerationGap::CLASS) && caller.contains(&agent));
        assert!(!caller.contains(&dir.path().display().to_string()));
        assert!(
            gap.operator_line()
                .contains(&archived.display().to_string())
        );
        assert_eq!(
            unit_tests::names(dir.path()),
            vec![archived.file_name().unwrap().to_string_lossy().into_owned()],
            "nothing minted"
        );
        assert!(
            load_keypair_in(&agent, dir.path())
                .expect("read-only")
                .is_none()
        );
    }

    /// #8278 (code r4 R4-F1, security r4 S4): every doc comment that describes
    /// the crypto-erase scope names the SSOT
    /// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] (0x03 and 0x05 today) instead of
    /// describing one version byte as the whole erasable set.
    #[test]
    fn doc_erase_scope_names_erasable_versions_8278() {
        const SSOT: &str = "CRYPTO_ERASABLE_ENVELOPE_VERSIONS";
        const SINGLE_VERSION_PHRASES: [&str; 4] = [
            "only 0x03",
            "0x03 only",
            "0x03 envelopes only",
            "only for the 0x03",
        ];
        let sites: [(&str, &str, &[&str]); 3] = [
            (
                "src/encryption/mod.rs",
                include_str!("mod.rs"),
                &[
                    "pub const RECORD_ENVELOPE_VERSION",
                    "pub const ERASED_ENVELOPE_VERSION",
                    "pub fn envelope_is_crypto_erasable",
                ],
            ),
            (
                "crates/ai-memory-store-postgres/src/postgres_parity.rs",
                include_str!(concat!(
                    env!("AI_MEMORY_WORKSPACE_ROOT"),
                    "/crates/ai-memory-store-postgres/src/postgres_parity.rs"
                )),
                &["pub(crate) async fn evict_tombstone_and_erase_in_tx"],
            ),
            (
                "crates/ai-memory-store-postgres/src/postgres/erasure.rs",
                include_str!(concat!(
                    env!("AI_MEMORY_WORKSPACE_ROOT"),
                    "/crates/ai-memory-store-postgres/src/postgres/erasure.rs"
                )),
                &[
                    "pub(super) const SQL_CRYPTO_ERASE_ENVELOPE_BY_ID",
                    "pub(super) async fn pg_tombstone_and_erase_in_tx",
                ],
            ),
        ];
        for (file, text, anchors) in sites {
            for anchor in anchors {
                let doc = unit_tests::doc_block_before(text, anchor)
                    .unwrap_or_else(|| panic!("{file}: no doc comment above `{anchor}`"));
                assert!(
                    doc.contains(SSOT),
                    "{file}: the doc of `{anchor}` describes crypto erase and must name {SSOT}"
                );
                let flat = doc.to_lowercase().replace('`', "");
                for phrase in SINGLE_VERSION_PHRASES {
                    assert!(
                        !flat.contains(phrase),
                        "{file}: the doc of `{anchor}` says `{phrase}`"
                    );
                }
            }
        }
    }

    /// Stems that mark a doc as describing the crypto-erase scope, matched on
    /// the lowercased text: `crypto-eras` covers crypto-erase, crypto-erasable
    /// and crypto-erasure; `crypto eras` the spaced forms; `crypto_eras` the
    /// identifiers (`envelope_is_crypto_erasable`,
    /// `CRYPTO_ERASABLE_ENVELOPE_VERSIONS`); `cryptographic eras` the long
    /// form (#8315, REVIEW-8323-code-r1 F2, REVIEW-8323-security-r1 L1).
    const DOCS_CENSUS_ERASE_PHRASES: [&str; 4] = [
        "crypto-eras",
        "crypto eras",
        "crypto_eras",
        "cryptographic eras",
    ];
    /// Dated adjudication records describe a past tree and are skipped.
    const DOCS_CENSUS_DATED_RECORDS: [&str; 2] = ["docs/reviews/", "docs/audit/"];
    /// The doc the census must always reach inside a real checkout.
    const DOCS_CENSUS_ERASE_DOC: &str = "docs/security/crypto-erase.md";
    /// Appended to every skip reason: what the census needs to run.
    const DOCS_CENSUS_SKIP_REASON: &str = "the docs census needs a git checkout of this crate and a runnable `git` (a crates.io package or a vendored tree has no tracked docs/ tree)";
    /// Skip-table row 1: the crate root has no `.git`.
    const DOCS_CENSUS_NO_DOT_GIT: &str = "no .git in the crate root";
    /// Skip-table row 2: the `git` binary could not be started.
    const DOCS_CENSUS_GIT_NOT_RUN: &str = "`git` could not run";
    /// Skip-table row 3: `git rev-parse --show-toplevel` exited non-zero.
    const DOCS_CENSUS_TOPLEVEL_FAILED: &str = "`git rev-parse --show-toplevel` failed";
    /// Skip-table row 4: git resolves the crate root to another toplevel.
    const DOCS_CENSUS_FOREIGN_TOPLEVEL: &str = "the git toplevel is another tree";
    /// The panic prefix of every skip-table row under `CI`.
    const DOCS_CENSUS_CI_SET: &str = "CI is set";

    /// What one census run found: the docs it covered and the docs that
    /// describe crypto erase without listing every erasable byte.
    struct DocsCensus {
        census: Vec<String>,
        failures: Vec<String>,
    }

    /// Run `git <args>` in `root` with the repository-selecting environment
    /// removed, so a hook-set `GIT_DIR` cannot redirect the census.
    fn docs_census_git(
        root: &std::path::Path,
        args: &[&str],
    ) -> std::io::Result<std::process::Output> {
        docs_census_git_on(root, args, None)
    }

    /// [`docs_census_git`] with an optional child `PATH`: `Some(dir)` makes
    /// the child search only `dir` for `git`, so a test runs the "no `git`
    /// binary" row of the skip table without touching this process's
    /// environment.
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool git, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    fn docs_census_git_on(
        root: &std::path::Path,
        args: &[&str],
        path: Option<&std::ffi::OsStr>,
    ) -> std::io::Result<std::process::Output> {
        let mut git = std::process::Command::new("git");
        git.args(args)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE");
        if let Some(path) = path {
            git.env("PATH", path);
        }
        git.output()
    }

    /// Whether the `CI` environment variable is set (any value).
    fn docs_census_ci() -> bool {
        std::env::var_os("CI").is_some()
    }

    /// The #8315 row-4 census over the tracked docs of the checkout at
    /// `root`, reading the `CI` environment variable (see
    /// [`docs_census_skip`] for the skip rules).
    fn docs_census_8315(root: &std::path::Path) -> Result<DocsCensus, String> {
        docs_census_8315_with(root, docs_census_ci())
    }

    /// The ONE skip rule of the docs census, and its truth table. Every
    /// tree the census cannot judge goes through this helper, so the rule
    /// and the comments cannot disagree again (REVIEW-8323-code-r3 F2,
    /// REVIEW-8323-security-r3 L1, ERRORS-08):
    ///
    /// | tree at the crate root                          | `CI` unset    | `CI` set |
    /// |-------------------------------------------------|---------------|----------|
    /// | 1. no `.git`                                    | skip          | panic    |
    /// | 2. `.git` present, `git` binary cannot start    | skip          | panic    |
    /// | 3. `.git` present, `git rev-parse` fails        | skip          | panic    |
    /// | 4. git toplevel is another tree                 | skip          | panic    |
    /// | 5. checkout of this crate, erase doc missing    | panic         | panic    |
    /// | 6. checkout of this crate, `git ls-files` fails | panic         | panic    |
    /// | 7. checkout of this crate, erase doc present    | census (`Ok`) | census   |
    ///
    /// Rows 1-4 call this helper: with `ci` false it returns the skip
    /// reason (`why` plus [`DOCS_CENSUS_SKIP_REASON`]) and the test prints
    /// one `skipped:` line; with `ci` true it panics with
    /// [`DOCS_CENSUS_CI_SET`], because a skip line is invisible in a passing
    /// test's output (REVIEW-8323-security-r2 INFO-1) and a CI tree with no
    /// checkout must not pass silently. Rows 5-7 never skip. The tests that
    /// build a checkout with `git init` apply row 2 the same way
    /// ([`docs_census_git_init`]).
    ///
    /// decision: one rule for rows 1-4 (skip without `CI`, fail with `CI`)
    /// over a per-row rule, because a packaged crate still skips on a
    /// developer machine while a CI tree that is not a checkout of this crate
    /// fails, and one table is all a reader has to check.
    fn docs_census_skip(ci: bool, why: &str) -> String {
        assert!(
            !ci,
            "{DOCS_CENSUS_CI_SET} but the docs census cannot run: {why}"
        );
        format!("{why}; {DOCS_CENSUS_SKIP_REASON}")
    }

    /// The census with an explicit `ci` flag; rows of the skip table in
    /// [`docs_census_skip`]. Both `.md` and `.html` files are read:
    /// `docs/encryption.html` is a full page about the envelope, not a
    /// redirect shell (REVIEW-8323-code-r2 F2).
    ///
    /// decision: count `.html` over exclude it because the page that
    /// describes the envelope is authored prose that can drift like the
    /// markdown, and the census is 3 docs with 0 failures both before and
    /// after the filter change (REVIEW-8323-code-r2 F2).
    fn docs_census_8315_with(root: &std::path::Path, ci: bool) -> Result<DocsCensus, String> {
        docs_census_8315_on(root, ci, None)
    }

    /// [`docs_census_8315_with`] with an optional child `PATH` for `git`
    /// (see [`docs_census_git_on`]). It decides first whether `root` is a
    /// checkout of this crate (rows 1-4), then requires the erase doc (row
    /// 5) and the listing (row 6), then runs the census (row 7).
    fn docs_census_8315_on(
        root: &std::path::Path,
        ci: bool,
        path: Option<&std::ffi::OsStr>,
    ) -> Result<DocsCensus, String> {
        if !root.join(".git").exists() {
            return Err(docs_census_skip(ci, DOCS_CENSUS_NO_DOT_GIT));
        }
        let toplevel = match docs_census_git_on(root, &["rev-parse", "--show-toplevel"], path) {
            Ok(out) if out.status.success() => {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            Ok(_) => return Err(docs_census_skip(ci, DOCS_CENSUS_TOPLEVEL_FAILED)),
            Err(e) => {
                return Err(docs_census_skip(
                    ci,
                    &format!("{DOCS_CENSUS_GIT_NOT_RUN}: {e}"),
                ));
            }
        };
        match (
            std::fs::canonicalize(&toplevel),
            std::fs::canonicalize(root),
        ) {
            (Ok(top), Ok(here)) if top == here => {}
            _ => return Err(docs_census_skip(ci, DOCS_CENSUS_FOREIGN_TOPLEVEL)),
        }
        assert!(
            root.join(DOCS_CENSUS_ERASE_DOC).is_file(),
            "inside a git checkout the census must reach {DOCS_CENSUS_ERASE_DOC}, but it is missing or not a file"
        );
        let listing = docs_census_git_on(root, &["ls-files", "-z", "--", "docs"], path)
            .expect("run `git ls-files -z -- docs`");
        assert!(
            listing.status.success(),
            "`git ls-files -z -- docs` failed: {}",
            String::from_utf8_lossy(&listing.stderr)
        );
        let stdout = String::from_utf8_lossy(&listing.stdout);
        let bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        let mut census: Vec<String> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for rel in stdout.split('\0').filter(|rel| !rel.is_empty()) {
            if !(rel.ends_with(".md") || rel.ends_with(".html"))
                || DOCS_CENSUS_DATED_RECORDS
                    .iter()
                    .any(|dir| rel.starts_with(dir))
            {
                continue;
            }
            let text = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|e| panic!("{rel}: read: {e}"));
            let flat = text.to_lowercase();
            if !DOCS_CENSUS_ERASE_PHRASES
                .iter()
                .any(|phrase| flat.contains(phrase))
                || !bytes.iter().any(|byte| flat.contains(byte.as_str()))
            {
                continue;
            }
            census.push(rel.to_string());
            let missing: Vec<&str> = bytes
                .iter()
                .filter(|byte| !flat.contains(byte.as_str()))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                failures.push(format!(
                    "{rel}: describes crypto erase but does not list {}",
                    missing.join(", ")
                ));
            }
        }
        Ok(DocsCensus { census, failures })
    }

    /// #8315 (row 4): every tracked markdown or html doc that describes the
    /// crypto-erase scope lists every erasable envelope version byte the code
    /// reports ([`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`]), so an erase-describing
    /// doc anywhere under `docs/` that names one byte as the whole set is
    /// caught, not only the six anchors of
    /// [`doc_erase_scope_names_erasable_versions_8278`]. The census is
    /// `git ls-files -z -- docs` (tracked files, no committed list to rot): a
    /// doc is in scope when it mentions crypto erase AND names at
    /// least one erasable byte (a doc that names no byte makes no claim about
    /// the set). Dated adjudication records under `docs/reviews/` and
    /// `docs/audit/` describe a past tree and are skipped, the exclusion
    /// `scripts/check-docs-vs-ssot.sh` applies to the same directories. Tracked
    /// `.md` and `.html` files are read (`docs/encryption.html` is a full page
    /// about the envelope). The skip rules are the truth table in
    /// [`docs_census_skip`]: a tree the census cannot judge (no `.git`, no
    /// runnable `git`, a failing `git rev-parse`, another git toplevel)
    /// prints one `skipped: <reason>` line and returns when `CI` is unset,
    /// and fails when `CI` is set; inside a checkout of this crate a missing
    /// erase doc fails either way.
    #[test]
    fn docs_describing_erase_list_every_erasable_version_8315() {
        let root = crate::workspace_paths::workspace_root();
        let found = match docs_census_8315(&root) {
            Ok(found) => found,
            Err(reason) => {
                eprintln!("skipped: {reason}");
                return;
            }
        };
        let bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        assert!(
            found.census.iter().any(|rel| rel == DOCS_CENSUS_ERASE_DOC),
            "the census must reach {DOCS_CENSUS_ERASE_DOC}; it found {:?}",
            found.census
        );
        assert!(
            found.failures.is_empty(),
            "#8315: every erase-describing doc must list every byte of \
             CRYPTO_ERASABLE_ENVELOPE_VERSIONS ({}); census {:?}:\n{}",
            bytes.join(", "),
            found.census,
            found.failures.join("\n")
        );
    }

    /// #8315 (REVIEW-8323-code-r1 F1 / security M1): outside a git checkout of
    /// this crate the census skips with a reason instead of panicking: an
    /// empty tree, a tree with the doc but no `.git`, and a tree whose `.git`
    /// is not a repository (git then finds another toplevel, or none).
    #[test]
    fn docs_census_skips_outside_a_checkout_8315() {
        let empty = tempfile::tempdir().expect("tempdir");
        let reason = docs_census_8315_with(empty.path(), false)
            .err()
            .expect("empty tree skips");
        assert!(
            reason.contains(DOCS_CENSUS_NO_DOT_GIT) && reason.contains(DOCS_CENSUS_SKIP_REASON),
            "{reason}"
        );

        let docs_only = tempfile::tempdir().expect("tempdir");
        let doc = docs_only.path().join(DOCS_CENSUS_ERASE_DOC);
        std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
        std::fs::write(&doc, "crypto-erase 0x03 only").expect("write doc");
        assert!(
            docs_census_8315_with(docs_only.path(), false).is_err(),
            "no .git skips"
        );

        std::fs::create_dir(docs_only.path().join(".git")).expect("fake .git");
        assert!(
            docs_census_8315_with(docs_only.path(), false).is_err(),
            "a .git that is not a repository skips"
        );
    }

    /// #8315 (REVIEW-8323-code-r1 F1 and F2 / security M1 and L1): inside a
    /// real checkout the census still runs and still fails, and it now
    /// catches a doc that says only "crypto-erasable" (the doc vocabulary
    /// itself, which the old `crypto-erase` stems missed).
    #[test]
    fn docs_census_asserts_inside_a_checkout_8315() {
        let repo = tempfile::tempdir().expect("tempdir");
        if !docs_census_git_init(repo.path()) {
            return;
        }
        let all_bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        let doc = repo.path().join(DOCS_CENSUS_ERASE_DOC);
        std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
        std::fs::write(&doc, format!("crypto-erase: {}", all_bytes.join(", "))).expect("erase doc");
        for (name, text) in [
            (
                "docs/probe-a.md",
                "Only 0x03 envelopes are crypto-erasable.",
            ),
            ("docs/probe-b.md", "Only 0x03 rows pass crypto_erasable()."),
            ("docs/probe-c.md", "Cryptographic erasure covers only 0x03."),
            ("docs/probe-d.md", "Crypto-erasure applies to 0x03 alone."),
            ("docs/probe-e.md", "Crypto erase is listed for 0x03 only."),
        ] {
            std::fs::write(repo.path().join(name), text).expect("probe doc");
        }
        let add = docs_census_git(repo.path(), &["add", "docs"]).expect("git add");
        assert!(add.status.success(), "git add failed");
        let found =
            docs_census_8315_with(repo.path(), false).expect("a real checkout is not skipped");
        assert!(found.census.iter().any(|rel| rel == DOCS_CENSUS_ERASE_DOC));
        for name in ["a", "b", "c", "d", "e"] {
            let rel = format!("docs/probe-{name}.md");
            assert!(
                found.failures.iter().any(|f| f.starts_with(&rel)),
                "{rel} must fail the census; failures: {:?}",
                found.failures
            );
        }
        assert!(
            !found
                .failures
                .iter()
                .any(|f| f.starts_with(DOCS_CENSUS_ERASE_DOC)),
            "the complete doc must pass: {:?}",
            found.failures
        );
    }

    // #8350 / #8950: kept in a `*_tests.rs` submodule so test fixture writes
    // stay out of the production `#8950` raw-write census on `src/encryption/mod.rs`.
    mod docs_census_8350_tests;

    /// Make `root` a fresh git repository for an in-checkout test and
    /// return `true`. A `git` binary that cannot start is row 2 of the skip
    /// table in [`docs_census_skip`]: with `CI` unset it prints one
    /// `skipped:` line and returns `false` (the test returns early), with
    /// `CI` set it panics. A `git init` that starts and fails panics.
    fn docs_census_git_init(root: &std::path::Path) -> bool {
        docs_census_git_init_on(root, docs_census_ci(), None)
    }

    /// [`docs_census_git_init`] with an explicit `ci` flag and an optional
    /// child `PATH` (see [`docs_census_git_on`]).
    fn docs_census_git_init_on(
        root: &std::path::Path,
        ci: bool,
        path: Option<&std::ffi::OsStr>,
    ) -> bool {
        match docs_census_git_on(root, &["init", "-q"], path) {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "`git init` failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let reason = docs_census_skip(ci, &format!("{DOCS_CENSUS_GIT_NOT_RUN}: {e}"));
                eprintln!("skipped: {reason}");
                false
            }
            Err(e) => panic!("{DOCS_CENSUS_GIT_NOT_RUN}: {e}"),
        }
    }

    /// Run `f` and return its panic message, or `None` when it returned.
    fn docs_census_panic_message<T>(
        f: impl FnOnce() -> T + std::panic::UnwindSafe,
    ) -> Option<String> {
        let payload = std::panic::catch_unwind(f).err()?;
        Some(
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default(),
        )
    }

    /// Assert one row of the skip table: with `ci` false the census skips
    /// with a reason naming `why`; with `ci` true it panics naming both
    /// [`DOCS_CENSUS_CI_SET`] and `why`.
    fn docs_census_assert_row(
        root: &std::path::Path,
        ci: bool,
        path: Option<&std::ffi::OsStr>,
        why: &str,
    ) {
        if ci {
            let message = docs_census_panic_message(|| docs_census_8315_on(root, ci, path).is_ok())
                .unwrap_or_else(|| panic!("row `{why}` with CI set must fail, not skip"));
            assert!(
                message.contains(DOCS_CENSUS_CI_SET) && message.contains(why),
                "row `{why}`: {message}"
            );
        } else {
            let reason = docs_census_8315_on(root, ci, path)
                .err()
                .unwrap_or_else(|| panic!("row `{why}` with CI unset must skip"));
            assert!(
                reason.contains(why) && reason.contains(DOCS_CENSUS_SKIP_REASON),
                "row `{why}`: {reason}"
            );
        }
    }

    /// #8315 (REVIEW-8323-code-r3 F2, REVIEW-8323-security-r3 L1): rows 1-4
    /// of the skip table in [`docs_census_skip`], each with `CI` unset (a
    /// skip naming the row) and with `CI` set (a panic naming the row). Row
    /// 2 points the child `PATH` at an empty directory. Rows 3 and 4 need a
    /// `git` binary: without one they are row 2 of the helper that builds
    /// them ([`docs_census_git_init`]).
    #[test]
    fn docs_census_skip_table_every_row_8315() {
        let no_git_bin = tempfile::tempdir().expect("tempdir");
        let probe = tempfile::tempdir().expect("tempdir");
        let git_runs = docs_census_git_init(probe.path());
        for ci in [false, true] {
            let bare = tempfile::tempdir().expect("tempdir");
            docs_census_assert_row(bare.path(), ci, None, DOCS_CENSUS_NO_DOT_GIT);

            let no_binary = tempfile::tempdir().expect("tempdir");
            std::fs::create_dir(no_binary.path().join(".git")).expect("fake .git");
            docs_census_assert_row(
                no_binary.path(),
                ci,
                Some(no_git_bin.path().as_os_str()),
                DOCS_CENSUS_GIT_NOT_RUN,
            );
            if !git_runs {
                continue;
            }

            let broken = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                broken.path().join(".git"),
                format!(
                    "gitdir: {}\n",
                    broken.path().join("missing-gitdir").display()
                ),
            )
            .expect("dangling .git file");
            docs_census_assert_row(broken.path(), ci, None, DOCS_CENSUS_TOPLEVEL_FAILED);

            let outer = tempfile::tempdir().expect("tempdir");
            assert!(docs_census_git_init(outer.path()), "git ran for the probe");
            let nested = outer.path().join("crate");
            std::fs::create_dir_all(nested.join(".git")).expect("nested fake .git");
            docs_census_assert_row(&nested, ci, None, DOCS_CENSUS_FOREIGN_TOPLEVEL);
        }
    }

    /// #8315 (REVIEW-8323-code-r3 F2, REVIEW-8323-security-r3 L1): a tree
    /// with no `.git` (a packaged crate, or a CI tree produced without a
    /// checkout) fails under `CI` instead of skipping.
    #[test]
    #[should_panic(expected = "CI is set")]
    fn docs_census_no_dot_git_fails_under_ci_8315() {
        let tree = tempfile::tempdir().expect("tempdir");
        let _ = docs_census_8315_with(tree.path(), true);
    }

    /// #8315 (REVIEW-8323-code-r3 F1): the helper that builds a test
    /// checkout treats a `git` binary that cannot start as row 2 of the skip
    /// table: with the child `PATH` an empty directory it skips (`false`, no
    /// repository made) when `CI` is unset and panics when `CI` is set.
    #[test]
    fn docs_census_git_init_without_git_binary_8315() {
        let no_git_bin = tempfile::tempdir().expect("tempdir");
        let repo = tempfile::tempdir().expect("tempdir");
        let stripped = Some(no_git_bin.path().as_os_str());
        assert!(
            !docs_census_git_init_on(repo.path(), false, stripped),
            "no git binary with CI unset skips"
        );
        assert!(!repo.path().join(".git").exists(), "no repository was made");
        let message =
            docs_census_panic_message(|| docs_census_git_init_on(repo.path(), true, stripped))
                .expect("no git binary with CI set must fail, not skip");
        assert!(
            message.contains(DOCS_CENSUS_CI_SET) && message.contains(DOCS_CENSUS_GIT_NOT_RUN),
            "{message}"
        );
    }

    /// #8315 (REVIEW-8323-code-r2 F1, REVIEW-8323-code-r3 F1): inside a real
    /// checkout (a fresh `git init`) whose erase doc is missing the census
    /// fails by naming [`DOCS_CENSUS_ERASE_DOC`]; it never skips. Without a
    /// `git` binary and with `CI` unset the test skips at the `git init`
    /// step instead of panicking on it.
    #[test]
    fn docs_census_missing_anchor_doc_fails_in_a_checkout_8315() {
        let repo = tempfile::tempdir().expect("tempdir");
        if !docs_census_git_init(repo.path()) {
            return;
        }
        let message = docs_census_panic_message(|| docs_census_8315(repo.path()).is_ok())
            .expect("a checkout without the erase doc must fail, not skip");
        assert!(message.contains(DOCS_CENSUS_ERASE_DOC), "{message}");
        assert!(!message.contains(DOCS_CENSUS_SKIP_REASON), "{message}");
    }

    /// #8315 (REVIEW-8323-security-r2 INFO-1): under `CI` a tree whose `.git`
    /// is not a repository fails instead of skipping.
    #[test]
    #[should_panic(expected = "CI is set")]
    fn docs_census_git_failure_fails_under_ci_8315() {
        let tree = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(tree.path().join(".git")).expect("fake .git");
        let _ = docs_census_8315_with(tree.path(), true);
    }

    /// #8315: the `.html` pages are in the census (REVIEW-8323-code-r2 F2).
    #[test]
    fn docs_census_counts_html_pages_8315() {
        let repo = tempfile::tempdir().expect("tempdir");
        if !docs_census_git_init(repo.path()) {
            return;
        }
        let all_bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        let doc = repo.path().join(DOCS_CENSUS_ERASE_DOC);
        std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
        std::fs::write(&doc, format!("crypto-erase: {}", all_bytes.join(", "))).expect("erase doc");
        std::fs::write(
            repo.path().join("docs/page.html"),
            "<p>Only 0x03 is crypto-erasable.</p>",
        )
        .expect("html page");
        let add = docs_census_git(repo.path(), &["add", "docs"]).expect("git add");
        assert!(add.status.success(), "git add failed");
        let found = docs_census_8315_with(repo.path(), false).expect("checkout");
        assert!(
            found
                .failures
                .iter()
                .any(|f| f.starts_with("docs/page.html")),
            "{:?}",
            found.failures
        );
    }
}
