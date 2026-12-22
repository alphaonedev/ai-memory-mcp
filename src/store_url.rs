// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Re-export shim for `ai_memory_security::store_url` (#10749 Wave 2).

pub use ai_memory_security::store_url::*;


/// Test-only: the store-url env lock proof (#8168 R3-3). The lock itself
/// is private to the child module; see `store_url/env_guard.rs`.
#[cfg(test)]
mod env_guard;
#[cfg(test)]
pub(crate) use env_guard::StoreUrlEnvGuard;

#[cfg(test)]
mod tests {
    use super::*;

    /// #1927 (CWE-214) — ADVERSARIAL: a co-tenant reading `/proc/<pid>/cmdline`
    /// recovers the DB password ONLY because it must ride on `--store-url`.
    /// Proof the exploit is closed: a non-argv channel now resolves the URL, so
    /// the operator can keep the credential OUT of argv entirely. Fail-before
    /// (no channel) vs pass-after (env/file channel).
    #[test]
    fn issue_1927_non_argv_store_url_channel_exists() {
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = StoreUrlEnvGuard::acquire(&store_url_outer_env);
        // Clean slate.
        // SAFETY: env mutation is serialized by ENV_GUARD; these keys are read
        // only by `resolve_store_url`, which no other test drives concurrently.
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
            std::env::remove_var(STORE_URL_FILE_ENV);
        }

        // FAIL-BEFORE analogue: with no env channel and no arg, nothing resolves
        // (operator would be forced to put the secret on argv to get a URL).
        assert_eq!(resolve_store_url(None).unwrap(), None);

        // PASS-AFTER: the owner-only environment supplies the URL — never argv.
        let secret = "postgres://u:hunter2@db.internal/mem";
        // SAFETY: see above.
        unsafe {
            std::env::set_var(STORE_URL_ENV, secret);
        }
        assert_eq!(resolve_store_url(None).unwrap().as_deref(), Some(secret));
        // SAFETY: see above.
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
        }
    }

    /// #1927 — a `0600` store-url file is accepted; a group/world-readable one
    /// is refused fail-closed (the credential must not sit in a lax-perm file).
    #[cfg(unix)]
    #[test]
    fn issue_1927_store_url_file_enforces_owner_only_perms() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("dsn");
        {
            let mut f = std::fs::File::create(&path).expect("create");
            writeln!(f, "postgres://u:hunter2@db.internal/mem").expect("write");
        }

        // Lax perms (0644) — refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
        assert!(
            store_url_from_file(&path).is_err(),
            "group/world-readable store-url file must be refused (#1927)"
        );

        // Owner-only (0600) — accepted, trimmed.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
        assert_eq!(
            store_url_from_file(&path).unwrap(),
            "postgres://u:hunter2@db.internal/mem"
        );
    }

    /// #1790 parity — single-handle loader: a missing path fails at the open
    /// with the read context, not at a separate stat.
    #[test]
    fn store_url_missing_file_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = store_url_from_file(&dir.path().join("nope")).unwrap_err();
        assert!(
            err.to_string().contains("store-url file"),
            "expected a contextualised error, got: {err}"
        );
    }

    /// #1927 — the argv-exposure warning fires only when a userinfo password is
    /// actually present (so a passwordless DSN does not nag the operator).
    #[test]
    fn issue_1927_userinfo_password_detection() {
        assert!(url_carries_credentials(
            "postgres://user:hunter2@db.internal/mem"
        ));
        assert!(!url_carries_credentials("postgres://user@db.internal/mem"));
        assert!(!url_carries_credentials("postgres://db.internal/mem"));
        assert!(!url_carries_credentials("sqlite:///var/lib/mem.db"));
        // #3667 — a credential in the QUERY is as exposed in argv as one in
        // the userinfo; the key is matched percent-decoded.
        assert!(url_carries_credentials(
            "postgres://user@db/mem?%70assword=x"
        ));
        assert!(url_carries_credentials("postgres://db/mem?sslpassword=x"));
        assert!(!url_carries_credentials(
            "postgres://db/mem?sslmode=verify-full"
        ));
    }

    /// #2679 — a postgres:// URL on the env channel is refused on a binary
    /// without sal-postgres (the default shipped build). sqlite:// stays ok.
    #[test]
    fn issue_2679_postgres_store_url_fails_closed_without_feature() {
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = StoreUrlEnvGuard::acquire(&store_url_outer_env);
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
            std::env::remove_var(STORE_URL_FILE_ENV);
        }

        // No URL → ok (local sqlite is the store).
        refuse_postgres_store_url_without_feature(None).expect("no url must pass");

        // sqlite:// → ok (explicit local file is still the store).
        unsafe {
            std::env::set_var(STORE_URL_ENV, "sqlite:///tmp/legit.db");
        }
        refuse_postgres_store_url_without_feature(None).expect("sqlite url must pass");
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
        }

        // postgres:// → disposition depends on the compiled feature set.
        let secret = "postgres://u:hunter2@db.internal/mem";
        unsafe {
            std::env::set_var(STORE_URL_ENV, secret);
        }
        let result = refuse_postgres_store_url_without_feature(None);
        #[cfg(feature = "sal-postgres")]
        {
            result.expect("sal-postgres binary must accept postgres://");
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            let err = result.expect_err("default binary must refuse postgres:// (#2679)");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("#2679") || msg.contains("sal-postgres"),
                "refusal must name the defect and the missing feature: {msg}"
            );
            assert!(
                !msg.contains("hunter2"),
                "refusal must redact the password (#1579 A3): {msg}"
            );
        }
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
        }
    }
}
