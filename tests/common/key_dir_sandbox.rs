// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared integration-test keystore sandbox (#3198, #3355).
//!
//! Include with `#[path = "common/key_dir_sandbox.rs"] mod key_dir_sandbox;`
//! and call [`pin`] before accessing default keys. This ARMS the key-dir
//! guard for THIS process (#3516) and exports
//! `ai_memory::identity::test_key_dir::TEST_KEY_GUARD_ENV` plus
//! `AI_MEMORY_KEY_DIR` pointing at the sandbox (#3584) so inherited
//! children stay guarded too.
//! For child processes still pass `.env("AI_MEMORY_KEY_DIR", pin())` when
//! the spawner `env_clear()`s; a clearer must additionally pass
//! `.env(TEST_KEY_GUARD_ENV, "1")` when the child is meant to be guarded.
//! `env_remove("AI_MEMORY_KEY_DIR")` is the #3355 pin that the child uses
//! the armed sandbox without an env override.

#![allow(dead_code)]
#![allow(clippy::missing_panics_doc, clippy::doc_markdown)]

/// Shared process-wide sandbox. Pass this path explicitly to child commands.
pub fn pin() -> &'static std::path::Path {
    let _ = ai_memory::identity::test_key_dir::install_witness_sandbox();
    ai_memory::identity::test_key_dir::install()
}

/// Isolate the process-wide witness key directory (via [`pin`]).
pub fn ensure_witness_key_dir_isolated() {
    let _ = pin();
}

/// `create_dir_all` + `chmod 0700`. tempfile / umask 0002 otherwise
/// yields `0o775`, which `#3198` correctly refuses.
pub fn mkdir_0700(p: &std::path::Path) {
    std::fs::create_dir_all(p).expect("#3198 mkdir key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
            .expect("#3198 chmod 0700 key dir");
    }
}
