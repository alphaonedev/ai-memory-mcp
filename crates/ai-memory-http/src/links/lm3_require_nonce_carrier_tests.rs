// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::verify::{verify_require_nonce_flip_notice, warn_verify_require_nonce_default_once};

/// #2032 LM3 — the permissive default (`require_nonce = false`) arms the
/// flip notice, naming the v1.1.0 fail-closed flip + the enabling knob.
#[test]
fn permissive_default_arms_flip_notice() {
    let notice = verify_require_nonce_flip_notice(false)
        .expect("require_nonce=false must arm the LM3 flip notice");
    assert!(
        notice.contains("require_nonce") && notice.contains("v1.1.0"),
        "notice must name the knob + the flip release: {notice}"
    );
}

/// A deployment already on the future default is silent (nothing to warn).
#[test]
fn strict_deployment_is_silent() {
    assert!(
        verify_require_nonce_flip_notice(true).is_none(),
        "require_nonce=true is already on the future default → no notice"
    );
}

/// The Once-guarded emitter is callable + idempotent in both postures.
#[test]
fn emitter_is_idempotent() {
    warn_verify_require_nonce_default_once(false);
    warn_verify_require_nonce_default_once(false);
    warn_verify_require_nonce_default_once(true);
}
