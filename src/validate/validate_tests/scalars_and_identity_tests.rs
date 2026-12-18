// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::super::*;

#[test]
fn rfc3339_timestamp_bound_refuses_garbage_3366() {
    // #3366 — since/until/replay-since must not silently become TEXT compares.
    assert!(validate_rfc3339_timestamp("since", "garbage").is_err());
    assert!(validate_rfc3339_timestamp("until", "not-a-date").is_err());
    assert!(validate_rfc3339_timestamp("since", "1725000000").is_err());
    assert!(validate_rfc3339_timestamp("since", "2026-01-01T00:00:00Z").is_ok());
    assert!(validate_rfc3339_timestamp("until", "2026-01-01T00:00:00+00:00").is_ok());
    let err = validate_rfc3339_timestamp("since", "garbage").unwrap_err();
    assert!(
        err.to_string().contains("RFC3339"),
        "error must name RFC3339, got {err}"
    );
}

#[test]
fn rfc3339_offset_canonicalizes_to_same_utc_bound_3366() {
    // #3366 amendment — `+00:00` and `+05:00` of the SAME instant
    // must bind as one fixed-width UTC string, or TEXT compare
    // against stored `created_at` / `delivered_at` mis-filters.
    let utc = canonicalize_valid_time("2026-03-01T00:00:00+00:00").expect("utc");
    let offset = canonicalize_valid_time("2026-03-01T05:00:00+05:00").expect("offset");
    assert_eq!(utc, offset);
    assert_eq!(utc, "2026-03-01T00:00:00.000000Z");
}

#[test]
fn test_valid_title() {
    assert!(validate_title("BIND9 custom build").is_ok());
    assert!(validate_title("").is_err());
    assert!(validate_title("   ").is_err());
    assert!(validate_title(&"x".repeat(513)).is_err());
    assert!(validate_title("has\0null").is_err());
}

#[test]
fn test_valid_namespace_flat_backwards_compat() {
    // Task 1.4: flat namespaces must still validate exactly as before.
    assert!(validate_namespace("my-project").is_ok());
    assert!(validate_namespace("global").is_ok());
    assert!(validate_namespace("under_score").is_ok());
    assert!(validate_namespace("ai-memory-mcp-dev").is_ok());
    assert!(validate_namespace("_agents").is_ok());
}

#[test]
fn test_valid_namespace_rejections_preserved() {
    assert!(validate_namespace("").is_err());
    assert!(validate_namespace("   ").is_err());
    assert!(validate_namespace("has space").is_err());
    assert!(validate_namespace("has\\backslash").is_err());
    assert!(validate_namespace("has\0null").is_err());
    assert!(validate_namespace("has\x07bell").is_err());
}

#[test]
fn test_namespace_rejects_dot_segments_redteam_240() {
    // Red-team #240 — `..` and `.` segments must be rejected to
    // prevent hierarchy confusion / visibility prefix-match games.
    assert!(validate_namespace("acme/../other").is_err());
    assert!(validate_namespace("acme/./other").is_err());
    assert!(validate_namespace("..").is_err());
    assert!(validate_namespace(".").is_err());
    assert!(validate_namespace("acme/team/..").is_err());
    assert!(validate_namespace("../acme").is_err());
    // But two dots inside a name is fine — only standalone segments are blocked.
    assert!(validate_namespace("acme/team..special").is_ok());
    assert!(validate_namespace("acme/.dotfile").is_ok());
}

#[test]
fn test_namespace_length_bumped_to_512() {
    // Historical 128-char budget is a floor; 512 is the new max for paths.
    assert!(validate_namespace(&"x".repeat(128)).is_ok());
    assert!(validate_namespace(&"x".repeat(512)).is_ok());
    assert!(validate_namespace(&"x".repeat(513)).is_err());
}

// Task 1.4 — hierarchical paths ---------------------------------------

#[test]
fn test_hierarchical_paths_accepted() {
    assert!(validate_namespace("alphaone/engineering").is_ok());
    assert!(validate_namespace("alphaone/engineering/platform").is_ok());
    assert!(validate_namespace("a/b/c/d/e/f/g/h").is_ok(), "8 levels OK");
}

#[test]
fn test_hierarchical_depth_cap() {
    // 9 levels exceeds MAX_NAMESPACE_DEPTH (8)
    assert!(validate_namespace("a/b/c/d/e/f/g/h/i").is_err());
}

#[test]
fn test_hierarchical_rejects_leading_slash() {
    assert!(validate_namespace("/alphaone/engineering").is_err());
}

#[test]
fn test_hierarchical_rejects_trailing_slash() {
    assert!(validate_namespace("alphaone/engineering/").is_err());
}

#[test]
fn test_hierarchical_rejects_empty_segments() {
    assert!(validate_namespace("alphaone//engineering").is_err());
    assert!(validate_namespace("a///b").is_err());
}

#[test]
fn test_hierarchical_rejects_control_chars() {
    assert!(validate_namespace("a/b\x07c").is_err());
    assert!(validate_namespace("a/b\0c").is_err());
}

#[test]
fn test_normalize_namespace_strips_slashes() {
    assert_eq!(
        normalize_namespace("/alphaone/engineering/"),
        "alphaone/engineering"
    );
    assert_eq!(normalize_namespace("///a///b///"), "a/b");
}

#[test]
fn test_normalize_namespace_lowercases() {
    assert_eq!(
        normalize_namespace("AlphaOne/Engineering"),
        "alphaone/engineering"
    );
    assert_eq!(normalize_namespace("MYAPP"), "myapp");
}

#[test]
fn test_normalize_namespace_trims_whitespace() {
    assert_eq!(normalize_namespace("  alphaone/eng  "), "alphaone/eng");
}

#[test]
fn test_normalize_then_validate_roundtrip() {
    let raw = "/AlphaOne//Engineering/Platform/";
    let norm = normalize_namespace(raw);
    assert_eq!(norm, "alphaone/engineering/platform");
    assert!(validate_namespace(&norm).is_ok());
}

#[test]
fn test_valid_source() {
    assert!(validate_source("user").is_ok());
    assert!(validate_source("claude").is_ok());
    assert!(validate_source("hook").is_ok());
    assert!(validate_source("api").is_ok());
    assert!(validate_source("cli").is_ok());
    assert!(validate_source("import").is_ok());
    assert!(validate_source("").is_err());
    assert!(validate_source("random").is_err());
}

#[test]
fn test_valid_agent_id() {
    // Accepted NHI-hardened formats
    assert!(validate_agent_id("alice").is_ok());
    assert!(validate_agent_id("ai:claude-code@host-1:pid-123").is_ok());
    assert!(validate_agent_id("host:dev-1:pid-9-deadbeef").is_ok());
    assert!(validate_agent_id("anonymous:req-abcdef01").is_ok());
    assert!(validate_agent_id("anonymous:pid-42-0123abcd").is_ok());
    assert!(validate_agent_id("spiffe://example.org/ns/prod").is_ok());
    assert!(validate_agent_id("a").is_ok());
    assert!(validate_agent_id(&"a".repeat(128)).is_ok());
}

#[test]
fn test_invalid_agent_id() {
    // Empty / oversized
    assert!(validate_agent_id("").is_err());
    assert!(validate_agent_id(&"a".repeat(129)).is_err());

    // Whitespace
    assert!(validate_agent_id("alice bob").is_err());
    assert!(validate_agent_id("alice\tbob").is_err());
    assert!(validate_agent_id(" alice").is_err());
    assert!(validate_agent_id("alice ").is_err());

    // Null byte / control chars
    assert!(validate_agent_id("has\0null").is_err());
    assert!(validate_agent_id("has\x07bell").is_err());
    assert!(validate_agent_id("has\nnewline").is_err());

    // Shell metacharacters
    assert!(validate_agent_id("alice;rm").is_err());
    assert!(validate_agent_id("alice|cat").is_err());
    assert!(validate_agent_id("alice&bg").is_err());
    assert!(validate_agent_id("alice$VAR").is_err());
    assert!(validate_agent_id("alice`cmd`").is_err());
    assert!(validate_agent_id("alice\\bs").is_err());
    assert!(validate_agent_id("alice?q").is_err());
    assert!(validate_agent_id("alice*glob").is_err());
}

/// #977 — every reserved internal sentinel MUST be rejected by the
/// wire-side validator. Each name corresponds to a downstream
/// cross-tenant ownership gate that carves it out as the "internal
/// path is exempt" signal; without this guard, a wire caller could
/// spoof the sentinel via `X-Agent-Id` / MCP-tool `agent_id` / HTTP
/// body `agent_id` and bypass every such gate.
#[test]
fn test_reserved_internal_agent_ids_rejected_977() {
    for &reserved in RESERVED_AGENT_IDS {
        let r = validate_agent_id(reserved);
        assert!(
            r.is_err(),
            "reserved agent_id '{reserved}' MUST be rejected on the wire (issue #977)",
        );
        // The error message must cite the reserved-name reason so
        // wire-side log triage can tell this apart from the generic
        // shape rejection (length / char class).
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("reserved for internal use"),
            "reserved-name reject must surface the dedicated reason; got: {msg}",
        );
    }
}

/// #977 — the canonical NHI shapes that operators / agents legitimately
/// stamp on the wire MUST continue to pass. Pins that the reserved-name
/// set didn't accidentally swallow a legitimate prefix family.
#[test]
fn test_legitimate_agent_ids_still_pass_after_977() {
    // These are the shapes documented in docs/reference/ARCHITECTURE_REFERENCE.md "Agent Identity
    // (NHI)" and exercised across the integration suite.
    for legitimate in [
        "alice",
        "ai:claude-code@host-1:pid-123",
        "host:dev-1:pid-9-deadbeef",
        "anonymous:req-abcdef01",
        "anonymous:pid-42-0123abcd",
        "spiffe://example.org/ns/prod",
        // Sibling forms that share a SUBSTRING with reserved names
        // but are NOT themselves reserved.
        "daemon-1",
        "system-admin",
        "ai:daemon-impostor",
        "federation-catchup-v2",
        "subscription-dispatch-replica",
        "ai:http-internal-shadow",
        "export-internal-tester",
        "governance-internal-audit",
    ] {
        assert!(
            validate_agent_id(legitimate).is_ok(),
            "legitimate NHI shape '{legitimate}' MUST still pass after #977",
        );
    }
}

/// #1251 — agent_id strings consumed as on-disk filename fragments
/// (`<keydir>/<agent_id>.pub`) must reject path-traversal sequences
/// at the shape validator. A federated peer that could supply
/// `observed_by = "../../etc/some-pubkey"` would otherwise drive
/// `keypair::load` to read 32 bytes from outside the keydir and
/// accept that data as a valid signing key.
#[test]
fn test_agent_id_rejects_path_traversal_1251() {
    // Direct `..` substring.
    for traversal in [
        "..",
        "../foo",
        "foo/..",
        "foo/../bar",
        "ai:claude/../etc",
        "host:..",
        "....", // doubled `..` still contains `..`
    ] {
        let r = validate_agent_id_shape(traversal);
        assert!(
            r.is_err(),
            "path-traversal shape '{traversal}' must be rejected by validate_agent_id_shape",
        );
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("path-traversal") || msg.contains(".."),
            "reject message for '{traversal}' should cite path-traversal; got: {msg}",
        );
    }

    // Leading `/` (absolute path escape).
    let r = validate_agent_id_shape("/etc/keys");
    assert!(r.is_err(), "leading '/' agent_id must be rejected");
    assert!(
        r.unwrap_err().to_string().contains("path-traversal"),
        "leading '/' must cite path-traversal in the error",
    );
}

/// #1251 — confirm SPIFFE URIs (which contain a `//`) still pass.
/// Empty path segments are tolerated because the `..` ban is the
/// load-bearing guarantee — empty segments cannot escape the keydir
/// on their own.
#[test]
fn test_agent_id_spiffe_still_ok_after_1251() {
    assert!(validate_agent_id_shape("spiffe://example.org/ns/prod").is_ok());
    assert!(validate_agent_id_shape("spiffe://a/b").is_ok());
}

// -----------------------------------------------------------------
// #626 Layer-3 (Task 1.3) — validate_agent_pubkey_b64
// -----------------------------------------------------------------

/// A freshly generated keypair's exported base64 (the URL-safe-no-pad
/// flavor) must pass the wire validator — this is the exact string an
/// agent-registration request carries.
#[test]
fn test_agent_pubkey_b64_accepts_generated_key() {
    let kp = crate::identity::keypair::generate("ai:curator").expect("generate");
    let b64 = kp.public_base64();
    assert!(
        validate_agent_pubkey_b64(&b64).is_ok(),
        "exported pubkey base64 must validate; got: {b64}",
    );
    // Surrounding whitespace (paste artifact) is tolerated.
    let padded = format!("  {b64}\n");
    assert!(validate_agent_pubkey_b64(&padded).is_ok());
}

/// Standard-padded base64 (the other flavor an operator might paste)
/// must also validate — `decode_public_base64` accepts both.
#[test]
fn test_agent_pubkey_b64_accepts_standard_padded() {
    use base64::Engine as _;
    let kp = crate::identity::keypair::generate("ai:curator").expect("generate");
    let padded = base64::engine::general_purpose::STANDARD.encode(kp.public.to_bytes());
    assert!(
        validate_agent_pubkey_b64(&padded).is_ok(),
        "standard-padded pubkey base64 must validate; got: {padded}",
    );
}

#[test]
fn test_agent_pubkey_b64_rejects_empty() {
    assert!(validate_agent_pubkey_b64("").is_err());
    assert!(validate_agent_pubkey_b64("   \n").is_err());
}

#[test]
fn test_agent_pubkey_b64_rejects_overlong() {
    let overlong = "A".repeat(MAX_AGENT_PUBKEY_B64_LEN + 1);
    let err = validate_agent_pubkey_b64(&overlong).unwrap_err();
    assert!(
        err.to_string().contains("max length"),
        "overlong pubkey must cite the length bound; got: {err}",
    );
}

#[test]
fn test_agent_pubkey_b64_rejects_malformed() {
    // Not base64 at all.
    assert!(validate_agent_pubkey_b64("!!!not-base64!!!").is_err());
    // Valid base64 but wrong length (decodes to != 32 bytes).
    use base64::Engine as _;
    let short = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 16]);
    let err = validate_agent_pubkey_b64(&short).unwrap_err();
    assert!(
        err.to_string().contains("not a valid Ed25519 public key"),
        "wrong-length key must surface the dedicated reason; got: {err}",
    );
}

#[test]
fn test_validate_governance_policy_default_ok() {
    let p = crate::models::GovernancePolicy::default();
    assert!(validate_governance_policy(&p).is_ok());
}

/// #1051 (HIGH, 2026-05-21) — path-traversal hardening for
/// `validate_id`. Pre-#1051 these IDs were accepted; post-#1051
/// every one must error. Regression pin against any future
/// loosening that would re-introduce the export-reflection /
/// forensic-dump file-overwrite attack vector.
#[test]
fn test_validate_id_rejects_path_traversal_1051() {
    for bad in [
        "../etc/passwd",
        "..",
        "../../",
        "../../../tmp/evil",
        "foo/../bar",
        "foo/bar",
        "/foo",
        "foo/",
        "foo//bar",
        "foo\\bar",
        "C:\\Users\\foo",
        "foo bar",      // whitespace (separately, but should fail)
        "rm -rf",       // shell meta
        "foo;rm",       // shell meta
        "..\\..\\evil", // windows-style traversal
    ] {
        assert!(
            validate_id(bad).is_err(),
            "validate_id('{bad}') must reject (path-traversal guard #1051)"
        );
    }
}

#[test]
fn test_validate_id_accepts_legitimate_ids_1051() {
    for ok in [
        "550e8400-e29b-41d4-a716-446655440000", // UUID
        "mem.abc123",
        "agent:claude-opus-4.7",
        "user@example.com",
        "namespace-foo_bar",
        "Mem_2026.05.21_xyz",
    ] {
        assert!(
            validate_id(ok).is_ok(),
            "validate_id('{ok}') must accept (legitimate id shape #1051)"
        );
    }
}

#[test]
fn test_validate_governance_consensus_zero_rejected() {
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let p = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Consensus(0),
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    assert!(validate_governance_policy(&p).is_err());
}

#[test]
fn test_validate_governance_agent_id_checked() {
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let bad = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Agent("has space".to_string()),
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    assert!(validate_governance_policy(&bad).is_err());

    let good = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Agent("alice".to_string()),
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    assert!(validate_governance_policy(&good).is_ok());
}

#[test]
fn test_valid_scope() {
    for s in ["private", "team", "unit", "org", "collective"] {
        assert!(validate_scope(s).is_ok(), "{s} must be valid");
    }
}

#[test]
fn test_invalid_scope() {
    assert!(validate_scope("").is_err());
    assert!(validate_scope("public").is_err());
    assert!(validate_scope("PRIVATE").is_err());
    assert!(validate_scope("personal").is_err());
}

#[test]
fn test_valid_agent_type_curated_values() {
    assert!(validate_agent_type("ai:claude-opus-4.6").is_ok());
    assert!(validate_agent_type("ai:codex-5.4").is_ok());
    assert!(validate_agent_type("ai:grok-4.2").is_ok());
    assert!(validate_agent_type("human").is_ok());
    assert!(validate_agent_type("system").is_ok());
}

#[test]
fn test_valid_agent_type_open_ai_namespace_redteam_235() {
    // Red-team #235 — any `ai:<name>` form must be accepted so operators
    // can register future / custom AI agents without code changes.
    assert!(validate_agent_type("ai:claude-opus-4.8").is_ok());
    assert!(validate_agent_type("ai:gpt-5").is_ok());
    assert!(validate_agent_type("ai:gemini-2.5").is_ok());
    assert!(validate_agent_type("ai:custom_internal-model.v2").is_ok());
    assert!(validate_agent_type("ai:claude").is_ok());
}

#[test]
fn test_invalid_agent_type() {
    // Empty.
    assert!(validate_agent_type("").is_err());
    // Wrong prefix case (only lowercase `ai:` matches the open form).
    assert!(validate_agent_type("AI:CLAUDE").is_err());
    // Plain word without `ai:` and not in curated set.
    assert!(validate_agent_type("bogus").is_err());
    // `ai:` with no name part.
    assert!(validate_agent_type("ai:").is_err());
    // Invalid char inside the ai: name part.
    assert!(validate_agent_type("ai:foo bar").is_err());
    assert!(validate_agent_type("ai:foo;rm").is_err());
    // Too long.
    assert!(validate_agent_type(&format!("ai:{}", "x".repeat(80))).is_err());
}

#[test]
fn test_agents_namespace_accepted() {
    assert!(validate_namespace("_agents").is_ok());
}

#[test]
fn test_valid_tags() {
    assert!(validate_tags(&["dns".to_string(), "bind9".to_string()]).is_ok());
    assert!(validate_tags(&[]).is_ok());
    assert!(validate_tags(&[String::new()]).is_err());
    let too_many: Vec<String> = (0..51).map(|i| format!("tag{i}")).collect();
    assert!(validate_tags(&too_many).is_err());
}

#[test]
fn test_valid_relation() {
    // #1812 (5-agent vote `4d3ea1c5`): `relation` is a CLOSED taxonomy.
    // The prior cb92998 permissive `[a-z0-9_]+` arm was reverted because a
    // non-taxonomy label never persisted on any backend (the `memory_links`
    // CHECK rejected it — silently under sqlite `INSERT OR IGNORE` while the
    // MCP tool falsely returned `linked:true`). Validation now agrees with
    // the DB CHECK + the `MemoryLinkRelation` enum + the HTTP link handler.
    // Coverage splits into:
    //
    //   * canonical names — must pass (the whole closed set)
    //   * well-formed-but-off-taxonomy labels — must now FAIL (the #1812 fix)
    //   * structurally malformed input — must still fail

    // Canonical relation names — accepted via the VALID_RELATIONS set.
    assert!(validate_relation("related_to").is_ok());
    assert!(validate_relation("derived_from").is_ok());
    assert!(validate_relation("contradicts").is_ok());
    assert!(validate_relation("supersedes").is_ok());
    // v0.7.0 Task 3/8 (recursive learning) — `reflects_on` joins the
    // canonical set as the relation a reflection memory writes back
    // to each source it reflects on. See VALID_RELATIONS docstring.
    assert!(validate_relation("reflects_on").is_ok());
    // v0.8.0 Pillar-2 typed-cognition relations (#1709) must also pass.
    assert!(validate_relation("decomposes_into").is_ok());
    assert!(validate_relation("depends_on").is_ok());
    assert!(validate_relation("advances").is_ok());

    // #1812 — well-formed lowercase identifiers that are NOT in the
    // closed taxonomy must now be REJECTED (previously falsely accepted +
    // silently dropped at the DB CHECK). This is the regression anchor.
    assert!(validate_relation("s82_chain_marker").is_err());
    assert!(validate_relation("invented_relation").is_err());
    assert!(validate_relation("mentions").is_err());
    assert!(validate_relation("frobnicate").is_err());

    // Structurally malformed input — still rejected.
    assert!(validate_relation("").is_err());
    assert!(validate_relation("BAD").is_err());
    assert!(validate_relation("bad relation").is_err());
    assert!(validate_relation("bad/relation").is_err());
    assert!(validate_relation("bad-relation").is_err());
}

#[test]
fn test_valid_confidence() {
    assert!(validate_confidence(0.0).is_ok());
    assert!(validate_confidence(0.5).is_ok());
    assert!(validate_confidence(1.0).is_ok());
    assert!(validate_confidence(-0.1).is_err());
    assert!(validate_confidence(1.1).is_err());
    assert!(validate_confidence(f64::NAN).is_err());
    assert!(validate_confidence(f64::INFINITY).is_err());
}

#[test]
fn test_valid_ttl() {
    assert!(validate_ttl_secs(None).is_ok());
    assert!(validate_ttl_secs(Some(crate::SECS_PER_HOUR)).is_ok());
    assert!(validate_ttl_secs(Some(0)).is_err());
    assert!(validate_ttl_secs(Some(-1)).is_err());
    assert!(validate_ttl_secs(Some(366 * crate::SECS_PER_DAY)).is_err());
}

#[test]
fn test_self_link_rejected() {
    assert!(validate_link("abc", "abc", "related_to").is_err());
    assert!(validate_link("abc", "def", "related_to").is_ok());
}

#[test]
fn test_valid_metadata() {
    assert!(validate_metadata(&serde_json::json!({})).is_ok());
    assert!(validate_metadata(&serde_json::json!({"key": "value"})).is_ok());
    assert!(validate_metadata(&serde_json::json!({"nested": {"a": 1}})).is_ok());
    // Non-object types rejected
    assert!(validate_metadata(&serde_json::json!("string")).is_err());
    assert!(validate_metadata(&serde_json::json!(42)).is_err());
    assert!(validate_metadata(&serde_json::json!([1, 2])).is_err());
    assert!(validate_metadata(&serde_json::json!(null)).is_err());
}

#[test]
fn test_clean_string_rejects_control_chars() {
    assert!(is_clean_string("normal text"));
    assert!(is_clean_string("with\nnewline"));
    assert!(is_clean_string("with\ttab"));
    assert!(!is_clean_string("has\0null"));
    assert!(!is_clean_string("has\x07bell"));
    assert!(!is_clean_string("has\x1b[31mANSI\x1b[0m"));
    assert!(!is_clean_string("has\x08backspace"));
}

#[test]
fn test_oversized_metadata_rejected() {
    let big_value = "x".repeat(MAX_METADATA_SIZE);
    let meta = serde_json::json!({"big": big_value});
    assert!(validate_metadata(&meta).is_err());
}

#[test]
fn test_deeply_nested_metadata_rejected() {
    // Build a 33-level deep object (exceeds MAX_METADATA_DEPTH of 32)
    let mut val = serde_json::json!("leaf");
    for _ in 0..33 {
        val = serde_json::json!({"nested": val});
    }
    assert!(validate_metadata(&val).is_err());

    // 32 levels should be fine
    let mut val = serde_json::json!("leaf");
    for _ in 0..31 {
        val = serde_json::json!({"nested": val});
    }
    assert!(validate_metadata(&val).is_ok());
}
