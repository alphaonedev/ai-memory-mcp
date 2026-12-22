// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `skill_integrity` and `skill_integrity::metadata` (#8832, #9174).
//!
//! `register_binding_requires_a_resolved_principal_8832` remains in root
//! `src/mcp/tools/skill_integrity.rs` to satisfy the `agent_id_refusal_9616`
//! sentinel pin without modifying `ratchet.rs`.

use super::tests::{NS, SELF};
use super::*;

#[test]
fn narrowest_scope_table_8832() {
    let collective = json!({"scope": "collective"});
    let shared = json!({"scope": "shared"});
    let team = json!({"scope": "team"});
    let org = json!({"scope": "org"});
    let typo = json!({"scope": "privat"});
    let numeric = json!({"scope": 7});
    let absent = json!({});
    let cases: &[(&[(&str, &Value)], MemoryScope)] = &[
        (&[(NS, &collective), (NS, &shared)], MemoryScope::Collective),
        (&[(NS, &collective), (NS, &org)], MemoryScope::Org),
        (&[(NS, &org), (NS, &team)], MemoryScope::Team),
        (
            &[(NS, &collective), ("other-ns", &team)],
            MemoryScope::Private,
        ),
        (&[(NS, &collective), (NS, &typo)], MemoryScope::Private),
        (&[(NS, &collective), (NS, &numeric)], MemoryScope::Private),
        (&[(NS, &collective), (NS, &absent)], MemoryScope::Private),
        (&[], MemoryScope::Private),
    ];
    for (n, (members, want)) in cases.iter().enumerate() {
        assert_eq!(
            narrowest_scope(NS, members.iter().copied()),
            *want,
            "case {n}"
        );
    }
}

#[test]
fn skill_visible_fails_closed_on_a_malformed_binding_8832() {
    let malformed = json!({ VISIBILITY_META_KEY: "collective" });
    assert!(!skill_visible("sk", NS, &malformed, Some("ai:other")));
    assert!(skill_visible("sk", NS, &malformed, None));
    let unbound = json!({});
    assert!(skill_visible("sk", NS, &unbound, Some("ai:other")));
    let private = json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": "ai:owner"} });
    assert!(skill_visible("sk", NS, &private, Some("ai:owner")));
    assert!(!skill_visible("sk", NS, &private, Some("ai:other")));
}

#[test]
fn canonical_frontmatter_binds_the_scope_only_when_present_8832() {
    let plain = canonical_frontmatter(NS, "n", "d", None, None, &[], &json!({})).unwrap();
    let other_meta =
        canonical_frontmatter(NS, "n", "d", None, None, &[], &json!({"k": 1})).unwrap();
    assert_eq!(
        plain, other_meta,
        "non-binding metadata stays off the surface"
    );
    let bound = canonical_frontmatter(
        NS,
        "n",
        "d",
        None,
        None,
        &[],
        &json!({ VISIBILITY_META_KEY: {"scope": "private"} }),
    )
    .unwrap();
    assert_ne!(plain, bound);
}

/// #9174 vote condition C4-1 — every form of the scope binding seals to
/// its own digest: absent, JSON null, the empty object and each scope
/// value are pairwise distinct, so no stored form can be rewritten into
/// another one without a digest mismatch.
#[test]
fn visibility_binding_forms_seal_pairwise_distinct_digests_c4_1_9174() {
    let mut forms: Vec<(String, Value)> = vec![
        ("absent".to_owned(), json!({"k": 1})),
        (
            "null".to_owned(),
            json!({ VISIBILITY_META_KEY: null, "k": 1 }),
        ),
        (
            "empty object".to_owned(),
            json!({ VISIBILITY_META_KEY: {}, "k": 1 }),
        ),
    ];
    for scope in MemoryScope::all_strs() {
        forms.push((
            format!("scope {scope}"),
            json!({ VISIBILITY_META_KEY: {"scope": scope, "agent_id": SELF}, "k": 1 }),
        ));
    }
    let digests: Vec<(String, Vec<u8>)> = forms
        .into_iter()
        .map(|(label, metadata)| {
            let fm = canonical_frontmatter(NS, "n", "d", None, None, &[], &metadata).unwrap();
            (label, compute_skill_digest(&fm, b"body", Vec::new()))
        })
        .collect();
    assert_eq!(digests.len(), 3 + MemoryScope::all_strs().len());
    for (i, (left, a)) in digests.iter().enumerate() {
        for (right, b) in &digests[i + 1..] {
            assert_ne!(a, b, "binding forms {left} and {right} seal to one digest");
        }
    }
}

/// Another principal a binding may name.
const OTHER: &str = "ai:other-8832";

/// #8832 (ruling B) — every register metadata form, with the exact
/// refusal class. Only the exact promote-stamped binding for the
/// registering principal passes.
#[test]
fn register_metadata_rule_table_8832() {
    use RegisterMetadataRefusal::{
        ForeignBinding, MalformedBinding, ReservedKey, ScopeInvalid, ScopeNotMember,
    };
    let cases: Vec<(Value, Result<(), RegisterMetadataRefusal>)> = vec![
        (json!({}), Ok(())),
        (json!({"author": "a", "tags": ["x"]}), Ok(())),
        (json!(null), Ok(())),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": SELF} }),
            Ok(()),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "collective", "agent_id": SELF}, "k": 1 }),
            Ok(()),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "team", "agent_id": OTHER} }),
            Err(ForeignBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": ""} }),
            Err(ForeignBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": format!("{SELF} ")} }),
            Err(ForeignBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: "collective" }),
            Err(MalformedBinding),
        ),
        (json!({ VISIBILITY_META_KEY: null }), Err(MalformedBinding)),
        (
            json!({ VISIBILITY_META_KEY: [SELF] }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private"} }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"agent_id": SELF} }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "Private", "agent_id": SELF} }),
            Err(ScopeInvalid),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "shared", "agent_id": SELF} }),
            Err(ScopeInvalid),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "global", "agent_id": SELF} }),
            Err(ScopeInvalid),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "team", "agent_id": SELF} }),
            Err(ScopeNotMember),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "org", "agent_id": SELF} }),
            Err(ScopeNotMember),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "Private", "agent_id": OTHER} }),
            Err(ScopeInvalid),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": 1, "agent_id": SELF} }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": 7} }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": SELF, "extra": 1} }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": SELF, "_x": 1} }),
            Err(MalformedBinding),
        ),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": OTHER, "extra": 1} }),
            Err(MalformedBinding),
        ),
        (json!({"_signed_state": "x"}), Err(ReservedKey)),
        (json!({"_": 1}), Err(ReservedKey)),
        (
            json!({"a": {"_visibility": {"scope": "private", "agent_id": SELF}}}),
            Err(ReservedKey),
        ),
        (json!({"a": [{"b": {"_k": 1}}]}), Err(ReservedKey)),
        (json!([{"_visibility": {}}]), Err(ReservedKey)),
        (
            json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": SELF}, "_other": 1 }),
            Err(ReservedKey),
        ),
    ];
    for (n, (metadata, want)) in cases.iter().enumerate() {
        assert_eq!(
            check_register_metadata(metadata, NS, SELF),
            *want,
            "case {n}: {metadata}"
        );
    }
}

/// #8832 (B-9) — a team member may bind its own team, unit and org
/// scopes in a namespace under them; outside them it may not.
#[test]
fn register_binding_scope_membership_8832() {
    const MEMBER: &str = "acme/eng/owner";
    let bind = |scope: &str| json!({ VISIBILITY_META_KEY: {"scope": scope, "agent_id": MEMBER} });
    for scope in ["private", "team", "unit", "collective"] {
        assert_eq!(
            check_register_metadata(&bind(scope), "acme/eng", MEMBER),
            Ok(()),
            "{scope}"
        );
    }
    for (ns, scope) in [
        ("other/eng", "team"),
        ("acme/ops", "team"),
        ("zeta", "unit"),
    ] {
        assert_eq!(
            check_register_metadata(&bind(scope), ns, MEMBER),
            Err(RegisterMetadataRefusal::ScopeNotMember),
            "{ns} {scope}"
        );
    }
}

/// #8832 (B-8) — the stored binding is re-stamped from the principal.
#[test]
fn bind_register_metadata_stamps_the_principal_8832() {
    let mut metadata =
        json!({ VISIBILITY_META_KEY: {"agent_id": SELF, "scope": "private"}, "k": 1 });
    assert_eq!(bind_register_metadata(&mut metadata, NS, SELF), Ok(()));
    assert_eq!(
        metadata,
        json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": SELF}, "k": 1 })
    );
    let mut foreign = json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": OTHER} });
    assert_eq!(
        bind_register_metadata(&mut foreign, NS, SELF),
        Err(RegisterMetadataRefusal::ForeignBinding)
    );
}

/// #8832 (B-12) — a bound register supersedes only a row bound to the
/// same principal; an unbound register keeps the historic rule.
#[test]
fn bound_register_may_supersede_table_8832() {
    let bound = |who: &str| json!({ VISIBILITY_META_KEY: {"scope": "private", "agent_id": who} });
    let own = bound(SELF).to_string();
    let other = bound(OTHER).to_string();
    let cases: [(Value, &str, bool); 9] = [
        (json!({}), "{}", true),
        (json!({}), &other, true),
        (json!({"k": 1}), "not json", true),
        (bound(SELF), &own, true),
        (bound(SELF), &other, false),
        (bound(SELF), "{}", false),
        (bound(SELF), "not json", false),
        (bound(SELF), "{\"_visibility\": \"private\"}", false),
        (bound(&SELF.to_uppercase()), &own, false),
    ];
    for (n, (new, prev, want)) in cases.iter().enumerate() {
        assert_eq!(bound_register_may_supersede(new, prev), *want, "case {n}");
    }
}

/// #8832 (B-11) — every refusal class has its one typed wire code.
#[test]
fn register_metadata_refusal_codes_8832() {
    use crate::errors::error_codes;
    use RegisterMetadataRefusal as R;
    let cases = [
        (R::ReservedKey, error_codes::VALIDATION_FAILED),
        (R::MalformedBinding, error_codes::VALIDATION_FAILED),
        (R::ScopeInvalid, error_codes::VALIDATION_FAILED),
        (R::ScopeNotMember, error_codes::VALIDATION_FAILED),
        (R::ForeignBinding, error_codes::AGENT_ID_MISMATCH),
        (R::UnresolvedPrincipal, error_codes::IDENTITY_REQUIRED),
        (R::ShadowsExisting, error_codes::CONFLICT),
    ];
    for (refusal, code) in cases {
        assert_eq!(refusal.code(), code, "{refusal:?}");
        assert_eq!(refusal.to_string(), refusal.message(), "{refusal:?}");
    }
}

/// #8832 — no refusal text echoes a principal id.
#[test]
fn register_metadata_refusals_never_echo_a_principal_8832() {
    for refusal in [
        RegisterMetadataRefusal::ReservedKey,
        RegisterMetadataRefusal::MalformedBinding,
        RegisterMetadataRefusal::ScopeInvalid,
        RegisterMetadataRefusal::ForeignBinding,
        RegisterMetadataRefusal::ScopeNotMember,
        RegisterMetadataRefusal::UnresolvedPrincipal,
        RegisterMetadataRefusal::ShadowsExisting,
    ] {
        let text = refusal.message();
        assert!(!text.contains(SELF) && !text.contains(OTHER), "{text}");
    }
}

/// #8832 — the scan is linear: a 200K-key metadata object and a
/// 100K-deep nesting both finish well inside the bound, and the deep
/// reserved key is still found.
#[test]
fn register_metadata_check_is_bounded_on_large_input_8832() {
    const WIDE_KEYS: usize = 200_000;
    const DEEP_LEVELS: usize = 100_000;
    const BOUND: std::time::Duration = std::time::Duration::from_secs(5);
    let mut wide = Map::new();
    for i in 0..WIDE_KEYS {
        wide.insert(format!("k{i}"), json!(i));
    }
    let wide = Value::Object(wide);
    let mut deep = json!({"_deep": 1});
    for _ in 0..DEEP_LEVELS {
        deep = Value::Array(vec![deep]);
    }
    // Built by hand: `json!` interpolation serializes its argument
    // recursively, which is not the code under test.
    let mut outer = Map::new();
    outer.insert("outer".to_owned(), deep);
    let deep = Value::Object(outer);
    let start = std::time::Instant::now();
    assert_eq!(check_register_metadata(&wide, NS, SELF), Ok(()));
    assert_eq!(
        check_register_metadata(&deep, NS, SELF),
        Err(RegisterMetadataRefusal::ReservedKey)
    );
    assert!(start.elapsed() < BOUND, "took {:?}", start.elapsed());
    // A 100K-deep `Value` drops recursively; leak it so the test thread's
    // stack is not the thing under test.
    std::mem::forget(deep);
}
