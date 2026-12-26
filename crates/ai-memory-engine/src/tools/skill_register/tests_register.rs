// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `memory_skill_register` (schema parity, error redaction,
//! digest/compression, inline registration, validation, and version chains).

use super::core::compress;
use super::import_jail::infer_kind;
use super::*;
use crate::skill_integrity::compute_skill_digest;

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_skill_register`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn skill_register_parity_986() {
        let derived = derived_props_for::<SkillRegisterRequest>();
        assert_property_set_parity("memory_skill_register", &derived);
        assert_descriptions_match("memory_skill_register", &derived);
    }

    #[test]
    fn skill_register_tool_metadata_986() {
        assert_eq!(SkillRegisterTool::name(), "memory_skill_register");
        assert_eq!(SkillRegisterTool::family(), "other");
    }
}

/// Every `RegisterMetadataRefusal` class (the table the HTTP route maps).
const REGISTER_REFUSALS_8832: [crate::RegisterMetadataRefusal; 7] = {
    use crate::RegisterMetadataRefusal as R;
    [
        R::ReservedKey,
        R::MalformedBinding,
        R::ScopeInvalid,
        R::ForeignBinding,
        R::ScopeNotMember,
        R::UnresolvedPrincipal,
        R::ShadowsExisting,
    ]
};
/// Foreign roots a register can raise: a storage path, SQL text and an
/// io error naming a host path. None may reach the caller.
const FOREIGN_TEXTS_8832: [&str; 3] = [
    "unable to open database file: /srv/secret/ai-memory.db",
    "near \"SELEC\": syntax error in SELECT id FROM skills WHERE owner = 'x'",
    "No such file or directory (os error 2): /home/operator/.skills/x",
];

/// #8832 (C-2) — a foreign register failure reaches the MCP / CLI caller
/// as the closed storage class text; its detail stays on the log only,
/// also when wrapped in context.
#[test]
fn register_error_text_closes_foreign_roots_8832() {
    for foreign in FOREIGN_TEXTS_8832 {
        for e in [
            anyhow::anyhow!(foreign.to_owned()),
            anyhow::anyhow!(foreign.to_owned()).context("skill register"),
            anyhow::Error::new(std::io::Error::other(foreign.to_owned())),
        ] {
            let text = register_error_text(e);
            assert_eq!(text, crate::error_text::DB_ERROR_TEXT, "input={foreign}");
            assert!(!text.contains(foreign), "foreign text leaked: {text}");
        }
    }
}

/// #8832 (C-2) — every typed refusal root keeps its fixed text byte for
/// byte (bare and under context), and so does an own-text `refusal`.
#[test]
fn register_error_text_keeps_typed_refusal_text_8832() {
    for r in REGISTER_REFUSALS_8832 {
        assert_eq!(
            register_error_text(anyhow::Error::new(r)),
            r.message(),
            "{r:?}"
        );
        assert_eq!(
            register_error_text(anyhow::Error::new(r).context("bind")),
            r.message(),
            "{r:?} under context"
        );
    }
    let own = "skill manifest is missing the namespace field";
    assert_eq!(register_error_text(crate::errors::refusal(own)), own);
}

fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.db");
    let conn = crate::db::open(&path).expect("db::open");
    (conn, dir)
}

fn make_keypair() -> AgentKeypair {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    let mut rng = rand_core::OsRng;
    let sk = SigningKey::generate(&mut rng);
    let vk: VerifyingKey = (&sk).into();
    AgentKeypair {
        agent_id: "test:signer".to_string(),
        public: vk,
        private: Some(sk),
    }
}

fn minimal_skill_md(name: &str) -> String {
    format!("---\nnamespace: testns\nname: {name}\ndescription: A demo skill.\n---\n\nBody.\n")
}

// ---- digest helpers ---------------------------------------------------

#[test]
fn compute_skill_digest_is_deterministic() {
    let fm = b"{\"a\":1}";
    let body = b"hello";
    let d1 = compute_skill_digest(fm, body, vec![]);
    let d2 = compute_skill_digest(fm, body, vec![]);
    assert_eq!(d1, d2);
    assert_eq!(d1.len(), 32);
}

#[test]
fn compute_skill_digest_resource_order_independent() {
    // Sorted internally; same digest regardless of input order.
    let fm = b"fm";
    let body = b"body";
    let r_a = vec![1u8; 32];
    let r_b = vec![2u8; 32];
    let d_ab = compute_skill_digest(fm, body, vec![r_a.clone(), r_b.clone()]);
    let d_ba = compute_skill_digest(fm, body, vec![r_b, r_a]);
    assert_eq!(d_ab, d_ba);
}

#[test]
fn resource_digest_known_value() {
    // SHA-256 of empty = e3b0...; sanity-check we wired sha2 right.
    let d = resource_digest(b"");
    assert_eq!(
        hex::encode(&d),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn compress_round_trip() {
    let input = b"hello world".repeat(100);
    let compressed = compress(&input).unwrap();
    let decompressed = zstd::decode_all(compressed.as_slice()).unwrap();
    assert_eq!(decompressed, input);
}

// ---- handler input validation ----------------------------------------

#[test]
fn rejects_missing_input() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let err = handle_skill_register(
        &conn,
        &json!({}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap_err();
    assert!(err.contains("folder_path") || err.contains("inline_skill"));
}

#[test]
fn rejects_nonexistent_folder_path() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, dir) = open_db();
    let bad = dir.path().join("no-such-folder");
    let err = handle_skill_register(
        &conn,
        &json!({"folder_path": bad.to_str().unwrap()}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap_err();
    assert!(err.contains("is not a directory"));
}

#[test]
fn rejects_folder_without_skill_md() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, dir) = open_db();
    let target = dir.path().join("empty");
    std::fs::create_dir_all(&target).unwrap();
    let err = handle_skill_register(
        &conn,
        &json!({"folder_path": target.to_str().unwrap()}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap_err();
    assert!(err.contains("cannot read SKILL.md"));
}

// ---- happy path: inline ----------------------------------------------

#[test]
fn registers_inline_skill_minimal() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let inline = minimal_skill_md("inline-skill");
    let v = handle_skill_register(
        &conn,
        &json!({"inline_skill": inline}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v["registered"], json!(true));
    assert_eq!(v["namespace"], json!("testns"));
    assert_eq!(v["name"], json!("inline-skill"));
    assert_eq!(v["signed"], json!(false));
    let hex_dig = v["digest"].as_str().unwrap();
    assert_eq!(hex_dig.len(), 64);
    // No superseded_id on first register.
    assert!(v.get("superseded_id").is_none());
}

#[test]
fn supersede_returns_previous_id() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let v1 = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("chain-me")}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    let id1 = v1["id"].as_str().unwrap().to_string();

    // Re-register with the same name + namespace → supersede.
    let v2 = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("chain-me")}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v2["superseded_id"], json!(id1));
}

#[test]
fn registers_with_active_keypair_signs() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let kp = make_keypair();
    let v = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("signed-skill")}),
        Some(&kp),
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v["signed"], json!(true));
    // Verify the signature column was populated.
    let sig: Option<Vec<u8>> = conn
        .query_row(
            "SELECT signature FROM skills WHERE id = ?1",
            [v["id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(sig.is_some());
    let sig = sig.unwrap();
    assert_eq!(sig.len(), 64); // Ed25519 signature size.

    // signing_agent column populated.
    let sa: Option<String> = conn
        .query_row(
            "SELECT signing_agent FROM skills WHERE id = ?1",
            [v["id"].as_str().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(sa.as_deref(), Some("test:signer"));
}

/// #1923 — with an operator-configured import root, a folder that
/// resolves OUTSIDE it (sibling / `..` traversal escape / nonexistent)
/// is refused while one inside it is accepted. Exercised at the pure
/// `resolve_import_root` layer for determinism (no process-env churn).
#[test]
fn import_root_confines_folder_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("jail");
    std::fs::create_dir_all(&root).unwrap();
    let inside = root.join("ok");
    std::fs::create_dir_all(&inside).unwrap();
    let outside = dir.path().join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();

    let root_s = root.to_str().unwrap();
    // Inside the jail → accepted.
    assert!(resolve_import_root(inside.to_str().unwrap(), Some(root_s)).is_ok());
    // A sibling directory outside the jail → refused.
    let err = resolve_import_root(outside.to_str().unwrap(), Some(root_s)).unwrap_err();
    // #3762 — the closed vocabulary names the jail label, never the
    // resolved jail path.
    assert!(err.contains("outside the skills-import root"), "got: {err}");
    // `..` traversal that lands outside the jail → refused.
    let escape = format!("{root_s}/ok/../../elsewhere");
    let err2 = resolve_import_root(&escape, Some(root_s)).unwrap_err();
    assert!(
        err2.contains("outside the skills-import root") || err2.contains("is not a directory"),
        "got: {err2}"
    );
    // Nonexistent folder → fail closed.
    let err3 = resolve_import_root("/no/such/folder/xyzzy-1923", Some(root_s)).unwrap_err();
    assert!(err3.contains("is not a directory"), "got: {err3}");
}

// ---- skill md parse failure ------------------------------------------

#[test]
fn rejects_malformed_inline_skill() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let bad = "no frontmatter here, just body text";
    let err = handle_skill_register(
        &conn,
        &json!({"inline_skill": bad}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap_err();
    // The parser surfaces a non-empty error string.
    assert!(!err.is_empty());
}

// ---- infer_kind --------------------------------------------------------

#[test]
fn infer_kind_classifies_scripts() {
    assert_eq!(infer_kind("scripts/run.sh"), "script");
    assert_eq!(infer_kind("a/b.sh"), "script");
    assert_eq!(infer_kind("a/b.py"), "script");
}

#[test]
fn infer_kind_classifies_references() {
    assert_eq!(infer_kind("reference/x.md"), "reference");
    assert_eq!(infer_kind("references/y.md"), "reference");
}

#[test]
fn infer_kind_defaults_to_asset() {
    assert_eq!(infer_kind("asset.png"), "asset");
    assert_eq!(infer_kind("img/logo.svg"), "asset");
}

#[test]
fn collect_resources_rejects_nonexistent() {
    let mut out: Vec<(String, String, Vec<u8>)> = Vec::new();
    let nonexistent = std::path::PathBuf::from("/does/not/exist/at/all");
    let err = collect_resources(
        &nonexistent,
        &nonexistent,
        &mut out,
        &mut ImportBudget::new(),
    )
    .unwrap_err();
    // #3713 — the io error is OPERATOR-ONLY; the caller sees the class.
    assert_eq!(err, crate::error_text::FILESYSTEM_ERROR_TEXT);
    assert!(!err.contains("/does/not/exist"), "{err}");
}

// ---- hex module --------------------------------------------------------

#[test]
fn hex_encode_empty_and_bytes() {
    assert_eq!(hex::encode(&[]), "");
    assert_eq!(hex::encode(&[0x00, 0xff, 0xab]), "00ffab");
}

// -----------------------------------------------------------------
// v0.9.0 §11.5 B7-SKILL (#1865) — parameters_schema fail-closed
// validation at register.
// -----------------------------------------------------------------

#[test]
fn validate_parameters_schema_accepts_well_formed() {
    let schema = json!({
        "type": "object",
        "properties": {
            "path": {"type": "string"},
        },
        "required": ["path"],
    });
    validate_parameters_schema(&schema).expect("well-formed schema must validate");
}

#[test]
fn validate_parameters_schema_accepts_empty_object() {
    validate_parameters_schema(&json!({})).expect("empty object is valid");
}

#[test]
fn validate_parameters_schema_rejects_non_object_top_level() {
    let err = validate_parameters_schema(&json!("not-an-object"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("must be a JSON object"), "{err}");
    let err = validate_parameters_schema(&json!(["a", "b"]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("must be a JSON object"), "{err}");
}

#[test]
fn validate_parameters_schema_rejects_non_object_type() {
    let err = validate_parameters_schema(&json!({"type": "array"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("type must be"), "{err}");
}

#[test]
fn validate_parameters_schema_rejects_non_object_properties() {
    let err = validate_parameters_schema(&json!({"properties": "nope"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("properties must be a JSON object"), "{err}");
}

#[test]
fn validate_parameters_schema_rejects_non_object_property_entry() {
    let err = validate_parameters_schema(&json!({"properties": {"path": "not-a-schema"}}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("properties.path"), "{err}");
}

#[test]
fn validate_parameters_schema_rejects_non_array_required() {
    let err = validate_parameters_schema(&json!({"required": "path"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("required must be a JSON array"), "{err}");
}

#[test]
fn validate_parameters_schema_rejects_required_referencing_unknown_property() {
    let schema = json!({
        "properties": {"path": {"type": "string"}},
        "required": ["path", "ghost"],
    });
    let err = validate_parameters_schema(&schema).unwrap_err().to_string();
    assert!(err.contains("unknown property 'ghost'"), "{err}");
}

#[test]
fn handle_skill_register_rejects_malformed_parameters_schema() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let inline = minimal_skill_md("bad-schema-skill");
    let err = handle_skill_register(
        &conn,
        &json!({
            "inline_skill": inline,
            "parameters_schema": "not-an-object",
        }),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap_err();
    assert!(
        err.contains("fail-closed") && err.contains("must be a JSON object"),
        "must fail closed at register: {err}"
    );
    // No row must have been minted — fail-closed means BEFORE the
    // storage write, not a rollback of a partial one.
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0, "malformed parameters_schema must not mint a row");
}

#[test]
fn handle_skill_register_accepts_and_stores_parameters_schema() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let inline = minimal_skill_md("good-schema-skill");
    let schema = json!({
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    });
    let v = handle_skill_register(
        &conn,
        &json!({"inline_skill": inline, "parameters_schema": schema.clone()}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    let id = v["id"].as_str().unwrap();
    let metadata_json: String = conn
        .query_row("SELECT metadata FROM skills WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .unwrap();
    let metadata: Value = serde_json::from_str(&metadata_json).unwrap();
    assert_eq!(metadata["parameters_schema"], schema);
}

// -----------------------------------------------------------------
// v0.9.0 §11.5 B7-SKILL (#1865) — version-chain surfacing.
// -----------------------------------------------------------------

#[test]
fn compute_skill_version_is_one_for_fresh_row() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let v = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("fresh-version")}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v["version"], json!(1));
}

#[test]
fn compute_skill_version_increments_on_supersede_chain() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let v1 = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("chain-version")}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v1["version"], json!(1));
    let v2 = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("chain-version")}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v2["version"], json!(2));
    let v3 = handle_skill_register(
        &conn,
        &json!({"inline_skill": minimal_skill_md("chain-version")}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap();
    assert_eq!(v3["version"], json!(3));

    // An OLD (already-superseded) row's own version is its position
    // in the chain at the time it was current, not the chain's
    // current length.
    let id1 = v1["id"].as_str().unwrap();
    assert_eq!(compute_skill_version(&conn, id1).unwrap(), 1);
    let id2 = v2["id"].as_str().unwrap();
    assert_eq!(compute_skill_version(&conn, id2).unwrap(), 2);
}

#[test]
fn handle_skill_register_rejects_missing_inputs_and_missing_skill_md() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, dir) = open_db();
    let principal = crate::identity::object_owner::MutationPrincipal::from_process_env();

    let err_none = handle_skill_register(&conn, &json!({}), None, &principal).unwrap_err();
    assert!(err_none.contains("requires either 'folder_path' or 'inline_skill'"));

    let empty_folder = dir.path().join("empty-skill-folder");
    std::fs::create_dir_all(&empty_folder).unwrap();
    let err_md = handle_skill_register(
        &conn,
        &json!({"folder_path": empty_folder.to_str().unwrap()}),
        None,
        &principal,
    )
    .unwrap_err();
    assert!(err_md.contains("cannot read SKILL.md"), "got: {err_md}");
}

#[test]
fn handle_skill_register_rejects_malformed_frontmatter_parameters_schema() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, _dir) = open_db();
    let inline = "---\nnamespace: testns\nname: bad-fm-schema\ndescription: Demo.\nparameters_schema: \"not-an-object\"\n---\n\nBody.\n";
    let err = handle_skill_register(
        &conn,
        &json!({"inline_skill": inline}),
        None,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .unwrap_err();
    assert!(
        err.contains("frontmatter parameters_schema rejected at register"),
        "got: {err}"
    );
}

#[test]
fn resolve_import_root_rejects_file_missing_root_and_escape() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("not-a-dir.txt");
    std::fs::write(&file, b"x").unwrap();
    let err_file = resolve_import_root(file.to_str().unwrap(), None).unwrap_err();
    assert!(err_file.contains("is not a directory"), "got: {err_file}");

    let jail = dir.path().join("jail");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&jail).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let missing_root = dir.path().join("no-such-jail");
    let err_missing_root =
        resolve_import_root(jail.to_str().unwrap(), Some(missing_root.to_str().unwrap()))
            .unwrap_err();
    assert!(
        err_missing_root.contains(SKILLS_IMPORT_ROOT_ENV),
        "got: {err_missing_root}"
    );

    let err_escape =
        resolve_import_root(outside.to_str().unwrap(), Some(jail.to_str().unwrap())).unwrap_err();
    assert!(
        err_escape.contains("path-escape refused"),
        "got: {err_escape}"
    );
}

#[test]
fn handle_skill_register_screens_frontmatter_and_resources_std2_p1_6() {
    struct ScreenGuard(Option<crate::secret_screen::SecretScreenMode>);
    impl Drop for ScreenGuard {
        fn drop(&mut self) {
            let _ = crate::validate::screen::swap_thread_screen_mode_override(self.0);
        }
    }

    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let (conn, dir) = open_db();
    let principal = crate::identity::object_owner::MutationPrincipal::from_process_env();
    let token = ["ghp_", "9kLmN2pQrStUvWxYz0123456789AbCdEfGh"].concat();

    // Refuse mode: cover license, compatibility, allowed-tools, description,
    // body, metadata, resource path, UTF-8 resource, and binary resource.
    let prev = crate::validate::screen::swap_thread_screen_mode_override(Some(
        crate::secret_screen::SecretScreenMode::Refuse,
    ));
    let _guard = ScreenGuard(prev);

    let clean = "---\nnamespace: testns\nname: full-fields\ndescription: Clean.\nlicense: Apache-2.0\ncompatibility: rust-1.98\nallowed-tools:\n  - memory_recall\n---\n\nClean body.\n";
    assert!(
        handle_skill_register(&conn, &json!({"inline_skill": clean}), None, &principal).is_ok()
    );

    let cases = [
        format!("---\nnamespace: testns\nname: s1\ndescription: {token}\n---\n\nBody.\n"),
        format!(
            "---\nnamespace: testns\nname: s2\ndescription: d\nlicense: {token}\n---\n\nBody.\n"
        ),
        format!(
            "---\nnamespace: testns\nname: s3\ndescription: d\ncompatibility: {token}\n---\n\nBody.\n"
        ),
        format!(
            "---\nnamespace: testns\nname: s4\ndescription: d\nallowed-tools:\n  - {token}\n---\n\nBody.\n"
        ),
        format!("---\nnamespace: testns\nname: s5\ndescription: d\n---\n\n{token}\n"),
        format!("---\nnamespace: testns\nname: s6\ndescription: d\nnote: {token}\n---\n\nBody.\n"),
    ];
    for inline in &cases {
        let err = handle_skill_register(&conn, &json!({"inline_skill": inline}), None, &principal)
            .unwrap_err();
        assert!(err.contains("credential material"), "got: {err}");
    }

    // Folder resource screening: UTF-8 secret refused, binary non-UTF-8 secret refused.
    let folder_utf8 = dir.path().join("res-utf8-refuse");
    std::fs::create_dir_all(folder_utf8.join("resources")).unwrap();
    std::fs::write(folder_utf8.join("SKILL.md"), minimal_skill_md("res-utf8")).unwrap();
    std::fs::write(
        folder_utf8.join("resources").join("notes.txt"),
        format!("secret={token}"),
    )
    .unwrap();
    let err_res_utf8 = handle_skill_register(
        &conn,
        &json!({"folder_path": folder_utf8.to_str().unwrap()}),
        None,
        &principal,
    )
    .unwrap_err();
    assert!(
        err_res_utf8.contains("credential material"),
        "got: {err_res_utf8}"
    );

    let folder_bin = dir.path().join("res-bin-refuse");
    std::fs::create_dir_all(folder_bin.join("resources")).unwrap();
    std::fs::write(folder_bin.join("SKILL.md"), minimal_skill_md("res-bin")).unwrap();
    let mut bin_bytes = vec![0xff, 0xfe, 0x00];
    bin_bytes.extend_from_slice(token.as_bytes());
    std::fs::write(folder_bin.join("resources").join("blob.bin"), &bin_bytes).unwrap();
    let err_res_bin = handle_skill_register(
        &conn,
        &json!({"folder_path": folder_bin.to_str().unwrap()}),
        None,
        &principal,
    )
    .unwrap_err();
    assert!(
        err_res_bin.contains("credential material"),
        "got: {err_res_bin}"
    );

    // Redact mode: UTF-8 resource gets redacted in-place and registers cleanly.
    let _ = crate::validate::screen::swap_thread_screen_mode_override(Some(
        crate::secret_screen::SecretScreenMode::Redact,
    ));
    let out = handle_skill_register(
        &conn,
        &json!({"folder_path": folder_utf8.to_str().unwrap()}),
        None,
        &principal,
    )
    .expect("redact mode must redact UTF-8 resource and register");
    assert_eq!(out["registered"], json!(true));
}
