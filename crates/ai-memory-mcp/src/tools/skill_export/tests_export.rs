// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `memory_skill_export`.

use super::*;
use rusqlite::params;

/// #3357 — test shim that SHADOWS the wire entry point
/// [`super::handle_skill_export`] for this pre-existing behavioural
/// suite (an explicit item wins over the `use super::*` glob).
///
/// Every test below exports into its own `TempDir`, which lives outside
/// the process working directory — the default export root — so under the
/// #3357 jail the wire entry would (correctly) refuse them all. Rather
/// than mutate process-global `AI_MEMORY_SKILLS_EXPORT_ROOT` from a
/// parallel test binary, the shim SELF-JAILS: it pins the requested
/// folder's own parent as the configured root, which is the identical
/// "unset -> the folder is its own root" shape #1923 chose on the
/// register side. The export body under test is therefore unchanged, and
/// the jail's OWN denied/allowed pins live in [`jail_3357_tests`].
fn handle_skill_export(
    conn: &rusqlite::Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
) -> Result<Value, String> {
    let root = params[param_names::TARGET_FOLDER]
        .as_str()
        .and_then(|t| Path::new(t).parent().map(Path::to_path_buf))
        // Unreachable in practice: a missing / blank `target_folder` is
        // refused by the handler before the root is ever consulted.
        .unwrap_or_else(|| PathBuf::from("."));
    super::handle_skill_export_in_root(conn, params, active_keypair, &root, None)
}

fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.db");
    let conn = crate::db::open(&path).expect("db::open");
    (conn, dir)
}

fn insert_skill_full(
    conn: &rusqlite::Connection,
    id: &str,
    ns: &str,
    name: &str,
    description: &str,
    body: &str,
) {
    let body_blob = zstd::encode_all(body.as_bytes(), 3).unwrap();
    let digest = vec![0xab_u8; 32];
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, ?2, ?3, ?4, '{}', ?5, ?6, 0)",
        params![id, ns, name, description, body_blob, digest],
    )
    .unwrap();
    // #8834 — the export read path verifies the digest; seal the fixture.
    crate::reseal_skill_digest_for_tests(conn, id).expect("reseal");
}

/// #8834 — reseal a hand-inserted fixture (after its resources go in).
fn reseal(conn: &rusqlite::Connection, id: &str) {
    crate::reseal_skill_digest_for_tests(conn, id).expect("reseal");
}

// ---- input validation ------------------------------------------------

#[test]
fn rejects_missing_skill_id() {
    let (conn, _dir) = open_db();
    let err = handle_skill_export(&conn, &json!({"target_folder": "/tmp/x"}), None).unwrap_err();
    assert!(err.contains("requires 'skill_id'"));
}

#[test]
fn rejects_empty_skill_id() {
    let (conn, _dir) = open_db();
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": "", "target_folder": "/tmp/x"}),
        None,
    )
    .unwrap_err();
    assert!(err.contains("requires 'skill_id'"));
}

#[test]
fn rejects_missing_target_folder() {
    let (conn, _dir) = open_db();
    let err = handle_skill_export(&conn, &json!({"skill_id": "sk"}), None).unwrap_err();
    assert!(err.contains("requires 'target_folder'"));
}

#[test]
fn rejects_empty_target_folder() {
    let (conn, _dir) = open_db();
    let err = handle_skill_export(&conn, &json!({"skill_id": "sk", "target_folder": ""}), None)
        .unwrap_err();
    assert!(err.contains("requires 'target_folder'"));
}

#[test]
fn returns_not_found_for_missing_skill() {
    let (conn, dir) = open_db();
    let target = dir.path().join("out");
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": "no-such", "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    assert!(err.contains("skill not found"));
}

// ---- happy path ------------------------------------------------------

#[test]
fn exports_skill_md_with_minimal_frontmatter() {
    let (conn, dir) = open_db();
    let id = "1aaaaaaa-0000-0000-0000-000000000001";
    insert_skill_full(
        &conn,
        id,
        "ns-a",
        "my-skill",
        "A short description.",
        "Body content here.\n",
    );

    let target = dir.path().join("export-min");
    let v = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    assert_eq!(v["exported"], json!(true));
    assert_eq!(v["skill_id"], json!(id));
    assert_eq!(v["resources_exported"], json!(0));
    assert_eq!(v["files"], json!([]));

    let skill_md = std::fs::read_to_string(target.join("SKILL.md")).unwrap();
    assert!(skill_md.starts_with("---\n"));
    assert!(skill_md.contains("namespace: ns-a"));
    assert!(skill_md.contains("name: my-skill"));
    assert!(skill_md.contains("description: A short description."));
    assert!(skill_md.contains("Body content here."));
}

#[test]
fn exports_skill_with_optional_fields() {
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let allowed_tools = serde_json::to_string(&vec!["tool_a", "tool_b"]).unwrap();
    let metadata = serde_json::json!({"author": "alice"}).to_string();
    let id = "2bbbbbbb-0000-0000-0000-000000000002";
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, license, compatibility, \
                              allowed_tools, metadata, body_blob, digest, \
                              created_at) \
         VALUES (?1, 'ns', 'name', 'desc', 'MIT', 'v1', ?2, ?3, ?4, ?5, 0)",
        params![id, allowed_tools, metadata, body_blob, digest],
    )
    .unwrap();

    reseal(&conn, id);
    let target = dir.path().join("export-opt");
    let v = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    assert_eq!(v["exported"], json!(true));
    let md = std::fs::read_to_string(target.join("SKILL.md")).unwrap();
    assert!(md.contains("license: MIT"));
    assert!(md.contains("compatibility: v1"));
    assert!(md.contains("allowed_tools:"));
    assert!(md.contains("- tool_a"));
    assert!(md.contains("- tool_b"));
    assert!(md.contains("author: alice"));
}

#[test]
fn exports_resources_to_subdir() {
    let (conn, dir) = open_db();
    let id = "3cccc-0000-0000-0000-000000000003";
    insert_skill_full(&conn, id, "ns", "name", "d", "body");
    let blob1 = zstd::encode_all(b"echo hi\n".as_slice(), 3).unwrap();
    let blob2 = zstd::encode_all(b"# Notes\n".as_slice(), 3).unwrap();
    let dig = vec![0u8; 32];
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, 'scripts/run.sh', 'script', ?2, ?3)",
        params![id, blob1, dig],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, 'reference/notes.md', 'reference', ?2, ?3)",
        params![id, blob2, dig],
    )
    .unwrap();
    // A reference-only resource (no inline content) — must be silently skipped on export.
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, 'placeholder.md', 'reference', NULL, NULL)",
        params![id],
    )
    .unwrap();

    reseal(&conn, id);
    let target = dir.path().join("export-res");
    let v = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    assert_eq!(v["resources_exported"], json!(2));
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);

    let script_body = std::fs::read(target.join("resources/scripts/run.sh")).unwrap();
    assert_eq!(script_body, b"echo hi\n");
    let ref_body = std::fs::read(target.join("resources/reference/notes.md")).unwrap();
    assert_eq!(ref_body, b"# Notes\n");
}

#[test]
fn exports_with_active_keypair_uses_agent_id() {
    // Build an AgentKeypair (public-only) and run export. We're not
    // checking the signed_events row directly; this path simply
    // exercises the `active_keypair.map(|kp| kp.agent_id.clone())`
    // branch versus the fallback.
    let (conn, dir) = open_db();
    let id = "4dddd-0000-0000-0000-000000000004";
    insert_skill_full(&conn, id, "ns", "name", "d", "body");

    use ed25519_dalek::{SigningKey, VerifyingKey};
    let mut rng = rand_core::OsRng;
    let sk = SigningKey::generate(&mut rng);
    let vk: VerifyingKey = (&sk).into();
    let kp = crate::identity::keypair::AgentKeypair {
        agent_id: "test:agent-1".to_string(),
        public: vk,
        private: Some(sk),
    };

    let target = dir.path().join("export-kp");
    let v = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        Some(&kp),
    )
    .unwrap();
    assert_eq!(v["exported"], json!(true));
}

#[test]
fn export_refuses_a_signer_named_without_a_signature_8834() {
    // #8834: a row that names a signer but carries no signature is a
    // stripped signature or a self-asserted signer; export refuses it
    // and writes nothing, so the signer never reaches the audit row.
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let id = "5eeee-0000-0000-0000-000000000005";
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', '{}', ?2, ?3, 0)",
        params![id, body_blob, digest],
    )
    .unwrap();

    // The reseal clears any signer, so name one after it: the digest
    // stays valid and only the signer claim is unbacked.
    reseal(&conn, id);
    conn.execute(
        "UPDATE skills SET signing_agent = 'agent:from-db' WHERE id = ?1",
        params![id],
    )
    .unwrap();
    let target = dir.path().join("export-dbagent");
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    // #9174 R2 — the integrity family renders its fixed skill-level text.
    assert_eq!(err, crate::errors::msg::skill_signature_missing(id));
    assert!(!target.exists(), "nothing is written for a refused skill");
}

// ---- corrupt blob path ----------------------------------------------

#[test]
fn rejects_corrupt_body_blob() {
    let (conn, dir) = open_db();
    let id = "6ffff-0000-0000-0000-000000000006";
    let bogus: Vec<u8> = vec![0xff, 0xff, 0xff, 0xff];
    let digest = vec![0u8; 32];
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', '{}', ?2, ?3, 0)",
        params![id, bogus, digest],
    )
    .unwrap();
    let target = dir.path().join("export-corrupt");
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    // #9174 R2 — decoder text is operator detail: the sanitized text.
    assert_eq!(err, crate::errors::msg::INTERNAL_SERVER_ERROR);
}

#[test]
fn rejects_corrupt_resource_blob() {
    let (conn, dir) = open_db();
    let id = "7gggg-0000-0000-0000-000000000007";
    insert_skill_full(&conn, id, "ns", "name", "d", "body");
    let bogus: Vec<u8> = vec![0xff, 0xff, 0xff, 0xff];
    let dig = vec![0u8; 32];
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, 'bad.bin', 'asset', ?2, ?3)",
        params![id, bogus, dig],
    )
    .unwrap();
    let target = dir.path().join("export-bad-res");
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    assert_eq!(err, crate::errors::msg::INTERNAL_SERVER_ERROR);
    assert!(
        !err.contains("bad.bin"),
        "stored path reached the caller: {err}"
    );
}

// ---- #1453 path-traversal guard -------------------------------------

/// #1453 (SEC, MED) — a `skill_resources` row whose `resource_path`
/// contains `..` must be refused, and NO file may be written outside
/// the export's `resources/` subtree.
#[test]
fn rejects_resource_path_with_parent_dir_traversal() {
    let (conn, dir) = open_db();
    let id = "8hhhh-0000-0000-0000-000000000008";
    insert_skill_full(&conn, id, "ns", "name", "d", "body");
    // A *valid* blob so the only thing that can fail is the guard.
    let blob = zstd::encode_all(b"pwned\n".as_slice(), 3).unwrap();
    let dig = vec![0u8; 32];
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, '../escape.txt', 'asset', ?2, ?3)",
        params![id, blob, dig],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-traversal");
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    // #9174 R2 — the fixed text; the stored path goes to the log only.
    assert_eq!(err, super::EXPORT_RESOURCE_PATH_REFUSED);
    assert!(
        !err.contains("escape.txt"),
        "stored path reached the caller"
    );
    // `target/resources/../escape.txt` lexically resolves to
    // `target/escape.txt` — it must NOT have been written.
    assert!(
        !target.join("escape.txt").exists(),
        "traversal write must not land outside resources/"
    );
}

/// #1453 (SEC, MED) — an absolute `resource_path` (which `Path::join`
/// would treat as a base-replacement) must be refused and nothing
/// written at the absolute location.
#[test]
fn rejects_absolute_resource_path() {
    let (conn, dir) = open_db();
    let id = "9iiii-0000-0000-0000-000000000009";
    insert_skill_full(&conn, id, "ns", "name", "d", "body");
    let blob = zstd::encode_all(b"pwned\n".as_slice(), 3).unwrap();
    let dig = vec![0u8; 32];
    // Absolute path inside the test's own tempdir so even a
    // hypothetical write would respect the no-/tmp project rule.
    let abs = dir.path().join("absolute-pwned.txt");
    let abs_str = abs.to_str().unwrap();
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, ?2, 'asset', ?3, ?4)",
        params![id, abs_str, blob, dig],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-absolute");
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    assert_eq!(err, super::EXPORT_RESOURCE_PATH_REFUSED);
    assert!(!err.contains(abs_str), "stored path reached the caller");
    assert!(
        !abs.exists(),
        "absolute-path write must not have landed: {abs:?}"
    );
}

/// #1453 (SEC, MED) — the guard must NOT regress the happy path:
/// a normal nested `resource_path` still exports cleanly.
#[test]
fn allows_normal_nested_resource_path() {
    let (conn, dir) = open_db();
    let id = "aaaaa-0000-0000-0000-00000000000a";
    insert_skill_full(&conn, id, "ns", "name", "d", "body");
    let blob = zstd::encode_all(b"ok\n".as_slice(), 3).unwrap();
    let dig = vec![0u8; 32];
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, 'scripts/run.sh', 'script', ?2, ?3)",
        params![id, blob, dig],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-ok");
    let v = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    assert_eq!(v["resources_exported"], json!(1));
    assert_eq!(
        std::fs::read(target.join("resources/scripts/run.sh")).unwrap(),
        b"ok\n"
    );
}

// ---- #4065 frontmatter serializer ------------------------------------

/// Serialize `f` and parse it back with the registration parser.
fn reparse_4065(f: &FrontmatterFields<'_>) -> crate::models::skill::SkillManifest {
    let fm = build_frontmatter_yaml(f).expect("serialize frontmatter");
    crate::parsing::skill_md::parse(&format!("---\n{fm}\n---\n\nBody.\n"))
        .expect("exported frontmatter must re-parse")
}

#[test]
fn frontmatter_scalars_round_trip_byte_exact_4065() {
    for desc in [
        "simple",
        "Use C:\\new",
        r"back\slash \t \u0041 \x41 \\ done",
        "a:b # c",
        "quote \" and ' mixed",
        "multi\nline\n---\nnot a fence",
        " leading and trailing ",
        "- dash start",
        "true",
        "123",
        "null",
    ] {
        let m = reparse_4065(&FrontmatterFields {
            namespace: "ns-4065",
            name: "round-trip",
            description: Some(desc),
            license: Some(desc),
            compatibility: Some(desc),
            allowed_tools: Some(&[desc.to_string(), "memory_recall".to_string()]),
            metadata: None,
        });
        assert_eq!(m.description, desc, "description {desc:?}");
        assert_eq!(m.license.as_deref(), Some(desc), "license {desc:?}");
        assert_eq!(m.compatibility.as_deref(), Some(desc), "compat {desc:?}");
        assert_eq!(m.allowed_tools[0], desc, "allowed_tools {desc:?}");
        assert_eq!(m.body, "Body.\n", "body intact for {desc:?}");
    }
}

#[test]
fn frontmatter_structured_metadata_survives_4065() {
    let meta = json!({
        "composes_with_reflections": [{"namespace": "refl-ns", "min_depth": 1}],
        "parameters_schema": {"type": "object", "properties": {"q": {"type": "string"}}},
        "owner": "C:\\team",
        "count": 3,
        "flag": false,
        "nothing": null,
        // A core key in metadata never shadows the typed field.
        "description": "shadow attempt",
    });
    let m = reparse_4065(&FrontmatterFields {
        namespace: "ns-4065",
        name: "structured",
        description: Some("real description"),
        license: None,
        compatibility: None,
        allowed_tools: None,
        metadata: meta.as_object(),
    });
    assert_eq!(m.description, "real description");
    assert_eq!(m.composes_with_reflections.len(), 1);
    assert_eq!(m.composes_with_reflections[0].namespace, "refl-ns");
    assert_eq!(m.composes_with_reflections[0].min_depth, 1);
    for key in [
        "composes_with_reflections",
        "parameters_schema",
        "owner",
        "count",
        "flag",
        "nothing",
    ] {
        assert_eq!(m.metadata.get(key), meta.get(key), "metadata key {key}");
    }
    assert!(m.metadata.get("description").is_none());
}

#[test]
fn export_refuses_malformed_metadata_8834() {
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let id = "8hhhh-0000-0000-0000-000000000008";
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', 'not-json', ?2, ?3, 0)",
        params![id, body_blob, digest],
    )
    .unwrap();
    let target = dir.path().join("export-bad-meta");
    // #8834 — metadata (the scope binding) is digest-bound: a column that
    // does not parse is a tampered row, refused before any write.
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    assert_eq!(err, crate::errors::msg::skill_digest_mismatch(id));
    assert!(!target.exists(), "nothing written for a refused skill");
}

#[test]
fn export_refuses_malformed_allowed_tools_json_8834() {
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let id = "9iiii-0000-0000-0000-000000000009";
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, allowed_tools, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', 'not-json-array', '{}', ?2, ?3, 0)",
        params![id, body_blob, digest],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-bad-tools");
    // #8834 — allowed_tools is digest-bound: a column that does not parse
    // is a tampered row, refused before any write.
    let err = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap_err();
    assert_eq!(err, crate::errors::msg::skill_digest_mismatch(id));
    assert!(!target.exists(), "nothing written for a refused skill");
}

#[test]
fn export_with_empty_allowed_tools_array_omits_section() {
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let id = "aiiii-0000-0000-0000-00000000000a";
    let empty_tools = serde_json::to_string(&Vec::<String>::new()).unwrap();
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, allowed_tools, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', ?2, '{}', ?3, ?4, 0)",
        params![id, empty_tools, body_blob, digest],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-empty-tools");
    let _ = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    let md = std::fs::read_to_string(target.join("SKILL.md")).unwrap();
    assert!(!md.contains("allowed_tools:"));
}

#[test]
fn export_with_metadata_non_string_values_preserved_4065() {
    // #4065 — non-string metadata values are exported with their JSON
    // structure (pre-#4065 they were silently dropped) and re-parse to
    // the same metadata.
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let id = "bjjjj-0000-0000-0000-00000000000b";
    let meta =
        serde_json::json!({"author": "alice", "version_int": 7, "tags": ["a", "b"]}).to_string();
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', ?2, ?3, ?4, 0)",
        params![id, meta, body_blob, digest],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-meta-array");
    let _ = handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    let md = std::fs::read_to_string(target.join("SKILL.md")).unwrap();
    assert!(md.contains("author: alice"));
    let reparsed = crate::parsing::skill_md::parse(&md).expect("exported SKILL.md re-parses");
    assert_eq!(reparsed.metadata["author"], json!("alice"));
    assert_eq!(
        reparsed.metadata["version_int"],
        json!(7),
        "integer preserved"
    );
    assert_eq!(
        reparsed.metadata["tags"],
        json!(["a", "b"]),
        "array preserved"
    );
}

#[test]
fn export_keeps_the_scope_binding_and_strips_other_reserved_keys_8832() {
    // #8832 — the scope binding is part of the digest and register
    // accepts it back for the principal it names, so export writes it
    // (the promote → export → re-register digest stays identical). Every
    // other reserved key is substrate state register refuses: stripped.
    let (conn, dir) = open_db();
    let body_blob = zstd::encode_all(b"body".as_slice(), 3).unwrap();
    let digest = vec![0u8; 32];
    let id = "ckkkk-0000-0000-0000-00000000000c";
    let binding = json!({"scope": "private", "agent_id": "ai:owner"});
    let meta = serde_json::json!({
        "author": "alice",
        "_visibility": binding,
        "_signed_state": "x",
    })
    .to_string();
    conn.execute(
        "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
         VALUES (?1, 'ns', 'name', 'd', ?2, ?3, ?4, 0)",
        params![id, meta, body_blob, digest],
    )
    .unwrap();
    reseal(&conn, id);
    let target = dir.path().join("export-reserved");
    handle_skill_export(
        &conn,
        &json!({"skill_id": id, "target_folder": target.to_str().unwrap()}),
        None,
    )
    .unwrap();
    let md = std::fs::read_to_string(target.join("SKILL.md")).unwrap();
    let reparsed = crate::parsing::skill_md::parse(&md).expect("exported SKILL.md re-parses");
    assert_eq!(
        reparsed.metadata,
        json!({"author": "alice", "_visibility": binding}),
        "{md}"
    );
}

#[test]
fn handle_skill_export_refuses_missing_skill_id_via_wire_entry() {
    let (conn, dir) = open_db();
    let db_path = dir.path().join("test.db");
    let err =
        super::handle_skill_export(&conn, &db_path, &json!({"target_folder": "ok"}), None, None)
            .expect_err("wire entry must refuse missing skill_id");
    assert!(err.contains("skill_id"));
}

#[test]
fn export_in_root_reports_create_dir_and_skill_md_write_failures() {
    let (conn, dir) = open_db();
    let id = "ellll-0000-0000-0000-00000000000e";
    insert_skill_full(&conn, id, "ns", "name", "desc", "body");

    // Blocker file prevents `create_dir_all(&target)`.
    let root = dir.path().join("root-a");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("blocker"), b"file").unwrap();
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "blocker/leaf"}),
        None,
        &root,
        None,
    )
    .expect_err("file blocking target directory creation must fail");
    assert!(err.contains("cannot create target_folder"));

    // Pre-existing directory at `SKILL.md` forces `std::fs::write` to fail.
    let target_dir = root.join("md-is-dir");
    std::fs::create_dir_all(target_dir.join("SKILL.md")).unwrap();
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "md-is-dir"}),
        None,
        &root,
        None,
    )
    .expect_err("directory at SKILL.md path must fail write");
    assert!(err.contains("cannot write SKILL.md"));
}

#[test]
fn export_in_root_reports_resource_dir_and_file_write_failures() {
    let (conn, dir) = open_db();
    let id = "fmmmm-0000-0000-0000-00000000000f";
    insert_skill_full(&conn, id, "ns", "name", "desc", "body");
    let res_blob = zstd::encode_all(b"hello".as_slice(), 3).unwrap();
    let res_dig = vec![0xcd_u8; 32];
    conn.execute(
        "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
         VALUES (?1, 'sub/notes.txt', 'reference', ?2, ?3)",
        params![id, res_blob, res_dig],
    )
    .unwrap();
    reseal(&conn, id);

    let root = dir.path().join("root-res");
    std::fs::create_dir_all(&root).unwrap();

    // Regular file at `resources` blocks `create_dir_all(resources/sub)`.
    let dir_blocker = root.join("res-dir-blocker");
    std::fs::create_dir_all(&dir_blocker).unwrap();
    std::fs::write(dir_blocker.join("resources"), b"file").unwrap();
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "res-dir-blocker"}),
        None,
        &root,
        None,
    )
    .expect_err("file at resources root must fail create_dir_all");
    assert!(err.contains("cannot create resource directory"));

    // Directory at `resources/sub/notes.txt` forces resource write to fail.
    let file_blocker = root.join("res-file-blocker");
    std::fs::create_dir_all(file_blocker.join("resources/sub/notes.txt")).unwrap();
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": id, "target_folder": "res-file-blocker"}),
        None,
        &root,
        None,
    )
    .expect_err("directory at resource path must fail write");
    assert!(err.contains("cannot write an exported resource"));
}

#[test]
fn export_governance_refusal_and_error_logs_isolated() {
    if crate::test_support::run_env_isolated_child_or_spawn(
        "skill_export::tests::export_governance_refusal_and_error_logs_isolated",
    ) {
        return;
    }
    let subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::sink)
        .with_max_level(tracing::Level::ERROR)
        .finish();
    crate::governance::wire_check::install_for_test(Box::new(|action| match action {
        crate::governance::agent_action::AgentAction::FilesystemWrite { path, .. }
            if path.to_string_lossy().contains("gov-blocked") =>
        {
            Err("blocked by unit test".to_string())
        }
        _ => Ok(()),
    }))
    .expect("fresh child installs wire_check hook");

    tracing::subscriber::with_default(subscriber, || {
        let (conn, dir) = open_db();
        let id = "gnnnn-0000-0000-0000-00000000000g";
        insert_skill_full(&conn, id, "ns", "name", "desc", "body");
        let res_blob = zstd::encode_all(b"res".as_slice(), 3).unwrap();
        let res_dig = vec![0xcd_u8; 32];
        conn.execute(
            "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
             VALUES (?1, 'gov-blocked.txt', 'reference', ?2, ?3)",
            params![id, res_blob, res_dig],
        )
        .unwrap();
        reseal(&conn, id);

        let root = dir.path().join("root-gov");
        std::fs::create_dir_all(&root).unwrap();

        // 1. Governance refuses SKILL.md write.
        let err = handle_skill_export_in_root(
            &conn,
            &json!({"skill_id": id, "target_folder": "gov-blocked-md"}),
            None,
            &root,
            None,
        )
        .expect_err("governance must refuse SKILL.md write");
        assert_eq!(err, EXPORT_GOVERNANCE_REFUSED);

        // 2. Governance refuses resource write.
        let err = handle_skill_export_in_root(
            &conn,
            &json!({"skill_id": id, "target_folder": "allowed-dir"}),
            None,
            &root,
            None,
        )
        .expect_err("governance must refuse resource write");
        assert_eq!(err, EXPORT_GOVERNANCE_REFUSED);

        // 3. Exercise error-log field formatting for unresolvable root, file root,
        //    corrupt blob read refusal, unsafe stored resource path, and fs write errors.
        let missing = dir.path().join("no-such-root");
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": id, "target_folder": "ok"}),
                None,
                &missing,
                None,
            )
            .is_err()
        );
        let root_file = dir.path().join("root-is-file");
        std::fs::write(&root_file, b"x").unwrap();
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": id, "target_folder": "ok"}),
                None,
                &root_file,
                None,
            )
            .is_err()
        );
        let bad_id = "hpppp-0000-0000-0000-00000000000h";
        conn.execute(
            "INSERT INTO skills (id, namespace, name, description, metadata, body_blob, digest, created_at) \
             VALUES (?1, 'ns', 'bad', 'd', '{}', X'010203', X'0000000000000000000000000000000000000000000000000000000000000000', 0)",
            params![bad_id],
        )
        .unwrap();
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": bad_id, "target_folder": "bad"}),
                None,
                &root,
                None,
            )
            .is_err()
        );
        let trav_id = "iqqqq-0000-0000-0000-00000000000i";
        insert_skill_full(&conn, trav_id, "ns", "trav", "d", "body");
        conn.execute(
            "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
             VALUES (?1, '../escape.txt', 'reference', ?2, ?3)",
            params![trav_id, res_blob, res_dig],
        )
        .unwrap();
        reseal(&conn, trav_id);
        assert_eq!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": trav_id, "target_folder": "trav"}),
                None,
                &root,
                None,
            )
            .unwrap_err(),
            EXPORT_RESOURCE_PATH_REFUSED
        );

        let clean_id = "jrrrr-0000-0000-0000-00000000000j";
        insert_skill_full(&conn, clean_id, "ns", "clean", "d", "body");
        conn.execute(
            "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob, digest) \
             VALUES (?1, 'sub/ok.txt', 'reference', ?2, ?3)",
            params![clean_id, res_blob, res_dig],
        )
        .unwrap();
        reseal(&conn, clean_id);

        // create_dir_all(&target) failure.
        let target_file = root.join("file-at-target");
        std::fs::write(&target_file, b"x").unwrap();
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": clean_id, "target_folder": "file-at-target/child"}),
                None,
                &root,
                None,
            )
            .is_err()
        );
        // SKILL.md write failure (directory at SKILL.md).
        std::fs::create_dir_all(root.join("md-dir/SKILL.md")).unwrap();
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": clean_id, "target_folder": "md-dir"}),
                None,
                &root,
                None,
            )
            .is_err()
        );
        // resource create_dir_all failure (file at resources).
        let res_blocker_dir = root.join("res-dir-blocker");
        std::fs::create_dir_all(&res_blocker_dir).unwrap();
        std::fs::write(res_blocker_dir.join("resources"), b"x").unwrap();
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": clean_id, "target_folder": "res-dir-blocker"}),
                None,
                &root,
                None,
            )
            .is_err()
        );
        // resource write failure (directory at resource file path).
        std::fs::create_dir_all(root.join("res-file-blocker/resources/sub/ok.txt")).unwrap();
        assert!(
            handle_skill_export_in_root(
                &conn,
                &json!({"skill_id": clean_id, "target_folder": "res-file-blocker"}),
                None,
                &root,
                None,
            )
            .is_err()
        );
    });
}

#[test]
fn export_fails_closed_when_audit_append_errors() {
    let (conn, dir) = open_db();
    let root = dir.path().join("export-root");
    std::fs::create_dir_all(&root).unwrap();
    let skill_id = "audit-fail-0000-0000-000000000001";
    insert_skill_full(&conn, skill_id, "ns", "audit-fail", "desc", "body");
    conn.execute_batch(
        "CREATE TRIGGER block_signed_events_export BEFORE INSERT ON signed_events \
         BEGIN SELECT RAISE(ABORT, 'forced signed_events failure'); END;",
    )
    .unwrap();
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": skill_id, "target_folder": "out"}),
        None,
        &root,
        None,
    )
    .unwrap_err();
    assert_eq!(err, crate::error_text::DB_ERROR_TEXT);
}

#[test]
fn verify_post_create_target_rejects_missing_and_escaped_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).expect("canonical root");
    let missing = root.join("never-created");
    let err_missing = verify_post_create_target("never-created", &missing, &root).unwrap_err();
    match err_missing {
        SkillExportFailure::Refused(msg) => {
            assert!(msg.contains("cannot resolve target_folder 'never-created' after creation"));
        }
        other => panic!("expected Refused, got {other:?}"),
    }

    let outside_dir = tempfile::tempdir().expect("outside tempdir");
    let outside = std::fs::canonicalize(outside_dir.path()).expect("canonical outside");
    let err_escape = verify_post_create_target("swapped-link", &outside, &root).unwrap_err();
    match err_escape {
        SkillExportFailure::Refused(msg) => {
            assert!(msg.contains("path-escape refused"), "got: {msg}");
        }
        other => panic!("expected Refused, got {other:?}"),
    }
}

#[test]
fn export_in_root_rejects_file_as_root() {
    let (conn, dir) = open_db();
    let file_root = dir.path().join("not-a-directory");
    std::fs::write(&file_root, b"not a dir").unwrap();
    let err = handle_skill_export_in_root(
        &conn,
        &json!({"skill_id": "any", "target_folder": "sub"}),
        None,
        &file_root,
        None,
    )
    .unwrap_err();
    assert!(err.contains("is not a directory"), "got: {err}");
}
