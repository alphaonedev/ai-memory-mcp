// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::llm::test_support::MockOllamaClient;
use crate::models::{Memory, MemoryKind, Tier};
use crate::storage as db;
use rusqlite::Connection;
use tempfile::TempDir;

fn fresh_db() -> (Connection, TempDir) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ai-memory.db");
    let conn = db::open(&path).unwrap();
    (conn, dir)
}

/// Mock implementation of `AutonomyLlm` that returns a canned
/// summary keyed off the source titles — deterministic, no Ollama
/// dependency.
struct StubLlm {
    canned: String,
}

impl AutonomyLlm for StubLlm {
    fn auto_tag(&self, _title: &str, _content: &str) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, memories: &[(String, String)]) -> anyhow::Result<String> {
        // Echo back the source count so tests can assert the
        // generator passed the right shape to the curator.
        Ok(format!("{} [from {} sources]", self.canned, memories.len()))
    }
}

fn seed_reflection(conn: &Connection, namespace: &str, title: &str, body: &str) -> String {
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: body.to_string(),
        tags: vec!["reflection".into()],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "ai:test"}),
        reflection_depth: 1,
        memory_kind: MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem).unwrap()
}

/// #5084 / #5243 — `generate_in_scope` opens its write transaction
/// `BEGIN IMMEDIATE`: a second writer cannot commit inside its
/// read-then-write window, and the lock upgrade does not fail with
/// `SQLITE_BUSY_SNAPSHOT`.
#[test]
fn generate_in_scope_is_immediate_5084() {
    use crate::storage::txn_immediate_5084_tests::{arm_interleaved_writer_5084, disarm_5084};
    let (mut conn, dir) = fresh_db();
    seed_two_alice_reflections(&conn, "team/alpha");
    let committed = arm_interleaved_writer_5084(&mut conn, &dir.path().join("ai-memory.db"));
    let llm = StubLlm {
        canned: "Alice is methodical.".into(),
    };
    let out = {
        let generator = PersonaGenerator::new(&conn, &llm, None, PersonaConfig::default());
        generator.generate("alice", "team/alpha")
    };
    assert!(disarm_5084(&mut conn), "interleaving hook never fired");
    assert!(out.is_ok(), "#5084 generate_in_scope failed: {out:?}");
    assert!(
        !committed.get(),
        "#5084 generate_in_scope: a concurrent writer committed inside the window"
    );
}

#[test]
fn validate_entity_id_rejects_empty() {
    assert!(matches!(
        validate_entity_id(""),
        Err(PersonaError::Validation(_))
    ));
    assert!(matches!(
        validate_entity_id("   "),
        Err(PersonaError::Validation(_))
    ));
}

#[test]
fn validate_entity_id_rejects_overlong() {
    let long = "x".repeat(129);
    assert!(matches!(
        validate_entity_id(&long),
        Err(PersonaError::Validation(_))
    ));
}

#[test]
fn validate_entity_id_accepts_normal_ids() {
    assert!(validate_entity_id("alice").is_ok());
    assert!(validate_entity_id("entity-42").is_ok());
}

/// #8443 code M1: records the owner and inputs the persona summariser sees.
struct GroundingProbe {
    seen: std::sync::Mutex<Vec<(Option<String>, Vec<(String, String)>)>>,
}

impl AutonomyLlm for GroundingProbe {
    fn auto_tag(&self, _title: &str, _content: &str) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _memories: &[(String, String)]) -> anyhow::Result<String> {
        Ok("probe persona".to_string())
    }
    fn summarize_memories_grounded(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> anyhow::Result<String> {
        self.seen
            .lock()
            .unwrap()
            .push((owner.map(str::to_string), memories.to_vec()));
        Ok("probe persona".to_string())
    }
}

/// Seed the alice reflections authored by `authors`, make `ai:owner` the
/// namespace owner, generate and return the persona row's principal plus
/// what the summariser was handed.
fn persona_under_owner_standard(
    authors: &[&str],
) -> (Option<String>, (Option<String>, Vec<(String, String)>)) {
    let (conn, _dir) = fresh_db();
    let std_id = seed_reflection(&conn, "team/alpha", "namespace standard", "the standard");
    conn.execute(
        "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
        rusqlite::params![r#"{"agent_id":"ai:owner"}"#, std_id],
    )
    .unwrap();
    db::set_namespace_standard(&conn, "team/alpha", &std_id, None).unwrap();
    let ids = seed_two_alice_reflections(&conn, "team/alpha");
    for (id, author) in ids.iter().zip(authors) {
        let meta = serde_json::json!({"agent_id": author, "entity_id": "alice"});
        conn.execute(
            "UPDATE memories SET metadata = json(?1) WHERE id = ?2",
            rusqlite::params![meta.to_string(), id],
        )
        .unwrap();
    }
    let llm = GroundingProbe {
        seen: std::sync::Mutex::new(Vec::new()),
    };
    let persona = PersonaGenerator::new(&conn, &llm, None, PersonaConfig::default())
        .generate("alice", "team/alpha")
        .expect("generate");
    let row = db::get(&conn, &persona.id).unwrap().expect("persona row");
    let seen = llm.seen.lock().unwrap().first().cloned().expect("ran");
    (
        crate::role_grounding::content_principal(&row.metadata).map(str::to_string),
        seen,
    )
}

#[test]
fn persona_owner_authored_sources_stay_owner_content_8443() {
    let (principal, (owner, inputs)) = persona_under_owner_standard(&["ai:owner", "ai:owner"]);
    assert_eq!(principal, None, "owner-authored sources are not stamped");
    assert_eq!(owner.as_deref(), Some("ai:owner"));
    assert!(
        inputs.iter().all(|(_, c)| !c.contains("source principal")),
        "owner content must not be labelled foreign: {inputs:?}"
    );
    let (principal, (_, inputs)) = persona_under_owner_standard(&["ai:eve", "ai:eve"]);
    assert_eq!(principal.as_deref(), Some("ai:eve"));
    assert!(
        inputs.iter().all(|(_, c)| c.contains("ai:eve")),
        "foreign content stays labelled: {inputs:?}"
    );
    let (principal, _) = persona_under_owner_standard(&["ai:owner", "ai:eve"]);
    assert_eq!(principal.as_deref(), Some("mixed"));
}

#[test]
fn generate_refuses_when_no_reflections() {
    let (conn, _dir) = fresh_db();
    let llm = StubLlm {
        canned: "irrelevant".into(),
    };
    let generator = PersonaGenerator::new(&conn, &llm, None, PersonaConfig::default());
    let err = generator.generate("alice", "team/alpha").unwrap_err();
    assert!(matches!(err, PersonaError::NoReflections { .. }));
}

#[test]
fn render_body_with_footnotes_appends_sources_block() {
    let (conn, _dir) = fresh_db();
    let id1 = seed_reflection(&conn, "team/alpha", "ref-1 about alice", "alice does X");
    let id2 = seed_reflection(&conn, "team/alpha", "ref-2 about alice", "alice does Y");
    let mems = vec![
        db::get(&conn, &id1).unwrap().unwrap(),
        db::get(&conn, &id2).unwrap().unwrap(),
    ];
    let body = render_body_with_footnotes("Alice is composed and thoughtful.", &mems);
    assert!(body.contains("## Sources"));
    assert!(body.contains(&format!("[^1]: ref-1 about alice — `{id1}`")));
    assert!(body.contains(&format!("[^2]: ref-2 about alice — `{id2}`")));
}

#[test]
fn next_version_starts_at_one_then_increments() {
    let (conn, _dir) = fresh_db();
    assert_eq!(next_version(&conn, "alice", "team/alpha").unwrap(), 1);
    // Seed a persona row directly to bump version state.
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "team/alpha".into(),
        title: persona_title("alice", 1),
        content: "x".into(),
        tags: vec![],
        priority: 7,
        confidence: 1.0,
        source: "curator".into(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Persona,
        entity_id: Some("alice".into()),
        persona_version: Some(1),
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(&conn, &mem).unwrap();
    assert_eq!(next_version(&conn, "alice", "team/alpha").unwrap(), 2);
}

/// Regression for issue #1241 — COR-2 error propagation in
/// `persona::next_version`.
///
/// Pre-fix the body folded every rusqlite error into `Ok(1)` via
/// the local `optional_default(0_i32)` shim. A transient DB
/// fault (lock-timeout, schema drift, IO, …) was indistinguishable
/// from "no prior persona exists" — the function would silently
/// return `1` and the caller would mint a duplicate
/// `persona_version`, breaking the monotonic-version contract.
///
/// This test forces a non-`QueryReturnedNoRows` error by dropping
/// the `memories` table out from under the query. Post-fix the
/// rusqlite "no such table" `SqliteFailure` propagates via `?`
/// instead of collapsing to `Ok(1)`. Mirrors the atomisation
/// `read_atomised_into` COR-2 pattern pinned by
/// `src/atomisation/mod.rs:484-494`.
#[test]
fn next_version_propagates_db_errors() {
    let (conn, _dir) = fresh_db();

    // Sanity: the happy path still returns 1 on a fresh empty DB
    // (no prior persona row, the `QueryReturnedNoRows` /
    // `MAX()`-of-empty-set arm is exercised).
    assert_eq!(next_version(&conn, "alice", "team/alpha").unwrap(), 1);

    // Drop the table to synthesise a non-`QueryReturnedNoRows`
    // rusqlite error on the next query. A real-world transient
    // lock-timeout or schema-drift fault surfaces through the
    // same `Err(other)` arm, so this is the cleanest in-process
    // proxy for the production failure mode the original bug
    // masked.
    conn.execute("DROP TABLE memories", []).unwrap();

    let err = next_version(&conn, "alice", "team/alpha")
        .expect_err("next_version must propagate non-NoRows DB errors, not collapse to Ok(1)");

    // The error chain must carry the underlying rusqlite cause —
    // a regression to the old `optional_default` path would
    // return `Ok(1)` (no error at all). We also assert the
    // surface message references the missing-table sqlite
    // failure to lock the propagation contract.
    let msg = format!("{err:#}");
    assert!(
        msg.to_lowercase().contains("no such table") || msg.to_lowercase().contains("memories"),
        "expected propagated rusqlite error to mention the missing \
         memories table, got: {msg}"
    );
}

#[test]
fn render_persona_md_includes_frontmatter() {
    let p = Persona {
        id: "p1".into(),
        entity_id: "alice".into(),
        namespace: "team/alpha".into(),
        body_md: "Alice is composed.".into(),
        sources: vec!["s1".into(), "s2".into()],
        generated_at: "2026-05-15T00:00:00Z".into(),
        version: 1,
        attest_level: "unsigned".into(),
    };
    let md = render_persona_md(&p);
    assert!(md.starts_with("---\n"));
    assert!(md.contains("memory_id: p1\n"));
    assert!(md.contains("entity_id: alice\n"));
    assert!(md.contains("namespace: team/alpha\n"));
    assert!(md.contains("persona_version: 1\n"));
    assert!(md.contains("sources: 2\n"));
    assert!(md.contains("Alice is composed."));
}

#[test]
fn render_persona_json_round_trips() {
    let p = Persona {
        id: "p1".into(),
        entity_id: "alice".into(),
        namespace: "team/alpha".into(),
        body_md: "body".into(),
        sources: vec!["s1".into()],
        generated_at: "2026-05-15T00:00:00Z".into(),
        version: 2,
        attest_level: "unsigned".into(),
    };
    let s = render_persona_json(&p);
    let v: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["memory_id"], "p1");
    assert_eq!(v["entity_id"], "alice");
    assert_eq!(v["persona_version"], 2);
}

#[test]
fn mock_llm_available() {
    // Smoke test that the project's mock LLM scaffolding is reachable.
    let _ = MockOllamaClient::new_with_url("http://localhost:11434", "gemma2:2b").unwrap();
}

// -------------------------------------------------------------------------
// v0.7.0 issue #810 / #811 / #812 / #813 — signing-path unit coverage
// -------------------------------------------------------------------------

/// Mint two reflections tagged with `entity_id = alice` so the
/// PERF-8 `mentioned_entity_id` lookup matches. Returns the seeded
/// source ids for downstream assertion.
fn seed_two_alice_reflections(conn: &Connection, namespace: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for i in 0..2 {
        let now = Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: namespace.to_string(),
            title: format!("obs-{i} about alice"),
            content: format!("alice did thing {i}"),
            tags: vec!["reflection".into()],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": "ai:test", "entity_id": "alice"}),
            reflection_depth: 1,
            memory_kind: MemoryKind::Reflection,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        ids.push(db::insert(conn, &mem).unwrap());
    }
    ids
}

#[test]
fn generate_unsigned_path_writes_unsigned_links() {
    // Pre-#811: every code path through PersonaGenerator wrote
    // links via `db::create_link` (the unsigned shim). The
    // intentional "passes None as signer" behaviour stays correct
    // — the link column AND the persona metadata agree on
    // "unsigned" instead of disagreeing.
    let (conn, _dir) = fresh_db();
    seed_two_alice_reflections(&conn, "team/alpha");
    let llm = StubLlm {
        canned: "Alice is methodical.".into(),
    };
    let generator = PersonaGenerator::new(&conn, &llm, None, PersonaConfig::default());
    let persona = generator.generate("alice", "team/alpha").expect("generate");
    assert_eq!(persona.attest_level, "unsigned");
    // Every `derived_from` link rooted at the persona must say
    // `unsigned` (matching the absent signer).
    let links: Vec<(Option<Vec<u8>>, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT signature, attest_level FROM memory_links \
                 WHERE source_id = ?1 AND relation = 'derived_from'",
            )
            .unwrap();
        stmt.query_map(rusqlite::params![&persona.id], |r| {
            Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    };
    assert_eq!(links.len(), 2);
    for (sig, level) in &links {
        assert!(sig.is_none(), "unsigned link must have NULL signature");
        assert_eq!(level, "unsigned");
    }
}

#[test]
fn generate_signed_path_writes_signed_links_and_metadata() {
    // BUG-B + BUG-C closing test — when a keypair is wired into
    // PersonaGenerator the `derived_from` links land signed, the
    // persona's metadata carries the base64 signature, and the
    // returned struct stamps `self_signed` on `attest_level`.
    let (conn, _dir) = fresh_db();
    seed_two_alice_reflections(&conn, "team/alpha");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    let llm = StubLlm {
        canned: "Signed alice body".into(),
    };
    let generator = PersonaGenerator::new(&conn, &llm, Some(&kp), PersonaConfig::default());
    let persona = generator.generate("alice", "team/alpha").expect("generate");
    assert_eq!(persona.attest_level, "self_signed");

    // Links: all signed, 64-byte signature on each row.
    let links: Vec<(Option<Vec<u8>>, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT signature, attest_level FROM memory_links \
                 WHERE source_id = ?1 AND relation = 'derived_from'",
            )
            .unwrap();
        stmt.query_map(rusqlite::params![&persona.id], |r| {
            Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    };
    assert_eq!(links.len(), 2);
    for (sig, level) in &links {
        assert_eq!(level, "self_signed");
        let sig_bytes = sig.as_ref().expect("signed link must have signature blob");
        assert_eq!(sig_bytes.len(), 64, "Ed25519 signatures are 64 bytes");
    }

    // Persona metadata carries base64 signature + matching
    // attest_level + matching agent_id (curator).
    let meta_str: String = conn
        .query_row(
            "SELECT metadata FROM memories WHERE id = ?1",
            rusqlite::params![&persona.id],
            |r| r.get(0),
        )
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap();
    assert_eq!(meta["agent_id"], "ai:curator");
    assert_eq!(meta["persona"]["attest_level"], "self_signed");
    let b64 = meta["persona"]["signature"]
        .as_str()
        .expect("metadata.persona.signature must be a string");
    let decoded = BASE64_STANDARD.decode(b64).expect("base64 decode");
    assert_eq!(decoded.len(), 64, "decoded sig must be 64 bytes");

    // The persona body hash + the metadata signature must verify
    // against the curator's public key.
    let body_md: String = conn
        .query_row(
            "SELECT content FROM memories WHERE id = ?1",
            rusqlite::params![&persona.id],
            |r| r.get(0),
        )
        .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(body_md.as_bytes());
    let mut body_hash = [0u8; 32];
    body_hash.copy_from_slice(&hasher.finalize());

    let signable = SignablePersona {
        persona_id: persona.id.as_str(),
        entity_id: persona.entity_id.as_str(),
        namespace: persona.namespace.as_str(),
        version: persona.version,
        generated_at: persona.generated_at.as_str(),
        sources: &persona.sources,
        body_md_sha256: &body_hash,
    };
    let bytes = crate::identity::sign::canonical_cbor_persona(&signable).unwrap();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&decoded);
    let sig = ed25519_dalek::Signature::from_bytes(&arr);
    use ed25519_dalek::Verifier;
    kp.public.verify(&bytes, &sig).expect("verify persona sig");
}

#[test]
fn generate_signed_path_emits_signed_event() {
    // BUG-C — the `persona_generated` audit row must carry the
    // same signature bytes the metadata holds, and its
    // attest_level must agree.
    let (conn, _dir) = fresh_db();
    seed_two_alice_reflections(&conn, "team/alpha");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    let llm = StubLlm {
        canned: "body".into(),
    };
    let generator = PersonaGenerator::new(&conn, &llm, Some(&kp), PersonaConfig::default());
    let persona = generator.generate("alice", "team/alpha").expect("generate");

    let (sig, attest): (Option<Vec<u8>>, String) = conn
        .query_row(
            "SELECT signature, attest_level FROM signed_events \
             WHERE event_type = 'persona_generated' \
             ORDER BY sequence DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(attest, "self_signed");
    let sig_bytes = sig.expect("signed audit row must have signature");
    assert_eq!(sig_bytes.len(), 64);

    // Cross-check vs the metadata's base64 signature.
    let meta_str: String = conn
        .query_row(
            "SELECT metadata FROM memories WHERE id = ?1",
            rusqlite::params![&persona.id],
            |r| r.get(0),
        )
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap();
    let b64 = meta["persona"]["signature"].as_str().unwrap();
    let decoded = BASE64_STANDARD.decode(b64).unwrap();
    assert_eq!(
        decoded, sig_bytes,
        "metadata signature must match signed_events.signature"
    );
}

#[test]
fn generate_with_public_only_keypair_falls_back_to_unsigned() {
    // A public-only handle (can_sign() == false) must collapse
    // to the unsigned path: the substrate must not pretend to
    // sign with a key it cannot use.
    let (conn, _dir) = fresh_db();
    seed_two_alice_reflections(&conn, "team/alpha");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    let pub_only = crate::identity::keypair::AgentKeypair {
        agent_id: "ai:curator".to_string(),
        public: kp.public,
        private: None,
    };
    let llm = StubLlm {
        canned: "body".into(),
    };
    let generator = PersonaGenerator::new(&conn, &llm, Some(&pub_only), PersonaConfig::default());
    let persona = generator.generate("alice", "team/alpha").expect("generate");
    assert_eq!(
        persona.attest_level, "unsigned",
        "public-only keypair must NOT produce self_signed"
    );
    let meta_str: String = conn
        .query_row(
            "SELECT metadata FROM memories WHERE id = ?1",
            rusqlite::params![&persona.id],
            |r| r.get(0),
        )
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap();
    assert!(
        meta["persona"]["signature"].is_null()
            || !meta["persona"]
                .as_object()
                .unwrap()
                .contains_key("signature"),
        "metadata must not carry a signature for the unsigned path"
    );
}

#[test]
fn signed_persona_v2_regenerates_with_fresh_signature() {
    // BUG-B regression — calling generate() twice with the same
    // keypair MUST produce two distinct signed personas (different
    // ids, different signatures) and v2 must still be signed
    // end-to-end. This pins the "regeneration also signs" property.
    let (conn, _dir) = fresh_db();
    seed_two_alice_reflections(&conn, "team/alpha");
    let kp = crate::identity::keypair::generate("ai:curator").unwrap();
    let llm = StubLlm {
        canned: "body".into(),
    };
    let generator = PersonaGenerator::new(&conn, &llm, Some(&kp), PersonaConfig::default());
    let v1 = generator.generate("alice", "team/alpha").expect("v1");
    let v2 = generator.generate("alice", "team/alpha").expect("v2");
    assert_eq!(v1.version, 1);
    assert_eq!(v2.version, 2);
    assert_ne!(v1.id, v2.id);
    assert_eq!(v1.attest_level, "self_signed");
    assert_eq!(v2.attest_level, "self_signed");

    // Both v1 and v2 metadata envelopes carry a 64-byte sig and
    // they differ (different persona_id pins different bytes).
    let sigs: Vec<Vec<u8>> = [&v1.id, &v2.id]
        .iter()
        .map(|id| {
            let meta_str: String = conn
                .query_row(
                    "SELECT metadata FROM memories WHERE id = ?1",
                    rusqlite::params![id],
                    |r| r.get(0),
                )
                .unwrap();
            let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap();
            let b64 = meta["persona"]["signature"].as_str().expect("sig present");
            BASE64_STANDARD.decode(b64).unwrap()
        })
        .collect();
    assert_eq!(sigs[0].len(), 64);
    assert_eq!(sigs[1].len(), 64);
    assert_ne!(sigs[0], sigs[1], "v1 + v2 signatures must differ");
}

// ---- #8493: persona frontmatter goes through the shared YAML scalar encoder ----

fn persona_8493(id: &str, entity: &str, ns: &str, generated_at: &str, attest: &str) -> Persona {
    Persona {
        id: id.into(),
        entity_id: entity.into(),
        namespace: ns.into(),
        body_md: "body".into(),
        sources: vec!["s1".into()],
        generated_at: generated_at.into(),
        version: 1,
        attest_level: attest.into(),
    }
}

fn frontmatter_8493(md: &str) -> &str {
    md.strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .map(|(header, _)| header)
        .expect("frontmatter block")
}

fn scalar_line_8493<'a>(header: &'a str, prefix: &str) -> &'a str {
    header
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .expect("frontmatter key present")
}

#[test]
fn persona_frontmatter_8493_clean_values_stay_byte_identical() {
    let md = render_persona_md(&persona_8493(
        "p1",
        "alice",
        "team/alpha",
        "2026-05-15T00:00:00Z",
        "unsigned",
    ));
    assert_eq!(
        md,
        "---\nmemory_id: p1\nentity_id: alice\nnamespace: team/alpha\npersona_version: 1\n\
         generated_at: 2026-05-15T00:00:00Z\nattest_level: unsigned\nsources: 1\n---\n\nbody\n"
    );
    let peer = render_persona_md(&persona_8493(
        "p1",
        "alice",
        "team/alpha",
        "2026-05-15T00:00:00Z",
        "peer_attested",
    ));
    assert!(peer.contains("attest_level: peer_attested\n"));
}

#[test]
fn persona_frontmatter_8493_entity_id_line_break_cannot_inject_a_key() {
    let md = render_persona_md(&persona_8493(
        "p1",
        "alice\nnamespace: evil",
        "team/alpha",
        "2026-05-15T00:00:00Z",
        "unsigned",
    ));
    let header = frontmatter_8493(&md);
    assert_eq!(
        scalar_line_8493(header, "entity_id: "),
        "\"alice\\nnamespace: evil\""
    );
    assert_eq!(
        header
            .lines()
            .filter(|line| line.starts_with("namespace:"))
            .count(),
        1,
        "exactly one namespace key: {header:?}"
    );
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(header).expect("valid yaml");
    assert_eq!(parsed["namespace"].as_str(), Some("team/alpha"));
    assert_eq!(parsed["entity_id"].as_str(), Some("alice\nnamespace: evil"));
}

#[test]
fn persona_frontmatter_8493_namespaces_follow_the_export_policy() {
    for ns in [
        "[x]",
        "*a",
        "true",
        "y",
        "n",
        "0b101",
        "1_000",
        "1:30",
        "123e4567-e89b-42d3-a456-426614174000",
    ] {
        let md = render_persona_md(&persona_8493(
            ns,
            "alice",
            ns,
            "2026-05-15T00:00:00Z",
            "unsigned",
        ));
        let header = frontmatter_8493(&md);
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(header).expect("yaml");
        assert_eq!(parsed["namespace"].as_str(), Some(ns), "namespace {ns:?}");
        assert_eq!(parsed["memory_id"].as_str(), Some(ns), "memory_id {ns:?}");
        let is_uuid = ns.contains('-');
        assert_eq!(
            scalar_line_8493(header, "namespace: ").starts_with('"'),
            !is_uuid,
            "namespace quoting {ns:?}"
        );
    }
}

#[test]
fn persona_frontmatter_8493_format_controls_are_escaped() {
    let md = render_persona_md(&persona_8493(
        "p1",
        "a\u{2028}b\u{feff}c",
        "team/alpha",
        "2026-05-15T00:00:00Z",
        "unsigned",
    ));
    let header = frontmatter_8493(&md);
    assert_eq!(
        scalar_line_8493(header, "entity_id: "),
        "\"a\\u2028b\\ufeffc\""
    );
    assert!(!md.contains('\u{2028}') && !md.contains('\u{feff}'));
}

#[test]
fn persona_frontmatter_8493_shared_table_at_every_string_site() {
    use crate::yaml_frontmatter::YAML_SCHEMA_FORMS_8605_R7;
    let mut failures = Vec::new();
    for &(value, plain_string, timestamp) in YAML_SCHEMA_FORMS_8605_R7 {
        let md = render_persona_md(&persona_8493(value, value, value, value, value));
        let header = frontmatter_8493(&md);
        // The YAML 1.1 proof consumes these exact renderer bytes.
        println!(
            "YAML_ORACLE_8493 {}",
            serde_json::json!({
                "value": value, "plain_string": plain_string,
                "timestamp": timestamp, "header": header,
            })
        );
        let Ok(parsed) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(header) else {
            failures.push(format!("parser rejected {value:?}"));
            continue;
        };
        for (key, timestamp_site) in [
            ("memory_id", false),
            ("entity_id", false),
            ("namespace", false),
            ("generated_at", true),
            ("attest_level", false),
        ] {
            let scalar = scalar_line_8493(header, &format!("{key}: "));
            let expected_plain = plain_string || (timestamp && timestamp_site);
            if parsed[key].as_str() != Some(value) || scalar.starts_with('"') == expected_plain {
                failures.push(format!("{key}: {value:?}"));
            }
        }
        assert_eq!(parsed["persona_version"].as_i64(), Some(1));
        assert_eq!(parsed["sources"].as_i64(), Some(1));
    }
    assert!(failures.is_empty(), "persona YAML table: {failures:?}");
}
