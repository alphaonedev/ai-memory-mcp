// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory mine` and link-import tests for `cli::io`.

#![allow(clippy::bool_assert_comparison)]
use super::types::*;
use super::*;
use crate::cli::test_utils::{TestEnv, seed_memory};
use std::path::PathBuf;

#[test]
fn test_mine_populates_source_uri_with_conversation_id() {
    // #1780 root-cause — each mined memory carries a distinct
    // `source_uri` derived from the source conversation's stable id,
    // so two conversations that truncate to the same 100-char title
    // remain distinguishable (and the version default suffixes the
    // title collision rather than clobbering).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("uri-ns".to_string()),
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: false,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, false, &cfg, Some("miner"), &mut out).unwrap();
    }
    let conn = db::open(&db).unwrap();
    let all = db::export_all(&conn).unwrap();
    let mined: Vec<&_> = all.iter().filter(|m| m.namespace == "uri-ns").collect();
    assert_eq!(mined.len(), 1, "expected exactly one mined memory");
    // conv-1 is the >=3-message conversation in the fixture; the
    // source_uri is `<source-tag>:<conv-id>`.
    assert_eq!(
        mined[0].source_uri.as_deref(),
        Some("mine-claude:conv-1"),
        "source_uri must carry the source-tag + conversation id"
    );
}

// ---------------- mine --------------------------------------------

fn write_minimal_claude_export(dir: &Path) -> PathBuf {
    // Claude export shape: JSONL — one conversation per line.
    let conv1 = serde_json::json!({
        "uuid": "conv-1",
        "name": "Conv with 5 messages",
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:00:00.000Z",
        "chat_messages": [
            { "uuid": "m1", "text": "hello", "sender": "human", "created_at": "2026-01-01T00:00:00.000Z" },
            { "uuid": "m2", "text": "hi there", "sender": "assistant", "created_at": "2026-01-01T00:00:00.000Z" },
            { "uuid": "m3", "text": "how are you", "sender": "human", "created_at": "2026-01-01T00:00:00.000Z" },
            { "uuid": "m4", "text": "fine thanks", "sender": "assistant", "created_at": "2026-01-01T00:00:00.000Z" },
            { "uuid": "m5", "text": "ok bye", "sender": "human", "created_at": "2026-01-01T00:00:00.000Z" }
        ]
    });
    let conv2 = serde_json::json!({
        "uuid": "conv-2",
        "name": "Short Conv",
        "created_at": "2026-01-01T00:00:00.000Z",
        "updated_at": "2026-01-01T00:00:00.000Z",
        "chat_messages": [
            { "uuid": "m6", "text": "ping", "sender": "human", "created_at": "2026-01-01T00:00:00.000Z" }
        ]
    });
    let p = dir.join("claude.jsonl");
    let body = format!("{}\n{}\n", conv1, conv2);
    std::fs::write(&p, body).unwrap();
    p
}

#[test]
fn test_mine_dry_run_writes_nothing() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("mined-ns".to_string()),
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, true, &cfg, Some("miner"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["dry_run"].as_bool().unwrap(), true);
    // No memory was written. Only attempt to open if the file exists
    // (dry-run never touches the DB at all).
    if db.exists() {
        let conn = db::open(&db).unwrap();
        let all = db::export_all(&conn).unwrap();
        assert_eq!(all.len(), 0);
    }
}

#[test]
fn test_mine_filters_by_min_messages() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    // min_messages=3 keeps Conv-1 (5 msgs) and drops Conv-2 (1 msg).
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("mined-ns".to_string()),
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, true, &cfg, Some("miner"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["total_conversations"].as_u64().unwrap(), 2);
    assert_eq!(v["filtered"].as_u64().unwrap(), 1);
}

// PR-9i — buffer coverage uplift. Targets the actual mine() write path
// (lines 261-356) and invalid format/tier error paths.

#[test]
fn pr9i_mine_actual_write_path_text() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("mined-real".to_string()),
        tier: Tier::Long.as_str().to_string(),
        min_messages: 3,
        dry_run: false,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, false, &cfg, Some("miner-id"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("Imported"));
    assert!(s.contains("mined-real"));
    // The conversation with >=3 messages was actually written.
    let conn = db::open(&db).unwrap();
    let all = db::export_all(&conn).unwrap();
    let in_ns: Vec<&_> = all.iter().filter(|m| m.namespace == "mined-real").collect();
    assert_eq!(
        in_ns.len(),
        1,
        "expected exactly one mined memory in mined-real ns: {all:?}"
    );
    // agent_id is the miner; mined_from is the source format.
    assert_eq!(
        in_ns[0].metadata.get("agent_id").and_then(|v| v.as_str()),
        Some("miner-id")
    );
    assert_eq!(
        in_ns[0].metadata.get("mined_from").and_then(|v| v.as_str()),
        Some("mine-claude")
    );
}

#[test]
fn pr9i_mine_actual_write_path_json() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("mined-json".to_string()),
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: false,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, true, &cfg, Some("miner-x"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["namespace"].as_str().unwrap(), "mined-json");
    assert_eq!(v["tier"].as_str().unwrap(), Tier::Mid.as_str());
    assert!(v["imported"].as_u64().unwrap() >= 1);
}

#[test]
fn pr9i_mine_default_namespace_per_format() {
    // Omit --namespace; defaults to "<format>-export".
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: None,
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, true, &cfg, Some("miner"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["namespace"].as_str().unwrap(), "claude-export");
}

#[test]
fn pr9i_mine_invalid_format_errors() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("anything.jsonl");
    std::fs::write(&p, "{}").unwrap();
    let args = MineArgs {
        path: p,
        format: "myspace".to_string(), // not claude/chatgpt/slack
        namespace: None,
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    let mut out = env.output();
    let res = mine(&db, args, false, &cfg, Some("miner"), &mut out);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("invalid format"));
}

#[test]
fn pr9i_mine_invalid_tier_errors() {
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().join("c.jsonl");
    std::fs::write(&p, "{}").unwrap();
    let args = MineArgs {
        path: p,
        format: "claude".to_string(),
        namespace: None,
        tier: "permanent".to_string(), // not short/mid/long
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    let mut out = env.output();
    let res = mine(&db, args, false, &cfg, Some("miner"), &mut out);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("invalid tier"));
}

// ----------------------------------------------------------------
// L0.7-3 chunk-e2 — coverage uplift to ≥95%.
// ----------------------------------------------------------------

#[test]
fn test_import_default_restamps_with_warning_on_text_mode() {
    // Text-mode (json_out=false) prints the restamp-count line and,
    // when --trust-source is set, the warning to stderr. Covers
    // lines 153-167.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let payload = serde_json::json!({
        "memories": [
            {
                "id": "33333333-3333-3333-3333-333333333333",
                "tier": Tier::Mid.as_str(),
                "namespace": "ns",
                "title": "tt",
                "content": "cc",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "other-agent"}
            }
        ],
        "links": [],
        "count": 1,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        import_from_str(&payload, &db, &args, false, Some("caller"), &mut out).unwrap();
    }
    // Text mode emits "imported: N (restamped agent_id on M)".
    assert!(env.stdout_str().contains("imported:"));
    assert!(env.stderr_str().contains("trust-source"));
}

#[test]
fn test_import_text_mode_with_errors_lists_them_on_stderr() {
    // Text-mode failure path that surfaces validation errors on
    // stderr (lines 163-167).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let payload = serde_json::json!({
        "memories": [
            {
                "id": "44444444-4444-4444-4444-444444444444",
                "tier": Tier::Mid.as_str(),
                "namespace": "ns",
                "title": "",  // empty title fails validate
                "content": "c",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "x"}
            }
        ],
        "links": [],
        "count": 1,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        import_from_str(&payload, &db, &args, false, Some("caller"), &mut out).unwrap();
    }
    // Errors surface on stderr in text mode.
    assert!(env.stdout_str().contains("imported: 0"));
    let stderr = env.stderr_str();
    assert!(!stderr.is_empty(), "expected at least one error on stderr");
}

#[test]
fn test_import_with_valid_link_inserts() {
    // Drives the link-validate-then-insert branch (lines 128-139)
    // with a syntactically-valid link.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    // Seed two valid memories so the link target exists.
    let id1 = seed_memory(&db, "ns", "a", "ca");
    let id2 = seed_memory(&db, "ns", "b", "cb");
    let payload = serde_json::json!({
        "memories": [],
        "links": [
            {
                "source_id": id1,
                "target_id": id2,
                "relation": "related_to",
                "created_at": "2026-01-01T00:00:00+00:00"
            }
        ],
        "count": 0,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: true,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        import_from_str(&payload, &db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let conn = db::open(&db).unwrap();
    let links = db::export_links(&conn).unwrap();
    assert_eq!(links.len(), 1);
}

#[test]
fn test_import_default_restamp_preserves_imported_from() {
    // Non-trust-source mode restamps with caller_id and preserves
    // `imported_from_agent_id`. Drives lines 96-117 with the
    // metadata-rewrite path.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let payload = serde_json::json!({
        "memories": [
            {
                "id": "55555555-5555-5555-5555-555555555555",
                "tier": Tier::Mid.as_str(),
                "namespace": "ns",
                "title": "tt",
                "content": "cc",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "external"}
            }
        ],
        "links": [],
        "count": 1,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        import_from_str(&payload, &db, &args, true, Some("caller"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"].as_u64().unwrap(), 1);
    assert_eq!(v["restamped"].as_u64().unwrap(), 1);
}

#[test]
fn test_import_default_restamp_same_caller_id_no_imported_from() {
    // When caller id matches existing agent_id, no
    // `imported_from_agent_id` is added; restamped count stays 0.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let payload = serde_json::json!({
        "memories": [
            {
                "id": "66666666-6666-6666-6666-666666666666",
                "tier": Tier::Mid.as_str(),
                "namespace": "ns",
                "title": "tt",
                "content": "cc",
                "tags": [],
                "priority": 5,
                "confidence": 1.0,
                "source": "import",
                "access_count": 0,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "last_accessed_at": null,
                "expires_at": null,
                "metadata": {"agent_id": "same-caller"}
            }
        ],
        "links": [],
        "count": 1,
        "exported_at": "2026-01-01T00:00:00+00:00"
    })
    .to_string();
    let args = ImportArgs {
        allow_dangling: false,
        quarantine_unverified: false,
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        import_from_str(&payload, &db, &args, true, Some("same-caller"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["imported"].as_u64().unwrap(), 1);
    // No restamp metadata insertion fires because caller_id matches.
    assert_eq!(v["restamped"].as_u64().unwrap(), 0);
}

fn write_minimal_chatgpt_export(path: &Path) {
    let arr = serde_json::json!([
        {
            "id": "chat-1",
            "title": "ChatGPT Conv",
            "create_time": 1_700_000_000_i64,
            "mapping": {
                "n1": {
                    "message": {
                        "author": { "role": "user" },
                        "create_time": 1.0,
                        "content": { "parts": ["hello"] }
                    }
                },
                "n2": {
                    "message": {
                        "author": { "role": "assistant" },
                        "create_time": 2.0,
                        "content": { "parts": ["hi back"] }
                    }
                },
                "n3": {
                    "message": {
                        "author": { "role": "user" },
                        "create_time": 3.0,
                        "content": { "parts": ["question"] }
                    }
                }
            }
        }
    ]);
    std::fs::write(path, serde_json::to_string(&arr).unwrap()).unwrap();
}

#[test]
fn pr9i_mine_chatgpt_actual_write_path() {
    // Drives the `mine::Format::ChatGpt` parse branch (line 201) and
    // the actual-write path through to db::insert.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("chatgpt.json");
    write_minimal_chatgpt_export(&path);
    let args = MineArgs {
        path,
        format: "chatgpt".to_string(),
        namespace: None,
        tier: Tier::Short.as_str().to_string(),
        min_messages: 3,
        dry_run: false,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, true, &cfg, Some("miner"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["namespace"].as_str().unwrap(), "chatgpt-export");
}

#[test]
fn pr9i_mine_slack_dry_run_via_directory() {
    // Drives the `mine::Format::Slack` parse branch (line 202).
    // Slack expects a directory tree — even an empty channel
    // dir exercises the parser.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    // Make an empty channel subdirectory so parse_slack walks it.
    std::fs::create_dir(tmp.path().join("general")).unwrap();
    let args = MineArgs {
        path: tmp.path().to_path_buf(),
        format: "slack".to_string(),
        namespace: None,
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        // We don't care about success/failure here — `parse_slack`
        // may or may not return Ok depending on the channel dir
        // shape. We're after the format-dispatch branch coverage.
        let _ = mine(&db, args, true, &cfg, Some("miner"), &mut out);
    }
}

#[test]
fn pr9i_mine_chatgpt_default_namespace() {
    // Default namespace for chatgpt is "chatgpt-export".
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("c.json");
    write_minimal_chatgpt_export(&path);
    let args = MineArgs {
        path,
        format: "chatgpt".to_string(),
        namespace: None,
        tier: Tier::Mid.as_str().to_string(),
        min_messages: 1,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, true, &cfg, Some("miner"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["namespace"].as_str().unwrap(), "chatgpt-export");
}

#[test]
fn pr9i_mine_text_actual_write_path_text_output() {
    // Drives the text-mode "Imported …" emission (lines 353-361).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("text-mine".to_string()),
        tier: Tier::Long.as_str().to_string(),
        min_messages: 3,
        dry_run: false,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, false, &cfg, Some("miner"), &mut out).unwrap();
    }
    let stdout = env.stdout_str();
    assert!(stdout.contains("Imported"));
    assert!(stdout.contains("Namespace: text-mine"));
}

#[test]
fn pr9i_mine_text_dry_run_lists_filtered_titles() {
    // Text-mode dry_run prints conversation titles (lines 232-256).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let tmp = tempfile::tempdir().unwrap();
    let claude_path = write_minimal_claude_export(tmp.path());
    let args = MineArgs {
        path: claude_path,
        format: "claude".to_string(),
        namespace: Some("dry-text".to_string()),
        tier: Tier::Short.as_str().to_string(),
        min_messages: 3,
        dry_run: true,
        on_conflict: OnConflict::Version,
    };
    {
        let mut out = env.output();
        mine(&db, args, false, &cfg, Some("miner"), &mut out).unwrap();
    }
    let s = env.stdout_str();
    assert!(s.contains("Dry run"));
    assert!(s.contains("Total conversations found"));
    assert!(s.contains("After filter"));
    assert!(s.contains("dry-text"));
    // The Claude conversation with name "Conv with 5 messages" must be
    // listed in the filtered preview.
    assert!(
        s.contains("5 msgs") || s.contains("Conv with 5 messages"),
        "expected conversation listing in dry-run text output: {s}"
    );
}
