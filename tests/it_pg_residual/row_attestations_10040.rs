// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10040 — the `row_attestations` side table (3-agent vote (71472661)
//! V1-10040, envelope V1-10052-ENVELOPE): every write to an attested table
//! stores the row change AND one verifying attestation per affected row key
//! in the same transaction, or is refused with an exact error and changes
//! nothing (GA standard 3, "signed writes").
//!
//! Each test drives a real `ai-memory mcp` stdio process with a bound
//! session key over a sandbox store under `.local-runs/`, then checks the
//! store with the ONE completeness verifier
//! (`storage::row_attest::sqlite::verify_sqlite`). A raw connection has no
//! attestation triggers, so the tests use it to change rows, delete or
//! restore attestations and inject faults behind the funnel's back.
//!
//! Stdio MCP and the CLI open SQLite only; the Postgres leg of the table and
//! its migration is pinned by the postgres migration tests.

#[cfg(feature = "sal")]
use ai_memory::store::MemoryStoreCore;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use std::collections::BTreeMap;

use ai_memory::storage::row_attest::anchor::TrustAnchor;
use ai_memory::storage::row_attest::sqlite::{
    REFUSE_KEY_MISMATCH, REFUSE_NO_SIGNER, REFUSE_ROW_DRIFT, REFUSE_SEAL_UNREADABLE,
    REFUSE_STRIPPED_CUTOVER, ROW_ATTEST_REFUSAL_PREFIX, SNAPSHOT_REFUSAL_PREFIX, read_attestations,
    read_rows, verify_sqlite_with,
};
use ai_memory::storage::row_attest::{
    Attestation, CanonicalRow, Report, TABLES, acc_add, acc_sub, acc_term, encode_key, key_id_of,
    memory_id_of_key, row_digest, sign,
};
use serde_json::{Value, json};

//
#[allow(unused_imports)]
use crate::common::child_stdin_report;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
//
#[allow(unused_imports)]
use crate::mcp_wait;

const AGENT: &str = "ai:attester-10040";
const OTHER_AGENT: &str = "ai:other-10040";
const EXTRA_AGENT: &str = "ai:extra-10040";
const ENV_KEY_FILE: &str = "AI_MEMORY_MCP_SIGNING_KEY_FILE";
const ENV_REQUIRE: &str = "AI_MEMORY_REQUIRE_AGENT_ATTESTATION";
const ATTEST_NS_10040: &str = "attest-10040";
const WAIT_LABEL: &str = "row_attestations_10040";
const SCRATCH: &str = ".local-runs/row_attestations_10040";
const MEMORIES: &str = "memories";
const OP_INSERT: &str = "insert";
const OP_UPDATE: &str = "update";
const OP_BASELINE: &str = "baseline";
const INJECTED: &str = "injected-10040";
/// The ownership refusal of the write tools (`memory_promote`, `memory_update`).
const NOT_OWNER: &str = "caller does not own this memory";
/// Verifier defect prefixes pinned by the chain tests (E-2).
const DEFECT_TAIL: &str = "row_attestations tail truncated";
const DEFECT_TABLE_SEQ: &str = "memories: table sequence breaks";
/// Changes driven in the chain-length test (E-2).
const CHAIN_CHANGES: usize = 3;

// ---------------------------------------------------------------------------
// Sandbox (same shape as tests/mcp_write_seals_10012.rs)
// ---------------------------------------------------------------------------

struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRATCH);
        std::fs::create_dir_all(&scratch).expect("scratch dir under .local-runs");
        let dir = tempfile::Builder::new()
            .prefix("attest-")
            .tempdir_in(&scratch)
            .expect("tempdir under .local-runs");
        let root = dir.path().to_path_buf();
        let keys = root.join("keys");
        key_dir_sandbox::mkdir_0700(&keys);
        Self { _dir: dir, root }
    }

    fn db(&self) -> PathBuf {
        self.root.join("store.db")
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
    )]
    fn base_command(&self, agent: &str, require: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("home/.config"))
            .env("TMPDIR", &self.root)
            .env("AI_MEMORY_KEY_DIR", self.root.join("keys"))
            .env("AI_MEMORY_DB", self.db())
            .env("AI_MEMORY_NO_CONFIG", "1")
            .env("AI_MEMORY_AGENT_ID", agent)
            .env(ENV_REQUIRE, require);
        cmd
    }

    fn cli(&self, agent: &str, args: &[&str]) -> Output {
        self.base_command(agent, "0")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run ai-memory cli")
    }

    fn cli_ok(&self, agent: &str, args: &[&str]) -> String {
        let out = self.cli(agent, args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn generate(&self, agent: &str) -> String {
        let out = self.cli(agent, &["identity", "generate", "--agent-id", agent]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() || err.contains("already exists"),
            "identity generate: {err}"
        );
        self.cli_ok(agent, &["identity", "export-pub", "--agent-id", agent])
    }

    /// `AGENT` generated, registered and bound; its key copied to a 0600
    /// session key file.
    fn bound_key_file(&self) -> PathBuf {
        let pubkey = self.generate(AGENT);
        for agent in [AGENT, OTHER_AGENT] {
            self.cli_ok(
                AGENT,
                &[
                    "agents",
                    "register",
                    "--agent-id",
                    agent,
                    "--agent-type",
                    "ai:test",
                ],
            );
        }
        assert!(!pubkey.is_empty(), "export-pub printed a key");
        self.cli_ok(
            AGENT,
            &[
                "agents",
                "bind-key",
                "--agent-id",
                AGENT,
                "--pubkey",
                &pubkey,
            ],
        );
        let priv_path = self.root.join("keys").join(format!("{AGENT}.priv"));
        let bytes = std::fs::read(&priv_path).expect("read generated key");
        let path = self.root.join("session.key");
        let mut f = std::fs::File::create(&path).expect("create key file");
        f.write_all(&bytes).expect("write key file");
        drop(f);
        set_mode(&path, 0o600);
        path
    }

    fn start(&self, key_file: &Path) -> Mcp {
        let mut cmd = self.base_command(AGENT, "0");
        cmd.args([
            "--db",
            self.db().to_str().expect("utf-8 db path"),
            "mcp",
            "--profile",
            "full",
            "--tier",
            "keyword",
        ])
        .env(ENV_KEY_FILE, key_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        Mcp::spawn(cmd)
    }

    /// An MCP session with no session key (the funnel is not armed); the
    /// C-8 baseline for the overhead budgets.
    fn start_unsigned(&self) -> Mcp {
        let mut cmd = self.base_command(AGENT, "0");
        cmd.args([
            "--db",
            self.db().to_str().expect("utf-8 db path"),
            "mcp",
            "--profile",
            "full",
            "--tier",
            "keyword",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        Mcp::spawn(cmd)
    }

    /// A raw read-write connection with no attestation triggers.
    fn seed_conn(&self) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open(self.db()).expect("open sandbox db");
        conn.busy_timeout(std::time::Duration::from_secs(10))
            .expect("busy timeout");
        conn
    }

    /// A READ-ONLY connection: the checks never migrate or take a write lock.
    fn conn(&self) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(self.db(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open sandbox db read-only")
    }

    fn report(&self) -> Report {
        self.report_of(&self.conn())
    }

    /// The verifier's report on `conn` (a copy of this sandbox's store).
    fn report_of(&self, conn: &rusqlite::Connection) -> Report {
        verify_sqlite_with(conn, &TrustAnchor::load_dir(&self.root.join("keys")))
            .expect("verifier reads the store")
    }

    fn raw(&self, sql: &str, id: &str) {
        let n = self.seed_conn().execute(sql, [id]).expect("raw write");
        assert_eq!(n, 1, "{sql}: rows changed");
    }

    fn attestation_count(&self) -> i64 {
        self.conn()
            .query_row("SELECT count(*) FROM row_attestations", [], |r| r.get(0))
            .expect("count attestations")
    }
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

struct Mcp {
    child: std::process::Child,
    input: std::process::ChildStdin,
    output: std::sync::mpsc::Receiver<String>,
    next_id: u64,
}

impl Mcp {
    fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd.spawn().expect("spawn ai-memory mcp");
        let input = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, output) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut mcp = Self {
            child,
            input,
            output,
            next_id: 1,
        };
        let response = mcp.request(
            "initialize",
            &json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "attest-10040", "version": "1"}
            }),
        );
        assert!(response.get("error").is_none(), "initialize: {response}");
        mcp
    }

    fn request(&mut self, method: &str, params: &Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        child_stdin_report::write_line_or_report(
            &mut self.input,
            &mut self.child,
            None,
            "MCP request",
            &req.to_string(),
        );
        loop {
            let line = mcp_wait::recv_mcp_response(&self.output, WAIT_LABEL);
            let response: Value = serde_json::from_str(&line).expect("JSON RPC");
            if response.get("id") == req.get("id") {
                return response;
            }
        }
    }

    /// `(is_error, text)` of one tool call.
    fn call_raw(&mut self, tool: &str, arguments: &Value) -> (bool, String) {
        let response = self.request("tools/call", &json!({"name": tool, "arguments": arguments}));
        if let Some(err) = response.get("error") {
            return (true, err.to_string());
        }
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        (response["result"]["isError"] == true, text)
    }

    fn ok(&mut self, tool: &str, arguments: &Value) -> String {
        let (is_error, text) = self.call_raw(tool, arguments);
        assert!(!is_error, "{tool} {arguments}: {text}");
        text
    }

    fn store(&mut self, title: &str) -> String {
        let text = self.ok(
            "memory_store",
            &json!({"title": title, "content": format!("Body of {title}: plain prose for the attestation tests."), "namespace": ATTEST_NS_10040, "kind": "observation"}),
        );
        let v: Value = serde_json::from_str(&text).expect("store json");
        v["id"].as_str().expect("store id").to_string()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn memory_chain(conn: &rusqlite::Connection, id: &str) -> Vec<Attestation> {
    let mut chain: Vec<Attestation> = read_attestations(conn)
        .expect("read attestations")
        .into_iter()
        .filter(|a| a.table == MEMORIES && memory_id_of_key(&a.row_key).as_deref() == Some(id))
        .collect();
    chain.sort_by_key(|a| a.seq);
    chain
}

fn latest(sb: &Sandbox, id: &str) -> Attestation {
    memory_chain(&sb.conn(), id)
        .pop()
        .unwrap_or_else(|| panic!("memory {id} has no attestation"))
}

/// The attested columns plus the metadata of one memory, read raw.
fn row_state(sb: &Sandbox, id: &str) -> String {
    sb.conn()
        .query_row(
            "SELECT quote(tags) || '|' || quote(priority) || '|' || quote(tier) || '|' || \
             quote(content) || '|' || quote(metadata) || '|' || quote(expires_at) || '|' || \
             quote(confidence) FROM memories WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .expect("read row state")
}

/// The signed seal fields of one memory (the #10012 seal, never changed by
/// an attestation).
fn seal_state(sb: &Sandbox, id: &str) -> String {
    sb.conn()
        .query_row(
            "SELECT namespace || char(31) || title || char(31) || content || char(31) || \
             memory_kind || char(31) || created_at || char(31) || \
             COALESCE(json_extract(metadata, '$.agent_id'), 'NULL') || char(31) || \
             COALESCE(json_extract(metadata, '$.attest_level'), 'NULL') || char(31) || \
             COALESCE(json_extract(metadata, '$.write_signature'), 'NULL') \
             FROM memories WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .expect("read seal state")
}

fn assert_ok(report: &Report, label: &str) {
    assert!(
        report.ok(),
        "{label}: the store must verify: {:?}",
        report.defects
    );
    assert!(
        report.unverified_memories.is_empty(),
        "{label}: unverified memories {:?}",
        report.unverified_memories
    );
}

fn assert_defect(report: &Report, prefix: &str, label: &str) {
    assert!(
        report.defects.iter().any(|d| d.starts_with(prefix)),
        "{label}: expected a defect starting {prefix:?}, got {:?}",
        report.defects
    );
}

fn assert_unverified(report: &Report, id: &str, label: &str) {
    assert!(!report.ok(), "{label}: the verifier must report a defect");
    assert!(
        report.unverified_memories.contains(id),
        "{label}: {id} must be unverified: {report:?}"
    );
}

/// A store with `AGENT` bound and a signed MCP session; returns the sandbox,
/// the key file and the running server.
fn armed() -> (Sandbox, PathBuf, Mcp) {
    let sb = Sandbox::new();
    let key = sb.bound_key_file();
    let mcp = sb.start(&key);
    (sb, key, mcp)
}

fn refusal(reason: &str) -> String {
    format!("{ROW_ATTEST_REFUSAL_PREFIX}: {reason}")
}

// ---------------------------------------------------------------------------
// E-1 / E-5: tags, priority and tier on the MCP path
// ---------------------------------------------------------------------------

/// A tags-only, a priority-only and a tier-only `memory_update` each write
/// one new verifying attestation (seq + 1, op `update`, the session agent).
/// The same change made raw (behind the funnel) leaves the memory
/// unverified, and putting the field back makes it verify again: the
/// verifier recomputes the digest from the live row.
#[test]
fn tags_priority_tier_changes_are_attested_and_raw_changes_fail_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest fields 10040");
    let first = latest(&sb, &id);
    assert_eq!(first.op, OP_INSERT);
    assert_eq!(first.seq, 1);
    assert_eq!(first.agent_id, AGENT);
    assert_ok(&sb.report(), "after store");

    let changes = [
        (
            "tags",
            json!({"id": id, "tags": ["alpha-10040", "beta-10040"]}),
        ),
        ("priority", json!({"id": id, "priority": 9})),
        ("tier", json!({"id": id, "tier": "long"})),
    ];
    let mut seq = first.seq;
    for (field, args) in &changes {
        let before = row_state(&sb, &id);
        mcp.ok("memory_update", args);
        assert_ne!(
            row_state(&sb, &id),
            before,
            "{field}: the update changed the row"
        );
        let att = latest(&sb, &id);
        seq += 1;
        assert_eq!(att.seq, seq, "{field}: one new attestation");
        assert_eq!(att.op, OP_UPDATE, "{field}");
        assert_eq!(att.agent_id, AGENT, "{field}");
        assert_ok(&sb.report(), field);
    }
    drop(mcp);

    let raw = [
        (
            "tags",
            "UPDATE memories SET tags = '[\"raw-10040\"]' WHERE id = ?1",
            "UPDATE memories SET tags = '[\"alpha-10040\",\"beta-10040\"]' WHERE id = ?1",
        ),
        (
            "priority",
            "UPDATE memories SET priority = 3 WHERE id = ?1",
            "UPDATE memories SET priority = 9 WHERE id = ?1",
        ),
        (
            "tier",
            "UPDATE memories SET tier = 'short' WHERE id = ?1",
            "UPDATE memories SET tier = 'long' WHERE id = ?1",
        ),
    ];
    for (field, change, restore) in raw {
        let before = row_state(&sb, &id);
        sb.raw(change, &id);
        assert_unverified(&sb.report(), &id, &format!("raw {field} change"));
        sb.raw(restore, &id);
        assert_eq!(
            row_state(&sb, &id),
            before,
            "{field}: restored byte for byte"
        );
        assert_ok(&sb.report(), &format!("raw {field} restored"));
    }
}

/// NOTICE 4a: scope (carried in `metadata.scope`), metadata, `expires_at`
/// and confidence are covered columns. An MCP change of each leaves one
/// verifying attestation naming the writer; a raw change of each (and NULL
/// written over an empty `expires_at`) fails the verifier; a raw rewrite of
/// `metadata` into the same JSON with other key order and whitespace keeps
/// verifying (one canonical byte form: sorted keys, no whitespace).
#[test]
fn scope_metadata_expiry_confidence_are_attested_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest added fields 10040");
    let mut seq = latest(&sb, &id).seq;
    let changes = [
        ("scope", json!({"id": id, "metadata": {"scope": "team"}})),
        (
            "metadata",
            json!({"id": id, "metadata": {"scope": "team", "k10040": "v"}}),
        ),
        (
            "expires_at",
            json!({"id": id, "expires_at": "2099-01-01T00:00:00Z"}),
        ),
        ("confidence", json!({"id": id, "confidence": 0.25})),
    ];
    for (field, args) in &changes {
        let before = row_state(&sb, &id);
        mcp.ok("memory_update", args);
        assert_ne!(
            row_state(&sb, &id),
            before,
            "{field}: the update changed the row"
        );
        let att = latest(&sb, &id);
        seq += 1;
        assert_eq!(att.seq, seq, "{field}: one new attestation");
        assert_eq!(att.op, OP_UPDATE, "{field}");
        assert_eq!(att.agent_id, AGENT, "{field}");
        assert_ok(&sb.report(), field);
    }
    drop(mcp);

    let raw = [
        (
            "scope",
            "UPDATE memories SET metadata = json_set(metadata, '$.scope', 'org') WHERE id = ?1",
        ),
        (
            "metadata",
            "UPDATE memories SET metadata = json_set(metadata, '$.k10040', 'w') WHERE id = ?1",
        ),
        (
            "expires_at",
            "UPDATE memories SET expires_at = '2098-01-01T00:00:00Z' WHERE id = ?1",
        ),
        (
            "expires_at null",
            "UPDATE memories SET expires_at = NULL WHERE id = ?1",
        ),
        (
            "expires_at empty",
            "UPDATE memories SET expires_at = '' WHERE id = ?1",
        ),
        (
            "confidence",
            "UPDATE memories SET confidence = 0.75 WHERE id = ?1",
        ),
    ];
    let saved = sb
        .conn()
        .query_row(
            "SELECT metadata, expires_at, confidence FROM memories WHERE id = ?1",
            [&id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, f64>(2)?,
                ))
            },
        )
        .expect("saved fields");
    for (field, change) in raw {
        let before = row_state(&sb, &id);
        sb.raw(change, &id);
        assert_unverified(&sb.report(), &id, &format!("raw {field} change"));
        sb.seed_conn()
            .execute(
                "UPDATE memories SET metadata = ?2, expires_at = ?3, confidence = ?4 WHERE id = ?1",
                rusqlite::params![id, saved.0, saved.1, saved.2],
            )
            .expect("restore fields");
        assert_eq!(
            row_state(&sb, &id),
            before,
            "{field}: restored byte for byte"
        );
        assert_ok(&sb.report(), &format!("raw {field} restored"));
    }

    // One canonical byte form: the same object, reordered and spaced.
    let value: serde_json::Value = serde_json::from_str(&saved.0).expect("metadata json");
    let obj = value.as_object().expect("metadata object");
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    keys.reverse();
    let spaced = format!(
        "{{ {} }}",
        keys.iter()
            .map(|k| format!("{} : {}", json!(k), obj[k.as_str()]))
            .collect::<Vec<_>>()
            .join(" , ")
    );
    assert_ne!(spaced, saved.0, "the rewrite differs byte for byte");
    let n = sb
        .seed_conn()
        .execute(
            "UPDATE memories SET metadata = ?2 WHERE id = ?1",
            rusqlite::params![id, spaced],
        )
        .expect("raw metadata rewrite");
    assert_eq!(n, 1, "metadata rewrite changed one row");
    assert_ok(&sb.report(), "metadata rewritten in another byte form");
}

/// A write over a row changed behind the funnel is refused with the exact
/// drift refusal and changes nothing (the anti-laundering check): the funnel
/// never signs over a raw change.
#[test]
fn write_over_a_raw_change_is_refused_exactly_10040() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("attest drift 10040");
    drop(mcp);
    // S3-P0-3 (#10830): mutate a column covered by `#10040` (`SPEC_MEMORIES_V2`)
    // that is NOT in `SignableWriteV2Attrs` (`source`) so the `#10012` v2 seal
    // stays intact and `#10040` fires exact `REFUSE_ROW_DRIFT`.
    sb.raw(
        "UPDATE memories SET source = 'raw-drift-10040' WHERE id = ?1",
        &id,
    );
    let before = row_state(&sb, &id);
    let count = sb.attestation_count();
    let mut mcp = sb.start(&key);
    let (is_error, text) = mcp.call_raw("memory_update", &json!({"id": id, "tags": ["x-10040"]}));
    drop(mcp);
    assert!(is_error, "the write must be refused: {text}");
    assert!(
        text.contains(&refusal(REFUSE_ROW_DRIFT)),
        "exact drift refusal, got: {text}"
    );
    assert_eq!(row_state(&sb, &id), before, "the row is unchanged");
    assert_eq!(sb.attestation_count(), count, "no attestation written");
}

// ---------------------------------------------------------------------------
// C-4: atomic, fail closed
// ---------------------------------------------------------------------------

/// An attestation insert that fails (a persistent trigger raises) refuses
/// the tool call with the exact prefix and the cause, and leaves the base
/// row and the attestation table unchanged.
#[test]
fn injected_attestation_insert_failure_refuses_and_changes_nothing_10040() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("attest inject 10040");
    drop(mcp);
    sb.seed_conn()
        .execute_batch(&format!(
            "CREATE TRIGGER inject_10040 BEFORE INSERT ON row_attestations \
             BEGIN SELECT RAISE(ABORT, '{INJECTED}'); END;"
        ))
        .expect("install the fault");
    let before = row_state(&sb, &id);
    let count = sb.attestation_count();
    let mut mcp = sb.start(&key);
    let (is_error, text) = mcp.call_raw(
        "memory_update",
        &json!({"id": id, "tags": ["inject-10040"]}),
    );
    let (store_error, store_text) = mcp.call_raw(
        "memory_store",
        &json!({"title": "attest inject new 10040", "content": "A body that must never be stored.", "namespace": ATTEST_NS_10040}),
    );
    drop(mcp);
    assert!(is_error, "the update must be refused: {text}");
    assert!(
        text.contains(ROW_ATTEST_REFUSAL_PREFIX) && text.contains(INJECTED),
        "exact prefix and cause, got: {text}"
    );
    assert!(store_error, "the insert must be refused: {store_text}");
    assert!(
        store_text.contains(ROW_ATTEST_REFUSAL_PREFIX) && store_text.contains(INJECTED),
        "exact prefix and cause, got: {store_text}"
    );
    assert_eq!(row_state(&sb, &id), before, "the base row is unchanged");
    assert_eq!(sb.attestation_count(), count, "no attestation written");
    let stored: i64 = sb
        .conn()
        .query_row(
            "SELECT count(*) FROM memories WHERE title = 'attest inject new 10040'",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(stored, 0, "the refused insert stored no row");
    sb.seed_conn()
        .execute_batch("DROP TRIGGER inject_10040;")
        .expect("remove the fault");
    assert_ok(&sb.report(), "after the refused writes");
}

/// A session key that is not the agent's bound key: the server refuses to
/// start with the exact mismatch refusal (stdio MCP), and a key rebound
/// while a session runs makes every later write of that session refuse
/// with the exact row-attestation key refusal. The row and the attestation
/// table stay unchanged in both cells.
#[test]
fn mismatched_session_key_refuses_writes_exactly_10040() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("attest key 10040");
    drop(mcp);
    let other_pub = sb.generate(EXTRA_AGENT);
    let wrong = sb.root.join("wrong.key");
    let bytes = std::fs::read(sb.root.join("keys").join(format!("{EXTRA_AGENT}.priv")))
        .expect("read the other key");
    std::fs::write(&wrong, bytes).expect("write the wrong key file");
    set_mode(&wrong, 0o600);
    let before = row_state(&sb, &id);
    let count = sb.attestation_count();

    // Cell 1: the wrong key at startup.
    let mut cmd = sb.base_command(AGENT, "0");
    cmd.args([
        "--db",
        sb.db().to_str().expect("utf-8 db path"),
        "mcp",
        "--profile",
        "full",
        "--tier",
        "keyword",
    ])
    .env(ENV_KEY_FILE, &wrong)
    .stdin(Stdio::null());
    let out = cmd.output().expect("run mcp");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "the server must refuse to start: {err}"
    );
    assert!(
        err.contains(ai_memory::identity::session_signer::REFUSE_MISMATCH),
        "exact startup refusal, got: {err}"
    );
    assert_eq!(row_state(&sb, &id), before, "startup: the row is unchanged");
    assert_eq!(
        sb.attestation_count(),
        count,
        "startup: no attestation written"
    );

    // Cell 2: the bound key rotates (signed lineage succession) under a
    // running session that still holds the retired key.
    sb.cli_ok(
        AGENT,
        &[
            "identity",
            "enroll-lineage",
            "--agent-id",
            AGENT,
            "--recovery-pubkey",
            &other_pub,
        ],
    );
    let mut mcp = sb.start(&key);
    sb.cli_ok(AGENT, &["identity", "succeed", "--agent-id", AGENT]);
    let rotated = sb.cli_ok(AGENT, &["identity", "export-pub", "--agent-id", AGENT]);
    assert_ne!(rotated, other_pub, "the rotated key is a fresh key");
    let before = row_state(&sb, &id);
    let count = sb.attestation_count();
    let (is_error, text) = mcp.call_raw("memory_update", &json!({"id": id, "priority": 8}));
    drop(mcp);
    assert!(is_error, "the write must be refused: {text}");
    assert!(
        text.contains(&refusal(REFUSE_KEY_MISMATCH)),
        "exact key refusal, got: {text}"
    );
    assert_eq!(row_state(&sb, &id), before, "rebind: the row is unchanged");
    assert_eq!(
        sb.attestation_count(),
        count,
        "rebind: no attestation written"
    );
}

// ---------------------------------------------------------------------------
// C-6 / E-1: migration and baseline
// ---------------------------------------------------------------------------

/// A v102 store (no `row_attestations`) opened by a signed session gets the
/// table, the signed cutovers and one signed `baseline` per memory row: zero
/// unattested rows, the verifier passes, and every #10012 seal is unchanged
/// byte for byte (a baseline is never authorship).
#[test]
fn v102_store_migrates_with_a_baseline_for_every_memory_10040() {
    let sb = Sandbox::new();
    let key = sb.bound_key_file();
    let mut ids = Vec::new();
    for (agent, title) in [
        (AGENT, "legacy own 10040"),
        (OTHER_AGENT, "legacy foreign 10040"),
    ] {
        let out = sb.cli_ok(
            agent,
            &[
                "store",
                "-T",
                title,
                "-c",
                "A legacy body stored before the cutover.",
                "--namespace",
                ATTEST_NS_10040,
                "--json",
            ],
        );
        let v: Value = serde_json::from_str(&out).expect("store json");
        ids.push(v["id"].as_str().expect("id").to_string());
    }
    // #10095: a pre-existing side-table row is baselined too.
    sb.seed_conn()
        .execute(
            "INSERT INTO entity_aliases (entity_id, alias, created_at) \
             VALUES (?1, 'legacy alias 10095', '2026-01-01T00:00:00+00:00')",
            [&ids[0]],
        )
        .expect("seed a legacy side-table row");
    sb.seed_conn()
        .execute_batch(
            "DROP TABLE row_attestations; \
             DELETE FROM sqlite_sequence WHERE name = 'row_attestations'; \
             DELETE FROM schema_version; \
             INSERT INTO schema_version (version) VALUES (102);",
        )
        .expect("roll the store back to v102");
    let seals: Vec<String> = ids.iter().map(|id| seal_state(&sb, id)).collect();
    let total: i64 = sb
        .conn()
        .query_row("SELECT count(*) FROM memories", [], |r| r.get(0))
        .expect("count memories");

    let mut mcp = sb.start(&key);
    mcp.ok("memory_list", &json!({"namespace": ATTEST_NS_10040}));
    drop(mcp);

    let version: i64 = sb
        .conn()
        .query_row("SELECT max(version) FROM schema_version", [], |r| r.get(0))
        .expect("version");
    assert!(
        version >= ai_memory::storage::row_attest::ROW_ATTEST_SCHEMA_VERSION,
        "migrated version {version} must reach at least ROW_ATTEST_SCHEMA_VERSION ({})",
        ai_memory::storage::row_attest::ROW_ATTEST_SCHEMA_VERSION
    );
    let report = sb.report();
    assert_ok(&report, "after the migration");
    let verdict = &report.tables[MEMORIES];
    assert_eq!(
        i64::try_from(verdict.verified).expect("count"),
        total,
        "every memory row verifies"
    );
    assert_eq!(
        report.tables["entity_aliases"].verified, 1,
        "#10095: the side-table row is baselined and verifies"
    );
    for (id, seal) in ids.iter().zip(&seals) {
        let chain = memory_chain(&sb.conn(), id);
        assert_eq!(chain.len(), 1, "{id}: exactly one baseline");
        assert_eq!(chain[0].op, OP_BASELINE, "{id}");
        assert_eq!(
            chain[0].agent_id, AGENT,
            "{id}: signed by the migrating identity"
        );
        assert_eq!(
            &seal_state(&sb, id),
            seal,
            "{id}: seal unchanged byte for byte"
        );
    }
}

// ---------------------------------------------------------------------------
// E-2: chain, rollback and truncation
// ---------------------------------------------------------------------------

fn vacuum_copy(sb: &Sandbox, name: &str) -> PathBuf {
    let path = sb.root.join(name);
    sb.seed_conn()
        .execute("VACUUM INTO ?1", [path.to_str().expect("utf-8")])
        .expect("vacuum into");
    path
}

/// N tag changes leave N + 1 attestations for the row (append retention).
/// Restoring the older tags with their older attestation (newer ones
/// deleted) fails the verifier, and so does truncating only the newest.
#[test]
fn rollback_and_truncation_fail_the_verifier_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest chain 10040");
    let original_tags: String = sb
        .conn()
        .query_row("SELECT tags FROM memories WHERE id = ?1", [&id], |r| {
            r.get(0)
        })
        .expect("tags");
    for i in 0..CHAIN_CHANGES {
        mcp.ok(
            "memory_update",
            &json!({"id": id, "tags": [format!("chain-{i}-10040")]}),
        );
    }
    drop(mcp);
    let chain = memory_chain(&sb.conn(), &id);
    assert_eq!(chain.len(), 4, "one attestation per change");
    assert_ok(&sb.report(), "control");

    // Rollback: older tags + only the first attestation.
    let rolled = vacuum_copy(&sb, "rolled.db");
    let conn = rusqlite::Connection::open(&rolled).expect("open copy");
    conn.execute(
        "UPDATE memories SET tags = ?1 WHERE id = ?2",
        [&original_tags, &id],
    )
    .expect("restore older tags");
    for a in &chain[1..] {
        conn.execute("DELETE FROM row_attestations WHERE id = ?1", [a.id])
            .expect("delete newer attestation");
    }
    let report = sb.report_of(&conn);
    assert_defect(&report, DEFECT_TAIL, "rollback at the tail");

    // Truncation: drop only the newest attestation.
    let cut = vacuum_copy(&sb, "cut.db");
    let conn = rusqlite::Connection::open(&cut).expect("open copy");
    let newest = chain.last().expect("newest");
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [newest.id])
        .expect("delete newest");
    let report = sb.report_of(&conn);
    assert_unverified(&report, &id, "newest attestation truncated");
    assert_defect(&report, DEFECT_TAIL, "newest attestation truncated");
}

/// A rollback that is not at the tail (another row was attested after it)
/// breaks the signed table sequence; the id high-water mark still matches,
/// so this is caught by the chain, not by the tail check.
#[test]
fn rollback_under_a_later_write_breaks_the_table_sequence_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest mid chain 10040");
    let original_tags: String = sb
        .conn()
        .query_row("SELECT tags FROM memories WHERE id = ?1", [&id], |r| {
            r.get(0)
        })
        .expect("tags");
    mcp.ok("memory_update", &json!({"id": id, "tags": ["mid-10040"]}));
    mcp.store("attest later 10040");
    drop(mcp);
    let chain = memory_chain(&sb.conn(), &id);
    assert_eq!(chain.len(), 2, "insert and update");
    let copy = vacuum_copy(&sb, "mid.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute(
        "UPDATE memories SET tags = ?1 WHERE id = ?2",
        [&original_tags, &id],
    )
    .expect("restore older tags");
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [chain[1].id])
        .expect("delete the newer attestation");
    let report = sb.report_of(&conn);
    assert_defect(&report, DEFECT_TABLE_SEQ, "rollback under a later write");
}

/// C-5: deleting a row together with its attestations fails the verifier
/// (the signed table head no longer matches), as does deleting one
/// attestation alone.
#[test]
fn deleting_a_row_with_its_attestations_fails_the_verifier_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest delete 10040");
    mcp.store("attest keep 10040");
    drop(mcp);
    let chain = memory_chain(&sb.conn(), &id);
    let copy = vacuum_copy(&sb, "deleted.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute("DELETE FROM memories WHERE id = ?1", [&id])
        .expect("delete row");
    for a in &chain {
        conn.execute("DELETE FROM row_attestations WHERE id = ?1", [a.id])
            .expect("delete attestation");
    }
    let report = sb.report_of(&conn);
    assert!(
        !report.ok(),
        "a row deleted with its attestations must fail"
    );

    let copy = vacuum_copy(&sb, "att-deleted.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [chain[0].id])
        .expect("delete attestation");
    let report = sb.report_of(&conn);
    assert_unverified(&report, &id, "attestation deleted");
}

/// The child helper [`store_verdict`] re-runs this test binary into.
#[cfg(feature = "sal")]
const STORE_VERDICT_CHILD: &str = "row_attestations_10040::store_verdict_child_10040";
/// Environment the child reads its store copy and memory id from.
#[cfg(feature = "sal")]
const ENV_VERDICT_DB: &str = "ROW_ATTEST_10040_VERDICT_DB";
#[cfg(feature = "sal")]
const ENV_VERDICT_ID: &str = "ROW_ATTEST_10040_VERDICT_ID";
/// The line the child prints its verdict on.
#[cfg(feature = "sal")]
const VERDICT_LINE: &str = "STORE_VERDICT_10040=";

/// `signature_verified` of `MemoryStore::verify` on a copy of the store.
///
/// `MemoryStore::verify` takes its trust anchor from the process key
/// directory (#10086), so it runs in a child copy of this test binary whose
/// environment is the sandbox's (key directory, HOME, no config): the
/// verdict is the sandbox anchor's, and the run never reads or appends the
/// operator's real HOME (umbrella #8175). No process-global environment of
/// this test process is changed.
#[cfg(feature = "sal")]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn store_verdict(sb: &Sandbox, db: &Path, id: &str) -> bool {
    let out = Command::new(std::env::current_exe().expect("test binary path"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sb.root.join("home"))
        .env("XDG_CONFIG_HOME", sb.root.join("home/.config"))
        .env("TMPDIR", &sb.root)
        .env("AI_MEMORY_KEY_DIR", sb.root.join("keys"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(ENV_VERDICT_DB, db)
        .env(ENV_VERDICT_ID, id)
        .args([
            "--exact",
            STORE_VERDICT_CHILD,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run the store-verdict child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "store-verdict child failed: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verdict = stdout
        .lines()
        .find_map(|l| l.split_once(VERDICT_LINE).map(|(_, v)| v))
        .unwrap_or_else(|| panic!("store-verdict child printed no verdict: {stdout}"));
    match verdict.trim() {
        "true" => true,
        "false" => false,
        other => panic!("store-verdict child printed {other:?}"),
    }
}

/// Child half of [`store_verdict`]: run only by it, in the sandbox
/// environment it sets.
#[cfg(feature = "sal")]
#[test]
#[ignore = "child helper of store_verdict; run only with its sandbox environment"]
fn store_verdict_child_10040() {
    use ai_memory::store::CallerContext;
    use ai_memory::store::sqlite::SqliteStore;
    let Some(db) = std::env::var_os(ENV_VERDICT_DB) else {
        // Invoked directly by `cargo test -- --ignored` without the parent
        // sandbox environment; parent callers assert `VERDICT_LINE` on stdout.
        return;
    };
    let id = std::env::var(ENV_VERDICT_ID).expect("store-verdict child: no memory id");
    let store = SqliteStore::open(PathBuf::from(db)).expect("open store copy");
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let verified = rt
        .block_on(store.verify(&CallerContext::for_agent(AGENT), &id))
        .expect("verify")
        .signature_verified;
    println!("{VERDICT_LINE}{verified}");
}

/// NOTICE 4c / E-3: `MemoryStore::verify` on `SQLite` returns the one
/// verifier's verdict. A sealed row with a verifying attestation reports
/// `signature_verified: true`; the same sealed row with its attestation
/// deleted, or with a covered column changed behind the funnel, reports
/// false.
#[cfg(feature = "sal")]
#[test]
fn memory_verify_returns_the_one_verifiers_verdict_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest verify 10040");
    let keep = mcp.store("attest verify keep 10040");
    drop(mcp);
    assert_ok(&sb.report(), "before verify");
    let chain = memory_chain(&sb.conn(), &id);

    let copy = vacuum_copy(&sb, "verify-valid.db");
    assert!(
        store_verdict(&sb, &copy, &id),
        "a valid seal with a valid attestation must report signature_verified"
    );

    let copy = vacuum_copy(&sb, "verify-att-deleted.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [chain[0].id])
        .expect("delete attestation");
    drop(conn);
    assert!(
        !store_verdict(&sb, &copy, &id),
        "a valid seal with a deleted attestation must not report signature_verified"
    );

    let copy = vacuum_copy(&sb, "verify-raw-priority.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute(
        "UPDATE memories SET priority = priority + 1 WHERE id = ?1",
        [&id],
    )
    .expect("raw priority change");
    drop(conn);
    assert!(
        !store_verdict(&sb, &copy, &id),
        "a raw change of a covered column must not report signature_verified"
    );

    // Under S3-P0-4 (`SPEC_MEMORIES_V2`), `title` is covered by BOTH the
    // in-row seal and the row attestation, so a raw title change must fail
    // both the store verifier and `MemoryStore::verify`.
    let copy = vacuum_copy(&sb, "verify-raw-title.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute(
        "UPDATE memories SET title = title || ' (raw)' WHERE id = ?1",
        [&id],
    )
    .expect("raw title change");
    assert_defect(&sb.report_of(&conn), "memories:", "raw title");
    drop(conn);
    assert!(
        !store_verdict(&sb, &copy, &id),
        "a row with a raw title change must not report signature_verified"
    );

    // The seal-only half: `created_at` is under the in-row seal, not the row
    // attestation, so the attestation still verifies and the seal does not.
    let copy = vacuum_copy(&sb, "verify-raw-created-at.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute(
        "UPDATE memories SET created_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
        [&id],
    )
    .expect("raw created_at change");
    assert_ok(&sb.report_of(&conn), "raw created_at");
    drop(conn);
    assert!(
        !store_verdict(&sb, &copy, &id),
        "a row whose seal does not verify must not report signature_verified"
    );

    // Fail closed on a store defect that names another row: the newest
    // attestation (the other memory's insert) is deleted.
    let copy = vacuum_copy(&sb, "verify-other-truncated.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    let newest = memory_chain(&conn, &keep)[0].id;
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [newest])
        .expect("delete the other memory's attestation");
    let report = sb.report_of(&conn);
    assert!(
        !report.ok() && !report.unverified_memories.contains(&id),
        "the defect is not pinned on {id}: {:?}",
        report.defects
    );
    drop(conn);
    assert!(
        !store_verdict(&sb, &copy, &id),
        "any store defect must make every row report signature_verified false"
    );
}

/// The id of the memory row a raw writer inserts in [`drift_10094`].
#[cfg(feature = "sal")]
const RAW_ID_10094: &str = "raw-unattested-10094";

/// #10094: writes no armed connection attested (a covered column changed,
/// a memory row inserted) are pinned on exactly the rows they wrote. The
/// untouched memory still verifies; the written ones do not; the report
/// stays defective and names no store-wide defect.
#[cfg(feature = "sal")]
#[test]
fn unattested_writes_mark_only_the_written_rows_10094() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("drifted 10094");
    let keep = mcp.store("untouched 10094");
    drop(mcp);
    let copy = vacuum_copy(&sb, "drift-10094.db");
    let conn = rusqlite::Connection::open(&copy).expect("open copy");
    conn.execute(
        "UPDATE memories SET priority = priority + 1 WHERE id = ?1",
        [&id],
    )
    .expect("raw priority change");
    // A copy of `keep` under a new id and title, stored columns only.
    let cols: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('memories')")
        .expect("columns")
        .query_map([], |r| r.get(0))
        .expect("columns")
        .collect::<Result<_, _>>()
        .expect("columns");
    let select: Vec<String> = cols
        .iter()
        .map(|c| match c.as_str() {
            "id" => "?1".to_string(),
            "title" => "title || ' raw'".to_string(),
            "sync_seq" => "(SELECT COALESCE(MAX(sync_seq), 0) + 1 FROM memories)".to_string(),
            other => format!("\"{other}\""),
        })
        .collect();
    let sql = format!(
        "INSERT INTO memories ({}) SELECT {} FROM memories WHERE id = ?2",
        cols.iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", "),
        select.join(", ")
    );
    conn.execute(&sql, [RAW_ID_10094, keep.as_str()])
        .expect("raw insert");
    let report = sb.report_of(&conn);
    assert!(!report.ok(), "drift is a defect: {:?}", report.defects);
    let want: std::collections::BTreeSet<String> =
        [id.clone(), RAW_ID_10094.to_string()].into_iter().collect();
    assert_eq!(
        report.unverified_memories, want,
        "exactly the written rows: {:?}",
        report.defects
    );
    drop(conn);
    assert!(
        store_verdict(&sb, &copy, &keep),
        "an untouched memory still reports signature_verified"
    );
    assert!(
        !store_verdict(&sb, &copy, &id),
        "the drifted memory reports signature_verified false"
    );
}

// ---------------------------------------------------------------------------
// C-8: retention bound and overhead budgets of the operational tables
// ---------------------------------------------------------------------------

/// Memories stored before the recall rounds (C-8).
const C8_MEMORIES: usize = 10;
/// `memory_recall` calls per round; two rounds are driven (C-8).
const C8_RECALLS_PER_ROUND: usize = 100;
/// Lease renews timed per session (C-8).
const C8_RENEWS: usize = 100;
/// Rows above the live key count a supersede table may hold: its signed
/// cutover plus at most one delete attestation (`sqlite.rs` keeps only the
/// newest delete of the table).
const C8_SUPERSEDE_EXTRA_ROWS: i64 = 2;
/// Renews made more than a second apart, so each changes the lease row.
const C8_SPACED_RENEWS: usize = 3;
const C8_RENEW_SPACING: std::time::Duration = std::time::Duration::from_millis(1_100);
/// On a loaded host (the unsigned p95 above the budget) the armed p95
/// overhead may be at most this many times the unsigned p95 (#10144).
const C8_LOADED_OVERHEAD_RATIO: u64 = 1;

/// The load-normalised bound of a p95 overhead (#10144): exactly `budget`
/// on a quiet host, where the unsigned p95 is within it; on a loaded host
/// the overhead is bounded by the unsigned call itself times
/// [`C8_LOADED_OVERHEAD_RATIO`]. The primary, counted gate is the lib test
/// `storage::row_attest::tests::recall_cost_10144`.
fn load_normalised_budget(budget: u64, plain_p95: u64) -> u64 {
    budget.max(plain_p95.saturating_mul(C8_LOADED_OVERHEAD_RATIO))
}

fn table_attestations(sb: &Sandbox, table: &str) -> i64 {
    sb.conn()
        .query_row(
            "SELECT count(*) FROM row_attestations WHERE table_name = ?1",
            [table],
            |r| r.get(0),
        )
        .expect("count table attestations")
}

fn live_rows(sb: &Sandbox, table: &str) -> i64 {
    sb.conn()
        .query_row(&format!("SELECT count(*) FROM \"{table}\""), [], |r| {
            r.get(0)
        })
        .expect("count live rows")
}

/// p95 (microseconds) of `n` calls of one tool in each of two sessions; the
/// calls alternate so host load falls on both sessions alike.
fn p95_pair(pair: [(&mut Mcp, &Value); 2], n: usize, tool: &str) -> (u64, u64) {
    let [(a, a_args), (b, b_args)] = pair;
    let mut ta = Vec::with_capacity(n);
    let mut tb = Vec::with_capacity(n);
    let time = |mcp: &mut Mcp, args: &Value| {
        let t0 = std::time::Instant::now();
        mcp.ok(tool, args);
        u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX)
    };
    for _ in 0..n {
        ta.push(time(a, a_args));
        tb.push(time(b, b_args));
    }
    let at = (n * 95).div_ceil(100).saturating_sub(1);
    ta.sort_unstable();
    tb.sort_unstable();
    (ta[at], tb[at])
}

/// Seed `C8_MEMORIES` memories and one acquired lease; returns the lease
/// arguments.
fn c8_seed(mcp: &mut Mcp) -> Value {
    for n in 0..C8_MEMORIES {
        mcp.store(&format!("c8 retention memory {n} 10040"));
    }
    let text = mcp.ok(
        "memory_action_create",
        &json!({"namespace": ATTEST_NS_10040, "kind": "task", "title": "c8 lease action 10040"}),
    );
    let v: Value = serde_json::from_str(&text).expect("action json");
    let act = v["id"].as_str().expect("action id").to_string();
    let lease = json!({"action_id": act, "holder": AGENT});
    mcp.ok("memory_lease_acquire", &lease);
    lease
}

/// C-8: the supersede rule keeps the attestation rows of `recall_observations`
/// and `leases` at the live key count (plus the cutover and one delete): a
/// lease renewed `C8_RENEWS` times keeps one attestation, and a round of
/// recalls adds no more than `MAX_ATTESTATIONS_PER_10K_RECALLS` per 10,000;
/// the two p95 overhead budgets (signed session minus an unsigned one) hold,
/// load-normalised by [`load_normalised_budget`] (#10144).
#[test]
fn operational_tables_supersede_and_stay_in_budget_10040() {
    use ai_memory::storage::row_attest::{
        LEASE_RENEW_ATTEST_P95_BUDGET_US, MAX_ATTESTATIONS_PER_10K_RECALLS,
        RECALL_ATTEST_P95_BUDGET_US,
    };
    let (sb, _key, mut mcp) = armed();
    let plain = Sandbox::new();
    let mut unsigned = plain.start_unsigned();
    let lease = c8_seed(&mut mcp);
    let plain_lease = c8_seed(&mut unsigned);
    let recall = json!({"context": "retention memory", "namespace": ATTEST_NS_10040, "limit": 10});
    let (armed_recall, plain_recall) = p95_pair(
        [(&mut mcp, &recall), (&mut unsigned, &recall)],
        C8_RECALLS_PER_ROUND,
        "memory_recall",
    );
    let (armed_renew, plain_renew) = p95_pair(
        [(&mut mcp, &lease), (&mut unsigned, &plain_lease)],
        C8_RENEWS,
        "memory_lease_renew",
    );
    drop(unsigned);
    // Lease times have second resolution: space a few renews so each one
    // changes the row and writes an attestation.
    for _ in 0..C8_SPACED_RENEWS {
        std::thread::sleep(C8_RENEW_SPACING);
        mcp.ok("memory_lease_renew", &lease);
    }
    let obs = "recall_observations";
    let after_one = table_attestations(&sb, obs);
    for _ in 0..C8_RECALLS_PER_ROUND {
        mcp.ok("memory_recall", &recall);
    }
    let after_two = table_attestations(&sb, obs);
    assert_ok(&sb.report(), "after the recall rounds");
    let live = live_rows(&sb, obs);
    assert!(live > 0, "the recalls wrote observations");
    // Each recall writes one observation per returned memory (a new key per
    // recall id), so attestations grow by at most the live rows it adds.
    assert!(
        after_two <= live + C8_SUPERSEDE_EXTRA_ROWS,
        "{obs}: {after_two} attestations for {live} live rows"
    );
    let added = u64::try_from(after_two - after_one).expect("non-negative growth");
    let rounds = u64::try_from(C8_RECALLS_PER_ROUND).expect("round size");
    assert!(
        added * 10_000 <= MAX_ATTESTATIONS_PER_10K_RECALLS * rounds,
        "{added} attestation rows per {rounds} recalls exceed {MAX_ATTESTATIONS_PER_10K_RECALLS} per 10,000"
    );
    let leases = table_attestations(&sb, "leases");
    // The per-row sequence counts every attestation ever written for the
    // lease key, so the spaced renews were each attested.
    let lease_seq = read_attestations(&sb.conn())
        .expect("read attestations")
        .iter()
        .filter(|a| a.table == "leases" && !a.row_key.is_empty())
        .map(|a| a.seq)
        .max()
        .expect("the lease has an attestation");
    assert!(
        lease_seq > i64::try_from(C8_SPACED_RENEWS).expect("renews"),
        "the spaced renews were attested (latest seq {lease_seq})"
    );
    assert!(
        leases <= live_rows(&sb, "leases") + C8_SUPERSEDE_EXTRA_ROWS,
        "leases: {leases} attestations after {C8_RENEWS} renews"
    );
    drop(mcp);
    let recall_over = armed_recall.saturating_sub(plain_recall);
    let renew_over = armed_renew.saturating_sub(plain_renew);
    let recall_bound = load_normalised_budget(RECALL_ATTEST_P95_BUDGET_US, plain_recall);
    let renew_bound = load_normalised_budget(LEASE_RENEW_ATTEST_P95_BUDGET_US, plain_renew);
    assert!(
        recall_over <= recall_bound,
        "memory_recall p95 overhead {recall_over}us over {recall_bound}us \
         (budget {RECALL_ATTEST_P95_BUDGET_US}us; armed {armed_recall}us, unsigned {plain_recall}us)"
    );
    assert!(
        renew_over <= renew_bound,
        "lease renew p95 overhead {renew_over}us over {renew_bound}us \
         (budget {LEASE_RENEW_ATTEST_P95_BUDGET_US}us; armed {armed_renew}us, unsigned {plain_renew}us)"
    );
    eprintln!(
        "c8: recall p95 armed {armed_recall}us unsigned {plain_recall}us; \
         renew p95 armed {armed_renew}us unsigned {plain_renew}us; \
         {obs} attestations {after_two} for {live} live rows"
    );
}

// ---------------------------------------------------------------------------
// C-3: additive columns
// ---------------------------------------------------------------------------

/// A nullable column added to an attested table keeps every prior
/// attestation verifying (the digest covers the named columns only).
#[test]
fn nullable_column_add_keeps_attestations_verifying_10040() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("attest column 10040");
    drop(mcp);
    sb.seed_conn()
        .execute_batch("ALTER TABLE memories ADD COLUMN extra_10040 TEXT;")
        .expect("add a nullable column");
    assert_ok(&sb.report(), "after the column add");
    let mut mcp = sb.start(&key);
    mcp.ok("memory_update", &json!({"id": id, "priority": 7}));
    drop(mcp);
    assert_ok(&sb.report(), "a write after the column add");
}

// ---------------------------------------------------------------------------
// E-4: the acting agent, not the owner
// ---------------------------------------------------------------------------

/// A promote on an unsigned (legacy `claimed`) row and on a foreign row
/// names the PROMOTER in the attestation and leaves the #10012 seal bytes
/// unchanged.
#[test]
fn promote_on_unsigned_and_foreign_rows_names_the_promoter_10040() {
    let sb = Sandbox::new();
    let key = sb.bound_key_file();
    let mut ids = Vec::new();
    for (agent, title) in [(AGENT, "unsigned 10040"), (OTHER_AGENT, "foreign 10040")] {
        let out = sb.cli_ok(
            agent,
            &[
                "store",
                "-T",
                title,
                "-c",
                "A body stored with no session signer.",
                "--namespace",
                ATTEST_NS_10040,
                "--tier",
                "mid",
                "--json",
            ],
        );
        let v: Value = serde_json::from_str(&out).expect("store json");
        ids.push(v["id"].as_str().expect("id").to_string());
    }
    let (unsigned, foreign) = (&ids[0], &ids[1]);
    let mut mcp = sb.start(&key);
    assert_eq!(
        latest(&sb, unsigned).op,
        OP_BASELINE,
        "a pre-cutover row starts at its baseline"
    );
    for (tool, args) in [
        (
            "memory_promote",
            json!({"id": unsigned, "target_tier": "long"}),
        ),
        (
            "memory_update",
            json!({"id": unsigned, "tags": ["promoted-10040"]}),
        ),
    ] {
        let seal = seal_state(&sb, unsigned);
        let before = latest(&sb, unsigned);
        mcp.ok(tool, &args);
        let after = latest(&sb, unsigned);
        assert_eq!(after.seq, before.seq + 1, "{tool}: one new attestation");
        assert_eq!(after.agent_id, AGENT, "{tool}: names the acting agent");
        assert_eq!(
            seal_state(&sb, unsigned),
            seal,
            "{tool}: seal bytes unchanged"
        );
    }
    // A foreign row: the ownership gate refuses before any write, so the row
    // and its attestation chain stay exactly as they were.
    for (tool, args) in [
        (
            "memory_promote",
            json!({"id": foreign, "target_tier": "long"}),
        ),
        (
            "memory_update",
            json!({"id": foreign, "tags": ["foreign-10040"]}),
        ),
    ] {
        let before = row_state(&sb, foreign);
        let chain = memory_chain(&sb.conn(), foreign).len();
        let (is_error, text) = mcp.call_raw(tool, &args);
        assert!(is_error, "{tool} on a foreign row must be refused: {text}");
        assert!(
            text.contains(NOT_OWNER),
            "{tool}: exact refusal, got: {text}"
        );
        assert_eq!(row_state(&sb, foreign), before, "{tool}: row unchanged");
        assert_eq!(
            memory_chain(&sb.conn(), foreign).len(),
            chain,
            "{tool}: no attestation"
        );
    }
    drop(mcp);
    assert_ok(&sb.report(), "after the promotes");
}

// ---------------------------------------------------------------------------
// C-7 / E-6: backup and restore
// ---------------------------------------------------------------------------

fn snapshot_in(dir: &Path) -> PathBuf {
    let mut dbs: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("backup dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "db"))
        .collect();
    assert_eq!(dbs.len(), 1, "one snapshot in {}: {dbs:?}", dir.display());
    dbs.remove(0)
}

fn restore(sb: &Sandbox, from: &Path) -> Output {
    let snapshot = snapshot_in(from);
    let id = snapshot
        .file_stem()
        .and_then(|s| s.to_str())
        .expect("snapshot id");
    sb.cli(
        AGENT,
        &[
            "restore",
            "--from",
            from.to_str().expect("utf-8"),
            "--snapshot",
            id,
            "--skip-verify",
            "--yes",
        ],
    )
}

/// A backup of an attested store restores and verifies; a snapshot with no
/// `row_attestations` table, or with one attestation removed, is refused
/// with the exact reason and the live store stays as it was.
#[test]
fn backup_restore_round_trip_and_catalog_ratchet_10040() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest backup 10040");
    mcp.ok(
        "memory_update",
        &json!({"id": id, "tags": ["backup-10040"]}),
    );
    drop(mcp);
    assert_ok(&sb.report(), "before the backup");

    let mut dirs = Vec::new();
    for name in ["good", "missing", "cut"] {
        let dir = sb.root.join(format!("backups-{name}"));
        sb.cli_ok(AGENT, &["backup", "--to", dir.to_str().expect("utf-8")]);
        dirs.push(dir);
    }
    let missing = snapshot_in(&dirs[1]);
    rusqlite::Connection::open(&missing)
        .expect("open snapshot")
        .execute_batch("DROP TABLE row_attestations;")
        .expect("drop the table");
    let cut = snapshot_in(&dirs[2]);
    let first = memory_chain(&sb.conn(), &id)[0].id;
    rusqlite::Connection::open(&cut)
        .expect("open snapshot")
        .execute("DELETE FROM row_attestations WHERE id = ?1", [first])
        .expect("delete attestation");

    let live_before = row_state(&sb, &id);
    for (dir, why) in [
        (&dirs[1], "it has no row_attestations table"),
        (&dirs[2], "its row attestations do not verify"),
    ] {
        let out = restore(&sb, dir);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{why}: restore must refuse: {err}");
        assert!(
            err.contains(&format!("{SNAPSHOT_REFUSAL_PREFIX} {why}")),
            "exact reason {why}, got: {err}"
        );
        assert_eq!(
            row_state(&sb, &id),
            live_before,
            "{why}: live store unchanged"
        );
    }

    // Change the live row, then restore the good snapshot over it.
    sb.raw("UPDATE memories SET priority = 1 WHERE id = ?1", &id);
    let out = restore(&sb, &dirs[0]);
    assert!(
        out.status.success(),
        "good restore: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(row_state(&sb, &id), live_before, "restored byte for byte");
    assert_ok(&sb.report(), "after the restore");
}

// ---------------------------------------------------------------------------
// #10086 A-1: the trust anchor is outside the database
// ---------------------------------------------------------------------------

/// Delta of one table's accumulator when a row digest changes.
fn acc_delta(
    delta: &[u8; 32],
    table: &str,
    key: &[u8],
    old: &[u8; 32],
    new: &[u8; 32],
) -> [u8; 32] {
    let d = acc_add(delta, &acc_term(table, key, new));
    acc_sub(&d, &acc_term(table, key, old))
}

/// The direct file writer of the threat model with its own key: rebinds the
/// agent's key in the `_agents` row of the database, then rewrites every
/// attestation so the whole log chains, accumulates and verifies against
/// that rebound key (live row digests, table accumulators, prior digests,
/// key ids and signatures). It holds no key the anchor trusts.
fn forge_with_rebound_db_key(conn: &rusqlite::Connection, attacker: &ed25519_dalek::SigningKey) {
    let rebound = ai_memory::identity::keypair::encode_public_base64(&attacker.verifying_key());
    let n = conn
        .execute(
            "UPDATE agent_pubkey_history SET pubkey_b64 = ?1 \
             WHERE agent_id = ?2 AND superseded_at IS NULL",
            [rebound.as_str(), AGENT],
        )
        .expect("rebind the key history row");
    assert_eq!(n, 1, "one open history row rebound");
    let n = conn
        .execute(
            "UPDATE memories SET metadata = json_set(metadata, '$.agent_pubkey', ?1), \
             content = json_set(content, '$.agent_pubkey', ?1) \
             WHERE namespace = '_agents' AND title = ?2",
            [
                rebound.as_str(),
                &ai_memory::models::agent_registration_title(AGENT),
            ],
        )
        .expect("rebind the in-database key");
    assert_eq!(n, 1, "one _agents row rebound");
    let mut live: BTreeMap<(String, Vec<u8>), [u8; 32]> = BTreeMap::new();
    for spec in TABLES {
        for cells in read_rows(conn, spec).expect("live rows") {
            live.insert(
                (spec.table.to_string(), encode_key(spec, &cells)),
                row_digest(&CanonicalRow::parse(spec, &cells).expect("canonical row")),
            );
        }
    }
    let atts = read_attestations(conn).expect("attestations");
    let mut latest: BTreeMap<(String, Vec<u8>), i64> = BTreeMap::new();
    for a in atts.iter().filter(|a| a.row_digest.is_some()) {
        latest.insert((a.table.clone(), a.row_key.clone()), a.id);
    }
    let mut delta: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut renamed: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let key_id = key_id_of(&attacker.verifying_key());
    for mut a in atts {
        let k = (a.table.clone(), a.row_key.clone());
        if latest.get(&k) == Some(&a.id)
            && let (Some(old), Some(new)) = (a.row_digest.clone(), live.get(&k))
            && old.as_slice() != new.as_slice()
        {
            let old: [u8; 32] = old.as_slice().try_into().expect("32-byte digest");
            let d = delta.entry(a.table.clone()).or_insert([0_u8; 32]);
            *d = acc_delta(d, &a.table, &a.row_key, &old, new);
            a.row_digest = Some(new.to_vec());
        }
        if let Some(d) = delta.get(&a.table) {
            let acc: [u8; 32] = a.table_acc.as_slice().try_into().expect("32-byte acc");
            a.table_acc = acc_add(&acc, d).to_vec();
        }
        if let Some(p) = renamed.get(&a.prior_digest) {
            a.prior_digest = p.clone();
        }
        let old_digest = a.attestation_digest.clone();
        a.key_id.clone_from(&key_id);
        sign(&mut a, attacker);
        renamed.insert(old_digest, a.attestation_digest.clone());
        conn.execute(
            "UPDATE row_attestations SET row_digest = ?1, table_acc = ?2, prior_digest = ?3, \
             key_id = ?4, signature = ?5, attestation_digest = ?6 WHERE id = ?7",
            rusqlite::params![
                a.row_digest,
                a.table_acc,
                a.prior_digest,
                a.key_id,
                a.signature,
                a.attestation_digest,
                a.id
            ],
        )
        .expect("rewrite attestation");
    }
}

/// A-1 (#10086, 3-agent vote (71472661) V2-ROW-ATTEST-ANCHOR): a raw
/// rebind of the agent's key inside the database plus a fully re-chained,
/// re-signed attestation log is a defect. The verifier's key comes from the
/// key directory, so the forged key is not trusted, whatever the database
/// says about it.
#[test]
fn rebound_db_key_with_forged_chain_is_a_defect_10086() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("anchor forge 10086");
    drop(mcp);
    assert_ok(&sb.report(), "control");
    let forged = vacuum_copy(&sb, "forged.db");
    let conn = rusqlite::Connection::open(&forged).expect("open copy");
    let attacker = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
    conn.execute(
        "UPDATE memories SET content = 'forged 10086' WHERE id = ?1",
        [&id],
    )
    .expect("forge the content");
    forge_with_rebound_db_key(&conn, &attacker);
    let report = sb.report_of(&conn);
    let attacker_id = key_id_of(&attacker.verifying_key());
    let needle = format!("key_id {attacker_id} of agent {AGENT} is not in the trust anchor");
    assert!(
        report.defects.iter().any(|d| d.contains(&needle)),
        "expected {needle:?}, got {:?}",
        report.defects
    );
    assert!(!report.ok(), "a forged store is never clean");
}

/// A-8 (3-agent vote (71472661)): when anchored, a cutover watermark whose
/// signature was stripped by a direct writer is a defect, and the next arm
/// refuses to sign it again (re-signing would bless the tampered state).
#[test]
fn stripped_cutover_signature_is_never_re_signed_at_arm_10086() {
    let (sb, key, mut mcp) = armed();
    mcp.store("strip cutover 10086");
    drop(mcp);
    assert_ok(&sb.report(), "control");
    let conn = sb.seed_conn();
    let cut: i64 = conn
        .query_row(
            "SELECT id FROM row_attestations WHERE op = 'cutover' AND table_name = 'memories'",
            [],
            |r| r.get(0),
        )
        .expect("memories cutover");
    conn.execute(
        "UPDATE row_attestations SET signature = NULL WHERE id = ?1",
        [cut],
    )
    .expect("strip the cutover signature");
    drop(conn);
    let needle = format!("memories: attestation {cut} (memories) is unsigned");
    assert_defect(&sb.report(), &needle, "stripped");

    let mut cmd = sb.base_command(AGENT, "0");
    cmd.args([
        "--db",
        sb.db().to_str().expect("utf-8 db path"),
        "mcp",
        "--profile",
        "full",
        "--tier",
        "keyword",
    ])
    .env(ENV_KEY_FILE, &key)
    .stdin(Stdio::null());
    let out = cmd.output().expect("run mcp");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the arm must refuse: {err}");
    assert!(
        err.contains(REFUSE_STRIPPED_CUTOVER),
        "exact arm refusal, got: {err}"
    );
    let sig: Option<Vec<u8>> = sb
        .conn()
        .query_row(
            "SELECT signature FROM row_attestations WHERE id = ?1",
            [cut],
            |r| r.get(0),
        )
        .expect("cutover row");
    assert_eq!(sig, None, "the stripped cutover is never signed again");
    assert_defect(&sb.report(), &needle, "after the refused arm");
}

// ---------------------------------------------------------------------------
// #10088 / #10087 (class B): no signed element can be removed, replayed or
// rolled back unseen; the anchor, not the file, says what must be signed
// ---------------------------------------------------------------------------

/// The arm refusal when the anchor's seal says this database was armed and
/// the file holds an unsigned cutover (#10088 b, c).
const ARM_SEALED_UNSIGNED: &str = "the trust anchor records this database as armed";
/// The defect when the newest attestation id is below the anchored seal.
const DEFECT_ROLLED_BACK: &str = "row_attestations rolled back below the anchored seal";
/// The defect suffix when a table's newest table sequence is below the seal.
const DEFECT_HEAD_ROLLED_BACK: &str = "table sequence rolled back below the anchored seal";
/// Tags a direct file writer plants.
const TAMPERED_TAGS: &str = "[\"tampered-10088\"]";
/// Make the attestations of `conn` look like a store no signer ever armed:
/// every signed row but the cutovers and the store row deleted, every
/// cutover unsigned with no signer named, and a new store identity.
const MAKE_PRISTINE_SQL: &str = "DELETE FROM row_attestations WHERE op NOT IN ('cutover', 'store'); \
     UPDATE row_attestations SET signature = NULL, agent_id = '', key_id = '' WHERE op = 'cutover'; \
     UPDATE row_attestations SET store_id = 'forged-store-10088';";

/// One arming process on the sandbox store: the `mcp` server with the bound
/// key and no input, which arms at open and exits.
fn run_arm(sb: &Sandbox, key: &Path) -> Output {
    let mut cmd = sb.base_command(AGENT, "0");
    cmd.args([
        "--db",
        sb.db().to_str().expect("utf-8 db path"),
        "mcp",
        "--profile",
        "full",
        "--tier",
        "keyword",
    ])
    .env(ENV_KEY_FILE, key)
    .stdin(Stdio::null());
    cmd.output().expect("run mcp")
}

fn arm_ok(sb: &Sandbox, key: &Path) {
    let out = run_arm(sb, key);
    assert!(
        out.status.success(),
        "arm: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn tags_of(sb: &Sandbox, id: &str) -> String {
    sb.conn()
        .query_row("SELECT tags FROM memories WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("tags")
}

fn max_attestation_id(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("SELECT MAX(id) FROM row_attestations", [], |r| r.get(0))
        .expect("max id")
}

/// #10088 (a), from the attacker's side: a snapshot of an armed store is
/// tampered and its cutover signature removed (or the whole catalog made to
/// look never armed); restoring it is refused with the exact reason and the
/// live store is unchanged.
#[test]
fn stripped_cutover_snapshot_is_never_restored_10088() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("strip snapshot 10088");
    drop(mcp);
    assert_ok(&sb.report(), "control");
    let mut dirs = Vec::new();
    for name in ["strip", "pristine"] {
        let dir = sb.root.join(format!("backups-{name}-10088"));
        sb.cli_ok(AGENT, &["backup", "--to", dir.to_str().expect("utf-8")]);
        dirs.push(dir);
    }
    let strip = rusqlite::Connection::open(snapshot_in(&dirs[0])).expect("open snapshot");
    strip
        .execute(
            "UPDATE memories SET tags = ?1 WHERE id = ?2",
            [TAMPERED_TAGS, &id],
        )
        .expect("tamper");
    strip
        .execute(
            "UPDATE row_attestations SET signature = NULL \
             WHERE op = 'cutover' AND table_name = 'memories'",
            [],
        )
        .expect("strip the cutover signature");
    drop(strip);
    let pristine = rusqlite::Connection::open(snapshot_in(&dirs[1])).expect("open snapshot");
    pristine
        .execute(
            "UPDATE memories SET tags = ?1 WHERE id = ?2",
            [TAMPERED_TAGS, &id],
        )
        .expect("tamper");
    pristine
        .execute_batch(MAKE_PRISTINE_SQL)
        .expect("make the snapshot look never armed");
    drop(pristine);

    let live_before = row_state(&sb, &id);
    for (dir, label) in [
        (&dirs[0], "cutover signature removed"),
        (&dirs[1], "pristine"),
    ] {
        let out = restore(&sb, dir);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{label}: restore must refuse: {err}");
        assert!(
            err.contains(&format!(
                "{SNAPSHOT_REFUSAL_PREFIX} its row attestations do not verify"
            )),
            "{label}: exact reason, got: {err}"
        );
        assert_eq!(row_state(&sb, &id), live_before, "{label}: live unchanged");
    }
    assert_ok(&sb.report(), "after the refused restores");
}

/// #10088 (b, c), from the attacker's side: the live file of an armed store
/// is tampered and made to look never armed (signed rows deleted, cutovers
/// unsigned, a new store identity). The next arm refuses with the exact
/// reason and signs nothing: no cutover and no baseline over the tampered
/// state.
#[test]
fn pristine_downgrade_of_an_armed_store_is_never_signed_at_arm_10088() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("pristine downgrade 10088");
    drop(mcp);
    assert_ok(&sb.report(), "control");
    let conn = sb.seed_conn();
    conn.execute(
        "UPDATE memories SET tags = ?1 WHERE id = ?2",
        [TAMPERED_TAGS, &id],
    )
    .expect("tamper");
    conn.execute_batch(MAKE_PRISTINE_SQL)
        .expect("make the store look never armed");
    let before: i64 = conn
        .query_row("SELECT COUNT(*) FROM row_attestations", [], |r| r.get(0))
        .expect("count");
    drop(conn);

    let out = run_arm(&sb, &key);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the arm must refuse: {err}");
    assert!(
        err.contains(ARM_SEALED_UNSIGNED),
        "exact arm refusal, got: {err}"
    );
    let (count, signed): (i64, i64) = sb
        .conn()
        .query_row(
            "SELECT COUNT(*), COUNT(signature) FROM row_attestations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("counts");
    assert_eq!(count, before, "the refused arm wrote no attestation");
    assert_eq!(signed, 0, "the refused arm signed nothing");
    assert!(!sb.report().ok(), "the downgraded store never verifies");
}

/// #10093, from the attacker's side: the live file of an armed store is
/// tampered, the attestation side table is dropped and the schema stamped
/// back below v103, so the next open re-runs the v103 migration and mints a
/// fresh store identity over the tampered rows. The anchored seal still
/// records the store as armed: the arm refuses with the exact reason, no
/// cutover or baseline is signed, and the store never verifies.
#[test]
fn dropped_side_table_and_lowered_schema_are_never_re_minted_10093() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("re-mint 10093");
    drop(mcp);
    assert_ok(&sb.report(), "control");
    sb.seed_conn()
        .execute_batch(&format!(
            "UPDATE memories SET tags = '{TAMPERED_TAGS}' WHERE id = '{id}'; \
             DROP TABLE row_attestations; \
             DELETE FROM sqlite_sequence WHERE name = 'row_attestations'; \
             DELETE FROM schema_version; \
             INSERT INTO schema_version (version) VALUES (102);"
        ))
        .expect("tamper, drop the side table and lower the schema");

    let out = run_arm(&sb, &key);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the arm must refuse: {err}");
    assert!(
        err.contains(ARM_SEALED_UNSIGNED),
        "exact arm refusal, got: {err}"
    );
    let signed: i64 = sb
        .conn()
        .query_row("SELECT COUNT(signature) FROM row_attestations", [], |r| {
            r.get(0)
        })
        .unwrap_or(0);
    assert_eq!(signed, 0, "the refused arm signed nothing");
    assert!(!sb.report().ok(), "the re-minted store never verifies");
}

/// #10087, from the attacker's side: the newest change is rolled back with
/// its attestation and `sqlite_sequence` lowered to match, so the file is
/// self-consistent. The anchored seal still records the higher mark.
#[test]
fn counter_rolled_back_is_a_defect_10087() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("counter rollback 10087");
    let original = tags_of(&sb, &id);
    mcp.ok(
        "memory_update",
        &json!({"id": id, "tags": ["counter-10087"]}),
    );
    drop(mcp);
    arm_ok(&sb, &key);
    assert_ok(&sb.report(), "control");
    let newest = memory_chain(&sb.conn(), &id).last().expect("newest").id;
    let conn = sb.seed_conn();
    assert_eq!(max_attestation_id(&conn), newest, "the update is the tail");
    conn.execute(
        "UPDATE memories SET tags = ?1 WHERE id = ?2",
        [&original, &id],
    )
    .expect("restore older tags");
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [newest])
        .expect("delete the newest attestation");
    conn.execute(
        "UPDATE sqlite_sequence SET seq = (SELECT MAX(id) FROM row_attestations) \
         WHERE name = 'row_attestations'",
        [],
    )
    .expect("lower the counter");
    drop(conn);
    assert_defect(&sb.report(), DEFECT_ROLLED_BACK, "counter rolled back");
}

/// #10087: a table's newest change rolled back under a later write to
/// another table (the id counter and the other table are untouched) is a
/// defect against the anchored per-table head.
#[test]
fn table_head_rolled_back_under_another_tables_write_is_a_defect_10087() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("head rollback 10087");
    let original = tags_of(&sb, &id);
    mcp.ok("memory_update", &json!({"id": id, "tags": ["head-10087"]}));
    mcp.ok(
        "memory_action_create",
        &json!({"namespace": ATTEST_NS_10040, "kind": "task", "title": "head rollback action 10087"}),
    );
    drop(mcp);
    arm_ok(&sb, &key);
    assert_ok(&sb.report(), "control");
    let update = memory_chain(&sb.conn(), &id).last().expect("update").id;
    let conn = sb.seed_conn();
    let memories_tail: i64 = conn
        .query_row(
            "SELECT id FROM row_attestations WHERE table_name = 'memories' \
             ORDER BY table_seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("memories tail");
    assert_eq!(memories_tail, update, "the update is the memories head");
    assert!(
        max_attestation_id(&conn) > update,
        "another table was attested after the update"
    );
    conn.execute(
        "UPDATE memories SET tags = ?1 WHERE id = ?2",
        [&original, &id],
    )
    .expect("restore older tags");
    conn.execute("DELETE FROM row_attestations WHERE id = ?1", [update])
        .expect("delete the update attestation");
    drop(conn);
    assert_defect(
        &sb.report(),
        &format!("memories: {DEFECT_HEAD_ROLLED_BACK}"),
        "memories head rolled back",
    );
}

/// #10087, from the attacker's side: a superseded lease attestation, saved
/// before the renew, is replayed with the lease row it signed after the
/// renew's attestation is deleted. Every signature verifies and the
/// supersede sequence still increases; the anchored per-table head does not
/// move back.
#[test]
fn replayed_superseded_attestation_is_a_defect_10087() {
    let (sb, key, mut mcp) = armed();
    let text = mcp.ok(
        "memory_action_create",
        &json!({"namespace": ATTEST_NS_10040, "kind": "task", "title": "replay lease action 10087"}),
    );
    let v: Value = serde_json::from_str(&text).expect("action json");
    let lease = json!({"action_id": v["id"].as_str().expect("action id"), "holder": AGENT});
    mcp.ok("memory_lease_acquire", &lease);
    drop(mcp);
    sb.seed_conn()
        .execute_batch(
            "CREATE TABLE saved_lease_10087 AS SELECT * FROM leases; \
             CREATE TABLE saved_att_10087 AS SELECT * FROM row_attestations \
             WHERE table_name = 'leases' AND op <> 'cutover';",
        )
        .expect("save the acquired lease and its attestation");
    // Renews made more than a second apart change the lease row.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut mcp = sb.start(&key);
    mcp.ok("memory_lease_renew", &lease);
    drop(mcp);
    arm_ok(&sb, &key);
    assert_ok(&sb.report(), "control");
    sb.seed_conn()
        .execute_batch(
            "DELETE FROM row_attestations WHERE table_name = 'leases' AND op <> 'cutover'; \
             INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, \
             prior_digest, agent_id, key_id, attested_at, format_version, covered_columns, \
             store_id, table_seq, table_acc, signature, attestation_digest) \
             SELECT table_name, row_key, seq, op, row_digest, prior_digest, agent_id, key_id, \
             attested_at, format_version, covered_columns, store_id, table_seq, table_acc, \
             signature, attestation_digest FROM saved_att_10087; \
             DELETE FROM leases; INSERT INTO leases SELECT * FROM saved_lease_10087; \
             DROP TABLE saved_att_10087; DROP TABLE saved_lease_10087;",
        )
        .expect("replay the superseded attestation");
    assert_defect(
        &sb.report(),
        &format!("leases: {DEFECT_HEAD_ROLLED_BACK}"),
        "superseded attestation replayed",
    );
}

// ---------------------------------------------------------------------------
// #10092 (class C): the digest covers the bytes the product acts on
// ---------------------------------------------------------------------------

/// The scope the forged first key carries (`SQLite` reads the first one).
const DUP_SCOPE: &str = "org";
/// The exact defect and refusal reason for a duplicated `scope` key.
const NON_CANONICAL_SCOPE: &str =
    "memories.metadata is not canonical: duplicate JSON key \"scope\"";

/// #10092, from the attacker's side: a direct file write prepends a second
/// `scope` key to an attested memory's metadata. `SQLite` (and so
/// visibility) reads the first key; a last-key-wins parse would keep the
/// attested digest. The verifier reports the exact defect and the memory as
/// unverified, and the next write over the row is refused with the exact
/// reason and changes nothing.
#[test]
fn duplicate_key_that_changes_scope_is_refused_and_a_defect_10092() {
    let (sb, key, mut mcp) = armed();
    let id = mcp.store("attest duplicate key 10092");
    mcp.ok(
        "memory_update",
        &json!({"id": id, "metadata": {"scope": "team"}}),
    );
    drop(mcp);
    assert_ok(&sb.report(), "control");
    let stored: String = sb
        .conn()
        .query_row("SELECT metadata FROM memories WHERE id = ?1", [&id], |r| {
            r.get(0)
        })
        .expect("metadata");
    let body = stored.strip_prefix('{').expect("metadata is an object");
    let forged = format!("{{\"scope\":\"{DUP_SCOPE}\",{body}");
    let n = sb
        .seed_conn()
        .execute(
            "UPDATE memories SET metadata = ?1 WHERE id = ?2",
            [&forged, &id],
        )
        .expect("raw write");
    assert_eq!(n, 1, "one row forged");
    let read: String = sb
        .conn()
        .query_row(
            "SELECT json_extract(metadata, '$.scope') FROM memories WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .expect("scope");
    assert_eq!(read, DUP_SCOPE, "the product reads the forged scope");

    let report = sb.report();
    assert_defect(&report, NON_CANONICAL_SCOPE, "duplicate key at verify");
    assert_unverified(&report, &id, "duplicate key at verify");

    let before = row_state(&sb, &id);
    let count = sb.attestation_count();
    let mut mcp = sb.start(&key);
    let (is_error, text) = mcp.call_raw("memory_update", &json!({"id": id, "tags": ["dup-10092"]}));
    drop(mcp);
    assert!(is_error, "the write must be refused: {text}");
    assert!(
        text.contains(&refusal(NON_CANONICAL_SCOPE)),
        "exact refusal, got: {text}"
    );
    assert_eq!(row_state(&sb, &id), before, "the row is unchanged");
    assert_eq!(sb.attestation_count(), count, "no attestation written");
}

// ---------------------------------------------------------------------------
// #10089: key rotation keeps history verifiable (A-6, A-7)
// ---------------------------------------------------------------------------

/// Unix second the class-D test moves the retired key's window end to: before
/// any attestation the test writes, so every one of them is out of range.
const EARLY_ARCHIVE_TS: i64 = 1;

/// The retired-key archives of `AGENT` in the sandbox key directory.
fn retired_archives(sb: &Sandbox) -> Vec<PathBuf> {
    let prefix = format!("{AGENT}.pub.");
    let mut found: Vec<PathBuf> = std::fs::read_dir(sb.root.join("keys"))
        .expect("read the key dir")
        .map(|e| e.expect("key dir entry").path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect();
    found.sort();
    found
}

/// A 0600 session key file holding `AGENT`'s CURRENT private key.
fn current_key_file(sb: &Sandbox, name: &str) -> PathBuf {
    let bytes = std::fs::read(sb.root.join("keys").join(format!("{AGENT}.priv")))
        .expect("read the current key");
    let path = sb.root.join(name);
    std::fs::write(&path, bytes).expect("write the session key file");
    set_mode(&path, 0o600);
    path
}

/// #10089 (A-6, A-7): a signed lineage succession rotates `AGENT`'s key.
/// History signed by the retired key still verifies inside its anchored
/// window, the rotation re-signs nothing (every old attestation is byte
/// identical after the next arm), and a session on the new key writes
/// verifying attestations. With the retired key's archive removed every old
/// attestation is the exact named `UnknownKey` defect (never a fallback to
/// the current key); with its window end moved before the writes every old
/// attestation is the exact `OutOfRange` defect.
#[test]
fn rotation_keeps_history_verifiable_and_never_re_signs_10089() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("attest rotation 10089");
    mcp.ok("memory_update", &json!({"id": id, "priority": 7}));
    drop(mcp);
    assert_ok(&sb.report(), "before the rotation");
    let before = read_attestations(&sb.conn()).expect("read attestations");
    let old_key_id = latest(&sb, &id).key_id;
    let signers: BTreeMap<&str, (&str, usize)> = before.iter().fold(BTreeMap::new(), |mut m, a| {
        m.entry(a.key_id.as_str())
            .or_insert((a.agent_id.as_str(), 0))
            .1 += 1;
        m
    });
    assert!(
        signers
            .iter()
            .all(|(k, (agent, _))| *k == old_key_id || *agent != AGENT),
        "AGENT signed the history with one key: {signers:?}"
    );

    let recovery = sb.generate(EXTRA_AGENT);
    sb.cli_ok(
        AGENT,
        &[
            "identity",
            "enroll-lineage",
            "--agent-id",
            AGENT,
            "--recovery-pubkey",
            &recovery,
        ],
    );
    sb.cli_ok(AGENT, &["identity", "succeed", "--agent-id", AGENT]);
    let archives = retired_archives(&sb);
    assert_eq!(archives.len(), 1, "the rotation archives the retired key");
    assert_ok(&sb.report(), "after the rotation");
    let rotated = read_attestations(&sb.conn()).expect("read attestations");
    assert_eq!(
        &rotated[..before.len()],
        &before[..],
        "a rotation never re-signs or rewrites an old attestation"
    );
    let rebind = &rotated[before.len()..];
    assert!(
        !rebind.is_empty() && rebind.iter().all(|a| a.key_id == old_key_id),
        "the rotation write is attested by the retired key inside its window: {rebind:?}"
    );

    let key = current_key_file(&sb, "rotated.key");
    let mut mcp = sb.start(&key);
    let second = mcp.store("attest rotation 10089 new key");
    mcp.ok("memory_update", &json!({"id": second, "priority": 8}));
    drop(mcp);
    let after = read_attestations(&sb.conn()).expect("read attestations");
    let max_rotated_id = rotated.iter().map(|a| a.id).max().unwrap_or(0);
    let retained: Vec<&Attestation> = after.iter().filter(|a| a.id <= max_rotated_id).collect();
    let retained_by_id: BTreeMap<i64, &Attestation> = retained.iter().map(|a| (a.id, *a)).collect();
    for prev in &rotated {
        match retained_by_id.get(&prev.id) {
            Some(curr) => assert_eq!(
                *curr, prev,
                "a new-key session never re-signs or rewrites an old attestation"
            ),
            None => assert!(
                prev.table == "agent_quotas"
                    && ai_memory::storage::row_attest::spec_for(&prev.table).is_some_and(|s| {
                        s.retention == ai_memory::storage::row_attest::Retention::Supersede
                    }),
                "only Retention::Supersede (agent_quotas) attestations may be pruned on overwrite, missing: {prev:?}"
            ),
        }
    }
    let old_rows: Vec<&Attestation> = retained
        .iter()
        .copied()
        .filter(|a| a.key_id == old_key_id)
        .collect();
    let new_rows: Vec<&Attestation> = after.iter().filter(|a| a.id > max_rotated_id).collect();
    assert!(!new_rows.is_empty(), "the new session wrote attestations");
    assert!(
        new_rows.iter().all(|a| a.key_id != old_key_id),
        "the new session signs with the new key: {new_rows:?}"
    );
    assert!(
        !memory_chain(&sb.conn(), &second).is_empty(),
        "the new memory is attested"
    );
    assert_ok(&sb.report(), "history and new writes after the rotation");

    let archive = &archives[0];
    let retired_bytes = std::fs::read(archive).expect("read the archive");
    let expected = |a: &Attestation, tail: &str| {
        format!(
            "{}: attestation {} key_id {} {tail}",
            a.table, a.id, a.key_id
        )
    };

    // The retired key missing from the anchor: a named defect per old
    // attestation, never a fallback to the agent's current key.
    std::fs::remove_file(archive).expect("remove the archive");
    let report = sb.report();
    assert!(!report.ok(), "a missing retired key is never clean");
    for a in &old_rows {
        let want = expected(a, &format!("of agent {AGENT} is not in the trust anchor"));
        assert!(
            report.defects.contains(&want),
            "missing retired key: expected {want:?}, got {:?}",
            report.defects
        );
    }

    // The retired key's window ends before the writes it signed.
    let early = sb
        .root
        .join("keys")
        .join(format!("{AGENT}.pub.{EARLY_ARCHIVE_TS}"));
    std::fs::write(&early, &retired_bytes).expect("write the early archive");
    let report = sb.report();
    for a in &old_rows {
        let want = expected(
            a,
            &format!("used outside its anchored validity (from None to Some({EARLY_ARCHIVE_TS}))"),
        );
        assert!(
            report.defects.contains(&want),
            "out-of-range retired key: expected {want:?}, got {:?}",
            report.defects
        );
    }
    for a in new_rows {
        let own = format!("{}: attestation {} ", a.table, a.id);
        assert!(
            !report.defects.iter().any(|d| d.starts_with(&own)),
            "a new-key attestation stays inside the current key's window: {:?}",
            report.defects
        );
    }

    // Restored at its real instant, the history verifies again.
    std::fs::remove_file(&early).expect("remove the early archive");
    std::fs::write(archive, &retired_bytes).expect("restore the archive");
    assert_ok(&sb.report(), "after the archive is restored");
}

const ENV_HTTP_BIND_10109_DB: &str = "AI_MEMORY_TEST_HTTP_BIND_10109_DB";
const ENV_HTTP_BIND_10109_KEY: &str = "AI_MEMORY_TEST_HTTP_BIND_10109_KEY";

/// #10109: on an armed SQLite store served by a verify-only HTTP daemon (no
/// session signer installed):
/// 1. Same-key HTTP rebind (`K_old -> K_old`) returns HTTP 200 with the exact
///    same success payload as a first bind (not 500 `ATTESTATION_FAILED`), writes
///    nothing across `memories`, `_agents`, `agent_pubkey_history`, and
///    `row_attestations`, and leaves `verify_sqlite_with` Clean.
/// 2. Different-key HTTP rebind (`K_old -> K_new`) returns HTTP 403 with exact
///    `BIND_PROOF_REFUSED`, writes nothing across all four tables, and leaves
///    `verify_sqlite_with` Clean.
/// 3. Non-admin HTTP bind attempt returns HTTP 403, writes nothing across all
///    four tables, and leaves `verify_sqlite_with` Clean (#10109 r1 item 6).
///
/// Runs under BOTH `--features sal` and default (non-SAL) builds (#10109 r1 item 6).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn http_bind_pubkey_armed_store_same_key_noop_and_different_key_refused_10109() {
    let (sb, old_key_file, mut mcp) = armed();
    let _id = mcp.store("armed http bind 10109");
    drop(mcp);
    assert_ok(&sb.report(), "before http bind probes");
    let copy = vacuum_copy(&sb, "armed-http-bind-10109.db");

    let out = Command::new(std::env::current_exe().expect("test binary"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sb.root.join("home"))
        .env("XDG_CONFIG_HOME", sb.root.join("home/.config"))
        .env("TMPDIR", &sb.root)
        .env("AI_MEMORY_KEY_DIR", sb.root.join("keys"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(ENV_HTTP_BIND_10109_DB, &copy)
        .env(ENV_HTTP_BIND_10109_KEY, &old_key_file)
        .args([
            "--exact",
            "row_attestations_10040::http_bind_pubkey_armed_child_10109",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run armed http bind child");
    assert!(
        out.status.success(),
        "armed http bind child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const ADMIN_CALLER_10109: &str = "ai:ops-admin-10109";
const ADMIN_TOKEN_10109: &str = "10109-admin-per-agent-token-0123456789abcdef";
const NON_ADMIN_CALLER_10109: &str = "ai:non-admin-10109";
const NON_ADMIN_TOKEN_10109: &str = "10109-non-admin-token-0123456789abcdef";

#[derive(Debug, PartialEq, Eq)]
struct FourTableSnapshot {
    memories: Vec<(String, String, String, String)>,
    agents: Vec<(String, String, String)>,
    history: Vec<(i64, String, String, Option<String>)>,
    attestations: Vec<Attestation>,
}

fn snapshot_four_tables_10109(path: &Path) -> FourTableSnapshot {
    let c = rusqlite::Connection::open(path).expect("inspect db");
    let memories = c
        .prepare("SELECT id, updated_at, metadata, content FROM memories ORDER BY id")
        .expect("prep memories")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .expect("q memories")
        .collect::<Result<Vec<_>, _>>()
        .expect("col memories");
    let agents = c
        .prepare(
            "SELECT updated_at, metadata, content FROM memories WHERE namespace = '_agents' ORDER BY id",
        )
        .expect("prep _agents")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("q _agents")
        .collect::<Result<Vec<_>, _>>()
        .expect("col _agents");
    let history = c
        .prepare(
            "SELECT version, pubkey_b64, bound_at, superseded_at FROM agent_pubkey_history ORDER BY agent_id, version",
        )
        .expect("prep history")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .expect("q history")
        .collect::<Result<Vec<_>, _>>()
        .expect("col history");
    let attestations = read_attestations(&c).expect("read attestations");
    FourTableSnapshot {
        memories,
        agents,
        history,
        attestations,
    }
}

fn build_verify_only_http_router_10109(db_path: &Path) -> axum::Router {
    use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
    use ai_memory::handlers::{ApiKeyState, AppState, Db};
    use std::sync::Arc;

    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let registry = Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty());
    registry.mutate(|m| {
        *m = std::collections::HashMap::from([
            (
                ai_memory::handlers::identity_binding::api_key_sha256_hex(ADMIN_TOKEN_10109),
                ADMIN_CALLER_10109.to_string(),
            ),
            (
                ai_memory::handlers::identity_binding::api_key_sha256_hex(NON_ADMIN_TOKEN_10109),
                NON_ADMIN_CALLER_10109.to_string(),
            ),
        ]);
    });
    let conn = ai_memory::db::open(db_path).expect("open db");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("SqliteStore"));
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![ADMIN_CALLER_10109.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::clone(&registry),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    ai_memory::build_router(
        ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: registry,
            identity_mode: ai_memory::config::HttpIdentityMode::default(),
            ..Default::default()
        },
        app_state,
    )
}

async fn send_http_bind_10109(
    router: axum::Router,
    kp: &ai_memory::identity::keypair::AgentKeypair,
) -> (axum::http::StatusCode, Value) {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    let pubkey_b64 = kp.public_base64();
    let signing = kp.private.as_ref().expect("private key");
    let ch_req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/agents/{AGENT}/pubkey/challenge"))
        .header("content-type", "application/json")
        .header("x-agent-id", ADMIN_CALLER_10109)
        .header("x-api-key", ADMIN_TOKEN_10109)
        .body(Body::from(
            serde_json::to_vec(&json!({ "pubkey_b64": pubkey_b64 })).expect("json"),
        ))
        .expect("ch req");
    let ch_resp = router.clone().oneshot(ch_req).await.expect("ch resp");
    assert_eq!(ch_resp.status(), StatusCode::OK, "challenge issued");
    let ch_bytes = axum::body::to_bytes(ch_resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("ch bytes");
    let ch_json: Value = serde_json::from_slice(&ch_bytes).expect("ch json");
    let challenge = ai_memory::identity::pubkey_bind::BindChallenge {
        nonce_b64: ch_json["nonce"].as_str().expect("nonce").to_string(),
        agent_id: AGENT.to_string(),
        pubkey_b64: pubkey_b64.clone(),
        expires_at: ch_json["expires_at"]
            .as_str()
            .expect("expires_at")
            .to_string(),
    };
    let proof_b64 = ai_memory::identity::pubkey_bind::sign_bind_challenge(signing, &challenge);
    let put_req = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/agents/{AGENT}/pubkey"))
        .header("content-type", "application/json")
        .header("x-agent-id", ADMIN_CALLER_10109)
        .header("x-api-key", ADMIN_TOKEN_10109)
        .body(Body::from(
            serde_json::to_vec(&json!({
                "pubkey_b64": pubkey_b64,
                "nonce": challenge.nonce_b64,
                "proof_b64": proof_b64,
            }))
            .expect("json"),
        ))
        .expect("put req");
    let put_resp = router.oneshot(put_req).await.expect("put resp");
    let status = put_resp.status();
    let bytes = axum::body::to_bytes(put_resp.into_body(), ai_memory::TEST_BODY_READ_CAP)
        .await
        .expect("put bytes");
    let body: Value = serde_json::from_slice(&bytes).expect("put json");
    (status, body)
}

#[test]
#[ignore = "child helper of http_bind_pubkey_armed_store_same_key_noop_and_different_key_refused_10109"]
fn http_bind_pubkey_armed_child_10109() {
    use axum::http::StatusCode;

    let Some(db_env) = std::env::var_os(ENV_HTTP_BIND_10109_DB) else {
        // Invoked directly by `cargo test -- --ignored` without the parent
        // sandbox environment; parent callers assert the child's exit & markers.
        return;
    };
    let db_path = PathBuf::from(db_env);
    let key_path = PathBuf::from(std::env::var_os(ENV_HTTP_BIND_10109_KEY).expect("key env"));
    let key_dir = PathBuf::from(std::env::var_os("AI_MEMORY_KEY_DIR").expect("key dir env"));

    let priv_bytes: [u8; 32] = std::fs::read(&key_path)
        .expect("read K_old")
        .try_into()
        .expect("32-byte key");
    let k_old_signing = ed25519_dalek::SigningKey::from_bytes(&priv_bytes);
    let k_old = ai_memory::identity::keypair::AgentKeypair {
        agent_id: AGENT.to_string(),
        public: k_old_signing.verifying_key(),
        private: Some(k_old_signing),
    };
    let k_new = ai_memory::identity::keypair::generate("attacker-10109").expect("k_new");

    // No session signer installed: verify-only HTTP daemon on an armed store.
    assert!(ai_memory::identity::session_signer::session_signer().is_none());
    let router = build_verify_only_http_router_10109(&db_path);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    let before = snapshot_four_tables_10109(&db_path);
    let anchor = TrustAnchor::load_dir(&key_dir);

    // 1. Same-key rebind on armed store with verify-only daemon: 200 OK, zero writes, Clean.
    let (same_status, same_body) = rt.block_on(send_http_bind_10109(router.clone(), &k_old));
    assert_eq!(
        same_status,
        StatusCode::OK,
        "armed verify-only daemon same-key rebind must succeed (not 500): body={same_body}"
    );
    assert_eq!(same_body, json!({ "bound": true, "agent_id": AGENT }));
    assert_eq!(
        snapshot_four_tables_10109(&db_path),
        before,
        "same-key rebind on armed store must write zero rows in all four tables"
    );
    let inspect = rusqlite::Connection::open(&db_path).expect("verify db");
    assert_ok(
        &verify_sqlite_with(&inspect, &anchor).expect("verify"),
        "after armed same-key rebind",
    );
    drop(inspect);

    // 2. Different-key rebind on armed store: 403 BIND_PROOF_REFUSED, zero writes, Clean.
    let (diff_status, diff_body) = rt.block_on(send_http_bind_10109(router.clone(), &k_new));
    assert_eq!(
        diff_status,
        StatusCode::FORBIDDEN,
        "different-key rebind on armed store must return 403: body={diff_body}"
    );
    assert_eq!(
        diff_body,
        json!({ "error": ai_memory::errors::msg::BIND_PROOF_REFUSED }),
        "different-key refusal body must remain exact BIND_PROOF_REFUSED"
    );
    assert_eq!(
        snapshot_four_tables_10109(&db_path),
        before,
        "different-key refusal on armed store must write zero rows in all four tables"
    );
    let inspect = rusqlite::Connection::open(&db_path).expect("verify db");
    assert_ok(
        &verify_sqlite_with(&inspect, &anchor).expect("verify"),
        "after armed different-key refusal",
    );
    drop(inspect);

    // 3. Non-admin caller on armed store (#10109 r1 item 6): 403, zero writes, Clean.
    let non_admin_status = rt.block_on(async {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt as _;
        let req = Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/agents/{AGENT}/pubkey"))
            .header("content-type", "application/json")
            .header("x-agent-id", NON_ADMIN_CALLER_10109)
            .header("x-api-key", NON_ADMIN_TOKEN_10109)
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "pubkey_b64": k_old.public_base64(),
                    "nonce": "non-admin-nonce",
                    "proof_b64": "non-admin-proof",
                }))
                .expect("json"),
            ))
            .expect("non-admin req");
        router.oneshot(req).await.expect("non-admin resp").status()
    });
    assert_eq!(
        non_admin_status,
        StatusCode::FORBIDDEN,
        "non-admin bind attempt on armed store must return 403"
    );
    assert_eq!(
        snapshot_four_tables_10109(&db_path),
        before,
        "non-admin refusal on armed store must write zero rows in all four tables"
    );
    let inspect = rusqlite::Connection::open(&db_path).expect("verify db");
    assert_ok(
        &verify_sqlite_with(&inspect, &anchor).expect("verify"),
        "after armed non-admin refusal",
    );
}

// ---------------------------------------------------------------------------
// #10091: every connection that can write an attested table is armed
// ---------------------------------------------------------------------------

/// The exact reason an unarmed (diagnostic or egress) handle refuses an
/// attested write. Written out here, not imported, so a change to the text
/// in the code under test is a red test.
const REFUSE_UNARMED_HANDLE_TEXT: &str = "this connection is not armed for attested writes";
const TAMPERED_10091: &str = "tampered 10091";

/// A CLI `store` with the given agent; returns the process output.
fn cli_store(sb: &Sandbox, agent: &str, title: &str) -> Output {
    sb.cli(
        agent,
        &[
            "store",
            "-T",
            title,
            "-c",
            "A body written by a process with no session signer.",
            "--namespace",
            ATTEST_NS_10040,
            "--json",
        ],
    )
}

fn memory_count(sb: &Sandbox) -> i64 {
    sb.conn()
        .query_row("SELECT count(*) FROM memories", [], |r| r.get(0))
        .expect("count memories")
}

/// Attacker side: after a signed session armed the store, a second process
/// with no session signer (the plain CLI) tries to store. Before #10091 its
/// connection carried no attestation funnel, so it wrote an unattested row
/// and the store failed verification for good. Now the write is refused
/// with the exact no-signer reason, nothing is written, and the store still
/// verifies.
#[test]
fn a_no_signer_process_cannot_write_an_armed_store_10091() {
    let (sb, _key, mut mcp) = armed();
    let _ = mcp.store("armed 10091");
    drop(mcp);
    assert_ok(&sb.report(), "armed store before the attempt");
    let memories = memory_count(&sb);
    let count = sb.attestation_count();

    for agent in [AGENT, OTHER_AGENT] {
        let out = cli_store(&sb, agent, "unattested 10091");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{agent}: the write must be refused");
        assert!(
            err.contains(&refusal(REFUSE_NO_SIGNER)),
            "{agent}: exact no-signer refusal, got: {err}"
        );
    }
    assert_eq!(memory_count(&sb), memories, "no memory row written");
    assert_eq!(sb.attestation_count(), count, "no attestation written");
    assert_ok(&sb.report(), "armed store after the refused writes");
}

/// The guard on the other side: a store that no signed session ever armed
/// keeps accepting the plain CLI (pre-cutover writes fold into the
/// watermark when a signer first arms it), so the refusal is never a
/// blanket outage.
#[test]
fn a_never_armed_store_still_accepts_the_plain_cli_10091() {
    let sb = Sandbox::new();
    let memories = memory_count_or_zero(&sb);
    let out = cli_store(&sb, AGENT, "never armed 10091");
    assert!(
        out.status.success(),
        "a never-armed store accepts a no-signer write: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(memory_count(&sb), memories + 1, "one memory row written");
}

fn memory_count_or_zero(sb: &Sandbox) -> i64 {
    if sb.db().exists() {
        memory_count(sb)
    } else {
        0
    }
}

/// Attacker side: the unmigrated egress / diagnostic handle (backup,
/// doctor repair, keys prune, the FTS checker, the forensic recorder) is
/// never armed, so an insert, update or delete of an attested table through
/// it is refused before it writes, with the exact reason, on every attested
/// table the store holds.
#[test]
fn the_unmigrated_handle_refuses_every_attested_write_10091() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("unmigrated 10091");
    drop(mcp);
    let before = row_state(&sb, &id);
    let count = sb.attestation_count();

    let conn = ai_memory::storage::open_unmigrated(&sb.db()).expect("open unmigrated");
    let writes = [
        (
            "update",
            "UPDATE memories SET content = ?2 WHERE id = ?1".to_string(),
        ),
        (
            "delete",
            "DELETE FROM memories WHERE id = ?1 AND ?2 IS NOT NULL".to_string(),
        ),
        (
            "insert",
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
             SELECT ?2, tier, namespace, ?2, content, created_at, updated_at FROM memories \
             WHERE id = ?1"
                .to_string(),
        ),
    ];
    for (label, sql) in &writes {
        let err = conn
            .execute(sql, [id.as_str(), TAMPERED_10091])
            .expect_err("the unarmed handle must refuse the write");
        assert!(
            err.to_string()
                .contains(&refusal(REFUSE_UNARMED_HANDLE_TEXT)),
            "{label}: exact unarmed refusal, got: {err}"
        );
    }
    for spec in TABLES {
        let present: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [spec.table],
                |r| r.get(0),
            )
            .expect("catalog");
        if present == 0 {
            continue;
        }
        let err = conn
            .execute(&format!("DELETE FROM \"{}\"", spec.table), [])
            .map(|_| ())
            .and_then(|()| {
                conn.execute(
                    &format!("INSERT INTO \"{}\" DEFAULT VALUES", spec.table),
                    [],
                )
                .map(|_| ())
            });
        let text = err.map_or_else(|e| e.to_string(), |()| String::new());
        assert!(
            text.contains(&refusal(REFUSE_UNARMED_HANDLE_TEXT)),
            "{}: an attested table must refuse an unarmed write, got: {text:?}",
            spec.table
        );
    }
    drop(conn);
    assert_eq!(row_state(&sb, &id), before, "the row is unchanged");
    assert_eq!(sb.attestation_count(), count, "no attestation written");
    assert_ok(&sb.report(), "after the refused writes");
}

// ---------------------------------------------------------------------------
// A-3 (vote V2-ROW-ATTEST-ANCHOR): the unanchored outcome on the CLI surface
// ---------------------------------------------------------------------------

/// Exit code of `audit verify-rows` for a clean store, written out (A-3).
const VERIFY_ROWS_EXIT_CLEAN: i32 = 0;
/// Exit code for a store with a defect, written out (A-3).
const VERIFY_ROWS_EXIT_DEFECTIVE: i32 = 2;
/// Exit code for a run with no trust anchor, written out (A-3).
const VERIFY_ROWS_EXIT_UNANCHORED: i32 = 3;
/// The anchor layout marker file name, written out (A-3).
const MARKER_FILE: &str = "row-attest-anchor.version";

/// `ai-memory audit verify-rows --json` on the sandbox store with `key_dir`
/// as the anchor; returns the exit code and the JSON report.
fn verify_rows(sb: &Sandbox, key_dir: &Path) -> (i32, Value) {
    let out = sb
        .base_command(AGENT, "0")
        .env("AI_MEMORY_KEY_DIR", key_dir)
        .args([
            "--db",
            sb.db().to_str().expect("utf-8 db path"),
            "audit",
            "verify-rows",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run audit verify-rows");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "verify-rows printed no JSON ({e}): {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().expect("verify-rows exit code"), report)
}

/// Attacker side, A-3: a missing, empty, unreadable or malformed anchor
/// gives `unanchored` with its own exit code and JSON value, never clean
/// and never verified against the key the database holds (this store has a
/// bound key in its own rows). An anchored clean run is exit 0 and an
/// anchored defect has its own exit code.
#[test]
fn audit_verify_rows_reports_unanchored_distinct_from_clean_10086() {
    let (sb, _key, mut mcp) = armed();
    let id = mcp.store("verify rows 10086");
    drop(mcp);
    let keys = sb.root.join("keys");
    let (code, report) = verify_rows(&sb, &keys);
    assert_eq!(code, VERIFY_ROWS_EXIT_CLEAN, "anchored clean run: {report}");
    assert_eq!(report["outcome"], "clean", "anchored clean run: {report}");
    assert_eq!(report["anchor"]["status"], "anchored", "{report}");
    assert_eq!(report["signatures_checked"], true, "{report}");

    let missing = sb.root.join("no-such-key-dir");
    let empty = sb.root.join("empty-keys");
    key_dir_sandbox::mkdir_0700(&empty);
    let malformed = sb.root.join("malformed-keys");
    key_dir_sandbox::mkdir_0700(&malformed);
    std::fs::write(malformed.join(MARKER_FILE), "999\n").expect("bad marker");
    let unreadable = sb.root.join("unreadable-keys");
    key_dir_sandbox::mkdir_0700(&unreadable);
    set_mode(&unreadable, 0o000);
    let cases = [
        (&missing, "missing"),
        (&empty, "empty"),
        (&unreadable, "unreadable"),
        (&malformed, "malformed"),
    ];
    for (dir, reason) in cases {
        let (code, report) = verify_rows(&sb, dir);
        assert_eq!(code, VERIFY_ROWS_EXIT_UNANCHORED, "{reason}: {report}");
        assert_eq!(report["outcome"], "unanchored", "{reason}: {report}");
        assert_eq!(
            report["anchor"]["status"], "unanchored",
            "{reason}: {report}"
        );
        assert_eq!(report["anchor"]["reason"], reason, "{reason}: {report}");
        assert_eq!(report["signatures_checked"], false, "{reason}: {report}");
    }
    set_mode(&unreadable, 0o700);
    // The verify run never mints its own anchor (the boot key ensure).
    assert!(!missing.exists(), "verify-rows created the missing key dir");
    assert_eq!(
        std::fs::read_dir(&empty)
            .expect("read empty key dir")
            .count(),
        0,
        "verify-rows wrote into the empty key dir"
    );

    sb.raw(
        "UPDATE memories SET priority = priority + 1 WHERE id = ?1",
        &id,
    );
    let (code, report) = verify_rows(&sb, &keys);
    assert_eq!(code, VERIFY_ROWS_EXIT_DEFECTIVE, "raw change: {report}");
    assert_eq!(report["outcome"], "defective", "raw change: {report}");
    assert!(
        report["first_defect"]
            .as_str()
            .is_some_and(|d| !d.is_empty()),
        "a defect names itself: {report}"
    );

    // A postgres-resolved node is never certified from the local sqlite file.
    let out = sb
        .base_command(AGENT, "0")
        .env("AI_MEMORY_KEY_DIR", &keys)
        .env("AI_MEMORY_STORE_URL", "postgres://u@127.0.0.1:1/none")
        .args([
            "--db",
            sb.db().to_str().expect("utf-8 db path"),
            "audit",
            "verify-rows",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run audit verify-rows on a pg node");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_ne!(
        out.status.code(),
        Some(VERIFY_ROWS_EXIT_CLEAN),
        "pg: {stdout}"
    );
    assert!(
        !stdout.contains("\"outcome\":\"clean\""),
        "pg node reported clean: {stdout}"
    );
}

/// L-4 (PR 10083): arming a store whose cutovers are all signed takes no
/// write lock. A keyed stdio `mcp` session (the open that arms the funnel)
/// boots and answers `initialize` and `tools/list` while another connection
/// holds `BEGIN IMMEDIATE`; before the fix every armed open ran
/// `sign_cutovers` under `BEGIN IMMEDIATE` and the boot refused busy.
#[test]
fn armed_open_with_signed_cutovers_takes_no_write_lock_l4() {
    let (sb, key, mut mcp) = armed();
    mcp.store("no write lock on an armed open l4");
    drop(mcp);
    let holder = sb.seed_conn();
    holder
        .execute_batch("BEGIN IMMEDIATE")
        .expect("hold the write lock");
    let (answered, stderr) = boot_and_list(&sb, &key);
    holder.execute_batch("ROLLBACK").expect("release the lock");
    let tail: Vec<&str> = stderr.lines().rev().take(8).collect();
    assert_eq!(
        answered,
        vec![1, 2],
        "keyed mcp boot under a held write lock; stderr tail: {}",
        tail.join(" | ")
    );
}

/// L-4 (PR 10083) fail-closed half: the no-lock probe never arms past an
/// unreadable seal. With every cutover signed and the anchored seal of the
/// store replaced by a directory, a keyed boot still refuses with the exact
/// seal reason.
#[test]
fn armed_open_with_an_unreadable_seal_still_refuses_l4() {
    let (sb, key, mut mcp) = armed();
    mcp.store("unreadable seal l4");
    drop(mcp);
    let seals = sb
        .root
        .join("keys")
        .join(ai_memory::storage::row_attest::seal::SEAL_DIR);
    // #10193: each seal has a sibling `<seal>.lock` lock file; count seals.
    let files: Vec<PathBuf> = std::fs::read_dir(&seals)
        .expect("seal dir")
        .map(|e| e.expect("seal entry").path())
        .filter(|p| p.extension().is_none_or(|x| x != "lock"))
        .collect();
    assert_eq!(files.len(), 1, "one seal for the one store: {files:?}");
    std::fs::remove_file(&files[0]).expect("remove the seal");
    std::fs::create_dir(&files[0]).expect("a directory where the seal was");
    let (answered, stderr) = boot_and_list(&sb, &key);
    assert!(answered.is_empty(), "boot armed past an unreadable seal");
    assert!(
        stderr.contains(REFUSE_SEAL_UNREADABLE),
        "exact seal refusal: {stderr}"
    );
}

/// #10086 A-4 / #10083 M4: check #23 (`row attestation trust anchor`) under
/// `ai-memory --json doctor --posture enterprise-federation` fails with an
/// `unanchored:` reason when `AI_MEMORY_KEY_DIR` holds no public key and
/// passes with `anchored at` once an agent public key is present (process-
/// isolated via `Command::env`, zero `unsafe set_var` in `src/**`).
#[test]
fn doctor_posture_check_23_reflects_row_attest_anchor_10086() {
    let sb = Sandbox::new();
    let empty_keys = sb.root.join("posture-empty-keys");
    key_dir_sandbox::mkdir_0700(&empty_keys);
    // Keep the empty key directory owner-only and read-only (0o500) during the
    // unanchored probe so CLI boot-key auto-provisioning cannot mint a key into
    // it before `doctor --posture` evaluates check #23.
    set_mode(&empty_keys, 0o500);

    let run_posture = |key_dir: &Path| -> Value {
        let out = sb
            .base_command(AGENT, "0")
            .env("AI_MEMORY_KEY_DIR", key_dir)
            .args(["--json", "doctor", "--posture", "enterprise-federation"])
            .stdin(Stdio::null())
            .output()
            .expect("run doctor --posture");
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "doctor --posture JSON ({e}); stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
    };

    let find_check23 = |report: &Value| -> Value {
        report["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|c| c["control"] == "row attestation trust anchor")
            .cloned()
            .expect("check #23 present in enterprise-federation posture")
    };

    let unanchored_report = run_posture(&empty_keys);
    set_mode(&empty_keys, 0o700);
    assert_eq!(unanchored_report["pass"], false, "{unanchored_report}");
    let row = find_check23(&unanchored_report);
    assert_eq!(row["pass"], false, "{row}");
    assert!(
        row["actual"]
            .as_str()
            .is_some_and(|s| s.starts_with("unanchored: ")),
        "expected unanchored actual, got: {row}"
    );

    // Seed one agent public key in the 0700 key dir: check #23 now passes.
    let key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]).verifying_key();
    std::fs::write(empty_keys.join("ai:posture-10086.pub"), key.to_bytes()).expect("anchor key");
    let anchored_report = run_posture(&empty_keys);
    let row = find_check23(&anchored_report);
    assert_eq!(row["pass"], true, "{row}");
    assert!(
        row["actual"]
            .as_str()
            .is_some_and(|s| s.starts_with("anchored at ")),
        "expected anchored actual, got: {row}"
    );
}

/// Boot a keyed stdio `mcp` session on `sb`, send `initialize` and
/// `tools/list`, close stdin and return the ids answered without error,
/// with the session's stderr.
fn boot_and_list(sb: &Sandbox, key: &Path) -> (Vec<i64>, String) {
    let mut child = sb
        .base_command(AGENT, "0")
        .args([
            "--db",
            sb.db().to_str().expect("utf-8 db path"),
            "mcp",
            "--profile",
            "full",
            "--tier",
            "keyword",
        ])
        .env(ENV_KEY_FILE, key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keyed mcp");
    {
        let input = child.stdin.take().expect("stdin");
        let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "attest-10040-l4", "version": "1"}}});
        let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
        // A refused boot has closed stdin already; the assertion below
        // reports its stderr.
        let payload = format!("{init}\n{list}\n");
        let _ = child_stdin_report::write_burst_ignoring_signal_eof(input, payload.as_bytes());
    }
    let out = child.wait_with_output().expect("wait for mcp");
    let answered = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v.get("error").is_none() && v.get("result").is_some())
        .filter_map(|v| v.get("id").and_then(Value::as_i64))
        .collect();
    (answered, String::from_utf8_lossy(&out.stderr).into_owned())
}

// ---------------------------------------------------------------------------
// #10116: the streaming SQLite read fails closed
// ---------------------------------------------------------------------------

/// The streamed attestation read stops at the attestation that cannot be
/// decoded. That stops the whole verify with this exact error. It never
/// gives a report built from the rows read before it.
const UNDECODABLE_SEQ_10116: &str = "Invalid column type Text at index: 3, name: seq";

/// I4 (#10116): an attestation whose `seq` cannot be decoded, in the middle
/// of the streamed `memories` read, makes `verify_sqlite_with` an error
/// with its exact reason, never a clean or partial report.
#[test]
fn streaming_read_fails_closed_on_an_undecodable_row_10116() {
    let (sb, _key, mut mcp) = armed();
    for i in 0..3 {
        mcp.store(&format!("attest stream {i} 10116"));
    }
    drop(mcp);
    assert!(sb.report().ok(), "clean before the cut");
    let n = sb
        .seed_conn()
        .execute(
            "UPDATE row_attestations SET seq = 'x-10116' WHERE id = \
             (SELECT min(id) FROM row_attestations WHERE table_name = 'memories' AND seq > 0)",
            [],
        )
        .expect("raw write");
    assert_eq!(n, 1, "one attestation made undecodable");
    let got = verify_sqlite_with(&sb.conn(), &TrustAnchor::load_dir(&sb.root.join("keys")));
    assert_eq!(
        got.map(|r| r.ok()).map_err(|e| format!("{e:#}")),
        Err(UNDECODABLE_SEQ_10116.to_string())
    );
}

// ---------------------------------------------------------------------------
// #10116 lane 2, J3: a clean verify rewrites the anchored seal only when a
// mark moves
// ---------------------------------------------------------------------------

/// The one seal file of `sb` with its bytes, inode and mtime.
fn seal_file_id_10116(sb: &Sandbox) -> (Vec<u8>, u64, std::time::SystemTime) {
    let seals = sb
        .root
        .join("keys")
        .join(ai_memory::storage::row_attest::seal::SEAL_DIR);
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&seals).expect("seal dir") {
        let path = entry.expect("seal entry").path();
        if path.is_file() && path.extension().and_then(std::ffi::OsStr::to_str) != Some("lock") {
            files.push(path);
        }
    }
    assert_eq!(files.len(), 1, "one seal for the one store: {files:?}");
    let meta = std::fs::metadata(&files[0]).expect("seal metadata");
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let ino = 0;
    (
        std::fs::read(&files[0]).expect("seal bytes"),
        ino,
        meta.modified().expect("seal mtime"),
    )
}

/// J3 end to end through `audit verify-rows`: a second clean verify that
/// sees nothing new leaves the seal file as it was (bytes, inode, mtime);
/// a clean verify after a new signed write moves it (a new file, new
/// marks); a defective verify never writes it.
#[test]
fn clean_verify_rewrites_the_seal_only_when_a_mark_moves_10116() {
    let (sb, key, mut mcp) = armed();
    mcp.store("seal cost one 10116");
    drop(mcp);
    let keys = sb.root.join("keys");
    let (code, report) = verify_rows(&sb, &keys);
    assert_eq!(code, VERIFY_ROWS_EXIT_CLEAN, "first clean verify: {report}");
    let first = seal_file_id_10116(&sb);

    let (code, report) = verify_rows(&sb, &keys);
    assert_eq!(
        code, VERIFY_ROWS_EXIT_CLEAN,
        "second clean verify: {report}"
    );
    assert_eq!(
        seal_file_id_10116(&sb),
        first,
        "an equal clean verify leaves the seal as it was"
    );

    let mut mcp = sb.start(&key);
    let id = mcp.store("seal cost two 10116");
    drop(mcp);
    let (code, report) = verify_rows(&sb, &keys);
    assert_eq!(
        code, VERIFY_ROWS_EXIT_CLEAN,
        "verify after a write: {report}"
    );
    let moved = seal_file_id_10116(&sb);
    assert_ne!(moved.0, first.0, "the seal records the new marks");
    #[cfg(unix)]
    assert_ne!(moved.1, first.1, "an advance is a new file (atomic rename)");

    sb.raw(
        "UPDATE memories SET content = 'tampered 10116' WHERE id = ?1",
        &id,
    );
    let (code, report) = verify_rows(&sb, &keys);
    assert_eq!(
        code, VERIFY_ROWS_EXIT_DEFECTIVE,
        "tampered verify: {report}"
    );
    assert_eq!(
        seal_file_id_10116(&sb),
        moved,
        "a defective verify never writes the seal"
    );
}

/// #10111: a write seal (`write_signature`) made under `K_old` still verifies
/// after a lawful key rotation to `K_new` via `MemoryStore::verify`, a
/// post-rotation update of that pre-rotation memory under `K_new` succeeds
/// without tripping `Tampered` and stays clean, and removing or predating
/// `K_old`'s archive under the trust anchor makes `id_old` fail verification
/// (never falling back to `K_new` or a database key).
#[cfg(feature = "sal")]
#[test]
fn write_seal_verifies_under_retired_key_after_rotation_10111() {
    let (sb, old_key_file, mut mcp) = armed();
    let id_old = mcp.store("write seal 10111 before rotation");
    drop(mcp);
    assert_ok(&sb.report(), "before rotation");
    let old_key_id = latest(&sb, &id_old).key_id;
    let old_priv_bytes: [u8; 32] = std::fs::read(&old_key_file)
        .expect("read K_old priv bytes")
        .try_into()
        .expect("32-byte K_old priv");
    let old_signing = ed25519_dalek::SigningKey::from_bytes(&old_priv_bytes);
    let old_kp = ai_memory::identity::keypair::AgentKeypair {
        agent_id: AGENT.to_string(),
        public: old_signing.verifying_key(),
        private: Some(old_signing),
    };
    let before_copy = vacuum_copy(&sb, "seal-10111-before-rot.db");
    assert!(
        store_verdict(&sb, &before_copy, &id_old),
        "pre-rotation memory verifies under K_old before rotation"
    );

    let recovery = sb.generate(EXTRA_AGENT);
    sb.cli_ok(
        AGENT,
        &[
            "identity",
            "enroll-lineage",
            "--agent-id",
            AGENT,
            "--recovery-pubkey",
            &recovery,
        ],
    );
    sb.cli_ok(AGENT, &["identity", "succeed", "--agent-id", AGENT]);
    let archives = retired_archives(&sb);
    assert_eq!(archives.len(), 1, "rotation archived K_old");
    assert_ok(&sb.report(), "after rotation");

    let rotated_copy = vacuum_copy(&sb, "seal-10111-after-rot.db");
    assert!(
        store_verdict(&sb, &rotated_copy, &id_old),
        "pre-rotation memory sealed under K_old must still verify after rotation to K_new (#10111)"
    );

    // Start a K_new session: store a new row AND verify both old and new rows.
    let key_new = current_key_file(&sb, "rotated-10111.key");
    let mut mcp = sb.start(&key_new);
    let id_new = mcp.store("write seal 10111 after rotation");
    drop(mcp);
    assert_ok(&sb.report(), "after K_new insert");

    let both_copy = vacuum_copy(&sb, "seal-10111-both-keys.db");
    assert!(
        store_verdict(&sb, &both_copy, &id_old),
        "K_old row still verifies after K_new writes"
    );
    assert!(
        store_verdict(&sb, &both_copy, &id_new),
        "K_new row verifies under current key"
    );

    // Post-rotation content update of the pre-rotation K_old row must recognize
    // the prior K_old seal as intact (not Tampered), re-seal under K_new while
    // preserving created_at, and verify clean.
    let mut mcp = sb.start(&key_new);
    mcp.ok(
        "memory_update",
        &json!({
            "id": id_old,
            "content": "Updated body after rotation to K_new: long enough prose to store cleanly."
        }),
    );
    drop(mcp);
    assert_ok(
        &sb.report(),
        "after post-rotation content update of K_old row",
    );
    let updated_copy = vacuum_copy(&sb, "seal-10111-updated.db");
    assert!(
        store_verdict(&sb, &updated_copy, &id_old),
        "pre-rotation row updated and re-sealed under K_new must verify (#10111)"
    );

    // On the pre-update snapshot (`both_copy`, where `id_old` still carries K_old's
    // seal): removing K_old's archive or moving its retirement timestamp before
    // `id_old`'s write time must refuse verification (no fallback to K_new) and
    // surface the exact named SealDefect via verify_row_seal_with.
    let old_row = {
        let conn = ai_memory::db::open(&both_copy).expect("open both_copy");
        ai_memory::db::get(&conn, &id_old)
            .expect("get old_row")
            .expect("old_row present")
    };
    let keys_dir = sb.root.join("keys");
    assert_eq!(
        ai_memory::identity::session_signer::verify_row_seal_with(
            &old_row,
            &ai_memory::storage::row_attest::anchor::TrustAnchor::load_dir(&keys_dir),
        ),
        ai_memory::identity::session_signer::StoredSealCheck::Verified {
            key_id: old_key_id.clone(),
        },
        "verify_row_seal_with must verify K_old row under K_old's retired anchor key"
    );

    let archive = &archives[0];
    let archive_ts: i64 = archive
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.rsplit_once(".pub."))
        .and_then(|(_, tail)| tail.split('-').next())
        .and_then(|ts| ts.parse().ok())
        .expect("parse retired archive unix timestamp");
    // Sealing a row with K_old dated AFTER the real archive instant against the
    // unmodified key directory must return the exact OutOfRange defect.
    let post_ret_ts = chrono::DateTime::from_timestamp(archive_ts + 60, 0)
        .expect("post-retirement timestamp")
        .to_rfc3339();
    let mut post_ret_row = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: "seal-10111".to_string(),
        title: "post-retirement seal 10111".to_string(),
        content: "row sealed with retired K_old after retirement".to_string(),
        created_at: post_ret_ts.clone(),
        updated_at: post_ret_ts,
        metadata: json!({
            "agent_id": AGENT,
            "attest_level": "agent_attested",
        }),
        ..ai_memory::models::Memory::default()
    };
    let post_ret_sig =
        ai_memory::identity::attest::sign_memory_write(&old_kp, &post_ret_row, AGENT)
            .expect("sign post-retirement row with K_old");
    ai_memory::identity::attest::persist_write_signature(&mut post_ret_row, &post_ret_sig);
    assert_eq!(
        ai_memory::identity::session_signer::verify_row_seal_with(
            &post_ret_row,
            &ai_memory::storage::row_attest::anchor::TrustAnchor::load_dir(&keys_dir),
        ),
        ai_memory::identity::session_signer::StoredSealCheck::Defect(
            ai_memory::identity::session_signer::SealDefect::OutOfRange {
                key_id: old_key_id.clone(),
                valid_from: None,
                valid_to: Some(archive_ts),
            }
        ),
        "K_old seal dated after its real archive instant must be exact OutOfRange defect"
    );

    let retired_bytes = std::fs::read(archive).expect("read retired archive");
    std::fs::remove_file(archive).expect("remove retired archive");
    assert_eq!(
        ai_memory::identity::session_signer::verify_row_seal_with(
            &old_row,
            &ai_memory::storage::row_attest::anchor::TrustAnchor::load_dir(&keys_dir),
        ),
        ai_memory::identity::session_signer::StoredSealCheck::Defect(
            ai_memory::identity::session_signer::SealDefect::UnknownKey {
                agent_id: AGENT.to_string(),
            }
        ),
        "missing retired archive must report UnknownKey defect, never fallback to K_new"
    );
    assert!(
        !store_verdict(&sb, &both_copy, &id_old),
        "missing retired key archive must not verify or fall back to K_new"
    );

    let early = sb
        .root
        .join("keys")
        .join(format!("{AGENT}.pub.{EARLY_ARCHIVE_TS}"));
    std::fs::write(&early, &retired_bytes).expect("write early archive");
    let expected_oor = ai_memory::identity::session_signer::SealDefect::OutOfRange {
        key_id: old_key_id.clone(),
        valid_from: None,
        valid_to: Some(EARLY_ARCHIVE_TS),
    };
    assert_eq!(
        ai_memory::identity::session_signer::verify_row_seal_with(
            &old_row,
            &ai_memory::storage::row_attest::anchor::TrustAnchor::load_dir(&keys_dir),
        ),
        ai_memory::identity::session_signer::StoredSealCheck::Defect(expected_oor.clone()),
        "retired key ending before write time must report exact OutOfRange defect"
    );
    assert_eq!(
        expected_oor.to_string(),
        format!(
            "write seal key_id {old_key_id} used outside its anchored validity (from None to Some({EARLY_ARCHIVE_TS}))"
        )
    );
    assert!(
        !store_verdict(&sb, &both_copy, &id_old),
        "retired key with validity ending before write time must not verify"
    );

    // Unanchored empty key dir -> exact Unanchored::Empty defect (never falls back to DB key).
    let empty_keys = sb.root.join("empty-keys-10111");
    std::fs::create_dir_all(&empty_keys).expect("empty key dir");
    set_mode(&empty_keys, 0o700);
    assert_eq!(
        ai_memory::identity::session_signer::verify_row_seal_with(
            &old_row,
            &ai_memory::storage::row_attest::anchor::TrustAnchor::load_dir(&empty_keys),
        ),
        ai_memory::identity::session_signer::StoredSealCheck::Defect(
            ai_memory::identity::session_signer::SealDefect::Unanchored(
                ai_memory::storage::row_attest::anchor::Unanchored::Empty { path: empty_keys }
            )
        )
    );

    std::fs::remove_file(&early).expect("remove early archive");
    std::fs::write(archive, &retired_bytes).expect("restore archive");
    assert!(
        store_verdict(&sb, &both_copy, &id_old),
        "restoring retired archive restores verification"
    );
}

/// S1 (#10173): a malformed key directory (one badly named archive file) must
/// refuse BOTH `memory_update` and `memory_store` with the exact named
/// `Unanchored` reason (never `Tampered` / "stored seal does not verify" and
/// never bare `SEAL_REFUSAL_PREFIX`).
#[cfg(feature = "sal")]
#[test]
fn malformed_key_dir_refuses_update_and_store_with_exact_unanchored_reason_10173() {
    let (sb, _key_file, mut mcp) = armed();
    let id = mcp.store("seed row before anchor corruption 10173");

    let bad_file = sb.root.join("keys").join("stray.pub.not-a-ts");
    std::fs::write(&bad_file, b"garbage").expect("plant badly named file in keys dir");

    let (upd_err, upd_text) = mcp.call_raw(
        "memory_update",
        &json!({
            "id": id,
            "content": "Attempted update after key dir became malformed (10173)."
        }),
    );
    assert!(
        upd_err,
        "update under malformed anchor must fail: {upd_text}"
    );
    assert!(
        !upd_text.contains("stored seal does not verify"),
        "S1: malformed anchor must NOT be misreported as Tampered, got: {upd_text}"
    );
    assert!(
        upd_text.contains("trust anchor unusable") && upd_text.contains("stray.pub.not-a-ts"),
        "S1: update must surface exact Unanchored reason naming bad file, got: {upd_text}"
    );

    let (store_err, store_text) = mcp.call_raw(
        "memory_store",
        &json!({
            "title": "store under malformed anchor 10173",
            "content": "Attempted store after key dir became malformed (10173).",
            "namespace": ATTEST_NS_10040,
            "kind": "observation"
        }),
    );
    assert!(
        store_err,
        "store under malformed anchor must fail: {store_text}"
    );
    assert!(
        store_text.contains("trust anchor unusable") && store_text.contains("stray.pub.not-a-ts"),
        "S1: store must surface exact Unanchored reason naming bad file, got: {store_text}"
    );
}

#[cfg(feature = "sal")]
#[test]
#[ignore = "subprocess helper for bound_but_unanchored_key_refused_at_install_and_verify_reports_defect_10171"]
fn store_verify_report_child_10171() {
    use ai_memory::store::CallerContext;
    use ai_memory::store::sqlite::SqliteStore;
    let Some(db) = std::env::var_os(ENV_VERDICT_DB) else {
        // Invoked directly by `cargo test -- --ignored` without the parent
        // sandbox environment; parent callers assert `VERIFY_REPORT_10171=`.
        return;
    };
    let id = std::env::var(ENV_VERDICT_ID).expect("verify-report child: no memory id");
    let store = SqliteStore::open(PathBuf::from(db)).expect("open store copy");
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let report = rt
        .block_on(store.verify(&CallerContext::for_agent(AGENT), &id))
        .expect("verify");
    let json_report = serde_json::json!({
        "signature_verified": report.signature_verified,
        "integrity_ok": report.integrity_ok,
        "findings": report.findings,
    });
    println!("VERIFY_REPORT_10171={json_report}");
}

/// F2 (#10171): a key bound in the database but absent from the trust anchor is
/// refused at `install_from_env` admission (never admitted only to fail later
/// as `Tampered`), and `MemoryStore::verify` surfaces the exact `SealDefect`
/// reason in `VerifyReport.findings` (never bare `false`).
#[cfg(feature = "sal")]
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn bound_but_unanchored_key_refused_at_install_and_verify_reports_defect_10171() {
    let (sb, key_file, mut mcp) = armed();
    let id = mcp.store("row for verify defect check 10171");
    drop(mcp);

    let copy = vacuum_copy(&sb, "verify-defect-10171.db");
    let _other = sb.generate(EXTRA_AGENT);

    // Part A: MCP boot with a bound-but-unanchored key must refuse at install_from_env.
    // Use an anchor dir that has only EXTRA_AGENT's key (no AGENT.pub / AGENT.priv,
    // so main's #3147 public-from-private self-heal cannot re-derive AGENT.pub).
    let part_a_keys = sb.root.join("keys-unanchored-10171");
    std::fs::create_dir_all(&part_a_keys).expect("create part-a anchor dir");
    set_mode(&part_a_keys, 0o700);
    std::fs::copy(
        sb.root.join("keys").join(format!("{EXTRA_AGENT}.pub")),
        part_a_keys.join(format!("{EXTRA_AGENT}.pub")),
    )
    .expect("copy extra agent pub");
    let mut cmd = sb.base_command(AGENT, "0");
    cmd.args([
        "--db",
        sb.db().to_str().expect("db utf8"),
        "mcp",
        "--profile",
        "full",
        "--tier",
        "keyword",
    ])
    .env("AI_MEMORY_KEY_DIR", &part_a_keys)
    .env(ENV_KEY_FILE, &key_file)
    .stdin(Stdio::null());
    let out = cmd.output().expect("run mcp boot with unanchored key");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "F2: MCP boot with bound-but-unanchored key must be refused (status={:?}, stdout={stdout:?}, stderr={stderr:?})",
        out.status
    );
    assert!(
        stderr.contains(ai_memory::identity::session_signer::REFUSE_KEY_NOT_ANCHORED),
        "F2: expected exact unanchored-key install refusal, got: {stderr}"
    );

    // Part B: `MemoryStore::verify` on `copy` with AGENT's key absent from
    // anchor must surface the exact SealDefect reason in `findings` (not bare false).
    let agent_pub = sb.root.join("keys").join(format!("{AGENT}.pub"));
    let saved_pub = std::fs::read(&agent_pub).expect("read agent pub");
    std::fs::remove_file(&agent_pub).expect("remove agent pub from anchor");
    let child = Command::new(std::env::current_exe().expect("test binary path"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sb.root.join("home"))
        .env("XDG_CONFIG_HOME", sb.root.join("home/.config"))
        .env("TMPDIR", &sb.root)
        .env("AI_MEMORY_KEY_DIR", sb.root.join("keys"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(ENV_VERDICT_DB, &copy)
        .env(ENV_VERDICT_ID, &id)
        .args([
            "--exact",
            "row_attestations_10040::store_verify_report_child_10171",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run verify-report child");
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success(),
        "verify-report child failed: {stdout}{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let payload = stdout
        .lines()
        .find_map(|ln| ln.split_once("VERIFY_REPORT_10171=").map(|(_, v)| v))
        .unwrap_or_else(|| panic!("VERIFY_REPORT_10171 line missing in: {stdout}"));
    let parsed: Value = serde_json::from_str(payload).expect("parse verify report json");
    assert_eq!(parsed["signature_verified"], false);
    let findings = parsed["findings"].as_array().expect("findings array");
    let want = format!("write seal names agent {AGENT} with no key in the trust anchor");
    assert!(
        findings.iter().any(|f| f.as_str() == Some(want.as_str())),
        "F2: memory verify must surface exact SealDefect in findings ({want:?}), got: {findings:?}"
    );

    std::fs::write(&agent_pub, &saved_pub).expect("restore agent pub");
}
