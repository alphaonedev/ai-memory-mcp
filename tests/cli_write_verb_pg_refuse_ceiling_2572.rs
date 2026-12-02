// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// clippy allows (test scaffolding): pedantic lints with no behavioral impact.
#![allow(clippy::doc_markdown, clippy::missing_panics_doc)]
//! v1.0.0 #2572 — the class-(a) CLI write-verb Postgres-refusal FUNNEL ceiling.
//!
//! # The defect this closes
//!
//! Every "class-(a)" CLI verb (`store` / `link` / `update` / `promote` /
//! `forget` / `delete` / `gc` / `archive` / `consolidate` / `namespace` /
//! `reown` / `share` / `offload` / `reflect` / `atomise` / `reembed` / `mine` /
//! `sync` / `calibrate confidence`, plus their read siblings that share a file)
//! opens the local SQLite `--db` directly via `db::open` (or, for
//! `calibrate confidence`, a raw `Connection::open`). `db::open` CREATES a
//! missing file and runs the whole migration ladder on it, so on a
//! Postgres-served deployment (`AI_MEMORY_STORE_URL=postgres://…`, the
//! `AI_MEMORY_STORE_URL_FILE` `0600` channel, or `--store-url`) the write
//! phantom-landed in a throwaway SQLite file the served store NEVER reads —
//! reported as success while the data was silently LOST (the exact #2490 class
//! PR #2568 closed for `export`/`import`/`backup`/`restore`), and a read
//! returned an empty conjured database (a WRONG result).
//!
//! Disposition decided by a UNANIMOUS 5-agent adversarial vote (memory
//! `4d3ea1c5`, 5/5 REFUSE over Route); Route-through-SAL is deferred to #2772.
//!
//! # The contract
//!
//! Each class-(a) verb now routes through the shared
//! `crate::cli::backup::refuse_pg_store` funnel BEFORE any `db::open` / raw
//! open. This test freezes the funnel-CALL inventory: `(file, count)` over
//! `backup::refuse_pg_store(` in every production (non-`#[cfg(test)]`) `src/`
//! file. A NEW call in an unlisted file fails; a REMOVED call drops a count and
//! fails; so the ledger cannot rot in either direction, mirroring the
//! `tests/db_open_funnel_ceiling_2445.rs` precedent. The fix for a violation is
//! to add/keep the guard and update the pin — NOT to widen it silently.

#[path = "common/pathpin.rs"]
mod pathpin;

use std::path::{Path, PathBuf};

// #9367 r1 Class B: the production view is the shared resolver (#4198), which
// removes each inline test-only module body and keeps every other line; no
// first-marker cut.
#[path = "common/cfg_test_modules.rs"]
mod cfg_test_modules;

/// The frozen guard-CALL inventory: `(file, count, disposition)`.
///
/// `count` is the number of PRODUCTION `crate::cli::backup::refuse_pg_store(`
/// call sites in that file (the `fn refuse_pg_store` DEFINITION in
/// `src/cli/backup.rs` is NOT a call — it lacks the `backup::` path prefix — so
/// it is correctly excluded). Test-module sites are excluded by
/// [`production_text`]. Total = 37 across 24 files (#2555: +1 doctor.rs
/// `--repair-schema-version`; #3730: +3 — `inbox`, `notify`, the wake
/// listener's catch-up inbox read; #3924: +1 `swarm-rewind`).
const GUARDED: &[(&str, usize, &str)] = &[
    ("src/cli/store.rs", 1, "`store` write."),
    (
        "src/cli/link.rs",
        2,
        "`link` + `resolve` (supersede) writes.",
    ),
    ("src/cli/update.rs", 1, "`update` write."),
    ("src/cli/promote.rs", 1, "`promote` write."),
    (
        "src/cli/forget.rs",
        3,
        "`forget` erasure write + the two query-only receipt readers \
         (`--show-receipt` / `--verify-receipt`), which short-circuit before \
         `cmd_forget`'s own guard and so carry their own.",
    ),
    (
        "src/cli/crud.rs",
        3,
        "`get` / `list` reads (phantom-empty on pg = WRONG result) + `delete` write.",
    ),
    (
        "src/cli/gc.rs",
        3,
        "`gc` eviction write + `stats` / `namespaces` reads.",
    ),
    (
        "src/cli/archive.rs",
        1,
        "one open serves all `archive` sub-actions (list/stats reads, restore/purge writes).",
    ),
    (
        "src/cli/consolidate.rs",
        2,
        "`consolidate` + `auto-consolidate` writes.",
    ),
    (
        "src/cli/namespace.rs",
        3,
        "`set-standard` / `clear-standard` governance-standard writes + `get-standard` read.",
    ),
    (
        "src/cli/reown.rs",
        1,
        "`reown` re-ownership write — the LOCAL SQLite leg only. #3124 R4 \
         (Conductor ruling condition 4) LIFTED the #2572 refusal for this ONE \
         verb on a `sal` build: a `postgres://` store (flag or the #1927 env \
         channels) is routed by `daemon_runtime`'s `Command::Reown` arm through \
         the SAL `MemoryStore::reown` (audited, operator-only, record-stop \
         refused) BEFORE this guard runs; the guard still refuses a Postgres \
         store on a build that cannot route it.",
    ),
    ("src/cli/share.rs", 1, "`share` write."),
    (
        "src/cli/offload.rs",
        2,
        "`offload` DB-backed substrate write + `deref` read (NOT a filesystem-local cold store).",
    ),
    (
        "src/cli/sync.rs",
        1,
        "the LOCAL-store leg only; the `--remote-db` leg is an explicit second \
         sqlite FILE argument, not the configured store, and is unguarded by design.",
    ),
    (
        "src/cli/io.rs",
        1,
        "`mine` write. `export` / `import` in the same file were closed by \
         #2490/#2568 and guard themselves via `resolve_sqlite_store` directly \
         (NOT this wrapper), so they are correctly NOT counted here.",
    ),
    ("src/cli/commands/reflect.rs", 1, "`reflect` write."),
    // #3587 U2 — `watch` writes captured turns/lines (refuses postgres in the default build; the SAL twin writes through the store).
    ("src/cli/watch.rs", 1, "`watch` write."),
    // #3587 U4 — `capture-turn` CLI twin of memory_capture_turn (refuses postgres on the CLI).
    (
        "src/cli/commands/capture_turn.rs",
        1,
        "`capture-turn` write.",
    ),
    ("src/cli/commands/atomise.rs", 1, "`atomise` write."),
    (
        "src/cli/commands/reembed.rs",
        1,
        "`reembed` read-then-write (guarded before the embedder build).",
    ),
    (
        "src/cli/commands/calibrate_confidence.rs",
        1,
        "`calibrate confidence` — a WRITE (UPDATEs `confidence_shadow_observations`) \
         despite its \"read-only\" docstring; guarded at its raw `Connection::open` site.",
    ),
    (
        "src/cli/doctor.rs",
        1,
        "#2555 — `doctor --repair-schema-version` restamps the local sqlite \
         `schema_version` ledger; it refuses a served pg store because \
         restamping the sqlite sidecar would be a phantom write (the pg ledger \
         is repaired via the admin DELETE the poison message names). The regular \
         doctor health pass is READ-ONLY and correctly carries no guard.",
    ),
    (
        "src/cli/commands/inbox.rs",
        1,
        "#3730 — `inbox` READ: the inbox lives in the served store; reading the \
         sidecar reported an EMPTY inbox while messages waited in Postgres (the \
         wrong-result half of #2572). Missed by the #2572 census because the \
         census counts guard calls, not `db::open` sites.",
    ),
    (
        "src/cli/commands/notify.rs",
        1,
        "#3730 — `notify` WRITE: a message written to the sidecar is one the served \
         store never reads — reported as delivered while the recipient never sees \
         it (the lost-write half of #2572).",
    ),
    (
        "src/cli/wake_listen.rs",
        1,
        "#3730 — the wake listener's catch-up inbox read is the same read \
         `ai-memory inbox` makes, gated the same way.",
    ),
    (
        "src/cli/commands/swarm_rewind.rs",
        1,
        "#3924 — `swarm-rewind` WRITE: contaminates a provenance subtree, freezes \
         routines and appends a signed `swarm.rewind` event; on a pg node the \
         unguarded open rewound a throwaway sidecar while the operator believed \
         the fleet was rewound.",
    ),
];

/// Files that open the local SQLite but are DELIBERATELY carved out of the
/// guard (verified node-local-by-design; guarding them would fail-close the
/// governance spine on a pg deployment). They must carry ZERO guard calls.
const CARVE_OUTS: &[(&str, &str)] = &[
    (
        "src/cli/governance_check_action.rs",
        "the PreToolUse governance hook + `governance check-action` — the \
         highest-frequency local write surface; the on-disk governance store is \
         node-local and must remain reachable on a pg deployment.",
    ),
    (
        "src/cli/governance_install_defaults.rs",
        "`governance install-defaults` seeds the node-local governance ruleset.",
    ),
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// The production text of one file: every inline test-only module body
/// removed by the shared resolver, everything else kept (a guard call after an
/// early indented test marker, or after a one-line test module, is still
/// production text). The resolver panics on an unclosed test module, so a
/// cut never hides the rest of a file.
fn production_text(src: &str) -> String {
    cfg_test_modules::strip_cfg_test_inline_mods(src)
}

/// Count production `crate::cli::backup::refuse_pg_store(` CALL sites (matched
/// by the `backup::refuse_pg_store(` substring, which the `fn` definition lacks)
/// on non-comment lines.
fn count_guard_calls(src: &str) -> usize {
    production_text(src)
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("//") && !t.starts_with('*')
        })
        .filter(|l| l.contains("backup::refuse_pg_store("))
        .count()
}

fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            walk_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_class_a_guard_call_is_enumerated_2572() {
    let root = repo_root();
    let mut files = Vec::new();
    walk_rs(
        &pathpin::pin_rs_root(root.join("src"), pathpin::SRC_RS_MIN),
        &mut files,
    );
    files.sort();

    let mut observed: Vec<(String, usize)> = Vec::new();
    for path in &files {
        let src = std::fs::read_to_string(path).expect("read source");
        let n = count_guard_calls(&src);
        if n > 0 {
            let rel = path
                .strip_prefix(&root)
                .expect("under repo root")
                .to_string_lossy()
                .replace('\\', "/");
            observed.push((rel, n));
        }
    }

    let mut problems = Vec::new();
    for (file, n) in &observed {
        match GUARDED.iter().find(|(f, _, _)| f == file) {
            Some((_, pinned, _)) if pinned == n => {}
            Some((_, pinned, why)) => problems.push(format!(
                "{file}: {n} guard call(s), pin says {pinned}.\n    \
                 Disposition on record: {why}\n    \
                 If you ADDED a class-(a) verb: keep its `refuse_pg_store` guard and \
                 bump the pin. If you REMOVED one: lower the pin (a class-(a) verb \
                 that no longer refuses Postgres is a #2572 regression)."
            )),
            None => problems.push(format!(
                "{file}: {n} `refuse_pg_store` call(s) with NO recorded disposition.\n    \
                 Add the file to GUARDED in tests/cli_write_verb_pg_refuse_ceiling_2572.rs \
                 with the verb it guards, so the funnel inventory stays exhaustive (#2572)."
            )),
        }
    }
    for (file, _, _) in GUARDED {
        if !observed.iter().any(|(f, _)| f == file) {
            problems.push(format!(
                "{file}: pinned as guarded but has NO `refuse_pg_store` call — a \
                 class-(a) verb lost its Postgres refusal (#2572), or the entry is \
                 stale. Do not leave the ledger able to rot."
            ));
        }
    }

    let total: usize = GUARDED.iter().map(|(_, n, _)| n).sum();
    assert_eq!(
        total, 37,
        "the pinned class-(a) guard total drifted from 37 (#2572; 31 + #3587 U2 watch + U4 \
         capture-turn + #3730 inbox / notify / wake-listen catch-up read + #3924 swarm-rewind)"
    );
    assert!(
        problems.is_empty(),
        "class-(a) CLI Postgres-refusal funnel ceiling (#2572):\n  - {}",
        problems.join("\n  - ")
    );
}

#[test]
fn carve_outs_stay_node_local_and_unguarded_2572() {
    let root = repo_root();
    for (file, why) in CARVE_OUTS {
        let src = std::fs::read_to_string(root.join(file)).unwrap_or_else(|_| {
            panic!("carve-out {file} must exist — if it moved, update CARVE_OUTS ({why})")
        });
        assert_eq!(
            count_guard_calls(&src),
            0,
            "{file} is a deliberate node-local carve-out and must NOT call \
             `refuse_pg_store` — guarding it would fail-close the governance spine \
             on a Postgres deployment ({why})"
        );
        assert!(
            production_text(&src).contains("Connection::open("),
            "{file} is only meaningful as a carve-out because it opens a raw local \
             sqlite connection; if that changed, re-examine the carve-out ({why})"
        );
    }
}

#[test]
fn the_shared_guard_funnel_names_the_http_daemon_remedy_2572() {
    let root = repo_root();
    let backup = std::fs::read_to_string(pathpin::pin_file(root.join("src/cli/backup.rs")))
        .expect("read backup.rs");
    assert!(
        backup.contains("pub(crate) fn refuse_pg_store("),
        "the single shared class-(a) funnel `refuse_pg_store` must be defined in src/cli/backup.rs"
    );
    assert!(
        backup.contains("pub(crate) const PG_CLI_ALTERNATIVE"),
        "the HTTP-daemon remedy hint const must exist"
    );
    // The refusal names the pg-native alternative (the HTTP daemon), not
    // `pg_dump` — a write cannot be recovered by a dump. The doc fix on
    // CLI_REFERENCE.md points `reown` at the same remedy, so the two must agree.
    let alt_start = backup
        .find("PG_CLI_ALTERNATIVE: &str")
        .expect("PG_CLI_ALTERNATIVE literal");
    let alt = &backup[alt_start..alt_start + 400];
    assert!(
        alt.contains("HTTP daemon"),
        "the class-(a) refusal must route the operator to the HTTP daemon: {alt}"
    );
}

#[test]
fn the_production_boundary_heuristic_is_load_bearing_2572() {
    // A gate whose boundary heuristic silently matched nothing would pass
    // forever. Prove all three arms fire.
    assert_eq!(
        count_guard_calls("let p = crate::cli::backup::refuse_pg_store(db_path, \"x\", out)?;"),
        1,
        "a production guard call must be counted"
    );
    // PR 9586 r1: a multi-line test module (the form every `src/` file uses;
    // the one-line form is pinned as kept by
    // `a_one_line_test_module_is_kept_as_production_text_9367`).
    assert_eq!(
        count_guard_calls(
            "#[cfg(test)]\nmod t {\n    fn f() { backup::refuse_pg_store(p, \"x\", o); }\n}\n"
        ),
        0,
        "a test-module guard call must NOT be counted"
    );
    assert_eq!(
        count_guard_calls("// backup::refuse_pg_store(p) in a comment"),
        0,
        "a commented reference must NOT be counted"
    );
    assert_eq!(
        count_guard_calls("pub(crate) fn refuse_pg_store(db_path: &Path) {}"),
        0,
        "the `fn` DEFINITION (no `backup::` prefix) must NOT be counted as a call"
    );
}

/// PR 9586 r1 Class B: production text comes from the shared resolver, never
/// from a cut at the FIRST test marker. An indented `#[cfg(test)]` on one item
/// early in a file (src/cli/doctor.rs has one at line 1071, 4475 lines before
/// its test module) must not hide the guard calls that follow it.
#[test]
fn a_guard_call_after_an_early_indented_test_marker_is_counted_9367() {
    let src = "fn verb() {\n    #[cfg(test)]\n    let _probe = 1;\n}\n\
               fn later(db_path: &Path, out: &mut W) -> Result<()> {\n    \
               crate::cli::backup::refuse_pg_store(db_path, VERB, out)?;\n    Ok(())\n}\n\
               #[cfg(test)]\nmod tests {\n    fn t() { backup::refuse_pg_store(p, \"x\", o); }\n}\n";
    assert_eq!(
        count_guard_calls(src),
        1,
        "the production guard call after an early item-level marker is counted; \
         the one inside the test module is not"
    );
    // The same for `mod tests {` text inside a string or a nested item: only
    // a real `#[cfg(test)]` module body is removed.
    let src = "const DOC: &str = \"mod tests {\";\n\
               fn verb() { crate::cli::backup::refuse_pg_store(p, VERB, o)?; }\n";
    assert_eq!(
        count_guard_calls(src),
        1,
        "a marker inside a literal is not a cut"
    );
}

/// Note pinned (not a finding): the resolver keeps a one-line
/// `#[cfg(test)] mod tests { ... }` (the module body on the attribute's line)
/// as production text. It errs toward scanning MORE; no file under `src/`
/// uses that form. If the resolver ever starts removing it, this cell says so.
#[test]
fn a_one_line_test_module_is_kept_as_production_text_9367() {
    let src = "#[cfg(test)] mod tests { fn t() { backup::refuse_pg_store(p, \"x\", o); } }\n";
    assert_eq!(
        count_guard_calls(src),
        1,
        "the one-line test module form is scanned as production text (errs toward more)"
    );
}

// ---------------------------------------------------------------------------
// R-203 — behavioral proof against the real binary.
//
// These drive the shipped `AI_MEMORY_STORE_URL` env channel (#1927) so the test
// source stays valid at the parent commit (no new struct fields) and the guard
// fires on the exact surface an operator hits. At the parent commit a class-(a)
// verb pointed at a Postgres store phantom-created a SQLite file and exited 0;
// post-fix it refuses non-zero WITHOUT touching disk, so each assertion below
// FAILS against the parent and PASSES after (R-203). The refusal fires on the
// URL SCHEME before any connection, so NO live Postgres is required.
// ---------------------------------------------------------------------------

use std::process::Command;

use assert_cmd::cargo::cargo_bin;
use tempfile::TempDir;

/// v1.0.0 #3140 — the port is `1`, an address nothing ever listens on.
///
/// This is a REFUSAL probe: the guard must fire on the URL scheme, before
/// any connection. Aiming it at the real Postgres port (5432) made the
/// assertion VACUOUS on any host running Postgres — a regression that moved
/// the refusal after connect would still pass, and a regression that removed
/// it could WRITE to that live database. Pointing at a dead address means a
/// refusal can never be manufactured by a live server; the reason-text
/// assertions below keep it from being manufactured by a connection error
/// either.
const PG_STORE_URL: &str = "postgres://ai_memory:hunter2@127.0.0.1:1/ai_memory";
const PG_PASSWORD: &str = "hunter2";

/// Run a fast (non-daemon) CLI verb once and capture its output. `store_url`,
/// when `Some`, is injected via the owner-only `AI_MEMORY_STORE_URL` channel.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn run_verb(db: &Path, store_url: Option<&str>, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(cargo_bin("ai-memory"));
    cmd.env(
        ai_memory::identity::test_key_dir::TEST_WITNESS_GUARD_ENV,
        "1",
    );
    cmd.env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
        .env_remove("AI_MEMORY_STORE_URL")
        .env_remove("AI_MEMORY_STORE_URL_FILE")
        .arg("--db")
        .arg(db.to_str().expect("utf-8 db path"))
        .args(args);
    if let Some(url) = store_url {
        cmd.env("AI_MEMORY_STORE_URL", url);
    }
    cmd.output().expect("spawn ai-memory")
}

#[test]
fn store_write_refuses_on_a_postgres_store_url_without_phantom_writing_2572() {
    let tmp = TempDir::new().expect("tempdir");
    let db = tmp.path().join("must-not-be-created.db");
    assert!(!db.exists());

    let out = run_verb(
        &db,
        Some(PG_STORE_URL),
        &["store", "--title", "t", "--content", "c"],
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    assert!(
        !out.status.success(),
        "`store` must exit non-zero on a postgres:// store URL; status={:?} out={combined}",
        out.status
    );
    assert!(
        combined.contains("#2572") || combined.contains("HTTP daemon"),
        "the refusal must name the #2572 remedy (the HTTP daemon): {combined}"
    );
    assert!(
        !combined.contains(PG_PASSWORD),
        "the refusal must redact the DSN password: {combined}"
    );
    // The silent-wrong-store signature: a conjured SQLite file (+ WAL).
    assert!(
        !db.exists(),
        "must NOT create the local sqlite db after refusing postgres:// (#2572)"
    );
    let wal = PathBuf::from(format!("{}-wal", db.display()));
    assert!(
        !wal.exists(),
        "must NOT create a WAL for a refused wrong-store write (#2572)"
    );
}

/// v1.0.0 #3924 — `swarm-rewind` is a class-(a) WRITE (contaminates a
/// provenance subtree, freezes routines, appends a signed `swarm.rewind`
/// event). Before the guard it opened the local SQLite `--db` on a Postgres
/// node and rewound a throwaway sidecar while the operator believed the fleet
/// was rewound. It must refuse through the shared #2572 funnel with no disk
/// write. Lives HERE, as a subprocess cell, rather than as an in-file unit test:
/// the child gets the store URL on its own environment, so no test process
/// mutates `AI_MEMORY_STORE_URL` (check-test-env-lock arm (d)).
#[test]
fn swarm_rewind_refuses_on_a_postgres_store_url_without_phantom_writing_3924() {
    let tmp = TempDir::new().expect("tempdir");
    let db = tmp.path().join("must-not-be-created.db");
    assert!(!db.exists());

    let out = run_verb(
        &db,
        Some(PG_STORE_URL),
        &["swarm-rewind", "--to", "cascade-root", "--json"],
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    assert!(
        !out.status.success(),
        "`swarm-rewind` must exit non-zero on a postgres:// store URL; status={:?} out={combined}",
        out.status
    );
    assert!(
        combined.contains("#2572") && combined.contains("HTTP daemon"),
        "the refusal must cite #2572 and name the HTTP-daemon remedy: {combined}"
    );
    assert!(
        !combined.contains(PG_PASSWORD),
        "the refusal must redact the DSN password: {combined}"
    );
    assert!(
        !db.exists(),
        "swarm-rewind must NOT create the local sqlite db on a pg store (#3924)"
    );
    let wal = PathBuf::from(format!("{}-wal", db.display()));
    assert!(
        !wal.exists(),
        "must NOT create a WAL for a refused rewind (#3924)"
    );
}

#[test]
fn read_verb_namespaces_refuses_on_a_postgres_store_url_2572() {
    // A phantom-empty read on a pg deployment is a WRONG result, not a degrade;
    // the read siblings refuse too.
    let tmp = TempDir::new().expect("tempdir");
    let db = tmp.path().join("must-not-be-created.db");

    let out = run_verb(&db, Some(PG_STORE_URL), &["namespaces"]);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !out.status.success(),
        "`namespaces` must refuse a postgres:// store URL; out={combined}"
    );
    assert!(
        combined.contains("#2572") || combined.contains("HTTP daemon"),
        "the refusal must name the #2572 remedy: {combined}"
    );
    assert!(
        !db.exists(),
        "must NOT conjure a sqlite db for a refused read (#2572)"
    );
}

#[test]
fn store_without_store_url_still_writes_sqlite_2572() {
    // Over-refuse guard: with no store URL configured (the ordinary local-sqlite
    // deployment) the guard is byte-transparent and the write lands.
    let tmp = TempDir::new().expect("tempdir");
    let db = tmp.path().join("ok.db");

    let out = run_verb(&db, None, &["store", "--title", "t", "--content", "c"]);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.status.success(),
        "`store` on a local-sqlite deployment must still succeed (over-refuse guard); out={combined}"
    );
    assert!(
        db.exists(),
        "a legitimate local-sqlite `store` must create the --db (over-refuse guard, #2572)"
    );
}
