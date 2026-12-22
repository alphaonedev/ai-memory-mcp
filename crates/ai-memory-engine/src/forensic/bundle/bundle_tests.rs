// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::signing::sign_manifest_with;
use super::*;
use crate::db;
use crate::identity::keypair as kp_mod;
use crate::models::{Memory, MemoryKind, Tier};
use anyhow::anyhow;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chrono::Utc;
use rusqlite::params;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

pub(super) fn open_tmp_db(tmp: &TempDir) -> (rusqlite::Connection, PathBuf) {
    let p = tmp.path().join("ai-memory.db");
    let conn = db::open(&p).expect("db::open");
    (conn, p)
}

pub(super) fn insert_mem(
    conn: &rusqlite::Connection,
    ns: &str,
    depth: i32,
    kind: MemoryKind,
) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let mem = Memory {
        id: id.clone(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("t-{depth}"),
        content: format!("c-{depth}"),
        reflection_depth: depth,
        created_at: now.clone(),
        updated_at: now,
        memory_kind: kind,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        ..Default::default()
    };
    db::insert(conn, &mem).expect("insert");
    id
}

pub(super) fn link_unsigned(conn: &rusqlite::Connection, src: &str, tgt: &str) {
    conn.execute(
        "INSERT OR IGNORE INTO memory_links \
         (source_id, target_id, relation, created_at, attest_level) \
         VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
        params![src, tgt, Utc::now().to_rfc3339()],
    )
    .expect("link_unsigned");
}

#[test]
fn write_and_read_ustar_round_trips() {
    let mut files = BTreeMap::new();
    files.insert("a.json".to_string(), b"{\"a\":1}".to_vec());
    files.insert("nested/b.txt".to_string(), b"hello world".to_vec());
    let bytes = pack_to_vec(&files).expect("pack");
    let parsed = read_ustar(&bytes).expect("parse");
    assert_eq!(parsed, files);
}

#[test]
fn ustar_is_byte_deterministic() {
    let mut files = BTreeMap::new();
    files.insert("z.txt".to_string(), b"last".to_vec());
    files.insert("a.txt".to_string(), b"first".to_vec());
    let a = pack_to_vec(&files).expect("pack a");
    let b = pack_to_vec(&files).expect("pack b");
    assert_eq!(a, b, "same input must produce byte-identical output");
}

#[test]
fn build_files_emits_manifest_with_pinned_schema_version() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let id = insert_mem(&conn, "fb-ns", 0, MemoryKind::Observation);
    let args = ExportForensicBundleArgs {
        memory_id: id.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let files = build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build");
    let manifest_bytes = files.get("manifest.json").expect("manifest present");
    let manifest: Manifest = serde_json::from_slice(manifest_bytes).expect("parse manifest");
    assert_eq!(manifest.schema_version, BUNDLE_SCHEMA_VERSION);
    assert_eq!(manifest.memory_id, id);
    assert_eq!(manifest.generated_at, "2026-01-01T00:00:00Z");
}

#[test]
fn build_files_reproducible_modulo_timestamp() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let d1 = insert_mem(&conn, "ns", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let files_a = build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build a");
    let files_b = build_files(&conn, &args, Some("2026-01-01T00:00:00Z")).expect("build b");
    let bytes_a = pack_to_vec(&files_a).expect("pack a");
    let bytes_b = pack_to_vec(&files_b).expect("pack b");
    assert_eq!(
        bytes_a, bytes_b,
        "byte-identical mod timestamp is the L2-5 acceptance criterion"
    );
}

#[test]
fn verify_clean_bundle_reports_ok() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let d1 = insert_mem(&conn, "ns", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let bundle_path = tmp.path().join("bundle.tar");
    build(&conn, &args, &bundle_path, Some("2026-01-01T00:00:00Z")).expect("build");
    let report = verify(&bundle_path).expect("verify");
    assert!(report.ok, "clean bundle must verify: {report:#?}");
    assert!(report.tampered_files.is_empty());
    assert!(report.missing_files.is_empty());
}

#[test]
fn verify_detects_tampered_file_in_bundle() {
    let tmp = TempDir::new().unwrap();
    let (conn, _) = open_tmp_db(&tmp);
    let d0 = insert_mem(&conn, "ns", 0, MemoryKind::Observation);
    let d1 = insert_mem(&conn, "ns", 1, MemoryKind::Reflection);
    link_unsigned(&conn, &d1, &d0);
    let args = ExportForensicBundleArgs {
        memory_id: d1.clone(),
        include_reflections: true,
        include_transcripts: false,
        include_atomisation_chain: true,
        output: None,
    };
    let bundle_path = tmp.path().join("bundle.tar");
    build(&conn, &args, &bundle_path, Some("2026-01-01T00:00:00Z")).expect("build");

    // Tamper: rewrite the file body without updating the manifest.
    // The verifier should flag the affected entry.
    let bytes = fs::read(&bundle_path).expect("read");
    let mut files = read_ustar(&bytes).expect("parse");
    let target_key = files
        .keys()
        .find(|k| k.starts_with("memories/"))
        .expect("at least one memory entry")
        .clone();
    files.insert(target_key.clone(), b"tampered".to_vec());
    let new_bytes = pack_to_vec(&files).expect("repack");
    fs::write(&bundle_path, &new_bytes).expect("write");

    let report = verify(&bundle_path).expect("verify");
    assert!(!report.ok, "tampered bundle must fail verification");
    assert!(
        report.tampered_files.contains(&target_key),
        "verifier must name the tampered file; got {:?}",
        report.tampered_files
    );
}

/// #8863: a manifest for the signing tests.
pub(super) fn signing_manifest_8863() -> Manifest {
    Manifest {
        schema_version: 1,
        memory_id: "mem-8863".into(),
        generated_at: "2026-01-01T00:00:00Z".into(),
        include_reflections: false,
        include_transcripts: false,
        files: Vec::new(),
        signer_agent_id: None,
        signature: None,
    }
}

/// #8863: a key that sorts before the daemon key.
const FIRST_SORTED_AGENT_8863: &str = "aaa-first-session";

pub(super) fn key_dir_with_8863(tmp: &TempDir, agents: &[&str]) -> PathBuf {
    let dir = tmp.path().join("keys");
    std::fs::create_dir_all(&dir).expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod key dir");
    }
    for agent in agents {
        let kp = kp_mod::generate(agent).expect("generate");
        kp_mod::save(&kp, &dir).expect("save");
    }
    dir
}

#[test]
fn manifest_signed_by_daemon_key_not_first_sorted_8863() {
    let tmp = TempDir::new().expect("tmp");
    let dir = key_dir_with_8863(
        &tmp,
        &[FIRST_SORTED_AGENT_8863, kp_mod::DAEMON_KEYPAIR_LABEL],
    );
    let manifest = signing_manifest_8863();
    let (signer, sig_b64) = sign_manifest_with(&manifest, Ok(dir.clone()), false)
        .expect("sign")
        .expect("daemon key present, manifest is signed");
    assert_eq!(
        signer,
        kp_mod::DAEMON_KEYPAIR_LABEL,
        "#8863: the first-sorted key must never sign a forensic manifest"
    );
    let daemon = kp_mod::load(kp_mod::DAEMON_KEYPAIR_LABEL, &dir).expect("load daemon");
    let sig_bytes = STANDARD_NO_PAD.decode(sig_b64).expect("b64");
    let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] =
        sig_bytes.as_slice().try_into().expect("sig len");
    daemon
        .public
        .verify_strict(
            &canonical_signed_bytes(&manifest),
            &ed25519_dalek::Signature::from_bytes(&sig_arr),
        )
        .expect("#8863: signature verifies under the daemon public key");
}

/// #8863 / #9185 M-B: verify `sig_b64` over `manifest` under `dir`'s
/// daemon public key.
fn verifies_under_daemon_9185(dir: &Path, manifest: &Manifest, sig_b64: &str) -> bool {
    let Ok(daemon) = kp_mod::load(kp_mod::DAEMON_KEYPAIR_LABEL, dir) else {
        return false;
    };
    let Ok(sig_bytes) = STANDARD_NO_PAD.decode(sig_b64) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ed25519_dalek::SIGNATURE_LENGTH]>::try_from(sig_bytes.as_slice())
    else {
        return false;
    };
    daemon
        .public
        .verify_strict(
            &canonical_signed_bytes(manifest),
            &ed25519_dalek::Signature::from_bytes(&sig_arr),
        )
        .is_ok()
}

/// #9185 M-B: a writer whose bytes the WARN assertions read back.
#[derive(Clone, Default)]
struct WarnSink9185(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for WarnSink9185 {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("sink").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for WarnSink9185 {
    type Writer = WarnSink9185;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl WarnSink9185 {
    fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + use<> {
        tracing_subscriber::fmt()
            .with_writer(self.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish()
    }
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("sink").clone()).unwrap_or_default()
    }
}

/// #9185 M-B: the WARN every unsigned arm names.
const UNSIGNED_WARN_9185: &str = "forensic: the bundle is UNSIGNED";
/// #9185 M-B: the operator action every unsigned WARN carries.
const OPERATOR_ACTION_9185: &str = "identity generate --agent-id daemon";

fn daemon_key_files_9185(dir: &Path) -> (bool, bool) {
    (
        dir.join("daemon.pub").exists(),
        dir.join("daemon.priv").exists(),
    )
}

/// #8863 / #9185 Y-5: another agent's key is never adopted; the default
/// posture mints the daemon key and signs with it instead.
#[test]
fn manifest_never_signed_by_other_agents_key_8863() {
    let tmp = TempDir::new().expect("tmp");
    let dir = key_dir_with_8863(&tmp, &[FIRST_SORTED_AGENT_8863]);
    let manifest = signing_manifest_8863();
    let signed = sign_manifest_with(&manifest, Ok(dir.clone()), false).expect("sign");
    let Some((signer, sig_b64)) = signed else {
        panic!("#9185 Y-5: the default posture mints the daemon key and signs");
    };
    assert_eq!(signer, kp_mod::DAEMON_KEYPAIR_LABEL);
    assert!(verifies_under_daemon_9185(&dir, &manifest, &sig_b64));
    let other = kp_mod::load(FIRST_SORTED_AGENT_8863, &dir).expect("load other");
    let sig_bytes = STANDARD_NO_PAD.decode(&sig_b64).expect("b64");
    let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] =
        sig_bytes.as_slice().try_into().expect("sig len");
    assert!(
        other
            .public
            .verify_strict(
                &canonical_signed_bytes(&manifest),
                &ed25519_dalek::Signature::from_bytes(&sig_arr),
            )
            .is_err(),
        "#8863: another agent's session key must never be the bundle signer"
    );
}

/// #9185 Y-2 / Y-5 (old arm :753 / :760): no daemon key on disk under the
/// default posture mints one, WARNs the key id and path, and signs.
#[test]
fn bundle_mints_daemon_key_with_warn_on_first_use_9185() {
    if crate::config::run_env_isolated_child_or_spawn(
        "forensic::bundle::bundle_tests::bundle_mints_daemon_key_with_warn_on_first_use_9185",
    ) {
        return;
    }
    let tmp = TempDir::new().expect("tmp");
    let dir = tmp.path().join("fresh-keys");
    let manifest = signing_manifest_8863();
    let sink = WarnSink9185::default();
    let signed = tracing::subscriber::with_default(sink.subscriber(), || {
        sign_manifest_with(&manifest, Ok(dir.clone()), false)
    })
    .expect("sign");
    let Some((signer, sig_b64)) = signed else {
        panic!("#9185 Y-5: first use mints the daemon key and signs");
    };
    assert_eq!(signer, kp_mod::DAEMON_KEYPAIR_LABEL);
    assert!(verifies_under_daemon_9185(&dir, &manifest, &sig_b64));
    let daemon = kp_mod::load(kp_mod::DAEMON_KEYPAIR_LABEL, &dir).expect("minted key");
    let warn = sink.text();
    assert!(
        warn.contains("forensic: minted the daemon signing key"),
        "#9185 Y-2: the mint WARNs; got {warn:?}"
    );
    assert!(
        warn.contains(&format!("daemon:{}", daemon.public_base64())),
        "#9185 Y-2: the mint WARN names the key id; got {warn:?}"
    );
    assert!(
        warn.contains(&dir.join("daemon.pub").display().to_string()),
        "#9185 Y-2: the mint WARN names the key path; got {warn:?}"
    );
}

/// #9185 Y-5 (old arm :731): an unusable key directory under the default
/// posture is an unsigned bundle with a WARN naming the reason.
#[test]
fn bundle_unsigned_warns_when_key_dir_unusable_9185() {
    if crate::config::run_env_isolated_child_or_spawn(
        "forensic::bundle::bundle_tests::bundle_unsigned_warns_when_key_dir_unusable_9185",
    ) {
        return;
    }
    let manifest = signing_manifest_8863();
    let sink = WarnSink9185::default();
    let signed = tracing::subscriber::with_default(sink.subscriber(), || {
        sign_manifest_with(&manifest, Err(anyhow!("no home directory 9185")), false)
    })
    .expect("default posture degrades");
    assert_eq!(signed, None);
    let warn = sink.text();
    assert!(
        warn.contains(&format!(
            "{UNSIGNED_WARN_9185}: no usable key directory (no home directory 9185)"
        )),
        "#9185 Y-2: the unsigned WARN names the reason; got {warn:?}"
    );
    assert!(warn.contains(OPERATOR_ACTION_9185), "got {warn:?}");
}

/// #9185 Y-5: only the public daemon half on disk is an unsigned bundle
/// with a WARN naming the reason and the operator action.
#[test]
fn bundle_unsigned_warns_when_only_public_half_9185() {
    if crate::config::run_env_isolated_child_or_spawn(
        "forensic::bundle::bundle_tests::bundle_unsigned_warns_when_only_public_half_9185",
    ) {
        return;
    }
    let tmp = TempDir::new().expect("tmp");
    let dir = key_dir_with_8863(&tmp, &[kp_mod::DAEMON_KEYPAIR_LABEL]);
    std::fs::remove_file(dir.join("daemon.priv")).expect("drop priv");
    let manifest = signing_manifest_8863();
    let sink = WarnSink9185::default();
    let signed = tracing::subscriber::with_default(sink.subscriber(), || {
        sign_manifest_with(&manifest, Ok(dir.clone()), false)
    })
    .expect("default posture degrades");
    assert_eq!(signed, None);
    let warn = sink.text();
    assert!(
        warn.contains(&format!(
            "{UNSIGNED_WARN_9185}: only the public daemon key is on disk in {}",
            dir.display()
        )),
        "#9185 Y-2: got {warn:?}"
    );
    assert!(warn.contains(OPERATOR_ACTION_9185), "got {warn:?}");
    assert_eq!(daemon_key_files_9185(&dir), (true, false), "no key minted");
}

/// #9185 Y-5: an unreadable daemon private key under the default posture
/// is an unsigned bundle with a WARN, never a silent downgrade.
#[test]
fn bundle_unsigned_warns_when_daemon_key_unreadable_9185() {
    if crate::config::run_env_isolated_child_or_spawn(
        "forensic::bundle::bundle_tests::bundle_unsigned_warns_when_daemon_key_unreadable_9185",
    ) {
        return;
    }
    let tmp = TempDir::new().expect("tmp");
    let dir = key_dir_with_8863(&tmp, &[kp_mod::DAEMON_KEYPAIR_LABEL]);
    let priv_path = dir.join("daemon.priv");
    std::fs::remove_file(&priv_path).expect("remove existing priv");
    let (_path, durability) = crate::storage::snapshot_file::write_new_private_unique(
        &priv_path,
        "corrupt priv",
        b"not a key 9185",
    )
    .expect("corrupt priv");
    crate::storage::snapshot_file::require_durable(durability).expect("durable corrupt priv");
    let manifest = signing_manifest_8863();
    let sink = WarnSink9185::default();
    let signed = tracing::subscriber::with_default(sink.subscriber(), || {
        sign_manifest_with(&manifest, Ok(dir.clone()), false)
    })
    .expect("default posture degrades");
    assert_eq!(signed, None);
    let warn = sink.text();
    assert!(
        warn.contains(&format!(
            "{UNSIGNED_WARN_9185}: the daemon private key in {} is unreadable",
            dir.display()
        )),
        "#9185 Y-2: got {warn:?}"
    );
    assert!(warn.contains(OPERATOR_ACTION_9185), "got {warn:?}");
}

/// #9185 Y-3: under the hardened profile with no provisioned daemon key
/// the export refuses BEFORE any mint, with the exact refusal text, and
/// no key file exists afterwards.
#[test]
fn bundle_refuses_before_mint_under_asi_hard_9185() {
    let tmp = TempDir::new().expect("tmp");
    let dir = tmp.path().join("unprovisioned");
    let err = sign_manifest_with(&signing_manifest_8863(), Ok(dir.clone()), true)
        .expect_err("#9185 Y-3: asi-hard refuses an unprovisioned daemon key");
    let cause = format!("no daemon signing key is provisioned in {}", dir.display());
    assert_eq!(
        err.to_string(),
        kp_mod::no_signing_identity_refusal(true, &cause).expect("asi-hard text")
    );
    assert_eq!(daemon_key_files_9185(&dir), (false, false), "no key file");

    // A directory holding only another agent's key is unprovisioned too.
    let other = key_dir_with_8863(&tmp, &[FIRST_SORTED_AGENT_8863]);
    let err = sign_manifest_with(&signing_manifest_8863(), Ok(other.clone()), true)
        .expect_err("#9185 Y-3: another agent's key does not provision the daemon");
    let cause = format!(
        "no daemon signing key is provisioned in {}",
        other.display()
    );
    assert_eq!(
        err.to_string(),
        kp_mod::no_signing_identity_refusal(true, &cause).expect("asi-hard text")
    );
    assert_eq!(daemon_key_files_9185(&other), (false, false), "no key file");

    // An unusable key directory refuses with the same text family.
    let err = sign_manifest_with(
        &signing_manifest_8863(),
        Err(anyhow!("no home directory 9185")),
        true,
    )
    .expect_err("#9185 Y-3: asi-hard refuses an unusable key directory");
    assert_eq!(
        err.to_string(),
        kp_mod::no_signing_identity_refusal(
            true,
            "no usable key directory (no home directory 9185)"
        )
        .expect("asi-hard text")
    );
}

/// #9185 Y-3: a provisioned daemon key signs under the hardened profile.
#[test]
fn bundle_signs_with_provisioned_key_under_asi_hard_9185() {
    let tmp = TempDir::new().expect("tmp");
    let dir = key_dir_with_8863(&tmp, &[kp_mod::DAEMON_KEYPAIR_LABEL]);
    let manifest = signing_manifest_8863();
    let (signer, sig_b64) = sign_manifest_with(&manifest, Ok(dir.clone()), true)
        .expect("sign")
        .expect("provisioned key signs");
    assert_eq!(signer, kp_mod::DAEMON_KEYPAIR_LABEL);
    assert!(verifies_under_daemon_9185(&dir, &manifest, &sig_b64));
}

/// #9185 Y-4: a concurrent curator resolution and export cannot produce two
/// daemon keys: every signature verifies under the one daemon public key
/// (key creation is the atomic claim of `keypair::ensure_generate`, #3772).
#[test]
fn concurrent_curator_and_export_mint_one_daemon_key_9185() {
    const THREADS_9185: usize = 8;
    let tmp = TempDir::new().expect("tmp");
    let dir = tmp.path().join("raced-keys");
    let manifest = signing_manifest_8863();
    let barrier = std::sync::Barrier::new(THREADS_9185);
    let results: Vec<(Option<String>, Option<String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS_9185)
            .map(|i| {
                let (dir, manifest, barrier) = (&dir, &manifest, &barrier);
                s.spawn(move || {
                    barrier.wait();
                    if i % 2 == 0 {
                        let signed = sign_manifest_with(manifest, Ok(dir.clone()), false)
                            .expect("export signs");
                        (signed.map(|(_, sig)| sig), None)
                    } else {
                        let (kp, _) = kp_mod::ensure_and_load_label_keypair_in(
                            Ok(dir.clone()),
                            kp_mod::DAEMON_KEYPAIR_LABEL,
                            false,
                        )
                        .expect("curator resolves");
                        (None, kp.map(|k| k.public_base64()))
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .collect()
    });
    let daemon = kp_mod::load(kp_mod::DAEMON_KEYPAIR_LABEL, &dir).expect("one daemon key");
    for (sig, curator_pub) in results {
        if let Some(pub_b64) = curator_pub {
            assert_eq!(pub_b64, daemon.public_base64(), "#9185 Y-4: one identity");
            continue;
        }
        let Some(sig) = sig else {
            panic!("#9185 Y-4: every export signs");
        };
        assert!(
            verifies_under_daemon_9185(&dir, &manifest, &sig),
            "#9185 Y-4: every signature verifies under the one daemon key"
        );
    }
    let names: Vec<String> = std::fs::read_dir(&dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with("daemon."))
        .collect();
    let mut names = names;
    names.sort();
    assert_eq!(
        names,
        vec!["daemon.priv".to_string(), "daemon.pub".to_string()]
    );
}
