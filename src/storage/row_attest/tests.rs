//! Unit tests for the #10040 row-attestation core (3-agent vote (71472661)
//! V1-10040): golden vectors (C-2), the accumulator, preimage binding (C-1)
//! and the completeness verifier (C-5, E-2, E-3).

use super::*;

/// Golden digests computed by an independent reference encoder written from
/// the format description (`.local-runs` scratch `golden.py`, Python
/// `hashlib`), never from this module.
/// Eight covered columns (NOTICE 4a adds metadata, `expires_at`,
/// confidence; scope rides in `metadata.scope`), computed independently by
/// `.local-runs/lane/golden.py` from the written spec. #10092: a timestamp
/// is digested as its exact stored text (`.local-runs/lane/golden10092.py`,
/// which first reproduces the earlier normalised goldens as a self-check).
const GOLDEN_MEMORIES: &str = "349167ea4fed8fdd3ef74fc16234c8ad2f051b0cf94d7f48662123e5d5a222cc";
const GOLDEN_RECALL_OBS: &str = "802b98db419706ffeafd221138eea9fe128aefb408c7bf795fa6b0dd15a89816";
const GOLDEN_ACTION_EDGES: &str =
    "e6067df81f1117e9bfa5b0dfd56c19c457513d923f619242119f97b4ec66401b";
const GOLDEN_ACTION_EDGES_KEY: &str = "03000000026131030000000261320300000006626c6f636b73";

fn spec(table: &str) -> &'static TableSpec {
    spec_for(table).unwrap_or_else(|| panic!("no spec for {table}"))
}

fn t(s: &str) -> Cell {
    Cell::Text(s.to_string())
}

/// The digest of a canonical row (#10092: [`super::row_digest`] takes only a
/// [`CanonicalRow`]); panics on a row with no canonical form.
fn row_digest(s: &TableSpec, cells: &[Cell]) -> [u8; 32] {
    super::row_digest(&CanonicalRow::parse(s, cells).expect("canonical row"))
}

const STORE: &str = "store-a";
const AGENT: &str = "ai:attester";

fn keypair() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[42_u8; 32])
}

struct Fixture {
    signing: ed25519_dalek::SigningKey,
    atts: Vec<Attestation>,
    live: Vec<LiveRow>,
    next_id: i64,
}

impl Fixture {
    fn new() -> Self {
        let mut f = Self {
            signing: keypair(),
            atts: Vec::new(),
            live: Vec::new(),
            next_id: 1,
        };
        let store = f.att(
            STORE_ROW_TABLE,
            Vec::new(),
            0,
            Op::Store,
            None,
            0,
            ZERO_DIGEST,
        );
        f.atts.push(store);
        for s in TABLES {
            let c = f.att(s.table, Vec::new(), 0, Op::Cutover, None, 0, ZERO_DIGEST);
            f.atts.push(c);
        }
        f
    }

    #[allow(clippy::too_many_arguments)]
    fn att(
        &mut self,
        table: &str,
        key: Vec<u8>,
        seq: i64,
        op: Op,
        digest: Option<[u8; 32]>,
        table_seq: i64,
        acc: [u8; 32],
    ) -> Attestation {
        let covered = spec_for(table).map(TableSpec::covered).unwrap_or_default();
        let prior = self
            .atts
            .iter()
            .filter(|a| a.table == table && a.row_key == key && a.seq > 0)
            .max_by_key(|a| a.seq)
            .map_or_else(|| ZERO_DIGEST.to_vec(), |a| a.attestation_digest.clone());
        let mut a = Attestation {
            id: self.next_id,
            table: table.to_string(),
            row_key: key,
            seq,
            op: op.as_str().to_string(),
            row_digest: digest.map(|d| d.to_vec()),
            prior_digest: if seq > 0 { prior } else { ZERO_DIGEST.to_vec() },
            agent_id: AGENT.to_string(),
            key_id: key_id_of(&self.signing.verifying_key()),
            attested_at: "2026-11-23T00:00:00.000000Z".to_string(),
            format_version: FORMAT_VERSION,
            covered_columns: covered,
            store_id: STORE.to_string(),
            table_seq,
            table_acc: acc.to_vec(),
            signature: None,
            attestation_digest: Vec::new(),
        };
        self.next_id += 1;
        sign(&mut a, &self.signing);
        a
    }

    /// Write memory row `id` (insert or update) with `content`.
    fn put_memory(&mut self, id: &str, content: &str) {
        let s = spec("memories");
        let cells = [t(id), t("[]"), Cell::Int(5), t("long"), t(content)];
        let key = encode_key(s, &cells);
        let digest = row_digest(s, &cells);
        let old = self
            .live
            .iter()
            .position(|r| r.table == "memories" && r.key == key);
        let mut acc = self.head_acc("memories");
        if let Some(i) = old {
            acc = acc_sub(&acc, &acc_term("memories", &key, &self.live[i].digest));
            self.live.remove(i);
        }
        acc = acc_add(&acc, &acc_term("memories", &key, &digest));
        let seq = self.next_seq("memories", &key);
        let table_seq = self.head_seq("memories") + 1;
        let op = if old.is_some() {
            Op::Update
        } else {
            Op::Insert
        };
        let a = self.att(
            "memories",
            key.clone(),
            seq,
            op,
            Some(digest),
            table_seq,
            acc,
        );
        self.atts.push(a);
        self.live.push(LiveRow {
            table: "memories".to_string(),
            key,
            digest,
        });
    }

    fn head_acc(&self, table: &str) -> [u8; 32] {
        self.atts
            .iter()
            .filter(|a| a.table == table)
            .max_by_key(|a| a.table_seq)
            .and_then(|a| <[u8; 32]>::try_from(a.table_acc.as_slice()).ok())
            .unwrap_or(ZERO_DIGEST)
    }

    fn head_seq(&self, table: &str) -> i64 {
        self.atts
            .iter()
            .filter(|a| a.table == table)
            .map(|a| a.table_seq)
            .max()
            .unwrap_or(0)
    }

    fn next_seq(&self, table: &str, key: &[u8]) -> i64 {
        self.atts
            .iter()
            .filter(|a| a.table == table && a.row_key == key)
            .map(|a| a.seq)
            .max()
            .unwrap_or(0)
            + 1
    }

    fn report(&self) -> Report {
        self.report_with(&anchored(&[(
            AGENT,
            self.signing.verifying_key(),
            None,
            None,
        )]))
    }

    fn report_with(&self, anchor: &anchor::AnchorLoad) -> Report {
        let high = self.atts.iter().map(|a| a.id).max();
        verify(&VerifyInput {
            live: &self.live,
            attestations: &self.atts,
            anchor,
            id_high_water: high,
            memory_id_of_key: &memory_id_of_key,
            non_canonical: &[],
            seal: &super::seal::SealState::NotSealed,
        })
    }
}

fn assert_defect(report: &Report, needle: &str) {
    assert!(
        report.defects.iter().any(|d| d.contains(needle)),
        "no defect containing {needle:?} in {:?}",
        report.defects
    );
}

mod anchor_and_canonical_tests;
mod digest_and_verify_tests;
mod oracle_and_ratchet_tests;
mod streaming_cost_tests;

use self::anchor_and_canonical_tests::{anchor_dir, anchored, other_key};
use self::oracle_and_ratchet_tests::{
    count_of, drifted_store, fixture_anchor, fixture_report, two_memories, unanchored_10116,
};
use self::streaming_cost_tests::FilterSource;
use super::stream::{self as probe, Count};

#[path = "seal_cost_10116_tests.rs"]
mod seal_cost_10116_tests;

/// Register `agent` and bind its public key in the store (#10144 fixture).
/// It lives here because the DB key-reader ratchet (#10086) exempts only
/// this file in `row_attest/`.
fn register_and_bind_for_test(
    conn: &rusqlite::Connection,
    agent: &str,
    kp: &crate::identity::keypair::AgentKeypair,
) {
    crate::db::register_agent(conn, agent, "nhi", &[]).expect("register");
    crate::db::bind_agent_pubkey_with_keypair(conn, agent, kp).expect("bind");
}

#[path = "recall_cost_10144.rs"]
mod recall_cost_10144;
