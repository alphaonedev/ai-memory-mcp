// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// The read-cut error of [`CutSource`].
const READ_CUT_10116: &str = "read cut after";
/// The high-water read error of [`CutSource`].
const HIGH_WATER_FAILED_10116: &str = "high-water read failed";
/// The count read error of [`CutSource`].
const COUNT_FAILED_10116: &str = "count read failed";
/// Clean memories streamed by the one-shot source (#10116): 100K+.
const ONE_SHOT_MEMORIES_10116: usize = 100_000;
/// Memories of the timed verify (#10116).
const TIMED_MEMORIES_10116: usize = 10_000;
/// Wall-clock ceiling of the timed all-drifted verify of
/// [`TIMED_MEMORIES_10116`] memories in a debug build (#10116).
const TIMED_VERIFY_CEILING_10116: std::time::Duration = std::time::Duration::from_secs(20);

/// A [`probe::Source`] over a held store that answers each call the way
/// the `SQLite` source queries it: it filters and orders the whole input
/// per call (by id, by table sequence then id, by row sequence then table
/// sequence then id) and refuses a run that did not see every attestation.
/// It shares no bucketing with [`probe::SliceSource`] (#10116, I3).
pub(super) struct FilterSource<'a> {
    input: &'a VerifyInput<'a>,
    /// A table whose attestations are never streamed (a dropped-table read).
    skip: Option<&'static str>,
}

impl<'a> FilterSource<'a> {
    pub(super) fn new(input: &'a VerifyInput<'a>) -> Self {
        Self { input, skip: None }
    }

    fn ordered<K: Ord>(
        &self,
        keep: impl Fn(&Attestation) -> bool,
        key: impl Fn(&Attestation) -> K,
        f: &mut dyn FnMut(&Attestation),
    ) {
        let mut v: Vec<_> = self.input.attestations.iter().filter(|a| keep(a)).collect();
        v.sort_by_key(|a| key(a));
        for a in v {
            f(a);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SourceTestErr(String);

impl std::fmt::Display for SourceTestErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::ops::Deref for SourceTestErr {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl probe::Source for FilterSource<'_> {
    type Error = SourceTestErr;

    fn other_atts(&mut self, f: &mut dyn FnMut(&Attestation)) -> Result<(), SourceTestErr> {
        self.ordered(|a| !TABLES.iter().any(|s| s.table == a.table), |a| a.id, f);
        Ok(())
    }

    fn table_atts(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), SourceTestErr> {
        if self.skip != Some(spec.table) {
            self.ordered(|a| a.table == spec.table, |a| (a.table_seq, a.id), f);
        }
        Ok(())
    }

    fn key_chain(
        &mut self,
        spec: &'static TableSpec,
        key: &[u8],
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), SourceTestErr> {
        self.ordered(
            |a| a.table == spec.table && a.row_key == key && a.op != Op::Cutover.as_str(),
            |a| (a.seq, a.table_seq, a.id),
            f,
        );
        Ok(())
    }

    fn live_rows(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&LiveRow),
    ) -> Result<(), SourceTestErr> {
        for r in self.input.live.iter().filter(|r| r.table == spec.table) {
            f(r);
        }
        Ok(())
    }

    fn non_canonical(&mut self, f: &mut dyn FnMut(String)) {
        for nc in self.input.non_canonical {
            f(nc.to_string());
        }
    }

    fn id_high_water(&mut self) -> Result<Option<i64>, SourceTestErr> {
        Ok(self.input.id_high_water)
    }

    fn finish(&mut self, atts_seen: u64) -> Result<(), SourceTestErr> {
        let total = self.input.attestations.len();
        if count_of(total) == atts_seen {
            Ok(())
        } else {
            Err(SourceTestErr(format!(
                "row attestation read covered {atts_seen} of {total} rows"
            )))
        }
    }
}

/// Pass one streamed item on unless the read is cut: after `left` items the
/// next one cuts it and nothing more is passed.
fn cut_step(left: &mut Option<usize>, cut: &mut bool, pass: impl FnOnce()) {
    if *cut {
        return;
    }
    match left {
        Some(0) => *cut = true,
        Some(n) => {
            *n -= 1;
            pass();
        }
        None => pass(),
    }
}

/// How a [`CutSource`] read fails (#10116, I4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CutAt {
    /// After this many streamed attestations and live rows.
    Items(usize),
    /// At the id high-water read.
    HighWater,
    /// At the closing count.
    Finish,
}

/// A [`probe::SliceSource`] whose read fails mid-stream (I4: a cut read is
/// an error, never a clean verdict). With `once` the failure is transient:
/// the failing call drops the rest of its items and later calls read
/// normally, so an error the verifier swallows is not masked by a later one.
struct CutSource<'a> {
    inner: probe::SliceSource<'a>,
    at: CutAt,
    left: Option<usize>,
    cut: bool,
    once: bool,
}

impl<'a> CutSource<'a> {
    fn new(input: &'a VerifyInput<'a>, at: CutAt) -> Self {
        let left = match at {
            CutAt::Items(k) => Some(k),
            CutAt::HighWater | CutAt::Finish => None,
        };
        Self {
            inner: probe::SliceSource::new(input),
            at,
            left,
            cut: false,
            once: false,
        }
    }

    fn checked(&mut self) -> Result<(), SourceTestErr> {
        match (self.cut, self.at) {
            (true, CutAt::Items(k)) => {
                if self.once {
                    self.cut = false;
                    self.left = None;
                }
                Err(SourceTestErr(format!("{READ_CUT_10116} {k} items")))
            }
            _ => Ok(()),
        }
    }
}

impl probe::Source for CutSource<'_> {
    type Error = SourceTestErr;

    fn other_atts(&mut self, f: &mut dyn FnMut(&Attestation)) -> Result<(), SourceTestErr> {
        let (left, cut) = (&mut self.left, &mut self.cut);
        let Ok(()) = self.inner.other_atts(&mut |a| cut_step(left, cut, || f(a)));
        self.checked()
    }

    fn table_atts(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), SourceTestErr> {
        let (left, cut) = (&mut self.left, &mut self.cut);
        let Ok(()) = self
            .inner
            .table_atts(spec, &mut |a| cut_step(left, cut, || f(a)));
        self.checked()
    }

    fn key_chain(
        &mut self,
        spec: &'static TableSpec,
        key: &[u8],
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), SourceTestErr> {
        let (left, cut) = (&mut self.left, &mut self.cut);
        let Ok(()) = self
            .inner
            .key_chain(spec, key, &mut |a| cut_step(left, cut, || f(a)));
        self.checked()
    }

    fn live_rows(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&LiveRow),
    ) -> Result<(), SourceTestErr> {
        let (left, cut) = (&mut self.left, &mut self.cut);
        let Ok(()) = self
            .inner
            .live_rows(spec, &mut |r| cut_step(left, cut, || f(r)));
        self.checked()
    }

    fn non_canonical(&mut self, f: &mut dyn FnMut(String)) {
        self.inner.non_canonical(f);
    }

    fn id_high_water(&mut self) -> Result<Option<i64>, SourceTestErr> {
        if self.at == CutAt::HighWater {
            return Err(SourceTestErr(HIGH_WATER_FAILED_10116.to_string()));
        }
        let Ok(high) = self.inner.id_high_water();
        Ok(high)
    }

    fn finish(&mut self, atts_seen: u64) -> Result<(), SourceTestErr> {
        if self.at == CutAt::Finish {
            return Err(SourceTestErr(COUNT_FAILED_10116.to_string()));
        }
        let Ok(()) = self.inner.finish(atts_seen);
        Ok(())
    }
}

fn fixture_input<'a>(f: &'a Fixture, anchor: &'a anchor::AnchorLoad) -> VerifyInput<'a> {
    VerifyInput {
        live: &f.live,
        attestations: &f.atts,
        anchor,
        id_high_water: f.atts.iter().map(|a| a.id).max(),
        memory_id_of_key: &memory_id_of_key,
        non_canonical: &[],
        seal: &super::seal::SealState::NotSealed,
    }
}

/// I4: a read that fails after k streamed items (lasting or transient), at
/// the high-water read or at the closing count ends the run with that exact
/// error, for every cut
/// point of a store (never a clean or partial verdict); a read that is
/// never cut gives the clean verdict.
#[test]
fn verify_fails_closed_on_a_cut_read_10116() {
    let f = two_memories();
    let anchor = fixture_anchor(&f);
    let input = fixture_input(&f, &anchor);
    let ctx = probe::Ctx {
        anchor: &anchor,
        memory_id_of_key: &memory_id_of_key,
        seal: &super::seal::SealState::NotSealed,
    };
    let items = f.atts.len() + f.live.len();
    for once in [false, true] {
        for k in 0..items {
            let mut src = CutSource::new(&input, CutAt::Items(k));
            src.once = once;
            let got = probe::run(&mut src, &ctx);
            assert_eq!(
                got.map(|(r, _)| r),
                Err(SourceTestErr(format!("read cut after {k} items"))),
                "cut after {k} of {items} (transient: {once})"
            );
        }
    }
    for (at, want) in [
        (CutAt::HighWater, "high-water read failed"),
        (CutAt::Finish, "count read failed"),
    ] {
        let got = probe::run(&mut CutSource::new(&input, at), &ctx);
        assert_eq!(
            got.map(|(r, _)| r),
            Err(SourceTestErr(want.to_string())),
            "{at:?}"
        );
    }
    let whole = probe::run(&mut CutSource::new(&input, CutAt::Items(items)), &ctx);
    let whole = whole.map(|(r, _)| r);
    assert_eq!(whole.as_ref().map(Report::ok), Ok(true), "{whole:?}");
    assert_eq!(whole, Ok(fixture_report(&f)));
}

/// I4/I2: a source that never streams one table's attestations is refused
/// by the closing count with its exact reason (a dropped table is never a
/// clean verdict).
#[test]
fn verify_refuses_a_read_that_skipped_a_table_10116() {
    let f = two_memories();
    let anchor = fixture_anchor(&f);
    let input = fixture_input(&f, &anchor);
    let ctx = probe::Ctx {
        anchor: &anchor,
        memory_id_of_key: &memory_id_of_key,
        seal: &super::seal::SealState::NotSealed,
    };
    let mut src = FilterSource::new(&input);
    src.skip = Some("memories");
    assert_eq!(
        probe::run(&mut src, &ctx).map(|(r, _)| r),
        Err(SourceTestErr(
            "row attestation read covered 24 of 28 rows".to_string(),
        ))
    );
}

/// A store of `n` clean memories generated as it is streamed, over the
/// store row and cutovers of [`Fixture::new`]. It holds no row list and
/// panics on a second read of the memories attestations or rows, or on a
/// chain re-read (I1: the verifier is single pass).
struct OneShotSource {
    base: Fixture,
    n: usize,
    att_reads: usize,
    row_reads: usize,
}

impl OneShotSource {
    fn new(n: usize) -> Self {
        Self {
            base: Fixture::new(),
            n,
            att_reads: 0,
            row_reads: 0,
        }
    }

    fn cells(i: usize) -> [Cell; 5] {
        [
            t(&format!("c{i}")),
            t("[]"),
            Cell::Int(5),
            t("long"),
            t("clean"),
        ]
    }

    fn high_water(&self) -> i64 {
        self.base.next_id - 1 + i64::try_from(self.n).unwrap_or(i64::MAX)
    }
}

impl probe::Source for OneShotSource {
    type Error = std::convert::Infallible;

    fn other_atts(&mut self, f: &mut dyn FnMut(&Attestation)) -> Result<(), Self::Error> {
        for a in self
            .base
            .atts
            .iter()
            .filter(|a| spec_for(&a.table).is_none())
        {
            f(a);
        }
        Ok(())
    }

    fn table_atts(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), Self::Error> {
        for a in self.base.atts.iter().filter(|a| a.table == spec.table) {
            f(a);
        }
        if spec.table != "memories" {
            return Ok(());
        }
        self.att_reads += 1;
        assert_eq!(self.att_reads, 1, "memories attestations read twice");
        let key_id = key_id_of(&self.base.signing.verifying_key());
        let covered = spec.covered();
        let mut acc = self.base.head_acc("memories");
        for i in 0..self.n {
            let cells = Self::cells(i);
            let key = encode_key(spec, &cells);
            let digest = row_digest(spec, &cells);
            acc = acc_add(&acc, &acc_term("memories", &key, &digest));
            let ix = i64::try_from(i).unwrap_or(i64::MAX);
            let mut a = Attestation {
                id: self.base.next_id + ix,
                table: "memories".to_string(),
                row_key: key,
                seq: 1,
                op: Op::Insert.as_str().to_string(),
                row_digest: Some(digest.to_vec()),
                prior_digest: ZERO_DIGEST.to_vec(),
                agent_id: AGENT.to_string(),
                key_id: key_id.clone(),
                attested_at: "2026-11-23T00:00:00.000000Z".to_string(),
                format_version: FORMAT_VERSION,
                covered_columns: covered.clone(),
                store_id: STORE.to_string(),
                table_seq: ix + 1,
                table_acc: acc.to_vec(),
                signature: Some(vec![0_u8; 64]),
                attestation_digest: Vec::new(),
            };
            a.attestation_digest = attestation_digest(&a);
            f(&a);
        }
        Ok(())
    }

    fn key_chain(
        &mut self,
        spec: &'static TableSpec,
        _key: &[u8],
        _f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), Self::Error> {
        panic!("{}: chain re-read of an in-order store", spec.table);
    }

    fn live_rows(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&LiveRow),
    ) -> Result<(), Self::Error> {
        if spec.table != "memories" {
            return Ok(());
        }
        self.row_reads += 1;
        assert_eq!(self.row_reads, 1, "memories rows read twice");
        for i in 0..self.n {
            let cells = Self::cells(i);
            f(&LiveRow {
                table: "memories".to_string(),
                key: encode_key(spec, &cells),
                digest: row_digest(spec, &cells),
                v1_digest: None,
            });
        }
        Ok(())
    }

    fn non_canonical(&mut self, _f: &mut dyn FnMut(String)) {}

    fn id_high_water(&mut self) -> Result<Option<i64>, Self::Error> {
        Ok(Some(self.high_water()))
    }

    fn finish(&mut self, atts_seen: u64) -> Result<(), Self::Error> {
        assert_eq!(
            atts_seen,
            count_of(self.base.atts.len() + self.n),
            "every attestation streamed once"
        );
        Ok(())
    }
}

/// I1/I2: 100K clean memories streamed from a source that holds no row
/// list and refuses a second pass verify clean, with one visit per
/// attestation and row.
#[test]
fn one_shot_100k_clean_store_verifies_in_one_pass_10116() {
    let mut src = OneShotSource::new(ONE_SHOT_MEMORIES_10116);
    let n = count_of(ONE_SHOT_MEMORIES_10116);
    let atts = count_of(src.base.atts.len()) + n;
    let anchor = unanchored_10116();
    let ctx = probe::Ctx {
        anchor: &anchor,
        memory_id_of_key: &memory_id_of_key,
        seal: &super::seal::SealState::NotSealed,
    };
    probe::reset();
    probe::set_ceiling(Count::AttVisit, atts);
    probe::set_ceiling(Count::RowVisit, n);
    let Ok((r, _)) = probe::run(&mut src, &ctx);
    let visits = (probe::get(Count::AttVisit), probe::get(Count::RowVisit));
    probe::reset();
    assert!(r.defects.is_empty(), "{:?}", r.defects.first());
    assert!(r.store_defects.is_empty(), "{:?}", r.store_defects.first());
    assert!(r.unverified_memories.is_empty());
    assert_eq!(r.tables["memories"].verified, n);
    assert_eq!(r.tables["memories"].attestations, n + 1);
    assert_eq!(visits, (atts, n));
    assert_eq!((src.att_reads, src.row_reads), (1, 1));
}

/// The timed all-drifted verify of [`TIMED_MEMORIES_10116`] memories, under
/// a wall-clock ceiling (the elapsed time is printed for the record).
#[test]
fn timed_10k_drifted_verify_10116() {
    let f = drifted_store(TIMED_MEMORIES_10116);
    let start = std::time::Instant::now();
    let r = f.report_with(&unanchored_10116());
    let took = start.elapsed();
    eprintln!("timed_10k_drifted_verify_10116: {took:?}");
    assert_eq!(r.defects.len(), TIMED_MEMORIES_10116 + 1);
    assert!(took < TIMED_VERIFY_CEILING_10116, "{took:?}");
}

#[test]
fn disordered_append_chain_relinks_via_key_chain_and_detects_nonzero_cutover() {
    use ed25519_dalek::SigningKey;

    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let key_id = key_id_of(&sk.verifying_key());
    let spec = TABLES
        .iter()
        .find(|s| s.retention == Retention::Append)
        .expect("append table spec");
    let covered = spec.covered();
    let store_id = "store-cov-test".to_string();
    let row_key = b"row-key-1".to_vec();
    let digest1 = [1u8; 32];
    let digest2 = [2u8; 32];
    let ts = "2026-01-01T00:00:00.000000Z".to_string();

    // Store row
    let mut store_att = Attestation {
        id: 1,
        table: STORE_ROW_TABLE.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: Op::Store.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: "ai:signer".to_string(),
        key_id: key_id.clone(),
        attested_at: ts.clone(),
        format_version: FORMAT_VERSION,
        covered_columns: String::new(),
        store_id: store_id.clone(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut store_att, &sk);

    // Cutover at table_seq = 1 (non-zero triggers "cutover is not the first table sequence")
    let mut cutover = Attestation {
        id: 2,
        table: spec.table.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: Op::Cutover.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: "ai:signer".to_string(),
        key_id: key_id.clone(),
        attested_at: ts.clone(),
        format_version: FORMAT_VERSION,
        covered_columns: covered.clone(),
        store_id: store_id.clone(),
        table_seq: 1,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut cutover, &sk);

    // Build valid chain seq=1 -> seq=2, but assign table_seq in reverse order
    // (seq=2 at table_seq=2, seq=1 at table_seq=3) so `disordered` is set and
    // `SliceSource::key_chain` executes to re-verify in chain order!
    let mut att1 = Attestation {
        id: 4,
        table: spec.table.to_string(),
        row_key: row_key.clone(),
        seq: 1,
        op: Op::Insert.as_str().to_string(),
        row_digest: Some(digest1.to_vec()),
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: "ai:signer".to_string(),
        key_id: key_id.clone(),
        attested_at: ts.clone(),
        format_version: FORMAT_VERSION,
        covered_columns: covered.clone(),
        store_id: store_id.clone(),
        table_seq: 3,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut att1, &sk);

    let mut att2 = Attestation {
        id: 3,
        table: spec.table.to_string(),
        row_key: row_key.clone(),
        seq: 2,
        op: Op::Update.as_str().to_string(),
        row_digest: Some(digest2.to_vec()),
        prior_digest: att1.attestation_digest.clone(),
        agent_id: "ai:signer".to_string(),
        key_id,
        attested_at: ts,
        format_version: FORMAT_VERSION,
        covered_columns: covered,
        store_id,
        table_seq: 2,
        table_acc: acc_term(spec.table, &row_key, &digest2).to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut att2, &sk);

    let atts = vec![store_att, cutover, att2, att1];
    let live = vec![LiveRow {
        table: spec.table.to_string(),
        key: row_key,
        digest: digest2,
        v1_digest: None,
    }];
    let anchor_load = unanchored_10116();
    let seal = super::seal::SealState::NotSealed;
    let input = VerifyInput {
        live: &live,
        attestations: &atts,
        anchor: &anchor_load,
        id_high_water: Some(4),
        memory_id_of_key: &memory_id_of_key,
        non_canonical: &[],
        seal: &seal,
    };
    let report = verify(&input);
    assert!(
        report
            .defects
            .iter()
            .any(|d| d.contains("cutover is not the first table sequence")),
        "expected nonzero cutover defect, got: {:?}",
        report.defects
    );
    // Because key_chain re-linked seq=1 -> seq=2 in chain order, there must be NO row chain break!
    assert!(
        !report
            .defects
            .iter()
            .any(|d| d.contains("row chain breaks")),
        "re-linked disordered chain must not report breaks: {:?}",
        report.defects
    );
}
