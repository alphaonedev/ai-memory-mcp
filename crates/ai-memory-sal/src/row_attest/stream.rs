// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10116 / #10830 (`S3-P0-4`): the backend-neutral streaming completeness
//! verifier for `row_attestations`, supporting `FORMAT_VERSION = 2` and
//! backward-compatible verification of `FORMAT_VERSION_V1 = 1` stores.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::seal_types::{SealRecord, SealState};
use super::{
    AnchorStatus, Attestation, DEFECT_SEAL_HEAD_ROLLED_BACK, DEFECT_SEAL_ROLLED_BACK,
    FORMAT_VERSION, FORMAT_VERSION_V1, LiveRow, Op, Report, Retention, STORE_ROW_TABLE, TABLES,
    TableSpec, TableVerdict, VerifyInput, ZERO_DIGEST, acc_add, acc_term, anchor, sig_defect,
    v1_spec_for,
};

/// One counted verifier operation (#10116).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Count {
    /// One `row_attestations` row decoded from the database.
    AttRead,
    /// One live base-table row read from the database.
    RowRead,
    /// One attestation looked at by the verifier.
    AttVisit,
    /// One live row looked at by the verifier.
    RowVisit,
    /// One signature check.
    Sig,
    /// One comparison of two defect indexes (the row-local filter).
    DefectEq,
    /// One attestation re-read for a row chain stored out of order.
    ChainRead,
    /// One whole-table read gathered into a `Vec` (`read_attestations`,
    /// `read_rows`): never on a verify, arm or snapshot path (#10116).
    Gather,
    /// One write of an anchored seal file (#10116 J3).
    SealWrite,
}

impl Count {
    /// Every counter, in index order.
    #[cfg(any(test, feature = "test-support"))]
    pub const ALL_COUNTERS: [Self; COUNTERS] = [
        Self::AttRead,
        Self::RowRead,
        Self::AttVisit,
        Self::RowVisit,
        Self::Sig,
        Self::DefectEq,
        Self::ChainRead,
        Self::Gather,
        Self::SealWrite,
    ];

    #[cfg(any(test, feature = "test-support"))]
    const fn index(self) -> usize {
        match self {
            Self::AttRead => 0,
            Self::RowRead => 1,
            Self::AttVisit => 2,
            Self::RowVisit => 3,
            Self::Sig => 4,
            Self::DefectEq => 5,
            Self::ChainRead => 6,
            Self::Gather => 7,
            Self::SealWrite => 8,
        }
    }
}

/// How many counters [`Count`] has.
#[cfg(any(test, feature = "test-support"))]
const COUNTERS: usize = 9;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static COUNTS: [std::cell::Cell<u64>; COUNTERS] = Default::default();
    static CEILINGS: [std::cell::Cell<u64>; COUNTERS] =
        const { [const { std::cell::Cell::new(u64::MAX) }; COUNTERS] };
}

/// Count one `c` (a no-op outside test builds).
#[inline]
pub fn tick(c: Count) {
    #[cfg(any(test, feature = "test-support"))]
    {
        let i = c.index();
        let n = COUNTS.with(|k| {
            let n = k[i].get().saturating_add(1);
            k[i].set(n);
            n
        });
        let ceiling = CEILINGS.with(|k| k[i].get());
        assert!(n <= ceiling, "op-count ceiling exceeded: {c:?} > {ceiling}");
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = c;
}

/// The count of `c` on this thread since the last [`reset`].
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn get(c: Count) -> u64 {
    COUNTS.with(|k| k[c.index()].get())
}

/// Zero every counter and lift every ceiling on this thread.
#[cfg(any(test, feature = "test-support"))]
pub fn reset() {
    for c in Count::ALL_COUNTERS {
        COUNTS.with(|k| k[c.index()].set(0));
        CEILINGS.with(|k| k[c.index()].set(u64::MAX));
    }
}

/// Panic once `c` passes `n` on this thread (a named op-count ceiling).
#[cfg(any(test, feature = "test-support"))]
pub fn set_ceiling(c: Count, n: u64) {
    CEILINGS.with(|k| k[c.index()].set(n));
}

/// #10094: the index of a row-local defect. Each comparison is counted, so
/// a quadratic membership filter shows in the probe.
#[derive(Debug, Clone, Copy, Eq)]
pub struct RowIx(pub(crate) usize);

impl PartialEq for RowIx {
    fn eq(&self, other: &Self) -> bool {
        tick(Count::DefectEq);
        self.0 == other.0
    }
}

impl std::hash::Hash for RowIx {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// Where [`run`] reads a store from (#10116). Each method streams its rows
/// to `f` in the order it names; a read error ends the run with that error
/// (fail closed: a cut read is never a clean verdict).
pub trait Source {
    /// The read error.
    type Error;
    /// Whether to skip SQLite-only tables (true for PostgreSQL sources).
    fn skip_sqlite_only(&self) -> bool {
        false
    }
    /// Every attestation whose table is not one of [`TABLES`] (the store
    /// identity row among them), any order.
    fn other_atts(&mut self, f: &mut dyn FnMut(&Attestation)) -> Result<(), Self::Error>;
    /// Every attestation of `spec`, by table sequence, then id.
    fn table_atts(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), Self::Error>;
    /// Every attestation of `spec` with row key `key` that is not a cutover,
    /// by row sequence, then table sequence, then id (a re-read, only for a
    /// row chain stored out of order).
    fn key_chain(
        &mut self,
        spec: &'static TableSpec,
        key: &[u8],
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), Self::Error>;
    /// Every live row of `spec`.
    fn live_rows(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&LiveRow),
    ) -> Result<(), Self::Error>;
    /// The defect line of every live row with no canonical form (#10092),
    /// in read order; asked once, after the last [`Source::live_rows`] call.
    fn non_canonical(&mut self, f: &mut dyn FnMut(String));
    /// The id high-water mark of `row_attestations`.
    ///
    /// # Errors
    ///
    /// The read error.
    fn id_high_water(&mut self) -> Result<Option<i64>, Self::Error>;
    /// Called last with the number of attestations streamed; a source that
    /// can count its table refuses a run that did not see every row.
    ///
    /// # Errors
    ///
    /// The read error, or the count mismatch.
    fn finish(&mut self, atts_seen: u64) -> Result<(), Self::Error>;
}

/// What [`run`] needs beside the source.
pub struct Ctx<'a> {
    /// The out-of-database trust anchor (A-2).
    pub anchor: &'a anchor::AnchorLoad,
    /// Decode a memories key to its id.
    pub memory_id_of_key: &'a dyn Fn(&[u8]) -> Option<String>,
    /// The anchored seal of the store.
    pub seal: &'a SealState,
}

/// The newest attestation of one row key.
struct Latest {
    id: i64,
    seq: i64,
    delete: bool,
    format_version: i64,
    row_digest: Option<Vec<u8>>,
}

/// The chain state of one row key (I1: per key, never per attestation).
struct KeyState {
    /// Attestations seen for the key.
    count: i64,
    last_seq: i64,
    last_digest: Vec<u8>,
    /// Ids of the attestations at which the chain breaks, in chain order.
    breaks: Vec<i64>,
    /// A row sequence went down in table order: the chain is re-read.
    disordered: bool,
    seen_live: bool,
    latest: Latest,
}

impl KeyState {
    fn new(a: &Attestation) -> Self {
        Self {
            count: 0,
            last_seq: a.seq,
            last_digest: ZERO_DIGEST.to_vec(),
            breaks: Vec::new(),
            disordered: false,
            seen_live: false,
            latest: Latest::of(a),
        }
    }

    /// One chain link in chain order (Append retention).
    fn link(&mut self, a: &Attestation) {
        let want_seq = self.count.saturating_add(1);
        let want_prior = if self.count == 0 {
            ZERO_DIGEST.as_slice()
        } else {
            self.last_digest.as_slice()
        };
        if a.seq != want_seq || a.prior_digest != want_prior {
            self.breaks.push(a.id);
        }
        self.count = self.count.saturating_add(1);
        a.attestation_digest.clone_into(&mut self.last_digest);
    }
}

impl Latest {
    fn of(a: &Attestation) -> Self {
        Self {
            id: a.id,
            seq: a.seq,
            delete: a.op == Op::Delete.as_str(),
            format_version: a.format_version,
            row_digest: a.row_digest.clone(),
        }
    }
}

/// The store-wide state of one run.
struct Visit {
    seen: u64,
    max_id: Option<i64>,
    seal: SealRecord,
    stores: u64,
    store_id: Option<String>,
    store_format_version: Option<i64>,
}

impl Visit {
    fn att(&mut self, a: &Attestation) {
        tick(Count::AttVisit);
        self.seen = self.seen.saturating_add(1);
        self.max_id = Some(self.max_id.map_or(a.id, |m| m.max(a.id)));
        self.seal.add(a);
    }
}

/// The lines and state of one attested table.
struct TableRun<'s> {
    spec: &'static TableSpec,
    store_id: &'s str,
    covered_v2: String,
    covered_v1: Option<String>,
    is_legacy_v1_store: bool,
    anchor: &'s anchor::AnchorLoad,
    per_att: Vec<String>,
    windows: Vec<String>,
    cutover_seq: Option<i64>,
    prev: Option<(i64, i64)>,
    head: Option<(i64, Vec<u8>)>,
    count: u64,
    keys: BTreeMap<Vec<u8>, KeyState>,
}

impl TableRun<'_> {
    fn format_and_columns_valid(&self, a: &Attestation) -> bool {
        if a.format_version == FORMAT_VERSION && a.covered_columns == self.covered_v2 {
            return true;
        }
        // S3-P0-4 (#10830): FORMAT_VERSION = 1 is ONLY accepted on legacy v1
        // stores (`__store__.format_version == 1`). A v2 store refuses v1
        // attestations fail-closed so an attacker cannot downgrade a v2 table
        // to bypass `memories.lifecycle_state` or the 12 new columns.
        if self.is_legacy_v1_store
            && a.format_version == FORMAT_VERSION_V1
            && self.covered_v1.as_deref() == Some(a.covered_columns.as_str())
        {
            return true;
        }
        false
    }

    fn att(&mut self, a: &Attestation) {
        let t = self.spec.table;
        self.count = self.count.saturating_add(1);
        if let Some(defect) = sig_defect(a, self.anchor) {
            self.per_att.push(format!("{t}: {defect}"));
        }
        if a.store_id != self.store_id {
            self.per_att
                .push(format!("{t}: attestation {} names another store", a.id));
        }
        if !self.format_and_columns_valid(a) {
            self.per_att.push(format!(
                "{t}: attestation {} format or covered columns differ",
                a.id
            ));
        }
        if Op::parse(&a.op).is_none() {
            self.per_att
                .push(format!("{t}: attestation {} has unknown op {}", a.id, a.op));
        }
        if let Some((prev_id, prev_seq)) = self.prev {
            let ok = match self.spec.retention {
                Retention::Append => prev_seq.checked_add(1) == Some(a.table_seq),
                Retention::Supersede => a.table_seq > prev_seq,
            };
            if !ok {
                self.windows.push(format!(
                    "{t}: table sequence breaks between attestations {prev_id} and {}",
                    a.id
                ));
            }
        }
        self.prev = Some((a.id, a.table_seq));
        match &mut self.head {
            Some((seq, acc)) => {
                *seq = a.table_seq;
                a.table_acc.clone_into(acc);
            }
            None => self.head = Some((a.table_seq, a.table_acc.clone())),
        }
        if a.op == Op::Cutover.as_str() {
            if self.cutover_seq.is_none() {
                self.cutover_seq = Some(a.table_seq);
            }
            return;
        }
        let append = self.spec.retention == Retention::Append;
        let key = match self.keys.get_mut(a.row_key.as_slice()) {
            Some(k) => k,
            None => self
                .keys
                .entry(a.row_key.clone())
                .or_insert_with(|| KeyState::new(a)),
        };
        if a.seq >= key.latest.seq {
            key.latest = Latest::of(a);
        }
        if append && !key.disordered {
            if a.seq < key.last_seq {
                key.disordered = true;
            } else {
                key.link(a);
            }
        }
        key.last_seq = a.seq;
    }
}

/// The verdict of one store, read once from `src` (#10116), with the seal
/// marks of every attestation it read ([`SealRecord::of`] of the store).
///
/// # Errors
///
/// The first read error of `src`; never a partial report.
pub fn run<S: Source>(src: &mut S, ctx: &Ctx<'_>) -> Result<(Report, SealRecord), S::Error> {
    let skip_sqlite_only = src.skip_sqlite_only();
    let mut visit = Visit {
        seen: 0,
        max_id: None,
        seal: SealRecord::default(),
        stores: 0,
        store_id: None,
        store_format_version: None,
    };
    src.other_atts(&mut |a| {
        visit.att(a);
        if a.table == STORE_ROW_TABLE {
            visit.stores = visit.stores.saturating_add(1);
            if visit.store_id.is_none() {
                visit.store_id = Some(a.store_id.clone());
                visit.store_format_version = Some(a.format_version);
            }
        }
    })?;
    let store_id = match (visit.stores, visit.store_id.take()) {
        (1, Some(id)) => Ok(id),
        (0, _) => Err("row_attestations has no store-identity row"),
        _ => Err("row_attestations has more than one store-identity row"),
    };
    let store_id = match store_id {
        Ok(id) => id,
        Err(line) => {
            for spec in TABLES {
                if skip_sqlite_only && spec.sqlite_only {
                    continue;
                }
                src.table_atts(spec, &mut |a| visit.att(a))?;
                src.live_rows(spec, &mut |_| tick(Count::RowVisit))?;
            }
            let mut defects = Vec::new();
            src.non_canonical(&mut |d| defects.push(d));
            defects.push(line.to_string());
            src.finish(visit.seen)?;
            let report = Report {
                anchor: AnchorStatus::of(ctx.anchor),
                tables: BTreeMap::new(),
                store_defects: defects.clone(),
                defects,
                unverified_memories: BTreeSet::new(),
            };
            return Ok((report, visit.seal));
        }
    };
    let is_legacy_v1_store = visit.store_format_version == Some(FORMAT_VERSION_V1);
    let sealed = match ctx.seal {
        SealState::Sealed(rec) => Some(rec),
        SealState::NotSealed | SealState::Unreadable { .. } => None,
    };
    let mut lines: Vec<String> = Vec::new();
    let mut row_local: HashSet<RowIx> = HashSet::new();
    let mut tables: BTreeMap<String, TableVerdict> = BTreeMap::new();
    let mut unverified = BTreeSet::new();
    for spec in TABLES {
        if skip_sqlite_only && spec.sqlite_only {
            continue;
        }
        let v1_spec = v1_spec_for(spec.table);
        let mut tr = TableRun {
            spec,
            store_id: &store_id,
            covered_v2: spec.covered(),
            covered_v1: v1_spec.map(TableSpec::covered),
            is_legacy_v1_store,
            anchor: ctx.anchor,
            per_att: Vec::new(),
            windows: Vec::new(),
            cutover_seq: None,
            prev: None,
            head: None,
            count: 0,
            keys: BTreeMap::new(),
        };
        src.table_atts(spec, &mut |a| {
            visit.att(a);
            tr.att(a);
        })?;
        // Backward-compatible v1 store verification: a store created at
        // FORMAT_VERSION = 1 has cutovers for the 14 v1 tables only. If a
        // v2-only table has zero attestations in a pure v1 store, do not
        // falsely fail it as "no cutover watermark" (still verify if it HAS
        // attestations, and ALWAYS require cutovers for every table once
        // upgraded to FORMAT_VERSION = 2).
        if is_legacy_v1_store && v1_spec.is_none() && tr.count == 0 {
            continue;
        }
        let verdict = tables.entry(spec.table.to_string()).or_default();
        verdict.attestations = tr.count;
        let t = spec.table;
        let Some(cutover_seq) = tr.cutover_seq else {
            lines.push(format!("{t}: no cutover watermark"));
            src.live_rows(spec, &mut |_| tick(Count::RowVisit))?;
            continue;
        };
        // A chain stored out of table order is re-read in chain order.
        if spec.retention == Retention::Append {
            for (key, k) in tr.keys.iter_mut().filter(|(_, k)| k.disordered) {
                k.count = 0;
                k.breaks.clear();
                src.key_chain(spec, key, &mut |a| {
                    tick(Count::ChainRead);
                    k.link(a);
                })?;
            }
        }
        lines.append(&mut tr.per_att);
        lines.append(&mut tr.windows);
        let head_seq = tr.head.as_ref().map_or(0, |(s, _)| *s);
        if let Some(&sealed_head) = sealed.and_then(|rec| rec.heads.get(t))
            && head_seq < sealed_head
        {
            lines.push(format!(
                "{t}: {DEFECT_SEAL_HEAD_ROLLED_BACK}: head {head_seq}, sealed {sealed_head}"
            ));
        }
        if cutover_seq != 0 {
            lines.push(format!("{t}: cutover is not the first table sequence"));
        }
        for k in tr.keys.values() {
            for id in &k.breaks {
                lines.push(format!("{t}: row chain breaks at attestation {id}"));
            }
        }
        let mut acc = ZERO_DIGEST;
        let mut attested_acc = ZERO_DIGEST;
        let mut drifted = false;
        src.live_rows(spec, &mut |row| {
            tick(Count::RowVisit);
            let latest = tr.keys.get_mut(row.key.as_slice()).map(|k| {
                k.seen_live = true;
                &k.latest
            });
            // Select the v1 digest ONLY on a legacy v1 store when the row's
            // latest attestation was written under FORMAT_VERSION = 1; v2
            // stores always verify the full v2 digest (prevents v1 downgrade).
            let effective_digest = match latest {
                Some(l) if is_legacy_v1_store && l.format_version == FORMAT_VERSION_V1 => {
                    row.v1_digest.unwrap_or(row.digest)
                }
                _ => row.digest,
            };
            acc = acc_add(&acc, &acc_term(t, &row.key, &effective_digest));
            if let Some(attested) = latest
                .filter(|l| !l.delete)
                .and_then(|l| l.row_digest.as_deref())
                .and_then(|r| <[u8; 32]>::try_from(r).ok())
            {
                attested_acc = acc_add(&attested_acc, &acc_term(t, &row.key, &attested));
            }
            let line = match latest {
                Some(l) if l.delete => format!("{t}: live row has a delete as latest attestation"),
                Some(l) if l.row_digest.as_deref() == Some(&effective_digest[..]) => {
                    verdict.verified += 1;
                    return;
                }
                Some(l) => format!("{t}: live row differs from its latest attestation {}", l.id),
                None => format!("{t}: live row has no attestation"),
            };
            drifted = true;
            row_local.insert(RowIx(lines.len()));
            lines.push(line);
            if t == "memories"
                && let Some(id) = (ctx.memory_id_of_key)(&row.key)
            {
                unverified.insert(id);
            }
        })?;
        for k in tr.keys.values() {
            if !k.latest.delete && !k.seen_live {
                lines.push(format!(
                    "{t}: attested row is gone without a delete attestation"
                ));
            }
        }
        if let Some((seq, table_acc)) = &tr.head
            && *table_acc != acc
        {
            if drifted && *table_acc == attested_acc {
                row_local.insert(RowIx(lines.len()));
            }
            lines.push(format!(
                "{t}: live rows do not match the signed table head (table_seq {seq})"
            ));
        }
    }
    let mut defects: Vec<String> = Vec::new();
    src.non_canonical(&mut |d| defects.push(d));
    let high_water = src.id_high_water()?;
    src.finish(visit.seen)?;
    let max_id = visit.max_id;
    if max_id != high_water {
        defects.push(format!(
            "row_attestations tail truncated: newest id {max_id:?}, high-water {high_water:?}"
        ));
    }
    if let SealState::Unreadable { path, why } = ctx.seal {
        defects.push(super::seal_types::format_unreadable_seal(path, why));
    }
    if let Some(rec) = sealed
        && max_id.unwrap_or(0) < rec.high_water
    {
        defects.push(format!(
            "{DEFECT_SEAL_ROLLED_BACK}: newest id {max_id:?}, sealed {}",
            rec.high_water
        ));
    }
    let offset = defects.len();
    defects.append(&mut lines);
    let store_defects = defects
        .iter()
        .enumerate()
        .filter(|(i, _)| {
            i.checked_sub(offset)
                .is_none_or(|rel| !row_local.contains(&RowIx(rel)))
        })
        .map(|(_, x)| x.clone())
        .collect();
    let report = Report {
        anchor: AnchorStatus::of(ctx.anchor),
        tables,
        defects,
        unverified_memories: unverified,
        store_defects,
    };
    Ok((report, visit.seal))
}

/// The slice adapter of [`run`]: a store already held in memory (the unit
/// tests and the `PostgreSQL` caller of [`super::verify`]).
pub struct SliceSource<'a> {
    input: &'a VerifyInput<'a>,
    others: Vec<&'a Attestation>,
    buckets: Vec<Vec<&'a Attestation>>,
    live: Vec<Vec<&'a LiveRow>>,
    chains: Vec<Option<Vec<&'a Attestation>>>,
    skip_sqlite_only: bool,
}

impl<'a> SliceSource<'a> {
    /// Bucket `input` by table (stable, so equal table sequences keep their
    /// input order).
    #[must_use]
    pub fn new(input: &'a VerifyInput<'a>) -> Self {
        Self::with_backend(input, false)
    }

    /// Bucket `input` by table, optionally skipping SQLite-only tables.
    #[must_use]
    pub fn with_backend(input: &'a VerifyInput<'a>, skip_sqlite_only: bool) -> Self {
        let index: HashMap<&str, usize> = TABLES
            .iter()
            .enumerate()
            .map(|(i, s)| (s.table, i))
            .collect();
        let mut others = Vec::new();
        let mut buckets: Vec<Vec<&'a Attestation>> = TABLES.iter().map(|_| Vec::new()).collect();
        for a in input.attestations {
            match index
                .get(a.table.as_str())
                .and_then(|&i| buckets.get_mut(i))
            {
                Some(b) => b.push(a),
                None => others.push(a),
            }
        }
        for b in &mut buckets {
            b.sort_by_key(|a| a.table_seq);
        }
        let mut live: Vec<Vec<&'a LiveRow>> = TABLES.iter().map(|_| Vec::new()).collect();
        for r in input.live {
            if let Some(b) = index.get(r.table.as_str()).and_then(|&i| live.get_mut(i)) {
                b.push(r);
            }
        }
        Self {
            input,
            others,
            buckets,
            live,
            chains: TABLES.iter().map(|_| None).collect(),
            skip_sqlite_only,
        }
    }

    fn slot(spec: &TableSpec) -> Option<usize> {
        TABLES.iter().position(|s| s.table == spec.table)
    }
}

impl Source for SliceSource<'_> {
    type Error = std::convert::Infallible;

    fn skip_sqlite_only(&self) -> bool {
        self.skip_sqlite_only
    }

    fn other_atts(&mut self, f: &mut dyn FnMut(&Attestation)) -> Result<(), Self::Error> {
        for a in &self.others {
            f(a);
        }
        Ok(())
    }

    fn table_atts(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), Self::Error> {
        if let Some(b) = Self::slot(spec).and_then(|i| self.buckets.get(i)) {
            for a in b {
                f(a);
            }
        }
        Ok(())
    }

    fn key_chain(
        &mut self,
        spec: &'static TableSpec,
        key: &[u8],
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<(), Self::Error> {
        let Some(i) = Self::slot(spec) else {
            return Ok(());
        };
        let (Some(slot), Some(bucket)) = (self.chains.get_mut(i), self.buckets.get(i)) else {
            return Ok(());
        };
        let chain = slot.get_or_insert_with(|| {
            let mut c: Vec<&Attestation> = bucket
                .iter()
                .copied()
                .filter(|a| a.op != Op::Cutover.as_str())
                .collect();
            c.sort_by(|x, y| x.row_key.cmp(&y.row_key).then(x.seq.cmp(&y.seq)));
            c
        });
        let lo = chain.partition_point(|a| a.row_key.as_slice() < key);
        let hi = chain.partition_point(|a| a.row_key.as_slice() <= key);
        for a in chain.get(lo..hi).unwrap_or_default() {
            f(a);
        }
        Ok(())
    }

    fn live_rows(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&LiveRow),
    ) -> Result<(), Self::Error> {
        if let Some(b) = Self::slot(spec).and_then(|i| self.live.get(i)) {
            for r in b {
                f(r);
            }
        }
        Ok(())
    }

    fn non_canonical(&mut self, f: &mut dyn FnMut(String)) {
        for nc in self.input.non_canonical {
            f(nc.to_string());
        }
    }

    fn id_high_water(&mut self) -> Result<Option<i64>, Self::Error> {
        Ok(self.input.id_high_water)
    }

    fn finish(&mut self, _atts_seen: u64) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row_attest::{key_id_of, memory_id_of_key, sign};
    use ed25519_dalek::SigningKey;

    #[test]
    fn disordered_append_chain_relinks_via_key_chain_and_detects_nonzero_cutover() {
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
        let anchor_load = anchor::AnchorLoad::Unanchored(anchor::Unanchored::NotConfigured {
            why: "unit-test".to_string(),
        });
        let seal = SealState::NotSealed;
        let input = VerifyInput {
            live: &live,
            attestations: &atts,
            anchor: &anchor_load,
            id_high_water: Some(4),
            memory_id_of_key: &memory_id_of_key,
            non_canonical: &[],
            seal: &seal,
        };
        let report = super::super::verify(&input);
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
}
