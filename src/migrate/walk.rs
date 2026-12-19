// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashSet};

use crate::store::MemoryStore;

/// #10060 — prefix of the one report error a refused source census records.
/// Nothing has been read from or written to the destination when it fires.
pub(super) const CENSUS_REFUSED_PREFIX: &str = "source census refused before any write: ";

/// #10064 — prefix of the one report error a refused copy walk records. The
/// copy walk reads and classifies every page before the first write, so
/// nothing has been written to the destination when it fires.
pub(super) const COPY_REFUSED_PREFIX: &str = "source copy refused before any write: ";

/// #10064 (security review r1 F2) — the exact namespaces a migrate scope
/// reads. `None` is the whole store. A canonical inbox namespace
/// `_inbox/<agent>` also covers its legacy alias `_messages/<agent>`, the
/// same pair the v98 `inbox_namespace_aliases` view hands `list` on both
/// backends; any other namespace is itself alone.
pub(super) fn scope_namespaces(namespace_filter: Option<&str>) -> Vec<Option<String>> {
    let Some(ns) = namespace_filter else {
        return vec![None];
    };
    let mut scope = vec![Some(ns.to_string())];
    if let Some(agent) = ns.strip_prefix(crate::INBOX_NAMESPACE_PREFIX) {
        scope.push(Some(format!(
            "{}{agent}",
            crate::LEGACY_INBOX_NAMESPACE_PREFIX
        )));
    }
    scope
}

/// #10064 — a source row the classifier has read from the at-rest bytes and
/// found unsealed. The field is private to this module, so the only way to
/// obtain a `Copyable` is [`copyable::classify_page`], and the write loop
/// takes nothing else (ERRORS-09, CBC-03): a row that skipped the
/// classification cannot reach `store`.
pub(super) mod copyable {
    use crate::export_paging::ExportMemoriesPage;
    use crate::models::Memory;

    /// An unsealed source row, classified at the point of copy.
    #[derive(Debug)]
    pub(in crate::migrate) struct Copyable(Memory);

    impl Copyable {
        /// The classified row, for the destination write.
        pub(in crate::migrate) fn memory(&self) -> &Memory {
            &self.0
        }
    }

    /// Classify one export page. The page query already refused a sealed
    /// row (`SEALED_EXPORT_REFUSED`) before any decrypt; this checks that it
    /// dropped none: every raw row is a carried memory, in order, and none
    /// was skipped as undecryptable. A gap refuses the page (fail closed).
    pub(super) fn classify_page(
        page: ExportMemoriesPage,
    ) -> Result<(Vec<Copyable>, Option<crate::export_paging::ExportCursor>), String> {
        let ids_match = page.scope.raw_ids.len() == page.memories.len()
            && page
                .scope
                .raw_ids
                .iter()
                .zip(&page.memories)
                .all(|(raw, mem)| raw == &mem.id);
        if !ids_match || page.undecryptable != 0 {
            return Err(format!(
                "page holds {} raw row(s) but carries {} memories ({} undecryptable)",
                page.raw_rows(),
                page.memories.len(),
                page.undecryptable
            ));
        }
        Ok((
            page.memories.into_iter().map(Copyable).collect(),
            page.next_cursor,
        ))
    }
}

/// #10060 — the source census: every migratable row id of the scope mapped
/// to its namespace, read through the classifying export page so a sealed
/// row refuses the whole run (`SEALED_EXPORT_REFUSED`) before it can be
/// decrypted or dropped. #10064 F2 — the walk covers exactly the migrate
/// scope ([`scope_namespaces`]); an unscoped run walks the whole store. The
/// walk is bounded by `max_rows` over the whole scope. It is the early
/// refusal; the copy walk classifies again at the point of copy.
pub(super) async fn source_census(
    from: &dyn MemoryStore,
    page_size: usize,
    max_rows: usize,
    scope: &[Option<String>],
) -> std::result::Result<BTreeMap<String, String>, String> {
    let as_of = chrono::Utc::now();
    let mut census: BTreeMap<String, String> = BTreeMap::new();
    for namespace in scope {
        let mut cursor: Option<crate::export_paging::ExportCursor> = None;
        loop {
            let page = from
                .export_memories_page(cursor.as_ref(), page_size, as_of, namespace.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            let (rows, next) = copyable::classify_page(page).map_err(|e| format!("census {e}"))?;
            for row in rows {
                if census.len() >= max_rows {
                    return Err(format!(
                        "source exceeds the {max_rows}-memory migrate cap; refusing \
                         to continue rather than risk silent truncation"
                    ));
                }
                let mem = row.memory();
                census.insert(mem.id.clone(), mem.namespace.clone());
            }
            match next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    Ok(census)
}

/// #10064 — the rows of one copy walk, every one classified at the point of
/// copy, and the number of pages read.
pub(super) struct CopyWalk {
    pub(super) rows: Vec<copyable::Copyable>,
    pub(super) pages: usize,
}

/// #10064 (security review r1 F1) — read the whole scope through the
/// classifying export page, BEFORE any write. A row sealed after the census
/// (an existing row sealed, or a sealed row inserted) is met here and
/// refuses the run with the exact `SEALED_EXPORT_REFUSED` text while the
/// destination is still untouched. Duplicates are skipped; the total is
/// capped at `max_rows` (the rows are held in memory until the write loop,
/// so the cap also bounds the walk's memory).
pub(super) async fn copy_walk(
    from: &dyn MemoryStore,
    page_size: usize,
    max_rows: usize,
    scope: &[Option<String>],
) -> std::result::Result<CopyWalk, String> {
    let as_of = chrono::Utc::now();
    let mut seen: HashSet<String> = HashSet::new();
    let mut walk = CopyWalk {
        rows: Vec::new(),
        pages: 0,
    };
    for namespace in scope {
        let mut cursor: Option<crate::export_paging::ExportCursor> = None;
        loop {
            let page = match from
                .export_memories_page(cursor.as_ref(), page_size, as_of, namespace.as_deref())
                .await
            {
                Ok(page) => page,
                Err(crate::store::StoreError::SealedExportRefused(r)) => {
                    return Err(format!("{COPY_REFUSED_PREFIX}{r}"));
                }
                Err(e) => {
                    return Err(format!(
                        "source list failed at copy page {}: {e}",
                        walk.pages
                    ));
                }
            };
            walk.pages += 1;
            let (rows, next) =
                copyable::classify_page(page).map_err(|e| format!("{COPY_REFUSED_PREFIX}{e}"))?;
            for row in rows {
                if !seen.insert(row.memory().id.clone()) {
                    continue;
                }
                if walk.rows.len() >= max_rows {
                    return Err(format!(
                        "source exceeds the {max_rows}-memory migrate cap; \
                         refusing to continue rather than risk silent truncation"
                    ));
                }
                walk.rows.push(row);
            }
            match next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    Ok(walk)
}

/// #10060 — compare the copy walk against the census. `Some(error)` when
/// the walk returned a row the census does not hold, or the census holds a
/// row the walk never returned. #10064 F2 — the census covers exactly the
/// migrate scope, so every census row must have been read.
pub(super) fn census_mismatch(
    census: &BTreeMap<String, String>,
    seen: &HashSet<String>,
) -> Option<String> {
    let mut extra: Vec<&String> = seen.iter().filter(|id| !census.contains_key(*id)).collect();
    extra.sort();
    if let Some(first) = extra.first() {
        return Some(format!(
            "incomplete migrate: paged read returned {} row(s) the source census \
             does not hold (first id {first}); refusing to report success",
            extra.len()
        ));
    }
    let missing: Vec<&String> = census.keys().filter(|id| !seen.contains(*id)).collect();
    missing.first().map(|first| {
        format!(
            "incomplete migrate: source census holds {} row(s) the paged read \
             never returned (first id {first}); refusing to report success",
            missing.len()
        )
    })
}
