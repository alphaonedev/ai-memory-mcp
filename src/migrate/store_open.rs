// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};

use crate::store::{MemoryStore, sqlite::SqliteStore};

use super::types::SQLITE_URL_SCHEME;
#[cfg(feature = "sal-postgres")]
use super::types::is_postgres_url;

pub async fn open_store(url: &str) -> Result<Box<dyn MemoryStore>> {
    if let Some(path) = url.strip_prefix(SQLITE_URL_SCHEME) {
        // Strip the optional third slash (sqlite:///foo → /foo;
        // sqlite://./foo → ./foo).
        let clean = path
            .strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path });
        let store = SqliteStore::open(clean).context("open sqlite adapter")?;
        return Ok(Box::new(store));
    }

    #[cfg(feature = "sal-postgres")]
    if is_postgres_url(url) {
        // #3711 — the connect refusal names the store it could not reach,
        // rendered from the allowlist (scheme://host:port/db, never the
        // credentials): a caller reading "pool timed out" alone cannot tell
        // WHICH destination was unreachable, and the raw DSN must never be
        // the thing that tells them.
        let store = crate::store::postgres::PostgresStore::connect(url)
            .await
            .with_context(|| {
                // MERGE (#3435 x #3711): the const supplies the text so it
                // cannot drift across its three sites; url_display supplies the
                // target so the refusal names WHICH destination was unreachable.
                format!(
                    "{} {}",
                    crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER,
                    crate::url_display::store_url_display(url)
                )
            })?;
        return Ok(Box::new(store));
    }

    // #1579 A3 (SECURITY) — a mistyped scheme can still carry
    // credentials in the userinfo; redact before echoing.
    Err(unrecognised_store_url(url))
}

/// v1.0.0 #3435 — open the migration SOURCE, which is only ever READ.
///
/// The `sqlite://` branch goes through [`SqliteStore::open_existing_read_only`]
/// rather than [`SqliteStore::open`]: the writer funnel `Connection::open`s
/// (CREATES) a missing path and then replays the bootstrap schema + ladder
/// over it, so a mistyped `--from` used to produce an EMPTY store and a
/// `memories_read: 0` "success". A missing source is now the typed
/// [`crate::db::MISSING_DATABASE_REFUSAL`] error, and an existing one is
/// opened `SQLITE_OPEN_READ_ONLY` so the copy can never mutate what it is
/// copying from. The `postgres://` branch keeps the adapter's connect
/// semantics: a missing database is refused by the server, never created.
///
/// # Errors
///
/// A missing / unreadable / schema-behind sqlite source, an unreachable
/// postgres, or an unrecognised URL scheme.
#[allow(clippy::unused_async)]
pub async fn open_source_store(url: &str) -> Result<Box<dyn MemoryStore>> {
    if let Some(path) = url.strip_prefix(SQLITE_URL_SCHEME) {
        let clean = path
            .strip_prefix('/')
            .map_or(path, |p| if p.starts_with('/') { p } else { path });
        let store = SqliteStore::open_existing_read_only(clean)
            .context("open sqlite source (read-only, never created)")?;
        return Ok(Box::new(store));
    }

    #[cfg(feature = "sal-postgres")]
    if is_postgres_url(url) {
        let store = crate::store::postgres::PostgresStore::connect(url)
            .await
            .context(crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER)?;
        return Ok(Box::new(store));
    }

    // The URL failed BOTH scheme matches, so nothing about its shape is
    // known — it may carry a query-form password (#3667) or a libpq key/value
    // DSN whose password precedes a `://` option (#6096 r2 N1, #6100). Render
    // through the one url_display allowlist (ERRORS-09), never a local
    // "everything before ://" copy.
    Err(unrecognised_store_url(url))
}

/// The one refusal for a store URL whose scheme is neither `sqlite://` nor
/// `postgres://`. Every caller that rejects such a URL (`open_store`,
/// `open_source_store`, `schema-init`) renders it here, so the wording and
/// the redaction cannot drift between them (ERRORS-09). The URL is rendered
/// through the one `url_display` allowlist because a mistyped scheme can
/// still carry credentials in the userinfo (#1579 A3), a query-form password
/// (#3667) or a libpq key/value DSN (#6096 r2 N1, #6100).
pub(crate) fn unrecognised_store_url(url: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "unrecognised store URL: {} (expected sqlite:///path or postgres://...)",
        crate::url_display::store_url_display(url)
    )
}
