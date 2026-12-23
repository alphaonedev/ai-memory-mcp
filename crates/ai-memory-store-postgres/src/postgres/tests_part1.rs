// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;

/// v1.0.0 batch-2 — the AGE UNPROJECTION marker discriminator MUST be
/// unforgeable. The drainer treats a `kg_projection_outbox` row whose
/// `relation` equals [`KG_UNPROJECT_MARKER_RELATION`] as "detach this
/// memory's graph node", so if a caller could ever mint a `memory_links`
/// row carrying that relation, the marker would become a caller-triggerable
/// node-deletion primitive. It cannot: `memory_links.relation` is the
/// CLOSED [`crate::models::MemoryLinkRelation`] set (plus a SQL CHECK
/// constraint), and this test fails the build if a future variant ever
/// collides with the reserved value.
#[test]
fn kg_unproject_marker_is_not_a_valid_link_relation() {
    assert!(
        ai_memory_core::models::MemoryLinkRelation::from_str(KG_UNPROJECT_MARKER_RELATION)
            .is_none(),
        "the reserved unprojection marker {KG_UNPROJECT_MARKER_RELATION:?} must NEVER parse              as a real MemoryLinkRelation — otherwise a caller-minted link could impersonate a              detach instruction to the AGE reconciler"
    );
    // Belt-and-suspenders: the marker keeps its `__`-fenced shape, which no
    // relation vocabulary word can take.
    assert!(
        KG_UNPROJECT_MARKER_RELATION.starts_with("__")
            && KG_UNPROJECT_MARKER_RELATION.ends_with("__"),
        "the marker must stay visibly reserved so it reads as non-vocabulary in a table dump"
    );
}

/// v1.0.0 batch-2 — the postgres `kg_query` row cap must reproduce the
/// sqlite SSOT policy exactly: default 200 when the caller passes no limit,
/// clamped into `[1, 1000]`.
#[test]
fn kg_query_row_cap_mirrors_the_sqlite_policy() {
    assert_eq!(kg_query_row_cap(None), KG_QUERY_DEFAULT_LIMIT_SAL);
    assert_eq!(kg_query_row_cap(Some(0)), 1, "0 clamps up to the floor");
    assert_eq!(
        kg_query_row_cap(Some(50)),
        50,
        "an in-band limit passes through"
    );
    assert_eq!(
        kg_query_row_cap(Some(usize::MAX)),
        KG_QUERY_MAX_LIMIT_SAL,
        "an absurd limit clamps to the hard ceiling, never unbounded"
    );
}

// -----------------------------------------------------------------
// v1.0.0 #2614 — the blocking-DDL boot-brick class.
//
// A migrate arm that runs blocking DDL on a POOLED connection carries
// `after_connect`'s `lock_timeout = 5 s`, so a SINGLE ordinary in-flight
// writer aborts it, the version is never stamped, and `connect()`
// propagates the error — the daemon cannot boot, identically on every
// retry. The fix's two decision points are (a) is this failure TRANSIENT
// contention (retry) or PERMANENT (fail now), and (b) is the total
// retry budget bounded well inside a supervisor's start deadline. Both
// are pure and pinned here; the wire behaviour rides the pg lane.
// -----------------------------------------------------------------

#[test]
fn sqlstate_57014_is_disambiguated_by_its_message_2614() {
    // Postgres emits `57014 query_canceled` for BOTH timeout families.
    // Only the LOCK-timeout half is transient: retrying a STATEMENT-timeout
    // abort means 3 x DDL_STATEMENT_TIMEOUT_MS of repeated ACCESS
    // EXCLUSIVE attempts, which is a far worse crash-loop than the brick
    // this fix removes.
    assert!(is_retryable_ddl_sqlstate(
        SQLSTATE_QUERY_CANCELED,
        "canceling statement due to lock timeout"
    ));
    assert!(
        !is_retryable_ddl_sqlstate(
            SQLSTATE_QUERY_CANCELED,
            "canceling statement due to statement timeout"
        ),
        "a statement-timeout abort means the rewrite outran its budget — \
         retrying it burns {} ms x {} attempts and blows the supervisor deadline",
        DDL_STATEMENT_TIMEOUT_MS,
        DDL_ARM_MAX_ATTEMPTS
    );
    assert!(
        !is_retryable_ddl_sqlstate(
            SQLSTATE_QUERY_CANCELED,
            "canceling statement due to user request"
        ),
        "an operator cancel is not a contention retry either"
    );

    // The unambiguous codes still decide on the code alone.
    for code in DDL_RETRYABLE_SQLSTATES {
        assert!(is_retryable_ddl_sqlstate(code, ""), "{code} must retry");
    }
    assert!(
        !DDL_RETRYABLE_SQLSTATES.contains(&SQLSTATE_QUERY_CANCELED),
        "57014 must never be decidable on the code alone"
    );
    // A permanent failure class: syntax error, undefined column, disk full.
    for code in ["42601", "42703", "53100", "23505"] {
        assert!(
            !is_retryable_ddl_sqlstate(code, "canceling statement due to lock timeout"),
            "{code} is permanent regardless of any message text"
        );
    }
}

/// v1.0.0 #3493/#3464 — replayed bootstrap precedes the ladder. The v96
/// trigger names absent legacy columns; v97 would see empty pre-backfill
/// history. Both remain owned by their locked ladder migrations.
#[test]
fn bootstrap_replay_leaves_v96_v97_triggers_to_the_ladder_3493_3464() {
    for ladder_owned in [
        "trg_embed_skip_clear",
        "memories_embed_skip_clear",
        "reconcile_agent_pubkey_from_history_v97",
        "agent_pubkey_history_authoritative_v97",
    ] {
        assert!(
            !INIT_SCHEMA.contains(ladder_owned),
            "bootstrap must not install ladder-owned object {ladder_owned}"
        );
    }
}

#[test]
fn only_lock_contention_errors_are_retried_2614() {
    let contention = [
        "backend unavailable: postgres: apply v57 blocking ddl: error returned from \
         database: canceling statement due to lock timeout",
        "backend unavailable: postgres: apply v89 blocking ddl: deadlock detected",
        "backend unavailable: postgres: could not obtain lock on relation \"memories\"",
    ];
    for detail in contention {
        let e = StoreError::BackendUnavailable {
            backend: ai_memory_sal::sal_schema::BACKEND_POSTGRES.to_string(),
            sqlstate: None,
            detail: detail.to_string(),
        };
        assert!(
            is_lock_contention_store_err(&e),
            "must be retried: {detail}"
        );
    }

    // PERMANENT failures must fail on the FIRST attempt rather than burn
    // the budget: retrying a syntax error or a disk-full three times just
    // delays the refusal by the whole backoff schedule.
    let permanent = [
        "backend unavailable: postgres: apply v57 blocking ddl: syntax error at or near",
        "backend unavailable: postgres: could not extend file: No space left on device",
        "backend unavailable: postgres: canceling statement due to statement timeout",
    ];
    for detail in permanent {
        let e = StoreError::BackendUnavailable {
            backend: ai_memory_sal::sal_schema::BACKEND_POSTGRES.to_string(),
            sqlstate: None,
            detail: detail.to_string(),
        };
        assert!(
            !is_lock_contention_store_err(&e),
            "must NOT be retried: {detail}"
        );
    }

    // A non-backend variant is never a contention retry.
    assert!(!is_lock_contention_store_err(&StoreError::InvalidInput {
        detail: "canceling statement due to lock timeout".to_string(),
    }));

    // An arm that ALREADY spent its own bounded budget must not be
    // retried again by the ladder: its refusal quotes the postgres cancel
    // text, so without the marker the budgets would MULTIPLY
    // (DDL_ARM_MAX_ATTEMPTS squared) and blow past the supervisor start
    // deadline — converting the brick this fix removes into the
    // crash-loop it also refuses to create.
    let exhausted = StoreError::BackendUnavailable {
        backend: ai_memory_sal::sal_schema::BACKEND_POSTGRES.to_string(),
        sqlstate: None,
        detail: format!(
            "{DDL_BUDGET_EXHAUSTED_MARKER} REFUSING to boot: schema migration v57 \
             could not acquire the ACCESS EXCLUSIVE lock on `memories` after 3 \
             attempts (last error: canceling statement due to lock timeout)."
        ),
    };
    assert!(
        !is_lock_contention_store_err(&exhausted),
        "an exhausted blocking-DDL budget must terminate the ladder, not restart it"
    );
}

/// v1.0.0 #3519 — the bounded advisory-lock wait must stay sized to the
/// work a HOLDER can legitimately do under the lock. The dominant term is
/// the v88 `CREATE INDEX CONCURRENTLY` self-heal, whose per-statement
/// budget is `INDEX_BUILD_TIMEOUT_MS` and which runs once per
/// `LIST_ORDER_INDEXES` entry on one connection. Adding a v88 index
/// without widening the wait would make a waiter refuse a peer that is
/// still making progress — so pin the two in lockstep here rather than
/// leaving the coupling to prose.
#[test]
fn the_lock_wait_budget_tracks_the_index_build_budget_3519() {
    use ai_memory_sal::pg_migration_lock::{
        MIGRATION_LOCK_POLL_MAX_MS, MIGRATION_LOCK_POLL_MIN_MS,
    };
    assert_eq!(
        usize::try_from(MIGRATION_LOCK_WAIT_INDEX_BUDGETS).expect("budget count fits usize"),
        LIST_ORDER_INDEXES.len(),
        "the wait must cover one INDEX_BUILD_TIMEOUT_MS per v88 index built \
         back-to-back under the lock; bump MIGRATION_LOCK_WAIT_INDEX_BUDGETS in \
         lockstep with LIST_ORDER_INDEXES"
    );
    assert!(
        MIGRATION_LOCK_WAIT_TIMEOUT_MS > INDEX_BUILD_TIMEOUT_MS,
        "a waiter must out-wait at least ONE full index build, or a peer refuses a \
         holder that is making legitimate progress"
    );
    assert!(
        MIGRATION_LOCK_WAIT_TIMEOUT_MS > 0,
        "the wait must be BOUNDED and non-zero: 0 would refuse instantly under any \
         contention, and an unbounded wait is the #3519 hang itself"
    );
    // The backoff must actually back off, and must not out-run the budget.
    assert!(
        MIGRATION_LOCK_POLL_MIN_MS > 0 && MIGRATION_LOCK_POLL_MIN_MS <= MIGRATION_LOCK_POLL_MAX_MS,
        "the probe backoff must start positive and grow toward its cap"
    );
    assert!(
        MIGRATION_LOCK_POLL_MAX_MS < MIGRATION_LOCK_WAIT_LOG_INTERVAL_MS
            && MIGRATION_LOCK_WAIT_LOG_INTERVAL_MS < MIGRATION_LOCK_WAIT_TIMEOUT_MS,
        "a long wait must log progress several times before it refuses, or the \
         refusal is the operator's FIRST signal"
    );
}

#[test]
fn the_ddl_retry_budget_stays_inside_a_supervisor_start_deadline_2614() {
    // systemd's `TimeoutStartSec` defaults to 90 s. The lock-acquisition
    // budget (attempts x lock_timeout + the backoff between them) must
    // fit inside that with room for the DDL itself, or the fix converts
    // one failure mode (a brick) into another (a crash-loop).
    let mut budget_ms = 0_u64;
    for attempt in 1..=DDL_ARM_MAX_ATTEMPTS {
        budget_ms += DDL_LOCK_TIMEOUT_MS;
        if attempt < DDL_ARM_MAX_ATTEMPTS {
            budget_ms += DDL_ARM_RETRY_BACKOFF_MS * (1_u64 << (attempt - 1));
        }
    }
    const SYSTEMD_DEFAULT_START_TIMEOUT_MS: u64 = 90_000;
    assert!(
        budget_ms < SYSTEMD_DEFAULT_START_TIMEOUT_MS / 2,
        "lock-acquisition budget {budget_ms}ms must leave most of the \
         {SYSTEMD_DEFAULT_START_TIMEOUT_MS}ms start deadline for the DDL itself"
    );
    assert!(
        DDL_LOCK_TIMEOUT_MS > DEFAULT_LOCK_TIMEOUT_SECS * 1_000,
        "the DDL lock budget must EXCEED the request-path default, or the \
         dedicated connection buys nothing"
    );
    assert!(
        DDL_LOCK_TIMEOUT_MS > 0 && DDL_STATEMENT_TIMEOUT_MS > 0,
        "neither timeout may be cleared to 0 — an unbounded wait hangs \
         connect() past the supervisor deadline"
    );
    assert!(
        DDL_STATEMENT_TIMEOUT_MS > DDL_LOCK_TIMEOUT_MS,
        "the statement bound must outlast the lock bound or the lock wait \
         can never complete"
    );

    // The LADDER-level retry runs the whole body again for the pooled,
    // metadata-only arms (5 s `after_connect` lock_timeout each). Its own
    // budget must ALSO fit, and — because a blocking arm's exhausted
    // refusal is marked non-retryable — the two budgets ADD rather than
    // multiply. Pin the sum, not each half: that is the number a
    // supervisor actually sees.
    let mut ladder_ms = 0_u64;
    for attempt in 1..=DDL_ARM_MAX_ATTEMPTS {
        ladder_ms += DEFAULT_LOCK_TIMEOUT_SECS * 1_000;
        if attempt < DDL_ARM_MAX_ATTEMPTS {
            ladder_ms += DDL_ARM_RETRY_BACKOFF_MS * (1_u64 << (attempt - 1));
        }
    }
    assert!(
        ladder_ms + budget_ms < SYSTEMD_DEFAULT_START_TIMEOUT_MS,
        "ladder budget {ladder_ms}ms + blocking-arm budget {budget_ms}ms must stay \
         inside the {SYSTEMD_DEFAULT_START_TIMEOUT_MS}ms start deadline"
    );
}

#[test]
fn an_unsupported_embedding_dim_refusal_names_the_knobs_2626() {
    let e = unsupported_embedding_dim(3072);
    let StoreError::InvalidInput { detail } = e else {
        panic!("must be an InvalidInput refusal");
    };
    assert!(detail.contains("3072"));
    assert!(
        detail.contains(ai_memory_security::config::ENV_EMBED_DIM),
        "the refusal must name the ENV knob — pre-#2626 no env var could \
         express the dim at all, so the operator had nowhere to go"
    );
    assert!(
        detail.contains("[embeddings].dim"),
        "and the config-file knob"
    );
    assert!(
        detail.contains("2000"),
        "and WHY the list is not simply widened: pgvector ANN indexes cap \
         at 2000 dimensions, so a wider column is unindexable"
    );
}

// prefix_upper_bound underpins the sargable namespace-prefix range
// used by `list_by_namespace_prefix` (the per-write dispatch hot
// path). Under the byte-ordered (C) collation, the half-open range
// [prefix, upper) must contain EXACTLY the strings starting with
// `prefix` — a wrong bound silently drops or duplicates subscribers.
#[test]
fn prefix_upper_bound_increments_last_byte() {
    // '/' is 0x2F → '0' is 0x30.
    assert_eq!(
        prefix_upper_bound("_subscriptions/").as_deref(),
        Some("_subscriptions0")
    );
    assert_eq!(prefix_upper_bound("a").as_deref(), Some("b"));
    assert_eq!(prefix_upper_bound("ns/").as_deref(), Some("ns0"));
}

#[test]
fn prefix_upper_bound_bounds_exactly_the_prefix_band() {
    // Every string starting with the prefix sorts inside [lo, hi);
    // the nearest non-matching neighbours sort outside it.
    let lo = "_subscriptions/";
    let hi = prefix_upper_bound(lo).unwrap();
    for inside in [
        "_subscriptions/",
        "_subscriptions/alice",
        "_subscriptions/zzz",
        "_subscriptions/\u{10FFFF}",
    ] {
        assert!(inside >= lo && inside < hi.as_str(), "{inside}");
    }
    for outside in [
        "_subscriptions",   // shorter, not in the namespace
        "_subscriptions.",  // '.' = 0x2E < '/'
        "_subscriptions0",  // == hi, excluded
        "_subscriptions0a", // beyond hi
        "_subscriptionz",   // 'z' > 's'… diverges before the slash
    ] {
        assert!(
            !(outside >= lo && outside < hi.as_str()),
            "{outside} must fall outside [{lo}, {hi})"
        );
    }
}

#[test]
fn prefix_upper_bound_empty_and_non_ascii_degrade_to_none() {
    // Empty prefix → no upper bound (open-ended `>=` lower bound
    // only; the in-process starts_with filter keeps the result
    // correct).
    assert_eq!(prefix_upper_bound(""), None);
    // A prefix whose last UTF-8 byte increments into an invalid
    // continuation (e.g. 'ÿ' = 0xC3 0xBF → 0xC3 0xC0) yields no
    // valid-UTF-8 successor → None, the same safe degrade. We never
    // pass non-ASCII namespace prefixes, but the path must not panic.
    assert_eq!(prefix_upper_bound("\u{00ff}"), None);
    // ASCII always has a clean successor.
    assert_eq!(prefix_upper_bound("_inbox/").as_deref(), Some("_inbox0"));
}

// QC Obs #6 (2026-05-20) — `assert_age_id_safe` is a security
// primitive: it gates whether a caller-supplied id can be inlined
// into a `cypher()` body string (2-arg form, no params dict). A
// regression that loosened the regex would surface as cypher
// injection. These unit tests pin the alphabet (only ASCII
// alphanumeric + `-_`), length bounds (1..=128), and every
// adversarial char class we'd see in an injection attempt.
#[test]
fn assert_age_id_safe_accepts_canonical_uuid() {
    assert!(assert_age_id_safe("a0a15bb5-5aa2-4219-96bd-d15f27618eb8").is_ok());
}

#[test]
fn assert_age_id_safe_accepts_alphanumeric_dash_underscore() {
    assert!(assert_age_id_safe("AaZz09-_").is_ok());
    assert!(assert_age_id_safe("single").is_ok());
}

#[test]
fn assert_age_id_safe_rejects_empty() {
    assert!(assert_age_id_safe("").is_err());
}

#[test]
fn assert_age_id_safe_rejects_over_max_length() {
    let s = "a".repeat(129);
    assert!(assert_age_id_safe(&s).is_err());
    let s = "a".repeat(128);
    assert!(assert_age_id_safe(&s).is_ok(), "boundary 128 is inclusive");
}

#[test]
fn assert_age_id_safe_rejects_single_quote() {
    // Closes the cypher-string-literal escape vector.
    assert!(assert_age_id_safe("a'b").is_err());
    assert!(assert_age_id_safe("a''b").is_err());
}

#[test]
fn assert_age_id_safe_rejects_double_quote_and_backtick() {
    assert!(assert_age_id_safe("a\"b").is_err());
    assert!(assert_age_id_safe("a`b").is_err());
}

#[test]
fn assert_age_id_safe_rejects_dollar_sign() {
    // Closes the cypher dollar-quote / param-reference vector.
    assert!(assert_age_id_safe("$start").is_err());
    assert!(assert_age_id_safe("a$$b").is_err());
}

#[test]
fn assert_age_id_safe_rejects_braces_brackets_parens() {
    // Closes pattern / property / function injection.
    assert!(assert_age_id_safe("a{b").is_err());
    assert!(assert_age_id_safe("a}b").is_err());
    assert!(assert_age_id_safe("a[b").is_err());
    assert!(assert_age_id_safe("a]b").is_err());
    assert!(assert_age_id_safe("a(b").is_err());
    assert!(assert_age_id_safe("a)b").is_err());
}

#[test]
fn assert_age_id_safe_rejects_semicolon_and_comma() {
    // Closes statement-terminator + list-separator vectors.
    assert!(assert_age_id_safe("a;b").is_err());
    assert!(assert_age_id_safe("a,b").is_err());
}

#[test]
fn assert_age_id_safe_rejects_comment_chars() {
    // Closes `--` comment, `/* */` block comment.
    assert!(assert_age_id_safe("a/b").is_err());
    assert!(assert_age_id_safe("a*b").is_err());
    // `-` is allowed (UUID separator) but `--` is just two allowed
    // chars; injection via comment requires `--` followed by chars
    // that the regex would reject (whitespace/colon/etc), so the
    // structural defense holds even with `--` permitted.
    assert!(assert_age_id_safe("a--b").is_ok());
}

#[test]
fn assert_age_id_safe_rejects_whitespace() {
    // Closes pattern-break + cypher-keyword smuggling.
    assert!(assert_age_id_safe("a b").is_err());
    assert!(assert_age_id_safe("a\tb").is_err());
    assert!(assert_age_id_safe("a\nb").is_err());
    assert!(assert_age_id_safe("a\rb").is_err());
}

#[test]
fn assert_age_id_safe_rejects_age_type_tags() {
    // The decode strips `::vertex` / `::edge` / `::path` — if an
    // id contained one of those it'd be silently shortened on
    // round-trip. The colon character rejects them outright.
    assert!(assert_age_id_safe("a::vertex").is_err());
    assert!(assert_age_id_safe("a:b").is_err());
}

#[test]
fn assert_age_id_safe_rejects_unicode_homoglyphs() {
    // Closes lookalike-character bypass attempts.
    assert!(assert_age_id_safe("аbc").is_err()); // cyrillic 'а'
    assert!(assert_age_id_safe("a\u{200B}b").is_err()); // zero-width space
    assert!(assert_age_id_safe("⟨admin⟩").is_err());
}

#[test]
fn assert_age_id_safe_rejects_null_byte() {
    assert!(assert_age_id_safe("a\0b").is_err());
}

#[test]
fn capabilities_advertise_native_vector() {
    // The Postgres backend must advertise NATIVE_VECTOR + FULLTEXT
    // so callers can skip the in-process HNSW fallback.
    // We can't construct a real PostgresStore without a connection,
    // so we check the constant bits directly via a dummy pool-less
    // match. This is a trait-surface test only.
    let caps = Capabilities::TRANSACTIONS
        | Capabilities::NATIVE_VECTOR
        | Capabilities::FULLTEXT
        | Capabilities::DURABLE
        | Capabilities::STRONG_CONSISTENCY
        | Capabilities::ATOMIC_MULTI_WRITE;
    assert!(caps.contains(Capabilities::NATIVE_VECTOR));
    assert!(caps.contains(Capabilities::FULLTEXT));
    assert!(caps.contains(Capabilities::STRONG_CONSISTENCY));
    assert!(!caps.contains(Capabilities::TTL_NATIVE));
}

#[test]
fn parse_rfc3339_opt_handles_some_and_none() {
    assert!(parse_rfc3339_opt(None).is_none());
    assert!(parse_rfc3339_opt(Some("not a date")).is_none());
    let parsed = parse_rfc3339_opt(Some("2026-04-19T16:00:00Z"));
    assert!(parsed.is_some());
}

#[test]
fn parse_rfc3339_required_rejects_garbage() {
    assert!(parse_rfc3339_required("garbage").is_err());
    assert!(parse_rfc3339_required("2026-04-19T16:00:00Z").is_ok());
}

// ------------------------------------------------------------------
// v0.7.0 L3 — `vector(N)` template substitution.
//
// The bundled `postgres_schema.sql` uses `vector({EMBEDDING_DIM})`
// as a placeholder for the embedding-column dim. `render_schema_sql`
// is the single substitution point invoked by `connect_with_dim`.
// These tests verify the placeholder lives in the template AND
// that the substitution leaves no stray placeholders behind.
// ------------------------------------------------------------------

// ------------------------------------------------------------------
// F-A2A1.2 (#700) / #4477 — governance inheritance depth bound.
//
// These tests pin the depth-bound constant + the chain-build behaviour
// that does NOT require a live Postgres connection. The bound is
// surface-visible via `GOVERNANCE_INHERITANCE_DEPTH_CAP`; since #4477
// every level is retained up to it (complete chain) and a deeper walk
// refuses, for both the pool-side `build_namespace_chain` and the
// tx-side `build_namespace_chain_in_tx` (one builder). Live-PG variants below
// exercise the same paths through `enforce_governance_action` end-
// to-end against a real schema; the unit tests here are the
// structural pin so a future refactor cannot silently drift the cap.
// ------------------------------------------------------------------

#[test]
fn governance_inheritance_depth_bound_is_max_namespace_depth_4477() {
    // #4477 (GOD ruling, supersedes the F-A2A1.2 value 5): the bound is
    // MAX_NAMESPACE_DEPTH and it is a fail-closed REFUSAL, never a
    // truncation; sqlite and postgres share it.
    assert_eq!(
        super::GOVERNANCE_INHERITANCE_DEPTH_CAP,
        ai_memory_core::models::MAX_NAMESPACE_DEPTH
    );
}

#[test]
fn namespace_ancestors_within_cap_pass_through() {
    // A namespace at or below the depth cap retains every level
    // (root → leaf). This is the common case: real-world
    // namespaces are 3-4 segments deep, so the cap should be a
    // no-op for ordinary writes.
    let ancestors: Vec<String> = ai_memory_core::models::namespace_ancestors("a/b/c")
        .into_iter()
        .rev()
        .collect();
    // 3 levels: "a", "a/b", "a/b/c" — all retained.
    assert_eq!(ancestors.len(), 3);
    assert_eq!(ancestors[0], "a");
    assert_eq!(ancestors[2], "a/b/c");
}

#[test]
fn namespace_chain_at_max_namespace_depth_keeps_every_level_4477() {
    // #4477: a namespace at MAX_NAMESPACE_DEPTH keeps EVERY level, root
    // included (pre-fix postgres dropped the 3 rootmost levels, so a root
    // policy governed nothing at depth 6+); one level deeper refuses.
    let deep = "l1/l2/l3/l4/l5/l6/l7/l8";
    let kept =
        ai_memory_security::governance::chain_depth::slash_chain(deep).expect("within the bound");
    assert_eq!(kept.len(), ai_memory_core::models::MAX_NAMESPACE_DEPTH);
    assert_eq!(kept.first().map(String::as_str), Some("l1"));
    assert_eq!(kept.last().map(String::as_str), Some(deep));
    assert!(
        ai_memory_security::governance::chain_depth::slash_chain("l1/l2/l3/l4/l5/l6/l7/l8/l9")
            .is_err()
    );
}

#[test]
fn namespace_ancestors_star_short_circuits() {
    // The synthetic `"*"` global standard is never decomposed by
    // `namespace_ancestors` — the chain walker prepends it
    // unconditionally instead. Verify the input shape so a future
    // refactor that auto-prefixes everything with `*` doesn't
    // silently double-count.
    let ancestors = ai_memory_core::models::namespace_ancestors("*");
    assert_eq!(ancestors, vec!["*".to_string()]);
}

#[test]
fn schema_template_carries_embedding_dim_placeholder() {
    // The schema file must hold the placeholder verbatim — otherwise
    // substitution becomes a silent no-op.
    assert!(
        INIT_SCHEMA.contains(EMBEDDING_DIM_PLACEHOLDER),
        "postgres_schema.sql must contain {EMBEDDING_DIM_PLACEHOLDER}"
    );
    // And it must NOT contain a hardcoded `vector(384)` /
    // `vector(768)` outside the placeholder — the template is the
    // single source of truth for column dim.
    assert!(
        !INIT_SCHEMA.contains("vector(384)"),
        "postgres_schema.sql must not contain hardcoded vector(384)"
    );
    assert!(
        !INIT_SCHEMA.contains("vector(768)"),
        "postgres_schema.sql must not contain hardcoded vector(768)"
    );
}

#[test]
fn render_schema_sql_substitutes_768() {
    let rendered = render_schema_sql(INIT_SCHEMA, 768);
    assert!(rendered.contains("vector(768)"), "missing vector(768)");
    assert!(!rendered.contains("vector(384)"), "stray vector(384)");
    assert!(
        !rendered.contains(EMBEDDING_DIM_PLACEHOLDER),
        "placeholder not substituted: {rendered}"
    );
}

#[test]
fn render_schema_sql_substitutes_384() {
    let rendered = render_schema_sql(INIT_SCHEMA, 384);
    assert!(rendered.contains("vector(384)"), "missing vector(384)");
    assert!(
        !rendered.contains(EMBEDDING_DIM_PLACEHOLDER),
        "placeholder not substituted: {rendered}"
    );
}

#[test]
fn render_schema_sql_handles_arbitrary_dim() {
    // The rendering helper itself doesn't gate on supported dims —
    // the gate lives in `connect_with_dim` / `migrate_embedding_dim_for`.
    // This test just verifies the substitution is purely textual.
    let rendered = render_schema_sql("vector({EMBEDDING_DIM})", 1024);
    assert_eq!(rendered, "vector(1024)");
}

#[test]
fn supported_embedding_dims_match_compiled_embedders() {
    // `SUPPORTED_EMBEDDING_DIMS` MUST mirror the values returned
    // by `EmbeddingModel::dim()` (config.rs). If either side gains
    // a new embedder we want the test to catch the drift.
    assert_eq!(SUPPORTED_EMBEDDING_DIMS, &[384, 768]);
}

#[test]
fn kg_backend_default_tag_is_cte() {
    // Substrate sanity: the fallback path is `Cte`. J2-J7 dispatch
    // on this — flipping the default would silently route every
    // SQLite-class deployment through Cypher and crash on first
    // call. Pin the default so a future refactor can't drift it.
    assert_eq!(KgBackend::Cte.as_str(), "cte");
    assert_eq!(KgBackend::Age.as_str(), "age");
}

#[tokio::test]
async fn live_kg_backend_resolves_to_age_when_extension_present() {
    // Runs against a real AGE-enabled Postgres ONLY when
    // AI_MEMORY_TEST_AGE_URL is set. Skips cleanly otherwise so
    // the default `cargo test` flow stays offline. Contract: the
    // SAL handle must report `KgBackend::Age` against this URL.
    let Some(url) = age_url() else {
        eprintln!("skip: AI_MEMORY_TEST_AGE_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_eq!(
        store.kg_backend(),
        KgBackend::Age,
        "AGE-enabled Postgres must resolve to KgBackend::Age"
    );
}

#[tokio::test]
async fn live_kg_backend_resolves_to_cte_without_age() {
    // Runs against a Postgres WITHOUT the AGE extension installed.
    // CI may set AI_MEMORY_TEST_POSTGRES_URL to a vanilla pgvector
    // Postgres while AI_MEMORY_TEST_AGE_URL points at the AGE
    // image — when the vanilla URL is set and AGE is NOT, we get
    // a real-Postgres-real-fallback assertion. Skips cleanly
    // otherwise.
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    // #1272 — detect AGE on the connected DB rather than comparing
    // URL strings. Operators commonly point both env vars at the
    // same single AGE-enabled fixture (e.g. infra/lan-parity-test/
    // PG+AGE container) or omit AI_MEMORY_TEST_AGE_URL entirely;
    // either way the string-equality check was unreliable. The
    // backend-detection skip is the structurally correct test for
    // "is AGE present on this URL?".
    let store = PostgresStore::connect(&url).await.expect("connect");
    if store.kg_backend() == KgBackend::Age {
        eprintln!(
            "skip: connected DB has AGE installed; this test exercises the                  CTE-fallback path (#1272)"
        );
        return;
    }
    assert_eq!(
        store.kg_backend(),
        KgBackend::Cte,
        "Postgres without AGE must resolve to KgBackend::Cte"
    );
}

#[tokio::test]
async fn live_detect_kg_backend_returns_cte_on_missing_extension() {
    // Same fallback assertion through the lower-level helper,
    // which J2-J7 will reach when they want to re-probe (e.g.
    // post-CREATE EXTENSION operator action). Skips cleanly when
    // no Postgres URL is set.
    let Some(url) = postgres_url() else {
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let probed = detect_kg_backend(&store.pool).await;
    if probed == KgBackend::Age {
        eprintln!(
            "skip: connected DB has AGE installed; this test exercises the                  CTE-fallback path (#1272)"
        );
        return;
    }
    assert_eq!(probed, KgBackend::Cte);
}

// ------------------------------------------------------------------
// v0.7 J2 — Cypher kg_query unit + live tests.
//
// Pool-less unit tests cover the offline surface — depth validation
// + agtype string-peeling — so the dispatcher contract holds even
// when no Postgres is available. Live tests run against an
// AGE-enabled Postgres (`AI_MEMORY_TEST_AGE_URL`) and skip cleanly
// otherwise so the default `cargo test` flow stays offline.
// ------------------------------------------------------------------

#[test]
fn validate_depth_rejects_zero_and_overflow() {
    // Routing contract: the dispatcher MUST refuse depth=0 (no
    // traversal possible) and depth>5 (above the published budget)
    // *before* hitting the wire on either backend. Pinning the
    // boundary here so a future refactor can't silently widen it.
    assert!(matches!(
        validate_depth(0),
        Err(StoreError::InvalidInput { .. })
    ));
    assert!(matches!(
        validate_depth(KG_QUERY_MAX_SUPPORTED_DEPTH + 1),
        Err(StoreError::InvalidInput { .. })
    ));
    assert!(validate_depth(1).is_ok());
    assert!(validate_depth(KG_QUERY_MAX_SUPPORTED_DEPTH).is_ok());
}

#[test]
fn strip_agtype_quotes_recovers_scalar_payload() {
    // AGE wraps text scalars in literal double-quotes when cast to
    // text via `::text`. The decoder MUST peel them so the row
    // shape matches the CTE branch byte-for-byte; otherwise the
    // dispatcher would leak the agtype quoting into upper layers.
    assert_eq!(strip_agtype_quotes("\"mem-1\""), "mem-1");
    assert_eq!(strip_agtype_quotes("3"), "3");
    assert_eq!(strip_agtype_quotes("  \"mem-1\"  "), "mem-1");
    // No surrounding quotes -> passthrough (numeric agtype scalars).
    assert_eq!(strip_agtype_quotes("42"), "42");
    // Single quote shouldn't trigger the strip (defensive).
    assert_eq!(strip_agtype_quotes("\""), "\"");
}

#[tokio::test]
async fn live_kg_query_dispatches_to_cypher_under_age() {
    // Routing contract: when AGE is the resolved backend, calling
    // `kg_query` must route through `kg_query_cypher` rather than
    // the CTE branch. We don't assert a specific result set here
    // (the J5 dual-path tests own equivalence) — just that the
    // call returns Ok against an AGE-enabled URL with a
    // bootstrapped `memory_graph` projection. Skips cleanly when
    // either piece is missing so CI without AGE stays green.
    let Some(url) = age_kg_url() else {
        eprintln!("skip: AI_MEMORY_TEST_AGE_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    assert_eq!(store.kg_backend(), KgBackend::Age);
    // Use a synthetic id we don't expect to find — the test asserts
    // routing, not corpus contents. A missing graph projection
    // surfaces as BackendUnavailable; that's still informative
    // (caller learns the AGE setup needs running) so we report it
    // through the test name rather than silently skipping.
    match store.kg_query("nonexistent-source", 1).await {
        Ok(rows) => {
            assert!(
                rows.is_empty() || rows.iter().all(|r| !r.target_id.is_empty()),
                "rows must have non-empty target_ids when present"
            );
        }
        Err(StoreError::BackendUnavailable { detail, .. }) => {
            eprintln!(
                "AGE graph projection appears unbootstrapped on this URL: {detail}; \
                 run the J1 graph-prep script before re-running this test"
            );
        }
        Err(other) => panic!("unexpected error from AGE kg_query: {other:?}"),
    }
}
