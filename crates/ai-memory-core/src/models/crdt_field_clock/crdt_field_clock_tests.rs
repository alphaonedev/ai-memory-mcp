// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use serde_json::json;

#[test]
fn temporal_order_uses_the_instant_not_the_bytes_4030() {
    // 10:00+02:00 is 08:00Z — EARLIER than 09:00Z although it sorts later.
    assert_eq!(
        later("2026-09-26T09:00:00Z", "2026-09-26T10:00:00+02:00"),
        "2026-09-26T09:00:00Z"
    );
    assert_eq!(
        earlier("2026-09-26T09:00:00Z", "2026-09-26T10:00:00+02:00"),
        "2026-09-26T10:00:00+02:00"
    );
    // Fractional rendering variants of one instant tie on the instant and
    // break deterministically on bytes.
    let a = "2026-09-26T09:00:00.500Z";
    let b = "2026-09-26T09:00:00.5+00:00";
    assert_eq!(later(a, b), later(b, a));
}

#[test]
fn clocks_round_trip_and_tolerate_garbage() {
    let mut c = Clocks::default();
    let t = instant_of("2026-01-01T00:00:00Z").expect("parse");
    c.leaf.insert("/k".to_string(), (t, "abcd".to_string()));
    c.floor.insert("/o".to_string(), t);
    let meta = json!({ field_names::CRDT_FIELD_CLOCKS: c.encode(t) });
    let back = Clocks::parse(&meta, t);
    assert_eq!(back.leaf.get("/k"), Some(&(t, "abcd".to_string())));
    assert_eq!(back.floor.get("/o"), Some(&t));
    let junk = json!({ field_names::CRDT_FIELD_CLOCKS: {"leaf": {"/k": 3}, "floor": 7} });
    assert!(Clocks::parse(&junk, t).is_empty());
}

#[test]
fn a_map_minted_at_another_row_clock_is_ignored() {
    // The map is bound to the row clock it was minted at: once a local
    // write re-stamps `updated_at`, the carried map is stale and every
    // value takes the write's clock (no A-B-A fingerprint resurrection).
    let minted = instant_of("2026-01-01T00:00:00Z").expect("parse");
    let later_write = instant_of("2026-01-05T00:00:00Z").expect("parse");
    let mut c = Clocks::default();
    c.leaf
        .insert("/scope".to_string(), (minted, "abcd".to_string()));
    let meta = json!({ field_names::CRDT_FIELD_CLOCKS: c.encode(minted) });
    assert!(
        !Clocks::parse(&meta, minted).is_empty(),
        "bound map honoured"
    );
    assert!(
        Clocks::parse(&meta, later_write).is_empty(),
        "a map minted before the row's current clock is stale"
    );
    // An unbound map (no `row` sub-key, e.g. hand-authored) is ignored.
    let unbound = json!({ field_names::CRDT_FIELD_CLOCKS: {
        "v": 1, "leaf": {"/scope": ["2026-01-01T00:00:00.000000Z", "abcd"]}
    }});
    assert!(Clocks::parse(&unbound, minted).is_empty());
}

#[test]
fn fingerprint_is_key_order_independent() {
    let a: Value = serde_json::from_str(r#"{"b":1,"a":[1,{"y":2,"x":1}]}"#).expect("json");
    let b: Value = serde_json::from_str(r#"{"a":[1,{"x":1,"y":2}],"b":1}"#).expect("json");
    assert_eq!(fingerprint(&a), fingerprint(&b));
    assert_ne!(fingerprint(&a), fingerprint(&json!({"b": 2})));
}
