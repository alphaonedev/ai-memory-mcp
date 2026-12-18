// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9996 — sender-side outbound namespace scope for federation push.
//!
//! The sender decides what a peer may receive. Every `/sync/push` body is
//! cut per peer by that peer's [`PeerOutboundScope`] before it reaches the
//! transport, and the transport only accepts a [`ScopedOutbound`], a value
//! whose only constructor is [`admit`]. A peer with no configured scope is
//! [`PeerOutboundScope::Deny`] and receives nothing (deny by default).
//!
//! ## Config contract (`AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`)
//!
//! A JSON object that mirrors the inbound `AI_MEMORY_FED_PEER_ATTESTATION`
//! `PeerScope` shape, keyed by the peer URL as given in `--quorum-peers`:
//!
//! ```json
//! {"https://peer-b:9077": {"allowed_namespaces": ["team/a/**", "shared"]}}
//! ```
//!
//! An entry may also name `peer_ids` (#10037): the authenticated peer ids
//! under which that peer pulls `GET /sync/since`, at most
//! [`MAX_OUTBOUND_PEER_IDS`] per entry and each named by one entry only:
//!
//! ```json
//! {"https://peer-b:9077": {"allowed_namespaces": ["team/a/**"], "peer_ids": ["ai:peer-b"]}}
//! ```
//!
//! The pull path applies the same scope as the push lanes
//! ([`super::outbound_scope_serve`]). The peer id is the authenticated one
//! only: the id bound to the presented mTLS certificate, else an
//! `X-Peer-Id` whose signature verified. An unauthenticated request, an id
//! no entry names, an unset value or a malformed one is served nothing.
//!
//! Patterns use the receive side's own matcher
//! ([`super::peer_attestation::namespace_allowed_test_glob`]), so both sides
//! agree by construction. The all-namespaces pattern is the literal
//! [`ALL_NAMESPACES_PATTERN`] (`**`); it must be written by the operator and
//! doctor reports it as a failing posture row under
//! `--posture enterprise-federation`.
//!
//! ## Item rules
//!
//! - Items that carry a namespace (`memories`, `checkpoints`, `pendings`,
//!   `signals`, `namespace_meta`) are kept only when that namespace is in
//!   scope; an item without a string namespace is dropped (fail closed).
//! - `embeddings` ride only beside a kept memory (matched on `memory_id`).
//! - `namespace_meta_clears` entries are namespaces and are filtered as such.
//! - Id-only items (`deletions`, `archives`, `restores`, `links`, ...)
//!   carry no namespace of their own. The lane that builds the body records
//!   the namespace of every id in [`OUTBOUND_NAMESPACES_KEY`] (an
//!   [`ItemNamespaces`] map, a link naming both endpoints). An id-only item
//!   is kept only when every id it names is annotated with a namespace in
//!   scope, or the peer's scope is all-namespaces. An id whose namespace is
//!   not known sends nothing to a narrowed peer (fail closed).
//! - The annotation is sender-local: it is kept in the queued payload (so a
//!   DLQ replay re-admits the same way) and never reaches the wire
//!   ([`ScopedOutbound::body`] strips it).
//! - A body with no item left is refused ([`OutboundRefusal::NothingInScope`])
//!   and sends no request.

pub(crate) mod dispatch;
pub(crate) mod policy;

#[cfg(test)]
pub(crate) use dispatch::DispatchPlan;
pub use dispatch::{apply, apply_env, install_for_serve};
pub use policy::*;

#[cfg(test)]
use policy::label_of;
#[cfg(test)]
#[path = "../outbound_scope_tests.rs"]
mod tests;
