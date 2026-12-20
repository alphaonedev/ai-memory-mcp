// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Transport-auth wire error labels shared between HTTP (`handlers::transport`)
//! and the MCP HTTP forwarder (`mcp::tools::store::transport`), lifted to L0
//! `errors` so `mcp` does not reach into `handlers` (#9367 K-5).
//!
//! `src/handlers/errors.rs` retains `pub(crate) use` compat shims.

/// The `error` of the transport-auth `401` (`api_key_auth`): no key, or a key
/// that is neither the shared key nor an enrolled per-agent key. The MCP
/// forwarder matches it to name a refused per-agent key (#9367 K-5).
pub(crate) const API_KEY_REFUSED_ERROR: &str = "missing or invalid API key";

/// The `error` of the per-agent key binding `403` (`api_key_auth`, #2044):
/// the `X-Agent-Id` differs from the agent the key is bound to. Matched by the
/// MCP forwarder alongside [`API_KEY_REFUSED_ERROR`] (#9367 K-5).
pub(crate) const IDENTITY_BINDING_MISMATCH_ERROR: &str = "identity_binding_mismatch";
