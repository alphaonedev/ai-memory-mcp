# `ai-memory-sdk` (Rust)

Standalone first-party Rust SDK for `ai-memory` (`CV-A6`, `#10813`).

## Properties

- `#![forbid(unsafe_code)]`, `#![deny(clippy::all, clippy::pedantic, clippy::disallowed_methods)]`
- Edition `2024`, MSRV `1.98`, `publish = false` (v1.1.0)
- Zero daemon dependencies (no `rusqlite`, `sqlx`, `fastembed`, or `axum` in `[dependencies]`)
- `reqwest` with `rustls-tls` only (zero `system-proxy`, zero `native-tls`)
- Explicit `.no_proxy()` and `.redirect(Policy::none())` per `#4193` (all 3xx responses fail closed with `SdkError::RedirectRefused`)
- `ZeroizeOnDrop` on `AgentSigningKey` seeds and `SecretString` credentials; redacted `Debug` output everywhere

## Quick Start

```rust,no_run
use ai_memory_sdk::{AgentSigningKey, Client, SseConfig, StoreRequest};

# async fn demo() -> Result<(), ai_memory_sdk::SdkError> {
let client = Client::builder("https://memory.example.internal:8443")
    .bearer_token("...")
    .agent_id("ai:demo@example")
    .build()?;

let key = AgentSigningKey::from_seed([0u8; 32]);
let receipt = client
    .store(
        &StoreRequest {
            title: "pg upgrade window".into(),
            content: "Sunday 02:00-04:00 UTC".into(),
            namespace: Some("team/alpha".into()),
            kind: Some("decision".into()),
            ..Default::default()
        },
        Some(&key),
    )
    .await?;

let _ = receipt.id;

let mut stream = client.a2a().watch_stream(SseConfig::default()).await?;
while let Some(ev) = stream.next_event().await? {
    let _ = ev;
}
# Ok(())
# }
```

## Verification

```bash
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo fmt --check
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo clippy --all-targets -- -D warnings
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo test
```
