// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, CV-A3 Option B) — `GET /api/v1/a2a/stream` SSE push plane.
//!
//! Delivers content-free A2A delivery notifications to the authenticated
//! recipient with:
//! * strict per-agent credential binding (`authenticated_agent`; `401` if
//!   unauthenticated or using a shared key),
//! * monotonic cursor replay from `a2a_delivery_events` via `Last-Event-ID`
//!   (or `?since_seq=`),
//! * synthetic `lagged` event carrying `min_retained_seq` (never a
//!   cross-tenant drop count!) when `cursor < min_retained_seq` or when the
//!   in-process broadcast ring overflows,
//! * subscribe-before-replay with `seq` deduplication so zero deliveries can
//!   be dropped across the replay → live handoff, and
//! * 15s keepalive comments.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration as StdDuration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use ai_memory_sal::sal_a2a::{A2A_DELIVERY_DEFAULT_LIMIT, A2aDeliveryEvent};

use super::super::AppState;
use super::{authenticated_agent, error_response, store_ops, unauthenticated_response};

/// Capacity of the in-process A2A delivery wake broadcast ring.
pub const A2A_DELIVERY_BROADCAST_CAPACITY: usize = 256;

/// HTTP header carrying the caller's last processed monotonic SSE event id.
pub const HEADER_LAST_EVENT_ID: &str = "last-event-id";

static A2A_DELIVERY_TX: OnceLock<broadcast::Sender<A2aDeliveryEvent>> = OnceLock::new();

fn delivery_tx() -> &'static broadcast::Sender<A2aDeliveryEvent> {
    A2A_DELIVERY_TX.get_or_init(|| {
        let (tx, _rx) = broadcast::channel(A2A_DELIVERY_BROADCAST_CAPACITY);
        tx
    })
}

/// Publish a committed content-free delivery event to all live SSE subscribers.
pub fn publish_delivery_event(event: &A2aDeliveryEvent) {
    let _ = delivery_tx().send(event.clone());
}

/// Subscribe to live delivery events (called before DB replay to prevent gaps).
#[must_use]
pub fn subscribe_delivery_events() -> broadcast::Receiver<A2aDeliveryEvent> {
    delivery_tx().subscribe()
}

/// Optional query parameters for `GET /api/v1/a2a/stream`.
#[derive(Debug, Default, Deserialize)]
pub struct A2aStreamQuery {
    /// Fallback monotonic cursor when `Last-Event-ID` header is absent.
    pub since_seq: Option<i64>,
    /// Optional namespace filter.
    pub namespace: Option<String>,
}

/// Parse the monotonic replay cursor from `Last-Event-ID` (preferred) or
/// `?since_seq=` query parameter.
///
/// # Errors
///
/// Returns `Err` when a non-empty `Last-Event-ID` is not a non-negative integer.
pub fn parse_cursor(headers: &HeaderMap, query_since: Option<i64>) -> Result<i64, &'static str> {
    if let Some(raw) = headers.get(HEADER_LAST_EVENT_ID) {
        let text = raw
            .to_str()
            .map_err(|_| "Last-Event-ID must be valid UTF-8")?
            .trim();
        if !text.is_empty() {
            let parsed = text
                .parse::<i64>()
                .map_err(|_| "Last-Event-ID must be a non-negative integer")?;
            if parsed < 0 {
                return Err("Last-Event-ID must be a non-negative integer");
            }
            return Ok(parsed);
        }
    }
    match query_since {
        Some(n) if n < 0 => Err("since_seq must be a non-negative integer"),
        Some(n) => Ok(n),
        None => Ok(0),
    }
}

fn lagged_event(min_retained_seq: i64) -> Event {
    Event::default()
        .event("lagged")
        .data(json!({ "min_retained_seq": min_retained_seq }).to_string())
}

fn delivery_sse_event(evt: &A2aDeliveryEvent) -> Event {
    let data = serde_json::to_string(evt)
        .unwrap_or_else(|_| r#"{"error":"event_serialise_failed"}"#.to_string());
    Event::default()
        .id(evt.seq.to_string())
        .event(evt.event_kind.clone())
        .data(data)
}

/// Maximum replay pages drained per SSE connect before emitting `lagged`.
const MAX_REPLAY_PAGES: usize = 10;

/// Stream combining initial replay events (plus optional `lagged` marker)
/// followed by live filtered broadcast events with `seq` deduplication.
struct A2aDeliverySseStream {
    app: AppState,
    pending: std::collections::VecDeque<Event>,
    live: BroadcastStream<A2aDeliveryEvent>,
    subscriber_agent: String,
    namespace_filter: Option<String>,
    last_emitted_seq: i64,
    fallback_min_retained_seq: i64,
    lag_floor_fut: Option<Pin<Box<dyn std::future::Future<Output = i64> + Send>>>,
}

impl Stream for A2aDeliverySseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(evt) = self.pending.pop_front() {
            return Poll::Ready(Some(Ok(evt)));
        }
        if let Some(fut) = self.lag_floor_fut.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(fresh_floor) => {
                    self.lag_floor_fut = None;
                    self.fallback_min_retained_seq = fresh_floor;
                    Poll::Ready(Some(Ok(lagged_event(fresh_floor))))
                }
            };
        }
        loop {
            match Pin::new(&mut self.live).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Ok(evt))) => {
                    if evt.recipient_agent_id != self.subscriber_agent {
                        continue;
                    }
                    if let Some(ref ns) = self.namespace_filter
                        && &evt.namespace != ns
                    {
                        continue;
                    }
                    let Some(next_seq) =
                        crate::a2a::advance_sse_cursor(self.last_emitted_seq, evt.seq)
                    else {
                        continue;
                    };
                    self.last_emitted_seq = next_seq;
                    return Poll::Ready(Some(Ok(delivery_sse_event(&evt))));
                }
                Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(_n)))) => {
                    // Never surface cross-tenant drop count `_n`; fetch a fresh
                    // retention floor instead of reusing the connect-time snapshot.
                    let app = self.app.clone();
                    let fallback = self.fallback_min_retained_seq;
                    let mut fut = Box::pin(async move {
                        store_ops::store_delivery_min_retained_seq(&app)
                            .await
                            .unwrap_or(fallback)
                    });
                    return match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            self.lag_floor_fut = Some(fut);
                            Poll::Pending
                        }
                        Poll::Ready(fresh_floor) => {
                            self.fallback_min_retained_seq = fresh_floor;
                            Poll::Ready(Some(Ok(lagged_event(fresh_floor))))
                        }
                    };
                }
            }
        }
    }
}

/// `GET /api/v1/a2a/stream` — authenticated SSE push plane for A2A deliveries.
pub async fn a2a_stream_sse(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<A2aStreamQuery>,
) -> Response {
    let Some(agent) = authenticated_agent(&app, &headers) else {
        return unauthenticated_response();
    };
    let since_seq = match parse_cursor(&headers, query.since_seq) {
        Ok(seq) => seq,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": msg }))).into_response();
        }
    };
    let namespace_filter = query
        .namespace
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Subscribe BEFORE querying DB replay so no delivery committed in between
    // can be skipped (duplicates are filtered by `last_emitted_seq`).
    let rx = subscribe_delivery_events();
    let mut cursor = since_seq;
    let mut min_retained_seq = 0i64;
    let mut emitted_lag = false;
    let mut pending = std::collections::VecDeque::new();
    let mut truncated = false;

    for page_idx in 0..MAX_REPLAY_PAGES {
        let page = match store_ops::store_delivery_query_since(
            &app,
            &agent,
            cursor,
            namespace_filter.as_deref(),
            A2A_DELIVERY_DEFAULT_LIMIT,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => return error_response(&crate::a2a::wire::JsonRpcId::Null, &e),
        };
        min_retained_seq = page.min_retained_seq;
        if page_idx == 0 && page.lagged && !emitted_lag {
            pending.push_back(lagged_event(page.min_retained_seq));
            emitted_lag = true;
        }
        let fetched = page.events.len();
        for evt in &page.events {
            if let Some(next_seq) = crate::a2a::advance_sse_cursor(cursor, evt.seq) {
                cursor = next_seq;
                pending.push_back(delivery_sse_event(evt));
            }
        }
        if fetched < A2A_DELIVERY_DEFAULT_LIMIT {
            break;
        }
        if page_idx + 1 == MAX_REPLAY_PAGES {
            truncated = true;
        }
    }
    if truncated {
        pending.push_back(lagged_event(min_retained_seq.max(cursor)));
    }

    let stream = A2aDeliverySseStream {
        app,
        pending,
        live: BroadcastStream::new(rx),
        subscriber_agent: agent,
        namespace_filter,
        last_emitted_seq: cursor,
        fallback_min_retained_seq: min_retained_seq,
        lag_floor_fut: None,
    };

    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(StdDuration::from_secs(15))
                .text("keepalive"),
        )
        .into_response()
}
