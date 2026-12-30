// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Incremental SSE frame parser and resumable subscriber for `/api/v1/a2a/stream`
//! and A2A `SubscribeToTask`.

use std::collections::VecDeque;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use reqwest::Method;
use reqwest::header::HeaderValue;
use serde_json::Value;

use crate::client::Client;
use crate::error::SdkError;
use crate::models::SseEvent;

type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

/// Configuration for a resumable SSE push stream.
#[derive(Debug, Clone)]
pub struct SseConfig {
    /// Initial monotonic cursor passed as `Last-Event-ID` if `Some`.
    pub last_event_id: Option<u64>,
    /// Maximum number of consecutive reconnect attempts after drops.
    pub max_reconnects: usize,
    /// Base delay before reconnecting (doubles up to `max_backoff`).
    pub base_backoff: Duration,
    /// Upper bound on reconnect delay.
    pub max_backoff: Duration,
    /// Maximum single-frame buffer size in bytes (fail-closed ceiling).
    pub max_frame_bytes: usize,
}

impl Default for SseConfig {
    fn default() -> Self {
        Self {
            last_event_id: None,
            max_reconnects: 5,
            base_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(5),
            max_frame_bytes: 1_048_576,
        }
    }
}

/// Incremental SSE line/event decoder that tolerates arbitrary TCP chunk splits.
#[derive(Debug)]
pub struct SseParser {
    line_buf: Vec<u8>,
    event_type: Option<String>,
    last_id: Option<String>,
    data_lines: Vec<String>,
    frame_bytes: usize,
    max_frame_bytes: usize,
    saw_cr: bool,
}

impl SseParser {
    /// Create a new parser bounded by `max_frame_bytes`.
    #[must_use]
    pub const fn new(max_frame_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event_type: None,
            last_id: None,
            data_lines: Vec::new(),
            frame_bytes: 0,
            max_frame_bytes,
            saw_cr: false,
        }
    }

    /// Feed a chunk of raw bytes and emit any completed [`SseEvent`] frames.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Stream`] on invalid UTF-8, oversized frames, or a
    /// non-numeric event `id:` on a message frame.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, SdkError> {
        let mut events = Vec::new();
        for &b in chunk {
            if self.saw_cr {
                self.saw_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            if b == b'\r' {
                self.saw_cr = true;
                if let Some(ev) = self.flush_line()? {
                    events.push(ev);
                }
            } else if b == b'\n' {
                if let Some(ev) = self.flush_line()? {
                    events.push(ev);
                }
            } else {
                self.frame_bytes = self.frame_bytes.saturating_add(1);
                if self.frame_bytes > self.max_frame_bytes {
                    return Err(SdkError::Stream(
                        "SSE frame exceeded max_frame_bytes".into(),
                    ));
                }
                self.line_buf.push(b);
            }
        }
        Ok(events)
    }

    fn flush_line(&mut self) -> Result<Option<SseEvent>, SdkError> {
        let line_len = self.line_buf.len();
        let line = std::str::from_utf8(&self.line_buf)
            .map_err(|_| SdkError::Stream("SSE line was not valid UTF-8".into()))?
            .to_owned();
        self.line_buf.clear();

        if line.is_empty() {
            return self.dispatch_event();
        }
        if line.starts_with(':') {
            // Comment / heartbeat frame: release its bytes so idle keepalives
            // never accumulate against max_frame_bytes (`SDK-S7`/`C6`).
            self.frame_bytes = self.frame_bytes.saturating_sub(line_len);
            return Ok(None);
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        match field {
            "event" => self.event_type = Some(raw_val.to_owned()),
            "id" => {
                if !raw_val.contains('\0') {
                    self.last_id = Some(raw_val.to_owned());
                }
            }
            "data" => self.data_lines.push(raw_val.to_owned()),
            // Unknown fields and `retry:` are ignored cleanly.
            _ => {}
        }
        Ok(None)
    }

    fn dispatch_event(&mut self) -> Result<Option<SseEvent>, SdkError> {
        let event_name = self.event_type.take().unwrap_or_else(|| "message".into());
        let id_str = self.last_id.take();
        let data = self.data_lines.join("\n");
        let had_data = !self.data_lines.is_empty();
        self.data_lines.clear();
        self.frame_bytes = 0;

        if !had_data && event_name == "message" && id_str.is_none() {
            return Ok(None);
        }

        let parsed_seq = match id_str.as_deref() {
            Some("") | None => None,
            Some(s) => Some(
                s.parse::<u64>()
                    .map_err(|_| SdkError::Stream(format!("non-numeric SSE seq id '{s}'")))?,
            ),
        };

        if event_name == "lagged" {
            let parsed: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
            let min_retained_seq = parsed
                .get("min_retained_seq")
                .and_then(Value::as_u64)
                .or(parsed_seq)
                .ok_or_else(|| {
                    SdkError::Stream("lagged SSE frame missing min_retained_seq".into())
                })?;
            let requested_seq = parsed.get("requested_seq").and_then(Value::as_u64);
            return Ok(Some(SseEvent::Lagged {
                seq: parsed_seq,
                min_retained_seq,
                requested_seq,
                data,
            }));
        }

        let seq = parsed_seq
            .ok_or_else(|| SdkError::Stream("SSE message frame missing monotonic seq id".into()))?;
        Ok(Some(SseEvent::Message {
            seq,
            event: event_name,
            data,
        }))
    }
}

/// Request description used when opening or reconnecting an [`SseStream`].
enum StreamTarget {
    Get,
    Post {
        body: Value,
        headers: Vec<(String, String)>,
    },
}

/// Resumable SSE subscriber holding an active HTTP byte stream and monotonic cursor.
pub struct SseStream {
    client: Client,
    path: String,
    target: StreamTarget,
    config: SseConfig,
    last_seq: Option<u64>,
    reconnects_used: usize,
    saw_read_error: bool,
    parser: SseParser,
    pending: VecDeque<SseEvent>,
    body: Option<BoxByteStream>,
}

impl SseStream {
    pub(crate) async fn connect(
        client: Client,
        path: String,
        config: SseConfig,
    ) -> Result<Self, SdkError> {
        Self::connect_with_target(client, path, StreamTarget::Get, config).await
    }

    pub(crate) async fn connect_post(
        client: Client,
        path: String,
        body: Value,
        headers: Vec<(String, String)>,
        config: SseConfig,
    ) -> Result<Self, SdkError> {
        Self::connect_with_target(client, path, StreamTarget::Post { body, headers }, config).await
    }

    async fn connect_with_target(
        client: Client,
        path: String,
        target: StreamTarget,
        config: SseConfig,
    ) -> Result<Self, SdkError> {
        let last_seq = config.last_event_id;
        let parser = SseParser::new(config.max_frame_bytes);
        let mut stream = Self {
            client,
            path,
            target,
            config,
            last_seq,
            reconnects_used: 0,
            saw_read_error: false,
            parser,
            pending: VecDeque::new(),
            body: None,
        };
        stream.open_once().await?;
        Ok(stream)
    }

    /// Last acknowledged monotonic sequence id observed on this stream.
    #[must_use]
    pub const fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    async fn open_once(&mut self) -> Result<(), SdkError> {
        let mut req = match &self.target {
            StreamTarget::Get => self.client.request(Method::GET, &self.path)?,
            StreamTarget::Post { body, headers } => {
                let mut r = self.client.request(Method::POST, &self.path)?;
                for (name, value) in headers {
                    r = r.header(name.as_str(), value.as_str());
                }
                r.json(body)
            }
        };
        req = req.header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(seq) = self.last_seq {
            let val = HeaderValue::from_str(&seq.to_string())
                .map_err(|_| SdkError::Stream("invalid Last-Event-ID value".into()))?;
            req = req.header("last-event-id", val);
        }
        // SDK-S6: streaming calls omit the per-request read timeout so idle streams stay alive.
        let resp = self.client.send_stream_checked(req).await?;
        self.parser = SseParser::new(self.config.max_frame_bytes);
        self.body = Some(Box::pin(resp.bytes_stream()));
        Ok(())
    }

    /// Receive the next [`SseEvent`], transparently reconnecting with
    /// `Last-Event-ID` up to `config.max_reconnects` on stream EOF or read error.
    ///
    /// - Resets `reconnects_used` after delivering a valid event (`SDK-S7`/`C6`).
    /// - Deduplicates replayed message frames where `seq == last_seq` and fails
    ///   closed on strictly regressive `seq < last_seq`.
    /// - Returns `Ok(None)` when reconnects are exhausted after clean EOF, and
    ///   `Err(SdkError::Stream)` when exhausted after a mid-stream read error.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Stream`] on malformed frames, regressive `seq`, or
    /// read error exhaustion; propagates transport/redirect/API errors if
    /// reconnect fails.
    pub async fn next_event(&mut self) -> Result<Option<SseEvent>, SdkError> {
        loop {
            if let Some(ev) = self.pending.pop_front() {
                return Ok(Some(ev));
            }
            if let Some(stream) = self.body.as_mut() {
                match stream.next().await {
                    Some(Ok(bytes)) => {
                        let events = self.parser.push(&bytes)?;
                        for ev in events {
                            if self.accept_event(&ev)? {
                                self.reconnects_used = 0;
                                self.saw_read_error = false;
                                self.pending.push_back(ev);
                            }
                        }
                        continue;
                    }
                    Some(Err(_)) => {
                        self.saw_read_error = true;
                        self.body = None;
                    }
                    None => {
                        self.body = None;
                    }
                }
            }
            if self.reconnects_used >= self.config.max_reconnects {
                if self.saw_read_error {
                    return Err(SdkError::Stream(
                        "SSE stream read error persisted after max_reconnects".into(),
                    ));
                }
                return Ok(None);
            }
            let exp = u32::try_from(self.reconnects_used.min(16)).unwrap_or(16);
            let mult = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
            let delay = self
                .config
                .base_backoff
                .saturating_mul(mult)
                .min(self.config.max_backoff);
            self.reconnects_used += 1;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.open_once().await?;
        }
    }

    fn accept_event(&mut self, ev: &SseEvent) -> Result<bool, SdkError> {
        match ev {
            SseEvent::Message { seq, .. } => {
                if let Some(prev) = self.last_seq {
                    if *seq == prev {
                        return Ok(false);
                    }
                    if *seq < prev {
                        return Err(SdkError::Stream(format!(
                            "non-monotonic SSE seq {seq} < last_seq {prev}"
                        )));
                    }
                }
                self.last_seq = Some(*seq);
                Ok(true)
            }
            SseEvent::Lagged {
                seq,
                min_retained_seq,
                ..
            } => {
                let watermark = seq.unwrap_or(*min_retained_seq).max(*min_retained_seq);
                self.last_seq = Some(self.last_seq.map_or(watermark, |prev| prev.max(watermark)));
                Ok(true)
            }
        }
    }
}
