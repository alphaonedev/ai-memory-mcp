// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4064 — delimiter-exact recovery after an oversized MCP stdio line.
//!
//! When a JSON-RPC line overruns [`MCP_MAX_LINE_BYTES`] the stdio loop
//! emits one `-32700` and must resume on the NEXT frame. The pre-#4064 drain
//! read whole 8 KiB chunks with `Read::read` and stopped at the first chunk
//! containing a newline — discarding every byte after that newline in the same
//! chunk. Valid requests a client had already pipelined behind the bad frame
//! (a coalesced pipe write, or a regular-file stdin) vanished with no response,
//! or survived as a truncated tail that produced a spurious later parse error.
//!
//! [`drain_oversize_line`] consumes through the first `\n` ONLY, via
//! `BufRead::fill_buf` / `consume`, leaving every later byte buffered for the
//! next `read_until`. The drain ceiling ([`MCP_MAX_DRAIN_BYTES`]) still
//! bounds work on a never-terminated stream.

use std::io::{self, BufRead};

/// #1249 — per-line byte cap on the MCP stdio JSON-RPC parser. 16 MiB
/// is well above the largest realistic tool-input payload (the wire
/// trimmer keeps `tools/list` under ~11k cl100k tokens, ~50 KB of JSON;
/// the heaviest individual store/recall calls are under 1 MB) while
/// still bounded enough that an OOM-vector peer cannot exhaust the
/// daemon's address space. On overrun the loop emits a `-32700` parse
/// error, drains the rest of the offending line, and continues serving.
pub const MCP_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// #1249 — hard ceiling on the post-overrun drain so a peer that
/// streams a never-ending sequence of non-newline bytes cannot keep
/// the daemon's drain loop spinning forever. When this ceiling fires
/// the daemon emits a final `-32700` and exits cleanly so an operator
/// process supervisor can restart it.
pub const MCP_MAX_DRAIN_BYTES: usize = 64 * 1024 * 1024;

/// How [`drain_oversize_line`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// The offending line's `\n` was consumed; the reader is positioned on the
    /// first byte of the next frame (anything after the newline is untouched).
    Terminated,
    /// End of input before a newline — the offending line was the last one.
    Eof,
    /// `ceiling` bytes were discarded with no newline in sight; the caller
    /// closes the stream rather than serve an unbounded peer.
    CeilingHit,
}

/// Discard the remainder of an oversized line: every byte up to AND
/// including the first `\n`, never a byte past it, and at most `ceiling`
/// bytes of line content before giving up.
///
/// # Errors
/// Any non-`Interrupted` I/O error from the underlying reader.
pub fn drain_oversize_line<R: BufRead + ?Sized>(
    reader: &mut R,
    ceiling: usize,
) -> io::Result<DrainOutcome> {
    let mut drained: usize = 0;
    loop {
        if drained >= ceiling {
            return Ok(DrainOutcome::CeilingHit);
        }
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            return Ok(DrainOutcome::Eof);
        }
        // Only look inside the remaining budget, so the ceiling is exact.
        let window = &buf[..buf.len().min(ceiling - drained)];
        if let Some(pos) = window.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(DrainOutcome::Terminated);
        }
        let n = window.len();
        reader.consume(n);
        drained += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Read as _};

    /// The bytes after the terminating newline survive, whatever the
    /// terminator's position inside the reader's buffer.
    #[test]
    fn keeps_every_byte_after_the_newline_at_every_offset_4064() {
        for cap in [1usize, 2, 3, 7, 8, 64, 8192] {
            for junk in 0..20usize {
                let mut input = vec![b'x'; junk];
                input.extend_from_slice(b"\n{\"a\":1}\n{\"b\"");
                let mut reader = BufReader::with_capacity(cap, input.as_slice());
                assert_eq!(
                    drain_oversize_line(&mut reader, 1 << 20).expect("drain"),
                    DrainOutcome::Terminated
                );
                let mut rest = Vec::new();
                reader.read_to_end(&mut rest).expect("rest");
                assert_eq!(rest, b"{\"a\":1}\n{\"b\"", "cap={cap} junk={junk}");
            }
        }
    }

    #[test]
    fn eof_before_newline_is_reported_4064() {
        let mut reader = BufReader::with_capacity(4, &b"no newline here"[..]);
        assert_eq!(
            drain_oversize_line(&mut reader, 1 << 20).expect("drain"),
            DrainOutcome::Eof
        );
    }

    #[test]
    fn ceiling_bounds_the_drain_exactly_4064() {
        let input = vec![b'x'; 100];
        let mut reader = BufReader::with_capacity(7, input.as_slice());
        assert_eq!(
            drain_oversize_line(&mut reader, 50).expect("drain"),
            DrainOutcome::CeilingHit
        );
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).expect("rest");
        assert_eq!(rest.len(), 50, "exactly the ceiling was discarded");
        // A newline just past the ceiling does not rescue the stream.
        let mut input = vec![b'x'; 50];
        input.push(b'\n');
        let mut reader = BufReader::with_capacity(64, input.as_slice());
        assert_eq!(
            drain_oversize_line(&mut reader, 50).expect("drain"),
            DrainOutcome::CeilingHit
        );
    }
}
