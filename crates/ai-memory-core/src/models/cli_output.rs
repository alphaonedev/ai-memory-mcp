// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 output-writer abstraction lifted from `src/cli/io_writer.rs`
//! (`#10749` Wave 4B) so L4 `forensic` never imports upward into L5 `cli`.
//!
//! Re-exported verbatim by `crate::cli::io_writer`.

use std::io::Write;

/// Output abstraction passed to every CLI command. Carries mutable
/// references to stdout and stderr writers so handlers can be unit-tested
/// by capturing into `Vec<u8>` buffers.
pub struct CliOutput<'a> {
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
}

impl<'a> CliOutput<'a> {
    /// Construct from explicit stdout/stderr writer references. Both must
    /// outlive the resulting `CliOutput` borrow.
    pub fn from_std(stdout: &'a mut dyn Write, stderr: &'a mut dyn Write) -> Self {
        Self { stdout, stderr }
    }

    /// v1.0.0 #3436 — write a HUMAN status line under the `--json` contract.
    ///
    /// Goes to **stdout** in human mode and to **stderr** when `--json` is in
    /// effect, so a `--json` invocation's stdout stays a single machine-readable
    /// document.
    ///
    /// # Errors
    ///
    /// Propagates the underlying writer's I/O error (e.g. a closed pipe), so a
    /// handler can `?` it rather than panicking mid-output.
    pub fn human_line(&mut self, json: bool, args: std::fmt::Arguments<'_>) -> std::io::Result<()> {
        if json {
            writeln!(self.stderr, "{args}")
        } else {
            writeln!(self.stdout, "{args}")
        }
    }
}
