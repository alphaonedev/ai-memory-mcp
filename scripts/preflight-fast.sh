#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# 90-second local static/Python/doc/workflow/census preflight runner (#10845 Win #4).
# Zero `/tmp` writes, zero `cargo` compilation; delegates to stdlib Python runner.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I "${SCRIPT_DIR}/ci/preflight_fast.py" "$@"
