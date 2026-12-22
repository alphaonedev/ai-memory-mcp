#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# CI drift & supply-chain guard for crates/ai-memory-a2a-grpc (CV-A5 Option B).
# Verifies:
#   1. Vendored a2a.proto and google/api/*.proto match a2a.proto.sha256.
#   2. Zero build.rs (zero build-time protoc / protoc-bin-vendored).
#   3. Zero banned deps (a2a-pb, a2a-server-lf, a2a-client-lf, a2a-grpc,
#      protoc-bin-vendored, native-tls, openssl, reqwest).
#   4. Crate enforces #![forbid(unsafe_code)].
#   5. Checked-in generated bindings exist and cover every RPC in a2a.proto.
#   6. If `--check-regen` is passed and protoc is available, verifies zero byte
#      drift against fresh regeneration.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CRATE_DIR="$REPO_ROOT/crates/ai-memory-a2a-grpc"
PROTO_DIR="$CRATE_DIR/proto"
SHA_FILE="$PROTO_DIR/a2a.proto.sha256"
GEN_FILE="$CRATE_DIR/src/gen/lf.a2a.v1.rs"
CARGO_TOML="$CRATE_DIR/Cargo.toml"
LIB_RS="$CRATE_DIR/src/lib.rs"

CHECK_REGEN=0
if [[ "${1:-}" == "--check-regen" ]]; then
    CHECK_REGEN=1
elif [[ -n "${1:-}" ]]; then
    echo "usage: $0 [--check-regen]" >&2
    exit 2
fi

fail() {
    echo "FAIL: check-a2a-proto-drift: $*" >&2
    exit 1
}

[[ -f "$PROTO_DIR/a2a.proto" ]] || fail "missing $PROTO_DIR/a2a.proto"
[[ -f "$SHA_FILE" ]] || fail "missing $SHA_FILE"
[[ -f "$GEN_FILE" ]] || fail "missing checked-in bindings $GEN_FILE"
[[ ! -e "$CRATE_DIR/build.rs" ]] || fail "build.rs forbidden in crates/ai-memory-a2a-grpc (checked-in bindings only)"

(cd "$REPO_ROOT" && sha256sum -c "$SHA_FILE") || fail "proto SHA-256 mismatch"

grep -q '^#!\[forbid(unsafe_code)\]' "$LIB_RS" || fail "missing #![forbid(unsafe_code)] in src/lib.rs"

for banned in \
    'protoc-bin-vendored' \
    'tonic-build' \
    'prost-build' \
    'a2a-pb' \
    'a2a-server-lf' \
    'a2a-client-lf' \
    'a2a-grpc' \
    'native-tls' \
    'openssl' \
    'reqwest' \
    'tls-native-roots'
do
    if grep -E "^[[:space:]]*${banned}[[:space:]]*=" "$CARGO_TOML" >/dev/null 2>&1 \
        || grep -q "\"${banned}\"" "$CARGO_TOML"; then
        fail "banned dependency or feature '$banned' found in $CARGO_TOML"
    fi
done

# Ensure every `rpc <Name>(` declared in a2a.proto appears in the generated tonic bindings.
rpc_count=0
while IFS= read -r rpc; do
    rpc_count=$((rpc_count + 1))
    if ! grep -q "/lf\.a2a\.v1\.A2AService/${rpc}" "$GEN_FILE"; then
        fail "RPC '$rpc' from a2a.proto missing in $GEN_FILE"
    fi
done < <(sed -nE 's/^[[:space:]]*rpc[[:space:]]+([A-Za-z0-9_]+)[[:space:]]*\(.*/\1/p' "$PROTO_DIR/a2a.proto" | sort -u)

[[ "$rpc_count" -ge 8 ]] || fail "expected >= 8 A2AService RPCs, found $rpc_count"

if [[ "$CHECK_REGEN" -eq 1 ]]; then
    bash "$REPO_ROOT/scripts/ci/regen-a2a-proto.sh" --check
fi

echo "check-a2a-proto-drift: PASS (sha256 verified, 0 banned deps, 0 build.rs, $rpc_count RPCs matched)"
