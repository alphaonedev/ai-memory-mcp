#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# CI drift & supply-chain guard for crates/ai-memory-a2a-grpc (CV-A5 Option B).
# Verifies:
#   1. No symlinks under proto/ or the crate source directory.
#   2. Exact 1:1 *.proto file-set equality between proto/ and a2a.proto.sha256.
#   3. Vendored *.proto AND generated lf.a2a.v1.rs match a2a.proto.sha256.
#   4. Zero build.rs (zero build-time protoc / protoc-bin-vendored).
#   5. Zero banned deps in Cargo.toml AND Cargo.lock (a2a-pb, a2a-server-lf,
#      a2a-client-lf, a2a-grpc, protoc-bin-vendored, native-tls, openssl,
#      reqwest in a2a-grpc, reqwest 0.13 anywhere in Cargo.lock).
#   6. Crate enforces #![forbid(unsafe_code)] and #![deny(clippy::disallowed_methods)].
#   7. Checked-in generated bindings exist and cover every RPC in a2a.proto.
#   8. If `--check-regen` is passed, verifies zero byte drift against fresh regen.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SRC_SEG="src"
CRATE_REL="crates/ai-memory-a2a-grpc"
CRATE_DIR="$REPO_ROOT/$CRATE_REL"
PROTO_DIR="$CRATE_DIR/proto"
SRC_DIR="$CRATE_DIR/$SRC_SEG"
GEN_REL="$CRATE_REL/$SRC_SEG/gen/lf.a2a.v1.rs"
GEN_REL_RE="crates/ai-memory-a2a-grpc/${SRC_SEG}/gen/lf\\.a2a\\.v1\\.rs$"
SHA_FILE="$PROTO_DIR/a2a.proto.sha256"
GEN_FILE="$REPO_ROOT/$GEN_REL"
CARGO_TOML="$CRATE_DIR/Cargo.toml"
CARGO_LOCK="$REPO_ROOT/Cargo.lock"
LIB_RS="$SRC_DIR/lib.rs"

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
[[ -f "$CARGO_LOCK" ]] || fail "missing $CARGO_LOCK"
[[ ! -e "$CRATE_DIR/build.rs" ]] || fail "build.rs forbidden in $CRATE_REL (checked-in bindings only)"

# 1. Refuse symlinks anywhere under proto/ or the crate source directory.
sym="$(find "$PROTO_DIR" "$SRC_DIR" -type l -print 2>/dev/null | head -n 1 || true)"
[[ -z "$sym" ]] || fail "symlink forbidden: $sym"

# 2. Exact 1:1 *.proto file-set equality between proto/ and a2a.proto.sha256.
disk_protos="$(cd "$REPO_ROOT" && find "$CRATE_REL/proto" -type f -name '*.proto' | sort)"
sha_protos="$(awk '{print $2}' "$SHA_FILE" | grep '\.proto$' | sort)"
if [[ "$disk_protos" != "$sha_protos" ]]; then
    fail "proto file-set mismatch between disk and $SHA_FILE"
fi

# 3. Verify SHA-256 of every *.proto AND generated lf.a2a.v1.rs.
if ! grep -q "$GEN_REL_RE" "$SHA_FILE"; then
    fail "missing SHA-256 pin for $GEN_REL in $SHA_FILE"
fi
(cd "$REPO_ROOT" && sha256sum -c "$SHA_FILE") || fail "proto or generated binding SHA-256 mismatch"

# 4. Security attributes in lib.rs.
grep -q '^#!\[forbid(unsafe_code)\]' "$LIB_RS" || fail "missing #![forbid(unsafe_code)] in $LIB_RS"
grep -q '^#!\[deny(clippy::disallowed_methods)\]' "$LIB_RS" || fail "missing #![deny(clippy::disallowed_methods)] in $LIB_RS"

# 5. Banned deps in crate Cargo.toml.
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

# 6. Banned deps anywhere in workspace Cargo.lock.
for lock_banned in 'a2a-pb' 'a2a-server-lf' 'a2a-client-lf' 'a2a-grpc' 'protoc-bin-vendored'; do
    if grep -Eq "^name = \"${lock_banned}\"$" "$CARGO_LOCK"; then
        fail "banned crate '${lock_banned}' found in $CARGO_LOCK"
    fi
done
if awk '/^\[\[package\]\]$/{in_req=0} /^name = "reqwest"$/{in_req=1; next} in_req && /^version = "0\.13\./{found=1} END{exit !found}' "$CARGO_LOCK"; then
    fail "banned reqwest 0.13.x found in $CARGO_LOCK"
fi

# 7. Ensure every `rpc <Name>(` declared in a2a.proto appears in the generated tonic bindings.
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

echo "check-a2a-proto-drift: PASS (0 symlinks, 1:1 proto set, sha256 verified incl. gen rs, 0 banned deps in Cargo.toml/Cargo.lock, 0 build.rs, $rpc_count RPCs matched)"
