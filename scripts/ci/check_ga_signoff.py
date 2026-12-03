#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed GA sign-off gate requiring a verified AI NHI sign-off of the five
trust standards for the exact release commit SHA (#9941).

Standard library only. Zero env-var, CLI-flag, or label bypasses in --enforce mode.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

NAMESPACE = "ai-memory-ga-signoff-v1"
EXPECTED_SCHEMA_VERSION = 1
MAX_RECORD_BYTES = 256 * 1024
MAX_SIG_BYTES = 64 * 1024
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

FIVE_STANDARDS: tuple[str, ...] = (
    "std1_no_data_destruction",
    "std2_self_protection",
    "std3_signed_writes",
    "std4_proven_restore",
    "std5_hardened_mode",
)

TOP_LEVEL_REQUIRED: frozenset[str] = frozenset(
    {"schema_version", "release_sha", "signer_principal", "signed_at", "standards"}
)
STANDARD_REQUIRED_BASE: frozenset[str] = frozenset({"status", "tests", "ci_run"})
STANDARD_REQUIRED_STD5: frozenset[str] = frozenset(
    {"status", "tests", "ci_run", "doctor_output"}
)

# Closed set of named refusal reason codes (tested & mutation-proven in test_ga_signoff_9941.py).
REASON_INVALID_TARGET_SHA = "INVALID_TARGET_SHA"
REASON_MISSING_RECORD = "MISSING_RECORD"
REASON_SYMLINK_REJECTED = "SYMLINK_REJECTED"
REASON_RECORD_TOO_LARGE = "RECORD_TOO_LARGE"
REASON_INVALID_JSON = "INVALID_JSON"
REASON_UNKNOWN_TOP_LEVEL_FIELD = "UNKNOWN_TOP_LEVEL_FIELD"
REASON_MISSING_TOP_LEVEL_FIELD = "MISSING_TOP_LEVEL_FIELD"
REASON_INVALID_SCHEMA_VERSION = "INVALID_SCHEMA_VERSION"
REASON_WRONG_SHA = "WRONG_SHA"
REASON_INVALID_SIGNER_PRINCIPAL = "INVALID_SIGNER_PRINCIPAL"
REASON_INVALID_SIGNED_AT = "INVALID_SIGNED_AT"
REASON_INVALID_STANDARDS_MAP = "INVALID_STANDARDS_MAP"
REASON_MISSING_STANDARD = "MISSING_STANDARD"
REASON_UNKNOWN_STANDARD = "UNKNOWN_STANDARD"
REASON_UNKNOWN_STANDARD_FIELD = "UNKNOWN_STANDARD_FIELD"
REASON_MISSING_STANDARD_FIELD = "MISSING_STANDARD_FIELD"
REASON_STANDARD_NOT_PASS = "STANDARD_NOT_PASS"
REASON_EMPTY_EVIDENCE = "EMPTY_EVIDENCE"
REASON_MISSING_SIGNATURE = "MISSING_SIGNATURE"
REASON_MISSING_ALLOWED_SIGNERS = "MISSING_ALLOWED_SIGNERS"
REASON_UNTRUSTED_SIGNER = "UNTRUSTED_SIGNER"
REASON_BAD_SIGNATURE = "BAD_SIGNATURE"


@dataclass(frozen=True)
class GateResult:
    ok: bool
    reason: str
    detail: str
    passed_standards: int = 0
    total_standards: int = len(FIVE_STANDARDS)
    signature_state: str = "UNVERIFIED"


def _read_regular_file_bounded(path: Path, max_bytes: int, missing_reason: str) -> tuple[bytes | None, GateResult | None]:
    if path.is_symlink():
        return None, GateResult(
            ok=False,
            reason=REASON_SYMLINK_REJECTED,
            detail=f"refusing symlink path: {path.name}",
        )
    if not path.exists() or not path.is_file():
        return None, GateResult(
            ok=False,
            reason=missing_reason,
            detail=f"required file not found: {path.name}",
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, GateResult(
            ok=False,
            reason=missing_reason,
            detail=f"cannot open {path.name}: {exc}",
        )
    try:
        st = os.fstat(fd)
        if st.st_size > max_bytes:
            return None, GateResult(
                ok=False,
                reason=REASON_RECORD_TOO_LARGE,
                detail=f"{path.name} exceeds {max_bytes} byte ceiling ({st.st_size} bytes)",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, GateResult(
                    ok=False,
                    reason=REASON_RECORD_TOO_LARGE,
                    detail=f"{path.name} exceeded {max_bytes} byte ceiling while reading",
                )
            chunks.append(chunk)
        return b"".join(chunks), None
    finally:
        os.close(fd)


def _parse_rfc3339(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw.strip():
        return False
    candidate = raw.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _enrolled_principals(allowed_signers_bytes: bytes) -> set[str]:
    principals: set[str] = set()
    for line in allowed_signers_bytes.decode("utf-8", errors="strict").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 3:
            continue
        for principal in parts[0].split(","):
            p = principal.strip()
            if p:
                principals.add(p)
    return principals


def validate_signoff_payload(
    payload: Any,
    expected_sha: str,
    *,
    skip_checks: frozenset[str] = frozenset(),
) -> GateResult:
    """Validate parsed JSON payload against the strict closed #9941 schema.

    `skip_checks` is strictly for in-process mutation testing in `test_ga_signoff_9941.py`
    and is NEVER exposed via CLI flags or environment variables.
    """
    if not isinstance(payload, dict):
        return GateResult(
            ok=False,
            reason=REASON_INVALID_JSON,
            detail="sign-off record must be a JSON object",
        )

    keys = set(payload.keys())
    if REASON_UNKNOWN_TOP_LEVEL_FIELD not in skip_checks:
        extra = sorted(keys - TOP_LEVEL_REQUIRED)
        if extra:
            return GateResult(
                ok=False,
                reason=REASON_UNKNOWN_TOP_LEVEL_FIELD,
                detail=f"unknown top-level field(s): {', '.join(extra)}",
            )

    if REASON_MISSING_TOP_LEVEL_FIELD not in skip_checks:
        missing = sorted(TOP_LEVEL_REQUIRED - keys)
        if missing:
            return GateResult(
                ok=False,
                reason=REASON_MISSING_TOP_LEVEL_FIELD,
                detail=f"missing top-level field(s): {', '.join(missing)}",
            )

    if REASON_INVALID_SCHEMA_VERSION not in skip_checks:
        sv = payload.get("schema_version")
        if type(sv) is not int or sv != EXPECTED_SCHEMA_VERSION:
            return GateResult(
                ok=False,
                reason=REASON_INVALID_SCHEMA_VERSION,
                detail=f"schema_version must be integer {EXPECTED_SCHEMA_VERSION}, got {sv!r}",
            )

    if REASON_WRONG_SHA not in skip_checks:
        rec_sha = payload.get("release_sha")
        if not isinstance(rec_sha, str) or rec_sha != expected_sha:
            return GateResult(
                ok=False,
                reason=REASON_WRONG_SHA,
                detail=f"record release_sha {rec_sha!r} does not match expected {expected_sha!r}",
            )

    if REASON_INVALID_SIGNER_PRINCIPAL not in skip_checks:
        principal = payload.get("signer_principal")
        if (
            not isinstance(principal, str)
            or not principal.strip()
            or any(ch.isspace() for ch in principal)
        ):
            return GateResult(
                ok=False,
                reason=REASON_INVALID_SIGNER_PRINCIPAL,
                detail=f"signer_principal must be a non-empty non-whitespace string, got {principal!r}",
            )

    if REASON_INVALID_SIGNED_AT not in skip_checks:
        if not _parse_rfc3339(payload.get("signed_at")):
            return GateResult(
                ok=False,
                reason=REASON_INVALID_SIGNED_AT,
                detail=f"signed_at must be an RFC3339 timestamp with timezone, got {payload.get('signed_at')!r}",
            )

    standards = payload.get("standards")
    if not isinstance(standards, dict):
        return GateResult(
            ok=False,
            reason=REASON_INVALID_STANDARDS_MAP,
            detail="standards must be a JSON object",
        )

    expected_std_set = set(FIVE_STANDARDS)
    actual_std_set = set(standards.keys())

    if REASON_UNKNOWN_STANDARD not in skip_checks:
        extra_stds = sorted(actual_std_set - expected_std_set)
        if extra_stds:
            return GateResult(
                ok=False,
                reason=REASON_UNKNOWN_STANDARD,
                detail=f"unknown standard(s): {', '.join(extra_stds)}",
            )

    if REASON_MISSING_STANDARD not in skip_checks:
        missing_stds = [s for s in FIVE_STANDARDS if s not in standards]
        if missing_stds:
            return GateResult(
                ok=False,
                reason=REASON_MISSING_STANDARD,
                detail=f"missing standard(s): {', '.join(missing_stds)}",
            )

    passed_count = 0
    for std_name in FIVE_STANDARDS:
        entry = standards.get(std_name)
        if not isinstance(entry, dict):
            return GateResult(
                ok=False,
                reason=REASON_MISSING_STANDARD_FIELD,
                detail=f"standard {std_name} must be a JSON object",
                passed_standards=passed_count,
            )
        req_fields = (
            STANDARD_REQUIRED_STD5
            if std_name == "std5_hardened_mode"
            else STANDARD_REQUIRED_BASE
        )
        entry_keys = set(entry.keys())

        if REASON_UNKNOWN_STANDARD_FIELD not in skip_checks:
            extra_f = sorted(entry_keys - req_fields)
            if extra_f:
                return GateResult(
                    ok=False,
                    reason=REASON_UNKNOWN_STANDARD_FIELD,
                    detail=f"standard {std_name} has unknown field(s): {', '.join(extra_f)}",
                    passed_standards=passed_count,
                )

        if REASON_MISSING_STANDARD_FIELD not in skip_checks:
            missing_f = sorted(req_fields - entry_keys)
            if missing_f:
                return GateResult(
                    ok=False,
                    reason=REASON_MISSING_STANDARD_FIELD,
                    detail=f"standard {std_name} missing field(s): {', '.join(missing_f)}",
                    passed_standards=passed_count,
                )

        if REASON_STANDARD_NOT_PASS not in skip_checks:
            if entry.get("status") != "PASS":
                return GateResult(
                    ok=False,
                    reason=REASON_STANDARD_NOT_PASS,
                    detail=f"standard {std_name} status is {entry.get('status')!r}, required 'PASS'",
                    passed_standards=passed_count,
                )

        if REASON_EMPTY_EVIDENCE not in skip_checks:
            tests = entry.get("tests")
            ci_run = entry.get("ci_run")
            if (
                not isinstance(tests, list)
                or len(tests) == 0
                or not all(isinstance(t, str) and t.strip() for t in tests)
            ):
                return GateResult(
                    ok=False,
                    reason=REASON_EMPTY_EVIDENCE,
                    detail=f"standard {std_name} requires non-empty list of test names in 'tests'",
                    passed_standards=passed_count,
                )
            if not isinstance(ci_run, str) or not ci_run.strip():
                return GateResult(
                    ok=False,
                    reason=REASON_EMPTY_EVIDENCE,
                    detail=f"standard {std_name} requires non-empty 'ci_run' evidence",
                    passed_standards=passed_count,
                )
            if std_name == "std5_hardened_mode":
                doctor_out = entry.get("doctor_output")
                if not isinstance(doctor_out, str) or not doctor_out.strip():
                    return GateResult(
                        ok=False,
                        reason=REASON_EMPTY_EVIDENCE,
                        detail="std5_hardened_mode requires non-empty 'doctor_output' evidence",
                        passed_standards=passed_count,
                    )

        passed_count += 1

    return GateResult(
        ok=True,
        reason="OK",
        detail="payload valid",
        passed_standards=passed_count,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def verify_ga_signoff(
    sha: str,
    cert_dir: Path,
    allowed_signers: Path,
    *,
    skip_checks: frozenset[str] = frozenset(),
) -> GateResult:
    """Verify the sign-off record + detached SSH signature for `sha`."""
    if not SHA_RE.match(sha):
        return GateResult(
            ok=False,
            reason=REASON_INVALID_TARGET_SHA,
            detail=f"target sha must be 40-char lowercase hex, got {sha!r}",
        )

    record_path = cert_dir / f"signoff-{sha}.json"
    sig_path = cert_dir / f"signoff-{sha}.json.sig"

    record_bytes, err = _read_regular_file_bounded(
        record_path, MAX_RECORD_BYTES, REASON_MISSING_RECORD
    )
    if err is not None:
        return err
    assert record_bytes is not None

    try:
        pairs_hook = None if REASON_INVALID_JSON in skip_checks else _reject_duplicate_keys
        payload = json.loads(
            record_bytes.decode("utf-8"),
            object_pairs_hook=pairs_hook,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        return GateResult(
            ok=False,
            reason=REASON_INVALID_JSON,
            detail=f"failed to parse {record_path.name}: {exc}",
        )

    val = validate_signoff_payload(payload, sha, skip_checks=skip_checks)
    if not val.ok:
        return val

    if REASON_MISSING_SIGNATURE not in skip_checks:
        sig_bytes, sig_err = _read_regular_file_bounded(
            sig_path, MAX_SIG_BYTES, REASON_MISSING_SIGNATURE
        )
        if sig_err is not None:
            return GateResult(
                ok=False,
                reason=sig_err.reason,
                detail=sig_err.detail,
                passed_standards=val.passed_standards,
                signature_state="MISSING",
            )
        if not sig_bytes or not sig_bytes.strip():
            return GateResult(
                ok=False,
                reason=REASON_MISSING_SIGNATURE,
                detail=f"signature file {sig_path.name} is empty",
                passed_standards=val.passed_standards,
                signature_state="MISSING",
            )

    allowed_bytes, allowed_err = _read_regular_file_bounded(
        allowed_signers, MAX_RECORD_BYTES, REASON_MISSING_ALLOWED_SIGNERS
    )
    if allowed_err is not None:
        return GateResult(
            ok=False,
            reason=allowed_err.reason,
            detail=allowed_err.detail,
            passed_standards=val.passed_standards,
            signature_state="UNVERIFIED",
        )
    assert allowed_bytes is not None

    principal = str(payload["signer_principal"])
    if REASON_UNTRUSTED_SIGNER not in skip_checks:
        try:
            enrolled = _enrolled_principals(allowed_bytes)
        except UnicodeDecodeError as exc:
            return GateResult(
                ok=False,
                reason=REASON_MISSING_ALLOWED_SIGNERS,
                detail=f"allowed_signers is not valid UTF-8: {exc}",
                passed_standards=val.passed_standards,
            )
        if principal not in enrolled:
            return GateResult(
                ok=False,
                reason=REASON_UNTRUSTED_SIGNER,
                detail=f"signer_principal {principal!r} is not enrolled in {allowed_signers.name}",
                passed_standards=val.passed_standards,
                signature_state="UNTRUSTED",
            )

    if REASON_BAD_SIGNATURE not in skip_checks:
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed_signers),
                "-I",
                principal,
                "-n",
                NAMESPACE,
                "-s",
                str(sig_path),
            ],
            input=record_bytes,
            capture_output=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            return GateResult(
                ok=False,
                reason=REASON_BAD_SIGNATURE,
                detail=f"ssh-keygen -Y verify failed for {principal!r}: {stderr or 'invalid signature'}",
                passed_standards=val.passed_standards,
                signature_state="INVALID",
            )

    return GateResult(
        ok=True,
        reason="OK",
        detail=f"verified GA 5-standards sign-off for {sha} signed by {principal}",
        passed_standards=len(FIVE_STANDARDS),
        signature_state="VERIFIED",
    )


def _resolve_head_sha() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return proc.stdout.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fail-closed GA sign-off gate requiring a verified AI NHI sign-off "
            "of the five trust standards for the exact release commit SHA (#9941)."
        )
    )
    parser.add_argument(
        "--sha",
        default=None,
        help="Target 40-char lowercase hex commit SHA (defaults to `git rev-parse HEAD`).",
    )
    parser.add_argument(
        "--cert-dir",
        type=Path,
        default=Path("docs/certification"),
        help="Directory holding signoff-<sha>.json and signoff-<sha>.json.sig.",
    )
    parser.add_argument(
        "--allowed-signers",
        type=Path,
        default=Path("docs/certification/allowed_signers"),
        help="OpenSSH allowed_signers file of enrolled GA sign-off keys.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--enforce",
        action="store_true",
        help="Fail closed (exit 1) if sign-off is missing or invalid (default).",
    )
    mode.add_argument(
        "--report",
        action="store_true",
        help="PR visibility mode: print certification status and exit 0.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    sha = args.sha if args.sha is not None else _resolve_head_sha()
    res = verify_ga_signoff(sha, args.cert_dir, args.allowed_signers)

    if args.report:
        print(
            f"GA_SIGNOFF_REPORT: sha={sha} "
            f"standards={res.passed_standards}/{res.total_standards} "
            f"signature={res.signature_state} status={res.reason} detail={res.detail}"
        )
        return 0

    if res.ok:
        print(f"GA_SIGNOFF_PASS: {res.detail}")
        return 0

    print(f"GA_SIGNOFF_REFUSED[{res.reason}]: {res.detail}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
