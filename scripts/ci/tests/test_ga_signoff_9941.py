#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Red-first, workflow-ratchet, and mutation-proof tests for #9941 GA sign-off gate."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_CI = REPO_ROOT / "scripts" / "ci"
if str(SCRIPTS_CI) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_CI))

import check_ga_signoff as gate  # noqa: E402

SAMPLE_SHA = "a" * 40
OTHER_SHA = "b" * 40
PRINCIPAL = "ai-nhi:test-signer"
UNTRUSTED_PRINCIPAL = "ai-nhi:untrusted-signer"

# Workflows that carry tag/release/docker triggers for CI/verification/cache only
# (never publish product binaries, crates, SDKs, or shims).
NON_PRODUCT_WORKFLOW_ALLOWLIST: frozenset[str] = frozenset(
    {
        "ci.yml",
        "clients-ci.yml",
        "publish-ci-image.yml",
        "rust-cache-warm.yml",
    }
)

EXPECTED_PRODUCT_RELEASE_WORKFLOWS: frozenset[str] = frozenset(
    {
        "release.yml",
        "publish-sdks.yml",
        "publish-sdk-shims.yml",
    }
)

PUBLISH_MARKERS: tuple[str, ...] = (
    "cargo publish",
    "npm publish",
    "pypi-publish",
    "softprops/action-gh-release",
    "gh release create",
    "twine upload",
)


def make_valid_payload(sha: str = SAMPLE_SHA, principal: str = PRINCIPAL) -> dict:
    return {
        "schema_version": 1,
        "release_sha": sha,
        "signer_principal": principal,
        "signed_at": "2026-12-03T15:00:00Z",
        "standards": {
            "std1_no_data_destruction": {
                "status": "PASS",
                "tests": ["tests/backup_never_migrates_4207.rs"],
                "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/1001",
            },
            "std2_self_protection": {
                "status": "PASS",
                "tests": ["tests/cross_build_db_compat_8677.rs"],
                "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/1002",
            },
            "std3_signed_writes": {
                "status": "PASS",
                "tests": ["tests/version_vector_parity_9949.rs"],
                "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/1003",
            },
            "std4_proven_restore": {
                "status": "PASS",
                "tests": ["tests/restore_fidelity_9944.rs"],
                "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/1004",
            },
            "std5_hardened_mode": {
                "status": "PASS",
                "tests": ["tests/doctor_posture_exit_code_3003.rs"],
                "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/1005",
                "doctor_output": "enterprise-federation: 25/25 PASS (0 FAIL)",
            },
        },
    }


def _gen_ssh_key(directory: Path, name: str = "id_ed25519") -> tuple[Path, str]:
    key_path = directory / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
        check=True,
        capture_output=True,
    )
    pub = (directory / f"{name}.pub").read_text(encoding="utf-8").strip()
    parts = pub.split()
    return key_path, f"{parts[0]} {parts[1]}"


def _sign_file(key_path: Path, target: Path, namespace: str = gate.NAMESPACE) -> Path:
    sig_path = Path(f"{target}.sig")
    if sig_path.exists():
        sig_path.unlink()
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", namespace, str(target)],
        check=True,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    return sig_path


class TestGaSignoffGate9941(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cert_dir = self.root / "certification"
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.key_dir = self.root / "keys"
        self.key_dir.mkdir(parents=True, exist_ok=True)
        self.key_path, self.pub_key = _gen_ssh_key(self.key_dir, "enrolled")
        self.other_key_path, _ = _gen_ssh_key(self.key_dir, "rogue")
        self.allowed_signers = self.cert_dir / "allowed_signers"
        self.allowed_signers.write_text(
            f'{PRINCIPAL} namespaces="{gate.NAMESPACE}" {self.pub_key}\n',
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_signed(
        self,
        payload: dict,
        *,
        sha: str = SAMPLE_SHA,
        key_path: Path | None = None,
        namespace: str = gate.NAMESPACE,
        sign: bool = True,
    ) -> tuple[Path, Path]:
        rec = self.cert_dir / f"signoff-{sha}.json"
        rec.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        sig = self.cert_dir / f"signoff-{sha}.json.sig"
        if sig.exists():
            sig.unlink()
        if sign:
            _sign_file(key_path or self.key_path, rec, namespace=namespace)
        return rec, sig

    def test_valid_signed_record_passes_enforce_and_report(self) -> None:
        self._write_signed(make_valid_payload())
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertTrue(res.ok, res)
        self.assertEqual(res.reason, "OK")
        self.assertEqual(res.passed_standards, 5)
        self.assertEqual(res.signature_state, "VERIFIED")

        rc_enforce = gate.main(
            [
                "--enforce",
                "--sha",
                SAMPLE_SHA,
                "--cert-dir",
                str(self.cert_dir),
                "--allowed-signers",
                str(self.allowed_signers),
            ]
        )
        self.assertEqual(rc_enforce, 0)

        rc_report = gate.main(
            [
                "--report",
                "--sha",
                SAMPLE_SHA,
                "--cert-dir",
                str(self.cert_dir),
                "--allowed-signers",
                str(self.allowed_signers),
            ]
        )
        self.assertEqual(rc_report, 0)

    def test_refusal_table_exact_reasons(self) -> None:
        # 1. Invalid target sha
        res = gate.verify_ga_signoff("not-a-sha", self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_INVALID_TARGET_SHA)

        # 2. Missing record
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_MISSING_RECORD)

        # Report mode stays exit 0 even when record is missing
        self.assertEqual(
            gate.main(
                [
                    "--report",
                    "--sha",
                    SAMPLE_SHA,
                    "--cert-dir",
                    str(self.cert_dir),
                    "--allowed-signers",
                    str(self.allowed_signers),
                ]
            ),
            0,
        )
        # Enforce mode exits 1 when record is missing
        self.assertEqual(
            gate.main(
                [
                    "--enforce",
                    "--sha",
                    SAMPLE_SHA,
                    "--cert-dir",
                    str(self.cert_dir),
                    "--allowed-signers",
                    str(self.allowed_signers),
                ]
            ),
            1,
        )

        # 3. Symlink record rejected
        real_rec = self.root / "outside.json"
        real_rec.write_text(json.dumps(make_valid_payload()), encoding="utf-8")
        link_rec = self.cert_dir / f"signoff-{SAMPLE_SHA}.json"
        link_rec.symlink_to(real_rec)
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_SYMLINK_REJECTED)
        link_rec.unlink()

        # 4. Oversized record rejected
        (self.cert_dir / f"signoff-{SAMPLE_SHA}.json").write_bytes(
            b"{" + b" " * (gate.MAX_RECORD_BYTES + 16) + b"}"
        )
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_RECORD_TOO_LARGE)

        # 5. Invalid JSON (syntax + duplicate top-level & nested keys)
        (self.cert_dir / f"signoff-{SAMPLE_SHA}.json").write_text("{not-json", encoding="utf-8")
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_INVALID_JSON)

        base_json = json.dumps(make_valid_payload(), indent=2)
        dup_top = base_json.replace(
            f'"release_sha": "{SAMPLE_SHA}",',
            f'"release_sha": "{OTHER_SHA}",\n  "release_sha": "{SAMPLE_SHA}",',
            1,
        )
        dup_nested = base_json.replace(
            '"status": "PASS",',
            '"status": "FAIL",\n      "status": "PASS",',
            1,
        )
        for label, raw_json in (("duplicate_top_level_key", dup_top), ("duplicate_nested_status_key", dup_nested)):
            with self.subTest(case=label):
                rec = self.cert_dir / f"signoff-{SAMPLE_SHA}.json"
                rec.write_text(raw_json + "\n", encoding="utf-8")
                _sign_file(self.key_path, rec)
                res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
                self.assertFalse(res.ok, f"{label} unexpectedly passed")
                self.assertEqual(res.reason, gate.REASON_INVALID_JSON)
                self.assertIn("duplicate JSON key", res.detail)

        # 6. Payload refusal table
        def mutate(fn):
            p = make_valid_payload()
            fn(p)
            return p

        payload_cases: list[tuple[str, dict, str]] = [
            (
                "extra_top_level_field",
                mutate(lambda p: p.__setitem__("bypass", True)),
                gate.REASON_UNKNOWN_TOP_LEVEL_FIELD,
            ),
            (
                "missing_top_level_field",
                mutate(lambda p: p.pop("signed_at")),
                gate.REASON_MISSING_TOP_LEVEL_FIELD,
            ),
            (
                "wrong_schema_version_int",
                mutate(lambda p: p.__setitem__("schema_version", 2)),
                gate.REASON_INVALID_SCHEMA_VERSION,
            ),
            (
                "wrong_schema_version_bool",
                mutate(lambda p: p.__setitem__("schema_version", True)),
                gate.REASON_INVALID_SCHEMA_VERSION,
            ),
            (
                "wrong_sha",
                mutate(lambda p: p.__setitem__("release_sha", OTHER_SHA)),
                gate.REASON_WRONG_SHA,
            ),
            (
                "empty_principal",
                mutate(lambda p: p.__setitem__("signer_principal", "   ")),
                gate.REASON_INVALID_SIGNER_PRINCIPAL,
            ),
            (
                "bad_signed_at",
                mutate(lambda p: p.__setitem__("signed_at", "2026-12-03")),
                gate.REASON_INVALID_SIGNED_AT,
            ),
            (
                "non_dict_standards",
                mutate(lambda p: p.__setitem__("standards", [])),
                gate.REASON_INVALID_STANDARDS_MAP,
            ),
            (
                "missing_standard",
                mutate(lambda p: p["standards"].pop("std3_signed_writes")),
                gate.REASON_MISSING_STANDARD,
            ),
            (
                "unknown_standard",
                mutate(
                    lambda p: p["standards"].__setitem__(
                        "std6_bonus",
                        {"status": "PASS", "tests": ["t"], "ci_run": "r"},
                    )
                ),
                gate.REASON_UNKNOWN_STANDARD,
            ),
            (
                "unknown_standard_field",
                mutate(lambda p: p["standards"]["std1_no_data_destruction"].__setitem__("waiver", "ok")),
                gate.REASON_UNKNOWN_STANDARD_FIELD,
            ),
            (
                "missing_std5_doctor_output_key",
                mutate(lambda p: p["standards"]["std5_hardened_mode"].pop("doctor_output")),
                gate.REASON_MISSING_STANDARD_FIELD,
            ),
            (
                "empty_tests_evidence",
                mutate(lambda p: p["standards"]["std2_self_protection"].__setitem__("tests", [])),
                gate.REASON_EMPTY_EVIDENCE,
            ),
            (
                "empty_ci_run_evidence",
                mutate(lambda p: p["standards"]["std4_proven_restore"].__setitem__("ci_run", "  ")),
                gate.REASON_EMPTY_EVIDENCE,
            ),
            (
                "empty_std5_doctor_output",
                mutate(lambda p: p["standards"]["std5_hardened_mode"].__setitem__("doctor_output", "")),
                gate.REASON_EMPTY_EVIDENCE,
            ),
        ]
        # Each of the 5 standards failing / pending individually
        for std_name in gate.FIVE_STANDARDS:
            payload_cases.append(
                (
                    f"{std_name}_not_pass",
                    mutate(lambda p, s=std_name: p["standards"][s].__setitem__("status", "FAIL")),
                    gate.REASON_STANDARD_NOT_PASS,
                )
            )

        for label, payload, expected_reason in payload_cases:
            with self.subTest(case=label):
                self._write_signed(payload)
                res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
                self.assertFalse(res.ok, f"{label} unexpectedly passed")
                self.assertEqual(res.reason, expected_reason, f"{label}: {res}")

        # 7. Unsigned (missing .sig)
        self._write_signed(make_valid_payload(), sign=False)
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_MISSING_SIGNATURE)

        # 8. Untrusted signer principal
        self._write_signed(make_valid_payload(principal=UNTRUSTED_PRINCIPAL))
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_UNTRUSTED_SIGNER)

        # 9. Bad signature: signed with rogue key not matching enrolled pubkey
        self._write_signed(make_valid_payload(), key_path=self.other_key_path)
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_BAD_SIGNATURE)

        # 10. Bad signature: signed with wrong namespace
        self._write_signed(make_valid_payload(), namespace="wrong-namespace")
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_BAD_SIGNATURE)

        # 11. Bad signature: payload modified after signing
        rec, _ = self._write_signed(make_valid_payload())
        rec.write_text(rec.read_text(encoding="utf-8") + " ", encoding="utf-8")
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_BAD_SIGNATURE)

        # 12. Missing allowed_signers file
        self._write_signed(make_valid_payload())
        res = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.cert_dir / "absent_signers")
        self.assertFalse(res.ok)
        self.assertEqual(res.reason, gate.REASON_MISSING_ALLOWED_SIGNERS)

    def test_no_cli_bypass_flags_accepted(self) -> None:
        parser = gate.build_parser()
        for bad_flag in ("--bypass", "--skip", "--force", "--allow-unsigned", "--no-verify"):
            with self.subTest(flag=bad_flag):
                with self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(["--enforce", bad_flag])
                self.assertNotEqual(ctx.exception.code, 0)

    def test_mutation_proof_every_refusal_branch_is_killed(self) -> None:
        """Disabling any refusal check flips its negative fixture from refused -> ok."""

        def _mut_payload(fn):
            p = make_valid_payload()
            fn(p)
            return p

        def _write_dup_nested() -> None:
            raw = json.dumps(make_valid_payload(), indent=2).replace(
                '"status": "PASS",',
                '"status": "FAIL",\n      "status": "PASS",',
                1,
            )
            rec = self.cert_dir / f"signoff-{SAMPLE_SHA}.json"
            rec.write_text(raw + "\n", encoding="utf-8")
            _sign_file(self.key_path, rec)

        # (check_code, setup_fn) where setup_fn writes a fixture that fails ONLY that check.
        mutants: list[tuple[str, object]] = [
            (gate.REASON_INVALID_JSON, _write_dup_nested),
            (
                gate.REASON_UNKNOWN_TOP_LEVEL_FIELD,
                lambda: self._write_signed(_mut_payload(lambda p: p.__setitem__("extra", 1))),
            ),
            (
                gate.REASON_INVALID_SCHEMA_VERSION,
                lambda: self._write_signed(_mut_payload(lambda p: p.__setitem__("schema_version", 99))),
            ),
            (
                gate.REASON_WRONG_SHA,
                lambda: self._write_signed(_mut_payload(lambda p: p.__setitem__("release_sha", OTHER_SHA))),
            ),
            (
                gate.REASON_INVALID_SIGNED_AT,
                lambda: self._write_signed(_mut_payload(lambda p: p.__setitem__("signed_at", "bad-date"))),
            ),
            (
                gate.REASON_UNKNOWN_STANDARD,
                lambda: self._write_signed(
                    _mut_payload(
                        lambda p: p["standards"].__setitem__(
                            "std9_extra",
                            {"status": "PASS", "tests": ["t"], "ci_run": "r"},
                        )
                    )
                ),
            ),
            (
                gate.REASON_UNKNOWN_STANDARD_FIELD,
                lambda: self._write_signed(
                    _mut_payload(
                        lambda p: p["standards"]["std1_no_data_destruction"].__setitem__("note", "x")
                    )
                ),
            ),
            (
                gate.REASON_STANDARD_NOT_PASS,
                lambda: self._write_signed(
                    _mut_payload(
                        lambda p: p["standards"]["std3_signed_writes"].__setitem__("status", "PENDING")
                    )
                ),
            ),
            (
                gate.REASON_EMPTY_EVIDENCE,
                lambda: self._write_signed(
                    _mut_payload(
                        lambda p: p["standards"]["std5_hardened_mode"].__setitem__("doctor_output", "")
                    )
                ),
            ),
            (
                gate.REASON_MISSING_SIGNATURE,
                lambda: self._write_signed(make_valid_payload(), sign=False),
            ),
            (
                gate.REASON_UNTRUSTED_SIGNER,
                lambda: self._write_signed(make_valid_payload(principal=UNTRUSTED_PRINCIPAL)),
            ),
            (
                gate.REASON_BAD_SIGNATURE,
                lambda: self._write_signed(make_valid_payload(), key_path=self.other_key_path),
            ),
        ]

        for code, setup_fn in mutants:
            with self.subTest(mutant=code):
                setup_fn()
                real = gate.verify_ga_signoff(SAMPLE_SHA, self.cert_dir, self.allowed_signers)
                self.assertFalse(real.ok, f"{code}: unmutated gate must refuse")
                self.assertEqual(real.reason, code, f"{code}: wrong refusal reason {real}")
                # With the check mutated out, the fixture would slip through (or hit the next check for UNTRUSTED_SIGNER).
                skip = (
                    frozenset({code, gate.REASON_BAD_SIGNATURE})
                    if code in (gate.REASON_MISSING_SIGNATURE, gate.REASON_UNTRUSTED_SIGNER)
                    else frozenset({code})
                )
                mutated = gate.verify_ga_signoff(
                    SAMPLE_SHA, self.cert_dir, self.allowed_signers, skip_checks=skip
                )
                self.assertTrue(
                    mutated.ok,
                    f"{code}: disabling check did not change verdict (fixture not isolated): {mutated}",
                )

    def test_repo_allowed_signers_and_docs_present(self) -> None:
        signers_path = REPO_ROOT / "docs" / "certification" / "allowed_signers"
        readme_path = REPO_ROOT / "docs" / "certification" / "README.md"
        self.assertTrue(signers_path.is_file(), "docs/certification/allowed_signers missing")
        self.assertTrue(readme_path.is_file(), "docs/certification/README.md missing")
        lines = [
            ln.strip()
            for ln in signers_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreater(len(lines), 0, "allowed_signers must enroll at least one key")
        for ln in lines:
            self.assertIn(f'namespaces="{gate.NAMESPACE}"', ln)
        readme = readme_path.read_text(encoding="utf-8")
        for std in gate.FIVE_STANDARDS:
            self.assertIn(std, readme)
        self.assertIn("scripts/ci/check_ga_signoff.py", readme)

    def test_workflow_directory_ratchet_every_publisher_enforces_gate(self) -> None:
        wf_dir = REPO_ROOT / ".github" / "workflows"
        discovered_publishers: set[str] = set()
        for wf_path in sorted(wf_dir.glob("*.yml")):
            text = wf_path.read_text(encoding="utf-8")
            data = yaml.safe_load(text) or {}
            on_block = data.get(True) or data.get("on") or {}
            has_publish_action = any(marker in text for marker in PUBLISH_MARKERS)
            has_tag_or_release = isinstance(on_block, dict) and (
                "release" in on_block
                or (
                    isinstance(on_block.get("push"), dict)
                    and bool(on_block["push"].get("tags"))
                )
            )
            if has_publish_action or has_tag_or_release:
                if wf_path.name in NON_PRODUCT_WORKFLOW_ALLOWLIST:
                    self.assertFalse(
                        has_publish_action,
                        f"allowlisted non-product workflow {wf_path.name} gained a publish action!",
                    )
                    continue
                discovered_publishers.add(wf_path.name)

        self.assertEqual(
            discovered_publishers,
            EXPECTED_PRODUCT_RELEASE_WORKFLOWS,
            "Every product publish/tag workflow must be accounted for in the #9941 ratchet",
        )

        # Verify each product release workflow runs check_ga_signoff.py --enforce in a
        # prerequisite job that every other job transitively needs.
        for wf_name in sorted(discovered_publishers):
            wf_path = wf_dir / wf_name
            data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
            jobs: dict = data.get("jobs", {})
            gate_jobs: set[str] = set()
            for jname, jcfg in jobs.items():
                steps = jcfg.get("steps", [])
                for step in steps:
                    run_cmd = step.get("run", "") if isinstance(step, dict) else ""
                    if (
                        "scripts/ci/check_ga_signoff.py" in run_cmd
                        and "--enforce" in run_cmd
                    ):
                        gate_jobs.add(jname)
            self.assertGreater(
                len(gate_jobs),
                0,
                f"{wf_name}: missing `scripts/ci/check_ga_signoff.py --enforce` gate job",
            )

            # Build transitive needs map
            def ancestors(job_id: str) -> set[str]:
                seen: set[str] = set()
                stack = [job_id]
                while stack:
                    cur = stack.pop()
                    raw_needs = jobs[cur].get("needs", [])
                    if isinstance(raw_needs, str):
                        raw_needs = [raw_needs]
                    for dep in raw_needs or []:
                        if dep not in seen:
                            seen.add(dep)
                            stack.append(dep)
                return seen

            for jname in jobs:
                if jname in gate_jobs:
                    continue
                deps = ancestors(jname)
                self.assertTrue(
                    bool(deps & gate_jobs),
                    f"{wf_name}: job {jname!r} does not transitively depend on GA sign-off gate {sorted(gate_jobs)}",
                )

        # Verify PR report workflow exists and runs --report
        report_wf = wf_dir / "ga-signoff-report.yml"
        self.assertTrue(report_wf.is_file(), "ga-signoff-report.yml missing")
        report_text = report_wf.read_text(encoding="utf-8")
        self.assertIn("scripts/ci/check_ga_signoff.py", report_text)
        self.assertIn("--report", report_text)


if __name__ == "__main__":
    unittest.main()
