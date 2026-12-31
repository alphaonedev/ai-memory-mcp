#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/generate_cbom.py (#10521 Phase 4).

Verifies deterministic valid CycloneDX 1.6 JSON output, accurate inventory of
compiled primitives (TLS KEX/ciphers, Envelope v2/v3, Ed25519/ML-DSA-87,
SHA-256/SHA-384/SHA-512/BLAKE3, HMAC/HKDF, SQLCipher), and zero `/tmp` writes.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "generate_cbom.py"
SCRATCH_DIR = REPO_ROOT / ".local-runs" / "test-cbom-10521"

sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))
import generate_cbom  # noqa: E402


class TestGenerateCbom(unittest.TestCase):
    def tearDown(self) -> None:
        if SCRATCH_DIR.exists():
            shutil.rmtree(SCRATCH_DIR)

    def test_deterministic_valid_cyclonedx_1_6_json(self) -> None:
        cbom_a = generate_cbom.build_cbom()
        cbom_b = generate_cbom.build_cbom()
        text_a = generate_cbom.render_cbom_json(cbom_a)
        text_b = generate_cbom.render_cbom_json(cbom_b)
        self.assertEqual(text_a, text_b, "CBOM output must be byte-deterministic")

        parsed = json.loads(text_a)
        self.assertEqual(parsed["bomFormat"], "CycloneDX")
        self.assertEqual(parsed["specVersion"], "1.6")
        self.assertEqual(parsed["version"], 1)
        self.assertTrue(parsed["serialNumber"].startswith("urn:uuid:"))

        crypto_assets = {
            c["bom-ref"]: c
            for c in parsed["components"]
            if c["type"] == "cryptographic-asset"
        }
        expected_refs = {
            "crypto:kem:ml-kem-1024",
            "crypto:kem:x25519mlkem768",
            "crypto:kex:x25519",
            "crypto:sig:ml-dsa-87",
            "crypto:sig:ed25519",
            "crypto:aead:aes-256-gcm",
            "crypto:aead:chacha20-poly1305",
            "crypto:cipher:sqlcipher-aes-256-cbc",
            "crypto:hash:sha-384",
            "crypto:hash:sha-512",
            "crypto:hash:sha-256",
            "crypto:hash:blake3",
            "crypto:mac:hmac-sha384",
            "crypto:mac:hmac-sha512",
            "crypto:mac:hmac-sha256",
            "crypto:kdf:hkdf-sha384",
        }
        self.assertTrue(
            expected_refs.issubset(crypto_assets.keys()),
            f"missing crypto assets: {expected_refs - set(crypto_assets.keys())}",
        )

        # Verify ML-DSA-87 metadata accuracy (FIPS 204 OID + NIST Level 5).
        mldsa = crypto_assets["crypto:sig:ml-dsa-87"]
        self.assertEqual(mldsa["cryptoProperties"]["assetType"], "algorithm")
        self.assertEqual(
            mldsa["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.3.19"
        )
        self.assertEqual(
            mldsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            5,
        )
        self.assertNotEqual(mldsa["version"], "optional-or-unpinned")

    def test_cli_writes_to_scratch_output_with_verify_required(self) -> None:
        SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
        out_file = SCRATCH_DIR / "ai-memory.cbom.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--verify-required",
                "--output",
                str(out_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(out_file.is_file())
        parsed = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(parsed["bomFormat"], "CycloneDX")
        self.assertEqual(parsed["specVersion"], "1.6")
        libs = {c["name"] for c in parsed["components"] if c["type"] == "library"}
        self.assertIn("aws-lc-rs", libs)
        self.assertIn("ed25519-dalek", libs)
        self.assertIn("sha2", libs)

    def test_real_cargo_lock_has_zero_untracked_crypto_crates(self) -> None:
        resolved = generate_cbom.parse_cargo_lock_versions(generate_cbom.DEFAULT_CARGO_LOCK)
        untracked = generate_cbom.find_untracked_crypto_crates(resolved)
        self.assertEqual(untracked, [], f"unexpected untracked crypto crates: {untracked}")

    def test_mutated_cargo_lock_untracked_crypto_crate_fails_closed(self) -> None:
        SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
        mutated_lock = SCRATCH_DIR / "Cargo.lock"
        out_file = SCRATCH_DIR / "should-not-exist.cbom.json"
        base_lock = generate_cbom.DEFAULT_CARGO_LOCK.read_text(encoding="utf-8")
        injected = (
            '\n[[package]]\nname = "sodiumoxide"\nversion = "0.2.7"\n'
            '\n[[package]]\nname = "pqcrypto-kyber"\nversion = "0.8.1"\n'
        )
        mutated_lock.write_text(base_lock + injected, encoding="utf-8")

        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--cargo-lock",
                str(mutated_lock),
                "--verify-required",
                "--output",
                str(out_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0, "untracked crypto crate must fail closed")
        self.assertIn("sodiumoxide", proc.stderr)
        self.assertIn("pqcrypto-kyber", proc.stderr)
        self.assertFalse(out_file.exists(), "must not emit CBOM when fail-closed gate trips")

    def test_rejects_tmpfs_output_path(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--output",
                "/tmp/cbom-forbidden-10521.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0, "/tmp output path must be refused fail-closed")
        self.assertIn("forbidden tmpfs/tmp root", proc.stderr)


if __name__ == "__main__":
    unittest.main()
