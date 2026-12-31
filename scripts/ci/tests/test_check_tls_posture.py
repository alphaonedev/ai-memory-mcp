#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/check_tls_posture.py (#10521).

Verifies TLS 1.3 + PQ group posture evaluation, fail-closed refusal on
downgraded TLS (TLS 1.2 / weak ciphers / non-PQ groups), live loopback TLS 1.3
and downgrade refusal handshakes, and zero `/tmp` writes.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "check_tls_posture.py"
SCRATCH_DIR = REPO_ROOT / ".local-runs" / "test-tls-posture-10521"

sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))
import check_tls_posture as tls_probe  # noqa: E402


def _make_self_signed_cert(out_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path] | None:
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    cert = out_dir / "loopback.crt"
    key = out_dir / "loopback.key"
    proc = subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not cert.is_file() or not key.is_file():
        return None
    return cert, key


class _LoopbackTlsServer:
    """Minimal stdlib TLS server on 127.0.0.1 for deterministic handshake tests."""

    def __init__(
        self,
        cert: pathlib.Path,
        key: pathlib.Path,
        min_ver: ssl.TLSVersion,
        max_ver: ssl.TLSVersion,
    ) -> None:
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self.ctx.minimum_version = min_ver
        self.ctx.maximum_version = max_ver
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.errors: list[BaseException] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                self.errors.append(exc)
                break
            try:
                with conn:
                    with self.ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(0.2)
                        try:
                            tls_conn.recv(16)
                        except OSError as exc:
                            self.errors.append(exc)
            except (ssl.SSLError, OSError) as exc:
                self.errors.append(exc)

    def __enter__(self) -> _LoopbackTlsServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError as exc:
            self.errors.append(exc)
        self._thread.join(timeout=2.0)


class TestCheckTlsPosture(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_DIR.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if SCRATCH_DIR.exists():
            shutil.rmtree(SCRATCH_DIR)

    def test_cnsa2_tls13_mlkem1024_passes(self) -> None:
        res = tls_probe.evaluate_posture(
            tls_version="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            group="MLKEM1024",
            profile="cnsa2",
            require_pq_group=True,
        )
        self.assertEqual(res["status"], "PASS", res)
        self.assertEqual(res["violations"], [])

    def test_interop_hybrid_passes_interop_but_fails_strict_cnsa2(self) -> None:
        ok = tls_probe.evaluate_posture(
            tls_version="TLSv1.3",
            cipher="TLS_CHACHA20_POLY1305_SHA256",
            group="X25519MLKEM768",
            profile="interop",
            require_pq_group=True,
        )
        self.assertEqual(ok["status"], "PASS", ok)

        refused = tls_probe.evaluate_posture(
            tls_version="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            group="X25519MLKEM768",
            profile="cnsa2",
            require_pq_group=True,
        )
        self.assertEqual(refused["status"], "FAIL")
        self.assertTrue(any("non_pq_group" in v for v in refused["violations"]))

    def test_downgraded_tls12_refused_fail_closed(self) -> None:
        res = tls_probe.evaluate_posture(
            tls_version="TLSv1.2",
            cipher="ECDHE-RSA-AES256-GCM-SHA384",
            group="X25519",
            profile="strict-tls13",
            require_pq_group=False,
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertTrue(any("protocol_downgrade" in v for v in res["violations"]))

    def test_weak_cipher_and_classical_group_refused(self) -> None:
        weak = tls_probe.evaluate_posture(
            tls_version="TLSv1.3",
            cipher="TLS_RSA_WITH_AES_128_CBC_SHA",
            group="MLKEM1024",
            profile="strict-tls13",
            require_pq_group=True,
        )
        self.assertEqual(weak["status"], "FAIL")
        self.assertTrue(any("weak_cipher" in v for v in weak["violations"]))

        classical = tls_probe.evaluate_posture(
            tls_version="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            group="X25519",
            profile="cnsa2",
            require_pq_group=True,
        )
        self.assertEqual(classical["status"], "FAIL")
        self.assertTrue(any("non_pq_group" in v for v in classical["violations"]))

    def test_cli_evaluate_json_fail_closed_and_tmp_refusal(self) -> None:
        good_json = SCRATCH_DIR / "good.json"
        bad_json = SCRATCH_DIR / "bad.json"
        out_json = SCRATCH_DIR / "report.json"
        good_json.write_text(
            json.dumps(
                {
                    "tls_version": "TLSv1.3",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "group": "MLKEM1024",
                }
            ),
            encoding="utf-8",
        )
        bad_json.write_text(
            json.dumps(
                {
                    "tls_version": "TLSv1.2",
                    "cipher": "TLS_AES_128_GCM_SHA256",
                    "group": "X25519",
                }
            ),
            encoding="utf-8",
        )

        p_ok = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--evaluate-json",
                str(good_json),
                "--profile",
                "cnsa2",
                "--require-pq-group",
                "--output",
                str(out_json),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["status"], "PASS")

        p_bad = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--evaluate-json",
                str(bad_json),
                "--profile",
                "cnsa2",
                "--require-pq-group",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_bad.returncode, 1)
        self.assertIn("protocol_downgrade", p_bad.stderr)

        p_tmp = subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--evaluate-json",
                str(good_json),
                "--output",
                "/tmp/forbidden-tls-posture.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_tmp.returncode, 1)
        self.assertIn("forbidden tmpfs/tmp root", p_tmp.stderr)

    def test_live_loopback_tls13_passes_and_tls12_refused(self) -> None:
        cert_pair = _make_self_signed_cert(SCRATCH_DIR)
        if cert_pair is None:
            self.skipTest("openssl binary unavailable for loopback cert generation")
        cert, key = cert_pair

        with _LoopbackTlsServer(
            cert, key, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3
        ) as srv_13:
            res_13 = tls_probe.probe_live_endpoint(
                host="127.0.0.1",
                port=srv_13.port,
                server_name="localhost",
                profile="strict-tls13",
                require_pq_group=False,
                check_downgrade_rejection=True,
                allow_self_signed=True,
                timeout=5.0,
            )
            self.assertEqual(res_13["status"], "PASS", res_13)
            self.assertEqual(res_13["observed"]["tls_version"], "TLSv1.3")
            self.assertFalse(res_13["observed"]["peer_downgrade_accepted"])

        with _LoopbackTlsServer(
            cert, key, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2
        ) as srv_12:
            res_12 = tls_probe.probe_live_endpoint(
                host="127.0.0.1",
                port=srv_12.port,
                server_name="localhost",
                profile="strict-tls13",
                require_pq_group=False,
                check_downgrade_rejection=True,
                allow_self_signed=True,
                timeout=5.0,
            )
            self.assertEqual(res_12["status"], "FAIL", res_12)
            self.assertTrue(
                any("protocol_downgrade" in v or "downgrade_accepted" in v for v in res_12["violations"])
            )


if __name__ == "__main__":
    unittest.main()
