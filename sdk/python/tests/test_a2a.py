# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit and ephemeral HTTPS mock-server tests for ai_memory.a2a (#10813 Wave 3A R2)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import shutil
import ssl
import sys
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
SCRATCH_ROOT = REPO_ROOT / ".local-runs" / "py-a2a-tests"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from ai_memory import a2a  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_loopback_cert(out_dir: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = out_dir / "loopback-cert.pem"
    key_path = out_dir / "loopback-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _sample_card(origin: str = "https://agent.local.test") -> dict:
    return {
        "name": "ai-memory",
        "description": "Persistent memory for AI agents.",
        "version": "1.1.0",
        "supportedInterfaces": [
            {
                "url": f"{origin}/api/v1/a2a",
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extensions": [],
            "extendedAgentCard": False,
        },
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {
                "id": "memory-store",
                "name": "Memory store",
                "description": "Store and recall memories.",
                "tags": ["memory"],
            }
        ],
    }


def _signed_raw_card(sk: Ed25519PrivateKey, kid: str = "k-test") -> bytes:
    card = _sample_card()
    sig = a2a.sign_agent_card(card, kid, sk)
    card["signatures"] = [sig]
    return json.dumps(card, separators=(",", ":")).encode("utf-8")


class TestJcsAndJwsVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.sk = Ed25519PrivateKey.generate()
        self.vk = self.sk.public_key()
        self.sk2 = Ed25519PrivateKey.generate()
        self.vk2 = self.sk2.public_key()

    def _resolve(self, kid: str):
        if kid == "k-test":
            return self.vk
        if kid == "k-2":
            return self.vk2
        return None

    def test_valid_signed_card_and_multi_sig(self) -> None:
        card = _sample_card()
        card["signatures"] = [
            a2a.sign_agent_card(card, "k-test", self.sk),
            a2a.sign_agent_card(card, "k-2", self.sk2),
        ]
        raw = json.dumps(card).encode("utf-8")
        parsed, kids = a2a.verify_raw_agent_card_jws(raw, self._resolve)
        self.assertEqual(parsed["name"], "ai-memory")
        self.assertEqual(kids, ["k-test", "k-2"])

    def test_raw_bytes_key_resolver_supported(self) -> None:
        raw = _signed_raw_card(self.sk)
        raw_pub = self.vk.public_bytes_raw()
        _, kids = a2a.verify_raw_agent_card_jws(raw, lambda k: raw_pub if k == "k-test" else None)
        self.assertEqual(kids, ["k-test"])

    def test_small_order_ed25519_torsion_and_non_canonical_sig_rejected(self) -> None:
        card = _sample_card()
        prot_b64 = _b64u(a2a.canonical_jcs_bytes({"alg": "EdDSA", "kid": "k-test"}))

        # All 8 small-order torsion points rejected on pubkey A AND signature R.
        for bad_pt in a2a._ED25519_SMALL_ORDER_POINTS:
            c = dict(card)
            c["signatures"] = [{"protected": prot_b64, "signature": _b64u(bad_pt + (1).to_bytes(32, "little"))}]
            with self.assertRaises(a2a.A2aVerificationError):
                a2a.verify_raw_agent_card_jws(json.dumps(c).encode("utf-8"), self._resolve)
            with self.assertRaises(a2a.A2aVerificationError):
                a2a._check_ed25519_point_strict(bad_pt, "public key")

        # Non-canonical R (y == p, and y == 1 with sign bit set) rejected.
        y_eq_p = bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        y_one_neg = bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000080")
        for bad_r in (y_eq_p, y_one_neg):
            with self.assertRaises(a2a.A2aVerificationError):
                a2a._check_ed25519_sig_strict(bad_r + (1).to_bytes(32, "little"))

        # Scalar S == 0 and S >= L rejected.
        valid_sig = a2a.decode_b64url_strict(a2a.sign_agent_card(card, "k-test", self.sk)["signature"], "sig")
        for bad_s in ((0).to_bytes(32, "little"), a2a._ED25519_L.to_bytes(32, "little")):
            with self.assertRaises(a2a.A2aVerificationError):
                a2a._check_ed25519_sig_strict(valid_sig[:32] + bad_s)

    def test_jcs_utf16_key_order_float_and_deep_recursion(self) -> None:
        obj = {"\U0001f600": 1, "\ue000": 2, "b": 3, "a": 4}
        jcs = a2a.canonical_jcs_bytes(obj).decode("utf-8")
        self.assertEqual(jcs, '{"a":4,"b":3,"\U0001f600":1,"\ue000":2}')

        with self.assertRaises(a2a.A2aVerificationError):
            a2a.canonical_jcs_bytes({"x": 1.25})
        for bad_json in (b'{"x":1.0}', b'{"x":1.5}', b'{"x":1e2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(a2a.A2aVerificationError, msg=bad_json):
                a2a.parse_json_no_duplicates(bad_json)

        deep = b"[" * (a2a.MAX_JCS_DEPTH + 2) + b"]" * (a2a.MAX_JCS_DEPTH + 2)
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.parse_json_no_duplicates(deep)

        very_deep = b"[" * 2500 + b"]" * 2500
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.parse_json_no_duplicates(very_deep)

    def test_rejects_duplicate_keys_forbidden_headers_nulls_and_bad_kid(self) -> None:
        raw = _signed_raw_card(self.sk).decode("utf-8")
        dup_raw = raw.replace('"name":"ai-memory"', '"name":"evil","name":"ai-memory"', 1)
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(dup_raw.encode("utf-8"), self._resolve)

        card = _sample_card()
        bad_prot = _b64u(b'{"alg":"none","alg":"EdDSA","kid":"k-test"}')
        payload_jcs = a2a.public_agent_card_jcs(card)
        sig_input = f"{bad_prot}.{_b64u(payload_jcs)}".encode("ascii")
        card["signatures"] = [{"protected": bad_prot, "signature": _b64u(self.sk.sign(sig_input))}]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(card).encode("utf-8"), self._resolve)

        # Extra keys on signature entry (incl. header: null and unknown key) rejected.
        sig = a2a.sign_agent_card(_sample_card(), "k-test", self.sk)
        for extra in ({"header": {}}, {"header": None}, {"unexpected": True}):
            c = _sample_card()
            c["signatures"] = [{**sig, **extra}]
            with self.assertRaises(a2a.A2aVerificationError):
                a2a.verify_raw_agent_card_jws(json.dumps(c).encode("utf-8"), self._resolve)

        # Null values in optional allowlisted sections rejected.
        null_card = _sample_card()
        null_card["description"] = None
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.public_agent_card_jcs(null_card)

        # Double-slash in origin rejected.
        self.assertFalse(a2a._valid_public_origin("https://agent.local.test//"))
        self.assertFalse(a2a._valid_public_origin("https://a://b"))

        # C1 control and >128 UTF-8 byte kid rejected.
        with self.assertRaises(a2a.A2aVerificationError):
            a2a._validate_kid("bad\x85kid")
        with self.assertRaises(a2a.A2aVerificationError):
            a2a._validate_kid("\u00e9" * 65)  # 130 UTF-8 bytes


class TestA2aClientHttpsAndSse(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = SCRATCH_ROOT / self._testMethodName
        if self.scratch.exists():
            shutil.rmtree(self.scratch)
        self.scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cert_path, self.key_path = _generate_loopback_cert(self.scratch)

        self.sk = Ed25519PrivateKey.generate()
        self.vk = self.sk.public_key()
        self.card_bytes = _signed_raw_card(self.sk)
        self.state = {
            "card_bytes": self.card_bytes,
            "stream_calls": 0,
            "last_event_ids": [],
            "rpc_calls": [],
            "rpc_override": None,
            "redirect_card": False,
        }
        state = self.state

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt, *_args) -> None:
                return

            def _send(self, code: int, content_type: str, body: bytes, extra=None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == a2a.AGENT_CARD_PATH:
                    if state["redirect_card"]:
                        self._send(302, "text/plain", b"", {"Location": "https://evil.local.test/card"})
                        return
                    self._send(200, "application/json", state["card_bytes"])
                    return
                if self.path.startswith(a2a.A2A_STREAM_PATH):
                    state["stream_calls"] += 1
                    state["last_event_ids"].append(self.headers.get("Last-Event-ID"))
                    if state["stream_calls"] == 1:
                        payload = (
                            b": keepalive\n\n"
                            b"event: lagged\n"
                            b'data: {"min_retained_seq":5}\n\n'
                            b"id: 5\n"
                            b"event: delivered\n"
                            b'data: {"seq":5,"task_id":"t-5","recipient_agent_id":"ai:a","namespace":"ns"}\n\n'
                            b"id: 5\n"
                            b"event: delivered\n"
                            b'data: {"seq":5,"task_id":"t-dup"}\n\n'
                        )
                    else:
                        payload = (
                            b"id: 5\n"
                            b"event: delivered\n"
                            b'data: {"seq":5,"task_id":"t-replay-dup"}\n\n'
                            b"id: 6\n"
                            b"event: delivered\n"
                            b'data: {"seq":6,"task_id":"t-6","recipient_agent_id":"ai:a","namespace":"ns"}\n\n'
                        )
                    self._send(200, "text/event-stream", payload)
                    return
                self._send(404, "application/json", b'{"error":"not found"}')

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length))
                state["rpc_calls"].append(
                    (self.headers.get("A2A-Version"), self.headers.get("X-API-Key"), req)
                )
                if state["rpc_override"] is not None:
                    code, body = state["rpc_override"]
                    self._send(code, "application/json", json.dumps(body).encode("utf-8"))
                    return
                method = req.get("method")
                if method == "GetExtendedAgentCard":
                    result = {"card": {**_sample_card(), "capabilities": {"extendedAgentCard": True}}}
                elif method == "SendMessage":
                    result = {"task": {"id": "task-1", "status": {"state": "submitted"}}}
                elif method == "GetTask":
                    result = {"id": req["params"]["id"], "status": {"state": "completed"}}
                elif method == "ListTasks":
                    result = {"tasks": [{"id": "task-1"}]}
                elif method == "CancelTask":
                    result = {"id": req["params"]["id"], "status": {"state": "canceled"}}
                elif method == "SubscribeToTask":
                    result = {"id": req["params"]["id"], "subscribed": True}
                else:
                    self._send(
                        200,
                        "application/json",
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": req.get("id"),
                                "error": {"code": -32601, "message": "method not found"},
                            }
                        ).encode("utf-8"),
                    )
                    return
                self._send(
                    200,
                    "application/json",
                    json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}).encode("utf-8"),
                )

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        self.server.socket = srv_ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.srv_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.srv_thread.start()
        self.client = a2a.A2aClient(
            f"https://127.0.0.1:{self.port}",
            api_key="sample-key-alpha",
            agent_id="ai:a",
            ca_cert=str(self.cert_path),
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.srv_thread.join(timeout=5.0)
        if self.scratch.exists():
            shutil.rmtree(self.scratch)
        if SCRATCH_ROOT.exists() and not any(SCRATCH_ROOT.iterdir()):
            SCRATCH_ROOT.rmdir()

    def test_tls_context_and_header_hygiene(self) -> None:
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        with self.assertRaises(ValueError):
            a2a.A2aClient(f"https://127.0.0.1:{self.port}", ssl_context=insecure)

        with self.assertRaises(ValueError):
            a2a.A2aClient("https://placeholder.local.test:9077", extra_headers={"Host": "evil"})
        with self.assertRaises(ValueError):
            a2a.A2aClient("https://placeholder.local.test:9077", extra_headers={"Bad Header": "v"})
        with self.assertRaises(ValueError):
            a2a.A2aClient("https://placeholder.local.test:9077", extra_headers={"X-Ok": "bad\x00val"})
        with self.assertRaises(ValueError):
            a2a.A2aClient("https://placeholder.local.test:9077", api_key="a", bearer_token="b")

    def test_fetch_agent_card_verified_and_redirect_refused(self) -> None:
        card, kids = self.client.fetch_agent_card(
            resolve_key=lambda k: self.vk if k == "k-test" else None
        )
        self.assertEqual(card["name"], "ai-memory")
        self.assertEqual(kids, ["k-test"])
        self.state["redirect_card"] = True
        with self.assertRaises(a2a.AiMemoryError):
            self.client.fetch_agent_card(resolve_key=lambda _k: self.vk)

    def test_rpc_methods_including_list_tasks_and_envelope_checks(self) -> None:
        self.assertEqual(
            self.client.send_message({"role": "user", "parts": [{"text": "ping"}]}, request_id="r-1")["task"]["id"],
            "task-1",
        )
        self.assertEqual(self.client.get_task("task-1", history_length=3, request_id="r-2")["id"], "task-1")
        self.assertEqual(len(self.client.list_tasks(page_size=10, request_id="r-2b")["tasks"]), 1)
        self.assertEqual(self.client.cancel_task("task-1", request_id="r-3")["status"]["state"], "canceled")
        self.assertTrue(self.client.subscribe_to_task("task-1", request_id="r-4")["subscribed"])
        self.assertTrue(self.client.get_extended_agent_card(request_id="r-5")["card"]["capabilities"]["extendedAgentCard"])

        # Missing jsonrpc="2.0" rejected
        self.state["rpc_override"] = (200, {"id": "r-bad1", "result": {}})
        with self.assertRaises(a2a.AiMemoryError):
            self.client.get_task("task-1", request_id="r-bad1")

        # Missing result member rejected
        self.state["rpc_override"] = (200, {"jsonrpc": "2.0", "id": "r-bad2"})
        with self.assertRaises(a2a.AiMemoryError):
            self.client.get_task("task-1", request_id="r-bad2")

        # Non-integer error.code falls back cleanly to -32000
        self.state["rpc_override"] = (200, {"jsonrpc": "2.0", "id": "r-bad3", "error": {"code": "oops", "message": "bad"}})
        with self.assertRaises(a2a.A2aRpcError) as ctx:
            self.client.get_task("task-1", request_id="r-bad3")
        self.assertEqual(ctx.exception.code, -32000)

    def test_sse_resume_lagged_cursor_and_strict_ids(self) -> None:
        sub = self.client.stream_events(since_seq=1, namespace="ns", max_reconnects=2, reconnect_delay_secs=0.01)
        events = list(sub.iter_events(max_events=3))
        self.assertIsInstance(events[0], a2a.A2aLaggedEvent)
        self.assertEqual(events[0].min_retained_seq, 5)
        self.assertIsInstance(events[1], a2a.A2aDeliveryEvent)
        self.assertEqual(events[1].seq, 5)
        self.assertIsInstance(events[2], a2a.A2aDeliveryEvent)
        self.assertEqual(events[2].seq, 6)
        self.assertEqual(self.state["last_event_ids"], ["1", "5"])

        # Lagged advances cursor to min_retained_seq - 1
        evt, next_seq = a2a._decode_sse_event(None, "lagged", '{"min_retained_seq":10}', 1)
        self.assertIsInstance(evt, a2a.A2aLaggedEvent)
        self.assertEqual(next_seq, 9)

        # Rollback seq < last_seq raises A2aStreamError
        with self.assertRaises(a2a.A2aStreamError):
            a2a._decode_sse_event("4", "delivered", "{}", 5)

        # Non-ASCII digits, signs, underscores, missing id rejected
        for bad_id in (None, "-1", "+5", "1_000", "\u0665"):
            with self.assertRaises(a2a.A2aStreamError, msg=repr(bad_id)):
                a2a._decode_sse_event(bad_id, "delivered", "{}", 0)

    def test_sse_exhausts_reconnects_over_https(self) -> None:
        probe = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        dead_port = probe.server_address[1]
        probe.server_close()
        dead = a2a.A2aClient(
            f"https://127.0.0.1:{dead_port}",
            api_key="k",
            ca_cert=str(self.cert_path),
        )
        sub = dead.stream_events(max_reconnects=1, reconnect_delay_secs=0.0)
        with self.assertRaises(a2a.A2aStreamError):
            list(sub.iter_events())


if __name__ == "__main__":
    unittest.main()
