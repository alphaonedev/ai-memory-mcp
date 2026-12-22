# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit and loopback mock-server tests for ai_memory.a2a (#10813 Wave 3A)."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SDK_ROOT = Path(__file__).resolve().parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from ai_memory import a2a  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sample_card(origin: str = "https://agent.example") -> dict:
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

    def test_jcs_utf16_key_order_and_float_rejection(self) -> None:
        # RFC 8785: BMP code points sort before astral surrogate pairs (U+1F600 -> 0xD83D).
        obj = {"\U0001f600": 1, "\ue000": 2, "b": 3, "a": 4}
        jcs = a2a.canonical_jcs_bytes(obj).decode("utf-8")
        self.assertEqual(jcs, '{"a":4,"b":3,"\U0001f600":1,"\ue000":2}')

        with self.assertRaises(a2a.A2aVerificationError):
            a2a.canonical_jcs_bytes({"x": 1.25})
        for bad_json in (b'{"x":1.0}', b'{"x":1.5}', b'{"x":1e2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(a2a.A2aVerificationError, msg=bad_json):
                a2a.parse_json_no_duplicates(bad_json)

    def test_rejects_deep_nesting(self) -> None:
        deep = b"[" * (a2a.MAX_JCS_DEPTH + 2) + b"]" * (a2a.MAX_JCS_DEPTH + 2)
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.parse_json_no_duplicates(deep)

    def test_rejects_duplicate_json_keys_in_body_and_header(self) -> None:
        raw = _signed_raw_card(self.sk).decode("utf-8")
        dup_raw = raw.replace('"name":"ai-memory"', '"name":"evil","name":"ai-memory"', 1)
        with self.assertRaises(a2a.A2aVerificationError) as ctx:
            a2a.verify_raw_agent_card_jws(dup_raw.encode("utf-8"), self._resolve)
        self.assertIn("duplicate JSON key", str(ctx.exception))

        card = _sample_card()
        bad_prot = _b64u(b'{"alg":"none","alg":"EdDSA","kid":"k-test"}')
        payload_jcs = a2a.public_agent_card_jcs(card)
        sig_input = f"{bad_prot}.{_b64u(payload_jcs)}".encode("ascii")
        card["signatures"] = [{"protected": bad_prot, "signature": _b64u(self.sk.sign(sig_input))}]
        with self.assertRaises(a2a.A2aVerificationError) as ctx2:
            a2a.verify_raw_agent_card_jws(json.dumps(card).encode("utf-8"), self._resolve)
        self.assertIn("duplicate JSON key", str(ctx2.exception))

    def test_rejects_forbidden_algorithms_and_header_params(self) -> None:
        card = _sample_card()
        payload_jcs = a2a.public_agent_card_jcs(card)
        bad_headers = [
            {"alg": "none", "kid": "k-test"},
            {"alg": "HS256", "kid": "k-test"},
            {"alg": "EdDSA", "kid": "k-test", "jwk": {"kty": "OKP"}},
            {"alg": "EdDSA", "kid": "k-test", "jku": "https://evil.invalid/jwks"},
            {"alg": "EdDSA", "kid": "k-test", "x5u": "https://evil.invalid/cert"},
            {"alg": "EdDSA", "kid": "k-test", "x5c": ["AA=="]},
            {"alg": "EdDSA", "kid": "k-test", "x5t": "abc"},
            {"alg": "EdDSA", "kid": "k-test", "x5t#S256": "abc"},
            {"alg": "EdDSA", "kid": "k-test", "crit": ["b64"]},
            {"alg": "EdDSA", "kid": "k-test", "b64": False},
        ]
        for hdr in bad_headers:
            with self.subTest(hdr=hdr):
                prot_b64 = _b64u(a2a.canonical_jcs_bytes(hdr))
                sig_input = f"{prot_b64}.{_b64u(payload_jcs)}".encode("ascii")
                bad_card = dict(card)
                bad_card["signatures"] = [
                    {"protected": prot_b64, "signature": _b64u(self.sk.sign(sig_input))}
                ]
                with self.assertRaises(a2a.A2aVerificationError):
                    a2a.verify_raw_agent_card_jws(json.dumps(bad_card).encode("utf-8"), self._resolve)

    def test_rejects_unprotected_header_non_canonical_and_bad_sig(self) -> None:
        card = _sample_card()
        sig = a2a.sign_agent_card(card, "k-test", self.sk)
        for bad_hdr in ({"jku": "https://evil.invalid"}, {}, None):
            c = dict(card)
            s = dict(sig)
            s["header"] = bad_hdr
            c["signatures"] = [s]
            with self.assertRaises(a2a.A2aVerificationError):
                a2a.verify_raw_agent_card_jws(json.dumps(c).encode("utf-8"), self._resolve)

        # Unsorted protected header JSON bytes
        unsorted_prot = _b64u(b'{"kid":"k-test","alg":"EdDSA"}')
        c2 = dict(card)
        c2["signatures"] = [{"protected": unsorted_prot, "signature": _b64u(b"\x00" * 64)}]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c2).encode("utf-8"), self._resolve)

        # Padded base64url
        c3 = dict(card)
        c3["signatures"] = [{"protected": sig["protected"] + "=", "signature": sig["signature"]}]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c3).encode("utf-8"), self._resolve)

        # Short signature
        c4 = dict(card)
        c4["signatures"] = [{"protected": sig["protected"], "signature": _b64u(b"\x00" * 63)}]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c4).encode("utf-8"), self._resolve)

        # Tampered card name
        c5 = dict(card)
        c5["name"] = "tampered"
        c5["signatures"] = [sig]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c5).encode("utf-8"), self._resolve)

        # Unknown kid
        c6 = dict(card)
        c6["signatures"] = [a2a.sign_agent_card(card, "unknown-kid", self.sk)]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c6).encode("utf-8"), self._resolve)

        # Duplicate kid
        c7 = dict(card)
        c7["signatures"] = [sig, dict(sig)]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c7).encode("utf-8"), self._resolve)

        # Missing signatures
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(card).encode("utf-8"), self._resolve)

        # Exceed MAX_AGENT_CARD_SIGNATURES
        c8 = dict(card)
        c8["signatures"] = [
            a2a.sign_agent_card(card, f"k-{i}", self.sk)
            for i in range(a2a.MAX_AGENT_CARD_SIGNATURES + 1)
        ]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.verify_raw_agent_card_jws(json.dumps(c8).encode("utf-8"), lambda _k: self.vk)

    def test_rejects_allowlist_violations(self) -> None:
        leaky = _sample_card()
        leaky["documentationUrl"] = "https://internal.local/docs"
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.public_agent_card_jcs(leaky)

        leaky_skill = _sample_card()
        leaky_skill["skills"][0]["examples"] = ["tenant=acme"]
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.public_agent_card_jcs(leaky_skill)

        bad_url = _sample_card()
        bad_url["supportedInterfaces"][0]["url"] = "ftp://bad/api/v1/a2a"
        with self.assertRaises(a2a.A2aVerificationError):
            a2a.public_agent_card_jcs(bad_url)


class TestA2aClientAndSse(unittest.TestCase):
    def setUp(self) -> None:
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
                        self._send(302, "text/plain", b"", {"Location": "https://evil.invalid/card"})
                        return
                    self._send(200, "application/json", state["card_bytes"])
                    return
                if self.path.startswith(a2a.A2A_STREAM_PATH):
                    state["stream_calls"] += 1
                    last_id = self.headers.get("Last-Event-ID")
                    state["last_event_ids"].append(last_id)
                    if state["stream_calls"] == 1:
                        payload = (
                            b": keepalive\n\n"
                            b"event: lagged\n"
                            b'data: {"min_retained_seq":5}\n\n'
                            b"id: 5\n"
                            b"event: delivered\n"
                            b'data: {"seq":5,"task_id":"t-5","recipient_agent_id":"ai:a","namespace":"ns"}\n\n'
                            b"id: 4\n"
                            b"event: delivered\n"
                            b'data: {"seq":4,"task_id":"t-dup"}\n\n'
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
        self.port = self.server.server_address[1]
        self.srv_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.srv_thread.start()
        self.client = a2a.A2aClient(
            f"http://127.0.0.1:{self.port}",
            api_key="test-key",
            agent_id="ai:a",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.srv_thread.join(timeout=5.0)

    def test_base_url_and_header_hygiene(self) -> None:
        with self.assertRaises(ValueError):
            a2a.A2aClient("http://remote.example.invalid:9077")
        with self.assertRaises(ValueError):
            a2a.A2aClient("https://user:redacted@example.invalid:9077")
        with self.assertRaises(ValueError):
            a2a.A2aClient("https://example.invalid:9077", api_key="bad\r\nkey")
        with self.assertRaises(ValueError):
            a2a.A2aClient("https://example.invalid:9077", api_key="a", bearer_token="b")

    def test_fetch_agent_card_verified_and_redirect_refused(self) -> None:
        card, kids = self.client.fetch_agent_card(
            resolve_key=lambda k: self.vk if k == "k-test" else None
        )
        self.assertEqual(card["name"], "ai-memory")
        self.assertEqual(kids, ["k-test"])

        with self.assertRaises(ValueError):
            self.client.fetch_agent_card()

        self.state["redirect_card"] = True
        with self.assertRaises(a2a.AiMemoryError):
            self.client.fetch_agent_card(resolve_key=lambda _k: self.vk)

    def test_rpc_methods_and_error_handling(self) -> None:
        res_send = self.client.send_message(
            {"role": "user", "parts": [{"text": "ping"}]},
            request_id="r-1",
        )
        self.assertEqual(res_send["task"]["id"], "task-1")
        self.assertEqual(self.client.get_task("task-1", history_length=3, request_id="r-2")["id"], "task-1")
        self.assertEqual(self.client.cancel_task("task-1", request_id="r-3")["status"]["state"], "canceled")
        self.assertTrue(self.client.subscribe_to_task("task-1", request_id="r-4")["subscribed"])
        ext = self.client.get_extended_agent_card(request_id="r-5")
        self.assertTrue(ext["card"]["capabilities"]["extendedAgentCard"])

        for version, key, _req in self.state["rpc_calls"]:
            self.assertEqual(version, "1.0")
            self.assertEqual(key, "test-key")

        with self.assertRaises(a2a.A2aRpcError) as ctx:
            self.client.rpc("UnknownMethod", request_id="r-err")
        self.assertEqual(ctx.exception.code, -32601)

        self.state["rpc_override"] = (200, {"jsonrpc": "2.0", "id": "wrong-id", "result": {}})
        with self.assertRaises(a2a.AiMemoryError):
            self.client.get_task("task-1", request_id="expected-id")

    def test_sse_resume_lagged_dedup_and_keepalive(self) -> None:
        sub = self.client.stream_events(since_seq=1, namespace="ns", max_reconnects=2, reconnect_delay_secs=0.01)
        events = list(sub.iter_events(max_events=3))
        self.assertEqual(len(events), 3)
        self.assertIsInstance(events[0], a2a.A2aLaggedEvent)
        self.assertEqual(events[0].min_retained_seq, 5)
        self.assertIsInstance(events[1], a2a.A2aDeliveryEvent)
        self.assertEqual(events[1].seq, 5)
        self.assertEqual(events[1].task_id, "t-5")
        self.assertIsInstance(events[2], a2a.A2aDeliveryEvent)
        self.assertEqual(events[2].seq, 6)
        self.assertEqual(self.state["last_event_ids"], ["1", "5"])
        self.assertEqual(sub.last_seq, 6)

    def test_sse_rejects_missing_or_negative_id(self) -> None:
        with self.assertRaises(a2a.A2aStreamError):
            a2a._decode_sse_event(None, "delivered", "{}", 0)
        with self.assertRaises(a2a.A2aStreamError):
            a2a._decode_sse_event("-1", "delivered", "{}", 0)

    def test_sse_exhausts_reconnects_on_transport_error(self) -> None:
        # Closed ephemeral port guarantees immediate connection refusal.
        probe = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        dead_port = probe.server_address[1]
        probe.server_close()
        dead = a2a.A2aClient(f"http://127.0.0.1:{dead_port}", api_key="k")
        sub = dead.stream_events(max_reconnects=1, reconnect_delay_secs=0.0)
        with self.assertRaises(a2a.A2aStreamError):
            list(sub.iter_events())


if __name__ == "__main__":
    unittest.main()
