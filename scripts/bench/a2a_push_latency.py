#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Reproducible A2A push-plane millisecond-latency benchmark harness (#10813).

Measures end-to-end wake latency across:
  - Tier 1 (HTTP/SSE): in-process / loopback HTTP `SendMessage` -> SSE wake
  - Tier 2 (gRPC):     optional `a2a-grpc` loopback `SendMessage` -> `SubscribeToTask`
  - Tier 3 (WAN):      optional configured remote `--wan-url` (`https://`, TLSv1.2+) probe

Security hygiene:
  - Disables HTTP proxies (`ProxyHandler({})`) and redirects (`_NoRedirect`).
  - Refuses `file://`, non-http/https schemes, embedded userinfo, control chars,
    and plaintext `http://` on any non-loopback host (Tier 3 always requires
    `https://` with TLSv1.2+ and optional `--ca-cert`).
  - Enforces non-symlink, regular file, mode `0600` (or stricter) on `--api-key-file`.
  - Never sends `x-api-key` on public `GET /.well-known/agent-card.json`.
  - Rejects non-2xx HTTP responses and JSON-RPC `error` envelopes in `bench_tier1_sse`.

Usage:
  python3 -I scripts/bench/a2a_push_latency.py --self-test
  python3 -I scripts/bench/a2a_push_latency.py --tier 1 --base-url http://127.0.0.1:8787 --api-key-file /path/to/key --samples 200
  python3 -I scripts/bench/a2a_push_latency.py --tier 2 --grpc-test
  python3 -I scripts/bench/a2a_push_latency.py --tier 3 --wan-url https://peer.example [--ca-cert /path/to/ca.pem] --samples 50
"""

from __future__ import annotations

import argparse
import http.server
import ipaddress
import json
import math
import os
import queue
import socket
import ssl
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Sequence

LOCAL_PUSH_P99_BUDGET_MS = 10.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Fail closed on any HTTP 3xx redirect response."""

    def redirect_request(  # type: ignore[override]
        self, req: urllib.request.Request, fp: object, code: int, msg: str, headers: object, newurl: str
    ) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"refused redirect ({msg})", headers, fp)  # type: ignore[arg-type]


def _build_ssl_context(ca_cert: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_cert)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _build_opener(ca_cert: str | None = None) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _NoRedirect(),
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=_build_ssl_context(ca_cert)),
    )


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_url(url: str, *, require_https: bool) -> str:
    raw = url.strip().rstrip("/")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise ValueError("URL must not contain control characters or whitespace")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {parsed.scheme!r} (expected https or loopback http)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must not contain embedded userinfo")
    if not parsed.hostname:
        raise ValueError("URL must include a hostname")
    if require_https and parsed.scheme != "https":
        raise ValueError("Tier 3 WAN URL must use https:// with TLSv1.2+")
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise ValueError(f"plaintext http:// is refused for non-loopback host {parsed.hostname!r}")
    return raw


def percentile(samples: Sequence[float], pct: float) -> float:
    """Return the linear-interpolated percentile (0..=100) for non-empty samples."""
    if not samples:
        raise ValueError("samples must be non-empty")
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def summarize(tier: str, samples_ms: Sequence[float], budget_ms: float | None = None) -> dict:
    p50 = percentile(samples_ms, 50.0)
    p95 = percentile(samples_ms, 95.0)
    p99 = percentile(samples_ms, 99.0)
    report = {
        "tier": tier,
        "count": len(samples_ms),
        "min_ms": round(min(samples_ms), 3),
        "mean_ms": round(statistics.fmean(samples_ms), 3),
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "p99_ms": round(p99, 3),
        "max_ms": round(max(samples_ms), 3),
    }
    if budget_ms is not None:
        report["budget_p99_ms"] = budget_ms
        report["within_budget"] = p99 < budget_ms
    return report


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


# The one shared-module load shape of scripts/ (#9365, ruling bcd0a15c; LoaderShape pins it).
WA_PROG = "a2a_push_latency"
WA_RELATIVE_PATH = "../ci/workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 3  # a failed shared-module load; no other meaning in this script
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=a2a_push_latency refused::a2a_push_latency: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)


def _read_key_file(path: str) -> str:
    p = Path(path)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        wa.err(f"error: api key file must not be a symlink: {path}")
        raise SystemExit(2)
    if not stat.S_ISREG(st.st_mode):
        wa.err(f"error: api key file must be a regular file: {path}")
        raise SystemExit(2)
    if (st.st_mode & 0o077) != 0:
        wa.err(f"error: api key file must have mode 0600 or stricter: {path}")
        raise SystemExit(2)
    data = p.read_text(encoding="utf-8").strip()
    if not data:
        wa.err(f"error: api key file is empty: {path}")
        raise SystemExit(2)
    return data


def bench_tier1_sse(
    base_url: str,
    api_key: str,
    samples: int,
    warmup: int = 5,
    *,
    ca_cert: str | None = None,
) -> dict:
    """Measure live Tier 1 HTTP POST /api/v1/a2a -> GET /api/v1/a2a/stream wake latency."""
    base = _validate_url(base_url, require_https=False)
    opener = _build_opener(ca_cert)
    ready = threading.Event()
    wakes: "queue.Queue[tuple[int, float]]" = queue.Queue()
    errors: "queue.Queue[BaseException]" = queue.Queue()
    stop = threading.Event()

    def sse_reader() -> None:
        req = urllib.request.Request(
            f"{base}/api/v1/a2a/stream",
            headers={"x-api-key": api_key, "Accept": "text/event-stream"},
        )
        try:
            with opener.open(req, timeout=30) as resp:
                ready.set()
                cur_id = 0
                while not stop.is_set():
                    line = resp.readline()
                    if not line:
                        break
                    text = line.decode("utf-8", errors="replace").strip()
                    if text.startswith("id:"):
                        raw_id = text[3:].strip()
                        if raw_id.isdigit():
                            cur_id = int(raw_id)
                    elif text.startswith("data:"):
                        wakes.put((cur_id, time.perf_counter()))
        except Exception as exc:  # pragma: no cover - surfaced to caller
            errors.put(exc)
            ready.set()

    t = threading.Thread(target=sse_reader, daemon=True)
    t.start()
    if not ready.wait(timeout=5.0):
        stop.set()
        raise RuntimeError("SSE stream failed to connect within 5s")
    if not errors.empty():
        stop.set()
        raise RuntimeError(f"SSE stream failed: {errors.get()}")

    latencies: list[float] = []
    total = warmup + samples
    try:
        for i in range(total):
            payload = json.dumps({
                "jsonrpc": "2.0",
                "id": i + 1,
                "method": "SendMessage",
                "params": {
                    "message": {
                        "messageId": f"bench-{i}",
                        "role": "ROLE_USER",
                        "parts": [{"text": f"bench-{i}"}],
                    }
                },
            }).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/v1/a2a",
                data=payload,
                headers={
                    "content-type": "application/json",
                    "a2a-version": "1.0",
                    "x-api-key": api_key,
                },
                method="POST",
            )
            t0 = time.perf_counter()
            with opener.open(req, timeout=10) as resp:
                if not (200 <= resp.status < 300):
                    raise RuntimeError(f"A2A SendMessage failed with HTTP {resp.status}")
                raw = resp.read()
            envelope = json.loads(raw.decode("utf-8"))
            if isinstance(envelope, dict) and envelope.get("error") is not None:
                raise RuntimeError(f"A2A SendMessage returned JSON-RPC error: {envelope['error']}")
            _, t1 = wakes.get(timeout=5.0)
            if i >= warmup:
                latencies.append((t1 - t0) * 1000.0)
    finally:
        stop.set()
        t.join(timeout=1.0)
    return summarize("tier1-http-sse", latencies, budget_ms=LOCAL_PUSH_P99_BUDGET_MS)


def bench_tier3_wan(wan_url: str, samples: int, *, ca_cert: str | None = None) -> dict:
    """Measure Tier 3 WAN public Agent Card round-trip latency (TLSv1.2+, no API key sent)."""
    base = _validate_url(wan_url, require_https=True)
    opener = _build_opener(ca_cert)
    latencies: list[float] = []
    for _ in range(samples):
        req = urllib.request.Request(f"{base}/.well-known/agent-card.json")
        t0 = time.perf_counter()
        with opener.open(req, timeout=15) as resp:
            if not (200 <= resp.status < 300):
                raise RuntimeError(f"Agent Card probe failed with HTTP {resp.status}")
            resp.read()
        latencies.append((time.perf_counter() - t0) * 1000.0)
    return summarize("tier3-wan-card-rtt", latencies, budget_ms=None)


def run_tier2_grpc_test() -> int:
    """Invoke the compiled Rust loopback Tier 2 gRPC push benchmark test."""
    repo_root = Path(__file__).resolve().parents[2]
    cmd = [
        "cargo", "test", "--locked",
        "-p", "ai-memory-http",
        "--lib",
        "--features", "sal,sal-postgres,test-support,a2a-grpc",
        "--", "a2a_http::grpc::tests::grpc_roundtrip_cross_tier_push_isolation_attestation_and_sub10ms_p99",
        "--nocapture",
    ]
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, check=False)
    if proc.stdout:
        wa.out(proc.stdout, end="")
    if proc.stderr:
        wa.err(proc.stderr, end="")
    return proc.returncode


def _run_security_self_checks() -> None:
    # URL validation refuses file://, userinfo, non-loopback http://, and WAN http://.
    for bad, wan in [
        ("file:///etc/passwd", False),
        ("http://user:pass@127.0.0.1:8787", False),
        ("http://peer.example:8787", False),
        ("http://127.0.0.1:8787", True),
    ]:
        try:
            _validate_url(bad, require_https=wan)
        except ValueError:
            continue
        raise AssertionError(f"expected URL refusal for {bad!r} (require_https={wan})")

    # _read_key_file refuses symlink and group/world-readable modes.
    scratch_base = Path.home() / ".cache" / "ai-memory-tmp"
    scratch_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch_base) as td:
        key_path = Path(td) / "k"
        key_path.write_text("dummy", encoding="utf-8")
        os.chmod(key_path, 0o600)
        from unittest import mock

        permissive_stat = os.stat_result((stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, 5, 0, 0, 0))
        with mock.patch.object(os, "lstat", return_value=permissive_stat):
            try:
                _read_key_file(str(key_path))
            except SystemExit as exc:
                assert exc.code == 2
            else:
                raise AssertionError("expected 0644 key file refusal")
        assert _read_key_file(str(key_path)) == "dummy"
        link_path = Path(td) / "k.link"
        link_path.symlink_to(key_path)
        try:
            _read_key_file(str(link_path))
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError("expected symlink key file refusal")


def run_self_test() -> int:
    """Spin up a minimal loopback HTTP/SSE broker and verify security guards + sub-10ms p99."""
    _run_security_self_checks()
    subs_lock = threading.Lock()
    subs: list[queue.Queue[int]] = []
    seq_box = [0]
    mode = ["ok"]

    def publish(seq: int) -> None:
        with subs_lock:
            for q in list(subs):
                q.put(seq)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/")
                self.end_headers()
                return
            if self.path != "/api/v1/a2a/stream":
                self.send_error(404)
                return
            my_q: queue.Queue[int] = queue.Queue()
            with subs_lock:
                subs.append(my_q)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            try:
                while True:
                    try:
                        seq = my_q.get(timeout=0.5)
                    except queue.Empty:
                        continue
                    if seq < 0:
                        break
                    frame = f"id: {seq}\nevent: message_delivered\ndata: {{\"seq\":{seq}}}\n\n".encode("utf-8")
                    try:
                        self.wfile.write(frame)
                        self.wfile.flush()
                    except OSError:
                        break
            finally:
                with subs_lock:
                    if my_q in subs:
                        subs.remove(my_q)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if mode[0] == "rpc_error":
                body = b'{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}'
            else:
                seq_box[0] += 1
                publish(seq_box[0])
                body = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        # Verify redirects are refused.
        try:
            _build_opener().open(f"http://127.0.0.1:{port}/redir", timeout=5)
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
        else:
            raise AssertionError("expected redirect refusal")

        # Verify JSON-RPC error envelopes are rejected.
        mode[0] = "rpc_error"
        try:
            bench_tier1_sse(f"http://127.0.0.1:{port}", "selftest-key", samples=1, warmup=0)
        except RuntimeError as exc:
            assert "boom" in str(exc) or "error" in str(exc).lower()
        else:
            raise AssertionError("expected JSON-RPC error envelope rejection")

        mode[0] = "ok"
        report = bench_tier1_sse(f"http://127.0.0.1:{port}", "selftest-key", samples=60, warmup=10)
    finally:
        publish(-1)
        server.shutdown()
        server.server_close()

    wa.out(json.dumps(report, indent=2))
    if not report["within_budget"]:
        wa.err(
            f"FAIL: local SSE push p99 {report['p99_ms']}ms >= {LOCAL_PUSH_P99_BUDGET_MS}ms",
        )
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run loopback SSE sub-10ms p99 self-test")
    parser.add_argument("--tier", choices=["1", "2", "3"], help="Benchmark tier")
    parser.add_argument("--base-url", default="http://127.0.0.1:8787", help="Tier 1 base URL")
    parser.add_argument("--wan-url", help="Tier 3 WAN base URL (https:// required)")
    parser.add_argument("--ca-cert", help="Optional CA bundle PEM path for TLSv1.2+ verification")
    parser.add_argument("--api-key-file", help="Path to 0600 file containing API key (never on argv)")
    parser.add_argument("--samples", type=int, default=100, help="Measured sample count")
    parser.add_argument("--warmup", type=int, default=5, help="Warmup sample count")
    parser.add_argument("--grpc-test", action="store_true", help="Run Tier 2 Rust gRPC loopback test")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.tier == "2" or args.grpc_test:
        return run_tier2_grpc_test()
    if args.tier == "1":
        key = _read_key_file(args.api_key_file) if args.api_key_file else os.environ.get("AI_MEMORY_API_KEY", "")
        if not key:
            parser.error("--api-key-file or AI_MEMORY_API_KEY required for tier 1")
        report = bench_tier1_sse(
            args.base_url,
            key,
            samples=args.samples,
            warmup=args.warmup,
            ca_cert=args.ca_cert,
        )
        wa.out(json.dumps(report, indent=2))
        return 0 if report.get("within_budget", True) else 1
    if args.tier == "3":
        if not args.wan_url:
            parser.error("--wan-url required for tier 3")
        report = bench_tier3_wan(args.wan_url, samples=args.samples, ca_cert=args.ca_cert)
        wa.out(json.dumps(report, indent=2))
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
