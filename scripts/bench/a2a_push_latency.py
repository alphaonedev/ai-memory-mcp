#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Reproducible A2A push-plane millisecond-latency benchmark harness (#10813).

Measures end-to-end wake latency across:
  - Tier 1 (HTTP/SSE): in-process / loopback HTTP `SendMessage` -> SSE wake
  - Tier 2 (gRPC):     optional `a2a-grpc` loopback `SendMessage` -> `SubscribeToTask`
  - Tier 3 (WAN):      optional configured remote `--wan-url` probe

By default `--self-test` executes a reproducible loopback simulation using
Python stdlib HTTP + chunked SSE (`127.0.0.1:0`) to verify percentile math,
framing, and the sub-10ms local push p99 target with zero external dependencies.

Usage:
  python3 -I scripts/bench/a2a_push_latency.py --self-test
  python3 -I scripts/bench/a2a_push_latency.py --tier 1 --base-url http://127.0.0.1:8787 --api-key-file /path/to/key --samples 200
  python3 -I scripts/bench/a2a_push_latency.py --tier 2 --grpc-test
  python3 -I scripts/bench/a2a_push_latency.py --tier 3 --wan-url https://peer.example --api-key-file /path/to/key --samples 50
"""

from __future__ import annotations

import argparse
import http.server
import json
import math
import os
import queue
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Sequence

LOCAL_PUSH_P99_BUDGET_MS = 10.0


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


def _read_key_file(path: str) -> str:
    data = Path(path).read_text(encoding="utf-8").strip()
    if not data:
        raise SystemExit(f"error: api key file is empty: {path}")
    return data


def bench_tier1_sse(base_url: str, api_key: str, samples: int, warmup: int = 5) -> dict:
    """Measure live Tier 1 HTTP POST /api/v1/a2a -> GET /api/v1/a2a/stream wake latency."""
    base = base_url.rstrip("/")
    ready = threading.Event()
    wakes: "queue.Queue[tuple[int, float]]" = queue.Queue()
    stop = threading.Event()

    def sse_reader() -> None:
        req = urllib.request.Request(
            f"{base}/api/v1/a2a/stream",
            headers={"x-api-key": api_key, "Accept": "text/event-stream"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            ready.set()
            cur_id = 0
            while not stop.is_set():
                line = resp.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text.startswith("id:"):
                    try:
                        cur_id = int(text[3:].strip())
                    except ValueError:
                        pass
                elif text.startswith("data:"):
                    wakes.put((cur_id, time.perf_counter()))

    t = threading.Thread(target=sse_reader, daemon=True)
    t.start()
    if not ready.wait(timeout=5.0):
        stop.set()
        raise RuntimeError("SSE stream failed to connect within 5s")

    latencies: list[float] = []
    total = warmup + samples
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
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        _, t1 = wakes.get(timeout=5.0)
        if i >= warmup:
            latencies.append((t1 - t0) * 1000.0)

    stop.set()
    t.join(timeout=1.0)
    return summarize("tier1-http-sse", latencies, budget_ms=LOCAL_PUSH_P99_BUDGET_MS)


def bench_tier3_wan(wan_url: str, api_key: str, samples: int) -> dict:
    """Measure Tier 3 WAN discovery / RPC round-trip latency."""
    base = wan_url.rstrip("/")
    latencies: list[float] = []
    for _ in range(samples):
        req = urllib.request.Request(
            f"{base}/.well-known/agent-card.json",
            headers={"x-api-key": api_key} if api_key else {},
        )
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=15) as resp:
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
    return subprocess.call(cmd, cwd=repo_root)


def run_self_test() -> int:
    """Spin up a minimal loopback HTTP/SSE broker and verify sub-10ms local push p99."""
    bus: "queue.Queue[int]" = queue.Queue()
    seq_box = [0]

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/api/v1/a2a/stream":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            while True:
                try:
                    seq = bus.get(timeout=0.5)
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

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            seq_box[0] += 1
            bus.put(seq_box[0])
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
        report = bench_tier1_sse(f"http://127.0.0.1:{port}", "selftest-key", samples=60, warmup=10)
    finally:
        bus.put(-1)
        server.shutdown()
        server.server_close()

    print(json.dumps(report, indent=2))
    if not report["within_budget"]:
        print(
            f"FAIL: local SSE push p99 {report['p99_ms']}ms >= {LOCAL_PUSH_P99_BUDGET_MS}ms",
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run loopback SSE sub-10ms p99 self-test")
    parser.add_argument("--tier", choices=["1", "2", "3"], help="Benchmark tier")
    parser.add_argument("--base-url", default="http://127.0.0.1:8787", help="Tier 1 base URL")
    parser.add_argument("--wan-url", help="Tier 3 WAN base URL")
    parser.add_argument("--api-key-file", help="Path to file containing API key (never on argv)")
    parser.add_argument("--samples", type=int, default=100, help="Measured sample count")
    parser.add_argument("--warmup", type=int, default=5, help="Warmup sample count")
    parser.add_argument("--grpc-test", action="store_true", help="Run Tier 2 Rust gRPC loopback test")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if args.tier == "2" or args.grpc_test:
        return run_tier2_grpc_test()
    key = _read_key_file(args.api_key_file) if args.api_key_file else os.environ.get("AI_MEMORY_API_KEY", "")
    if args.tier == "1":
        if not key:
            parser.error("--api-key-file or AI_MEMORY_API_KEY required for tier 1")
        report = bench_tier1_sse(args.base_url, key, samples=args.samples, warmup=args.warmup)
        print(json.dumps(report, indent=2))
        return 0 if report.get("within_budget", True) else 1
    if args.tier == "3":
        if not args.wan_url:
            parser.error("--wan-url required for tier 3")
        report = bench_tier3_wan(args.wan_url, key, samples=args.samples)
        print(json.dumps(report, indent=2))
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
