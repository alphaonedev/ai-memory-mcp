#!/usr/bin/env python3
"""
Regional Hive Driver — runs directly on do-v100-agent-{nyc1,ams3,sgp1}-01.
Drives concurrent z-ai/glm-5.3-flash + mTLS + Ed25519-signed AI NHIs against its regional peers
so Phase 3 measures true intra-region + cross-continent cloud throughput with zero home-uplink bottleneck!
"""
import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

INV = json.loads(pathlib.Path("/etc/ai-memory/inventory.json").read_text())
OR_KEY = pathlib.Path("/etc/ai-memory/secrets/openrouter-api.key").read_text().strip()
FED_PORT = 9077
LLM_MODEL = "z-ai/glm-5.3-flash"


def cbor_uint(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 256:
        return bytes([m | 24, n])
    if n < 65536:
        return bytes([m | 25]) + n.to_bytes(2, "big")
    if n < 4294967296:
        return bytes([m | 26]) + n.to_bytes(4, "big")
    return bytes([m | 27]) + n.to_bytes(8, "big")


def cbor_encode(v) -> bytes:
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return cbor_uint(0, v) if v >= 0 else cbor_uint(1, -1 - v)
    if isinstance(v, bytes):
        return cbor_uint(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return cbor_uint(3, len(b)) + b
    if isinstance(v, list):
        return cbor_uint(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        items = [(cbor_encode(k), cbor_encode(val)) for k, val in v.items()]
        items.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return cbor_uint(5, len(items)) + b"".join(k + val for k, val in items)
    raise TypeError(type(v))


def sign_memory(sk: Ed25519PrivateKey, agent_id: str, payload: dict) -> dict:
    p = dict(payload)
    p.setdefault("agent_id", agent_id)
    p.setdefault("tier", "mid")
    p.setdefault("priority", 5)
    p.setdefault("tags", [])
    p.setdefault("scope", "collective")
    p.setdefault("kind", "observation")
    created_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    content_sha = hashlib.sha256(p["content"].encode("utf-8")).digest()
    cbor = cbor_encode({
        "_dst": "ai-memory/write/v1",
        "agent_id": p["agent_id"],
        "namespace": p["namespace"],
        "title": p["title"],
        "kind": p["kind"],
        "created_at": created_at,
        "content_sha256": content_sha,
    })
    p["created_at"] = created_at
    p["signature"] = base64.b64encode(sk.sign(cbor)).decode("ascii")
    return p


def http_req(method: str, url: str, ctx: ssl.SSLContext, headers: dict, body=None, timeout=20):
    t0 = time.perf_counter()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            ms = (time.perf_counter() - t0) * 1000.0
            raw = r.read().decode("utf-8", errors="replace")
            try:
                return r.status, json.loads(raw), ms
            except Exception:
                return r.status, raw, ms
    except urllib.error.HTTPError as e:
        ms = (time.perf_counter() - t0) * 1000.0
        raw = e.read().decode("utf-8", errors="replace")
        return e.code, raw, ms


def pop_bind(peer_url: str, ctx: ssl.SSLContext, headers: dict, agent_id: str, sk: Ed25519PrivateKey):
    pub_b64 = base64.urlsafe_b64encode(sk.public_key().public_bytes_raw()).decode("ascii").rstrip("=")
    http_req("POST", f"{peer_url}/api/v1/agents", ctx, headers,
             {"agent_id": agent_id, "agent_type": "ai:glm-5.3-flash", "capabilities": ["read", "write"]})
    enc = urllib.parse.quote(agent_id, safe="")
    st_c, ch, _ = http_req("POST", f"{peer_url}/api/v1/agents/{enc}/pubkey/challenge", ctx, headers, {"pubkey_b64": pub_b64})
    if st_c not in (200, 201) or not isinstance(ch, dict):
        return False
    nonce = ch.get("nonce") or ch.get("nonce_b64")
    expires_at = ch.get("expires_at")
    transcript = bytearray(b"ai-memory/bind-pubkey/v1")
    for field in (agent_id, pub_b64, nonce, expires_at):
        fb = field.encode("utf-8")
        transcript.extend(struct.pack(">I", len(fb)))
        transcript.extend(fb)
    proof = base64.urlsafe_b64encode(sk.sign(bytes(transcript))).decode("ascii").rstrip("=")
    st_b, _, _ = http_req("PUT", f"{peer_url}/api/v1/agents/{enc}/pubkey", ctx, headers,
                          {"pubkey_b64": pub_b64, "nonce": nonce, "proof_b64": proof})
    return st_b in (200, 201)


def flash_llm_call(region: str, idx: int, run_id: str):
    t0 = time.perf_counter()
    payload = {
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": "Reply with one concise JSON object {\"title\":\"...\",\"content\":\"...\"} summarizing a verified enterprise hive state check."},
            {"role": "user", "content": f"Hive NHI #{idx} in region {region} for Phase 3 run {run_id}: emit a 1-sentence telemetry finding."},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 120,
    }
    req = urllib.request.Request(
        "https://openrouter.ai/api/v1/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {OR_KEY}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=25) as r:
        ms = (time.perf_counter() - t0) * 1000.0
        res = json.loads(r.read().decode())
    msg = res["choices"][0]["message"]
    txt = msg.get("content") or msg.get("reasoning") or ""
    try:
        parsed = json.loads(txt)
        if not isinstance(parsed, dict):
            parsed = {"title": f"Hive-{region}-{idx}", "content": str(txt)[:200]}
    except Exception:
        parsed = {"title": f"Hive-{region}-{idx}", "content": str(txt)[:200]}
    return parsed, res.get("usage", {}), ms


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", required=True)
    ap.add_argument("--nhis", type=int, required=True)
    ap.add_argument("--llm-nhis", type=int, default=10)
    ap.add_argument("--write-every", type=int, default=10)
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--namespace", required=True)
    ap.add_argument("--max-workers", type=int, default=64)
    args = ap.parse_args()

    reg_peers = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "peer" and i["region"] == args.region]
    agent_id = f"ai:agent-{args.region}-01"
    ctx = ssl.create_default_context(cafile="/etc/ai-memory/tls/ca.pem")
    ctx.load_cert_chain("/etc/ai-memory/tls/client.pem", "/etc/ai-memory/tls/client.key")
    tok = pathlib.Path("/etc/ai-memory/secrets/agent.token").read_text().strip()
    hdr = {"X-API-Key": tok, "X-Agent-Id": agent_id, "Content-Type": "application/json"}

    # Stable per-region keypair persisted on disk so PoP binding is reused cleanly across waves!
    kp = pathlib.Path(f"/etc/ai-memory/secrets/driver-{args.region}.ed25519")
    if kp.exists():
        sk = Ed25519PrivateKey.from_private_bytes(kp.read_bytes())
    else:
        sk = Ed25519PrivateKey.generate()
        kp.write_bytes(sk.private_bytes_raw())
        os.chmod(kp, 0o600)

    for _, pi in reg_peers:
        pop_bind(f"https://{pi['public_ip']}:{FED_PORT}", ctx, hdr, agent_id, sk)

    read_ms, recall_ms, write_ms, llm_ms = [], [], [], []
    ok_ops, err_ops = 0, 0
    or_usage = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cost_usd": 0.0}
    sample_write_id = None

    t0 = time.perf_counter()

    def worker(task_idx: int):
        ph, pi = reg_peers[task_idx % len(reg_peers)]
        u = f"https://{pi['public_ip']}:{FED_PORT}"
        l_ok, l_err = 0, 0
        lr, lrec, lw, ll = [], [], [], []
        lu = {"calls": 0, "p": 0, "c": 0, "cost": 0.0}
        wid = None
        try:
            # Optional live GLM-5.3-Flash decision
            title = f"Hive-{args.region}-{task_idx}-{args.run_id}"
            content = f"Enterprise Hive probe #{task_idx} in {args.region} on {ph} run={args.run_id}"
            if task_idx < args.llm_nhis:
                parsed, usage, msl = flash_llm_call(args.region, task_idx, args.run_id)
                ll.append(msl)
                lu["calls"] += 1
                lu["p"] += int(usage.get("prompt_tokens", 0))
                lu["c"] += int(usage.get("completion_tokens", 0))
                lu["cost"] += float(usage.get("cost", 0.0) or 0.0)
                title = str(parsed.get("title") or title)[:120]
                content = str(parsed.get("content") or content)[:500]

            # Signed write (for LLM NHIs and every write_every-th NHI)
            if task_idx < args.llm_nhis or (task_idx % max(1, args.write_every) == 0):
                body = sign_memory(sk, agent_id, {
                    "title": title, "content": content, "namespace": args.namespace,
                    "scope": "collective", "tags": [args.region, "phase3-hive"], "priority": 5,
                })
                st, b, msw = http_req("POST", f"{u}/api/v1/memories", ctx, hdr, body, timeout=25)
                if st == 201 and isinstance(b, dict) and b.get("id"):
                    wid = b["id"]
                    lw.append(msw)
                    l_ok += 1
                else:
                    l_err += 1

            # Fast read path: list + search
            st_l, _, msl1 = http_req("GET", f"{u}/api/v1/memories?namespace={urllib.parse.quote(args.namespace)}&limit=10", ctx, hdr, timeout=15)
            if st_l == 200:
                lr.append(msl1)
                l_ok += 1
            else:
                l_err += 1

            st_s, _, msl2 = http_req("GET", f"{u}/api/v1/search?q={urllib.parse.quote(args.run_id)}&namespace={urllib.parse.quote(args.namespace)}&limit=5", ctx, hdr, timeout=15)
            if st_s == 200:
                lr.append(msl2)
                l_ok += 1
            else:
                l_err += 1

            # Semantic pgvector recall on 1/5th of NHIs (keeps OpenRouter embed QPS smooth while proving real vector load!)
            if task_idx % 5 == 0:
                st_rc, _, msrc = http_req("POST", f"{u}/api/v1/recall", ctx, hdr,
                                          {"context": f"Enterprise Hive probe {args.region} {args.run_id}", "namespace": args.namespace, "k": 5}, timeout=20)
                if st_rc == 200:
                    lrec.append(msrc)
                    l_ok += 1
                else:
                    l_err += 1
        except Exception:
            l_err += 1
        return l_ok, l_err, lr, lrec, lw, ll, lu, wid

    total_tasks = args.nhis * args.rounds
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(args.max_workers, max(1, args.nhis))) as ex:
        for lok, lerr, lr, lrec, lw, ll, lu, wid in ex.map(worker, range(total_tasks)):
            ok_ops += lok
            err_ops += lerr
            read_ms.extend(lr)
            recall_ms.extend(lrec)
            write_ms.extend(lw)
            llm_ms.extend(ll)
            or_usage["calls"] += lu["calls"]
            or_usage["prompt_tokens"] += lu["p"]
            or_usage["completion_tokens"] += lu["c"]
            or_usage["cost_usd"] += lu["cost"]
            if wid and not sample_write_id:
                sample_write_id = wid

    dur = round(time.perf_counter() - t0, 2)
    out = {
        "region": args.region, "nhis": args.nhis, "rounds": args.rounds, "duration_s": dur,
        "ok_ops": ok_ops, "err_ops": err_ops, "ops_per_sec": round(ok_ops / max(dur, 0.1), 2),
        "read_p50_ms": pct(read_ms, 50), "read_p95_ms": pct(read_ms, 95), "read_p99_ms": pct(read_ms, 99),
        "recall_p50_ms": pct(recall_ms, 50), "recall_p95_ms": pct(recall_ms, 95),
        "write_p50_ms": pct(write_ms, 50), "write_p95_ms": pct(write_ms, 95),
        "llm_p50_ms": pct(llm_ms, 50), "llm_p95_ms": pct(llm_ms, 95),
        "or_usage": {**or_usage, "cost_usd": round(or_usage["cost_usd"], 5)},
        "sample_write_id": sample_write_id,
    }
    print("HIVE_DRIVER_JSON=" + json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
