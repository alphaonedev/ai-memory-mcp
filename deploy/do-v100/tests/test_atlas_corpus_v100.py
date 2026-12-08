#!/usr/bin/env python3
"""
Phase 2 / Atlas Memory Corpus Attested Ingest & Full-Spectrum Recall / AGE / 3-Continent Convergence Test.
Uses the exact pinned copyright-clean Atlas corpus (atlas-clean-memories.jsonl, 7,912 rows, 7,855 distinct,
sha256 b0b61fa5fcda0f4760a13573ebbde350cade2c1ca3ed4670b2cff57b93042143).
Runs the attested bulk poster directly on do-v100-agent-nyc1-01 (intra-region mTLS -> nyc1-01) so
each row is freshly Ed25519-signed (RFC 8949 canonical CBOR) with zero timestamp drift!
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(os.environ.get("DO_V100_WORK_DIR", "./work"))
INV = json.loads((ROOT / "inventory.json").read_text())
CORPUS_PATH = pathlib.Path(os.environ.get("ATLAS_CORPUS_PATH", "./atlas-clean-memories.jsonl"))
MANIFEST_PATH = pathlib.Path("./work/phase1-build-f2/deploy/do-1461/atlas/CORPUS_MANIFEST.json")
SSH_KEY = str(pathlib.Path("~/.ssh/id_ed25519").expanduser())
FED_PORT = 9077

REMOTE_POSTER = r'''#!/usr/bin/env python3
import argparse, base64, concurrent.futures, datetime, hashlib, json, os, pathlib, ssl, struct, time, urllib.error, urllib.parse, urllib.request, uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def cbor_uint(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24: return bytes([m | n])
    if n < 256: return bytes([m | 24, n])
    if n < 65536: return bytes([m | 25]) + n.to_bytes(2, "big")
    if n < 4294967296: return bytes([m | 26]) + n.to_bytes(4, "big")
    return bytes([m | 27]) + n.to_bytes(8, "big")

def cbor_encode(v) -> bytes:
    if v is None: return b"\xf6"
    if isinstance(v, bool): return b"\xf5" if v else b"\xf4"
    if isinstance(v, int): return cbor_uint(0, v) if v >= 0 else cbor_uint(1, -1 - v)
    if isinstance(v, bytes): return cbor_uint(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return cbor_uint(3, len(b)) + b
    if isinstance(v, list): return cbor_uint(4, len(v)) + b"".join(cbor_encode(x) for x in v)
    if isinstance(v, dict):
        items = [(cbor_encode(k), cbor_encode(val)) for k, val in v.items()]
        items.sort(key=lambda kv: (len(kv[0]), kv[0]))
        return cbor_uint(5, len(items)) + b"".join(k + val for k, val in items)
    raise TypeError(type(v))

def sign_row(sk: Ed25519PrivateKey, agent_id: str, row: dict) -> dict:
    meta = dict(row.get("metadata") or {})
    if row.get("source"):
        meta["original_source"] = row["source"]
    src_uri = row.get("source_uri")
    if src_uri and not (src_uri.startswith("uri:") or src_uri.startswith("doc:") or src_uri.startswith("file:")):
        src_uri = "uri:" + src_uri
    created_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    p = {
        "agent_id": agent_id,
        "title": row["title"],
        "content": row["content"],
        "namespace": row.get("namespace", "atlas-corpus"),
        "scope": row.get("scope", "collective"),
        "kind": row.get("kind", "concept"),
        "tier": row.get("tier", "mid"),
        "priority": int(row.get("priority", 5)),
        "tags": list(row.get("tags") or []),
        "source": "import",
        "on_conflict": "merge",
        "metadata": meta,
        "created_at": created_at,
    }
    if src_uri:
        p["source_uri"] = src_uri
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
    p["signature"] = base64.b64encode(sk.sign(cbor)).decode("ascii")
    return p

def http_req(method, url, ctx, hdr, body=None, timeout=25):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            try: return r.status, json.loads(raw)
            except Exception: return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return e.code, raw

def pop_bind(url, ctx, hdr, agent_id, sk):
    pub_b64 = base64.urlsafe_b64encode(sk.public_key().public_bytes_raw()).decode("ascii").rstrip("=")
    http_req("POST", f"{url}/api/v1/agents", ctx, hdr, {"agent_id": agent_id, "agent_type": "ai:atlas-loader", "capabilities": ["read", "write"]})
    enc = urllib.parse.quote(agent_id, safe="")
    st_c, ch = http_req("POST", f"{url}/api/v1/agents/{enc}/pubkey/challenge", ctx, hdr, {"pubkey_b64": pub_b64})
    if st_c not in (200, 201) or not isinstance(ch, dict):
        raise RuntimeError(f"challenge failed {st_c}: {ch}")
    nonce = ch.get("nonce") or ch.get("nonce_b64")
    expires_at = ch.get("expires_at")
    transcript = bytearray(b"ai-memory/bind-pubkey/v1")
    for field in (agent_id, pub_b64, nonce, expires_at):
        fb = field.encode("utf-8")
        transcript.extend(struct.pack(">I", len(fb)))
        transcript.extend(fb)
    proof = base64.urlsafe_b64encode(sk.sign(bytes(transcript))).decode("ascii").rstrip("=")
    st_b, b = http_req("PUT", f"{url}/api/v1/agents/{enc}/pubkey", ctx, hdr,
                       {"pubkey_b64": pub_b64, "nonce": nonce, "proof_b64": proof})
    if st_b not in (200, 201):
        raise RuntimeError(f"bind failed {st_b}: {b}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--anchor-url", required=True)
    ap.add_argument("--ams-url", required=True)
    ap.add_argument("--sgp-url", required=True)
    ap.add_argument("--limit", type=int, default=0, help="0 = full 7,912 rows")
    ap.add_argument("--workers", type=int, default=20)
    args = ap.parse_args()

    agent_id = "ai:agent-nyc1-01"
    ctx = ssl.create_default_context(cafile="/etc/ai-memory/tls/ca.pem")
    ctx.load_cert_chain("/etc/ai-memory/tls/client.pem", "/etc/ai-memory/tls/client.key")
    tok = pathlib.Path("/etc/ai-memory/secrets/agent.token").read_text().strip()
    hdr = {"X-API-Key": tok, "X-Agent-Id": agent_id, "Content-Type": "application/json"}

    kp = pathlib.Path("/etc/ai-memory/secrets/driver-nyc1.ed25519")
    if kp.exists():
        sk = Ed25519PrivateKey.from_private_bytes(kp.read_bytes())
    else:
        sk = Ed25519PrivateKey.generate()
        kp.write_bytes(sk.private_bytes_raw())
        os.chmod(kp, 0o600)
    pop_bind(args.anchor_url, ctx, hdr, agent_id, sk)

    rows = [json.loads(l) for l in pathlib.Path(args.corpus).read_text().splitlines() if l.strip()]
    if args.limit > 0:
        rows = rows[:args.limit]

    c_2xx = 0
    c_503 = 0
    c_hard = 0
    c_trans = 0
    sample_ids = []
    t0 = time.perf_counter()

    def post_one(row):
        body = sign_row(sk, agent_id, row)
        try:
            st, resp = http_req("POST", f"{args.anchor_url}/api/v1/memories", ctx, hdr, body, timeout=25)
            mid = resp.get("id") if isinstance(resp, dict) else None
            return st, mid
        except Exception:
            return 0, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for i, (st, mid) in enumerate(ex.map(post_one, rows), start=1):
            if 200 <= st < 300:
                c_2xx += 1
                if mid and len(sample_ids) < 5:
                    sample_ids.append(mid)
            elif st == 503:
                c_503 += 1
            elif st == 0:
                c_trans += 1
            else:
                c_hard += 1
            if i % 1000 == 0 or i == len(rows):
                dt = round(time.perf_counter() - t0, 1)
                print(f"  [atlas] progress {i}/{len(rows)} ({i/max(dt,0.1):.1f} rec/s) 2xx={c_2xx} 503={c_503} hard={c_hard} trans={c_trans}", flush=True)

    # Seed one AGE related_to link between two atlas memories
    link_ok = False
    if len(sample_ids) >= 2:
        st_l, b_l = http_req("POST", f"{args.anchor_url}/api/v1/links", ctx, hdr,
                             {"source_id": sample_ids[0], "target_id": sample_ids[1], "relation": "related_to"})
        link_ok = st_l in (200, 201)

    # Recall & FTS probes on representative Atlas terms ("stocks", "inflation", "psychology")
    recall_res = {}
    for term in ("stocks", "inflation", "psychology"):
        st_r, b_r = http_req("POST", f"{args.anchor_url}/api/v1/recall", ctx, {**hdr, "Accept-Provenance": "verbose"},
                             {"context": term, "namespace": "atlas-corpus", "k": 5})
        st_s, b_s = http_req("GET", f"{args.anchor_url}/api/v1/search?q={term}&namespace=atlas-corpus&limit=5", ctx, hdr)
        rc = b_r.get("count", 0) if isinstance(b_r, dict) else 0
        sc = b_s.get("count", 0) if isinstance(b_s, dict) else 0
        recall_res[term] = {"recall_st": st_r, "recall_count": rc, "fts_st": st_s, "fts_count": sc}

    # Check 3-continent convergence for sample_ids[0] on ams3 and sgp1!
    conv = {"ams3": False, "sgp1": False}
    if sample_ids:
        sid = sample_ids[0]
        for _ in range(25):
            for reg, u in (("ams3", args.ams_url), ("sgp1", args.sgp_url)):
                if not conv[reg]:
                    st_g, _ = http_req("GET", f"{u}/api/v1/memories/{sid}", ctx, hdr, timeout=8)
                    if st_g == 200:
                        conv[reg] = True
            if all(conv.values()):
                break
            time.sleep(2)

    dur = round(time.perf_counter() - t0, 1)
    summary = {
        "rows_submitted": len(rows), "duration_s": dur, "rate_rec_s": round(len(rows) / max(dur, 0.1), 2),
        "http_2xx": c_2xx, "quorum_soft_503": c_503, "http_hard_err": c_hard, "transport_fail": c_trans,
        "sample_ids": sample_ids, "age_link_ok": link_ok, "recall_probes": recall_res, "convergence_3continent": conv,
    }
    print("ATLAS_SUMMARY_JSON=" + json.dumps(summary), flush=True)

if __name__ == "__main__":
    main()
'''


def ssh_run(ip: str, cmd: str, check=False):
    return subprocess.run(
        ["ssh", "-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", f"root@{ip}", "bash", "-s"],
        input=cmd, text=True, capture_output=True, check=check,
    )


def scp_to(local_path: pathlib.Path, ip: str, remote_path: str):
    subprocess.run(
        ["scp", "-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
         str(local_path), f"root@{ip}:{remote_path}"],
        check=True, capture_output=True,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="0 = full 7,912 Atlas corpus rows")
    ap.add_argument("--workers", type=int, default=20)
    ap.add_argument("--out", default=str(ROOT / "reports" / "atlas_corpus_v100.json"))
    args = ap.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text())
    got_sha = hashlib.sha256(CORPUS_PATH.read_bytes()).hexdigest()
    assert got_sha == manifest["sha256"], f"Atlas SHA mismatch: {got_sha} != {manifest['sha256']}"
    print(f"[atlas] Verified Atlas corpus SHA256={got_sha} (rows={manifest['rows']}, distinct={manifest['distinct_title_namespace']})", flush=True)

    poster_local = ROOT / "atlas_poster_remote.py"
    poster_local.write_text(REMOTE_POSTER)

    ag_nyc = INV["do-v100-agent-nyc1-01"]["public_ip"]
    p_nyc = INV["do-v100-peer-nyc1-01"]["public_ip"]
    p_ams = INV["do-v100-peer-ams3-01"]["public_ip"]
    p_sgp = INV["do-v100-peer-sgp1-01"]["public_ip"]
    pg_nyc = INV["do-v100-pg-nyc1-01"]["public_ip"]

    scp_to(CORPUS_PATH, ag_nyc, "/var/lib/ai-memory/atlas-clean-memories.jsonl")
    scp_to(poster_local, ag_nyc, "/usr/local/bin/atlas_poster_remote.py")
    ssh_run(ag_nyc, "chmod 0755 /usr/local/bin/atlas_poster_remote.py", check=True)
    print(f"[atlas] Staged corpus & poster on do-v100-agent-nyc1-01; launching attested ingest (limit={args.limit or 'ALL 7912'}, workers={args.workers})...", flush=True)

    r = ssh_run(
        ag_nyc,
        f"python3 /usr/local/bin/atlas_poster_remote.py "
        f"--corpus /var/lib/ai-memory/atlas-clean-memories.jsonl "
        f"--anchor-url https://{p_nyc}:{FED_PORT} "
        f"--ams-url https://{p_ams}:{FED_PORT} "
        f"--sgp-url https://{p_sgp}:{FED_PORT} "
        f"--limit {args.limit} --workers {args.workers}",
    )
    print(r.stdout, flush=True)
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr, flush=True)
        return 1

    lines = [l for l in r.stdout.splitlines() if l.startswith("ATLAS_SUMMARY_JSON=")]
    summary = json.loads(lines[-1].split("ATLAS_SUMMARY_JSON=", 1)[1])

    # Authoritative PG 19 verification on do-v100-pg-nyc1-01 (ic_peer_1)
    r_pg = ssh_run(pg_nyc, """sudo -u postgres PGOPTIONS='-c search_path=ic_peer_1,ag_catalog,public' psql -d ai_memory -tAqc "
SELECT count(DISTINCT (title, namespace))
  || '|' || count(*)
  || '|' || count(*) FILTER (WHERE coalesce(metadata->>'attest_level','') <> 'agent_attested')
  || '|' || count(embedding)
FROM ic_peer_1.memories WHERE namespace='atlas-corpus'"
""")
    pg_parts = r_pg.stdout.strip().split("|")
    r_age = ssh_run(pg_nyc, """sudo -u postgres psql -d ai_memory -tAqc "LOAD 'age'; SET search_path = ag_catalog, public; SELECT count(*) FROM cypher('memory_graph', $$ MATCH (n) RETURN n $$) AS (n agtype);" """)
    pg_check = {
        "pg_distinct_title_ns": int(pg_parts[0]) if len(pg_parts) >= 4 else -1,
        "pg_total_rows": int(pg_parts[1]) if len(pg_parts) >= 4 else -1,
        "pg_unattested_rows": int(pg_parts[2]) if len(pg_parts) >= 4 else -1,
        "pg_embedded_rows": int(pg_parts[3]) if len(pg_parts) >= 4 else -1,
        "age_memory_graph_vertices": int(r_age.stdout.strip()) if r_age.stdout.strip().isdigit() else -1,
    }
    expected_distinct = manifest["distinct_title_namespace"] if args.limit == 0 else min(args.limit, manifest["distinct_title_namespace"])
    all_recall_ok = all(v["recall_count"] >= 1 and v["fts_count"] >= 1 for v in summary["recall_probes"].values())
    passed = (
        summary["transport_fail"] == 0
        and summary["http_hard_err"] == 0
        and pg_check["pg_unattested_rows"] == 0
        and pg_check["pg_distinct_title_ns"] >= int(expected_distinct * 0.99)
        and summary["age_link_ok"]
        and pg_check["age_memory_graph_vertices"] >= 1
        and all_recall_ok
        and all(summary["convergence_3continent"].values())
    )
    out = {"manifest": manifest, "summary": summary, "pg_check": pg_check, "pass": passed}
    pathlib.Path(args.out).write_text(json.dumps(out, indent=2))
    print(f"=== ATLAS CORPUS VERDICT: {'PASS' if passed else 'FAIL'} | pg_check={pg_check} ===", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
