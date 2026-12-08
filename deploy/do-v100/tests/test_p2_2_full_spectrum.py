#!/usr/bin/env python3
"""
Phase 2 / P2.2 — Deterministic Full-Spectrum V&V across all 15 DO Cloud Nodes (3 Continents).
Covers all 6 test.agenticmem.co pillars + all legacy federation edge cases + Batman Forms 1-7 + #9926 sync-daemon.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = pathlib.Path(os.environ.get("DO_V100_WORK_DIR", "./work"))
INV = json.loads((ROOT / "inventory.json").read_text())
PKI = ROOT / "pki"
SEC = ROOT / "secrets"
SSH_KEY = str(pathlib.Path("~/.ssh/id_ed25519").expanduser())
FED_PORT = 9077

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sys.path.insert(0, str(ROOT))
from v100_sign import load_or_gen_agent_key, pop_bind_agent as pop_bind, sign_memory_payload


def ssl_ctx_for(agent_id: str, ca_override: pathlib.Path | None = None) -> ssl.SSLContext:
    safe = agent_id.replace(":", "_").replace("/", "_")
    ctx = ssl.create_default_context(cafile=str(ca_override or (PKI / "ca" / "ca.pem")))
    ctx.load_cert_chain(str(PKI / "clients" / safe / "leaf.pem"), str(PKI / "clients" / safe / "leaf.key"))
    return ctx


def hdr_for(agent_id: str) -> dict:
    safe = agent_id.replace(":", "_").replace("/", "_")
    tok = (SEC / "tokens" / f"{safe}.token").read_text().strip()
    return {"X-API-Key": tok, "X-Agent-Id": agent_id, "Content-Type": "application/json"}


def http_req(method: str, url: str, ctx: ssl.SSLContext, headers: dict, body=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def ssh_run(ip: str, cmd: str, check=False):
    return subprocess.run(
        ["ssh", "-i", SSH_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", f"root@{ip}", "bash", "-s"],
        input=cmd, text=True, capture_output=True, check=check,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "reports" / "p2_2_full_spectrum.json"))
    args = ap.parse_args()

    results = []
    def rec(group: str, name: str, ok: bool, detail: str):
        results.append({"group": group, "name": name, "pass": bool(ok), "detail": str(detail)[:400]})
        print(f"[{'PASS' if ok else 'FAIL'}] {group}::{name}: {str(detail)[:180]}", flush=True)

    peers = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "peer"]
    pgs = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "pg"]
    agents = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "agent"]

    peers_by_reg = {}
    for h, i in peers:
        peers_by_reg.setdefault(i["region"], []).append((h, i))
    p_nyc = peers_by_reg["nyc1"][0]
    p_ams = peers_by_reg["ams3"][0]
    p_sgp = peers_by_reg["sgp1"][0]

    url_of = lambda info: f"https://{info['public_ip']}:{FED_PORT}"

    ctx_god = ssl_ctx_for("ai:fed-admin")
    hdr_god = hdr_for("ai:fed-admin")
    ctx_wrk = ssl_ctx_for("ai:agent-ams3-01")
    hdr_wrk = hdr_for("ai:agent-ams3-01")
    ctx_nonadm = ssl_ctx_for("ai:non-admin-probe")
    hdr_nonadm = hdr_for("ai:non-admin-probe")

    # =========================================================================
    # GROUP 1: POSTURE & 3 ENCRYPTED LEGS (POSITIVE + NEGATIVE)
    # =========================================================================
    def check_peer_posture(h, i):
        r = ssh_run(i["public_ip"], "set -a; while IFS= read -r l; do [ -n \"$l\" ] && export \"$l\"; done < /etc/ai-memory/secrets/daemon.env; set +a; /usr/local/bin/ai-memory doctor --posture enterprise-federation 2>&1")
        ok = (r.returncode == 0 and "overall: PASS" in r.stdout)
        return h, ok, f"rc={r.returncode} tail={(r.stdout.strip().splitlines() or [''])[-1]}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
        for h, ok, det in ex.map(lambda x: check_peer_posture(*x), peers):
            rec("posture_25_25", f"doctor_enterprise_federation_{h}", ok, det)

    # Health check on all 9 peers
    for h, i in peers:
        st, b = http_req("GET", f"{url_of(i)}/api/v1/health", ctx_god, hdr_god)
        rec("leg1_mtls_health", f"health_{h}", st == 200 and isinstance(b, dict) and b.get("federation_enabled") and b.get("embedder_ready"),
            f"st={st} ver={b.get('version') if isinstance(b,dict) else b} embed={b.get('embedder_ready') if isinstance(b,dict) else ''}")

    # Leg 1 negative: no client cert -> TLS handshake refused
    p1_url = url_of(p_nyc[1])
    ctx_no_client = ssl.create_default_context(cafile=str(PKI / "ca" / "ca.pem"))
    try:
        urllib.request.urlopen(urllib.request.Request(f"{p1_url}/api/v1/health"), context=ctx_no_client, timeout=6)
        rec("leg1_crypto_neg", "no_client_cert_refused", False, "unexpectedly succeeded")
    except Exception as e:
        rec("leg1_crypto_neg", "no_client_cert_refused", True, f"tls_refused={type(e).__name__}: {str(e)[:100]}")

    # Leg 1 negative: rogue unallowlisted self-signed client cert -> TLS handshake refused
    rogue_dir = ROOT / "pki" / "rogue-test"
    rogue_dir.mkdir(parents=True, exist_ok=True)
    if not (rogue_dir / "rogue.pem").exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", str(rogue_dir / "rogue.key"), "-out", str(rogue_dir / "rogue.pem"),
                        "-days", "1", "-subj", "/CN=rogue-attacker"], check=True, capture_output=True)
    ctx_rogue = ssl.create_default_context(cafile=str(PKI / "ca" / "ca.pem"))
    ctx_rogue.load_cert_chain(str(rogue_dir / "rogue.pem"), str(rogue_dir / "rogue.key"))
    try:
        urllib.request.urlopen(urllib.request.Request(f"{p1_url}/api/v1/health"), context=ctx_rogue, timeout=6)
        rec("leg1_crypto_neg", "rogue_unallowlisted_cert_refused", False, "unexpectedly succeeded")
    except Exception as e:
        rec("leg1_crypto_neg", "rogue_unallowlisted_cert_refused", True, f"tls_refused={type(e).__name__}: {str(e)[:100]}")

    # Leg 1 negative: wrong server CA -> client rejects server cert
    ctx_wrong_ca = ssl.create_default_context(cafile=str(rogue_dir / "rogue.pem"))
    ctx_wrong_ca.load_cert_chain(str(PKI / "clients" / "ai_god-f2" / "leaf.pem"), str(PKI / "clients" / "ai_god-f2" / "leaf.key"))
    try:
        urllib.request.urlopen(urllib.request.Request(f"{p1_url}/api/v1/health"), context=ctx_wrong_ca, timeout=6)
        rec("leg1_crypto_neg", "wrong_server_ca_refused", False, "unexpectedly succeeded")
    except Exception as e:
        rec("leg1_crypto_neg", "wrong_server_ca_refused", True, f"tls_refused={type(e).__name__}: {str(e)[:100]}")

    # Leg 1 authz negatives: missing API key -> 401; non-admin on /stats -> 403; #8357 mTLS cert-to-agent mismatch -> 403
    st_401, _ = http_req("GET", f"{p1_url}/api/v1/capabilities", ctx_god, {"X-Agent-Id": "ai:fed-admin"})
    rec("leg1_crypto_neg", "missing_api_key_401", st_401 == 401, f"st={st_401}")

    st_403, b_403 = http_req("GET", f"{p1_url}/api/v1/stats", ctx_nonadm, hdr_nonadm)
    rec("leg1_crypto_neg", "non_admin_stats_403", st_403 == 403, f"st={st_403} body={str(b_403)[:100]}")

    st_spoof, b_spoof = http_req("GET", f"{p1_url}/api/v1/capabilities", ctx_god,
                                 {"X-API-Key": hdr_god["X-API-Key"], "X-Agent-Id": "ai:swarm-worker"})
    rec("leg1_crypto_neg", "mtls_agent_binding_8357_spoof_refused", st_spoof in (401, 403), f"st={st_spoof} body={str(b_spoof)[:120]}")

    # Leg 3: Verify ALL 3 regional PG 19 nodes have SSL active, 0 plaintext conns, PG 19.0 + AGE 1.7.0 + pgvector 0.8.7 + memory_graph
    for pg_h, pg_i in pgs:
        r = ssh_run(pg_i["public_ip"], """sudo -u postgres psql -tAqc "
SELECT current_setting('server_version')
  || '|' || (SELECT extversion FROM pg_extension WHERE extname='age')
  || '|' || (SELECT extversion FROM pg_extension WHERE extname='vector')
  || '|' || (SELECT count(*) FROM ag_catalog.ag_graph WHERE name='memory_graph')
  || '|' || (SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.client_addr IS NOT NULL AND s.ssl)
  || '|' || (SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.client_addr IS NOT NULL AND NOT s.ssl)
" -d ai_memory""")
        out = r.stdout.strip()
        parts = out.split("|")
        ok = (len(parts) == 6 and parts[0].startswith("19.0") and parts[1] == "1.7.0" and parts[2] == "0.8.7"
              and int(parts[3]) >= 1 and int(parts[4]) >= 3 and int(parts[5]) == 0)
        rec("leg3_pg19_tier", f"pg19_age_pgvector_ssl_only_{pg_h}", ok, f"got={out}")

    # =========================================================================
    # GROUP 2: PoP BINDING, SIGNED WRITES, PG19+AGE+PGVECTOR & BATMAN FORMS 1-7
    # =========================================================================
    sk_god = load_or_gen_agent_key("ai:fed-admin")
    sk_wrk = load_or_gen_agent_key("ai:agent-ams3-01")
    sk_bad = Ed25519PrivateKey.generate()

    # Bind sk_god & sk_wrk across ALL 9 peers (using admin caller ctx_god/hdr_god for enrollment!)
    def bind_peer_pair(h, i):
        u = url_of(i)
        ok_g, dg = pop_bind(u, ctx_god, hdr_god, "ai:fed-admin", sk_god)
        ok_w, dw = pop_bind(u, ctx_god, hdr_god, "ai:agent-ams3-01", sk_wrk)
        return h, ok_g and ok_w, f"adm=({dg}) wrk=({dw})"

    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
        for h, ok, det in ex.map(lambda x: bind_peer_pair(*x), peers):
            rec("pop_binding", f"bind_agents_{h}", ok, det)

    # Unsigned & forged writes refused 403 ATTESTATION_FAILED
    st_u, bu = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god,
                        {"title": "unsigned", "content": "must fail", "namespace": "phase2/test", "scope": "collective"})
    rec("std3_attestation", "unsigned_write_refused_403", st_u == 403 and "ATTESTATION_FAILED" in str(bu), f"st={st_u} {bu}")

    forged = sign_memory_payload(sk_bad, "ai:fed-admin", {"title": "forged", "content": "wrong key", "namespace": "phase2/test", "scope": "collective"})
    st_f, bf = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, forged)
    rec("std3_attestation", "forged_signature_refused_403", st_f == 403 and "ATTESTATION_FAILED" in str(bf), f"st={st_f} {bf}")

    # asi-hard secret screen refusal
    sec_payload = sign_memory_payload(sk_god, "ai:fed-admin", {
        "title": "secret test", "content": "leaked token sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
        "namespace": "phase2/test", "scope": "private",
    })
    st_sec, b_sec = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, sec_payload)
    rec("std2_self_protection", "asi_hard_secret_screen_refused", st_sec == 400 and "credential" in str(b_sec).lower(), f"st={st_sec} {str(b_sec)[:120]}")

    # CRUD + 768-dim OpenRouter pgvector recall + private isolation + namespace isolation + AGE KG
    nonce = f"p22-{int(time.time())}-{uuid.uuid4().hex[:8]}"
    m1_body = sign_memory_payload(sk_god, "ai:fed-admin", {
        "title": f"Phase2 Cloud Anchor {nonce}",
        "content": f"Three-continent encrypted Enterprise Federation quaternion proof {nonce} across nyc1, ams3, and sgp1.",
        "namespace": "phase2/core", "scope": "collective", "tags": ["phase2", "cloud"], "priority": 8,
    })
    st_m1, b_m1 = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, m1_body)
    m1_id = b_m1.get("id") if isinstance(b_m1, dict) else None
    rec("datatier_pg19", "signed_quorum_create_m1", st_m1 == 201 and bool(m1_id),
        f"st={st_m1} id={m1_id} qacks={b_m1.get('quorum_acks') if isinstance(b_m1,dict) else ''}")

    m2_body = sign_memory_payload(sk_god, "ai:fed-admin", {
        "title": f"Phase2 Linked Node {nonce}",
        "content": f"Apache AGE graph neighbor for {nonce} verified on native PostgreSQL 19.",
        "namespace": "phase2/core", "scope": "collective", "tags": ["phase2", "age"],
    })
    st_m2, b_m2 = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, m2_body)
    m2_id = b_m2.get("id") if isinstance(b_m2, dict) else None
    rec("datatier_pg19", "signed_quorum_create_m2", st_m2 == 201 and bool(m2_id), f"st={st_m2} id={m2_id}")

    # Recall with OpenRouter 768-dim pgvector + verbose provenance header (Batman Form 4)
    st_rec, b_rec = http_req("POST", f"{p1_url}/api/v1/recall", ctx_god,
                             {**hdr_god, "Accept-Provenance": "verbose"},
                             {"context": f"Three-continent Enterprise Federation quaternion proof {nonce}", "namespace": "phase2/core", "k": 5})
    rec("datatier_pg19", "openrouter_768d_pgvector_recall_and_provenance",
        st_rec == 200 and isinstance(b_rec, dict) and m1_id in json.dumps(b_rec),
        f"st={st_rec} count={b_rec.get('count') if isinstance(b_rec,dict) else ''}")

    # Link + AGE kg/query + find_paths
    st_lk, b_lk = http_req("POST", f"{p1_url}/api/v1/links", ctx_god, hdr_god,
                           {"source_id": m1_id, "target_id": m2_id, "relation": "related_to"})
    rec("datatier_pg19", "age_quorum_link_create", st_lk in (200, 201) and isinstance(b_lk, dict) and b_lk.get("linked"),
        f"st={st_lk} {str(b_lk)[:140]}")

    st_kg, b_kg = http_req("POST", f"{p1_url}/api/v1/kg/query", ctx_god, hdr_god,
                           {"source_id": m1_id, "max_depth": 2})
    rec("datatier_pg19", "age_kg_query", st_kg == 200 and m2_id in json.dumps(b_kg), f"st={st_kg} {str(b_kg)[:140]}")

    st_fp, b_fp = http_req("POST", f"{p1_url}/api/v1/find_paths", ctx_god, hdr_god,
                           {"source_id": m1_id, "target_id": m2_id, "max_depth": 3})
    rec("datatier_pg19", "age_find_paths", st_fp == 200 and m2_id in json.dumps(b_fp), f"st={st_fp} {str(b_fp)[:140]}")

    # Private isolation + namespace isolation
    priv_body = sign_memory_payload(sk_god, "ai:fed-admin", {
        "title": f"Private Secret {nonce}", "content": f"Only ai:fed-admin may read {nonce}",
        "namespace": "phase2/iso-a", "scope": "private",
    })
    st_pr, b_pr = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, priv_body)
    pr_id = b_pr.get("id") if isinstance(b_pr, dict) else None
    st_iso, b_iso = http_req("GET", f"{p1_url}/api/v1/memories/{pr_id}", ctx_wrk, hdr_wrk)
    rec("std2_self_protection", "private_scope_non_owner_isolated", st_iso in (403, 404) and nonce not in str(b_iso),
        f"st={st_iso}")
    st_nsb, b_nsb = http_req("GET", f"{p1_url}/api/v1/memories?namespace=phase2/iso-b&limit=50", ctx_god, hdr_god)
    rec("std2_self_protection", "namespace_cross_isolation", st_nsb == 200 and pr_id not in json.dumps(b_nsb),
        f"st={st_nsb}")

    # Live A2A agent card check through peer
    st_eq, b_eq = http_req("GET", f"{p1_url}/.well-known/agent-card.json", ctx_god, hdr_god)
    rec("batman_llm", "a2a_agent_card_live", st_eq == 200 and isinstance(b_eq, dict),
        f"st={st_eq} {str(b_eq)[:150]}")

    # Batman Form 7 R001 check + verify-signed-events-chain (Bug #4 proof!) across ALL 9 peers
    def check_batman_peer(h, i):
        r = ssh_run(i["public_ip"], """set -euo pipefail
while IFS= read -r l; do [ -n "$l" ] && export "$l"; done < /etc/ai-memory/secrets/daemon.env
unset AI_MEMORY_STORE_URL_FILE AI_MEMORY_SECURITY_PROFILE AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
REF=$(/usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db governance check-action --kind filesystem_write --path /tmp/probe-v100 --json 2>/dev/null || true)
OK=$(/usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db governance check-action --kind filesystem_write --path /var/lib/ai-memory/safe.txt --json 2>/dev/null)
VSE=$(/usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db verify-signed-events-chain 2>&1)
echo "REF=$REF|OK=$OK|VSE=$VSE"
""")
        ok = (r.returncode == 0 and ('"deny"' in r.stdout or '"refuse"' in r.stdout) and '"allow"' in r.stdout and "verify-signed-events-chain OK" in r.stdout)
        return h, ok, r.stdout.strip().replace("\n", " ")[:180]

    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
        for h, ok, det in ex.map(lambda x: check_batman_peer(*x), peers):
            rec("batman_form7_and_bug4", f"r001_and_verify_chain_{h}", ok, det)

    # =========================================================================
    # GROUP 3: 3-CONTINENT 9-PEER FEDERATION & ALL LEGACY EDGE CASES
    # =========================================================================
    # Wait for m1_id (written on nyc1-01) to converge across ALL 8 other peers (nyc1, ams3, sgp1)!
    def wait_converge(target_id: str, expected_peers: list, timeout_s=35):
        seen = {}
        t0 = time.time()
        while time.time() - t0 < timeout_s:
            for h, i in expected_peers:
                if h in seen:
                    continue
                st, b = http_req("GET", f"{url_of(i)}/api/v1/memories/{target_id}", ctx_god, hdr_god, timeout=6)
                if st == 200 and target_id in json.dumps(b):
                    seen[h] = round(time.time() - t0, 2)
            if len(seen) == len(expected_peers):
                break
            time.sleep(1.5)
        return seen

    seen_nyc = wait_converge(m1_id, peers)
    rec("federation_3continent", "nyc1_write_converged_all_9_peers", len(seen_nyc) == 9,
        f"converged={len(seen_nyc)}/9 times={seen_nyc}")

    # Reverse writes from ams3-01 and sgp1-01 -> all 9 peers!
    for reg_lbl, (ph, pi) in [("ams3", p_ams), ("sgp1", p_sgp)]:
        mb = sign_memory_payload(sk_god, "ai:fed-admin", {
            "title": f"Origin {reg_lbl} {nonce}",
            "content": f"Cross-continent mesh write originating from {reg_lbl} ({ph}) nonce={nonce}",
            "namespace": "phase2/core", "scope": "collective",
        })
        st_o, b_o = http_req("POST", f"{url_of(pi)}/api/v1/memories", ctx_god, hdr_god, mb)
        oid = b_o.get("id") if isinstance(b_o, dict) else None
        seen_o = wait_converge(oid, peers) if oid else {}
        rec("federation_3continent", f"{reg_lbl}_write_converged_all_9_peers", st_o == 201 and len(seen_o) == 9,
            f"st={st_o} id={oid} converged={len(seen_o)}/9 max_s={max(seen_o.values()) if seen_o else -1}")

    # Leg 2 negative: unenrolled peer /sync/push AND /sync/since rejected 401
    st_up, b_up = http_req("POST", f"{url_of(p_ams[1])}/api/v1/sync/push", ctx_god,
                           {"X-Peer-Id": "rogue-unenrolled-peer", "Content-Type": "application/json"},
                           {"events": []})
    rec("federation_crypto_neg", "unenrolled_sync_push_401",
        st_up == 401 and ("peer_not_enrolled" in str(b_up) or "x_peer_id_not_in_allowlist" in str(b_up)),
        f"st={st_up} {str(b_up)[:120]}")

    st_us, b_us = http_req("GET", f"{url_of(p_sgp[1])}/api/v1/sync/since?since=0", ctx_god,
                           {"X-Peer-Id": "rogue-unenrolled-peer"})
    rec("federation_crypto_neg", "unenrolled_sync_since_401", st_us == 401 and "peer_not_enrolled" in str(b_us), f"st={st_us} {str(b_us)[:120]}")

    # Legacy edge case: Delete / Forget propagation + DLQ non-resurrection across all 3 continents!
    del_nonce = f"del-{uuid.uuid4().hex[:8]}"
    dm = sign_memory_payload(sk_god, "ai:fed-admin", {
        "title": f"Erasure Target {del_nonce}", "content": f"Will be forgotten across 3 continents {del_nonce}",
        "namespace": "phase2/erasure", "scope": "collective",
    })
    st_d, b_d = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, dm)
    d_id = b_d.get("id") if isinstance(b_d, dict) else None
    seen_d = wait_converge(d_id, [p_nyc, p_ams, p_sgp]) if d_id else {}
    st_fg, b_fg = http_req("POST", f"{p1_url}/api/v1/forget", ctx_god, hdr_god,
                           {"namespace": "phase2/erasure", "pattern": del_nonce})
    # Wait one catchup cycle (7s) and verify NOT resurrected on nyc1/ams3/sgp1!
    time.sleep(8)
    still_alive = []
    for h, i in [p_nyc, p_ams, p_sgp]:
        st_g, _ = http_req("GET", f"{url_of(i)}/api/v1/memories/{d_id}", ctx_god, hdr_god)
        if st_g == 200:
            still_alive.append(h)
    rec("federation_edge_cases", "forget_erasure_and_dlq_non_resurrection_3continents",
        len(seen_d) == 3 and st_fg == 200 and len(still_alive) == 0,
        f"pre_seen={len(seen_d)}/3 forget={st_fg}:{str(b_fg)[:90]} alive_after={still_alive}")

    # Legacy edge case: Catch-up resilience after malformed/oversized/future-ts push rejection
    st_badp, _ = http_req("POST", f"{url_of(p_ams[1])}/api/v1/sync/push", ctx_god,
                          {"X-Peer-Id": "do-v100/nyc1/do-v100-peer-nyc1-01", "X-Memory-Sig": "invalid-sig", "X-Memory-Nonce": uuid.uuid4().hex, "Content-Type": "application/json"},
                          {"memories": [{"id": str(uuid.uuid4()), "title": "future", "content": "bad", "created_at": "2099-01-01T00:00:00Z"}]})
    post_m = sign_memory_payload(sk_god, "ai:fed-admin", {
        "title": f"Post-BadPush Canary {nonce}", "content": f"Catchup must stay alive after rejected push {nonce}",
        "namespace": "phase2/core", "scope": "collective",
    })
    st_pm, b_pm = http_req("POST", f"{p1_url}/api/v1/memories", ctx_god, hdr_god, post_m)
    pm_id = b_pm.get("id") if isinstance(b_pm, dict) else None
    seen_pm = wait_converge(pm_id, [p_ams, p_sgp]) if pm_id else {}
    rec("federation_edge_cases", "catchup_resilient_after_malformed_push",
        st_badp in (400, 401, 403) and len(seen_pm) == 2,
        f"bad_push_st={st_badp} canary_converged={seen_pm}")

    # Boid defenses: self-corroboration refused (409), distinct-writer corroborate (200), detect-contradiction (200)
    st_sc, b_sc = http_req("POST", f"{p1_url}/api/v1/memories/{m1_id}/corroborate", ctx_god, hdr_god,
                           {"evidence": "self echo attempt"})
    rec("boid_defenses", "self_corroboration_refused_409", st_sc == 409, f"st={st_sc} {str(b_sc)[:100]}")

    st_dc, b_dc = http_req("POST", f"{p1_url}/api/v1/memories/{m1_id}/corroborate", ctx_wrk, hdr_wrk,
                           {"evidence": "independent worker verification"})
    rec("boid_defenses", "distinct_writer_corroborate_200", st_dc == 200, f"st={st_dc} {str(b_dc)[:100]}")

    st_ct, b_ct = http_req("POST", f"{p1_url}/api/v1/memories/detect-contradiction", ctx_god, hdr_god,
                           {"id_a": m1_id, "id_b": m2_id})
    rec("boid_defenses", "detect_contradiction_200", st_ct == 200, f"st={st_ct} {str(b_ct)[:100]}")

    # #9926 MCP Session-Signed Write -> mTLS sync-daemon -> 3-Continent Cloud Mesh Convergence (run from agent-nyc1-01!)
    ag_nyc = [i for h, i in agents if i["region"] == "nyc1"][0]
    mcp_sync_script = f"""set -euo pipefail
DIR=/var/lib/ai-memory/p22-mcp-sync-{int(time.time())}
mkdir -p "$DIR/keys" "$DIR/xdg/ai-memory"
cat > "$DIR/xdg/ai-memory/config.toml" <<'TOML'
schema_version = 2
tier = "autonomous"
[embeddings]
backend = "openrouter"
model = "google/gemini-embedding-2"
dim = 768
base_url = "https://openrouter.ai/api/v1"
api_key_file = "/etc/ai-memory/secrets/openrouter-api.key"
[llm]
backend = "openrouter"
base_url = "https://openrouter.ai/api/v1"
model = "z-ai/glm-5.3-flash"
api_key_file = "/etc/ai-memory/secrets/openrouter-api.key"
[mcp]
profile = "full"
[storage]
default_namespace = "phase2/core"
TOML
export XDG_CONFIG_HOME="$DIR/xdg"
export AI_MEMORY_KEY_DIR="$DIR/keys"
export AI_MEMORY_INFERENCE_EGRESS=allow
DB="$DIR/mcp.db"
# Generate Ed25519 signing key for #9926 session signer
python3 - <<'PY' > "$DIR/mcp_test.out"
import json, os, subprocess, pathlib, base64, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
d = pathlib.Path("{0}")
sk = Ed25519PrivateKey.generate()
kp = d / "keys" / "session.ed25519"
kp.write_bytes(sk.private_bytes_raw())
os.chmod(kp, 0o600)
env = os.environ.copy()
env["AI_MEMORY_MCP_SIGNING_KEY_FILE"] = str(kp)
env["AI_MEMORY_AGENT_ID"] = "ai:agent-nyc1-01"
p = subprocess.Popen(["/usr/local/bin/ai-memory", "mcp", "--db", str(d / "mcp.db"), "--tier", "autonomous", "--profile", "full"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
def rpc(obj):
    p.stdin.write(json.dumps(obj) + "\\n"); p.stdin.flush()
    while True:
        line = p.stdout.readline()
        if not line:
            raise RuntimeError("MCP EOF stderr=" + p.stderr.read()[-300:])
        line = line.strip()
        if line.startswith("{{"):
            return json.loads(line)
init = rpc({{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"do-agent-nyc1","version":"1.0"}}}}}})
p.stdin.write(json.dumps({{"jsonrpc":"2.0","method":"notifications/initialized"}}) + "\\n"); p.stdin.flush()
tools = rpc({{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}})
st = rpc({{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"memory_store","arguments":{{
    "title":"MCP 9926 Cloud Bridge {nonce}",
    "content":"Session-signed MCP write from nyc1 agent bridged via mTLS sync-daemon to 3-continent cloud mesh {nonce}",
    "namespace":"phase2/core","scope":"collective","source_uri":"doc:phase2/mcp/nyc1"
}}}}}})
p.terminate()
txt = st["result"]["content"][0]["text"]
res = json.loads(txt)
print(json.dumps({{"tools": len(tools["result"]["tools"]), "id": res.get("id"), "attest": res.get("attest_level")}}))
PY
cat "$DIR/mcp_test.out"
""".replace("{0}", "$DIR")
    # Note: let's inject DIR via env in python cleanly
    mcp_sync_script = f"""set -euo pipefail
export DIR=/var/lib/ai-memory/p22-mcp-sync-{int(time.time())}
mkdir -p "$DIR/keys" "$DIR/xdg/ai-memory"
cat > "$DIR/xdg/ai-memory/config.toml" <<'TOML'
schema_version = 2
tier = "autonomous"
[embeddings]
backend = "openrouter"
model = "google/gemini-embedding-2"
dim = 768
base_url = "https://openrouter.ai/api/v1"
api_key_file = "/etc/ai-memory/secrets/openrouter-api.key"
[llm]
backend = "openrouter"
base_url = "https://openrouter.ai/api/v1"
model = "z-ai/glm-5.3-flash"
api_key_file = "/etc/ai-memory/secrets/openrouter-api.key"
[mcp]
profile = "full"
[storage]
default_namespace = "phase2/core"
TOML
export XDG_CONFIG_HOME="$DIR/xdg"
export AI_MEMORY_KEY_DIR="$DIR/keys"
export AI_MEMORY_INFERENCE_EGRESS=allow
python3 - <<'PY'
import base64, json, os, subprocess, pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
d = pathlib.Path(os.environ["DIR"])
db = str(d / "mcp.db")
subprocess.run(["/usr/local/bin/ai-memory", "identity", "generate", "--agent-id", "ai:agent-nyc1-01"], check=True, capture_output=True)
pub_b64 = subprocess.check_output(["/usr/local/bin/ai-memory", "identity", "export-pub", "--agent-id", "ai:agent-nyc1-01"], text=True).strip()
kp = d / "keys" / "ai:agent-nyc1-01.priv"
subprocess.run(["/usr/local/bin/ai-memory", "--db", db, "agents", "register", "--agent-id", "ai:agent-nyc1-01", "--agent-type", "ai:glm-5.3-flash"], check=True, capture_output=True)
subprocess.run(["/usr/local/bin/ai-memory", "--db", db, "agents", "bind-key", "--agent-id", "ai:agent-nyc1-01", "--pubkey", pub_b64], check=True, capture_output=True)
env = os.environ.copy()
env["AI_MEMORY_MCP_SIGNING_KEY_FILE"] = str(kp)
env["AI_MEMORY_AGENT_ID"] = "ai:agent-nyc1-01"
p = subprocess.Popen(["/usr/local/bin/ai-memory", "mcp", "--db", db, "--tier", "autonomous", "--profile", "full"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
def rpc(obj):
    p.stdin.write(json.dumps(obj) + "\\n"); p.stdin.flush()
    while True:
        line = p.stdout.readline()
        if not line:
            raise RuntimeError("MCP EOF stderr=" + p.stderr.read()[-300:])
        line = line.strip()
        if line.startswith("{{"):
            return json.loads(line)
rpc({{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"do-agent-nyc1","version":"1.0"}}}}}})
p.stdin.write(json.dumps({{"jsonrpc":"2.0","method":"notifications/initialized"}}) + "\\n"); p.stdin.flush()
tools = rpc({{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}})
st = rpc({{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"memory_store","arguments":{{
    "title":"MCP 9926 Cloud Bridge {nonce}",
    "content":"Session-signed MCP write from nyc1 agent bridged via mTLS sync-daemon {nonce}",
    "namespace":"phase2/core","scope":"collective","source_uri":"doc:phase2/mcp/nyc1"
}}}}}})
p.terminate()
res = json.loads(st["result"]["content"][0]["text"])
import sqlite3
row_meta = json.loads(sqlite3.connect(db).execute("SELECT metadata FROM memories WHERE id=?", (res.get("id"),)).fetchone()[0])
print("MCP_RESULT=" + json.dumps({{"tools": len(tools["result"]["tools"]), "id": res.get("id"), "attest": row_meta.get("attest_level"), "has_sig": bool(row_meta.get("write_signature"))}}))
PY
"""
    r_mcp = ssh_run(ag_nyc["public_ip"], mcp_sync_script)
    mcp_line = [l for l in r_mcp.stdout.splitlines() if "MCP_RESULT=" in l]
    if mcp_line:
        mj = json.loads(mcp_line[-1].split("MCP_RESULT=", 1)[1])
        rec("mcp_9926_cloud", "agent_nyc1_mcp_106_tools_session_signed_store",
            mj.get("tools") == 106 and mj.get("attest") == "agent_attested" and bool(mj.get("id")),
            json.dumps(mj))
    else:
        rec("mcp_9926_cloud", "agent_nyc1_mcp_106_tools_session_signed_store", False,
            f"rc={r_mcp.returncode} err={r_mcp.stderr[-250:]}")

    # Summary
    passed = sum(1 for r in results if r["pass"])
    failed = len(results) - passed
    out_obj = {"passed": passed, "failed": failed, "total": len(results), "results": results}
    pathlib.Path(args.out).write_text(json.dumps(out_obj, indent=2))
    print(f"\n=== P2.2 FULL-SPECTRUM SUMMARY: passed={passed}/{len(results)} failed={failed} ===", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
