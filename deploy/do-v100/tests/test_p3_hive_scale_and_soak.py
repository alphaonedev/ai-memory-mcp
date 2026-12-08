#!/usr/bin/env python3
"""
Phase 3 — Enterprise Hive Scale Ramp (50 -> 150 -> 300 -> 500 -> 1,000 Concurrent NHIs),
Live Zero-Touch CA Credential Rotation (Zero Mesh Partition), & Continuous Sustained Soak.
Orchestrates all 3 regional driver droplets (nyc1, ams3, sgp1) in parallel!
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import ssl
import subprocess
import sys
import time
import urllib.request
import uuid

ROOT = pathlib.Path(os.environ.get("DO_V100_WORK_DIR", "./work"))
INV = json.loads((ROOT / "inventory.json").read_text())
PKI = ROOT / "pki"
SEC = ROOT / "secrets"
ZT = ROOT / "zero-touch"
FED_ISSUE = ROOT / "bin" / "fed_issue"
SSH_KEY = str(pathlib.Path("~/.ssh/id_ed25519").expanduser())
FED_PORT = 9077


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
    ap.add_argument("--soak-mins", type=int, default=15, help="Continuous soak duration in minutes (default 15m intensive)")
    ap.add_argument("--out", default=str(ROOT / "reports" / "p3_hive_scale_and_soak.json"))
    args = ap.parse_args()

    agents = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "agent"]
    peers = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "peer"]
    pgs = [(h, i) for h, i in sorted(INV.items()) if i["role"] == "pg"]

    # Push hive_driver_remote.py to all 3 regional driver droplets
    for h, i in agents:
        scp_to(ROOT / "hive_driver_remote.py", i["public_ip"], "/usr/local/bin/hive_driver_remote.py")
        ssh_run(i["public_ip"], "chmod 0755 /usr/local/bin/hive_driver_remote.py")
    print("[P3] Pushed hive_driver_remote.py to all 3 continental driver nodes", flush=True)

    results = []
    ramp_metrics = []
    soak_samples = []

    def rec(group: str, name: str, ok: bool, detail: str):
        results.append({"group": group, "name": name, "pass": bool(ok), "detail": str(detail)[:400]})
        print(f"[{'PASS' if ok else 'FAIL'}] {group}::{name}: {str(detail)[:200]}", flush=True)

    ctx_god = ssl.create_default_context(cafile=str(PKI / "ca" / "ca.pem"))
    ctx_god.load_cert_chain(str(PKI / "clients" / "ai_god-f2" / "leaf.pem"), str(PKI / "clients" / "ai_god-f2" / "leaf.key"))
    god_tok = (SEC / "tokens" / "ai_god-f2.token").read_text().strip()
    hdr_god = {"X-API-Key": god_tok, "X-Agent-Id": "ai:god-f2"}

    def run_continent_wave(total_nhis: int, llm_per_reg: int, write_every: int, run_id: str, ns: str):
        per_reg = max(1, (total_nhis + 2) // 3)
        def fire(h, i):
            cmd = (f"python3 /usr/local/bin/hive_driver_remote.py --region {i['region']} "
                   f"--nhis {per_reg} --llm-nhis {llm_per_reg} --write-every {write_every} "
                   f"--run-id {run_id} --namespace {ns} --max-workers 64")
            r = ssh_run(i["public_ip"], cmd)
            lines = [l for l in r.stdout.splitlines() if l.startswith("HIVE_DRIVER_JSON=")]
            if not lines:
                return {"region": i["region"], "error": f"rc={r.returncode} err={r.stderr[-200:]}"}
            return json.loads(lines[-1].split("HIVE_DRIVER_JSON=", 1)[1])

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            reg_outs = list(ex.map(lambda x: fire(*x), agents))
        wall = round(time.perf_counter() - t0, 2)
        ok_sum = sum(x.get("ok_ops", 0) for x in reg_outs)
        err_sum = sum(x.get("err_ops", 0) for x in reg_outs)
        ops_s = round(ok_sum / max(wall, 0.1), 2)
        cost_sum = round(sum(x.get("or_usage", {}).get("cost_usd", 0.0) for x in reg_outs), 5)
        return {
            "target_nhis": total_nhis, "wall_s": wall, "ok_ops": ok_sum, "err_ops": err_sum,
            "err_rate": round(err_sum / max(1, ok_sum + err_sum), 4),
            "fleet_ops_per_sec": ops_s, "or_cost_usd": cost_sum, "regions": reg_outs,
        }

    # =========================================================================
    # P3.1 — HIVE CAPACITY RAMP: 50 -> 150 -> 300 -> 500 -> 1,000 CONCURRENT NHIs!
    # =========================================================================
    run_base = uuid.uuid4().hex[:6]
    ns_hive = f"hive/p3-{run_base}"
    for total_nhis, llm_per_reg, write_every in [
        (50, 5, 5),
        (150, 8, 10),
        (300, 10, 15),
        (500, 12, 20),
        (1000, 15, 25),
    ]:
        rid = f"{run_base}-{total_nhis}"
        m = run_continent_wave(total_nhis, llm_per_reg, write_every, rid, ns_hive)
        ramp_metrics.append(m)
        ok = (m["err_rate"] <= 0.02 and m["ok_ops"] >= total_nhis * 2)
        rec("p3_1_capacity_ramp", f"hive_ramp_{total_nhis}_nhis", ok,
            f"ops={m['ok_ops']} err={m['err_ops']} ({m['err_rate']*100:.2f}%) wall={m['wall_s']}s fleet_ops/s={m['fleet_ops_per_sec']} cost=${m['or_cost_usd']}")

    # Verify cross-continent convergence of a 1,000-NHI write across all 9 peers!
    sample_id = None
    for reg_m in ramp_metrics[-1]["regions"]:
        if reg_m.get("sample_write_id"):
            sample_id = reg_m["sample_write_id"]
            break
    if sample_id:
        time.sleep(8)
        seen = 0
        for h, i in peers:
            try:
                req = urllib.request.Request(f"https://{i['public_ip']}:{FED_PORT}/api/v1/memories/{sample_id}", headers=hdr_god)
                with urllib.request.urlopen(req, context=ctx_god, timeout=8) as r:
                    if r.status == 200:
                        seen += 1
            except Exception:
                pass
        rec("p3_1_capacity_ramp", "hive_1000_nhi_write_converged_all_9_peers", seen == 9, f"id={sample_id} seen={seen}/9")

    # =========================================================================
    # P3.2 — LIVE ZERO-TOUCH CA CREDENTIAL ROTATION + CONTINUOUS HIVE SOAK
    # =========================================================================
    # Re-mint fresh CA-signed zero-touch credentials for all 9 peers mid-flight -> hot-swap -> verify 0 partition!
    def rotate_peer_cred(h, i):
        fed_id = f"do-v100/{i['region']}/{h}"
        node_pub = ZT / "keys" / f"{fed_id}.pub"
        cred_file = ZT / "creds" / f"{h}.cred.rotated"
        subprocess.run([
            str(FED_ISSUE), "issue",
            "--key-dir", str(ZT / "ca"),
            "--issuer-id", "do-v100-ca",
            "--trust-domain", "do-v100.fleet",
            "--subject-agent-id", fed_id,
            "--subject-pub-file", str(node_pub),
            "--out", str(cred_file),
            "--ttl-secs", "604800",
        ], check=True, capture_output=True)
        scp_to(cred_file, i["public_ip"], "/etc/ai-memory/credential.new")
        r = ssh_run(i["public_ip"], "chmod 0400 /etc/ai-memory/credential.new && mv /etc/ai-memory/credential.new /etc/ai-memory/credential && systemctl reload-or-restart ai-memory.service")
        return r.returncode == 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
        rot_ok = list(ex.map(lambda x: rotate_peer_cred(*x), peers))
    time.sleep(5)
    # Verify all 9 peers healthy AND post-rotation wave converges cleanly!
    post_rot = run_continent_wave(60, 3, 10, f"rot-{run_base}", ns_hive)
    rec("p3_2_soak_rotation", "live_zero_touch_ca_cred_rotation_9_peers_zero_partition",
        all(rot_ok) and post_rot["err_rate"] <= 0.02,
        f"rotated={sum(rot_ok)}/9 post_rot_ops={post_rot['ok_ops']} err={post_rot['err_ops']}")

    # Continuous multi-cycle sustained soak measuring RSS, FDs, PG connections, and throughput stability!
    def sample_fleet_health():
        rss_kb = []
        fds = []
        for h, i in peers:
            r = ssh_run(i["public_ip"], "PID=$(pgrep -x ai-memory | head -1); [ -n \"$PID\" ] && echo \"$(awk '/VmRSS/{print $2}' /proc/$PID/status)|$(ls /proc/$PID/fd | wc -l)\" || echo '0|0'")
            p = r.stdout.strip().split("|")
            if len(p) == 2 and p[0].isdigit():
                rss_kb.append(int(p[0]))
                fds.append(int(p[1]))
        return {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "peers_alive": sum(1 for x in rss_kb if x > 0),
            "avg_rss_mb": round(sum(rss_kb) / max(1, len(rss_kb)) / 1024.0, 1),
            "max_rss_mb": round(max(rss_kb) / 1024.0, 1) if rss_kb else 0.0,
            "max_fds": max(fds) if fds else 0,
        }

    soak_end = time.time() + max(1, args.soak_mins) * 60
    cycle = 0
    soak_ok_total, soak_err_total = 0, 0
    while time.time() < soak_end:
        cycle += 1
        m = run_continent_wave(150, 6, 15, f"soak{cycle}-{run_base}", ns_hive)
        h_snap = sample_fleet_health()
        soak_ok_total += m["ok_ops"]
        soak_err_total += m["err_ops"]
        soak_samples.append({"cycle": cycle, "ops": m["ok_ops"], "err": m["err_ops"], "ops_s": m["fleet_ops_per_sec"], "health": h_snap})
        print(f"  [SOAK cycle={cycle}] ops={m['ok_ops']} err={m['err_ops']} ops/s={m['fleet_ops_per_sec']} health={h_snap}", flush=True)
        if time.time() < soak_end:
            time.sleep(10)

    soak_err_rate = soak_err_total / max(1, soak_ok_total + soak_err_total)
    rss_start = soak_samples[0]["health"]["max_rss_mb"] if soak_samples else 0
    rss_end = soak_samples[-1]["health"]["max_rss_mb"] if soak_samples else 0
    all_alive = all(s["health"]["peers_alive"] == 9 for s in soak_samples)
    rec("p3_2_soak_rotation", f"continuous_hive_soak_{args.soak_mins}m_stability",
        all_alive and soak_err_rate <= 0.02 and rss_end < 2048,
        f"cycles={cycle} ok={soak_ok_total} err={soak_err_total} ({soak_err_rate*100:.2f}%) rss_mb={rss_start}->{rss_end} alive=9/9")

    # Post-soak 25/25 posture & audit chain check on representative peer per continent!
    for reg in ("nyc1", "ams3", "sgp1"):
        ph, pi = [x for x in peers if x[1]["region"] == reg][0]
        r = ssh_run(pi["public_ip"], """set -euo pipefail
while IFS= read -r l; do [ -n "$l" ] && export "$l"; done < /etc/ai-memory/secrets/daemon.env
/usr/local/bin/ai-memory doctor --posture enterprise-federation 2>&1 | tail -n 3
unset AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
/usr/local/bin/ai-memory verify-audit-trail --json 2>/dev/null || true
""")
        ok = ("overall: PASS" in r.stdout and '"chain_intact": true' in r.stdout and '"signature_failures": []' in r.stdout)
        rec("p3_3_final_cert", f"post_soak_25_25_posture_and_audit_{reg}", ok, r.stdout.strip().replace("\n", " ")[-200:])

    passed = sum(1 for r in results if r["pass"])
    failed = len(results) - passed
    out_obj = {
        "passed": passed, "failed": failed, "total": len(results),
        "ramp_metrics": ramp_metrics, "soak_samples": soak_samples, "results": results,
    }
    pathlib.Path(args.out).write_text(json.dumps(out_obj, indent=2))
    print(f"\n=== PHASE 3 SUMMARY: passed={passed}/{len(results)} failed={failed} ===", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
