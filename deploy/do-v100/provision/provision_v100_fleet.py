#!/usr/bin/env python3
"""
Phase 2 & Phase 3 DigitalOcean 3-Region Enterprise Federation v1.0.0 Provisioner.
Parallel, idempotent, zero-Docker, zero-/tmp, 25/25 doctor --posture enterprise-federation gate.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(os.environ.get("DO_V100_WORK_DIR", "./work"))
INV_PATH = ROOT / "inventory.json"
GOLDEN_BIN = pathlib.Path("/usr/local/bin/ai-memory-v100-20261208-9f6e50992")
GOLDEN_SHA256 = "a5426cfe47365e09f33d301afad8fa8393685e6e1ff8f25f53298f01db1cda0e"
FED_ISSUE_BIN = ROOT / "bin" / "fed_issue"
AGE_PROVISION_DIR = pathlib.Path("./work/phase1-build-f2/deploy/docker-1461/provision")
SSH_KEY = str(pathlib.Path("~/.ssh/id_ed25519").expanduser())
CAMPAIGN = "do-v100"
FED_PORT = 9077
PG_PORT = 5432
PG_MAJOR = "19"
PG_APT_VERSION = "19.0-2.pgdg24.04+1"
PGVECTOR_APT_VERSION = "0.8.7-1.pgdg24.04+2"
AGE_SOURCE_REPO = "https://github.com/apache/age.git"
AGE_SOURCE_COMMIT = "c6b043d1c8f4909331b9080d6640b487782fc958"
FED_ISSUER_ID = "do-v100-ca"
FED_TRUST_DOMAIN = "do-v100.fleet"
FED_CRED_TTL_SECS = 604800  # 7 days
ALLOWED_NAMESPACES = [
    "main", "atlas-corpus", "phase2/*", "phase3/*", "_test", "_test_a", "_test_b", "_verify",
    "public/*", "team/*", "hive/*", "swarm/*", "boid/*", "chaos/*",
]

CLIENT_IDENTITIES = [
    "ai:god-f2",
    "ai:fed-admin",
    "ai:agent-nyc1-01",
    "ai:agent-ams3-01",
    "ai:agent-sgp1-01",
    "ai:swarm-worker",
    "ai:swarm-redteam",
    "ai:non-admin-probe",
]
ADMIN_IDENTITIES_BASE = [
    "ai:god-f2",
    "ai:fed-admin",
    "ai:agent-nyc1-01",
    "ai:agent-ams3-01",
    "ai:agent-sgp1-01",
]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%SZ', time.gmtime())}] {msg}", flush=True)


def run(cmd, check=True, env=None, input_text=None):
    return subprocess.run(cmd, check=check, text=True, capture_output=True, env=env, input=input_text)


def ssh_base(ip: str):
    return [
        "ssh", "-i", SSH_KEY,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=15",
        "-o", "LogLevel=ERROR",
        f"root@{ip}",
    ]


def ssh(ip: str, script: str, check=True, input_text=None):
    r = run(ssh_base(ip) + ["bash", "-s"], check=False, input_text=script)
    if check and r.returncode != 0:
        raise RuntimeError(f"SSH {ip} failed rc={r.returncode}:\nSTDOUT: {r.stdout[-1200:]}\nSTDERR: {r.stderr[-1200:]}")
    return r


def scp_to(local_path: pathlib.Path, ip: str, remote_path: str):
    r = run([
        "scp", "-i", SSH_KEY,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-o", "LogLevel=ERROR",
        str(local_path), f"root@{ip}:{remote_path}",
    ], check=False)
    if r.returncode != 0:
        raise RuntimeError(f"SCP {local_path} -> {ip}:{remote_path} failed: {r.stderr}")


def load_openrouter_key() -> str:
    for line in pathlib.Path("~/.env").expanduser().read_text().splitlines():
        m = re.match(r'^(?:export\s+)?OPENROUTER_API_KEY=["\']?([^"\'\n]+)["\']?', line.strip())
        if m:
            return m.group(1)
    raise RuntimeError("OPENROUTER_API_KEY not found in ~/.env")


def cert_der_sha256(cert_pem: pathlib.Path) -> str:
    raw = subprocess.check_output(["openssl", "x509", "-in", str(cert_pem), "-outform", "DER"])
    return hashlib.sha256(raw).hexdigest()


def ensure_ca(ca_dir: pathlib.Path):
    ca_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ca_dir, 0o700)
    ca_key = ca_dir / "ca.key"
    ca_pem = ca_dir / "ca.pem"
    if not ca_pem.exists():
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
        os.chmod(ca_key, 0o600)
        run([
            "openssl", "req", "-x509", "-new", "-key", str(ca_key),
            "-sha256", "-days", "30", "-subj", "/CN=do-v100-campaign-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", str(ca_pem),
        ])
    return ca_pem, ca_key


def mint_leaf(ca_pem: pathlib.Path, ca_key: pathlib.Path, out_dir: pathlib.Path, cn: str, sans: list[str], eku: str):
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    key = out_dir / "leaf.key"
    csr = out_dir / "leaf.csr"
    ext = out_dir / "leaf.ext"
    crt = out_dir / "leaf.pem"
    if not crt.exists():
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)])
        os.chmod(key, 0o600)
        run(["openssl", "req", "-new", "-key", str(key), "-subj", f"/CN={cn}", "-out", str(csr)])
        ext_lines = [
            "basicConstraints=CA:FALSE",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            f"extendedKeyUsage={eku}",
        ]
        if sans:
            ext_lines.append("subjectAltName=" + ",".join(sans))
        ext.write_text("\n".join(ext_lines) + "\n")
        run([
            "openssl", "x509", "-req", "-in", str(csr),
            "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(crt), "-days", "30", "-sha256", "-extfile", str(ext),
        ])
    return crt, key


def gen_ed25519_raw(out_dir: pathlib.Path, stem: str) -> tuple[pathlib.Path, pathlib.Path, str]:
    """Generate raw 32-byte Ed25519 seed (.priv) + 32-byte pubkey (.pub) + URL-safe no-pad b64 pubkey."""
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    priv = out_dir / f"{stem}.priv"
    pub = out_dir / f"{stem}.pub"
    if not (priv.exists() and pub.exists()):
        # Use openssl to generate ed25519 keypair cleanly without external python crypto deps
        pem = out_dir / f"{stem}.pkcs8.pem"
        run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(pem)])
        der_priv = subprocess.check_output(["openssl", "pkey", "-in", str(pem), "-outform", "DER"])
        der_pub = subprocess.check_output(["openssl", "pkey", "-in", str(pem), "-pubout", "-outform", "DER"])
        raw_priv = der_priv[-32:]
        raw_pub = der_pub[-32:]
        priv.write_bytes(raw_priv)
        pub.write_bytes(raw_pub)
        os.chmod(priv, 0o600)
        os.chmod(pub, 0o644)
        pem.unlink(missing_ok=True)
    b64_pub = base64.urlsafe_b64encode(pub.read_bytes()).decode().rstrip("=")
    return priv, pub, b64_pub


def stage_wait_ssh(inv: dict):
    log(f"=== STAGE 1: Waiting for SSH + cloud-init on all {len(inv)} droplets ===")
    def wait_one(host, info):
        ip = info["public_ip"]
        for attempt in range(45):
            r = run(ssh_base(ip) + ["test -f /etc/ai-memory/.cloud-init-done && echo READY"], check=False)
            if r.returncode == 0 and "READY" in r.stdout:
                return f"{host} ({ip}) READY"
            time.sleep(4)
        raise RuntimeError(f"Timeout waiting for SSH/cloud-init on {host} ({ip})")

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        futs = [ex.submit(wait_one, h, i) for h, i in sorted(inv.items())]
        for f in concurrent.futures.as_completed(futs):
            log("  " + f.result())


def stage_pki_and_secrets(inv: dict):
    log("=== STAGE 2: Minting Campaign PKI, Zero-Touch CA, 4-Role Keys & Secrets ===")
    sec_dir = ROOT / "secrets"
    pki_dir = ROOT / "pki"
    zt_dir = ROOT / "zero-touch"
    for d in (sec_dir, pki_dir, zt_dir):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    # Fleet secrets
    pg_pw_file = sec_dir / "pg.pw"
    if not pg_pw_file.exists():
        pg_pw_file.write_text(secrets.token_hex(24))
        os.chmod(pg_pw_file, 0o600)

    cluster_api_key_file = sec_dir / "cluster-api.key"
    if not cluster_api_key_file.exists():
        cluster_api_key_file.write_text("aim_v100_" + secrets.token_hex(24))
        os.chmod(cluster_api_key_file, 0o600)

    or_key_file = sec_dir / "openrouter-api.key"
    or_key_file.write_text(load_openrouter_key() + "\n")
    os.chmod(or_key_file, 0o600)

    # Campaign Root CA
    ca_pem, ca_key = ensure_ca(pki_dir / "ca")

    allowlist = []
    binding_map = []
    peer_fp_map = {}

    peers = {h: i for h, i in sorted(inv.items()) if i["role"] == "peer"}
    pgs = {h: i for h, i in sorted(inv.items()) if i["role"] == "pg"}

    # Mint server+client leaf certs for every peer (public + private + DNS + 127.0.0.1)
    for host, info in peers.items():
        fed_id = f"{CAMPAIGN}/{info['region']}/{host}"
        crt, _ = mint_leaf(
            ca_pem, ca_key, pki_dir / "nodes" / host, host,
            [f"DNS:{host}", f"IP:{info['public_ip']}", f"IP:{info['private_ip']}", "IP:127.0.0.1"],
            "serverAuth,clientAuth",
        )
        fp = cert_der_sha256(crt)
        allowlist.append(fp)
        binding_map.append(f"{fp} {fed_id}")
        peer_fp_map[host] = fp

    # Mint server certs for every PG node (private VPC IP + public IP + DNS + 127.0.0.1)
    for host, info in pgs.items():
        mint_leaf(
            ca_pem, ca_key, pki_dir / "nodes" / host, host,
            [f"DNS:{host}", f"IP:{info['private_ip']}", f"IP:{info['public_ip']}", "IP:127.0.0.1"],
            "serverAuth",
        )

    # Mint client certs + per-agent API tokens for all client identities
    tok_dir = sec_dir / "tokens"
    tok_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tok_dir, 0o700)
    for aid in CLIENT_IDENTITIES:
        safe = aid.replace(":", "_").replace("/", "_")
        crt, _ = mint_leaf(ca_pem, ca_key, pki_dir / "clients" / safe, aid, [f"DNS:{safe}"], "clientAuth")
        fp = cert_der_sha256(crt)
        allowlist.append(fp)
        binding_map.append(f"{fp} {aid}")
        tf = tok_dir / f"{safe}.token"
        if not tf.exists():
            tf.write_text("aim_ag_" + secrets.token_hex(24))
            os.chmod(tf, 0o600)

    # Also mint per-peer federation API tokens
    for host, info in peers.items():
        fed_id = f"{CAMPAIGN}/{info['region']}/{host}"
        safe = fed_id.replace(":", "_").replace("/", "_")
        tf = tok_dir / f"{safe}.token"
        if not tf.exists():
            tf.write_text("aim_peer_" + secrets.token_hex(24))
            os.chmod(tf, 0o600)

    (pki_dir / "mtls-allowlist.txt").write_text("\n".join(allowlist) + "\n")
    (pki_dir / "mtls-binding-map.txt").write_text("\n".join(binding_map) + "\n")

    # Write per-peer peer-fingerprints files (all OTHER peers: "<ip> <sha256>" and "<host> <sha256>")
    for host, info in peers.items():
        lines = []
        for oh, oi in peers.items():
            if oh == host:
                continue
            lines.append(f"{oi['public_ip']} {peer_fp_map[oh]}")
            lines.append(f"{oh} {peer_fp_map[oh]}")
        (pki_dir / f"peer-fingerprints-{host}.txt").write_text("\n".join(lines) + "\n")

    # Zero-touch CA (fed_issue)
    if not FED_ISSUE_BIN.exists():
        raise RuntimeError(f"fed_issue binary missing at {FED_ISSUE_BIN}")
    zt_ca = zt_dir / "ca"
    zt_keys = zt_dir / "keys"
    zt_bundle = zt_dir / "trust"
    zt_creds = zt_dir / "creds"
    for d in (zt_ca, zt_keys, zt_bundle, zt_creds):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    run([str(FED_ISSUE_BIN), "mint-ca", "--key-dir", str(zt_ca), "--issuer-id", FED_ISSUER_ID])
    run([str(FED_ISSUE_BIN), "export-bundle", "--key-dir", str(zt_ca), "--issuer-id", FED_ISSUER_ID, "--bundle-dir", str(zt_bundle)])
    for host, info in peers.items():
        fed_id = f"{CAMPAIGN}/{info['region']}/{host}"
        run([str(FED_ISSUE_BIN), "gen-node", "--key-dir", str(zt_keys), "--agent-id", fed_id])
        node_pub = zt_keys / f"{fed_id}.pub"
        cred_file = zt_creds / f"{host}.cred"
        run([
            str(FED_ISSUE_BIN), "issue",
            "--key-dir", str(zt_ca),
            "--issuer-id", FED_ISSUER_ID,
            "--trust-domain", FED_TRUST_DOMAIN,
            "--subject-agent-id", fed_id,
            "--subject-pub-file", str(node_pub),
            "--out", str(cred_file),
            "--ttl-secs", str(FED_CRED_TTL_SECS),
        ])

    # Operator keypair (generated via ai-memory rules keygen so format is 100% native!)
    op_dir = sec_dir / "operator"
    op_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(op_dir, 0o700)
    op_key = op_dir / "operator.key"
    op_pub_file = op_dir / "operator.key.pub"
    if not op_key.exists():
        run([str(GOLDEN_BIN), "rules", "keygen", "--out", str(op_key)], env={**os.environ, "AI_MEMORY_KEY_DIR": str(op_dir)})
    op_pub_raw = op_pub_file.read_bytes()
    # Handle either raw 32-byte or base64 text pubkey
    if len(op_pub_raw) == 32:
        op_pub_b64 = base64.urlsafe_b64encode(op_pub_raw).decode().rstrip("=")
    else:
        txt = op_pub_raw.decode().strip()
        # Convert standard b64 to urlsafe no-pad if needed
        try:
            raw = base64.b64decode(txt)
            op_pub_b64 = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        except Exception:
            op_pub_b64 = txt
    (op_dir / "operator.b64").write_text(op_pub_b64 + "\n")

    # 4-Role keys per peer (distinct Ed25519 keys for witness, recorder, judge, stopper!)
    roles_meta = {}
    for host in peers:
        roles_meta[host] = {}
        for role_name, stem in [
            ("witness", "audit-witness"),
            ("recorder", "governance-recorder"),
            ("judge", "governance-judge"),
            ("stopper", "governance-stopper"),
        ]:
            rdir = sec_dir / "roles" / host / f"{role_name}-keys"
            _, _, pub_b64 = gen_ed25519_raw(rdir, stem)
            roles_meta[host][role_name] = pub_b64
    (sec_dir / "roles-meta.json").write_text(json.dumps(roles_meta, indent=2))
    log(f"  PKI, Zero-Touch CA ({FED_ISSUER_ID}), operator key & 4-role keys minted for {len(peers)} peers + {len(CLIENT_IDENTITIES)} clients!")


def stage_binary_and_tls_fanout(inv: dict):
    log("=== STAGE 3: Fanning out golden ai-memory v1.0.0 binary & TLS certs in parallel ===")
    pki_dir = ROOT / "pki"
    ca_pem = pki_dir / "ca" / "ca.pem"

    def push_one(host, info):
        ip = info["public_ip"]
        role = info["role"]
        ssh(ip, "mkdir -p /etc/ai-memory/tls /etc/ai-memory/secrets /etc/ai-memory/keys /etc/ai-memory/trust /etc/ai-memory/audit /etc/ai-memory/exports /etc/ai-memory/xdg/ai-memory /var/lib/ai-memory && chmod 700 /etc/ai-memory/secrets /etc/ai-memory/keys /etc/ai-memory/audit")
        scp_to(ca_pem, ip, "/etc/ai-memory/tls/ca.pem")
        if role in ("peer", "pg"):
            scp_to(pki_dir / "nodes" / host / "leaf.pem", ip, "/etc/ai-memory/tls/server.pem")
            scp_to(pki_dir / "nodes" / host / "leaf.key", ip, "/etc/ai-memory/tls/server.key")
            ssh(ip, "chmod 644 /etc/ai-memory/tls/ca.pem /etc/ai-memory/tls/server.pem && chmod 600 /etc/ai-memory/tls/server.key")
        if role in ("peer", "agent"):
            scp_to(GOLDEN_BIN, ip, "/usr/local/bin/ai-memory")
            r = ssh(ip, f"chmod 0755 /usr/local/bin/ai-memory && sha256sum /usr/local/bin/ai-memory && /usr/local/bin/ai-memory --version")
            if GOLDEN_SHA256 not in r.stdout:
                raise RuntimeError(f"[{host}] SHA256 mismatch: {r.stdout}")
        if role == "agent":
            # Push agent's client cert, token, and openrouter key for autonomous z-ai/glm-5.3-flash drivers
            aid = f"ai:agent-{info['region']}-01"
            safe = aid.replace(":", "_")
            scp_to(pki_dir / "clients" / safe / "leaf.pem", ip, "/etc/ai-memory/tls/client.pem")
            scp_to(pki_dir / "clients" / safe / "leaf.key", ip, "/etc/ai-memory/tls/client.key")
            # Also push swarm-worker, swarm-redteam, god-f2 certs so drivers can run multi-identity swarms!
            for extra_aid in ("ai:swarm-worker", "ai:swarm-redteam", "ai:god-f2", "ai:fed-admin", "ai:non-admin-probe"):
                es = extra_aid.replace(":", "_")
                ssh(ip, f"mkdir -p /etc/ai-memory/tls/clients/{es}")
                scp_to(pki_dir / "clients" / es / "leaf.pem", ip, f"/etc/ai-memory/tls/clients/{es}/client.pem")
                scp_to(pki_dir / "clients" / es / "leaf.key", ip, f"/etc/ai-memory/tls/clients/{es}/client.key")
                scp_to(ROOT / "secrets" / "tokens" / f"{es}.token", ip, f"/etc/ai-memory/secrets/{es}.token")
            scp_to(ROOT / "secrets" / "tokens" / f"{safe}.token", ip, "/etc/ai-memory/secrets/agent.token")
            scp_to(ROOT / "secrets" / "openrouter-api.key", ip, "/etc/ai-memory/secrets/openrouter-api.key")
            scp_to(INV_PATH, ip, "/etc/ai-memory/inventory.json")
            ssh(ip, "chmod 600 /etc/ai-memory/tls/client.key /etc/ai-memory/secrets/*.token /etc/ai-memory/secrets/openrouter-api.key /etc/ai-memory/tls/clients/*/client.key && apt-get update -qq && apt-get install -y -qq python3-pip python3-cryptography >/dev/null 2>&1 || true")
        return f"{host} ({role}) binary+TLS OK"

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        futs = [ex.submit(push_one, h, i) for h, i in sorted(inv.items())]
        for f in concurrent.futures.as_completed(futs):
            log("  " + f.result())


def stage_pg19_native(inv: dict):
    log("=== STAGE 4: Installing Native PG 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7 in parallel (3 regions) ===")
    pg_pw = (ROOT / "secrets" / "pg.pw").read_text().strip()
    age_patch_file = run([
        "python3", str(AGE_PROVISION_DIR / "apply_age_patch.py"),
        "--ssot", str(AGE_PROVISION_DIR / "lib.sh"),
        "--print-pin", "AGE_PATCH_FILE",
    ]).stdout.strip()

    pgs = {h: i for h, i in sorted(inv.items()) if i["role"] == "pg"}

    def install_region_pg(pg_host, info):
        region = info["region"]
        pg_pub = info["public_ip"]
        pg_priv = info["private_ip"]
        rdir = ROOT / "render" / "pg" / region
        rdir.mkdir(parents=True, exist_ok=True)

        init_sql = """CREATE EXTENSION IF NOT EXISTS age;
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;
LOAD 'age';
SET search_path = ag_catalog, "$user", public;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'memory_graph') THEN
    PERFORM create_graph('memory_graph');
  END IF;
END $$;
CREATE SCHEMA IF NOT EXISTS ic_peer_1 AUTHORIZATION ai_memory;
CREATE SCHEMA IF NOT EXISTS ic_peer_2 AUTHORIZATION ai_memory;
CREATE SCHEMA IF NOT EXISTS ic_peer_3 AUTHORIZATION ai_memory;
GRANT ALL PRIVILEGES ON DATABASE ai_memory TO ai_memory;
GRANT ALL PRIVILEGES ON SCHEMA public, ic_peer_1, ic_peer_2, ic_peer_3, ag_catalog, memory_graph TO ai_memory;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA ag_catalog, memory_graph TO ai_memory;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA ag_catalog, memory_graph TO ai_memory;
GRANT ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA ag_catalog TO ai_memory;
ALTER SCHEMA memory_graph OWNER TO ai_memory;
ALTER TABLE memory_graph._ag_label_vertex OWNER TO ai_memory;
ALTER TABLE memory_graph._ag_label_edge OWNER TO ai_memory;
ALTER SEQUENCE memory_graph._ag_label_vertex_id_seq OWNER TO ai_memory;
ALTER SEQUENCE memory_graph._ag_label_edge_id_seq OWNER TO ai_memory;
ALTER SEQUENCE memory_graph._label_id_seq OWNER TO ai_memory;
"""
        pg_hba = """local all all trust
hostssl all all 0.0.0.0/0 scram-sha-256
hostssl all all ::/0 scram-sha-256
"""
        system_sql = f"""ALTER SYSTEM SET listen_addresses = 'localhost,{pg_priv}';
ALTER SYSTEM SET port = {PG_PORT};
ALTER SYSTEM SET ssl = on;
ALTER SYSTEM SET ssl_cert_file = '/etc/postgresql/{PG_MAJOR}/main/tls/server.pem';
ALTER SYSTEM SET ssl_key_file = '/etc/postgresql/{PG_MAJOR}/main/tls/server.key';
ALTER SYSTEM SET shared_preload_libraries = 'age';
ALTER SYSTEM SET password_encryption = 'scram-sha-256';
ALTER SYSTEM SET max_connections = 300;
ALTER SYSTEM SET shared_buffers = '2GB';
ALTER SYSTEM SET effective_cache_size = '6GB';
ALTER SYSTEM SET work_mem = '16MB';
ALTER SYSTEM SET synchronous_commit = 'on';
"""
        role_sql = f"""DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ai_memory') THEN
    CREATE ROLE ai_memory LOGIN PASSWORD '{pg_pw}';
  ELSE
    ALTER ROLE ai_memory LOGIN PASSWORD '{pg_pw}';
  END IF;
END $$;
SELECT format('CREATE DATABASE %I OWNER %I', 'ai_memory', 'ai_memory')
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'ai_memory')\\gexec
"""
        (rdir / "init-age.sql").write_text(init_sql)
        (rdir / "pg_hba.conf").write_text(pg_hba)
        (rdir / "system.sql").write_text(system_sql)
        (rdir / "role.sql").write_text(role_sql)
        os.chmod(rdir / "role.sql", 0o600)

        ssh(pg_pub, "mkdir -p /opt/do-v100/pg/age-provision/patches")
        for fn in ("init-age.sql", "pg_hba.conf", "system.sql", "role.sql"):
            scp_to(rdir / fn, pg_pub, f"/opt/do-v100/pg/{fn}")
        scp_to(AGE_PROVISION_DIR / "lib.sh", pg_pub, "/opt/do-v100/pg/age-provision/lib.sh")
        scp_to(AGE_PROVISION_DIR / "apply_age_patch.py", pg_pub, "/opt/do-v100/pg/age-provision/apply_age_patch.py")
        scp_to(AGE_PROVISION_DIR / "patches" / age_patch_file, pg_pub, f"/opt/do-v100/pg/age-provision/patches/{age_patch_file}")

        install_script = f"""set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
chmod 600 /opt/do-v100/pg/role.sql
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg
if [ ! -f /etc/apt/sources.list.d/pgdg.list ]; then
  install -d /usr/share/keyrings
  curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --dearmor -o /usr/share/keyrings/pgdg.gpg
  echo "deb [signed-by=/usr/share/keyrings/pgdg.gpg] http://apt.postgresql.org/pub/repos/apt noble-pgdg main" > /etc/apt/sources.list.d/pgdg.list
fi
apt-get update -qq
apt-get install -y -qq \
  "postgresql-{PG_MAJOR}={PG_APT_VERSION}" \
  "postgresql-client-{PG_MAJOR}={PG_APT_VERSION}" \
  "postgresql-server-dev-{PG_MAJOR}={PG_APT_VERSION}" \
  "postgresql-{PG_MAJOR}-pgvector={PGVECTOR_APT_VERSION}" \
  bison build-essential flex git python3

if [ ! -f /usr/lib/postgresql/{PG_MAJOR}/lib/age.so ]; then
  rm -rf /usr/local/src/age
  git init -q /usr/local/src/age
  git -C /usr/local/src/age remote add origin "{AGE_SOURCE_REPO}"
  git -C /usr/local/src/age fetch -q --depth 1 origin "{AGE_SOURCE_COMMIT}"
  git -C /usr/local/src/age checkout -q --detach FETCH_HEAD
  [ "$(git -C /usr/local/src/age rev-parse HEAD)" = "{AGE_SOURCE_COMMIT}" ]
  python3 /opt/do-v100/pg/age-provision/apply_age_patch.py --ssot /opt/do-v100/pg/age-provision/lib.sh --src /usr/local/src/age
  make -C /usr/local/src/age -j"$(nproc)" PG_CONFIG="/usr/lib/postgresql/{PG_MAJOR}/bin/pg_config" >/dev/null
  make -C /usr/local/src/age install PG_CONFIG="/usr/lib/postgresql/{PG_MAJOR}/bin/pg_config" >/dev/null
  python3 /opt/do-v100/pg/age-provision/apply_age_patch.py --ssot /opt/do-v100/pg/age-provision/lib.sh --src /usr/local/src/age --verify
fi

if [ ! -f /etc/do-v100-pg.initialized ]; then
  pg_dropcluster --stop {PG_MAJOR} main 2>/dev/null || true
  pg_createcluster {PG_MAJOR} main -- --data-checksums >/dev/null
  touch /etc/do-v100-pg.initialized
fi

install -d -o postgres -g postgres -m 0750 /etc/postgresql/{PG_MAJOR}/main/tls
install -o postgres -g postgres -m 0644 /etc/ai-memory/tls/server.pem /etc/postgresql/{PG_MAJOR}/main/tls/server.pem
install -o postgres -g postgres -m 0600 /etc/ai-memory/tls/server.key /etc/postgresql/{PG_MAJOR}/main/tls/server.key
install -o postgres -g postgres -m 0640 /opt/do-v100/pg/pg_hba.conf /etc/postgresql/{PG_MAJOR}/main/pg_hba.conf

pg_ctlcluster {PG_MAJOR} main start 2>/dev/null || true
for i in $(seq 1 30); do sudo -u postgres pg_isready -q && break; sleep 1; done
sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -f /opt/do-v100/pg/system.sql >/dev/null
sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres < /opt/do-v100/pg/role.sql >/dev/null
shred -u /opt/do-v100/pg/role.sql 2>/dev/null || rm -f /opt/do-v100/pg/role.sql
pg_ctlcluster {PG_MAJOR} main restart
for i in $(seq 1 30); do sudo -u postgres pg_isready -q && break; sleep 1; done
sudo -u postgres psql -v ON_ERROR_STOP=1 -d ai_memory -f /opt/do-v100/pg/init-age.sql >/dev/null

# Prove hostssl armed (fail-closed #2658)
PLAIN=$(psql "host={pg_priv} port={PG_PORT} user=ai_memory dbname=ai_memory sslmode=disable connect_timeout=5" -w -tAc "SELECT 1" 2>&1 || true)
echo "$PLAIN" | grep -qE "no pg_hba.conf entry|no encryption" || {{ echo "HOSTSSL NOT ARMED: $PLAIN" >&2; exit 1; }}
VER=$(sudo -u postgres psql -tAqc "SELECT current_setting('server_version') || '|' || (SELECT extversion FROM pg_extension WHERE extname='age') || '|' || (SELECT extversion FROM pg_extension WHERE extname='vector')" -d ai_memory)
echo "PG_READY={pg_host}|$VER|hostssl_armed=true"
"""
        r = ssh(pg_pub, install_script)
        line = [l for l in r.stdout.splitlines() if "PG_READY=" in l][-1]
        return line

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(install_region_pg, h, i) for h, i in pgs.items()]
        for f in concurrent.futures.as_completed(futs):
            log("  " + f.result())


def stage_peers_configure_and_start(inv: dict):
    log("=== STAGE 5: Configuring 9 Peers (25/25 Enterprise Federation Posture + Batman Forms 1-7 + Zero-Touch CA + Systemd) ===")
    sec_dir = ROOT / "secrets"
    pki_dir = ROOT / "pki"
    zt_dir = ROOT / "zero-touch"
    pg_pw = (sec_dir / "pg.pw").read_text().strip()
    cluster_api_key = (sec_dir / "cluster-api.key").read_text().strip()
    op_pub_b64 = (sec_dir / "operator" / "operator.b64").read_text().strip()
    roles_meta = json.loads((sec_dir / "roles-meta.json").read_text())

    peers = {h: i for h, i in sorted(inv.items()) if i["role"] == "peer"}
    pgs_by_region = {i["region"]: (h, i) for h, i in inv.items() if i["role"] == "pg"}

    # Assign within-region schema index (ic_peer_1..3)
    peers_by_region = {}
    for h, i in peers.items():
        peers_by_region.setdefault(i["region"], []).append(h)
    schema_for_peer = {}
    for reg, plist in peers_by_region.items():
        for idx, ph in enumerate(sorted(plist), start=1):
            schema_for_peer[ph] = f"ic_peer_{idx}"

    all_fed_ids = [f"{CAMPAIGN}/{i['region']}/{h}" for h, i in peers.items()]
    admin_ids_csv = ",".join(ADMIN_IDENTITIES_BASE + all_fed_ids)

    def setup_peer(host, info):
        ip = info["public_ip"]
        region = info["region"]
        fed_id = f"{CAMPAIGN}/{region}/{host}"
        pg_host, pg_info = pgs_by_region[region]
        pg_priv = pg_info["private_ip"]
        schema = schema_for_peer[host]

        # Store URL with search_path + sslmode=verify-full + sslrootcert=/etc/ai-memory/tls/ca.pem
        store_url = f"postgresql://ai_memory:{pg_pw}@{pg_priv}:{PG_PORT}/ai_memory?sslmode=verify-full&sslrootcert=/etc/ai-memory/tls/ca.pem&options=-csearch_path%3D{schema}%2Cag_catalog%2Cpublic"

        other_peers_urls = [f"https://{oi['public_ip']}:{FED_PORT}" for oh, oi in peers.items() if oh != host]
        outbound_scope = {u: {"allowed_namespaces": ALLOWED_NAMESPACES} for u in other_peers_urls}
        peer_attest = {f"{CAMPAIGN}/{oi['region']}/{oh}": {"allowed_namespaces": ALLOWED_NAMESPACES} for oh, oi in peers.items() if oh != host}

        # Render config.toml (Pure OpenRouter: z-ai/glm-5.3-flash + google/gemini-embedding-2 768d)
        cfg_toml = f"""schema_version = 2
tier = "autonomous"
api_key = "{cluster_api_key}"

[deployment]
shape = "federated"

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
archive_max_days = 36500
"""
        rm = roles_meta[host]
        env_lines = [
            "HOME=/root",
            "XDG_CONFIG_HOME=/etc/ai-memory/xdg",
            "AI_MEMORY_KEY_DIR=/etc/ai-memory/keys",
            "AI_MEMORY_AUDIT_DIR=/etc/ai-memory/audit",
            "AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/secrets/store-url-pg19",
            "AI_MEMORY_WITNESS_KEY_DIR=/etc/ai-memory/roles/witness-keys",
            f"AI_MEMORY_WITNESS_PUBKEY={rm['witness']}",
            "AI_MEMORY_RECORDER_KEY_DIR=/etc/ai-memory/roles/recorder-keys",
            f"AI_MEMORY_RECORDER_PUBKEY={rm['recorder']}",
            "AI_MEMORY_JUDGE_KEY_DIR=/etc/ai-memory/roles/judge-keys",
            f"AI_MEMORY_JUDGE_PUBKEY={rm['judge']}",
            "AI_MEMORY_STOPPER_KEY_DIR=/etc/ai-memory/roles/stopper-keys",
            f"AI_MEMORY_STOPPER_PUBKEY={rm['stopper']}",
            "AI_MEMORY_SECURITY_PROFILE=asi-hard",
            "AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1",
            "AI_MEMORY_APPEND_ONLY=1",
            "AI_MEMORY_PG_AT_REST_ATTESTED=1",
            "AI_MEMORY_PERMISSIONS_MODE=enforce",
            "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=0",
            f"AI_MEMORY_FED_TRUST_DOMAIN={FED_TRUST_DOMAIN}",
            "AI_MEMORY_FED_TRUST_BUNDLE_DIR=/etc/ai-memory/trust",
            "AI_MEMORY_FED_CRED_PATH=/etc/ai-memory/credential",
            "AI_MEMORY_FED_REQUIRE_SIG=1",
            "AI_MEMORY_FED_REQUIRE_NONCE=1",
            "AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT=1",
            "AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1",
            f"AI_MEMORY_FED_QUORUM_PEERS={','.join(other_peers_urls)}",
            f"AI_MEMORY_FED_PEER_OUTBOUND_SCOPE={json.dumps(outbound_scope, separators=(',', ':'))}",
            "AI_MEMORY_FED_PEER_FINGERPRINTS=/etc/ai-memory/peer-fingerprints.txt",
            f"AI_MEMORY_FED_PEER_ATTESTATION={json.dumps(peer_attest, separators=(',', ':'))}",
            f"AI_MEMORY_APPROVER_PUBKEYS={op_pub_b64}",
            f"AI_MEMORY_OPERATOR_PUBKEY={op_pub_b64}",
            "AI_MEMORY_MTLS_AGENT_BINDING=enforce",
            "AI_MEMORY_MTLS_AGENT_BINDING_MAP=/etc/ai-memory/mtls-binding-map.txt",
            f"AI_MEMORY_ADMIN_AGENT_IDS={admin_ids_csv}",
            "AI_MEMORY_AUTO_CONFIDENCE=1",
            "AI_MEMORY_CONFIDENCE_SHADOW=1",
            "AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE=1.0",
            "AI_MEMORY_CONFIDENCE_DECAY=1",
            "AI_MEMORY_INFERENCE_EGRESS=allow",
            "AI_MEMORY_MAX_MEMORIES_PER_DAY=25000",
            "AI_MEMORY_SKILLS_EXPORT_ROOT=/etc/ai-memory/exports",
        ]
        # Systemd EnvironmentFile parses raw KEY=VALUE (single-quoted JSON would include quotes in systemd!)
        # Wait: systemd strips outer matching single/double quotes! Let's write a bash-compatible version for CLI
        # AND a systemd-clean EnvironmentFile (unquoted JSON with no spaces works identically in systemd AND bash!).
        rdir = ROOT / "render" / "peers" / host
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "config.toml").write_text(cfg_toml)
        (rdir / "store-url-pg19").write_text(store_url + "\n")
        os.chmod(rdir / "store-url-pg19", 0o600)
        (rdir / "daemon.env").write_text("\n".join(env_lines) + "\n")
        os.chmod(rdir / "daemon.env", 0o600)

        service_unit = f"""[Unit]
Description=ai-memory v1.0.0 Enterprise Federation Peer ({host})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/ai-memory/secrets/daemon.env
ExecStart=/usr/local/bin/ai-memory serve \\
  --db /var/lib/ai-memory/fed-pg-sidecar.db \\
  --host 0.0.0.0 \\
  --port {FED_PORT} \\
  --tls-cert /etc/ai-memory/tls/server.pem \\
  --tls-key /etc/ai-memory/tls/server.key \\
  --mtls-allowlist /etc/ai-memory/mtls-allowlist.txt \\
  --quorum-writes 2 \\
  --quorum-peers {','.join(other_peers_urls)} \\
  --quorum-timeout-ms 8000 \\
  --quorum-client-cert /etc/ai-memory/tls/server.pem \\
  --quorum-client-key /etc/ai-memory/tls/server.key \\
  --quorum-ca-cert /etc/ai-memory/tls/ca.pem \\
  --catchup-interval-secs 5 \\
  --federation-identity {fed_id}
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""
        (rdir / "ai-memory.service").write_text(service_unit)

        # Prepare remote dirs & push all files
        ssh(ip, f"mkdir -p /etc/ai-memory/keys/{CAMPAIGN}/{region} /etc/ai-memory/roles/{{witness,recorder,judge,stopper}}-keys /etc/ai-memory/tokens /root/.config/ai-memory && chmod 700 /etc/ai-memory/roles /etc/ai-memory/roles/* /etc/ai-memory/tokens")
        scp_to(rdir / "config.toml", ip, "/etc/ai-memory/xdg/ai-memory/config.toml")
        scp_to(rdir / "store-url-pg19", ip, "/etc/ai-memory/secrets/store-url-pg19")
        scp_to(rdir / "daemon.env", ip, "/etc/ai-memory/secrets/daemon.env")
        scp_to(sec_dir / "openrouter-api.key", ip, "/etc/ai-memory/secrets/openrouter-api.key")
        scp_to(pki_dir / "mtls-allowlist.txt", ip, "/etc/ai-memory/mtls-allowlist.txt")
        scp_to(pki_dir / "mtls-binding-map.txt", ip, "/etc/ai-memory/mtls-binding-map.txt")
        scp_to(pki_dir / f"peer-fingerprints-{host}.txt", ip, "/etc/ai-memory/peer-fingerprints.txt")
        scp_to(zt_dir / "keys" / f"{fed_id}.pub", ip, f"/etc/ai-memory/keys/{fed_id}.pub")
        scp_to(zt_dir / "keys" / f"{fed_id}.priv", ip, f"/etc/ai-memory/keys/{fed_id}.priv")
        # Enroll all fleet peer .pub keys alongside zero-touch CA credentials (enables both emergency
        # fleet record-stop verification and --catchup-interval-secs /sync/since pulls on v1.0.0)
        ssh(ip, f"mkdir -p /etc/ai-memory/keys/{CAMPAIGN}/{{nyc1,ams3,sgp1}}")
        for other_id in all_fed_ids:
            if other_id != fed_id:
                scp_to(zt_dir / "keys" / f"{other_id}.pub", ip, f"/etc/ai-memory/keys/{other_id}.pub")
        scp_to(zt_dir / "trust" / f"{FED_ISSUER_ID}.pub", ip, f"/etc/ai-memory/trust/{FED_ISSUER_ID}.pub")
        scp_to(zt_dir / "creds" / f"{host}.cred", ip, "/etc/ai-memory/credential")
        scp_to(sec_dir / "operator" / "operator.key", ip, "/etc/ai-memory/keys/operator.key")
        scp_to(sec_dir / "operator" / "operator.key.pub", ip, "/etc/ai-memory/keys/operator.key.pub")
        scp_to(sec_dir / "operator" / "operator.key.pub", ip, "/root/.config/ai-memory/operator.key.pub")
        for role_name, stem in [
            ("witness", "audit-witness"),
            ("recorder", "governance-recorder"),
            ("judge", "governance-judge"),
            ("stopper", "governance-stopper"),
        ]:
            src_d = sec_dir / "roles" / host / f"{role_name}-keys"
            scp_to(src_d / f"{stem}.priv", ip, f"/etc/ai-memory/roles/{role_name}-keys/{stem}.priv")
            scp_to(src_d / f"{stem}.pub", ip, f"/etc/ai-memory/roles/{role_name}-keys/{stem}.pub")
        # Push all agent + peer API tokens for bind-api-key
        tok_bind_cmds = []
        for aid in CLIENT_IDENTITIES + all_fed_ids:
            safe = aid.replace(":", "_").replace("/", "_")
            scp_to(sec_dir / "tokens" / f"{safe}.token", ip, f"/etc/ai-memory/tokens/{safe}.token")
            tok_bind_cmds.append(f"/usr/local/bin/ai-memory agents bind-api-key --agent-id '{aid}' --token-file '/etc/ai-memory/tokens/{safe}.token'")
        scp_to(rdir / "ai-memory.service", ip, "/etc/systemd/system/ai-memory.service")

        # Bootstrap DB schema (768d), TLS import, API keys, Batman Form 7 rules, sidecar bootstrap-node, doctor 25/25 gate, and start systemd!
        boot_script = f"""set -euo pipefail
# Ensure pg_dump {PG_MAJOR} is installed on peers for native operator-signed PG backup (`ai-memory backup --to`)
if ! command -v pg_dump >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg
  if [ ! -f /etc/apt/sources.list.d/pgdg.list ]; then
    install -d /usr/share/keyrings
    curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --dearmor -o /usr/share/keyrings/pgdg.gpg
    echo "deb [signed-by=/usr/share/keyrings/pgdg.gpg] http://apt.postgresql.org/pub/repos/apt noble-pgdg main" > /etc/apt/sources.list.d/pgdg.list
  fi
  apt-get update -qq
  apt-get install -y -qq "postgresql-client-{PG_MAJOR}={PG_APT_VERSION}"
fi
chmod 600 /etc/ai-memory/secrets/* /etc/ai-memory/keys/operator.key /etc/ai-memory/keys/{fed_id}.priv /etc/ai-memory/credential /etc/ai-memory/roles/*/*.priv /etc/ai-memory/tokens/*
chmod 644 /etc/ai-memory/keys/operator.key.pub /etc/ai-memory/keys/{fed_id}.pub /etc/ai-memory/trust/{FED_ISSUER_ID}.pub /etc/ai-memory/roles/*/*.pub

# Load env safely (handle JSON values without shell word splitting)
while IFS= read -r line; do
  [ -n "$line" ] || continue
  export "$line"
done < /etc/ai-memory/secrets/daemon.env

# Admin bring-up (temporarily unset require-posture flag while bootstrapping DB & sidecar)
(
  unset AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
  /usr/local/bin/ai-memory tls import --cert /etc/ai-memory/tls/server.pem --key /etc/ai-memory/tls/server.key --ca /etc/ai-memory/tls/ca.pem >/dev/null
  /usr/local/bin/ai-memory schema-init --embedding-dim 768 >/dev/null || true
  {chr(10).join("  " + c + " >/dev/null" for c in tok_bind_cmds)}
  /usr/local/bin/ai-memory rules sign-seed >/dev/null || true
  for r in R001 R002 R003 R004; do
    /usr/local/bin/ai-memory rules enable --id "$r" --sign >/dev/null || true
  done
  # Local SQLite sidecar (audit bootstrap-node + Form 7 rules)
  unset AI_MEMORY_STORE_URL_FILE AI_MEMORY_SECURITY_PROFILE
  rm -f /var/lib/ai-memory/fed-pg-sidecar.db /var/lib/ai-memory/fed-pg-sidecar.db-wal /var/lib/ai-memory/fed-pg-sidecar.db-shm /etc/ai-memory/roles/witness-keys/head-anchor.log
  /usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db agents register --agent-id '{fed_id}' --agent-type system >/dev/null
  /usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db audit bootstrap-node --agent-id '{fed_id}' --recovery-pubkey '{op_pub_b64}' >/dev/null || true
  /usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db rules sign-seed >/dev/null
  for r in R001 R002 R003 R004; do
    /usr/local/bin/ai-memory --db /var/lib/ai-memory/fed-pg-sidecar.db rules enable --id "$r" --sign >/dev/null
  done
  test -f /etc/ai-memory/roles/witness-keys/head-anchor.log
)

# HARD GATE: doctor --posture enterprise-federation MUST PASS 25/25 (rc=0)!
DOC_OUT=$(/usr/local/bin/ai-memory doctor --posture enterprise-federation 2>&1) || {{ echo "DOCTOR FAILED on {host}:\n$DOC_OUT" >&2; exit 1; }}
DOC_LINE=$(echo "$DOC_OUT" | grep -E "overall:|PASS" | tail -n 1)

systemctl daemon-reload
systemctl enable ai-memory.service >/dev/null 2>&1
systemctl restart ai-memory.service
echo "PEER_BOOT_OK={host}|schema={schema}|$DOC_LINE"
"""
        r = ssh(ip, boot_script)
        line = [l for l in r.stdout.splitlines() if "PEER_BOOT_OK=" in l][-1]
        return line

    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
        futs = [ex.submit(setup_peer, h, i) for h, i in peers.items()]
        for f in concurrent.futures.as_completed(futs):
            log("  " + f.result())


def stage_health_gate(inv: dict):
    log("=== STAGE 6: Verifying mTLS /api/v1/health on ALL 9 Peers across 3 Continents ===")
    pki_dir = ROOT / "pki"
    ctx = ssl.create_default_context(cafile=str(pki_dir / "ca" / "ca.pem"))
    ctx.load_cert_chain(str(pki_dir / "clients" / "ai_god-f2" / "leaf.pem"), str(pki_dir / "clients" / "ai_god-f2" / "leaf.key"))
    god_tok = (ROOT / "secrets" / "tokens" / "ai_god-f2.token").read_text().strip()
    peers = {h: i for h, i in sorted(inv.items()) if i["role"] == "peer"}

    def check_one(host, info):
        url = f"https://{info['public_ip']}:{FED_PORT}/api/v1/health"
        for _ in range(30):
            try:
                req = urllib.request.Request(url, headers={"X-API-Key": god_tok, "X-Agent-Id": "ai:god-f2"})
                with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
                    body = json.loads(r.read().decode())
                    if r.status == 200 and body.get("status") == "ok" and body.get("federation_enabled"):
                        return f"{host} ({info['region']}, {info['public_ip']}) HEALTH=OK embed={body.get('embedder_ready')} fed={body.get('federation_enabled')} ver={body.get('version')}"
            except Exception:
                pass
            time.sleep(1.5)
        raise RuntimeError(f"Health gate failed for {host} ({url})")

    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as ex:
        futs = [ex.submit(check_one, h, i) for h, i in peers.items()]
        for f in concurrent.futures.as_completed(futs):
            log("  " + f.result())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", default="all", choices=["all", "wait", "pki", "binary", "pg", "peers", "health"])
    args = ap.parse_args()
    inv = json.loads(INV_PATH.read_text())
    t0 = time.time()
    if args.stage in ("all", "wait"):
        stage_wait_ssh(inv)
    if args.stage in ("all", "pki"):
        stage_pki_and_secrets(inv)
    if args.stage in ("all", "binary"):
        stage_binary_and_tls_fanout(inv)
    if args.stage in ("all", "pg"):
        stage_pg19_native(inv)
    if args.stage in ("all", "peers"):
        stage_peers_configure_and_start(inv)
    if args.stage in ("all", "health"):
        stage_health_gate(inv)
    log(f"=== PROVISIONING COMPLETE in {time.time() - t0:.1f}s (stage={args.stage}) ===")


if __name__ == "__main__":
    main()
