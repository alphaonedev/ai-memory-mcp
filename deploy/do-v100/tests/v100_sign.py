#!/usr/bin/env python3
"""Shared RFC 8949 CBOR Ed25519 signing + PoP pubkey binding helper (SSOT for Phase 2 & 3)."""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import struct
import urllib.error
import urllib.parse
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load_or_gen_agent_key(agent_id: str, key_dir: pathlib.Path = pathlib.Path(os.path.join(os.environ.get("DO_V100_WORK_DIR", "./work"), "secrets", "agent-keys"))) -> Ed25519PrivateKey:
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)
    safe = agent_id.replace(":", "_").replace("/", "_")
    kp = key_dir / f"{safe}.ed25519"
    if kp.exists():
        return Ed25519PrivateKey.from_private_bytes(kp.read_bytes())
    sk = Ed25519PrivateKey.generate()
    kp.write_bytes(sk.private_bytes_raw())
    os.chmod(kp, 0o600)
    return sk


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


def sign_bind_challenge(sk: Ed25519PrivateKey, agent_id: str, pubkey_b64: str, nonce: str, expires_at: str) -> str:
    transcript = bytearray(b"ai-memory/bind-pubkey/v1")
    for field in (agent_id, pubkey_b64, nonce, expires_at):
        fb = field.encode("utf-8")
        transcript.extend(struct.pack(">I", len(fb)))
        transcript.extend(fb)
    return base64.urlsafe_b64encode(sk.sign(bytes(transcript))).decode("ascii").rstrip("=")


def sign_memory_payload(sk: Ed25519PrivateKey, agent_id: str, payload: dict) -> dict:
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


def pop_bind_agent(peer_url: str, ctx, headers: dict, agent_id: str, sk: Ed25519PrivateKey, agent_type: str = "ai:glm-5.3-flash") -> tuple[bool, str]:
    def req_j(method, url, body):
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
                raw = r.read().decode("utf-8", errors="replace")
                return r.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, raw

    pub_b64 = base64.urlsafe_b64encode(sk.public_key().public_bytes_raw()).decode("ascii").rstrip("=")
    st_r, b_r = req_j("POST", f"{peer_url}/api/v1/agents",
                      {"agent_id": agent_id, "agent_type": agent_type, "capabilities": ["read", "write"]})
    if st_r not in (200, 201, 202, 409):
        return False, f"reg={st_r}:{str(b_r)[:100]}"
    enc = urllib.parse.quote(agent_id, safe="")
    st_c, b_c = req_j("POST", f"{peer_url}/api/v1/agents/{enc}/pubkey/challenge", {"pubkey_b64": pub_b64})
    if st_c not in (200, 201) or not isinstance(b_c, dict):
        return False, f"reg={st_r} ch={st_c}:{str(b_c)[:100]}"
    nonce = b_c.get("nonce") or b_c.get("nonce_b64")
    expires_at = b_c.get("expires_at")
    proof = sign_bind_challenge(sk, agent_id, pub_b64, nonce, expires_at)
    st_b, b_b = req_j("PUT", f"{peer_url}/api/v1/agents/{enc}/pubkey",
                      {"pubkey_b64": pub_b64, "nonce": nonce, "proof_b64": proof})
    return st_b in (200, 201), f"reg={st_r} ch={st_c} bind={st_b}"
