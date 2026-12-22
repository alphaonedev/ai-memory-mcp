// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import * as http from "node:http";
import type { AddressInfo } from "node:net";

import {
  A2A_RPC_PATH,
  A2A_STREAM_PATH,
  AGENT_CARD_PATH,
  A2aClient,
  A2aRpcError,
  A2aStreamError,
  A2aVerificationError,
  MAX_AGENT_CARD_SIGNATURES,
  MAX_JCS_DEPTH,
  canonicalJcsBytes,
  decodeSseEvent,
  parseJsonNoDuplicates,
  publicAgentCardJcs,
  signAgentCard,
  verifyRawAgentCardJws,
  type AgentCard,
} from "../src/a2a.js";

function b64u(data: Buffer | Uint8Array): string {
  return Buffer.from(data)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function sampleCard(origin = "https://agent.example"): AgentCard {
  return {
    name: "ai-memory",
    description: "Persistent memory for AI agents.",
    version: "1.1.0",
    supportedInterfaces: [
      {
        url: `${origin}/api/v1/a2a`,
        protocolBinding: "JSONRPC",
        protocolVersion: "1.0",
      },
    ],
    capabilities: {
      streaming: false,
      pushNotifications: false,
      extensions: [],
      extendedAgentCard: false,
    },
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "memory-store",
        name: "Memory store",
        description: "Store and recall memories.",
        tags: ["memory"],
      },
    ],
  };
}

function genEd25519() {
  return generateKeyPairSync("ed25519");
}

function signedRawCard(privateKey: ReturnType<typeof genEd25519>["privateKey"], kid = "k-test"): Buffer {
  const card = sampleCard();
  card.signatures = [signAgentCard(card, kid, privateKey)];
  return Buffer.from(JSON.stringify(card), "utf8");
}

describe("a2a JCS and detached-JWS verification", () => {
  const { publicKey: vk, privateKey: sk } = genEd25519();
  const { publicKey: vk2, privateKey: sk2 } = genEd25519();
  const resolveKey = (kid: string) => {
    if (kid === "k-test") return vk;
    if (kid === "k-2") return vk2;
    return null;
  };

  it("verifies valid single- and multi-signature Agent Cards", () => {
    const card = sampleCard();
    card.signatures = [
      signAgentCard(card, "k-test", sk),
      signAgentCard(card, "k-2", sk2),
    ];
    const verified = verifyRawAgentCardJws(Buffer.from(JSON.stringify(card), "utf8"), resolveKey);
    expect(verified.card.name).toBe("ai-memory");
    expect(verified.verifiedKids).toEqual(["k-test", "k-2"]);
  });

  it("accepts raw 32-byte Ed25519 public key material", () => {
    const rawSpki = vk.export({ format: "der", type: "spki" });
    const raw32 = rawSpki.subarray(rawSpki.length - 32);
    const verified = verifyRawAgentCardJws(signedRawCard(sk), (kid) =>
      kid === "k-test" ? raw32 : null,
    );
    expect(verified.verifiedKids).toEqual(["k-test"]);
  });

  it("sorts keys by UTF-16 code units and rejects floats/deep nesting", () => {
    const jcs = canonicalJcsBytes({ "\u{1f600}": 1, "\ue000": 2, b: 3, a: 4 }).toString("utf8");
    expect(jcs).toBe('{"a":4,"b":3,"\u{1f600}":1,"\ue000":2}');
    expect(() => canonicalJcsBytes({ x: 1.5 })).toThrow(A2aVerificationError);
    for (const bad of ['{"x":1.0}', '{"x":1.5}', '{"x":1e2}', '{"x":NaN}', '{"x":Infinity}']) {
      expect(() => parseJsonNoDuplicates(bad)).toThrow(A2aVerificationError);
    }
    const deep = "[".repeat(MAX_JCS_DEPTH + 2) + "]".repeat(MAX_JCS_DEPTH + 2);
    expect(() => parseJsonNoDuplicates(deep)).toThrow(A2aVerificationError);
  });

  it("rejects duplicate JSON keys in body and protected header", () => {
    const raw = signedRawCard(sk).toString("utf8");
    const dupBody = raw.replace('"name":"ai-memory"', '"name":"evil","name":"ai-memory"');
    expect(() => verifyRawAgentCardJws(dupBody, resolveKey)).toThrow(/duplicate JSON key/);

    const card = sampleCard();
    const badProt = b64u(Buffer.from('{"alg":"none","alg":"EdDSA","kid":"k-test"}', "utf8"));
    const payloadJcs = publicAgentCardJcs(card);
    const sigInput = Buffer.from(`${badProt}.${b64u(payloadJcs)}`, "ascii");
    card.signatures = [{ protected: badProt, signature: b64u(cryptoSign(null, sigInput, sk)) }];
    expect(() => verifyRawAgentCardJws(JSON.stringify(card), resolveKey)).toThrow(
      /duplicate JSON key/,
    );
  });

  it("rejects alg:none, jwk, jku, x5u, x5c, x5t, crit, b64, and unprotected headers", () => {
    const card = sampleCard();
    const payloadJcs = publicAgentCardJcs(card);
    const badHeaders = [
      { alg: "none", kid: "k-test" },
      { alg: "HS256", kid: "k-test" },
      { alg: "EdDSA", kid: "k-test", jwk: { kty: "OKP" } },
      { alg: "EdDSA", kid: "k-test", jku: "https://evil.invalid/jwks" },
      { alg: "EdDSA", kid: "k-test", x5u: "https://evil.invalid/cert" },
      { alg: "EdDSA", kid: "k-test", x5c: ["AA=="] },
      { alg: "EdDSA", kid: "k-test", x5t: "abc" },
      { alg: "EdDSA", kid: "k-test", "x5t#S256": "abc" },
      { alg: "EdDSA", kid: "k-test", crit: ["b64"] },
      { alg: "EdDSA", kid: "k-test", b64: false },
    ];
    for (const hdr of badHeaders) {
      const protB64 = b64u(canonicalJcsBytes(hdr));
      const sigInput = Buffer.from(`${protB64}.${b64u(payloadJcs)}`, "ascii");
      const badCard: AgentCard = {
        ...card,
        signatures: [{ protected: protB64, signature: b64u(cryptoSign(null, sigInput, sk)) }],
      };
      expect(() => verifyRawAgentCardJws(JSON.stringify(badCard), resolveKey)).toThrow(
        A2aVerificationError,
      );
    }

    const sig = signAgentCard(card, "k-test", sk);
    for (const hdr of [{ jku: "https://evil.invalid" }, {}, null]) {
      const badCard: AgentCard = { ...card, signatures: [{ ...sig, header: hdr }] };
      expect(() => verifyRawAgentCardJws(JSON.stringify(badCard), resolveKey)).toThrow(
        A2aVerificationError,
      );
    }
  });

  it("rejects non-canonical headers, tampered payloads, duplicate/unknown kids, and allowlist leaks", () => {
    const card = sampleCard();
    const sig = signAgentCard(card, "k-test", sk);

    const unsorted = b64u(Buffer.from('{"kid":"k-test","alg":"EdDSA"}', "utf8"));
    expect(() =>
      verifyRawAgentCardJws(
        JSON.stringify({ ...card, signatures: [{ protected: unsorted, signature: b64u(Buffer.alloc(64)) }] }),
        resolveKey,
      ),
    ).toThrow(A2aVerificationError);

    expect(() =>
      verifyRawAgentCardJws(
        JSON.stringify({ ...card, signatures: [{ protected: `${sig.protected}=`, signature: sig.signature }] }),
        resolveKey,
      ),
    ).toThrow(A2aVerificationError);

    expect(() =>
      verifyRawAgentCardJws(
        JSON.stringify({ ...card, name: "evil", signatures: [sig] }),
        resolveKey,
      ),
    ).toThrow(A2aVerificationError);

    expect(() =>
      verifyRawAgentCardJws(
        JSON.stringify({ ...card, signatures: [sig, sig] }),
        resolveKey,
      ),
    ).toThrow(A2aVerificationError);

    const tooMany = Array.from({ length: MAX_AGENT_CARD_SIGNATURES + 1 }, (_, i) =>
      signAgentCard(card, `k-${i}`, sk),
    );
    expect(() =>
      verifyRawAgentCardJws(JSON.stringify({ ...card, signatures: tooMany }), () => vk),
    ).toThrow(A2aVerificationError);

    expect(() =>
      publicAgentCardJcs({ ...card, documentationUrl: "https://internal.local/docs" }),
    ).toThrow(A2aVerificationError);
    expect(() =>
      publicAgentCardJcs({
        ...card,
        supportedInterfaces: [{ url: "ftp://bad/api/v1/a2a" }],
      }),
    ).toThrow(A2aVerificationError);
  });
});

describe("A2aClient RPC, Agent Card, and SSE push subscriber", () => {
  const { publicKey: vk, privateKey: sk } = genEd25519();
  const cardBytes = signedRawCard(sk);
  let server: http.Server;
  let baseUrl: string;
  let streamCalls = 0;
  let lastEventIds: Array<string | undefined> = [];
  let rpcCalls: Array<{ version: string | undefined; key: string | undefined; method: string }> = [];
  let redirectCard = false;
  let rpcOverride: { status: number; body: Record<string, unknown> } | null = null;

  beforeEach(async () => {
    streamCalls = 0;
    lastEventIds = [];
    rpcCalls = [];
    redirectCard = false;
    rpcOverride = null;
    server = http.createServer((req, res) => {
      const url = req.url ?? "";
      if (req.method === "GET" && url === AGENT_CARD_PATH) {
        if (redirectCard) {
          res.writeHead(302, { Location: "https://evil.invalid/card" });
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(cardBytes);
        return;
      }
      if (req.method === "GET" && url.startsWith(A2A_STREAM_PATH)) {
        streamCalls += 1;
        lastEventIds.push(req.headers["last-event-id"] as string | undefined);
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        if (streamCalls === 1) {
          res.end(
            ': keepalive\n\n' +
              'event: lagged\n' +
              'data: {"min_retained_seq":5}\n\n' +
              'id: 5\n' +
              'event: delivered\n' +
              'data: {"seq":5,"task_id":"t-5","recipient_agent_id":"ai:a","namespace":"ns"}\n\n' +
              'id: 4\n' +
              'event: delivered\n' +
              'data: {"seq":4,"task_id":"t-dup"}\n\n',
          );
        } else {
          res.end(
            'id: 5\n' +
              'event: delivered\n' +
              'data: {"seq":5,"task_id":"t-replay-dup"}\n\n' +
              'id: 6\n' +
              'event: delivered\n' +
              'data: {"seq":6,"task_id":"t-6","recipient_agent_id":"ai:a","namespace":"ns"}\n\n',
          );
        }
        return;
      }
      if (req.method === "POST" && url === A2A_RPC_PATH) {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            id: string;
            method: string;
            params?: { id?: string };
          };
          rpcCalls.push({
            version: req.headers["a2a-version"] as string | undefined,
            key: req.headers["x-api-key"] as string | undefined,
            method: parsed.method,
          });
          if (rpcOverride) {
            res.writeHead(rpcOverride.status, { "Content-Type": "application/json" });
            res.end(JSON.stringify(rpcOverride.body));
            return;
          }
          let result: unknown;
          if (parsed.method === "SendMessage") {
            result = { task: { id: "task-1", status: { state: "submitted" } } };
          } else if (parsed.method === "GetTask") {
            result = { id: parsed.params?.id, status: { state: "completed" } };
          } else if (parsed.method === "CancelTask") {
            result = { id: parsed.params?.id, status: { state: "canceled" } };
          } else if (parsed.method === "SubscribeToTask") {
            result = { id: parsed.params?.id, subscribed: true };
          } else if (parsed.method === "GetExtendedAgentCard") {
            result = { card: { ...sampleCard(), capabilities: { extendedAgentCard: true } } };
          } else {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: parsed.id,
                error: { code: -32601, message: "method not found" },
              }),
            );
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("enforces HTTPS/loopback URL and header hygiene", () => {
    expect(() => new A2aClient({ baseUrl: "http://remote.example.invalid:9077" })).toThrow();
    expect(
      () => new A2aClient({ baseUrl: "https://user:redacted@example.invalid:9077" }),
    ).toThrow();
    expect(
      () => new A2aClient({ baseUrl: "https://example.invalid:9077", apiKey: "bad\r\nkey" }),
    ).toThrow();
  });

  it("fetches and verifies public Agent Card and refuses redirects", async () => {
    const client = new A2aClient({ baseUrl, apiKey: "test-key", agentId: "ai:a" });
    const res = await client.fetchAgentCard({
      resolveKey: (k) => (k === "k-test" ? vk : null),
    });
    expect(res.card.name).toBe("ai-memory");
    expect(res.verifiedKids).toEqual(["k-test"]);
    await expect(client.fetchAgentCard()).rejects.toThrow(/resolveKey/);
    redirectCard = true;
    await expect(client.fetchAgentCard({ resolveKey: () => vk })).rejects.toThrow(/redirect/);
  });

  it("supports all five A2A v1.0.1 JSON-RPC 2.0 methods and error handling", async () => {
    const client = new A2aClient({ baseUrl, apiKey: "test-key", agentId: "ai:a" });
    const sent = await client.sendMessage<{ task: { id: string } }>(
      { role: "user", parts: [{ text: "ping" }] },
      { requestId: "r-1" },
    );
    expect(sent.task.id).toBe("task-1");
    expect((await client.getTask<{ id: string }>("task-1", { historyLength: 2, requestId: "r-2" })).id).toBe("task-1");
    expect((await client.cancelTask<{ status: { state: string } }>("task-1", { requestId: "r-3" })).status.state).toBe("canceled");
    expect((await client.subscribeToTask<{ subscribed: boolean }>("task-1", { requestId: "r-4" })).subscribed).toBe(true);
    expect((await client.getExtendedAgentCard<{ card: AgentCard }>({ requestId: "r-5" })).card.capabilities?.extendedAgentCard).toBe(true);

    for (const c of rpcCalls) {
      expect(c.version).toBe("1.0");
      expect(c.key).toBe("test-key");
    }

    await expect(client.rpc("UnknownMethod", undefined, { requestId: "r-err" })).rejects.toThrow(
      A2aRpcError,
    );
    rpcOverride = { status: 200, body: { jsonrpc: "2.0", id: "wrong-id", result: {} } };
    await expect(client.getTask("task-1", { requestId: "expected-id" })).rejects.toThrow(
      /mismatch/,
    );
  });

  it("resumes SSE with Last-Event-ID, emits lagged, deduplicates seq, and rejects bad ids", async () => {
    const client = new A2aClient({ baseUrl, apiKey: "test-key", agentId: "ai:a" });
    const received = [];
    for await (const evt of client.streamEvents({
      sinceSeq: 1,
      namespace: "ns",
      maxReconnects: 2,
      reconnectDelayMs: 5,
      maxEvents: 3,
    })) {
      received.push(evt);
    }
    expect(received).toHaveLength(3);
    expect(received[0]).toEqual({ type: "lagged", minRetainedSeq: 5 });
    expect(received[1]).toMatchObject({ type: "delivery", seq: 5, taskId: "t-5" });
    expect(received[2]).toMatchObject({ type: "delivery", seq: 6, taskId: "t-6" });
    expect(lastEventIds).toEqual(["1", "5"]);

    expect(() => decodeSseEvent({ id: null, event: "delivered", data: "{}" }, 0)).toThrow(
      A2aStreamError,
    );
    expect(() => decodeSseEvent({ id: "-1", event: "delivered", data: "{}" }, 0)).toThrow(
      A2aStreamError,
    );
  });
});
