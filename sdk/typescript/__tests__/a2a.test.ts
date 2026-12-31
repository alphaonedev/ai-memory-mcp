// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import * as fs from "node:fs";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import * as path from "node:path";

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
  isPlainObject,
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

function generateLoopbackCert(dir: string): { cert: Buffer; key: Buffer } {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ],
    { stdio: "ignore" },
  );
  return { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) };
}

function sampleCard(origin = "https://agent.local.test"): AgentCard {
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

describe("a2a JCS, Ed25519 verify_strict, and detached-JWS verification", () => {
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

  it("rejects small-order torsion points, non-canonical R, and bad scalar S", () => {
    const card = sampleCard();
    const protB64 = b64u(canonicalJcsBytes({ alg: "EdDSA", kid: "k-test" }));
    const oneScalar = Buffer.alloc(32);
    oneScalar[0] = 1;
    const torsionHexes = [
      "0100000000000000000000000000000000000000000000000000000000000000",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0000000000000000000000000000000000000000000000000000000000000080",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ];
    for (const hex of torsionHexes) {
      const badPt = Buffer.from(hex, "hex");
      const badCard = {
        ...card,
        signatures: [{ protected: protB64, signature: b64u(Buffer.concat([badPt, oneScalar])) }],
      };
      expect(() => verifyRawAgentCardJws(JSON.stringify(badCard), resolveKey)).toThrow(
        A2aVerificationError,
      );
      expect(() => verifyRawAgentCardJws(signedRawCard(sk), () => badPt)).toThrow(
        A2aVerificationError,
      );
    }

    const validSig = Buffer.from(signAgentCard(card, "k-test", sk).signature, "base64url");
    const zeroS = Buffer.concat([validSig.subarray(0, 32), Buffer.alloc(32)]);
    expect(() =>
      verifyRawAgentCardJws(
        JSON.stringify({ ...card, signatures: [{ protected: protB64, signature: b64u(zeroS) }] }),
        resolveKey,
      ),
    ).toThrow(A2aVerificationError);
  });

  it("tightens isPlainObject, rejects nulls, extra sig keys, floats, and duplicate keys", () => {
    expect(isPlainObject({})).toBe(true);
    expect(isPlainObject(Object.create(null))).toBe(true);
    expect(isPlainObject(new Date())).toBe(false);
    expect(isPlainObject(/re/)).toBe(false);

    const jcs = canonicalJcsBytes({ "\u{1f600}": 1, "\ue000": 2, b: 3, a: 4 }).toString("utf8");
    expect(jcs).toBe('{"a":4,"b":3,"\u{1f600}":1,"\ue000":2}');
    expect(() => canonicalJcsBytes({ x: 1.5 })).toThrow(A2aVerificationError);
    expect(() => parseJsonNoDuplicates('{"x":1.0}')).toThrow(A2aVerificationError);
    const deep = "[".repeat(MAX_JCS_DEPTH + 2) + "]".repeat(MAX_JCS_DEPTH + 2);
    expect(() => parseJsonNoDuplicates(deep)).toThrow(A2aVerificationError);

    expect(() => publicAgentCardJcs({ ...sampleCard(), description: null })).toThrow(
      A2aVerificationError,
    );
    expect(() =>
      publicAgentCardJcs({
        ...sampleCard(),
        supportedInterfaces: [{ url: "https://agent.local.test///api/v1/a2a" }],
      }),
    ).toThrow(A2aVerificationError);

    const sig = signAgentCard(sampleCard(), "k-test", sk);
    for (const extra of [{ header: {} }, { header: null }, { extra: 1 }]) {
      const badCard = { ...sampleCard(), signatures: [{ ...sig, ...extra }] };
      expect(() => verifyRawAgentCardJws(JSON.stringify(badCard), resolveKey)).toThrow(
        A2aVerificationError,
      );
    }

    const raw = signedRawCard(sk).toString("utf8");
    expect(() =>
      verifyRawAgentCardJws(raw.replace('"name":"ai-memory"', '"name":"evil","name":"ai-memory"'), resolveKey),
    ).toThrow(/duplicate JSON key/);

    const badProt = b64u(Buffer.from('{"alg":"none","alg":"EdDSA","kid":"k-test"}', "utf8"));
    const sigInput = Buffer.from(`${badProt}.${b64u(publicAgentCardJcs(sampleCard()))}`, "ascii");
    expect(() =>
      verifyRawAgentCardJws(
        JSON.stringify({
          ...sampleCard(),
          signatures: [{ protected: badProt, signature: b64u(cryptoSign(null, sigInput, sk)) }],
        }),
        resolveKey,
      ),
    ).toThrow(/duplicate JSON key/);

    const tooMany = Array.from({ length: MAX_AGENT_CARD_SIGNATURES + 1 }, (_, i) =>
      signAgentCard(sampleCard(), `k-${i}`, sk),
    );
    expect(() =>
      verifyRawAgentCardJws(JSON.stringify({ ...sampleCard(), signatures: tooMany }), () => vk),
    ).toThrow(A2aVerificationError);
  });
});

describe("A2aClient HTTPS RPC, Agent Card, and SSE push subscriber", () => {
  const { publicKey: vk, privateKey: sk } = genEd25519();
  const cardBytes = signedRawCard(sk);
  const scratchDir = path.resolve(process.cwd(), "../../.local-runs/ts-a2a-tests");
  let caCert: Buffer;
  let serverKey: Buffer;
  let server: https.Server;
  let baseUrl: string;
  let streamCalls = 0;
  let lastEventIds: Array<string | undefined> = [];
  let redirectCard = false;
  let rpcOverride: { status: number; body: Record<string, unknown> } | null = null;

  beforeAll(() => {
    const pair = generateLoopbackCert(scratchDir);
    caCert = pair.cert;
    serverKey = pair.key;
  });

  afterAll(() => {
    fs.rmSync(scratchDir, { recursive: true, force: true });
  });

  beforeEach(async () => {
    streamCalls = 0;
    lastEventIds = [];
    redirectCard = false;
    rpcOverride = null;
    server = https.createServer({ key: serverKey, cert: caCert, minVersion: "TLSv1.2" }, (req, res) => {
      const url = req.url ?? "";
      if (req.method === "GET" && url === AGENT_CARD_PATH) {
        if (redirectCard) {
          res.writeHead(302, { Location: "https://evil.local.test/card" });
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
              'id: 5\n' +
              'event: delivered\n' +
              'data: {"seq":5,"task_id":"t-dup"}\n\n',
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
          if (rpcOverride) {
            res.writeHead(rpcOverride.status, { "Content-Type": "application/json" });
            res.end(JSON.stringify(rpcOverride.body));
            return;
          }
          let result: unknown;
          if (parsed.method === "SendMessage") result = { task: { id: "task-1" } };
          else if (parsed.method === "GetTask") result = { id: parsed.params?.id };
          else if (parsed.method === "ListTasks") result = { tasks: [{ id: "task-1" }] };
          else if (parsed.method === "CancelTask") result = { id: parsed.params?.id, status: { state: "canceled" } };
          else if (parsed.method === "SubscribeToTask") result = { id: parsed.params?.id, subscribed: true };
          else if (parsed.method === "GetExtendedAgentCard") {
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
    baseUrl = `https://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("validates TLS caCert and extraHeaders strictly", () => {
    expect(() => new A2aClient({ baseUrl, caCert: "   " })).toThrow(/empty/);
    expect(
      () => new A2aClient({ baseUrl, extraHeaders: { Host: "evil.local.test" } }),
    ).toThrow(/reserved/);
    expect(
      () => new A2aClient({ baseUrl, extraHeaders: { "Bad Header": "v" } }),
    ).toThrow(/invalid HTTP header/);
    expect(
      () => new A2aClient({ baseUrl, extraHeaders: { "X-Ok": "bad\x00val" } }),
    ).toThrow(/control/);
  });

  it("fetches verified Agent Card over HTTPS and refuses redirects", async () => {
    const client = new A2aClient({ baseUrl, apiKey: "sample-key-alpha", agentId: "ai:a", caCert });
    const res = await client.fetchAgentCard({
      resolveKey: (k) => (k === "k-test" ? vk : null),
    });
    expect(res.card.name).toBe("ai-memory");
    expect(res.verifiedKids).toEqual(["k-test"]);
    redirectCard = true;
    await expect(client.fetchAgentCard({ resolveKey: () => vk })).rejects.toThrow(/redirect/);
  });

  it("supports all six A2A v1.0.1 RPC methods and strict envelope checks", async () => {
    const client = new A2aClient({ baseUrl, apiKey: "sample-key-alpha", agentId: "ai:a", caCert });
    expect((await client.sendMessage<{ task: { id: string } }>({ role: "user", parts: [{ text: "hi" }] }, { requestId: "r-1" })).task.id).toBe("task-1");
    expect((await client.getTask<{ id: string }>("task-1", { requestId: "r-2" })).id).toBe("task-1");
    expect((await client.listTasks<{ tasks: Array<{ id: string }> }>({ pageSize: 5, requestId: "r-2b" })).tasks).toHaveLength(1);
    expect((await client.cancelTask<{ status: { state: string } }>("task-1", { requestId: "r-3" })).status.state).toBe("canceled");
    expect((await client.subscribeToTask<{ subscribed: boolean }>("task-1", { requestId: "r-4" })).subscribed).toBe(true);
    expect((await client.getExtendedAgentCard<{ card: AgentCard }>({ requestId: "r-5" })).card.capabilities?.extendedAgentCard).toBe(true);

    rpcOverride = { status: 200, body: { id: "r-b1", result: {} } };
    await expect(client.getTask("task-1", { requestId: "r-b1" })).rejects.toThrow(/jsonrpc/);
    rpcOverride = { status: 200, body: { jsonrpc: "2.0", id: "r-b2" } };
    await expect(client.getTask("task-1", { requestId: "r-b2" })).rejects.toThrow(/result/);
    rpcOverride = { status: 200, body: { jsonrpc: "2.0", id: "r-b3", error: { code: "bad", message: "boom" } } };
    await expect(client.getTask("task-1", { requestId: "r-b3" })).rejects.toThrow(A2aRpcError);
  });

  it("resumes SSE over HTTPS, advances lagged cursor, and rejects seq rollback", async () => {
    const client = new A2aClient({ baseUrl, apiKey: "sample-key-alpha", agentId: "ai:a", caCert });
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

    const lagged = decodeSseEvent({ id: null, event: "lagged", data: '{"min_retained_seq":10}' }, 1);
    expect(lagged.lastSeq).toBe(9);
    expect(() => decodeSseEvent({ id: "4", event: "delivered", data: "{}" }, 5)).toThrow(
      A2aStreamError,
    );
    expect(() => decodeSseEvent({ id: "+5", event: "delivered", data: "{}" }, 0)).toThrow(
      A2aStreamError,
    );
  });
});
