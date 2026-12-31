// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/**
 * Integration tests for `AiMemoryClient`.
 *
 * These tests hit a real ai-memory daemon at `AI_MEMORY_TEST_URL`
 * (default `https://localhost:9077`). The entire block is skipped unless
 * `AI_MEMORY_TEST_DAEMON=1` is set, so CI without a daemon stays green.
 *
 * Start a daemon for local testing:
 *
 * ```bash
 * AI_MEMORY_NO_CONFIG=1 cargo run -- daemon --port 9077
 * AI_MEMORY_TEST_DAEMON=1 npm test
 * ```
 */

import { AiMemoryClient, connectOptions } from "../src/client.js";
import { AgentSigningKey } from "../src/attestation.js";
import { ValidationError, NotFoundError } from "../src/errors.js";
import type { Memory } from "../src/types.js";

const BASE_URL = process.env.AI_MEMORY_TEST_URL ?? "https://localhost:9077";
const DAEMON_ENABLED = process.env.AI_MEMORY_TEST_DAEMON === "1";
const describeIntegration = DAEMON_ENABLED ? describe : describe.skip;

// ---------------------------------------------------------------------------
// Pure unit tests — always run. Do not require a daemon.
// ---------------------------------------------------------------------------

// The webhook-HMAC tests moved to __tests__/webhooks.test.ts (#2455). The
// version that lived here built its expected signature with `signWebhookBody`
// — the SAME construction the verifier used — so it asserted the module
// agreed with itself and stayed green while the SDK could not verify a single
// genuine delivery. The replacement asserts against a fixture emitted by the
// RUST signer.

// ---------------------------------------------------------------------------
// #2834 — the `Memory` interface types all 32 server-side fields. This is a
// typing-completeness assertion, not a data-loss fix: the v0.7.0+ fields
// already survived a round trip via structural typing before they were
// declared. The `Memory`-typed object literals below only compile if every
// field is declared with the expected type; the runtime asserts read-back.
// ---------------------------------------------------------------------------
describe("Memory typed fields (#2834)", () => {
  test("all v0.7.0+ fields read back through the typed interface", () => {
    const m: Memory = {
      id: "abc",
      tier: "long",
      namespace: "global",
      title: "t",
      content: "c",
      tags: ["x"],
      priority: 7,
      confidence: 0.8,
      source: "api",
      access_count: 3,
      created_at: "2026-04-19T00:00:00Z",
      updated_at: "2026-04-19T00:00:00Z",
      last_accessed_at: "2026-04-19T01:00:00Z",
      expires_at: "2026-04-26T00:00:00Z",
      metadata: { agent_id: "alice" },
      reflection_depth: 2,
      memory_kind: "reflection",
      entity_id: "ent-1",
      persona_version: 4,
      citations: [{ uri: "doc:1", accessed_at: "2026-04-19T00:00:00Z" }],
      source_uri: "doc:1",
      source_span: { start: 0, end: 10 },
      confidence_source: "auto_derived",
      confidence_signals: { source_age_days: 1.5 },
      confidence_decayed_at: "2026-04-20T00:00:00Z",
      version: 3,
      lifecycle_state: "open",
      cid: "b3:deadbeef",
      valid_from: "2026-04-01T00:00:00Z",
      valid_until: "2026-05-01T00:00:00Z",
      authority_origin: "verified_evidence",
      falsifiers: [
        {
          condition: "p99 latency exceeds 25ms",
          evidence_kind: "benchmark",
          check_uri: "https://ci.example.invalid/bench",
          status: "active",
          source_ref: "git:abc1234",
        },
      ],
    };
    expect(m.reflection_depth).toBe(2);
    expect(m.memory_kind).toBe("reflection");
    expect(m.version).toBe(3);
    expect(m.lifecycle_state).toBe("open");
    expect(m.cid).toBe("b3:deadbeef");
    expect(m.source_span).toEqual({ start: 0, end: 10 });
    expect(m.valid_until).toBe("2026-05-01T00:00:00Z");
    expect(m.authority_origin).toBe("verified_evidence");
    expect(m.falsifiers).toHaveLength(1);
    expect(m.falsifiers?.[0]?.source_ref).toBe("git:abc1234");
  });

  test("a legacy row without the v0.7.0+ fields still type-checks", () => {
    // An OLDER daemon omits the added columns; the interface's optional fields
    // keep this assignable.
    const legacy: Memory = {
      id: "abc",
      tier: "mid",
      namespace: "global",
      title: "t",
      content: "c",
      tags: [],
      priority: 5,
      confidence: 1.0,
      source: "api",
      access_count: 0,
      created_at: "2026-04-19T00:00:00Z",
      updated_at: "2026-04-19T00:00:00Z",
      metadata: {},
    };
    expect(legacy.version).toBeUndefined();
    expect(legacy.cid).toBeUndefined();
  });
});

describe("caCert trust anchor (#3782)", () => {
  // Every daemon listener serves TLS since #3705/#3709, and a zero-config
  // daemon's leaf is issued by the local CA it wrote to
  // `<key_dir>/tls/local-ca.pem` — no public root signs it. `caCert` is the
  // option that pins it. These assert the option reaches undici's connector
  // build options (where `ca` is a TLS `ConnectionOptions` field), that it is
  // ABSENT by default, and that it can never be a silent no-op.
  const PEM = "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n";

  test("no caCert leaves the connector untouched", () => {
    // `{}` and not `{ connect: { ca: undefined } }`: the latter would replace
    // undici's default connector build options with a ca-less object.
    expect(connectOptions(undefined)).toEqual({});
  });

  test("a PEM string becomes the connector's `ca`", () => {
    expect(connectOptions(PEM)).toEqual({ connect: { ca: PEM } });
  });

  test("an array of PEMs is passed through (a chain / several anchors)", () => {
    expect(connectOptions([PEM, PEM])).toEqual({ connect: { ca: [PEM, PEM] } });
  });

  test("an EMPTY caCert is refused rather than silently trusting nothing", () => {
    expect(() => connectOptions("")).toThrow(/non-empty PEM/);
    expect(() => connectOptions([])).toThrow(/non-empty PEM/);
  });

  test("the constructor accepts caCert and still serves requests", async () => {
    const fetchImpl = jest.fn(async () =>
      new Response(JSON.stringify({ status: "ok" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    const c = new AiMemoryClient(
      { baseUrl: "https://localhost:9077", caCert: PEM },
      fetchImpl as never,
    );
    await expect(c.health()).resolves.toEqual({ status: "ok" });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});

describe("AiMemoryClient constructor", () => {
  test("requires baseUrl", () => {
    expect(() => new AiMemoryClient({ baseUrl: "" })).toThrow();
  });

  test("strips trailing slash", () => {
    const c = new AiMemoryClient({ baseUrl: "https://localhost:9077/" });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((c as any).baseUrl).toBe("https://localhost:9077");
  });

  test("strips multiple trailing slashes; leaves a slash-free URL unchanged (#3592)", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const base = (url: string) => (new AiMemoryClient({ baseUrl: url }) as any).baseUrl;
    expect(base("https://host:port/")).toBe("https://host:port");
    expect(base("https://host:port")).toBe("https://host:port");
    expect(base("https://host:port///")).toBe("https://host:port");
    expect(base("https://localhost:9077/api/v1/")).toBe(
      "https://localhost:9077/api/v1",
    );
    expect(base("https://localhost:9077//v1")).toBe("https://localhost:9077//v1");
  });

  test("trailing-slash trim is linear on a 100k-slash input (#3592)", () => {
    const prefix = "https://host:port";
    const input = `${prefix}${"/".repeat(100_000)}`;
    const started = process.hrtime.bigint();
    const c = new AiMemoryClient({ baseUrl: input });
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((c as any).baseUrl).toBe(prefix);
    expect(elapsedMs).toBeLessThan(1000);
  });
});

describe("AiMemoryClient bind proof-of-possession (#3464)", () => {
  test("encodes a SPIFFE id and performs challenge-sign-bind in order", async () => {
    const seen: Array<{ url: string; method: string; body: unknown }> = [];
    const fetchImpl = async (url: unknown, init: { method?: string; body?: string }) => {
      const method = init.method ?? "GET";
      seen.push({
        url: String(url),
        method,
        body: init.body === undefined ? undefined : JSON.parse(init.body),
      });
      const json =
        method === "POST"
          ? {
              nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
              expires_at: "2099-01-01T00:00:00Z",
              transcript_b64: "unused-by-client",
            }
          : { bound: true, agent_id: "spiffe://example.org/ns/prod" };
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        json: async () => json,
        text: async () => JSON.stringify(json),
      };
    };
    const client = new AiMemoryClient(
      { baseUrl: "https://localhost:9077" },
      fetchImpl as never,
    );
    const key = AgentSigningKey.fromSeed(
      Buffer.from(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "hex",
      ),
    );

    await expect(
      client.bindAgentPubkey("spiffe://example.org/ns/prod", key),
    ).resolves.toEqual({
      bound: true,
      agent_id: "spiffe://example.org/ns/prod",
    });

    const encoded = "spiffe%3A%2F%2Fexample.org%2Fns%2Fprod";
    expect(seen).toEqual([
      {
        url: `https://localhost:9077/api/v1/agents/${encoded}/pubkey/challenge`,
        method: "POST",
        body: { pubkey_b64: "_FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU" },
      },
      {
        url: `https://localhost:9077/api/v1/agents/${encoded}/pubkey`,
        method: "PUT",
        body: {
          pubkey_b64: "_FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU",
          nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
          proof_b64:
            "BaTpj_PpEXMkobgeJYpbS3ypihTrnYEdATwCkrTfUaGd67fpbl0vsAZSWX1YuMO1Hd0Cd_ew6YW7-QLckweqCA",
        },
      },
    ]);
  });
});

describe("v1.0.0 wire contract (#3331)", () => {
  const memory = { id: "m1", tier: "mid", namespace: "global", title: "t", content: "c", tags: [], priority: 5, confidence: 1, source: "api", access_count: 0, created_at: "2026-09-01T00:00:00Z", updated_at: "2026-09-01T00:00:00Z", metadata: {} };

  function clientWith(response: unknown, capture?: (url: string, init: any) => void) {
    const fetchImpl = async (url: any, init: any) => {
      capture?.(String(url), init);
      return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => response, text: async () => JSON.stringify(response) } as any;
    };
    return new AiMemoryClient({ baseUrl: BASE_URL }, fetchImpl as any);
  }

  test("get returns the memory-and-links envelope", async () => {
    const detail = await clientWith({ memory, links: [] }).get("m1");
    expect(detail.memory.id).toBe("m1");
    expect(detail.links).toEqual([]);
  });

  test("notify sends and types daemon field names", async () => {
    let body = "";
    const result = await clientWith({ id: "n1", from: "ai:a", to: "ai:b", namespace: "_inbox/ai:b", tier: "short", delivered_at: "2026-09-04T00:00:00Z" }, (_url, init) => { body = String(init.body); }).notify({ target_agent_id: "ai:b", title: "hello", payload: "unit-of-work" });
    expect(JSON.parse(body).target_agent_id).toBe("ai:b");
    expect(result.to).toBe("ai:b");
    expect(result.tier).toBe("short");
  });

  test("inbox sends the canonical unread filter", async () => {
    let requestedUrl = "";
    const result = await clientWith({ agent_id: "ai:b", namespace: "_inbox/ai:b", messages: [], count: 0, unread_count: 0, unread_only: true }, (url) => { requestedUrl = url; }).inbox({ unread_only: true, limit: 20 });
    expect(new URL(requestedUrl).searchParams.get("unread_only")).toBe("true");
    expect(result.unread_count).toBe(0);
  });

  test("stats exposes total_memories", async () => {
    const stats = await clientWith({ total_memories: 2, by_tier: [], by_namespace: [], expiring_soon: 0, links_count: 0, db_size_bytes: 1, live: 2, expired_pending_gc: 0, storage_backend: "postgres" }).stats();
    expect(stats.total_memories).toBe(2);
  });

  test("forget keeps its JSON body", async () => {
    let body = "";
    await clientWith({ deleted: 1 }, (_url, init) => { body = String(init.body); }).forget({ namespace: "global" });
    expect(JSON.parse(body)).toEqual({ namespace: "global" });
  });
});

// ---------------------------------------------------------------------------
// C-20 (3x7 claims register, 2026-08-01) — the daemon registers `delete` on
// the COLLECTION path `/api/v1/subscriptions` only; the id rides the query
// string (`UnsubscribeQuery` in `src/handlers/subscriptions.rs`). The SDK used
// to send `DELETE /api/v1/subscriptions/:id`, which matches no route — so
// webhook teardown appeared to fail safe while the decommissioned endpoint
// kept receiving signed deliveries indefinitely.
//
// Offline: the client takes an injectable fetch as its second constructor arg,
// so this asserts the URL the SDK builds without needing a daemon.
// ---------------------------------------------------------------------------

describe("AiMemoryClient.unsubscribe URL shape (C-20)", () => {
  function captureUrl(): {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    fetchImpl: any;
    seen: () => string;
  } {
    let captured = "";
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const fetchImpl = async (url: any, _init: any) => {
      captured = String(url);
      return {
        ok: true,
        status: 200,
        headers: { get: () => "application/json" },
        json: async () => ({ deleted: true }),
        text: async () => '{"deleted":true}',
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any;
    };
    return { fetchImpl, seen: () => captured };
  }

  test("targets the collection path with ?id=<id>", async () => {
    const { fetchImpl, seen } = captureUrl();
    const client = new AiMemoryClient(
      { baseUrl: "https://localhost:9077" },
      fetchImpl,
    );

    const res = await client.unsubscribe("sub-abc-123");
    expect(res).toEqual({ deleted: true });

    const url = new URL(seen());
    // The registered route is the bare collection path.
    expect(url.pathname).toBe("/api/v1/subscriptions");
    // The id is a query parameter, not a path segment.
    expect(url.searchParams.get("id")).toBe("sub-abc-123");
    // Guard the exact regression: no `/api/v1/subscriptions/<id>` form.
    expect(seen()).not.toContain("/api/v1/subscriptions/");
  });
});

// ---------------------------------------------------------------------------
// #2646 — `storeBulk` posted `{ memories }` (an OBJECT wrapper) at a handler
// that is `Json<Vec<CreateMemory>>` (a BARE ARRAY), so every call was dead on
// arrival; and it typed a `{ created: Memory[]; count }` response the daemon
// has never emitted. This offline test pins BOTH: the request body is an
// array, and a representative `BulkCreateResponse` envelope (including a
// rejected row) parses through.
// ---------------------------------------------------------------------------

describe("AiMemoryClient.storeBulk wire shape (#2646)", () => {
  function capture(responseBody: unknown, status = 207): {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    fetchImpl: any;
    seenBody: () => string;
  } {
    let body = "";
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const fetchImpl = async (_url: any, init: any) => {
      body = String(init?.body ?? "");
      return {
        ok: status >= 200 && status < 300,
        status,
        headers: { get: () => "application/json" },
        json: async () => responseBody,
        text: async () => JSON.stringify(responseBody),
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any;
    };
    return { fetchImpl, seenBody: () => body };
  }

  test("sends a BARE ARRAY body, never an object wrapper", async () => {
    const envelope = {
      durability_class: "local-only",
      fsync: "per-checkpoint",
      sent: 2,
      created: 2,
      updated: 0,
      deduped: 0,
      rejected: 0,
      errors: [],
      pending: [],
    };
    const { fetchImpl, seenBody } = capture(envelope, 200);
    const client = new AiMemoryClient(
      { baseUrl: "https://localhost:9077" },
      fetchImpl,
    );

    await client.storeBulk([
      { title: "a", content: "one" },
      { title: "b", content: "two" },
    ]);

    const parsed = JSON.parse(seenBody());
    // The daemon's `Json<Vec<CreateMemory>>` extractor requires a top-level
    // array; the pre-#2646 `{ memories: [...] }` wrapper 400s outright.
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toMatchObject({ title: "a", content: "one" });
  });

  test("parses the ledger envelope including a rejected row (207)", async () => {
    const envelope = {
      durability_class: "local-only",
      fsync: "per-checkpoint",
      sent: 4,
      created: 1,
      updated: 1,
      deduped: 1,
      rejected: 1,
      errors: [
        {
          index: 2,
          code: "CONFLICT",
          error: "conflict: already exists",
          existing_id: "row-abc",
        },
      ],
      deduped_rows: [{ index: 0, superseded_by: 1 }],
      updated_rows: [{ index: 3, superseded_by: "row-xyz" }],
      pending: [],
      warnings: ["quorum replication deferred"],
    };
    const { fetchImpl } = capture(envelope, 207);
    const client = new AiMemoryClient(
      { baseUrl: "https://localhost:9077" },
      fetchImpl,
    );

    const res = await client.storeBulk([
      { title: "a", content: "one" },
      { title: "b", content: "two" },
      { title: "c", content: "three" },
      { title: "d", content: "four" },
    ]);

    // Reconciliation identity the module docs promise.
    expect(res.created + res.updated + res.deduped + res.rejected + res.pending.length).toBe(
      res.sent,
    );
    expect(res.rejected).toBe(1);
    expect(res.errors[0]).toMatchObject({ index: 2, code: "CONFLICT", existing_id: "row-abc" });
    expect(res.deduped_rows).toEqual([{ index: 0, superseded_by: 1 }]);
    expect(res.updated_rows).toEqual([{ index: 3, superseded_by: "row-xyz" }]);
    expect(res.warnings).toEqual(["quorum replication deferred"]);
  });
});

// ---------------------------------------------------------------------------
// Live integration tests — opt-in via AI_MEMORY_TEST_DAEMON=1.
// ---------------------------------------------------------------------------

describeIntegration("AiMemoryClient (live daemon)", () => {
  const client = new AiMemoryClient({
    baseUrl: BASE_URL,
    apiKey: process.env.AI_MEMORY_TEST_API_KEY,
    agentId: "sdk-test-agent",
  });

  let createdId: string | undefined;

  test("health", async () => {
    const h = await client.health();
    expect(["ok", "error"]).toContain(h.status);
  });

  test("store + get + delete round-trip", async () => {
    const created = await client.store({
      title: `sdk-test-${Date.now()}`,
      content: "integration test memory",
      tier: "short",
      namespace: "sdk-tests",
      tags: ["sdk", "test"],
    });
    expect(created.id).toBeDefined();
    createdId = created.id;

    const fetched = await client.get(created.id);
    expect(fetched.memory.id).toBe(created.id);
    expect(fetched.memory.title).toBe(created.title);

    const del = await client.delete(created.id);
    expect(del.deleted).toBe(true);
    createdId = undefined;
  });

  test("validation error maps to ValidationError", async () => {
    await expect(
      client.store({ title: "", content: "empty title fails" }),
    ).rejects.toBeInstanceOf(ValidationError);
  });

  test("not found maps to NotFoundError", async () => {
    await expect(client.get("does-not-exist-xyz")).rejects.toBeInstanceOf(
      NotFoundError,
    );
  });

  test("recall returns scored results", async () => {
    const stored = await client.store({
      title: "recall test fixture",
      content: "the quick brown fox jumps over the lazy dog",
      namespace: "sdk-tests",
    });
    try {
      const r = await client.recall({
        context: "quick fox",
        namespace: "sdk-tests",
        limit: 5,
      });
      expect(Array.isArray(r.memories)).toBe(true);
      expect(typeof r.tokens_used).toBe("number");
    } finally {
      await client.delete(stored.id);
    }
  });

  test("search", async () => {
    const r = await client.search({ q: "test", namespace: "sdk-tests", limit: 5 });
    expect(Array.isArray(r.results)).toBe(true);
    expect(r.query).toBe("test");
  });

  test("stats", async () => {
    const s = await client.stats();
    expect(typeof s.total_memories).toBe("number");
    expect(Array.isArray(s.by_tier)).toBe(true);
  });

  afterAll(async () => {
    if (createdId) {
      try {
        await client.delete(createdId);
      } catch {
        // best-effort
      }
    }
  });
});
