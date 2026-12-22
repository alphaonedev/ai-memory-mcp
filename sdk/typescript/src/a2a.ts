// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/**
 * Google/LF A2A v1.0.1 HTTP client and resumable SSE push subscriber
 * (`#10813` Wave 3A). Re-exports JCS/JWS helpers from `./a2a_jws.js`.
 *
 * Lives in the `./a2a` subpath (alongside `./webhooks` and `./wake`) so
 * browser builds do not pull in `node:crypto`, `node:http`, or `node:https`.
 */

import { randomUUID } from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";

import {
  A2A_RPC_PATH,
  A2aVerificationError,
  isPlainObject,
  parseJsonNoDuplicates,
  verifyRawAgentCardJws,
  type AgentCard,
  type KeyResolver,
} from "./a2a_jws.js";

export * from "./a2a_jws.js";

export const A2A_STREAM_PATH = "/api/v1/a2a/stream";
export const AGENT_CARD_PATH = "/.well-known/agent-card.json";
export const A2A_VERSION_HEADER = "A2A-Version";
export const A2A_VERSION = "1.0";
export const LAST_EVENT_ID_HEADER = "Last-Event-ID";
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const MAX_SSE_FRAME_BYTES = 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 30_000;

const RFC9110_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const FORBIDDEN_EXTRA_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "x-api-key",
  "authorization",
  "a2a-version",
  "last-event-id",
  "content-type",
  "accept",
]);

export interface A2aDeliveryEvent {
  type: "delivery";
  seq: number;
  eventKind: string;
  taskId: string | null;
  recipientAgentId: string | null;
  namespace: string | null;
  raw: Record<string, unknown>;
}

export interface A2aLaggedEvent {
  type: "lagged";
  minRetainedSeq: number;
}

export type A2aStreamEvent = A2aDeliveryEvent | A2aLaggedEvent;

export class A2aRpcError extends Error {
  public readonly code: number;
  public readonly data?: unknown;
  public readonly statusCode?: number;

  constructor(
    message: string,
    opts: { code: number; data?: unknown; statusCode?: number },
  ) {
    super(message);
    this.name = "A2aRpcError";
    this.code = opts.code;
    this.data = opts.data;
    this.statusCode = opts.statusCode;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class A2aStreamError extends Error {
  public readonly statusCode?: number;

  constructor(message: string, opts?: { statusCode?: number }) {
    super(message);
    this.name = "A2aStreamError";
    this.statusCode = opts?.statusCode;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower === "::1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(lower)
  );
}

function validateBaseUrl(baseUrl: string): URL {
  const parsed = new URL(baseUrl.trim());
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("embedded credentials in baseUrl are forbidden");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new Error("baseUrl must not include query or fragment components");
  }
  if (parsed.protocol === "https:" && parsed.hostname !== "") return parsed;
  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) return parsed;
  throw new Error(
    `insecure or unsupported baseUrl ${JSON.stringify(baseUrl)}: use https:// (plaintext http:// is allowed on loopback hosts only)`,
  );
}

function validateHeaderName(name: string): string {
  if (typeof name !== "string" || !RFC9110_TOKEN_RE.test(name)) {
    throw new Error(`invalid HTTP header name ${JSON.stringify(name)}`);
  }
  if (FORBIDDEN_EXTRA_HEADERS.has(name.toLowerCase())) {
    throw new Error(`extraHeaders must not override reserved header ${JSON.stringify(name)}`);
  }
  return name;
}

function validateHeaderValue(name: string, value: string): string {
  if (typeof value !== "string") {
    throw new Error(`header ${JSON.stringify(name)} value must be a string`);
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error(`header ${JSON.stringify(name)} must not contain control characters or NUL`);
    }
  }
  return value;
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === "/") end -= 1;
  return end === value.length ? value : value.slice(0, end);
}

function parseSseFrame(lines: string[]): { id: string | null; event: string; data: string } | null {
  let id: string | null = null;
  let event = "message";
  const dataLines: string[] = [];
  for (const raw of lines) {
    if (!raw || raw.startsWith(":")) continue;
    const colon = raw.indexOf(":");
    let field: string;
    let value: string;
    if (colon >= 0) {
      field = raw.slice(0, colon);
      value = raw.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
    } else {
      field = raw;
      value = "";
    }
    if (field === "id") id = value;
    else if (field === "event") event = value;
    else if (field === "data") dataLines.push(value);
  }
  if (dataLines.length === 0 && event === "message" && id === null) return null;
  return { id, event, data: dataLines.join("\n") };
}

export function decodeSseEvent(
  frame: { id: string | null; event: string; data: string },
  lastSeq: number,
): { event: A2aStreamEvent | null; lastSeq: number } {
  if (frame.event === "lagged") {
    let payload: unknown = {};
    if (frame.data) {
      try {
        payload = JSON.parse(frame.data);
      } catch (err) {
        throw new A2aStreamError(`invalid lagged SSE JSON payload: ${String(err)}`);
      }
    }
    if (!isPlainObject(payload)) {
      throw new A2aStreamError("lagged SSE payload must be a JSON object");
    }
    const minSeq = payload.min_retained_seq ?? 0;
    if (typeof minSeq !== "number" || !Number.isInteger(minSeq) || minSeq < 0) {
      throw new A2aStreamError("lagged SSE min_retained_seq must be a non-negative integer");
    }
    const nextCursor = Math.max(lastSeq, Math.max(0, minSeq - 1));
    return { event: { type: "lagged", minRetainedSeq: minSeq }, lastSeq: nextCursor };
  }

  if (frame.id === null || !/^[0-9]+$/.test(frame.id.trim())) {
    throw new A2aStreamError(`delivery SSE id must be ASCII digits: ${String(frame.id)}`);
  }
  const seq = Number(frame.id.trim());
  if (!Number.isSafeInteger(seq)) {
    throw new A2aStreamError(`delivery SSE id exceeds safe integer range: ${frame.id}`);
  }
  if (seq < lastSeq) {
    throw new A2aStreamError(`non-monotonic SSE seq rollback: ${seq} < ${lastSeq}`);
  }
  if (seq === lastSeq) {
    return { event: null, lastSeq };
  }
  let raw: unknown = {};
  if (frame.data) {
    try {
      raw = JSON.parse(frame.data);
    } catch (err) {
      throw new A2aStreamError(`invalid delivery SSE JSON payload: ${String(err)}`);
    }
  }
  if (!isPlainObject(raw)) {
    throw new A2aStreamError("delivery SSE payload must be a JSON object");
  }
  return {
    event: {
      type: "delivery",
      seq,
      eventKind: frame.event,
      taskId: typeof raw.task_id === "string" ? raw.task_id : null,
      recipientAgentId:
        typeof raw.recipient_agent_id === "string" ? raw.recipient_agent_id : null,
      namespace: typeof raw.namespace === "string" ? raw.namespace : null,
      raw,
    },
    lastSeq: seq,
  };
}

export interface A2aClientOptions {
  baseUrl: string;
  apiKey?: string;
  bearerToken?: string;
  agentId?: string;
  caCert?: string | Buffer;
  timeoutMs?: number;
  extraHeaders?: Record<string, string>;
}

export interface StreamEventsOptions {
  sinceSeq?: number;
  namespace?: string;
  maxReconnects?: number;
  reconnectDelayMs?: number;
  maxEvents?: number;
  signal?: AbortSignal;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class A2aClient {
  private readonly baseUrl: URL;
  private readonly basePrefix: string;
  private readonly headers: Record<string, string>;
  private readonly caCert?: string | Buffer;
  private readonly timeoutMs: number;
  private readonly httpsAgent?: https.Agent;

  constructor(opts: A2aClientOptions) {
    this.baseUrl = validateBaseUrl(opts.baseUrl);
    this.basePrefix = trimTrailingSlashes(this.baseUrl.pathname);
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

    if (opts.caCert !== undefined) {
      const caStr =
        typeof opts.caCert === "string"
          ? opts.caCert.trim()
          : Buffer.from(opts.caCert).toString("utf8").trim();
      if (caStr.length === 0) {
        throw new Error("caCert must not be empty");
      }
      this.caCert = opts.caCert;
    }

    if (this.baseUrl.protocol === "https:") {
      this.httpsAgent = new https.Agent({
        keepAlive: false,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
        ...(this.caCert !== undefined ? { ca: this.caCert } : {}),
      });
    }

    if (opts.apiKey && opts.bearerToken) {
      throw new Error("pass either apiKey or bearerToken, not both");
    }
    const headers: Record<string, string> = {};
    if (opts.apiKey) {
      headers["X-API-Key"] = validateHeaderValue("X-API-Key", opts.apiKey);
    }
    if (opts.bearerToken) {
      headers["Authorization"] = validateHeaderValue(
        "Authorization",
        `Bearer ${opts.bearerToken}`,
      );
    }
    if (opts.agentId) {
      headers["X-Agent-Id"] = validateHeaderValue("X-Agent-Id", opts.agentId);
    }
    if (opts.extraHeaders) {
      for (const [k, v] of Object.entries(opts.extraHeaders)) {
        headers[validateHeaderName(k)] = validateHeaderValue(k, v);
      }
    }
    this.headers = headers;
  }

  private joinPath(route: string): string {
    if (!route.startsWith("/") || route.startsWith("//")) {
      throw new Error(`route must be a single-slash path: ${JSON.stringify(route)}`);
    }
    const joined = `${this.basePrefix}${route}`;
    if (this.basePrefix && !joined.startsWith(`${this.basePrefix}/`)) {
      throw new Error("joined path escaped baseUrl prefix");
    }
    return joined;
  }

  private buildRequestOptions(
    method: "GET" | "POST",
    path: string,
    headers: Record<string, string>,
  ): https.RequestOptions {
    const isHttps = this.baseUrl.protocol === "https:";
    return {
      protocol: this.baseUrl.protocol,
      hostname: this.baseUrl.hostname.replace(/^\[|\]$/g, ""),
      port: this.baseUrl.port ? Number(this.baseUrl.port) : isHttps ? 443 : 80,
      path,
      method,
      headers,
      timeout: this.timeoutMs,
      agent: isHttps ? this.httpsAgent : false,
      ...(isHttps
        ? {
            rejectUnauthorized: true,
            minVersion: "TLSv1.2",
            ...(this.caCert !== undefined ? { ca: this.caCert } : {}),
          }
        : {}),
    };
  }

  private requestRaw(
    method: "GET" | "POST",
    path: string,
    headers: Record<string, string>,
    body?: Buffer,
  ): Promise<{ status: number; body: Buffer }> {
    return new Promise((resolve, reject) => {
      const reqHeaders = body ? { ...headers, "Content-Length": String(body.length) } : headers;
      const transport = this.baseUrl.protocol === "https:" ? https : http;
      const req = transport.request(this.buildRequestOptions(method, path, reqHeaders), (res) => {
        const status = res.statusCode ?? 0;
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_RESPONSE_BYTES) {
            req.destroy(new Error(`response body exceeded ${MAX_RESPONSE_BYTES} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => resolve({ status, body: Buffer.concat(chunks) }));
        res.on("error", reject);
      });
      req.on("timeout", () => {
        req.destroy(new Error(`request timed out after ${this.timeoutMs} ms`));
      });
      req.on("error", reject);
      if (body) req.write(body);
      req.end();
    });
  }

  async fetchAgentCard(opts?: {
    resolveKey?: KeyResolver;
    requireSignature?: boolean;
  }): Promise<{ card: AgentCard; verifiedKids: string[] }> {
    const requireSig = opts?.requireSignature ?? true;
    if (requireSig && !opts?.resolveKey) {
      throw new Error("resolveKey is required when requireSignature=true");
    }
    const { status, body } = await this.requestRaw("GET", this.joinPath(AGENT_CARD_PATH), {
      Accept: "application/json",
      [A2A_VERSION_HEADER]: A2A_VERSION,
    });
    if (status >= 300 && status < 400) {
      throw new Error(`refusing redirect (HTTP ${status}) fetching agent card`);
    }
    if (status !== 200) {
      throw new Error(`agent card fetch failed with HTTP ${status}`);
    }
    if (requireSig) {
      return verifyRawAgentCardJws(body, opts!.resolveKey!);
    }
    const parsed = parseJsonNoDuplicates(body);
    if (!isPlainObject(parsed)) {
      throw new A2aVerificationError("agent card must be a JSON object");
    }
    return { card: parsed as AgentCard, verifiedKids: [] };
  }

  async rpc<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    opts?: { requestId?: string },
  ): Promise<T> {
    const reqId = opts?.requestId ?? randomUUID();
    const envelope: Record<string, unknown> = {
      jsonrpc: "2.0",
      id: reqId,
      method,
    };
    if (params !== undefined) envelope.params = params;
    const payload = Buffer.from(JSON.stringify(envelope), "utf8");
    const { status, body } = await this.requestRaw(
      "POST",
      this.joinPath(A2A_RPC_PATH),
      {
        ...this.headers,
        Accept: "application/json",
        "Content-Type": "application/json",
        [A2A_VERSION_HEADER]: A2A_VERSION,
      },
      payload,
    );
    if (status >= 300 && status < 400) {
      throw new Error(`refusing redirect (HTTP ${status}) on A2A RPC`);
    }
    let decoded: unknown;
    try {
      decoded = JSON.parse(body.toString("utf8"));
    } catch (err) {
      throw new Error(`A2A RPC returned invalid JSON (HTTP ${status}): ${String(err)}`);
    }
    if (!isPlainObject(decoded)) {
      throw new Error(`A2A RPC response must be a JSON object (HTTP ${status})`);
    }
    if (decoded.jsonrpc !== "2.0") {
      throw new Error(
        `A2A RPC response missing jsonrpc='2.0' (got ${JSON.stringify(decoded.jsonrpc)})`,
      );
    }
    if (decoded.error !== undefined && decoded.error !== null) {
      if (isPlainObject(decoded.error)) {
        const rawCode = decoded.error.code;
        const code =
          typeof rawCode === "number" && Number.isSafeInteger(rawCode) ? rawCode : -32000;
        throw new A2aRpcError(String(decoded.error.message ?? "A2A RPC error"), {
          code,
          data: decoded.error.data,
          statusCode: status,
        });
      }
      throw new A2aRpcError(String(decoded.error), { code: -32000, statusCode: status });
    }
    if (status >= 400) {
      throw new Error(`A2A RPC failed with HTTP ${status}`);
    }
    if (decoded.id !== reqId) {
      throw new Error(
        `A2A RPC response id mismatch: expected ${JSON.stringify(reqId)}, got ${JSON.stringify(decoded.id)}`,
      );
    }
    if (!Object.prototype.hasOwnProperty.call(decoded, "result")) {
      throw new Error("A2A RPC response missing required 'result' member");
    }
    return decoded.result as T;
  }

  sendMessage<T = unknown>(
    message: Record<string, unknown>,
    opts?: {
      metadata?: Record<string, unknown>;
      configuration?: Record<string, unknown>;
      requestId?: string;
    },
  ): Promise<T> {
    const params: Record<string, unknown> = { message };
    if (opts?.metadata !== undefined) params.metadata = opts.metadata;
    if (opts?.configuration !== undefined) params.configuration = opts.configuration;
    return this.rpc<T>("SendMessage", params, { requestId: opts?.requestId });
  }

  getTask<T = unknown>(
    taskId: string,
    opts?: { historyLength?: number; requestId?: string },
  ): Promise<T> {
    const params: Record<string, unknown> = { id: taskId };
    if (opts?.historyLength !== undefined) params.historyLength = opts.historyLength;
    return this.rpc<T>("GetTask", params, { requestId: opts?.requestId });
  }

  listTasks<T = unknown>(opts?: {
    pageSize?: number;
    pageToken?: string;
    contextId?: string;
    status?: string;
    requestId?: string;
  }): Promise<T> {
    const params: Record<string, unknown> = {};
    if (opts?.pageSize !== undefined) params.pageSize = opts.pageSize;
    if (opts?.pageToken !== undefined) params.pageToken = opts.pageToken;
    if (opts?.contextId !== undefined) params.contextId = opts.contextId;
    if (opts?.status !== undefined) params.status = opts.status;
    return this.rpc<T>("ListTasks", params, { requestId: opts?.requestId });
  }

  cancelTask<T = unknown>(taskId: string, opts?: { requestId?: string }): Promise<T> {
    return this.rpc<T>("CancelTask", { id: taskId }, { requestId: opts?.requestId });
  }

  subscribeToTask<T = unknown>(taskId: string, opts?: { requestId?: string }): Promise<T> {
    return this.rpc<T>("SubscribeToTask", { id: taskId }, { requestId: opts?.requestId });
  }

  getExtendedAgentCard<T = unknown>(opts?: { requestId?: string }): Promise<T> {
    return this.rpc<T>("GetExtendedAgentCard", {}, { requestId: opts?.requestId });
  }

  private openSse(
    path: string,
    lastSeq: number,
    signal?: AbortSignal,
  ): Promise<http.IncomingMessage> {
    return new Promise((resolve, reject) => {
      const transport = this.baseUrl.protocol === "https:" ? https : http;
      const reqOpts = this.buildRequestOptions("GET", path, {
        ...this.headers,
        Accept: "text/event-stream",
        [A2A_VERSION_HEADER]: A2A_VERSION,
        [LAST_EVENT_ID_HEADER]: String(lastSeq),
      });
      const req = transport.request(reqOpts, resolve);
      const onAbort = () => req.destroy(new Error("aborted"));
      signal?.addEventListener("abort", onAbort, { once: true });
      req.on("timeout", () => {
        req.destroy(new Error(`SSE request timed out after ${this.timeoutMs} ms`));
      });
      req.on("close", () => signal?.removeEventListener("abort", onAbort));
      req.on("error", reject);
      req.end();
    });
  }

  async *streamEvents(opts?: StreamEventsOptions): AsyncGenerator<A2aStreamEvent, void, void> {
    let lastSeq = opts?.sinceSeq ?? 0;
    if (!Number.isInteger(lastSeq) || lastSeq < 0) {
      throw new Error("sinceSeq must be a non-negative integer");
    }
    const maxReconnects = opts?.maxReconnects ?? 5;
    if (!Number.isInteger(maxReconnects) || maxReconnects < 0) {
      throw new Error("maxReconnects must be a non-negative integer");
    }
    const reconnectDelayMs = opts?.reconnectDelayMs ?? 50;
    const ns = opts?.namespace?.trim() || undefined;
    const maxEvents = opts?.maxEvents;
    const signal = opts?.signal;

    let emitted = 0;
    let reconnectsUsed = 0;

    while (!signal?.aborted) {
      const qs = new URLSearchParams({ since_seq: String(lastSeq) });
      if (ns) qs.set("namespace", ns);
      const path = `${this.joinPath(A2A_STREAM_PATH)}?${qs.toString()}`;

      let res: http.IncomingMessage;
      try {
        res = await this.openSse(path, lastSeq, signal);
      } catch (err) {
        if (signal?.aborted) return;
        reconnectsUsed += 1;
        if (reconnectsUsed > maxReconnects) {
          throw new A2aStreamError(
            `A2A stream exhausted ${maxReconnects} reconnects: ${String(err)}`,
          );
        }
        await sleep(reconnectDelayMs, signal);
        continue;
      }

      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        res.destroy();
        throw new A2aStreamError(`refusing redirect (HTTP ${status}) on A2A stream`, {
          statusCode: status,
        });
      }
      if (status !== 200) {
        res.destroy();
        throw new A2aStreamError(`A2A stream returned HTTP ${status}`, { statusCode: status });
      }

      const decoder = new TextDecoder("utf-8", { fatal: true });
      let remainder = "";
      let frameLines: string[] = [];
      let frameBytes = 0;
      let streamErr: unknown = undefined;

      try {
        for await (const rawChunk of res) {
          if (signal?.aborted) {
            res.destroy();
            return;
          }
          let chunkText: string;
          try {
            chunkText = decoder.decode(rawChunk as Buffer, { stream: true });
          } catch (err) {
            throw new A2aStreamError(`invalid UTF-8 in SSE stream: ${String(err)}`);
          }
          const text = remainder + chunkText;
          const parts = text.split("\n");
          remainder = parts.pop() ?? "";
          if (Buffer.byteLength(remainder, "utf8") + frameBytes > MAX_SSE_FRAME_BYTES) {
            throw new A2aStreamError("SSE frame exceeded maximum allowed size");
          }
          for (const rawLine of parts) {
            const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
            if (line === "") {
              const parsedFrame = parseSseFrame(frameLines);
              frameLines = [];
              frameBytes = 0;
              if (!parsedFrame) continue;
              const decoded = decodeSseEvent(parsedFrame, lastSeq);
              if (!decoded.event) continue;
              lastSeq = decoded.lastSeq;
              if (decoded.event.type === "delivery") reconnectsUsed = 0;
              emitted += 1;
              yield decoded.event;
              if (maxEvents !== undefined && emitted >= maxEvents) {
                res.destroy();
                return;
              }
              continue;
            }
            if (line.startsWith(":")) continue;
            frameBytes += Buffer.byteLength(line, "utf8") + 1;
            if (frameBytes > MAX_SSE_FRAME_BYTES) {
              throw new A2aStreamError("SSE frame exceeded maximum allowed size");
            }
            frameLines.push(line);
          }
        }
      } catch (err) {
        streamErr = err;
      } finally {
        res.destroy();
      }

      if (streamErr instanceof A2aStreamError) throw streamErr;
      if (streamErr !== undefined) {
        if (signal?.aborted) return;
        reconnectsUsed += 1;
        if (reconnectsUsed > maxReconnects) {
          throw new A2aStreamError(
            `A2A stream exhausted ${maxReconnects} reconnects: ${String(streamErr)}`,
          );
        }
        await sleep(reconnectDelayMs, signal);
        continue;
      }

      reconnectsUsed += 1;
      if (reconnectsUsed > maxReconnects) return;
      await sleep(reconnectDelayMs, signal);
    }
  }
}
