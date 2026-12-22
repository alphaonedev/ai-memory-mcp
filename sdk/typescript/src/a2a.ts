// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/**
 * Google/LF A2A v1.0.1 client, RFC 8785 JCS + detached-JWS EdDSA Agent Card
 * verifier, and resumable SSE push subscriber (`#10813` Wave 3A).
 *
 * Lives in the `./a2a` subpath (alongside `./webhooks` and `./wake`) so
 * browser builds do not pull in `node:crypto`, `node:http`, or `node:https`.
 */

import {
  createPublicKey,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";

export const A2A_RPC_PATH = "/api/v1/a2a";
export const A2A_STREAM_PATH = "/api/v1/a2a/stream";
export const AGENT_CARD_PATH = "/.well-known/agent-card.json";
export const A2A_VERSION_HEADER = "A2A-Version";
export const A2A_VERSION = "1.0";
export const LAST_EVENT_ID_HEADER = "Last-Event-ID";

export const JWS_ALG_EDDSA = "EdDSA";
export const MAX_JWS_KID_LEN = 128;
export const MAX_AGENT_CARD_SIGNATURES = 16;
export const MAX_JCS_DEPTH = 64;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const MAX_SSE_FRAME_BYTES = 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 30_000;

export const PUBLIC_CARD_ALLOWLIST = new Set([
  "name",
  "description",
  "version",
  "supportedInterfaces",
  "capabilities",
  "defaultInputModes",
  "defaultOutputModes",
  "skills",
  "securitySchemes",
  "securityRequirements",
]);
const PUBLIC_INTERFACE_ALLOWLIST = new Set([
  "url",
  "protocolBinding",
  "protocolVersion",
]);
const PUBLIC_CAPABILITIES_ALLOWLIST = new Set([
  "streaming",
  "pushNotifications",
  "extensions",
  "extendedAgentCard",
]);
const PUBLIC_SKILL_ALLOWLIST = new Set(["id", "name", "description", "tags"]);
const JWS_PROTECTED_ALLOWLIST = new Set(["alg", "kid"]);

// ASN.1 SPKI DER prefix for raw 32-byte Ed25519 public keys (RFC 8410).
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export type StrictJsonValue =
  | string
  | number
  | bigint
  | boolean
  | null
  | StrictJsonValue[]
  | { [key: string]: StrictJsonValue };

export interface AgentCardSignature {
  protected: string;
  signature: string;
  header?: Record<string, unknown> | null;
}

export interface AgentCard {
  name: string;
  description?: string;
  version?: string;
  supportedInterfaces?: Array<{
    url: string;
    protocolBinding?: string;
    protocolVersion?: string;
  }>;
  capabilities?: {
    streaming?: boolean;
    pushNotifications?: boolean;
    extensions?: unknown[];
    extendedAgentCard?: boolean;
  };
  defaultInputModes?: string[];
  defaultOutputModes?: string[];
  skills?: Array<{
    id: string;
    name: string;
    description?: string;
    tags?: string[];
  }>;
  securitySchemes?: Record<string, unknown>;
  securityRequirements?: unknown[];
  signatures?: AgentCardSignature[];
  [key: string]: unknown;
}

export type KeyResolver = (kid: string) => KeyObject | Uint8Array | null | undefined;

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

export class A2aVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "A2aVerificationError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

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

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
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
  if (parsed.protocol === "https:" && parsed.hostname !== "") {
    return parsed;
  }
  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    return parsed;
  }
  throw new Error(
    `insecure or unsupported baseUrl ${JSON.stringify(baseUrl)}: use https:// (plaintext http:// is allowed on loopback hosts only)`,
  );
}

function isValidPublicOrigin(origin: string): boolean {
  let u: URL;
  try {
    u = new URL(origin);
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  if (!u.hostname || u.username !== "" || u.password !== "") return false;
  if ((u.pathname !== "" && u.pathname !== "/") || u.search !== "" || u.hash !== "") {
    return false;
  }
  return true;
}

function validateHeaderValue(name: string, value: string): string {
  if (value.includes("\r") || value.includes("\n")) {
    throw new Error(`header ${JSON.stringify(name)} must not contain CR/LF`);
  }
  return value;
}

/**
 * Recursive-descent UTF-8 JSON parser that rejects duplicate object keys at
 * any depth, rejects floating-point/exponent numbers, and enforces `maxDepth`.
 */
export function parseJsonNoDuplicates(
  input: string | Buffer | Uint8Array,
  maxDepth: number = MAX_JCS_DEPTH,
): StrictJsonValue {
  let text: string;
  if (typeof input === "string") {
    text = input;
  } else {
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(input);
    } catch (err) {
      throw new A2aVerificationError(`invalid UTF-8 JSON: ${String(err)}`);
    }
  }

  let pos = 0;
  const len = text.length;

  const skipWs = (): void => {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  };

  const parseString = (): string => {
    if (text[pos] !== '"') {
      throw new A2aVerificationError(`expected '"' at offset ${pos}`);
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x22) {
        const raw = text.slice(start, pos + 1);
        pos += 1;
        try {
          return JSON.parse(raw) as string;
        } catch (err) {
          throw new A2aVerificationError(`invalid JSON string at ${start}: ${String(err)}`);
        }
      }
      if (ch < 0x20) {
        throw new A2aVerificationError(`unescaped control character in string at ${pos}`);
      }
      if (ch === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new A2aVerificationError("unterminated escape sequence");
        }
      }
      pos += 1;
    }
    throw new A2aVerificationError("unterminated JSON string");
  };

  const parseNumber = (): number | bigint => {
    const start = pos;
    if (text[pos] === "-") pos += 1;
    if (pos >= len) throw new A2aVerificationError(`invalid number at ${start}`);
    if (text[pos] === "0") {
      pos += 1;
    } else if (text[pos] >= "1" && text[pos] <= "9") {
      while (pos < len && text[pos] >= "0" && text[pos] <= "9") pos += 1;
    } else {
      throw new A2aVerificationError(`invalid number at ${start}`);
    }
    if (pos < len && (text[pos] === "." || text[pos] === "e" || text[pos] === "E")) {
      throw new A2aVerificationError(
        `floating-point number forbidden in A2A JCS payload at offset ${start}`,
      );
    }
    const raw = text.slice(start, pos);
    const big = BigInt(raw);
    if (big >= BigInt(Number.MIN_SAFE_INTEGER) && big <= BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(big);
    }
    return big;
  };

  const parseValue = (depth: number): StrictJsonValue => {
    if (depth > maxDepth) {
      throw new A2aVerificationError(`JSON nesting depth exceeds maximum ${maxDepth}`);
    }
    skipWs();
    if (pos >= len) throw new A2aVerificationError("unexpected end of JSON input");
    const ch = text[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const obj: Record<string, StrictJsonValue> = Object.create(null);
      if (pos < len && text[pos] === "}") {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (Object.prototype.hasOwnProperty.call(obj, key)) {
          throw new A2aVerificationError(`duplicate JSON key in agent card: ${key}`);
        }
        skipWs();
        if (text[pos] !== ":") {
          throw new A2aVerificationError(`expected ':' at offset ${pos}`);
        }
        pos += 1;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "}") {
          pos += 1;
          return obj;
        }
        throw new A2aVerificationError(`expected ',' or '}' at offset ${pos}`);
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      const arr: StrictJsonValue[] = [];
      if (pos < len && text[pos] === "]") {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "]") {
          pos += 1;
          return arr;
        }
        throw new A2aVerificationError(`expected ',' or ']' at offset ${pos}`);
      }
    }
    if (ch === '"') return parseString();
    if (ch === "t" && text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (ch === "f" && text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (ch === "n" && text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    throw new A2aVerificationError(`unexpected token ${JSON.stringify(ch)} at offset ${pos}`);
  };

  const result = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new A2aVerificationError(`trailing characters after JSON at offset ${pos}`);
  }
  return result;
}

function writeJcsValue(value: unknown, out: string[], depth: number): void {
  if (depth > MAX_JCS_DEPTH) {
    throw new A2aVerificationError(`JCS nesting depth exceeds maximum ${MAX_JCS_DEPTH}`);
  }
  if (value === null) {
    out.push("null");
  } else if (typeof value === "boolean") {
    out.push(value ? "true" : "false");
  } else if (typeof value === "bigint") {
    out.push(value.toString(10));
  } else if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new A2aVerificationError(`floating-point or unsafe number forbidden in A2A JCS: ${value}`);
    }
    out.push(Object.is(value, -0) ? "0" : String(value));
  } else if (typeof value === "string") {
    out.push(JSON.stringify(value));
  } else if (Array.isArray(value)) {
    out.push("[");
    for (let i = 0; i < value.length; i += 1) {
      if (i > 0) out.push(",");
      writeJcsValue(value[i], out, depth + 1);
    }
    out.push("]");
  } else if (isPlainObject(value)) {
    out.push("{");
    // JS string sort compares UTF-16 code units, matching RFC 8785 §3.2.3.
    const keys = Object.keys(value).sort();
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      if (i > 0) out.push(",");
      out.push(JSON.stringify(k));
      out.push(":");
      writeJcsValue(value[k], out, depth + 1);
    }
    out.push("}");
  } else {
    throw new A2aVerificationError(`unsupported JCS value type: ${typeof value}`);
  }
}

export function canonicalJcsBytes(value: unknown): Buffer {
  const out: string[] = [];
  writeJcsValue(value, out, 0);
  return Buffer.from(out.join(""), "utf8");
}

function encodeB64UrlNoPad(data: Uint8Array): string {
  return Buffer.from(data)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function decodeBase64UrlStrict(raw: string, field: string): Buffer {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new A2aVerificationError(`invalid canonical base64url in ${field}`);
  }
  if (!/^[A-Za-z0-9_-]+$/.test(raw)) {
    throw new A2aVerificationError(`invalid canonical base64url in ${field}`);
  }
  const pad = "=".repeat((4 - (raw.length % 4)) % 4);
  const std = raw.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const decoded = Buffer.from(std, "base64");
  if (encodeB64UrlNoPad(decoded) !== raw) {
    throw new A2aVerificationError(`non-canonical base64url in ${field}`);
  }
  return decoded;
}

function validateKid(kid: unknown): string {
  if (typeof kid !== "string" || kid.length === 0 || kid.length > MAX_JWS_KID_LEN) {
    throw new A2aVerificationError("invalid JWS kid");
  }
  for (let i = 0; i < kid.length; i += 1) {
    const code = kid.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new A2aVerificationError("invalid JWS kid");
    }
  }
  return kid;
}

function checkAllowedKeys(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  ctx: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new A2aVerificationError(`public agent card allowlist: disallowed field ${ctx}.${key}`);
    }
  }
}

export function publicAgentCardJcs(card: Record<string, unknown>): Buffer {
  if (!isPlainObject(card)) {
    throw new A2aVerificationError("public agent card must be a JSON object");
  }
  const stripped: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(card)) {
    if (k !== "signatures") {
      stripped[k] = v;
    }
  }
  checkAllowedKeys(stripped, PUBLIC_CARD_ALLOWLIST, "card");

  const ifaces = stripped.supportedInterfaces;
  if (ifaces !== undefined) {
    if (!Array.isArray(ifaces)) {
      throw new A2aVerificationError("supportedInterfaces must be an array");
    }
    for (const iface of ifaces) {
      if (!isPlainObject(iface)) {
        throw new A2aVerificationError("supportedInterfaces[] entry must be an object");
      }
      checkAllowedKeys(iface, PUBLIC_INTERFACE_ALLOWLIST, "supportedInterfaces[]");
      const url = iface.url;
      if (typeof url !== "string" || !url.endsWith(A2A_RPC_PATH)) {
        throw new A2aVerificationError("invalid public agent card interface URL");
      }
      const origin = url.slice(0, url.length - A2A_RPC_PATH.length);
      if (!isValidPublicOrigin(origin)) {
        throw new A2aVerificationError("invalid public agent card origin URL");
      }
    }
  }

  const caps = stripped.capabilities;
  if (caps !== undefined) {
    if (!isPlainObject(caps)) {
      throw new A2aVerificationError("capabilities must be an object");
    }
    checkAllowedKeys(caps, PUBLIC_CAPABILITIES_ALLOWLIST, "capabilities");
  }

  const skills = stripped.skills;
  if (skills !== undefined) {
    if (!Array.isArray(skills)) {
      throw new A2aVerificationError("skills must be an array");
    }
    for (const skill of skills) {
      if (!isPlainObject(skill)) {
        throw new A2aVerificationError("skills[] entry must be an object");
      }
      checkAllowedKeys(skill, PUBLIC_SKILL_ALLOWLIST, "skills[]");
    }
  }

  return canonicalJcsBytes(stripped);
}

function signingInput(protectedB64: string, payloadJcs: Buffer): Buffer {
  return Buffer.from(`${protectedB64}.${encodeB64UrlNoPad(payloadJcs)}`, "ascii");
}

function coerceVerifyKey(key: KeyObject | Uint8Array): KeyObject {
  if (key instanceof Uint8Array) {
    if (key.length !== 32) {
      throw new A2aVerificationError("raw Ed25519 public key must be 32 bytes");
    }
    return createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(key)]),
      format: "der",
      type: "spki",
    });
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new A2aVerificationError("enrolled JWS key must be Ed25519");
  }
  return key;
}

export function signAgentCard(
  card: Record<string, unknown>,
  kid: string,
  privateKey: KeyObject,
): AgentCardSignature {
  const validKid = validateKid(kid);
  const payloadJcs = publicAgentCardJcs(card);
  const protectedJcs = canonicalJcsBytes({ alg: JWS_ALG_EDDSA, kid: validKid });
  const protectedB64 = encodeB64UrlNoPad(protectedJcs);
  const input = signingInput(protectedB64, payloadJcs);
  const sig = cryptoSign(null, input, privateKey);
  return {
    protected: protectedB64,
    signature: encodeB64UrlNoPad(sig),
  };
}

export function verifyAgentCardSignature(
  card: Record<string, unknown>,
  sig: unknown,
  resolveKey: KeyResolver,
): string {
  if (!isPlainObject(sig)) {
    throw new A2aVerificationError("signature entry must be an object");
  }
  if (Object.prototype.hasOwnProperty.call(sig, "header")) {
    const hdr = sig.header;
    if (isPlainObject(hdr)) {
      const firstKey = Object.keys(hdr)[0] ?? "header";
      throw new A2aVerificationError(`forbidden JWS header parameter: ${firstKey}`);
    }
    throw new A2aVerificationError("forbidden JWS header parameter: header");
  }

  const protectedB64 = sig.protected;
  if (typeof protectedB64 !== "string") {
    throw new A2aVerificationError("missing protected JWS header");
  }
  const protectedBytes = decodeBase64UrlStrict(protectedB64, "protected");
  const protectedVal = parseJsonNoDuplicates(protectedBytes);
  if (!isPlainObject(protectedVal)) {
    throw new A2aVerificationError("protected header must be a JSON object");
  }
  for (const key of Object.keys(protectedVal)) {
    if (!JWS_PROTECTED_ALLOWLIST.has(key)) {
      throw new A2aVerificationError(`forbidden JWS header parameter: ${key}`);
    }
  }
  if (!canonicalJcsBytes(protectedVal).equals(protectedBytes)) {
    throw new A2aVerificationError("protected header must be RFC 8785 JCS canonical");
  }
  if (protectedVal.alg !== JWS_ALG_EDDSA) {
    throw new A2aVerificationError(
      `unsupported JWS alg ${JSON.stringify(protectedVal.alg)}; only EdDSA is allowed`,
    );
  }
  const kid = validateKid(protectedVal.kid);
  const resolved = resolveKey(kid);
  if (resolved === null || resolved === undefined) {
    throw new A2aVerificationError(`unknown enrolled JWS kid: ${kid}`);
  }
  const pubKey = coerceVerifyKey(resolved);

  const sigB64 = sig.signature;
  if (typeof sigB64 !== "string") {
    throw new A2aVerificationError("missing JWS signature");
  }
  const sigBytes = decodeBase64UrlStrict(sigB64, "signature");
  if (sigBytes.length !== 64) {
    throw new A2aVerificationError("Ed25519 JWS signature must be 64 bytes");
  }
  const payloadJcs = publicAgentCardJcs(card);
  const input = signingInput(protectedB64, payloadJcs);
  const ok = cryptoVerify(null, input, pubKey, sigBytes);
  if (!ok) {
    throw new A2aVerificationError("Ed25519 JWS signature verification failed");
  }
  return kid;
}

export function verifyRawAgentCardJws(
  raw: string | Buffer | Uint8Array,
  resolveKey: KeyResolver,
): { card: AgentCard; verifiedKids: string[] } {
  const parsed = parseJsonNoDuplicates(raw);
  if (!isPlainObject(parsed)) {
    throw new A2aVerificationError("agent card must be a JSON object");
  }
  const sigs = parsed.signatures;
  if (!Array.isArray(sigs) || sigs.length === 0) {
    throw new A2aVerificationError("signed agent card has no signatures");
  }
  if (sigs.length > MAX_AGENT_CARD_SIGNATURES) {
    throw new A2aVerificationError(
      `signed agent card has ${sigs.length} signatures (max ${MAX_AGENT_CARD_SIGNATURES})`,
    );
  }
  const seenKids = new Set<string>();
  const verifiedKids: string[] = [];
  for (const entry of sigs) {
    const kid = verifyAgentCardSignature(parsed, entry, resolveKey);
    if (seenKids.has(kid)) {
      throw new A2aVerificationError(`duplicate JWS kid on agent card: ${kid}`);
    }
    seenKids.add(kid);
    verifiedKids.push(kid);
  }
  return { card: parsed as AgentCard, verifiedKids };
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
    return { event: { type: "lagged", minRetainedSeq: minSeq }, lastSeq };
  }

  if (frame.id === null || frame.id.trim() === "" || !/^\d+$/.test(frame.id.trim())) {
    throw new A2aStreamError(`delivery SSE id must be a non-negative integer: ${String(frame.id)}`);
  }
  const seq = Number(frame.id.trim());
  if (!Number.isSafeInteger(seq)) {
    throw new A2aStreamError(`delivery SSE id exceeds safe integer range: ${frame.id}`);
  }
  if (seq <= lastSeq) {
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

  constructor(opts: A2aClientOptions) {
    this.baseUrl = validateBaseUrl(opts.baseUrl);
    let end = this.baseUrl.pathname.length;
    while (end > 0 && this.baseUrl.pathname[end - 1] === "/") {
      end -= 1;
    }
    this.basePrefix =
      end === this.baseUrl.pathname.length
        ? this.baseUrl.pathname
        : this.baseUrl.pathname.slice(0, end);
    this.caCert = opts.caCert;
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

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
        headers[validateHeaderValue("header-name", k)] = validateHeaderValue(k, v);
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

  private requestRaw(
    method: "GET" | "POST",
    path: string,
    headers: Record<string, string>,
    body?: Buffer,
  ): Promise<{ status: number; body: Buffer }> {
    return new Promise((resolve, reject) => {
      const isHttps = this.baseUrl.protocol === "https:";
      const reqOpts: https.RequestOptions = {
        protocol: this.baseUrl.protocol,
        hostname: this.baseUrl.hostname.replace(/^\[|\]$/g, ""),
        port: this.baseUrl.port ? Number(this.baseUrl.port) : isHttps ? 443 : 80,
        path,
        method,
        headers: body
          ? { ...headers, "Content-Length": String(body.length) }
          : headers,
        timeout: this.timeoutMs,
        ...(isHttps
          ? {
              ca: this.caCert,
              rejectUnauthorized: true,
            }
          : {}),
      };
      const transport = isHttps ? https : http;
      const req = transport.request(reqOpts, (res) => {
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
        res.on("end", () => {
          resolve({ status, body: Buffer.concat(chunks) });
        });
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
    if (decoded.error !== undefined && decoded.error !== null) {
      if (isPlainObject(decoded.error)) {
        throw new A2aRpcError(String(decoded.error.message ?? "A2A RPC error"), {
          code: Number(decoded.error.code ?? -32000),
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
      const isHttps = this.baseUrl.protocol === "https:";
      const reqOpts: https.RequestOptions = {
        protocol: this.baseUrl.protocol,
        hostname: this.baseUrl.hostname.replace(/^\[|\]$/g, ""),
        port: this.baseUrl.port ? Number(this.baseUrl.port) : isHttps ? 443 : 80,
        path,
        method: "GET",
        headers: {
          ...this.headers,
          Accept: "text/event-stream",
          [A2A_VERSION_HEADER]: A2A_VERSION,
          [LAST_EVENT_ID_HEADER]: String(lastSeq),
        },
        ...(isHttps ? { ca: this.caCert, rejectUnauthorized: true } : {}),
      };
      const transport = isHttps ? https : http;
      const req = transport.request(reqOpts, (res) => {
        resolve(res);
      });
      const onAbort = () => req.destroy(new Error("aborted"));
      signal?.addEventListener("abort", onAbort, { once: true });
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
        throw new A2aStreamError(`A2A stream returned HTTP ${status}`, {
          statusCode: status,
        });
      }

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
          const text = remainder + Buffer.from(rawChunk as Buffer).toString("utf8");
          const parts = text.split("\n");
          remainder = parts.pop() ?? "";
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
              reconnectsUsed = 0;
              emitted += 1;
              yield decoded.event;
              if (maxEvents !== undefined && emitted >= maxEvents) {
                res.destroy();
                return;
              }
              continue;
            }
            // Keepalive comments must not accumulate frameBytes across idle heartbeats.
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

      if (streamErr instanceof A2aStreamError) {
        throw streamErr;
      }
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
      if (reconnectsUsed > maxReconnects) {
        return;
      }
      await sleep(reconnectDelayMs, signal);
    }
  }
}
