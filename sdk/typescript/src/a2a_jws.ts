// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/**
 * RFC 8785 JCS canonicalization, strict no-duplicate/no-float JSON parsing,
 * Ed25519 `verify_strict` torsion guards, and detached-JWS Agent Card
 * verification (`#10813` Wave 3A).
 */

import {
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";

export const A2A_RPC_PATH = "/api/v1/a2a";
export const JWS_ALG_EDDSA = "EdDSA";
export const MAX_JWS_KID_LEN = 128;
export const MAX_AGENT_CARD_SIGNATURES = 16;
export const MAX_JCS_DEPTH = 64;

const ED25519_P = (1n << 255n) - 19n;
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED25519_SMALL_ORDER_POINTS = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]);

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
const JWS_SIGNATURE_ENTRY_ALLOWLIST = new Set(["protected", "signature"]);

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

export class A2aVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "A2aVerificationError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function bytesToLeBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function checkEd25519PointStrict(point: Uint8Array, label: string): void {
  if (point.length !== 32) {
    throw new A2aVerificationError(`invalid Ed25519 ${label} length`);
  }
  const masked = Buffer.from(point);
  const sign = (masked[31] >> 7) & 1;
  masked[31] &= 0x7f;
  const y = bytesToLeBigInt(masked);
  if (y >= ED25519_P) {
    throw new A2aVerificationError(`non-canonical Ed25519 ${label} (y >= p)`);
  }
  if (sign === 1 && (y === 1n || y === ED25519_P - 1n)) {
    throw new A2aVerificationError(`non-canonical Ed25519 ${label} sign bit`);
  }
  const hex = Buffer.from(point).toString("hex");
  if (ED25519_SMALL_ORDER_POINTS.has(hex)) {
    throw new A2aVerificationError(`small-order Ed25519 torsion ${label} rejected`);
  }
}

function checkEd25519SigStrict(sigBytes: Uint8Array): void {
  if (sigBytes.length !== 64) {
    throw new A2aVerificationError("Ed25519 JWS signature must be 64 bytes");
  }
  checkEd25519PointStrict(sigBytes.subarray(0, 32), "signature R");
  const sVal = bytesToLeBigInt(sigBytes.subarray(32, 64));
  if (sVal === 0n || sVal >= ED25519_L) {
    throw new A2aVerificationError("non-canonical or zero Ed25519 signature scalar S");
  }
}

function isValidPublicOrigin(origin: string): boolean {
  if (origin.split("://").length !== 2) return false;
  let u: URL;
  try {
    u = new URL(origin);
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  if (!u.hostname || u.username !== "" || u.password !== "") return false;
  if (u.pathname.includes("//")) return false;
  if ((u.pathname !== "" && u.pathname !== "/") || u.search !== "" || u.hash !== "") {
    return false;
  }
  return true;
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
        if (pos >= len) throw new A2aVerificationError("unterminated escape sequence");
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
    const big = BigInt(text.slice(start, pos));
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
      const items: StrictJsonValue[] = [];
      if (pos < len && text[pos] === "]") {
        pos += 1;
        return items;
      }
      while (true) {
        items.push(parseValue(depth + 1));
        skipWs();
        if (text[pos] === ",") {
          pos += 1;
          continue;
        }
        if (text[pos] === "]") {
          pos += 1;
          return items;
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
      throw new A2aVerificationError(
        `floating-point or unsafe number forbidden in A2A JCS: ${value}`,
      );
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
  const b64 = Buffer.from(data)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
  let end = b64.length;
  while (end > 0 && b64.charCodeAt(end - 1) === 61) {
    end--;
  }
  return b64.slice(0, end);
}

export function decodeBase64UrlStrict(raw: string, field: string): Buffer {
  if (typeof raw !== "string" || raw.length === 0 || !/^[A-Za-z0-9_-]+$/.test(raw)) {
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
  if (typeof kid !== "string" || kid.length === 0) {
    throw new A2aVerificationError("invalid JWS kid");
  }
  if (Buffer.byteLength(kid, "utf8") > MAX_JWS_KID_LEN) {
    throw new A2aVerificationError("invalid JWS kid");
  }
  for (const ch of kid) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      throw new A2aVerificationError("invalid JWS kid");
    }
  }
  return kid;
}

function checkAllowedAndNonNull(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  ctx: string,
): void {
  for (const [key, val] of Object.entries(obj)) {
    if (!allowed.has(key)) {
      throw new A2aVerificationError(`public agent card allowlist: disallowed field ${ctx}.${key}`);
    }
    if (val === null) {
      throw new A2aVerificationError(`public agent card allowlist: null value in ${ctx}.${key}`);
    }
  }
}

export function publicAgentCardJcs(card: Record<string, unknown>): Buffer {
  if (!isPlainObject(card)) {
    throw new A2aVerificationError("public agent card must be a JSON object");
  }
  const stripped: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(card)) {
    if (k !== "signatures") stripped[k] = v;
  }
  checkAllowedAndNonNull(stripped, PUBLIC_CARD_ALLOWLIST, "card");

  if (Object.prototype.hasOwnProperty.call(stripped, "supportedInterfaces")) {
    const ifaces = stripped.supportedInterfaces;
    if (!Array.isArray(ifaces)) {
      throw new A2aVerificationError("supportedInterfaces must be an array");
    }
    for (const iface of ifaces) {
      if (!isPlainObject(iface)) {
        throw new A2aVerificationError("supportedInterfaces[] entry must be an object");
      }
      checkAllowedAndNonNull(iface, PUBLIC_INTERFACE_ALLOWLIST, "supportedInterfaces[]");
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

  if (Object.prototype.hasOwnProperty.call(stripped, "capabilities")) {
    const caps = stripped.capabilities;
    if (!isPlainObject(caps)) {
      throw new A2aVerificationError("capabilities must be an object");
    }
    checkAllowedAndNonNull(caps, PUBLIC_CAPABILITIES_ALLOWLIST, "capabilities");
  }

  if (Object.prototype.hasOwnProperty.call(stripped, "skills")) {
    const skills = stripped.skills;
    if (!Array.isArray(skills)) {
      throw new A2aVerificationError("skills must be an array");
    }
    for (const skill of skills) {
      if (!isPlainObject(skill)) {
        throw new A2aVerificationError("skills[] entry must be an object");
      }
      checkAllowedAndNonNull(skill, PUBLIC_SKILL_ALLOWLIST, "skills[]");
    }
  }

  return canonicalJcsBytes(stripped);
}

function signingInput(protectedB64: string, payloadJcs: Buffer): Buffer {
  return Buffer.from(`${protectedB64}.${encodeB64UrlNoPad(payloadJcs)}`, "ascii");
}

function coerceVerifyKey(key: KeyObject | Uint8Array): { keyObj: KeyObject; raw32: Buffer } {
  if (key instanceof Uint8Array) {
    if (key.length !== 32) {
      throw new A2aVerificationError("raw Ed25519 public key must be 32 bytes");
    }
    const raw32 = Buffer.from(key);
    checkEd25519PointStrict(raw32, "public key");
    const keyObj = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw32]),
      format: "der",
      type: "spki",
    });
    return { keyObj, raw32 };
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new A2aVerificationError("enrolled JWS key must be Ed25519");
  }
  const spki = key.export({ format: "der", type: "spki" });
  const raw32 = Buffer.from(spki.subarray(spki.length - 32));
  checkEd25519PointStrict(raw32, "public key");
  return { keyObj: key, raw32 };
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
  return { protected: protectedB64, signature: encodeB64UrlNoPad(sig) };
}

export function verifyAgentCardSignature(
  card: Record<string, unknown>,
  sig: unknown,
  resolveKey: KeyResolver,
): string {
  if (!isPlainObject(sig)) {
    throw new A2aVerificationError("signature entry must be an object");
  }
  for (const key of Object.keys(sig)) {
    if (!JWS_SIGNATURE_ENTRY_ALLOWLIST.has(key)) {
      if (key === "header" && isPlainObject(sig.header)) {
        const firstKey = Object.keys(sig.header)[0] ?? "header";
        throw new A2aVerificationError(`forbidden JWS header parameter: ${firstKey}`);
      }
      throw new A2aVerificationError(`forbidden JWS header parameter: ${key}`);
    }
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
  const { keyObj } = coerceVerifyKey(resolved);

  const sigB64 = sig.signature;
  if (typeof sigB64 !== "string") {
    throw new A2aVerificationError("missing JWS signature");
  }
  const sigBytes = decodeBase64UrlStrict(sigB64, "signature");
  checkEd25519SigStrict(sigBytes);

  const payloadJcs = publicAgentCardJcs(card);
  const input = signingInput(protectedB64, payloadJcs);
  if (!cryptoVerify(null, input, keyObj, sigBytes)) {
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
