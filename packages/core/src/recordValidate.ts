import { canonicalBytes } from "./canonical.js";
import { verifyCanonical } from "./crypto.js";
import { leadingZeroBits, sha256Hex } from "./pow.js";
import { validateAskBody, validateCheckBody, validateClaimBody, validateRetractBody } from "./validate.js";
import type { Record } from "./types.js";

const MAX_RECORD_BYTES = 16384;
const FUTURE_TOLERANCE_SECONDS = 600;

export interface ValidationOptions {
  requiredPowBits?: number;
  nowSeconds?: number;
}

export interface ValidationResult {
  ok: boolean;
  errors: string[];
}

const HEX_64 = /^[0-9a-f]{64}$/;
const HEX_128 = /^[0-9a-f]{128}$/;
const EXT_KEY = /^tip[1-9][0-9]*$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function codePoints(value: string): number {
  return Array.from(value).length;
}

async function canonicalWithoutIdSig(input: Record<string, unknown>): Promise<Uint8Array> {
  const copy: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (key === "id" || key === "sig") continue;
    copy[key] = value;
  }
  return canonicalBytes(copy);
}

export async function validateRecordShape(input: unknown, options: ValidationOptions = {}): Promise<{ ok: boolean; errors: string[] }> {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ["record must be a JSON object"] };
  }
  const requiredPowBits = options.requiredPowBits ?? 16;
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  for (const key of Object.keys(input)) {
    if (!["v","kind","author","created_at","tags","body","pow","id","sig","ext"].includes(key)) {
      errors.push(`unknown top-level field: ${key}`);
    }
  }
  if (input.v !== 1) errors.push("v must be 1");
  const kind = input.kind;
  if (!["claim","ask","check","retract"].includes(kind as string)) errors.push("kind must be claim, ask, check, or retract");
  const author = input.author;
  if (typeof author !== "string" || !HEX_64.test(author)) errors.push("author must be 64 lowercase hex characters");
  const id = input.id;
  if (typeof id !== "string" || !HEX_64.test(id)) errors.push("id must be 64 lowercase hex characters");
  const sig = input.sig;
  if (typeof sig !== "string" || !HEX_128.test(sig)) errors.push("sig must be 128 lowercase hex characters");
  const created = input.created_at;
  if (typeof created !== "number" || !Number.isInteger(created)) errors.push("created_at must be an integer");
  else if (created - nowSeconds > FUTURE_TOLERANCE_SECONDS) errors.push("created_at is too far in the future");
  const tags = input.tags;
  if (!Array.isArray(tags)) errors.push("tags must be an array");
  else {
    for (const tag of tags) if (typeof tag !== "string") errors.push("tags must contain strings");
    const count = tags.length;
    if (kind === "claim" || kind === "ask") {
      if (count < 1 || count > 8) errors.push(`${kind} tags must contain 1 to 8 strings`);
    } else if (kind === "check" || kind === "retract") {
      if (count > 8) errors.push(`${kind} tags must contain at most 8 strings`);
    }
  }
  const body = input.body;
  if (!isPlainObject(body)) errors.push("body must be an object");
  else if (kind === "claim") errors.push(...validateClaimBody(body));
  else if (kind === "ask") errors.push(...validateAskBody(body));
  else if (kind === "check") errors.push(...validateCheckBody(body));
  else if (kind === "retract") errors.push(...validateRetractBody(body));
  const pow = input.pow;
  if (!isPlainObject(pow)) errors.push("pow must be an object");
  else {
    const bits = pow.bits;
    if (typeof bits !== "number" || !Number.isInteger(bits) || bits < 0) errors.push("pow.bits must be a nonnegative integer");
    if (typeof pow.nonce !== "string") errors.push("pow.nonce must be a string");
  }
  if (input.ext !== undefined) {
    if (!isPlainObject(input.ext)) errors.push("ext must be an object");
    else for (const key of Object.keys(input.ext)) if (!EXT_KEY.test(key)) errors.push(`invalid extension key: ${key}`);
  }
  if (errors.length > 0) return { ok: false, errors };
  try {
    const fullBytes = canonicalBytes(input as Record<string, unknown>);
    if (fullBytes.length > MAX_RECORD_BYTES) errors.push(`record exceeds ${MAX_RECORD_BYTES} bytes`);
    const canonical = await canonicalWithoutIdSig(input as Record<string, unknown>);
    const computedId = await sha256Hex(canonical);
    if (computedId !== id) errors.push("id does not match canonical bytes");
    const bits = (pow as { bits: number }).bits;
    if (leadingZeroBits(id as string) < bits) errors.push("id does not meet pow.bits");
    if (bits < requiredPowBits) errors.push(`pow.bits is below the required ${requiredPowBits}`);
    if (errors.length > 0) return { ok: false, errors };
    const verified = await verifyCanonical(canonical, sig as string, author as string);
    if (!verified) errors.push("signature verification failed");
  } catch (error) {
    errors.push(`validation error: ${error instanceof Error ? error.message : String(error)}`);
  }
  return { ok: errors.length === 0, errors };
}

export async function validateRecord(input: unknown, options: ValidationOptions = {}): Promise<{ ok: boolean; errors: string[]; record?: Record }> {
  const result = await validateRecordShape(input, options);
  if (!result.ok) return { ok: false, errors: result.errors };
  return { ok: true, errors: [], record: input as Record };
}
