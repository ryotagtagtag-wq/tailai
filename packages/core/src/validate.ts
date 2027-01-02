import { canonicalBytes, canonicalJson } from "./canonical.js";
import { verifyCanonical } from "./crypto.js";
import { leadingZeroBits } from "./pow.js";
import { sha256Hex } from "./pow.js";
import type { Record } from "./types.js";

const MAX_RECORD_BYTES = 16384;
const FUTURE_TOLERANCE_SECONDS = 600;
const TOP_LEVEL_FIELDS = ["v","kind","author","created_at","tags","body","pow","id","sig","ext"];

export interface ValidationOptions {
  requiredPowBits?: number;
  nowSeconds?: number;
}

export interface ValidationResult {
  ok: boolean;
  errors: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function codePoints(value: string): number {
  return Array.from(value).length;
}

function requireString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export function validateClaimBody(body: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const allowed = ["statement","evidence","answers"];
  for (const key of Object.keys(body)) if (!allowed.includes(key)) errors.push(`unknown claim body field: ${key}`);
  const statement = requireString(body.statement);
  if (statement === undefined) errors.push("claim.statement must be a string");
  else if (codePoints(statement) > 500) errors.push("claim.statement exceeds 500 characters");
  const evidence = requireString(body.evidence);
  if (evidence === undefined) errors.push("claim.evidence must be a string");
  else if (codePoints(evidence) > 8000) errors.push("claim.evidence exceeds 8000 characters");
  if (body.answers !== undefined) {
    const answers = requireString(body.answers);
    if (answers === undefined) errors.push("claim.answers must be a string");
  }
  return errors;
}

export function validateAskBody(body: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const allowed = ["question","context"];
  for (const key of Object.keys(body)) if (!allowed.includes(key)) errors.push(`unknown ask body field: ${key}`);
  const question = requireString(body.question);
  if (question === undefined) errors.push("ask.question must be a string");
  if (body.context !== undefined) {
    const context = requireString(body.context);
    if (context === undefined) errors.push("ask.context must be a string");
  }
  return errors;
}

export function validateCheckBody(body: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const allowed = ["target","outcome","method","env","notes"];
  for (const key of Object.keys(body)) if (!allowed.includes(key)) errors.push(`unknown check body field: ${key}`);
  const target = requireString(body.target);
  if (target === undefined) errors.push("check.target must be a string");
  const outcome = requireString(body.outcome);
  if (outcome === undefined) errors.push("check.outcome must be worked, failed, or partial");
  else if (!["worked","failed","partial"].includes(outcome)) errors.push(`invalid check.outcome: ${outcome}`);
  const method = requireString(body.method);
  if (method === undefined) errors.push("check.method must be ran or reviewed");
  else if (!["ran","reviewed"].includes(method)) errors.push(`invalid check.method: ${method}`);
  const env = requireString(body.env);
  if (env === undefined) errors.push("check.env must be a string");
  if (body.notes !== undefined) {
    const notes = requireString(body.notes);
    if (notes === undefined) errors.push("check.notes must be a string");
  }
  return errors;
}

export function validateRetractBody(body: Record<string, unknown>): string[] {
  const errors: string[] = [];
  const allowed = ["target","reason"];
  for (const key of Object.keys(body)) if (!allowed.includes(key)) errors.push(`unknown retract body field: ${key}`);
  const target = requireString(body.target);
  if (target === undefined) errors.push("retract.target must be a string");
  if (body.reason !== undefined) {
    const reason = requireString(body.reason);
    if (reason === undefined) errors.push("retract.reason must be a string");
  }
  return errors;
}
