import { canonicalBytes, canonicalJson } from "./canonical.js";
import { signCanonical } from "./crypto.js";
import { sha256Hex } from "./pow.js";
import type { Pow, Record, RecordBody, RecordKind, UnsignedRecord } from "./types.js";

export function unsignedRecordInput(record: UnsignedRecord): Record<string, unknown> {
  const input: Record<string, unknown> = {
    v: record.v,
    kind: record.kind,
    author: record.author,
    created_at: record.created_at,
    tags: record.tags,
    body: record.body,
    pow: record.pow,
  };
  if (record.ext !== undefined) input.ext = record.ext;
  return input;
}

export async function computeId(record: UnsignedRecord): Promise<string> {
  const bytes = canonicalBytes(unsignedRecordInput(record));
  return sha256Hex(bytes);
}

export async function createRecord(record: UnsignedRecord, secretHex: string): Promise<Record> {
  const bytes = canonicalBytes(unsignedRecordInput(record));
  const id = await sha256Hex(bytes);
  const sig = await signCanonical(bytes, secretHex);
  return { ...record, id, sig } as Record;
}
