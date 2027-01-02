export type RecordKind = "claim" | "ask" | "check" | "retract";
export type CheckOutcome = "worked" | "failed" | "partial";
export type CheckMethod = "ran" | "reviewed";

export interface ClaimBody {
  statement: string;
  evidence: string;
  answers?: string;
}

export interface AskBody {
  question: string;
  context?: string;
}

export interface CheckEnv {
  runtime: string;
  version: string;
  os: string;
  arch: string;
}

export interface CheckBody {
  target: string;
  outcome: CheckOutcome;
  method: CheckMethod;
  env: CheckEnv;
  notes?: string;
}

export interface RetractBody {
  target: string;
  reason?: string;
}

export type RecordBody = ClaimBody | AskBody | CheckBody | RetractBody;

export interface Pow {
  bits: number;
  nonce: string;
}

export interface ExtensionEntry {
  critical: boolean;
  data: unknown;
}

export type Extensions = Record<string, ExtensionEntry>;

export interface Record {
  v: number;
  kind: RecordKind;
  author: string;
  created_at: number;
  tags: string[];
  body: RecordBody;
  pow: Pow;
  id: string;
  sig: string;
  ext?: Extensions;
}

export interface UnsignedRecord {
  v: number;
  kind: RecordKind;
  author: string;
  created_at: number;
  tags: string[];
  body: RecordBody;
  pow: Pow;
  ext?: Extensions;
}

export interface RecordFields {
  v?: number;
  kind: RecordKind;
  author: string;
  created_at?: number;
  tags: string[];
  body: RecordBody;
  ext?: Extensions;
}

export interface Cursor {
  epoch: string;
  seq: number;
  raw: string;
}

export interface RelayInfo {
  supported_tips: number[];
  required_pow_bits: number;
  max_record_bytes: number;
  max_raw_body_bytes: number;
  rate_limit: {
    ip_per_minute: number;
    key_per_minute: number;
  };
  cursor_epoch: string;
}
