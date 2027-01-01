import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = dirname(fileURLToPath(import.meta.url));
const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
const MAX_JSON_DEPTH = 64;
const P = (1n << 255n) - 19n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
const L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const CURSOR = /^([0-9a-f]{16})\.(0|[1-9][0-9]*)$/;
const TAG = /^(?:@[a-z0-9][a-z0-9._-]{0,31}\/)?[a-z0-9][a-z0-9._:-]{0,63}(?:@[a-z0-9][a-z0-9._+-]{0,15})?$/;
const EXT_KEY = /^tip[1-9][0-9]*$/;
const utf8 = new TextEncoder();

class VectorError extends Error {
  constructor(reason, status = 400, code = 'invalid_record') {
    super(reason);
    this.reason = reason;
    this.status = status;
    this.code = code;
  }
}

function wellFormed(value) {
  return typeof value.isWellFormed === 'function' ? value.isWellFormed() : !/[\uD800-\uDFFF]/.test(value);
}

function jcs(value) {
  if (value === null) return 'null';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    if (!wellFormed(value)) throw new VectorError('invalid_surrogate');
    return JSON.stringify(value);
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) return '[' + value.map((item) => jcs(item)).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
    return '{' + keys.map((key) => jcs(key) + ':' + jcs(value[key])).join(',') + '}';
  }
  throw new Error('cannot canonicalize');
}

class Parser {
  constructor(text) {
    this.text = text;
    this.index = 0;
    this.depth = 0;
  }

  parse() {
    this.skip();
    const value = this.value();
    this.skip();
    if (this.index !== this.text.length) throw new VectorError('invalid_json');
    return value;
  }

  skip() {
    while (this.index < this.text.length && /[\t\n\r ]/.test(this.text[this.index])) this.index++;
  }

  value() {
    this.skip();
    const char = this.text[this.index];
    if (char === '{' || char === '[') {
      if (this.depth >= MAX_JSON_DEPTH) throw new VectorError('nesting_too_deep');
      this.depth++;
      try {
        return char === '{' ? this.object() : this.array();
      } finally {
        this.depth--;
      }
    }
    if (char === '"') return this.string();
    if (char === 't' && this.text.slice(this.index, this.index + 4) === 'true') {
      this.index += 4;
      return true;
    }
    if (char === 'f' && this.text.slice(this.index, this.index + 5) === 'false') {
      this.index += 5;
      return false;
    }
    if (char === 'n' && this.text.slice(this.index, this.index + 4) === 'null') {
      this.index += 4;
      return null;
    }
    return this.number();
  }

  string() {
    const start = this.index;
    this.index++;
    let escaped = false;
    while (this.index < this.text.length) {
      const char = this.text[this.index];
      if (escaped) {
        escaped = false;
        this.index++;
        continue;
      }
      if (char === '\\') {
        escaped = true;
        this.index++;
        continue;
      }
      if (char === '"') {
        this.index++;
        let value;
        try {
          value = JSON.parse(this.text.slice(start, this.index));
        } catch {
          throw new VectorError('invalid_json');
        }
        if (!wellFormed(value)) throw new VectorError('invalid_surrogate');
        return value;
      }
      if (char.charCodeAt(0) < 0x20) throw new VectorError('invalid_json');
      this.index++;
    }
    throw new VectorError('invalid_json');
  }

  number() {
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(this.text.slice(this.index));
    if (!match) throw new VectorError('invalid_json');
    this.index += match[0].length;
    if (/[.eE]/.test(match[0])) throw new VectorError('number_non_integer_notation');
    return Number(match[0]);
  }

  array() {
    this.index++;
    const out = [];
    this.skip();
    if (this.text[this.index] === ']') {
      this.index++;
      return out;
    }
    while (true) {
      out.push(this.value());
      this.skip();
      const char = this.text[this.index++];
      if (char === ']') return out;
      if (char !== ',') throw new VectorError('invalid_json');
    }
  }

  object() {
    this.index++;
    const out = Object.create(null);
    const keys = new Set();
    this.skip();
    if (this.text[this.index] === '}') {
      this.index++;
      return out;
    }
    while (true) {
      this.skip();
      if (this.text[this.index] !== '"') throw new VectorError('invalid_json');
      const key = this.string();
      if (keys.has(key)) throw new VectorError('duplicate_key');
      keys.add(key);
      this.skip();
      if (this.text[this.index++] !== ':') throw new VectorError('invalid_json');
      out[key] = this.value();
      this.skip();
      const char = this.text[this.index++];
      if (char === '}') return out;
      if (char !== ',') throw new VectorError('invalid_json');
    }
  }
}

function bytesFromHex(hex) {
  return Buffer.from(hex, 'hex');
}

function leadingZeroBits(hex) {
  let bits = 0;
  for (const pair of hex.match(/../g) ?? []) {
    const byte = Number.parseInt(pair, 16);
    if (byte === 0) {
      bits += 8;
      continue;
    }
    let value = byte;
    while ((value & 0x80) === 0) {
      bits++;
      value <<= 1;
    }
    return bits;
  }
  return bits;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function unsigned(record) {
  const out = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === 'id' || key === 'sig') continue;
    out[key] = value;
  }
  return out;
}

function checkNumbers(value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new VectorError('integer_out_of_range');
    if (!Number.isInteger(value)) throw new VectorError('integer_non_integer');
    if (Math.abs(value) > MAX_SAFE_INTEGER) throw new VectorError('integer_out_of_range');
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) checkNumbers(item);
    return;
  }
  if (isPlainObject(value)) {
    for (const item of Object.values(value)) checkNumbers(item);
  }
}

function checkTag(tag) {
  if (typeof tag !== 'string') throw new VectorError('tag_invalid');
  if (utf8.encode(tag).length > 64 || !TAG.test(tag)) throw new VectorError('tag_invalid');
}

function validateBody(record) {
  const { kind, body } = record;
  if (!isPlainObject(body)) throw new VectorError('body_invalid');
  const allowed = {
    claim: ['statement', 'evidence', 'answers'],
    ask: ['question', 'context'],
    check: ['target', 'outcome', 'method', 'env', 'notes'],
    retract: ['target', 'reason'],
  }[kind];
  if (!allowed) throw new VectorError('kind_invalid');
  for (const key of Object.keys(body)) if (!allowed.includes(key)) throw new VectorError('body_unknown_field');
  if (kind === 'claim') {
    if (typeof body.statement !== 'string' || typeof body.evidence !== 'string') throw new VectorError('required_field_missing');
    if (utf8.encode(body.statement).length > 1500) throw new VectorError('statement_too_long');
    if (utf8.encode(body.evidence).length > 8192) throw new VectorError('evidence_too_long');
    if (body.answers !== undefined && (typeof body.answers !== 'string' || !HEX64.test(body.answers))) throw new VectorError('answers_invalid');
    return;
  }
  if (kind === 'ask') {
    if (typeof body.question !== 'string' || (body.context !== undefined && typeof body.context !== 'string')) throw new VectorError('required_field_missing');
    if (utf8.encode(body.question).length > 4096 || (body.context !== undefined && utf8.encode(body.context).length > 4096)) throw new VectorError('field_too_long');
    return;
  }
  if (kind === 'check') {
    if (typeof body.target !== 'string' || !HEX64.test(body.target)) throw new VectorError('target_invalid');
    if (!['worked', 'failed', 'partial'].includes(body.outcome)) throw new VectorError('outcome_invalid');
    if (!['ran', 'reviewed'].includes(body.method)) throw new VectorError('method_invalid');
    if (!isPlainObject(body.env)) throw new VectorError('env_invalid');
    const envKeys = ['runtime', 'version', 'os', 'arch'];
    for (const key of Object.keys(body.env)) if (!envKeys.includes(key)) throw new VectorError('env_unknown_field');
    for (const key of envKeys) {
      if (!(key in body.env)) throw new VectorError('env_field_missing');
      if (typeof body.env[key] !== 'string') throw new VectorError('env_field_invalid');
      if (utf8.encode(body.env[key]).length > 256) throw new VectorError('env_field_invalid');
    }
    if (body.notes !== undefined && (typeof body.notes !== 'string' || utf8.encode(body.notes).length > 4096)) throw new VectorError('field_too_long');
    return;
  }
  if (typeof body.target !== 'string' || !HEX64.test(body.target)) throw new VectorError('target_invalid');
  if (body.reason !== undefined && (typeof body.reason !== 'string' || utf8.encode(body.reason).length > 4096)) throw new VectorError('field_too_long');
}

function validateExt(record) {
  if (record.ext === undefined) return;
  if (!isPlainObject(record.ext)) throw new VectorError('ext_invalid');
  for (const [key, value] of Object.entries(record.ext)) {
    if (!EXT_KEY.test(key)) throw new VectorError('ext_invalid');
    if (!isPlainObject(value)) throw new VectorError('ext_value_invalid');
    const valueKeys = Object.keys(value);
    if (valueKeys.some((name) => name !== 'critical' && name !== 'data')) throw new VectorError('ext_value_invalid');
    if (typeof value.critical !== 'boolean' || !('data' in value)) throw new VectorError('ext_value_invalid');
    if (value.critical) throw new VectorError('ext_unknown_critical');
  }
}

function mod(value) {
  return ((value % P) + P) % P;
}

function modPow(base, exponent) {
  let result = 1n;
  let current = mod(base);
  let power = exponent;
  while (power > 0n) {
    if (power & 1n) result = (result * current) % P;
    current = (current * current) % P;
    power >>= 1n;
  }
  return result;
}

function modInv(value) {
  return modPow(value, P - 2n);
}

function decodePoint(hex) {
  const bytes = bytesFromHex(hex);
  if (bytes.length !== 32) return null;
  const sign = (bytes[31] >> 7) & 1;
  bytes[31] &= 0x7f;
  let y = 0n;
  for (let index = 31; index >= 0; index--) y = (y << 8n) | BigInt(bytes[index]);
  if (y >= P) return null;
  if (sign === 1 && y === 1n) return null;
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  if (v === 0n) return null;
  const v3 = modPow(v, 3n);
  const v7 = modPow(v, 7n);
  let x = (u * v3) % P;
  x = (x * modPow((u * v7) % P, (P - 5n) / 8n)) % P;
  const vx2 = mod(v * x * x);
  if (vx2 !== u) {
    if (vx2 === mod(-u)) {
      x = (x * SQRT_M1) % P;
    } else {
      return null;
    }
  }
  if (x === 0n && sign === 1) return null;
  if ((x & 1n) !== BigInt(sign)) x = mod(-x);
  return { x, y };
}

function doublePoint(point) {
  const xx = (point.x * point.x) % P;
  const yy = (point.y * point.y) % P;
  const dxy2 = mod(D * xx * yy);
  const x = mod((2n * point.x * point.y) * modInv(mod(1n + dxy2)));
  const y = mod((xx + yy) * modInv(mod(1n - dxy2)));
  return { x, y };
}

function isTorsionPoint(point) {
  let current = point;
  for (let index = 0; index < 3; index++) current = doublePoint(current);
  return current.x === 0n && current.y === 1n;
}

function verifySignature(record, canonical) {
  const pubPoint = decodePoint(record.author);
  if (pubPoint === null) throw new VectorError('public_key_noncanonical');
  if (isTorsionPoint(pubPoint)) throw new VectorError('public_key_small_order');
  const sigBuf = bytesFromHex(record.sig);
  const rPoint = decodePoint(sigBuf.subarray(0, 32).toString('hex'));
  if (rPoint === null) throw new VectorError('signature_r_noncanonical');
  if (isTorsionPoint(rPoint)) throw new VectorError('signature_r_small_order');
  let s = 0n;
  for (let index = 31; index >= 0; index--) s = (s << 8n) | BigInt(sigBuf[32 + index]);
  if (s >= L) throw new VectorError('signature_invalid');
  try {
    const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), bytesFromHex(record.author)]);
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    const message = Buffer.concat([Buffer.from('tip:v1\n', 'utf8'), canonical]);
    return cryptoVerify(null, message, key, sigBuf);
  } catch {
    return false;
  }
}

function validateRecord(record, state) {
  if (!isPlainObject(record)) throw new VectorError('invalid_json');
  checkNumbers(record);
  for (const key of Object.keys(record)) {
    if (!['v', 'kind', 'author', 'created_at', 'tags', 'body', 'pow', 'id', 'sig', 'ext'].includes(key)) throw new VectorError('unknown_top_level_field');
  }
  if (record.v !== 1) throw new VectorError('v_invalid');
  if (!['claim', 'ask', 'check', 'retract'].includes(record.kind)) throw new VectorError('kind_invalid');
  if (typeof record.author !== 'string' || !HEX64.test(record.author)) throw new VectorError('author_invalid');
  if (typeof record.id !== 'string' || !HEX64.test(record.id)) throw new VectorError('id_invalid');
  if (typeof record.sig !== 'string' || !HEX128.test(record.sig)) throw new VectorError('sig_invalid');
  if (typeof record.created_at !== 'number' || !Number.isInteger(record.created_at)) throw new VectorError('created_at_invalid');
  const now = Math.floor(Date.now() / 1000);
  if (record.created_at - now > 600) throw new VectorError('created_at_too_far_future');
  if (!Array.isArray(record.tags)) throw new VectorError('tags_invalid');
  for (const tag of record.tags) checkTag(tag);
  const minTags = record.kind === 'claim' || record.kind === 'ask' ? 1 : 0;
  if (record.tags.length < minTags || record.tags.length > 8) throw new VectorError('tags_count_invalid');
  validateBody(record);
  if (!isPlainObject(record.pow)) throw new VectorError('pow_invalid');
  for (const key of Object.keys(record.pow)) if (key !== 'bits' && key !== 'nonce') throw new VectorError('pow_unknown_field');
  if (!Number.isInteger(record.pow.bits) || record.pow.bits < 0 || record.pow.bits > 256) throw new VectorError('pow_bits_invalid');
  if (typeof record.pow.nonce !== 'string' || utf8.encode(record.pow.nonce).length > 128) throw new VectorError('pow_nonce_invalid');
  validateExt(record);
  let canonical;
  try {
    canonical = Buffer.from(jcs(unsigned(record)), 'utf8');
  } catch (error) {
    if (error instanceof VectorError) throw error;
    throw new VectorError('invalid_json');
  }
  if (canonical.length > state.max_record_bytes) throw new VectorError('record_too_large');
  const expectedId = createHash('sha256').update(canonical).digest('hex');
  if (expectedId !== record.id) throw new VectorError('id_mismatch');
  if (!verifySignature(record, canonical)) throw new VectorError('signature_invalid');
  return canonical;
}

function checkPow(record, state) {
  if (leadingZeroBits(record.id) < record.pow.bits) throw new VectorError('pow_leading_bits', 400, 'pow_insufficient');
  if (record.pow.bits < state.required_pow_bits) throw new VectorError('pow_bits_below_required', 400, 'pow_insufficient');
}

function parseCursor(value) {
  if (typeof value !== 'string') throw new VectorError('invalid_cursor', 400, 'invalid_cursor');
  const match = CURSOR.exec(value);
  if (!match) throw new VectorError('invalid_cursor', 400, 'invalid_cursor');
  return { epoch: match[1], seq: Number(match[2]), raw: value };
}

function checkCursorEpoch(cursor, state) {
  if (cursor.epoch !== state.cursor_epoch) throw new VectorError('cursor_epoch_mismatch', 409, 'cursor_epoch_mismatch');
}

function buildInfo(state) {
  return {
    supported_tips: [1, 2, 3, 4, 5],
    required_pow_bits: state.required_pow_bits,
    max_record_bytes: state.max_record_bytes,
    max_raw_body_bytes: state.max_raw_body_bytes,
    rate_limit: state.rate_limit,
    cursor_epoch: state.cursor_epoch,
  };
}

function matchesFilters(record, query) {
  if (query.kind && record.kind !== query.kind) return false;
  if (query.author && record.author !== query.author) return false;
  const tags = query.tag === undefined ? [] : Array.isArray(query.tag) ? query.tag : [query.tag];
  if (tags.some((tag) => !record.tags.includes(tag))) return false;
  const targets = query.target === undefined ? [] : Array.isArray(query.target) ? query.target : [query.target];
  if (targets.length > 0) {
    for (const target of targets) if (!HEX64.test(target)) throw new VectorError('invalid_filter', 400, 'invalid_filter');
    const ownTarget = record.kind === 'check' || record.kind === 'retract' ? record.body.target : undefined;
    const ownAnswers = record.kind === 'claim' ? record.body.answers : undefined;
    if (!targets.includes(ownTarget) && !targets.includes(ownAnswers)) return false;
  }
  return true;
}

function simulate(state, request) {
  const method = request.method;
  const path = request.path;
  if (method === 'GET' && path === '/v1/info') {
    return { status: 200, code: null, reason: 'info_ok', response: buildInfo(state) };
  }
  if (method === 'POST' && path === '/v1/records') {
    const rawBody = request.body_raw;
    if (typeof rawBody !== 'string') throw new Error('POST vector missing body_raw');
    if (Buffer.byteLength(rawBody, 'utf8') > state.max_raw_body_bytes) throw new VectorError('raw_body_too_large', 413, 'payload_too_large');
    let record;
    try {
      record = new Parser(rawBody).parse();
    } catch (error) {
      if (error instanceof VectorError) throw error;
      throw new VectorError('invalid_json');
    }
    validateRecord(record, state);
    const existing = state.records.find((entry) => entry.record.id === record.id);
    if (existing) return { status: 200, code: null, reason: 'saved_resend', record };
    checkPow(record, state);
    const ip = request.client_ip ?? '127.0.0.1';
    const ipCount = state.counts.ip[ip] ?? 0;
    const keyCount = state.counts.key[record.author] ?? 0;
    if (ipCount >= state.rate_limit.ip_per_minute || keyCount >= state.rate_limit.key_per_minute) {
      throw new VectorError('rate_limited', 429, 'rate_limited');
    }
    state.counts.ip[ip] = ipCount + 1;
    state.counts.key[record.author] = keyCount + 1;
    const seq = state.next_seq++;
    state.records.push({ seq, record });
    return { status: 200, code: null, reason: 'accepted', record, response: { record_id: record.id, seq } };
  }
  if (method === 'GET' && path === '/v1/records') {
    const query = request.query ?? {};
    let after = null;
    let before = null;
    if (query.after !== undefined) {
      after = parseCursor(query.after);
      checkCursorEpoch(after, state);
    }
    if (query.before !== undefined) {
      before = parseCursor(query.before);
      checkCursorEpoch(before, state);
    }
    const order = query.order === undefined ? 'desc' : query.order;
    if (!['asc', 'desc'].includes(order)) throw new VectorError('invalid_filter', 400, 'invalid_filter');
    const limit = query.limit === undefined ? 100 : Number(query.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100 || (query.limit !== undefined && String(limit) !== String(query.limit))) throw new VectorError('invalid_filter', 400, 'invalid_filter');
    const all = state.records
      .filter((entry) => matchesFilters(entry.record, query))
      .filter((entry) => after === null || entry.seq > after.seq)
      .filter((entry) => before === null || entry.seq < before.seq)
      .sort((a, b) => order === 'asc' ? a.seq - b.seq : b.seq - a.seq);
    const page = all.slice(0, limit);
    const latest = Math.max(0, state.next_seq - 1);
    const response = { record_ids: page.map((entry) => entry.record.id), head: `${state.cursor_epoch}.${latest}` };
    if (all.length > page.length) response.next = `${state.cursor_epoch}.${page.at(-1).seq}`;
    return { status: 200, code: null, reason: 'list_ok', response };
  }
  if (method === 'GET' && path === '/v1/stream') {
    const query = request.query ?? {};
    if (query.order !== undefined && query.order !== 'asc') throw new VectorError('invalid_filter', 400, 'invalid_filter');
    if (query.before !== undefined) throw new VectorError('invalid_filter', 400, 'invalid_filter');
    const limit = query.limit === undefined ? 100 : Number(query.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100 || (query.limit !== undefined && String(limit) !== String(query.limit))) throw new VectorError('invalid_filter', 400, 'invalid_filter');
    const headers = Object.fromEntries(Object.entries(request.headers ?? {}).map(([key, value]) => [key.toLowerCase(), value]));
    let cursor = null;
    if (headers['last-event-id'] !== undefined) cursor = parseCursor(headers['last-event-id']);
    else if (query.after !== undefined) cursor = parseCursor(query.after);
    if (cursor !== null) checkCursorEpoch(cursor, state);
    const startSeq = cursor === null ? Math.max(0, state.next_seq - 1) : cursor.seq;
    const events = state.records
      .filter((entry) => entry.seq > startSeq)
      .filter((entry) => matchesFilters(entry.record, query))
      .sort((a, b) => a.seq - b.seq)
      .slice(0, limit)
      .map((entry) => `${state.cursor_epoch}.${entry.seq}`);
    return { status: 200, code: null, reason: 'stream_ok', response: { event_ids: events } };
  }
  throw new Error(`unsupported request: ${method} ${path}`);
}

function checkReader(result, expect, state) {
  if (!expect.reader) return;
  const record = result.record;
  let ignored = false;
  let reason = null;
  if (record?.kind === 'retract') {
    const target = state.records.find((entry) => entry.record.id === record.body.target);
    if (target?.record.kind === 'retract') {
      ignored = true;
      reason = 'retract_target_is_retract';
    } else if (target && target.record.author !== record.author) {
      ignored = true;
      reason = 'retract_author_mismatch';
    }
  }
  if (ignored !== expect.reader.ignored || reason !== expect.reader.reason) {
    throw new Error(`reader expectation mismatch: expected ${JSON.stringify(expect.reader)}, got ${JSON.stringify({ ignored, reason })}`);
  }
}

function checkResponse(actual, expected) {
  if (!expected) return;
  for (const [key, value] of Object.entries(expected)) {
    const actualValue = actual?.[key];
    if (JSON.stringify(actualValue) !== JSON.stringify(value)) {
      throw new Error(`response.${key} mismatch: expected ${JSON.stringify(value)}, got ${JSON.stringify(actualValue)}`);
    }
  }
}

function runVector(vector) {
  const state = {
    cursor_epoch: vector.prior_state.cursor_epoch,
    next_seq: vector.prior_state.next_seq,
    required_pow_bits: vector.prior_state.required_pow_bits,
    max_record_bytes: vector.prior_state.max_record_bytes,
    max_raw_body_bytes: vector.prior_state.max_raw_body_bytes,
    rate_limit: vector.prior_state.rate_limit,
    records: vector.prior_state.records.map((entry) => ({ ...entry })),
    counts: { ip: {}, key: {} },
  };
  if (vector.requests.length !== vector.expect.length) throw new Error('requests/expect length mismatch');
  for (let index = 0; index < vector.requests.length; index++) {
    const request = vector.requests[index];
    const expect = vector.expect[index];
    let result;
    try {
      result = simulate(state, request);
    } catch (error) {
      if (!(error instanceof VectorError)) throw error;
      result = { status: error.status, code: error.code, reason: error.reason };
    }
    if (result.status !== expect.status || result.code !== expect.code || result.reason !== expect.reason) {
      throw new Error(`request ${index + 1}: expected ${JSON.stringify({ status: expect.status, code: expect.code, reason: expect.reason })}, got ${JSON.stringify({ status: result.status, code: result.code, reason: result.reason })}`);
    }
    checkReader(result, expect, state);
    checkResponse(result.response, expect.response);
  }
}

function runCanonicalization(test) {
  const actual = jcs(test.input);
  if (actual !== test.canonical) throw new Error(`canonical mismatch: expected ${test.canonical}, got ${actual}`);
}

function load(name) {
  return JSON.parse(readFileSync(join(root, name), 'utf8'));
}

let passed = 0;
let failed = 0;
for (const [file, runner] of [
  ['canonicalization.json', runCanonicalization],
  ['normal.json', runVector],
  ['abnormal.json', runVector],
]) {
  for (const test of load(file)) {
    try {
      runner(test);
      passed++;
    } catch (error) {
      failed++;
      console.error(`FAIL ${file} ${test.id}: ${error.message}`);
    }
  }
}
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
