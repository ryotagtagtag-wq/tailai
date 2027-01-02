import { TailaiError } from "./errors.js";

const MAX_JSON_DEPTH = 64;

export function isWellFormedString(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      index++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

class StrictJsonParser {
  private index = 0;
  private depth = 0;

  constructor(private readonly text: string) {}

  parse(): unknown {
    this.skip();
    const value = this.value();
    this.skip();
    if (this.index !== this.text.length) throw new TailaiError("invalid_json");
    return value;
  }

  private skip(): void {
    while (this.index < this.text.length && /[\t\n\r ]/.test(this.text[this.index])) this.index++;
  }

  private value(): unknown {
    this.skip();
    const char = this.text[this.index];
    if (char === "{" || char === "[") {
      if (this.depth >= MAX_JSON_DEPTH) throw new TailaiError("nesting_too_deep");
      this.depth++;
      try {
        return char === "{" ? this.object() : this.array();
      } finally {
        this.depth--;
      }
    }
    if (char === '"') return this.string();
    if (char === "t" && this.text.slice(this.index, this.index + 4) === "true") {
      this.index += 4;
      return true;
    }
    if (char === "f" && this.text.slice(this.index, this.index + 5) === "false") {
      this.index += 5;
      return false;
    }
    if (char === "n" && this.text.slice(this.index, this.index + 4) === "null") {
      this.index += 4;
      return null;
    }
    return this.number();
  }

  private string(): string {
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
      if (char === "\\") {
        escaped = true;
        this.index++;
        continue;
      }
      if (char === '"') {
        this.index++;
        let value: unknown;
        try {
          value = JSON.parse(this.text.slice(start, this.index));
        } catch {
          throw new TailaiError("invalid_json");
        }
        if (typeof value !== "string" || !isWellFormedString(value)) throw new TailaiError("invalid_surrogate");
        return value;
      }
      if (char.charCodeAt(0) < 0x20) throw new TailaiError("invalid_json");
      this.index++;
    }
    throw new TailaiError("invalid_json");
  }

  private number(): number {
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(this.text.slice(this.index));
    if (!match) throw new TailaiError("invalid_json");
    this.index += match[0].length;
    if (/[.eE]/.test(match[0])) throw new TailaiError("number_non_integer_notation");
    return Number(match[0]);
  }

  private array(): unknown[] {
    this.index++;
    const out: unknown[] = [];
    this.skip();
    if (this.text[this.index] === "]") {
      this.index++;
      return out;
    }
    while (true) {
      out.push(this.value());
      this.skip();
      const char = this.text[this.index++];
      if (char === "]") return out;
      if (char !== ",") throw new TailaiError("invalid_json");
    }
  }

  private object(): Record<string, unknown> {
    this.index++;
    const out = Object.create(null) as Record<string, unknown>;
    const keys = new Set<string>();
    this.skip();
    if (this.text[this.index] === "}") {
      this.index++;
      return out;
    }
    while (true) {
      this.skip();
      if (this.text[this.index] !== '"') throw new TailaiError("invalid_json");
      const key = this.string();
      if (keys.has(key)) throw new TailaiError("duplicate_key");
      keys.add(key);
      this.skip();
      if (this.text[this.index++] !== ":") throw new TailaiError("invalid_json");
      out[key] = this.value();
      this.skip();
      const char = this.text[this.index++];
      if (char === "}") return out;
      if (char !== ",") throw new TailaiError("invalid_json");
    }
  }
}

export function parseJsonStrict(text: string): unknown {
  return new StrictJsonParser(text).parse();
}

export function parseRecordText(rawBody: string, maxBytes = 32768): unknown {
  if (new TextEncoder().encode(rawBody).length > maxBytes) {
    throw new TailaiError("raw_body_too_large", 413, "payload_too_large");
  }
  return parseJsonStrict(rawBody);
}
