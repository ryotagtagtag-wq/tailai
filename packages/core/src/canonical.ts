import serialize from "canonicalize";

export function canonicalJson(value: unknown): string | undefined {
  return serialize(value);
}

export function canonicalBytes(value: unknown): Uint8Array {
  const text = serialize(value);
  if (text === undefined) {
    throw new Error("cannot canonicalize");
  }
  return new TextEncoder().encode(text);
}
