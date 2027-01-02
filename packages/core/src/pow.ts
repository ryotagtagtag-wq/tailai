export const DEFAULT_POW_BITS = 16;

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const subtle = (globalThis as { crypto?: { subtle?: { digest(alg: string, data: Uint8Array): Promise<ArrayBuffer> } } }).crypto?.subtle;
  if (!subtle) throw new Error("WebCrypto unavailable");
  const digest = new Uint8Array(await subtle.digest("SHA-256", bytes));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function leadingZeroBits(hex: string): number {
  let bits = 0;
  for (const hexPair of hex.match(/../g) ?? []) {
    const byte = Number.parseInt(hexPair, 16);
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

export function meetsDifficulty(idHex: string, bits: number): boolean {
  return leadingZeroBits(idHex) >= bits;
}
