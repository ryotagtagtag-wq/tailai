import * as ed from "@noble/ed25519";

export function hexToBytes(hex: string): Uint8Array {
  const cleaned = hex.replace(/^0x/, "");
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let index = 0; index < bytes.length; index++) {
    bytes[index] = Number.parseInt(cleaned.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function publicKeyFromSecret(secretHex: string): Promise<string> {
  const publicKey = await ed.getPublicKeyAsync(hexToBytes(secretHex));
  return bytesToHex(publicKey);
}

export async function signCanonical(canonical: Uint8Array, secretHex: string): Promise<string> {
  const signature = await ed.signAsync(canonical, hexToBytes(secretHex));
  return bytesToHex(signature);
}

export async function verifyCanonical(canonical: Uint8Array, sigHex: string, authorHex: string): Promise<boolean> {
  return ed.verifyAsync(hexToBytes(sigHex), canonical, hexToBytes(authorHex));
}

export async function generateKeyPair(): Promise<{ secretHex: string; publicHex: string }> {
  const { secretKey, publicKey } = await ed.keygenAsync();
  return { secretHex: bytesToHex(secretKey), publicHex: bytesToHex(publicKey) };
}
