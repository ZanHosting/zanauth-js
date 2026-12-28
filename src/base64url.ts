const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8Encode(text: string): Uint8Array {
  return encoder.encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function base64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlDecode(input: string): Uint8Array {
  if (!/^[A-Za-z0-9\-_]*$/.test(input)) {
    throw new Error("Invalid base64url characters");
  }
  const mod = input.length % 4;
  if (mod === 1) {
    throw new Error("Invalid base64url length");
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + (mod === 0 ? "" : "=".repeat(4 - mod));
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  // atob takes a last character with bits no byte takes, as in "def"; the other SDKs refuse it, so this one does.
  if (base64urlEncode(out) !== input) {
    throw new Error("Invalid base64url ending");
  }
  return out;
}

export function base64urlEncodeJson(value: unknown): string {
  return base64urlEncode(utf8Encode(JSON.stringify(value)));
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function randomBase64url(byteLength = 32): string {
  return base64urlEncode(randomBytes(byteLength));
}

export function constantTimeEqual(a: string, b: string): boolean {
  const ab = utf8Encode(a);
  const bb = utf8Encode(b);
  const max = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < max; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Copy bytes into a fresh ArrayBuffer-backed Uint8Array<ArrayBuffer> to satisfy
 * WebCrypto's BufferSource typing across strict DOM libs.
 */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
