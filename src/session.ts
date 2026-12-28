import { base64urlDecode, base64urlEncode, randomBytes, toArrayBuffer, utf8Decode, utf8Encode } from "./base64url.js";
import { ZanAuthError } from "./errors.js";
import type { PendingSignIn, Session } from "./types.js";

/**
 * Cross-language sealed cookie format (shared across all ZanAuth SDKs):
 *   base64url_nopad( version (1 byte = 0x01) || nonce (12 bytes) || AES-256-GCM ciphertext + 16-byte tag )
 * Additional authenticated data (AAD): UTF-8 bytes of the cookie name, preventing
 * cross-cookie substitution (e.g. moving a pending cookie into the session cookie).
 * Keys: one 32-byte key or a list of keys; `seal` uses the first, `open` tries each in turn.
 */
export const SESSION_COOKIE_VERSION = 0x01;
export const SESSION_COOKIE = "za_session";
export const PENDING_COOKIE = "za_pending";
const NONCE_LENGTH = 12;
const KEY_LENGTH = 32;
const TAG_LENGTH = 16;
/** Sealed values longer than this are split across two cookies: `name` and `name.1`. */
const COOKIE_PART_LENGTH = 3800;
const MAX_COOKIE_PARTS = 2;

export interface SealedCookies {
  /** Cookies to set, keyed by name: `name`, plus `name.1` when split across two cookies. */
  readonly cookies: Record<string, string>;
  /** Cookie names to clear so a leftover chunk from an earlier, larger value is removed. */
  readonly clear: string[];
}

/** A single raw sealed value, or a map of request cookies by name. */
export type CookieSource = string | Record<string, string | undefined>;

function partNames(cookieName: string): string[] {
  return Array.from({ length: MAX_COOKIE_PARTS }, (_, i) => (i === 0 ? cookieName : `${cookieName}.${i}`));
}

/** Reassembles a split sealed cookie value; returns undefined if the first chunk is missing. */
export function joinCookie(cookies: Record<string, string | undefined>, cookieName: string): string | undefined {
  const [first, ...rest] = partNames(cookieName).map((name) => cookies[name]);
  return first ? first + rest.map((part) => part ?? "").join("") : undefined;
}

export type SessionKey = Uint8Array | CryptoKey;
export type SessionKeys = SessionKey | readonly SessionKey[];

function normalizeKeys(keys: SessionKeys): SessionKey[] {
  const list = Array.isArray(keys) ? keys : [keys];
  if (list.length === 0) {
    throw new ZanAuthError("invalid_config", "At least one 32-byte session sealing key is required.");
  }
  return list as SessionKey[];
}

async function importAesKey(key: SessionKey, usage: KeyUsage): Promise<CryptoKey> {
  if (typeof CryptoKey !== "undefined" && key instanceof CryptoKey) {
    return key;
  }
  if (!(key instanceof Uint8Array) || key.byteLength !== KEY_LENGTH) {
    throw new ZanAuthError(
      "invalid_config",
      `Session sealing key must be exactly ${KEY_LENGTH} bytes (256 bits) for AES-256-GCM.`,
    );
  }
  return await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "AES-GCM", length: 256 },
    false,
    [usage],
  );
}

/**
 * Seals a JSON object into a cookie value bound to `cookieName`.
 * Uses the first key when multiple keys are supplied.
 */
export async function sealCookie<T>(
  value: T,
  keys: SessionKeys,
  cookieName: string,
): Promise<SealedCookies> {
  if (typeof cookieName !== "string" || cookieName.length === 0) {
    throw new ZanAuthError("invalid_config", "cookieName must be a non-empty string for AAD binding.");
  }
  const [firstKey] = normalizeKeys(keys);
  const cryptoKey = await importAesKey(firstKey!, "encrypt");
  const nonce = randomBytes(NONCE_LENGTH);
  const plaintext = utf8Encode(JSON.stringify(value));
  const aad = utf8Encode(cookieName);
  const encrypted = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(nonce),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      cryptoKey,
      toArrayBuffer(plaintext),
    ),
  );
  const out = new Uint8Array(1 + NONCE_LENGTH + encrypted.byteLength);
  out[0] = SESSION_COOKIE_VERSION;
  out.set(nonce, 1);
  out.set(encrypted, 1 + NONCE_LENGTH);
  const sealed = base64urlEncode(out);
  if (sealed.length > COOKIE_PART_LENGTH * MAX_COOKIE_PARTS) {
    throw new ZanAuthError(
      "invalid_config",
      "The organization's signing algorithm makes the session too large for cookies; keep the session in your own store.",
    );
  }
  const cookies: Record<string, string> = {};
  const clear: string[] = [];
  partNames(cookieName).forEach((name, i) => {
    const part = sealed.slice(i * COOKIE_PART_LENGTH, (i + 1) * COOKIE_PART_LENGTH);
    if (part) cookies[name] = part;
    else clear.push(name);
  });
  return { cookies, clear };
}

/**
 * Opens and verifies a sealed cookie value bound to `cookieName`.
 * Tries each supplied key in turn to support zero-downtime key rotation.
 */
export async function openCookie<T>(
  source: CookieSource,
  keys: SessionKeys,
  cookieName: string,
): Promise<T> {
  if (typeof cookieName !== "string" || cookieName.length === 0) {
    throw new ZanAuthError("invalid_config", "cookieName must be a non-empty string for AAD binding.");
  }
  const cookieValue =
    typeof source === "object" && source !== null ? joinCookie(source, cookieName) : source;
  if (typeof cookieValue !== "string" || cookieValue.length === 0) {
    throw new ZanAuthError("invalid_session", "Session cookie value is empty.");
  }
  let raw: Uint8Array;
  try {
    raw = base64urlDecode(cookieValue);
  } catch {
    throw new ZanAuthError("invalid_session", "Session cookie is not valid base64url.");
  }
  if (raw.byteLength < 1 + NONCE_LENGTH + TAG_LENGTH) {
    throw new ZanAuthError("invalid_session", "Session cookie is truncated.");
  }
  const version = raw[0];
  if (version !== SESSION_COOKIE_VERSION) {
    throw new ZanAuthError(
      "invalid_session",
      `Unsupported session cookie version: ${String(version)}.`,
    );
  }
  const nonce = raw.subarray(1, 1 + NONCE_LENGTH);
  const ciphertext = raw.subarray(1 + NONCE_LENGTH);
  const aad = utf8Encode(cookieName);
  const keyList = normalizeKeys(keys);

  let plaintext: ArrayBuffer | undefined;
  for (const candidate of keyList) {
    const cryptoKey = await importAesKey(candidate, "decrypt");
    try {
      plaintext = await globalThis.crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(nonce),
          additionalData: toArrayBuffer(aad),
          tagLength: 128,
        },
        cryptoKey,
        toArrayBuffer(ciphertext),
      );
      break;
    } catch {
      // Try next key in rotation list.
    }
  }

  if (!plaintext) {
    throw new ZanAuthError("invalid_session", "Session cookie failed authentication or decryption.");
  }
  try {
    return JSON.parse(utf8Decode(new Uint8Array(plaintext))) as T;
  } catch {
    throw new ZanAuthError("invalid_session", "Session cookie payload is not valid JSON.");
  }
}

// The stored field names are the same in every ZanAuth SDK, so each opens the others' cookies.
// They differ from the public names, so sealing and opening translate between the two.

/** Seals a session or a pending sign-in. A session's `claims` and `idToken` are not stored. */
export async function sealValue(
  value: Session | PendingSignIn,
  keys: SessionKeys,
  cookieName?: string,
): Promise<SealedCookies> {
  if ("codeVerifier" in value) {
    const stored = {
      state: value.state,
      nonce: value.nonce,
      code_verifier: value.codeVerifier,
      redirect_uri: value.redirectUri,
      ends: value.expiresAt,
    };
    return await sealCookie(stored, keys, cookieName ?? PENDING_COOKIE);
  }
  const stored = {
    access_token: value.accessToken,
    access_token_ends: value.accessTokenExpiresAt,
    refresh_token: value.refreshToken,
    sub: value.subject,
    iss: value.issuer,
    ends: value.expiresAt,
  };
  return await sealCookie(stored, keys, cookieName ?? SESSION_COOKIE);
}

function notA(what: string): ZanAuthError {
  return new ZanAuthError("invalid_session", `This cookie does not hold ${what}.`);
}

/** Refuses a session that has expired at `nowSeconds`. */
export async function openSession(
  source: CookieSource,
  keys: SessionKeys,
  nowSeconds: number,
  cookieName = SESSION_COOKIE,
): Promise<Session> {
  const stored = await openCookie<Record<string, unknown> | null>(source, keys, cookieName);
  if (
    typeof stored?.access_token !== "string" ||
    typeof stored.access_token_ends !== "number" ||
    typeof stored.ends !== "number"
  ) {
    throw notA("a session");
  }
  if (nowSeconds >= stored.ends) {
    throw new ZanAuthError("token_expired", "Session cookie has expired.");
  }
  const session: Session = {
    accessToken: stored.access_token,
    accessTokenExpiresAt: stored.access_token_ends,
    expiresAt: stored.ends,
  };
  if (typeof stored.refresh_token === "string" && stored.refresh_token) session.refreshToken = stored.refresh_token;
  if (typeof stored.sub === "string" && stored.sub) session.subject = stored.sub;
  if (typeof stored.iss === "string" && stored.iss) session.issuer = stored.iss;
  return session;
}

/** Refuses a pending sign-in that has expired at `nowSeconds`. */
export async function openPending(
  source: CookieSource,
  keys: SessionKeys,
  nowSeconds: number,
  cookieName = PENDING_COOKIE,
): Promise<PendingSignIn> {
  const stored = await openCookie<Record<string, unknown> | null>(source, keys, cookieName);
  if (
    typeof stored?.state !== "string" ||
    typeof stored.nonce !== "string" ||
    typeof stored.code_verifier !== "string" ||
    typeof stored.redirect_uri !== "string" ||
    typeof stored.ends !== "number"
  ) {
    throw notA("a pending sign-in");
  }
  if (nowSeconds >= stored.ends) {
    throw new ZanAuthError("pending_expired", "Pending sign-in has expired.");
  }
  return {
    state: stored.state,
    nonce: stored.nonce,
    codeVerifier: stored.code_verifier,
    redirectUri: stored.redirect_uri,
    expiresAt: stored.ends,
  };
}

/**
 * Generates a fresh random 32-byte key suitable for AES-256-GCM session sealing.
 */
export function generateSessionKey(): Uint8Array {
  return randomBytes(KEY_LENGTH);
}
