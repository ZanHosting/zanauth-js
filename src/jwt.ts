import {
  base64urlDecode,
  base64urlEncode,
  base64urlEncodeJson,
  constantTimeEqual,
  randomBase64url,
  utf8Decode,
  utf8Encode,
} from "./base64url.js";
import { getAlgSpec, importSignKey, signData, verify } from "./crypto.js";
import { ZanAuthError } from "./errors.js";
import type { Claims, Jwk } from "./types.js";

/** Clock leeway in seconds for `iat` and `nbf` checks, shared across all ZanAuth SDKs. */
export const CLOCK_LEEWAY_SECONDS = 30;

export interface ParsedJwt {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

export function parseJwt(token: string): ParsedJwt {
  if (typeof token !== "string" || token.length === 0) {
    throw new ZanAuthError("token_malformed", "Token must be a non-empty string.");
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new ZanAuthError("token_malformed", "JWT must have three dot-separated parts.");
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (!headerB64 || !payloadB64 || !sigB64) {
    throw new ZanAuthError("token_malformed", "JWT parts must be non-empty.");
  }

  let header: unknown;
  let payload: unknown;
  let signature: Uint8Array;
  try {
    header = JSON.parse(utf8Decode(base64urlDecode(headerB64)), textOnly);
    payload = JSON.parse(utf8Decode(base64urlDecode(payloadB64)), textOnly);
    signature = base64urlDecode(sigB64);
  } catch {
    throw new ZanAuthError("token_malformed", "JWT could not be decoded.");
  }

  if (!isPlainObject(header) || !isPlainObject(payload)) {
    throw new ZanAuthError("token_malformed", "JWT header and payload must be JSON objects.");
  }

  return {
    header,
    payload,
    signingInput: utf8Encode(`${headerB64}.${payloadB64}`),
    signature,
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Whether an `aud` claim, one value or several, names one of the expected audiences. */
export function audienceMatches(claim: unknown, expected: string | string[]): boolean {
  const named = normalizeAudience(claim);
  return named !== null && (Array.isArray(expected) ? expected : [expected]).some((aud) => named.includes(aud));
}

function normalizeAudience(aud: unknown): string[] | null {
  if (typeof aud === "string" && aud.length > 0) {
    return [aud];
  }
  if (Array.isArray(aud) && aud.length > 0 && aud.every((item) => typeof item === "string" && item.length > 0)) {
    return aud;
  }
  return null;
}

export interface VerifyJwtOptions {
  expectedIssuer: string;
  expectedAudience: string | string[];
  allowedAlgorithms: string[];
  /** For access tokens: ["at+jwt", "application/at+jwt"]. */
  requiredTypes?: string[];
  optionalTypes?: readonly string[];
  authorizedParty?: string;
  expectedNonce?: string;
  nowSeconds: number;
  resolveKey: (kid: string) => Promise<Jwk | null>;
}

/** JSON.parse reads half a surrogate pair, such as "\ud800", which is no text. The other SDKs refuse it too. */
function textOnly(name: string, value: unknown): unknown {
  if (/\p{Surrogate}/u.test(name) || (typeof value === "string" && /\p{Surrogate}/u.test(value))) {
    throw new Error("Half a surrogate pair");
  }
  return value;
}

/** Gives the claims of a token that passes every check, and throws `ZanAuthError` otherwise. */
export async function verifyJwt(token: string, options: VerifyJwtOptions): Promise<Claims> {
  const { header, payload, signingInput, signature } = parseJwt(token);

  const alg = header.alg;
  if (typeof alg !== "string" || alg.length === 0) {
    throw new ZanAuthError("token_malformed", "JWT header alg must be a non-empty string.");
  }
  if (alg.toLowerCase() === "none") {
    throw new ZanAuthError("algorithm_not_allowed", 'JWT algorithm "none" is never allowed.');
  }
  if (!options.allowedAlgorithms.includes(alg)) {
    throw new ZanAuthError("algorithm_not_allowed", `JWT algorithm "${alg}" is not allowed by discovery.`);
  }
  if (!getAlgSpec(alg)) {
    throw new ZanAuthError(
        "unsupported_algorithm",
        `JWT algorithm "${alg}" is not supported by this SDK. Change the app's signing algorithm setting in ZanAuth.`,
      );
  }

  if (Object.hasOwn(header, "crit")) {
    throw new ZanAuthError("invalid_token", "JWT header has critical extensions (crit), and this SDK supports none.");
  }

  if (options.requiredTypes && options.requiredTypes.length > 0) {
    const typ = header.typ;
    if (typeof typ !== "string" || !options.requiredTypes.includes(typ.toLowerCase())) {
      throw new ZanAuthError(
          "invalid_token_type",
          `JWT header typ must be one of: ${options.requiredTypes.join(", ")}.`,
        );
    }
  }

  // When `typ` is optional (ID tokens), reject any token that sets it to an unexpected value.
  if (options.optionalTypes && header.typ !== undefined) {
    if (typeof header.typ !== "string" || !options.optionalTypes.includes(header.typ.toLowerCase())) {
      throw new ZanAuthError("invalid_token_type", `JWT header typ must be absent or one of: ${options.optionalTypes.join(", ")}.`);
    }
  }

  // Validate claims before hitting JWKS network on obviously invalid tokens.
  const iss = payload.iss;
  if (typeof iss !== "string" || iss.length === 0) {
    throw new ZanAuthError("invalid_issuer", "JWT payload iss is required.");
  }
  if (!constantTimeEqual(iss, options.expectedIssuer)) {
    throw new ZanAuthError("invalid_issuer", "JWT issuer does not match expected issuer.");
  }

  const claimAuds = normalizeAudience(payload.aud);
  if (!claimAuds) {
    throw new ZanAuthError("invalid_token", "JWT payload aud is required.");
  }
  const expectedAuds = Array.isArray(options.expectedAudience)
    ? options.expectedAudience
    : [options.expectedAudience];
  if (expectedAuds.length === 0 || !expectedAuds.some((aud) => claimAuds.includes(aud))) {
    throw new ZanAuthError("invalid_audience", "JWT audience does not match expected audience.");
  }

  // OIDC Core 3.1.3.7: tokens with multiple audiences must name this client as `azp`.
  if (options.authorizedParty !== undefined && claimAuds.length > 1 && payload.azp !== options.authorizedParty) {
    throw new ZanAuthError("invalid_audience", "JWT azp must be this client when aud has several values.");
  }

  const exp = payload.exp;
  if (typeof exp !== "number" || !Number.isInteger(exp)) {
    throw new ZanAuthError("invalid_token", "JWT payload exp must be an integer timestamp.");
  }
  // Strict exp check: no leeway.
  if (options.nowSeconds >= exp) {
    throw new ZanAuthError("token_expired", "Token has expired.");
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isInteger(payload.nbf)) {
      throw new ZanAuthError("invalid_token", "JWT payload nbf must be an integer timestamp.");
    }
    if (options.nowSeconds + CLOCK_LEEWAY_SECONDS < payload.nbf) {
      throw new ZanAuthError("token_not_yet_valid", "Token is not valid yet.");
    }
  }

  if (typeof payload.iat !== "number" || !Number.isInteger(payload.iat)) {
    throw new ZanAuthError("invalid_token", "JWT payload iat must be an integer timestamp.");
  }
  if (payload.iat > options.nowSeconds + CLOCK_LEEWAY_SECONDS) {
    throw new ZanAuthError("token_not_yet_valid", "Token was issued in the future.");
  }

  if (typeof payload.sub !== "string" || payload.sub.length === 0) {
    throw new ZanAuthError("invalid_token", "JWT payload sub is required.");
  }

  if (options.expectedNonce !== undefined) {
    const nonce = payload.nonce;
    if (typeof nonce !== "string" || !constantTimeEqual(nonce, options.expectedNonce)) {
      throw new ZanAuthError("invalid_nonce", "ID token nonce does not match.");
    }
  }

  const kid = header.kid;
  if (typeof kid !== "string" || kid.length === 0) {
    throw new ZanAuthError("token_malformed", "JWT header kid must be a non-empty string.");
  }

  let jwk: Jwk | null;
  try {
    jwk = await options.resolveKey(kid);
  } catch (err) {
    throw err instanceof ZanAuthError ? err : new ZanAuthError("jwks_failed", "Failed to fetch JWKS.", { cause: err });
  }
  if (!jwk) {
    throw new ZanAuthError("unknown_key_id", `No signing key found for kid "${kid}".`);
  }

  try {
    const valid = await verify(alg, jwk, signingInput, signature);
    if (!valid) {
      throw new ZanAuthError("invalid_signature", "JWT signature verification failed.");
    }
  } catch (err) {
    throw err instanceof ZanAuthError ? err : new ZanAuthError("invalid_signature", "JWT signature verification failed.", { cause: err });
  }

  return toClaims(payload);
}

export function toClaims(payload: Record<string, unknown>): Claims {
  const text = (name: string) => {
    const value = payload[name];
    return typeof value === "string" ? value : undefined;
  };
  const time = (name: string) => {
    const value = payload[name];
    return Number.isInteger(value) ? (value as number) : undefined;
  };
  const scope = text("scope");
  return {
    subject: text("sub") ?? "",
    issuer: text("iss") ?? "",
    audience: normalizeAudience(payload.aud) ?? [],
    issuedAt: time("iat") ?? 0,
    expiresAt: time("exp") ?? 0,
    notBefore: time("nbf"),
    scope,
    clientId: text("client_id"),
    tokenId: text("jti"),
    raw: payload,
    hasScope: (name) => scope?.split(/\s+/).filter(Boolean).includes(name) ?? false,
  };
}

/**
 * Creates an RFC 7523 private_key_jwt client assertion valid for 60 seconds.
 */
export async function createClientAssertion(params: {
  clientId: string;
  tokenEndpoint: string;
  alg: string;
  privateKey: Jwk | CryptoKey;
  kid?: string;
  nowSeconds: number;
  lifetimeSeconds?: number;
}): Promise<string> {
  const lifetime = params.lifetimeSeconds ?? 60;
  const header: Record<string, string> = {
    alg: params.alg,
    typ: "JWT",
  };
  if (params.kid) {
    header.kid = params.kid;
  }
  const payload = {
    iss: params.clientId,
    sub: params.clientId,
    aud: params.tokenEndpoint,
    jti: randomBase64url(16),
    iat: params.nowSeconds,
    exp: params.nowSeconds + lifetime,
  };
  const signingInputStr = `${base64urlEncodeJson(header)}.${base64urlEncodeJson(payload)}`;
  const key = await importSignKey(params.privateKey, params.alg);
  const sig = await signData(params.alg, key, utf8Encode(signingInputStr));
  return `${signingInputStr}.${base64urlEncode(sig)}`;
}
