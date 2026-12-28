import { base64urlEncode, randomBase64url, toArrayBuffer, utf8Encode } from "./base64url.js";
import { ZanAuthError } from "./errors.js";
import type { Jwk } from "./types.js";

export interface AlgSpec {
  jose: string;
  importAlg: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
  verifyAlg: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  signAlg: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  expectedKty: string;
  expectedCrv?: string;
}

const ALG_SPECS: Record<string, AlgSpec> = {
  EdDSA: {
    jose: "EdDSA",
    importAlg: { name: "Ed25519" },
    verifyAlg: { name: "Ed25519" },
    signAlg: { name: "Ed25519" },
    expectedKty: "OKP",
    expectedCrv: "Ed25519",
  },
  ES256: {
    jose: "ES256",
    importAlg: { name: "ECDSA", namedCurve: "P-256" },
    verifyAlg: { name: "ECDSA", hash: "SHA-256" },
    signAlg: { name: "ECDSA", hash: "SHA-256" },
    expectedKty: "EC",
    expectedCrv: "P-256",
  },
  ES384: {
    jose: "ES384",
    importAlg: { name: "ECDSA", namedCurve: "P-384" },
    verifyAlg: { name: "ECDSA", hash: "SHA-384" },
    signAlg: { name: "ECDSA", hash: "SHA-384" },
    expectedKty: "EC",
    expectedCrv: "P-384",
  },
  RS256: {
    jose: "RS256",
    importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    verifyAlg: { name: "RSASSA-PKCS1-v1_5" },
    signAlg: { name: "RSASSA-PKCS1-v1_5" },
    expectedKty: "RSA",
  },
  "ML-DSA-44": {
    jose: "ML-DSA-44",
    importAlg: { name: "ML-DSA-44" },
    verifyAlg: { name: "ML-DSA-44" },
    signAlg: { name: "ML-DSA-44" },
    expectedKty: "AKP",
  },
  "ML-DSA-65": {
    jose: "ML-DSA-65",
    importAlg: { name: "ML-DSA-65" },
    verifyAlg: { name: "ML-DSA-65" },
    signAlg: { name: "ML-DSA-65" },
    expectedKty: "AKP",
  },
  "ML-DSA-87": {
    jose: "ML-DSA-87",
    importAlg: { name: "ML-DSA-87" },
    verifyAlg: { name: "ML-DSA-87" },
    signAlg: { name: "ML-DSA-87" },
    expectedKty: "AKP",
  },
};

export function getAlgSpec(alg: string): AlgSpec | undefined {
  return ALG_SPECS[alg];
}

function unsupportedAlgError(alg: string, cause?: unknown): ZanAuthError {
  return new ZanAuthError(
    "unsupported_algorithm",
    `This JavaScript runtime does not support signature algorithm "${alg}" in WebCrypto. Change the app's signing algorithm setting in ZanAuth (for example to EdDSA, ES384, or RS256) or use a runtime with WebCrypto support for "${alg}".`,
    { cause },
  );
}

export function checkJwkMatchesAlg(jwk: Jwk, alg: string): ZanAuthError | null {
  const spec = getAlgSpec(alg);
  if (!spec) {
    return unsupportedAlgError(alg);
  }
  if (jwk.use !== undefined && jwk.use !== "sig") {
    return new ZanAuthError("invalid_key", `JWK use "${jwk.use}" is not "sig".`);
  }
  if (jwk.alg !== undefined && jwk.alg !== alg) {
    return new ZanAuthError(
      "invalid_key",
      `JWK alg "${jwk.alg}" does not match token header alg "${alg}".`,
    );
  }
  if (jwk.kty !== spec.expectedKty) {
    return new ZanAuthError(
      "invalid_key",
      `JWK kty "${jwk.kty}" does not match expected "${spec.expectedKty}" for "${alg}".`,
    );
  }
  if (spec.expectedCrv !== undefined && jwk.crv !== spec.expectedCrv) {
    return new ZanAuthError(
      "invalid_key",
      `JWK crv "${String(jwk.crv)}" does not match expected "${spec.expectedCrv}" for "${alg}".`,
    );
  }
  return null;
}

/**
 * Inner signature verification interface shared across ZanAuth SDKs:
 *   verify(alg, key, signingInput, signature) -> boolean
 */
export async function verify(
  alg: string,
  key: Jwk | CryptoKey,
  signingInput: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const spec = getAlgSpec(alg);
  if (!spec) {
    throw unsupportedAlgError(alg);
  }
  let cryptoKey: CryptoKey;
  if (typeof CryptoKey !== "undefined" && key instanceof CryptoKey) {
    cryptoKey = key;
  } else {
    const jwk = key as Jwk;
    const mismatch = checkJwkMatchesAlg(jwk, alg);
    if (mismatch) {
      throw mismatch;
    }
    const cleanJwk: JsonWebKey = { ...(jwk as JsonWebKey) };
    delete cleanJwk.key_ops;
    try {
      cryptoKey = await globalThis.crypto.subtle.importKey("jwk", cleanJwk, spec.importAlg, false, [
        "verify",
      ]);
    } catch (cause) {
      throw unsupportedAlgError(alg, cause);
    }
  }
  try {
    return await globalThis.crypto.subtle.verify(
      spec.verifyAlg,
      cryptoKey,
      toArrayBuffer(signature),
      toArrayBuffer(signingInput),
    );
  } catch (cause) {
    throw unsupportedAlgError(alg, cause);
  }
}

export async function importSignKey(key: Jwk | CryptoKey, alg: string): Promise<CryptoKey> {
  const spec = getAlgSpec(alg);
  if (!spec) {
    throw unsupportedAlgError(alg);
  }
  if (typeof CryptoKey !== "undefined" && key instanceof CryptoKey) {
    return key;
  }
  const cleanJwk: JsonWebKey = { ...(key as JsonWebKey) };
  delete cleanJwk.key_ops;
  try {
    return await globalThis.crypto.subtle.importKey("jwk", cleanJwk, spec.importAlg, false, [
      "sign",
    ]);
  } catch (cause) {
    throw unsupportedAlgError(alg, cause);
  }
}

export async function signData(
  alg: string,
  key: CryptoKey,
  signingInput: Uint8Array,
): Promise<Uint8Array> {
  const spec = getAlgSpec(alg);
  if (!spec) {
    throw unsupportedAlgError(alg);
  }
  try {
    const sig = await globalThis.crypto.subtle.sign(
      spec.signAlg,
      key,
      toArrayBuffer(signingInput),
    );
    return new Uint8Array(sig);
  } catch (cause) {
    throw unsupportedAlgError(alg, cause);
  }
}

export async function generatePkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomBase64url(32);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toArrayBuffer(utf8Encode(verifier)));
  const challenge = base64urlEncode(new Uint8Array(digest));
  return { verifier, challenge };
}
