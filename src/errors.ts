import type { Claims } from "./types.js";

export const SDK_NAME = "zanauth-js";
export const SDK_VERSION = "2026.12.1";
export const SDK_USER_AGENT = `${SDK_NAME}/${SDK_VERSION}`;

/** Shared error code table used across all ZanAuth SDKs. */
export type ZanAuthErrorCode =
  | "invalid_config"
  | "missing_credential"
  | "network_error"
  | "http_error"
  | "oauth_error"
  | "discovery_failed"
  | "jwks_failed"
  | "token_malformed"
  | "algorithm_not_allowed"
  | "unsupported_algorithm"
  | "invalid_token_type"
  | "invalid_issuer"
  | "unknown_issuer"
  | "invalid_audience"
  | "token_expired"
  | "token_not_yet_valid"
  | "invalid_token"
  | "unknown_key_id"
  | "invalid_key"
  | "invalid_signature"
  | "invalid_nonce"
  | "subject_mismatch"
  | "invalid_state"
  | "invalid_callback"
  | "pending_expired"
  | "invalid_session";

/**
 * Typed error returned or thrown by the ZanAuth SDK.
 * Never includes tokens, client secrets, authorization codes, or cookie values.
 */
export class ZanAuthError extends Error {
  readonly code: ZanAuthErrorCode;
  readonly status?: number;
  readonly requestId?: string;
  readonly oauthError?: string;
  /** Problem-details response from an `api` call, including any rejected fields. */
  readonly problem?: unknown;

  constructor(
    code: ZanAuthErrorCode,
    message: string,
    options?: {
      status?: number;
      requestId?: string;
      oauthError?: string;
      problem?: unknown;
      cause?: unknown;
    },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "ZanAuthError";
    this.code = code;
    if (options?.status !== undefined) {
      this.status = options.status;
    }
    if (options?.requestId !== undefined) {
      this.requestId = options.requestId;
    }
    if (options?.problem !== undefined) {
      this.problem = options.problem;
    }
    if (options?.oauthError !== undefined) {
      this.oauthError = options.oauthError;
    }
  }

  toJSON(): Record<string, string | number | undefined> {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      status: this.status,
      requestId: this.requestId,
      oauthError: this.oauthError,
    };
  }
}

export type AuthResult =
  | {
      readonly signedIn: true;
      readonly claims: Claims;
      readonly token: string;
    }
  | {
      readonly signedIn: false;
      readonly code: ZanAuthErrorCode;
      /** What went wrong, in words. */
      readonly reason: string;
      readonly requestId?: string;
    };
