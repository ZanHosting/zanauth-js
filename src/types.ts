export interface DiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  introspection_endpoint?: string;
  userinfo_endpoint?: string;
  end_session_endpoint?: string;
  za_account_endpoint?: string;
  jwks_uri: string;
  response_types_supported?: string[];
  subject_types_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  token_endpoint_auth_signing_alg_values_supported?: string[];
  introspection_endpoint_auth_methods_supported?: string[];
  grant_types_supported?: string[];
  code_challenge_methods_supported?: string[];
  prompt_values_supported?: string[];
  scopes_supported?: string[];
  claims_supported?: string[];
  ui_locales_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
  client_id_metadata_document_supported?: boolean;
  authorization_response_iss_parameter_supported?: boolean;
}

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  x?: string;
  y?: string;
  d?: string;
  n?: string;
  e?: string;
  p?: string;
  q?: string;
  dp?: string;
  dq?: string;
  qi?: string;
  pub?: string;
  priv?: string;
  [key: string]: unknown;
}

export interface JwkSet {
  keys: Jwk[];
}

/** The verified claims of a token, or what ZanAuth says about a static API key. Times are Unix seconds. */
export interface Claims {
  /** `sub`, or "" when there is none. */
  readonly subject: string;
  /** `iss`, or "" when there is none. */
  readonly issuer: string;
  /** `aud`, always as a list. */
  readonly audience: string[];
  /** `iat`, or 0 when there is none. */
  readonly issuedAt: number;
  /** `exp`, or 0 when there is none. */
  readonly expiresAt: number;
  readonly notBefore?: number;
  readonly scope?: string;
  readonly clientId?: string;
  /** `jti`. */
  readonly tokenId?: string;
  /** Every claim under its name in the token. */
  readonly raw: Record<string, unknown>;
  /** Whether `scope` holds this scope. */
  hasScope(name: string): boolean;
}

export type ClientCredential =
  | string
  | {
      readonly type: "client_secret";
      readonly clientSecret: string;
    }
  | {
      readonly type: "private_key";
      /** JWK private key or WebCrypto CryptoKey used for RFC 7523 private_key_jwt assertions. */
      readonly key: CryptoKey | (JsonWebKey & { kid?: string; pub?: string; priv?: string });
      /** JOSE algorithm name (e.g. "EdDSA", "ES256", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"). */
      readonly alg: string;
      readonly kid?: string;
    };

export interface ClientOptions {
  /** Base URL for `client.api` calls. Defaults to "https://zanauth.com". */
  readonly apiUrl?: string;
  /**
   * Bearer token provider for `client.api` calls: a static API key or an access token for `apiUrl`.
   * Defaults to this client's own machine token when omitted.
   */
  readonly apiToken?: () => Promise<string>;
  /** Custom fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof globalThis.fetch;
  /** Returns the current time in Unix seconds (for tests). */
  clock?: () => number;
}

export interface SignInOptions {
  /** Defaults to ["openid", "profile", "email"]. */
  scopes?: string[];
  /** OIDC prompt value (e.g. "login", "consent", "select_account", "create", "none"). */
  prompt?: string;
  /** Preferred UI locales (space-separated or array). */
  uiLocales?: string | string[];
  loginHint?: string;
  /** The `za_invite_key` of an invite link, so that an invited user can sign up. */
  inviteKey?: string;
  /** The API the access token is for (RFC 8707): its audience URN or one of its resource URLs. */
  resource?: string;
  /** Further query parameters for the authorize URL, such as `max_age`. */
  extraParameters?: Record<string, string>;
}

/**
 * What `signIn.finish` needs from `signIn.start`. Times are Unix seconds.
 * Expires 7,500 seconds after signIn.start(): a sign-in at ZanAuth can take up to two hours.
 */
export interface PendingSignIn {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  expiresAt: number;
}

export interface SignInStart {
  url: string;
  pending: PendingSignIn;
}

/** A signed-in user's tokens. Times are Unix seconds. `claims` and `idToken` are not stored in the cookie. */
export interface Session {
  accessToken: string;
  accessTokenExpiresAt: number;
  refreshToken?: string;
  /** The verified ID token's subject and issuer, checked again during token refresh. */
  subject?: string;
  issuer?: string;
  expiresAt: number;
  /** Verified ID token claims returned by `finish` and `refresh`. */
  claims?: Claims;
  /**
   * Latest ID token, retained only for public apps (clients with no client credential) so sign-out can pass `id_token_hint` and skip the confirmation prompt. Omitted from sealed session cookies.
   */
  idToken?: string;
}

export interface AccessToken {
  token: string;
  tokenType: string;
  expiresAt: number;
  scope?: string;
}

/** ZanAuth's answer about a static API key (RFC 7662). */
export interface Introspection {
  readonly active: boolean;
  readonly subject?: string;
  readonly clientId?: string;
  readonly scope?: string;
  /** Unix seconds. */
  readonly expiresAt?: number;
  /** The whole answer under its field names. */
  readonly raw: Record<string, unknown>;
}

export interface RequestLike {
  headers: Headers | Record<string, string | string[] | undefined>;
}

export interface ClientIpOptions {
  /**
   * The user's IP address, which ZanAuth needs when the organization or app has the IP address check on,
   * or a static key is limited to address ranges. Pass the address your server saw the user at, or the
   * one your own proxy tells you, never a header a visitor can set.
   */
  clientIp?: string;
}

export interface AuthenticateOptions extends ClientIpOptions {
  /** Name of the session cookie. Defaults to "za_session". */
  cookieName?: string;
  /**
   * One 32-byte AES-256-GCM key or a rotation list of keys. When given, a request with no
   * Authorization: Bearer header is authenticated from the session cookie.
   */
  sessionKeys?: Uint8Array | CryptoKey | readonly (Uint8Array | CryptoKey)[];
}
