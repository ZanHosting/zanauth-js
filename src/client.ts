import { type AccountApi, type Api, createAccountApi, createApi } from "./api/generated.js";
import { createAccountRequest, createRequest } from "./api/transport.js";
import { base64urlDecode, constantTimeEqual, randomBase64url, utf8Decode } from "./base64url.js";
import { generatePkcePair } from "./crypto.js";
import { type AuthResult, ZanAuthError } from "./errors.js";
import { readJsonResponse, safeFetch } from "./http.js";
import { audienceMatches, createClientAssertion, toClaims, verifyJwt } from "./jwt.js";
import { extractBearerToken, extractCookie } from "./request.js";
import {
  type CookieSource,
  joinCookie,
  openPending,
  openSession,
  type SealedCookies,
  sealValue,
  SESSION_COOKIE,
  type SessionKeys,
} from "./session.js";
import type {
  AccessToken,
  AuthenticateOptions,
  ClientIpOptions,
  ClientCredential,
  ClientOptions,
  DiscoveryDocument,
  Introspection,
  Jwk,
  JwkSet,
  Claims,
  PendingSignIn,
  RequestLike,
  Session,
  SignInOptions,
  SignInStart,
} from "./types.js";

const DEFAULT_SCOPES = ["openid", "profile", "email"];
const JWKS_MIN_REFETCH_MS = 60_000;
// Re-fetch discovery and JWKS after 10 minutes so removed keys stop being trusted.
const CACHE_MAX_AGE_MS = 600_000;
// A copy that can't be read again is used until this long after its last good read.
const CACHE_END_MS = 86_400_000;
// A sign-in at ZanAuth can take up to two hours, so the pending sign-in has to outlast that.
const DEFAULT_PENDING_LIFETIME_SECONDS = 7500;
// Used when ZanAuth does not say when the session ends.
const SESSION_LIFETIME_SECONDS = 86_400;
const ACCESS_TOKEN_TYPES = ["at+jwt", "application/at+jwt"];
// The authorize parameters the SDK sets from its own arguments and options.
const OWN_AUTHORIZE_PARAMETERS = new Set([
  "response_type",
  "client_id",
  "redirect_uri",
  "scope",
  "state",
  "nonce",
  "code_challenge",
  "code_challenge_method",
  "prompt",
  "login_hint",
  "ui_locales",
  "resource",
]);

interface TokenEndpointResponse {
  access_token: string;
  token_type?: string;
  expires_in?: number;
  scope?: string;
  id_token?: string;
  refresh_token?: string;
  za_session_exp?: number;
}

const DEFAULT_API_URL = "https://zanauth.com";

/**
 * The issuer names the signing keys and `apiUrl` carries a bearer token: https, or plain http to this
 * machine only.
 */
function requireSafeUrl(name: "issuer" | "apiUrl", address: string): void {
  let url: URL | undefined;
  try {
    url = new URL(address);
  } catch {
    // Said below.
  }
  const local = url?.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url?.protocol !== "https:" && !local) {
    throw new ZanAuthError("invalid_config", `${name} must use https, except on localhost.`);
  }
}

const IPV4 = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/** Refuses a given client IP that is no IPv4 or IPv6 address, before anything is sent. */
function requireIpAddress(address: string | undefined): void {
  if (address === undefined || IPV4.test(address)) return;
  // The URL parser reads an IPv6 address between brackets; the characters are checked first.
  if (typeof address === "string" && address.includes(":") && /^[0-9a-fA-F:.]+$/.test(address)) {
    try {
      new URL(`http://[${address}]/`);
      return;
    } catch {
      // Said below.
    }
  }
  throw new ZanAuthError("invalid_config", "clientIp must be an IP address.");
}

export class Client {
  readonly issuer: string;
  readonly clientId: string;
  readonly #credential?: ClientCredential;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly nowSeconds: () => number;

  private discoveryCache?: DiscoveryDocument;
  private discoveryReadMs = 0;
  private discoveryTriedMs = 0;
  private discoveryInFlight?: Promise<DiscoveryDocument>;
  private discoveryError?: unknown;
  private jwksCache = new Map<string, Jwk>();
  private jwksLoaded = false;
  private jwksReadMs = 0;
  private jwksTriedMs = 0;
  private jwksInFlight?: Promise<void>;
  private jwksError?: unknown;
  readonly #machineTokenCache = new Map<string, { token: AccessToken; lifetimeSeconds: number }>();

  readonly signIn: {
    start: (redirectUri: string, options?: SignInOptions) => Promise<SignInStart>;
    finish: (callbackUrl: string | URL, pending: PendingSignIn, options?: ClientIpOptions) => Promise<Session>;
  };

  readonly session: {
    /** `cookieName` defaults to "za_session" for a session and "za_pending" for a pending sign-in. */
    seal: (value: Session | PendingSignIn, keys: SessionKeys, cookieName?: string) => Promise<SealedCookies>;
    open: (source: CookieSource, keys: SessionKeys, cookieName?: string) => Promise<Session>;
    openPending: (source: CookieSource, keys: SessionKeys, cookieName?: string) => Promise<PendingSignIn>;
    refresh: (session: Session, options?: ClientIpOptions) => Promise<Session>;
  };

  readonly signOut: {
    url: (session: Session | undefined, returnTo: string) => Promise<string>;
  };

  readonly tokens: {
    /** Gives the claims, and throws `ZanAuthError` for a token that fails a check. */
    verifyAccessToken: (token: string, audience: string | string[]) => Promise<Claims>;
    /** Gives the claims, and throws `ZanAuthError` for a token that fails a check. */
    verifyIdToken: (token: string, nonce: string) => Promise<Claims>;
    introspect: (staticKey: string, options?: ClientIpOptions) => Promise<Introspection>;
  };

  readonly request: {
    authenticate: (
      req: RequestLike,
      audience: string | string[],
      options?: AuthenticateOptions,
    ) => Promise<AuthResult>;
  };

  readonly machine: {
    token: (scopes: string[], resource?: string) => Promise<AccessToken>;
  };

  /** Client for the customer-area management API, generated from ZanAuth's OpenAPI document. */
  readonly api: Api;

  /**
   * Hosted account page, userinfo endpoint, and account API calls. Account calls require an
   * account token (a machine token obtained with this app's credential for the account page
   * audience). Do not pass an organization's API key or a user's sign-in token. Obtain one with
   * `machine.token([], await client.account.url())`.
   */
  readonly account: AccountApi & {
    url: () => Promise<string>;
    /** Fetches userinfo claims for the user represented by an access token. */
    userinfo: (accessToken: string) => Promise<Record<string, unknown>>;
  };

  constructor(
    issuer: string,
    clientId: string,
    credential?: ClientCredential,
    options?: ClientOptions,
  ) {
    if (typeof issuer !== "string" || issuer.trim().length === 0) {
      throw new ZanAuthError("invalid_config", "issuer must be a non-empty URL string.");
    }
    let parsedIssuer: URL;
    try {
      parsedIssuer = new URL(issuer);
    } catch {
      throw new ZanAuthError("invalid_config", "issuer must be a valid absolute URL.");
    }
    requireSafeUrl("issuer", issuer);
    this.issuer = parsedIssuer.origin + parsedIssuer.pathname.replace(/\/+$/, "");

    if (typeof clientId !== "string" || clientId.trim().length === 0) {
      throw new ZanAuthError("invalid_config", "clientId must be a non-empty string.");
    }
    this.clientId = clientId;
    this.#credential = credential;
    this.fetchImpl = options?.fetch ?? globalThis.fetch.bind(globalThis);
    this.nowSeconds = options?.clock ?? (() => Math.floor(Date.now() / 1000));

    this.signIn = {
      start: (redirectUri, opts) => this.startSignIn(redirectUri, opts),
      finish: (callbackUrl, pending, options) => this.finishSignIn(callbackUrl, pending, options),
    };

    this.session = {
      seal: (value, keys, cookieName) => sealValue(value, keys, cookieName),
      open: (source, keys, cookieName) => openSession(source, keys, this.nowSeconds(), cookieName),
      openPending: (source, keys, cookieName) => openPending(source, keys, this.nowSeconds(), cookieName),
      refresh: (sess, options) => this.refreshSession(sess, options),
    };

    this.signOut = {
      url: (sess, returnTo) => this.buildSignOutUrl(sess, returnTo),
    };

    this.tokens = {
      verifyAccessToken: (token, audience) => this.verifyAccessToken(token, audience),
      verifyIdToken: (token, nonce) => this.verifyIdToken(token, nonce),
      introspect: (staticKey, options) => this.introspectToken(staticKey, options),
    };

    this.request = {
      authenticate: (req, audience, opts) => this.authenticateRequest(req, audience, opts),
    };

    this.machine = {
      token: (scopes, resource) => this.getMachineToken(scopes, resource),
    };

    this.account = {
      ...createAccountApi((accountToken) =>
        createAccountRequest(this.fetchImpl, () => this.getAccountUrl(), accountToken),
      ),
      url: () => this.getAccountUrl(),
      userinfo: (accessToken) => this.userinfo(accessToken),
    };

    const apiUrl = options?.apiUrl ?? DEFAULT_API_URL;
    requireSafeUrl("apiUrl", apiUrl);
    const apiToken = options?.apiToken ?? (async () => (await this.getMachineToken([], apiUrl)).token);
    this.api = createApi(createRequest(this.fetchImpl, apiUrl, apiToken));
  }

  /**
   * Fetches the OpenID Connect discovery document, cached for up to 10 minutes. On a failed
   * refresh, the cached copy continues to be served and retries wait.
   */
  private async discover(): Promise<DiscoveryDocument> {
    const nowMs = this.nowSeconds() * 1000;
    const ended = this.discoveryCache !== undefined && nowMs - this.discoveryReadMs >= CACHE_END_MS;
    const cached = ended ? undefined : this.discoveryCache;
    // With the copy's time over, a failed read is still tried only once a minute.
    if (ended && !this.discoveryInFlight && nowMs - this.discoveryTriedMs < JWKS_MIN_REFETCH_MS) {
      throw this.discoveryError;
    }
    if (cached && (nowMs - this.discoveryReadMs < CACHE_MAX_AGE_MS || nowMs - this.discoveryTriedMs < JWKS_MIN_REFETCH_MS)) {
      return cached;
    }
    if (cached && this.discoveryInFlight) {
      return cached;
    }
    if (!this.discoveryInFlight) {
      this.discoveryTriedMs = nowMs;
      this.discoveryInFlight = this.loadDiscovery()
        .then(
          (doc) => {
            this.discoveryCache = doc;
            this.discoveryReadMs = nowMs;
            return doc;
          },
          (err) => {
            this.discoveryError = err;
            if (this.discoveryCache && nowMs - this.discoveryReadMs < CACHE_END_MS) {
              return this.discoveryCache;
            }
            throw err;
          },
        )
        .finally(() => {
          this.discoveryInFlight = undefined;
        });
    }
    return await this.discoveryInFlight;
  }

  private async loadDiscovery(): Promise<DiscoveryDocument> {
    const url = `${this.issuer}/.well-known/openid-configuration`;
    const response = await safeFetch(this.fetchImpl, url, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    const doc = await readJsonResponse<DiscoveryDocument>(response, "discovery_failed");
    if (!doc.issuer || doc.issuer !== this.issuer) {
      throw new ZanAuthError(
        "discovery_failed",
        `Discovery document issuer does not match configured issuer "${this.issuer}".`,
      );
    }
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
      throw new ZanAuthError(
        "discovery_failed",
        "Discovery document is missing required endpoints.",
      );
    }
    if (this.issuer.startsWith("https:")) {
      for (const [name, value] of Object.entries(doc)) {
        if ((name.endsWith("_endpoint") || name === "jwks_uri") && typeof value === "string" && !value.startsWith("https:")) {
          throw new ZanAuthError("discovery_failed", `Discovery ${name} is not an https address.`);
        }
      }
    }
    return doc;
  }

  /**
   * Fetches the issuer's JWKS, cached by `kid` for up to 10 minutes. Pass `force = true` to
   * refresh early (for example, on an unknown `kid`), rate-limited to once per minute. On a
   * failed refresh, the previously cached keys are kept.
   */
  private async fetchJwks(force = false): Promise<Jwk[]> {
    const nowMs = this.nowSeconds() * 1000;
    const ended = this.jwksLoaded && nowMs - this.jwksReadMs >= CACHE_END_MS;
    if (ended && !this.jwksInFlight && nowMs - this.jwksTriedMs < JWKS_MIN_REFETCH_MS) {
      throw this.jwksError;
    }
    if (this.jwksLoaded && !ended) {
      const fresh = nowMs - this.jwksReadMs < CACHE_MAX_AGE_MS;
      if ((fresh && !force) || nowMs - this.jwksTriedMs < JWKS_MIN_REFETCH_MS) {
        return Array.from(this.jwksCache.values());
      }
    }
    if (this.jwksLoaded && !ended && !force && this.jwksInFlight) {
      return Array.from(this.jwksCache.values());
    }
    if (!this.jwksInFlight) {
      this.jwksTriedMs = nowMs;
      this.jwksInFlight = this.loadJwks()
        .then(
          () => {
            this.jwksReadMs = nowMs;
          },
          (err) => {
            this.jwksError = err;
            if (!this.jwksLoaded || nowMs - this.jwksReadMs >= CACHE_END_MS) {
              throw err;
            }
          },
        )
        .finally(() => {
          this.jwksInFlight = undefined;
        });
    }
    await this.jwksInFlight;
    return Array.from(this.jwksCache.values());
  }

  private async loadJwks(): Promise<void> {
    const doc = await this.discover();
    const response = await safeFetch(this.fetchImpl, doc.jwks_uri, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    const jwks = await readJsonResponse<JwkSet>(response, "jwks_failed");
    if (!Array.isArray(jwks.keys)) {
      throw new ZanAuthError("jwks_failed", "JWKS response is missing a keys array.");
    }
    const nextCache = new Map<string, Jwk>();
    for (const key of jwks.keys) {
      if (typeof key.kid === "string" && key.kid.length > 0) {
        nextCache.set(key.kid, key);
      }
    }
    this.jwksCache = nextCache;
    this.jwksLoaded = true;
  }

  private async resolveKeyByKid(kid: string): Promise<Jwk | null> {
    await this.fetchJwks(false);
    const cached = this.jwksCache.get(kid);
    if (cached) {
      return cached;
    }
    await this.fetchJwks(true);
    return this.jwksCache.get(kid) ?? null;
  }

  private allowedSigningAlgorithms(doc: DiscoveryDocument, kind: "id" | "access"): string[] {
    const idAlgs = doc.id_token_signing_alg_values_supported ?? [];
    const authAlgs = doc.token_endpoint_auth_signing_alg_values_supported ?? [];
    const list = kind === "id" ? idAlgs : Array.from(new Set([...idAlgs, ...authAlgs]));
    return list.filter((alg) => typeof alg === "string" && alg.toLowerCase() !== "none");
  }

  private async getAccountUrl(): Promise<string> {
    const doc = await this.discover();
    if (!doc.za_account_endpoint) {
      throw new ZanAuthError("discovery_failed", "Discovery document has no za_account_endpoint.");
    }
    return doc.za_account_endpoint;
  }

  private async userinfo(accessToken: string): Promise<Record<string, unknown>> {
    if (typeof accessToken !== "string" || accessToken === "") {
      throw new ZanAuthError("missing_credential", "userinfo needs the person's access token.");
    }
    const doc = await this.discover();
    if (!doc.userinfo_endpoint) {
      throw new ZanAuthError("discovery_failed", "Discovery document has no userinfo_endpoint.");
    }
    const response = await safeFetch(this.fetchImpl, doc.userinfo_endpoint, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: `Bearer ${accessToken}` },
      redirect: "manual",
    });
    return await readJsonResponse<Record<string, unknown>>(response, "http_error");
  }

  private async startSignIn(
    redirectUri: string,
    options?: SignInOptions,
  ): Promise<SignInStart> {
    const extra = Object.entries(options?.extraParameters ?? {});
    for (const [name] of extra) {
      if (OWN_AUTHORIZE_PARAMETERS.has(name)) {
        throw new ZanAuthError("invalid_config", `extraParameters cannot set "${name}": the SDK sets it itself.`);
      }
    }
    const doc = await this.discover();
    const state = randomBase64url(32);
    const nonce = randomBase64url(32);
    const pkce = await generatePkcePair();

    const url = new URL(doc.authorization_endpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", (options?.scopes ?? DEFAULT_SCOPES).join(" "));
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", pkce.challenge);
    url.searchParams.set("code_challenge_method", "S256");

    if (options?.prompt) {
      url.searchParams.set("prompt", options.prompt);
    }
    if (options?.uiLocales) {
      url.searchParams.set(
        "ui_locales",
        Array.isArray(options.uiLocales) ? options.uiLocales.join(" ") : options.uiLocales,
      );
    }
    if (options?.loginHint) {
      url.searchParams.set("login_hint", options.loginHint);
    }
    if (options?.resource) {
      url.searchParams.set("resource", options.resource);
    }
    for (const [k, v] of extra) {
      url.searchParams.set(k, v);
    }
    // After the extra parameters: an app may still send it there, and the option counts over it.
    if (options?.inviteKey) {
      url.searchParams.set("za_invite_key", options.inviteKey);
    }

    return {
      url: url.toString(),
      pending: {
        state,
        nonce,
        codeVerifier: pkce.verifier,
        redirectUri,
        expiresAt: this.nowSeconds() + DEFAULT_PENDING_LIFETIME_SECONDS,
      },
    };
  }

  private async finishSignIn(
    callbackUrl: string | URL,
    pending: PendingSignIn,
    options?: ClientIpOptions,
  ): Promise<Session> {
    requireIpAddress(options?.clientIp);
    const doc = await this.discover();
    let url: URL;
    try {
      url = callbackUrl instanceof URL ? callbackUrl : new URL(callbackUrl);
    } catch {
      throw new ZanAuthError("invalid_callback", "Callback URL is not a valid absolute URL.");
    }

    const oauthErr = url.searchParams.get("error");
    if (oauthErr) {
      const desc = url.searchParams.get("error_description") ?? `Authorization error: ${oauthErr}`;
      throw new ZanAuthError("invalid_callback", desc, { oauthError: oauthErr });
    }

    // RFC 9207: verify iss parameter when supported by discovery.
    if (doc.authorization_response_iss_parameter_supported) {
      const callbackIss = url.searchParams.get("iss");
      if (!callbackIss || !constantTimeEqual(callbackIss, this.issuer)) {
        throw new ZanAuthError(
          "invalid_issuer",
          "Callback iss parameter is missing or does not match the configured issuer.",
        );
      }
    }

    const state = url.searchParams.get("state");
    if (!state || !constantTimeEqual(state, pending.state)) {
      throw new ZanAuthError("invalid_state", "Callback state parameter does not match pending sign-in.");
    }

    const code = url.searchParams.get("code");
    if (!code) {
      throw new ZanAuthError("invalid_callback", "Callback URL is missing authorization code.");
    }

    if (this.nowSeconds() >= pending.expiresAt) {
      throw new ZanAuthError("pending_expired", "Pending sign-in has expired.");
    }

    const params = new URLSearchParams();
    params.set("grant_type", "authorization_code");
    params.set("code", code);
    params.set("redirect_uri", pending.redirectUri);
    params.set("code_verifier", pending.codeVerifier);
    if (options?.clientIp !== undefined) params.set("za_client_ip", options.clientIp);

    const tokenRes = await this.postTokenRequest(doc.token_endpoint, params, true);

    const claims = tokenRes.id_token ? await this.verifyIdToken(tokenRes.id_token, pending.nonce) : undefined;

    return this.toSession(tokenRes, claims);
  }

  private async refreshSession(session: Session, options?: ClientIpOptions): Promise<Session> {
    if (!session.refreshToken) {
      throw new ZanAuthError("invalid_session", "Session does not contain a refresh token.");
    }
    requireIpAddress(options?.clientIp);
    const doc = await this.discover();
    const params = new URLSearchParams();
    params.set("grant_type", "refresh_token");
    if (options?.clientIp !== undefined) params.set("za_client_ip", options.clientIp);
    params.set("refresh_token", session.refreshToken);

    const tokenRes = await this.postTokenRequest(doc.token_endpoint, params, true);
    let claims: Claims | undefined;
    if (tokenRes.id_token) {
      // A refreshed ID token is not tied to an authorization request, so there is no nonce to compare.
      claims = await this.checkIdToken(tokenRes.id_token);
      // OIDC Core 12.2: require the same subject and issuer on refresh.
      // A session without a stored subject cannot verify that it belongs to the same user.
      if (!session.subject || claims.issuer !== session.issuer || claims.subject !== session.subject) {
        throw new ZanAuthError("subject_mismatch", "The refreshed ID token is for another subject or issuer.");
      }
    }
    const next = this.toSession(tokenRes, claims);
    if (!next.refreshToken) {
      next.refreshToken = session.refreshToken;
    }
    // Keep the previous ID token on public apps when a refresh response omits one.
    if (!next.idToken && session.idToken && !this.#credential) {
      next.idToken = session.idToken;
    }
    // Preserve the previous subject and issuer if omitted so future refreshes can still check them.
    if (next.subject === undefined && session.subject) {
      next.subject = session.subject;
      if (session.issuer !== undefined) next.issuer = session.issuer;
    }
    if (typeof tokenRes.za_session_exp !== "number") {
      next.expiresAt = session.expiresAt;
    }
    return next;
  }

  private toSession(tokenRes: TokenEndpointResponse, claims?: Claims): Session {
    const now = this.nowSeconds();
    const expiresIn = typeof tokenRes.expires_in === "number" ? tokenRes.expires_in : 300;
    const session: Session = {
      accessToken: tokenRes.access_token,
      accessTokenExpiresAt: now + expiresIn,
      expiresAt: typeof tokenRes.za_session_exp === "number" ? tokenRes.za_session_exp : now + SESSION_LIFETIME_SECONDS,
    };
    if (claims) {
      session.claims = claims;
      if (claims.subject) session.subject = claims.subject;
      if (claims.issuer) session.issuer = claims.issuer;
    }
    if (tokenRes.refresh_token) {
      session.refreshToken = tokenRes.refresh_token;
    }
    if (tokenRes.id_token && !this.#credential) {
      session.idToken = tokenRes.id_token;
    }
    return session;
  }

  private async buildSignOutUrl(session: Session | undefined, returnTo: string): Promise<string> {
    const doc = await this.discover();
    if (!doc.end_session_endpoint) {
      throw new ZanAuthError("discovery_failed", "Discovery document has no end_session_endpoint.");
    }
    const url = new URL(doc.end_session_endpoint);
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("post_logout_redirect_uri", returnTo);
    if (session?.idToken && session.issuer === this.issuer) {
      url.searchParams.set("id_token_hint", session.idToken);
    }
    return url.toString();
  }

  /** The discovery document, with every failure as a `ZanAuthError`. */
  private async discoverForToken(): Promise<DiscoveryDocument> {
    try {
      return await this.discover();
    } catch (err) {
      throw err instanceof ZanAuthError ? err : new ZanAuthError("discovery_failed", "Discovery failed.", { cause: err });
    }
  }

  private async verifyAccessToken(token: string, audience: string | string[]): Promise<Claims> {
    const doc = await this.discoverForToken();
    return await verifyJwt(token, {
      expectedIssuer: this.issuer,
      expectedAudience: audience,
      allowedAlgorithms: this.allowedSigningAlgorithms(doc, "access"),
      requiredTypes: ACCESS_TOKEN_TYPES,
      nowSeconds: this.nowSeconds(),
      resolveKey: (kid) => this.resolveKeyByKid(kid),
    });
  }

  private async verifyIdToken(token: string, nonce: string): Promise<Claims> {
    if (typeof nonce !== "string" || nonce.length === 0) {
      throw new ZanAuthError("invalid_nonce", "The nonce of the sign-in is required.");
    }
    return await this.checkIdToken(token, nonce);
  }

  private async checkIdToken(token: string, nonce?: string): Promise<Claims> {
    const doc = await this.discoverForToken();
    return await verifyJwt(token, {
      expectedIssuer: this.issuer,
      expectedAudience: this.clientId,
      allowedAlgorithms: this.allowedSigningAlgorithms(doc, "id"),
      expectedNonce: nonce,
      optionalTypes: ["jwt"],
      authorizedParty: this.clientId,
      nowSeconds: this.nowSeconds(),
      resolveKey: (kid) => this.resolveKeyByKid(kid),
    });
  }

  private async introspectToken(staticKey: string, options?: ClientIpOptions): Promise<Introspection> {
    requireIpAddress(options?.clientIp);
    const doc = await this.discover();
    if (!doc.introspection_endpoint) {
      throw new ZanAuthError("discovery_failed", "Discovery document has no introspection_endpoint.");
    }
    const params = new URLSearchParams();
    params.set("token", staticKey);
    if (options?.clientIp !== undefined) params.set("za_client_ip", options.clientIp);
    const headers = new Headers({
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    });
    await this.applyClientAuth(doc.token_endpoint, params, headers, false);
    const response = await safeFetch(this.fetchImpl, doc.introspection_endpoint, {
      method: "POST",
      headers,
      body: params.toString(),
      redirect: "manual",
    });
    const raw = await readJsonResponse<Record<string, unknown>>(response, "http_error");
    return {
      active: raw.active === true,
      subject: typeof raw.sub === "string" ? raw.sub : undefined,
      clientId: typeof raw.client_id === "string" ? raw.client_id : undefined,
      scope: typeof raw.scope === "string" ? raw.scope : undefined,
      expiresAt: Number.isInteger(raw.exp) ? (raw.exp as number) : undefined,
      raw,
    };
  }

  private async authenticateRequest(
    req: RequestLike,
    audience: string | string[],
    options?: AuthenticateOptions,
  ): Promise<AuthResult> {
    try {
      requireIpAddress(options?.clientIp);
      const bearer = extractBearerToken(req);
      if (bearer) {
        if (bearer.split(".").length !== 3 && this.canIntrospect()) {
          const info = await this.introspectForRequest(bearer, options);
          if (!info.active) {
            throw new ZanAuthError("invalid_token", "Static API key is not active.");
          }
          if (!audienceMatches(info.raw.aud, audience)) {
            throw new ZanAuthError("invalid_audience", "Static API key is not meant for this audience.");
          }
          return { signedIn: true, claims: toClaims(info.raw), token: bearer };
        }
        return { signedIn: true, claims: await this.verifyAccessToken(bearer, audience), token: bearer };
      }

      if (options?.sessionKeys) {
        const name = options.cookieName ?? SESSION_COOKIE;
        const rawCookie = joinCookie(
          { [name]: extractCookie(req, name), [`${name}.1`]: extractCookie(req, `${name}.1`) },
          name,
        );
        if (rawCookie) {
          let session: Session;
          try {
            session = await openSession(rawCookie, options.sessionKeys, this.nowSeconds(), name);
          } catch (err) {
            throw err instanceof ZanAuthError
              ? err
              : new ZanAuthError("invalid_session", "Session cookie could not be opened.", { cause: err });
          }
          if (!session.accessToken) {
            throw new ZanAuthError("missing_credential", "Session cookie has no access token.");
          }
          const claims = await this.verifyAccessToken(session.accessToken, audience);
          return { signedIn: true, claims, token: session.accessToken };
        }
      }

      throw new ZanAuthError("missing_credential", "Request has no Bearer token or session cookie.");
    } catch (err) {
      if (!(err instanceof ZanAuthError)) {
        throw err;
      }
      return { signedIn: false, code: err.code, reason: err.message, requestId: err.requestId };
    }
  }

  private async introspectForRequest(staticKey: string, options?: ClientIpOptions): Promise<Introspection> {
    try {
      return await this.introspectToken(staticKey, options);
    } catch (err) {
      throw err instanceof ZanAuthError
        ? err
        : new ZanAuthError("http_error", "Token introspection failed.", { cause: err });
    }
  }

  private canIntrospect(): boolean {
    return typeof this.#credential === "string" || this.#credential?.type === "client_secret";
  }

  private async getMachineToken(scopes: string[], resource?: string): Promise<AccessToken> {
    const scopeList = scopes
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
      .sort();
    const scopeStr = scopeList.join(" ");
    const cacheKey = `${resource ?? ""}|${scopeStr}`;
    const now = this.nowSeconds();

    const cached = this.#machineTokenCache.get(cacheKey);
    if (cached) {
      const refreshMargin = Math.min(30, Math.max(5, Math.floor(cached.lifetimeSeconds * 0.1)));
      if (now < cached.token.expiresAt - refreshMargin) {
        return cached.token;
      }
    }

    const doc = await this.discover();
    const params = new URLSearchParams();
    params.set("grant_type", "client_credentials");
    if (scopeStr.length > 0) {
      params.set("scope", scopeStr);
    }
    if (resource) {
      params.set("resource", resource);
    }

    const tokenRes = await this.postTokenRequest(doc.token_endpoint, params, false);
    const expiresIn = typeof tokenRes.expires_in === "number" ? tokenRes.expires_in : 300;
    const token: AccessToken = {
      token: tokenRes.access_token,
      tokenType: tokenRes.token_type ?? "Bearer",
      expiresAt: now + expiresIn,
    };
    if (tokenRes.scope) {
      token.scope = tokenRes.scope;
    }
    this.#machineTokenCache.set(cacheKey, { token, lifetimeSeconds: expiresIn });
    return token;
  }

  private async postTokenRequest(
    tokenEndpoint: string,
    params: URLSearchParams,
    allowPublic: boolean,
  ): Promise<TokenEndpointResponse> {
    const headers = new Headers({
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    });
    await this.applyClientAuth(tokenEndpoint, params, headers, allowPublic);
    const response = await safeFetch(this.fetchImpl, tokenEndpoint, {
      method: "POST",
      headers,
      body: params.toString(),
      redirect: "manual",
    });
    return await readJsonResponse<TokenEndpointResponse>(response, "oauth_error");
  }

  private async applyClientAuth(
    tokenEndpoint: string,
    params: URLSearchParams,
    headers: Headers,
    allowPublic: boolean,
  ): Promise<void> {
    if (!this.#credential) {
      if (!allowPublic) {
        throw new ZanAuthError(
          "missing_credential",
          "This operation requires a client credential (client secret or private key).",
        );
      }
      params.set("client_id", this.clientId);
      return;
    }

    if (typeof this.#credential === "string") {
      headers.set("Authorization", `Basic ${btoa(`${this.clientId}:${this.#credential}`)}`);
      return;
    }

    if (this.#credential.type === "client_secret") {
      headers.set("Authorization", `Basic ${btoa(`${this.clientId}:${this.#credential.clientSecret}`)}`);
      return;
    }

    if (this.#credential.type === "private_key") {
      const assertion = await createClientAssertion({
        clientId: this.clientId,
        tokenEndpoint,
        alg: this.#credential.alg,
        privateKey: this.#credential.key as Jwk | CryptoKey,
        kid: this.#credential.kid,
        nowSeconds: this.nowSeconds(),
      });
      params.set("client_id", this.clientId);
      params.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
      params.set("client_assertion", assertion);
    }
  }
}
