import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Client, ZanAuthError, generateSessionKey, startFromInitiateLogin } from "../dist/index.js";
import { SDK_USER_AGENT } from "../dist/errors.js";
import { CLOCK_LEEWAY_SECONDS, createClientAssertion } from "../dist/jwt.js";
import { SESSION_COOKIE_VERSION, openCookie, sealCookie } from "../dist/session.js";

const enc = new TextEncoder();

/** Whether this runtime's WebCrypto makes ML-DSA keys (Node 24.7+, some newer browsers). */
const MLDSA = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"])
  .then(() => true, () => false);

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function b64urlJson(obj) {
  return b64url(enc.encode(JSON.stringify(obj)));
}

async function makeKeyAndJwk(alg, kid) {
  if (alg === "EdDSA") {
    const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    return { kp, pubJwk: { ...pubJwk, kid, alg, use: "sig" }, privJwk: { ...privJwk, kid, alg, use: "sig" } };
  }
  if (alg === "ES256" || alg === "ES384") {
    const namedCurve = alg === "ES256" ? "P-256" : "P-384";
    const hash = alg === "ES256" ? "SHA-256" : "SHA-384";
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve }, true, ["sign", "verify"]);
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    return { kp, pubJwk: { ...pubJwk, kid, alg, use: "sig" }, privJwk: { ...privJwk, kid, alg, use: "sig" }, signAlg: { name: "ECDSA", hash } };
  }
  if (alg === "RS256") {
    const kp = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    return { kp, pubJwk: { ...pubJwk, kid, alg, use: "sig" }, privJwk: { ...privJwk, kid, alg, use: "sig" }, signAlg: { name: "RSASSA-PKCS1-v1_5" } };
  }
  if (alg === "ML-DSA-44") {
    const kp = await crypto.subtle.generateKey({ name: "ML-DSA-44" }, true, ["sign", "verify"]);
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const privJwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    return { kp, pubJwk: { ...pubJwk, kid, alg, use: "sig" }, privJwk: { ...privJwk, kid, alg, use: "sig" }, signAlg: { name: "ML-DSA-44" } };
  }
  throw new Error(`Unsupported test alg: ${alg}`);
}

async function signJwt(header, payload, alg, privateKey) {
  const input = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const algParam =
    alg === "EdDSA"
      ? { name: "Ed25519" }
      : alg === "ES256"
        ? { name: "ECDSA", hash: "SHA-256" }
        : alg === "ES384"
          ? { name: "ECDSA", hash: "SHA-384" }
          : alg === "RS256"
            ? { name: "RSASSA-PKCS1-v1_5" }
            : { name: alg };
  const sig = new Uint8Array(await crypto.subtle.sign(algParam, privateKey, enc.encode(input)));
  return `${input}.${b64url(sig)}`;
}

function mockFetchFor(issuer, jwksKeys, handlers = {}) {
  const counts = { discovery: 0, jwks: 0, token: 0, introspect: 0 };
  const discovery = {
    issuer,
    authorization_endpoint: `${issuer}/oauth2/authorize`,
    token_endpoint: `${issuer}/oauth2/token`,
    introspection_endpoint: `${issuer}/oauth2/introspect`,
    end_session_endpoint: `${issuer}/oauth2/logout`,
    za_account_endpoint: `${issuer}/account`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    id_token_signing_alg_values_supported: ["EdDSA", "ES384", "RS256", "ML-DSA-44"],
    token_endpoint_auth_signing_alg_values_supported: ["EdDSA", "ES256", "RS256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    authorization_response_iss_parameter_supported: true,
  };

  const fetchImpl = async (url, init) => {
    const u = typeof url === "string" ? url : url.toString();
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("User-Agent"), SDK_USER_AGENT);

    if (u === `${issuer}/.well-known/openid-configuration`) {
      counts.discovery++;
      return new Response(JSON.stringify(discovery), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (u === discovery.jwks_uri) {
      counts.jwks++;
      return new Response(JSON.stringify({ keys: jwksKeys }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (u === discovery.token_endpoint && handlers.token) {
      counts.token++;
      return await handlers.token(init, headers);
    }
    if (u === discovery.introspection_endpoint && handlers.introspect) {
      counts.introspect++;
      return await handlers.introspect(init, headers);
    }
    return new Response(JSON.stringify({ error: "not_found" }), { status: 404, headers: { "Content-Type": "application/json" } });
  };

  return { fetchImpl, counts };
}

describe("ZanAuth JavaScript SDK", () => {
  it("verifies access tokens across EdDSA, ES384, RS256, and ML-DSA-44", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const algs = ["EdDSA", "ES384", "RS256", ...(MLDSA ? ["ML-DSA-44"] : [])];
    const generated = [];
    for (const alg of algs) {
      generated.push({ alg, ...(await makeKeyAndJwk(alg, `kid-${alg}`)) });
    }
    const { fetchImpl } = mockFetchFor(issuer, generated.map((g) => g.pubJwk));
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl, clock: () => now });

    for (const g of generated) {
      const token = await signJwt(
        { alg: g.alg, typ: "at+jwt", kid: g.pubJwk.kid },
        { iss: issuer, sub: "user-1", aud: "https://api.test", iat: now, nbf: now, exp: now + 60 },
        g.alg,
        g.kp.privateKey,
      );
      const claims = await client.tokens.verifyAccessToken(token, "https://api.test");
      assert.deepEqual([claims.subject, claims.issuer, claims.audience], ["user-1", issuer, ["https://api.test"]]);
      assert.deepEqual([claims.issuedAt, claims.expiresAt, claims.notBefore], [now, now + 60, now]);
      assert.equal(claims.raw.sub, "user-1");
    }
  });

  it("answers unsupported_algorithm for ML-DSA where the runtime has no ML-DSA", { skip: MLDSA }, async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const kid = "kid-ml-dsa";
    const key = { kty: "AKP", alg: "ML-DSA-44", use: "sig", kid, pub: b64url(new Uint8Array(1312)) };
    const { fetchImpl } = mockFetchFor(issuer, [key]);
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl, clock: () => now });
    const header = b64urlJson({ alg: "ML-DSA-44", typ: "at+jwt", kid });
    const claims = b64urlJson({ iss: issuer, sub: "user-1", aud: "https://api.test", iat: now, nbf: now, exp: now + 60 });
    await assert.rejects(client.tokens.verifyAccessToken(`${header}.${claims}.${b64url(new Uint8Array(2420))}`, "https://api.test"), {
      name: "ZanAuthError",
      code: "unsupported_algorithm",
    });
  });

  it("refuses invalid tokens with stable error codes", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const other = await makeKeyAndJwk("EdDSA", "kid-1");
    const { fetchImpl, counts } = mockFetchFor(issuer, [ed.pubJwk]);
    const client = new Client(issuer, "app-1", undefined, {
      fetch: fetchImpl,
      clock: () => now,
    });

    const basePayload = { iss: issuer, sub: "u", aud: "api", iat: now, nbf: now, exp: now + 60 };
    const mk = (header, payload, key = ed.kp.privateKey) => signJwt(header, payload, "EdDSA", key);

    // Wrong iss
    const wrongIss = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, iss: "https://evil.example" });
    await assert.rejects(client.tokens.verifyAccessToken(wrongIss, "api"), { code: "invalid_issuer" });

    // Wrong aud
    const wrongAud = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, aud: "other-api" });
    await assert.rejects(client.tokens.verifyAccessToken(wrongAud, "api"), { code: "invalid_audience" });

    // Expired strictly at now === exp
    const expired = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, exp: now });
    await assert.rejects(client.tokens.verifyAccessToken(expired, "api"), { code: "token_expired" });

    // nbf within leeway (allowed) vs beyond leeway (rejected)
    const nbfOk = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, nbf: now + CLOCK_LEEWAY_SECONDS });
    await client.tokens.verifyAccessToken(nbfOk, "api");
    const nbfBad = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, nbf: now + CLOCK_LEEWAY_SECONDS + 1 });
    await assert.rejects(client.tokens.verifyAccessToken(nbfBad, "api"), { code: "token_not_yet_valid" });

    // iat within leeway (allowed) vs beyond leeway (rejected)
    const iatOk = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, iat: now + CLOCK_LEEWAY_SECONDS });
    await client.tokens.verifyAccessToken(iatOk, "api");
    const iatBad = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, { ...basePayload, iat: now + CLOCK_LEEWAY_SECONDS + 1 });
    await assert.rejects(client.tokens.verifyAccessToken(iatBad, "api"), { code: "token_not_yet_valid" });

    // alg: none
    const noneToken = `${b64urlJson({ alg: "none", typ: "at+jwt" })}.${b64urlJson(basePayload)}.sig`;
    await assert.rejects(client.tokens.verifyAccessToken(noneToken, "api"), { code: "algorithm_not_allowed" });

    // Wrong typ (right key, e.g. ID token offered as an access token)
    const badTyp = await mk({ alg: "EdDSA", typ: "JWT", kid: "kid-1" }, basePayload);
    await assert.rejects(client.tokens.verifyAccessToken(badTyp, "api"), { code: "invalid_token_type" });

    // A header with "crit" is refused, whatever it holds
    for (const crit of [["x-unknown"], []]) {
      const marked = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1", crit }, basePayload);
      await assert.rejects(client.tokens.verifyAccessToken(marked, "api"), { code: "invalid_token" });
    }

    // Bad signature
    const badSig = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "kid-1" }, basePayload, other.kp.privateKey);
    await assert.rejects(client.tokens.verifyAccessToken(badSig, "api"), { code: "invalid_signature" });

    // Unknown kid + JWKS refetch throttling (at most once per minute)
    const unknownKid = await mk({ alg: "EdDSA", typ: "at+jwt", kid: "missing-kid" }, basePayload);
    await assert.rejects(client.tokens.verifyAccessToken(unknownKid, "api"), { code: "unknown_key_id" });
    const fetchesAfterFirstMiss = counts.jwks;
    await assert.rejects(client.tokens.verifyAccessToken(unknownKid, "api"), { code: "unknown_key_id" });
    assert.equal(counts.jwks, fetchesAfterFirstMiss, "JWKS must not refetch twice within 60s");
  });

  it("seals and opens session cookies with AAD binding, exact JSON shape, and key rotation", async () => {
    const keyOld = generateSessionKey();
    const keyNew = generateSessionKey();
    const session = {
      access_token: "at-example",
      access_token_ends: 1_760_000_300,
      refresh_token: "rt-example",
      ends: 1_760_086_400,
    };
    const cookie = (await sealCookie(session, [keyNew, keyOld], "za_session")).cookies.za_session;
    assert.equal(cookie.includes("="), false, "cookie must be unpadded base64url");
    const raw = Buffer.from(cookie, "base64url");
    assert.equal(raw[0], SESSION_COOKIE_VERSION);
    assert.ok(raw.length > 1 + 12 + 16);

    // Opens with matching cookieName and single key (keyNew was first, so seal used keyNew)
    const opened = await openCookie(cookie, keyNew, "za_session");
    assert.deepEqual(opened, session);

    // Old key sealed cookie opens with rotation list [keyNew, keyOld]
    const oldCookie = (await sealCookie(session, keyOld, "za_session")).cookies.za_session;
    assert.deepEqual(await openCookie(oldCookie, [keyNew, keyOld], "za_session"), session);

    // Moving cookie value from za_session to za_pending MUST fail AAD check
    await assert.rejects(() => openCookie(cookie, [keyNew, keyOld], "za_pending"), (err) => {
      assert.ok(err instanceof ZanAuthError);
      assert.equal(err.code, "invalid_session");
      return true;
    });

    // Tamper fails
    const tampered = Buffer.from(raw);
    tampered[tampered.length - 1] ^= 0x01;
    await assert.rejects(() => openCookie(tampered.toString("base64url"), keyNew, "za_session"), (err) => {
      assert.ok(err instanceof ZanAuthError);
      assert.equal(err.code, "invalid_session");
      return true;
    });

    // Wrong version byte fails
    const badVer = Buffer.from(raw);
    badVer[0] = 0x02;
    await assert.rejects(() => openCookie(badVer.toString("base64url"), keyNew, "za_session"), (err) => {
      assert.ok(err instanceof ZanAuthError);
      assert.equal(err.code, "invalid_session");
      return true;
    });
  });

  let issuedIdToken;

  it("keeps the ID token for a public app, sends it as id_token_hint, and never seals it", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-hint");
    let capturedNonce = "";
    let issued = "";
    let withoutIdToken = false;
    const idTokenFor = (nonce, jti) =>
      signJwt(
        { alg: "EdDSA", typ: "JWT", kid: "kid-hint" },
        { iss: issuer, sub: "person-7", aud: "app-hint", nonce, iat: now, exp: now + 300, jti },
        "EdDSA",
        ed.kp.privateKey,
      );
    const { fetchImpl } = mockFetchFor(issuer, [ed.pubJwk], {
      token: async (init) => {
        const body = new URLSearchParams(String(init?.body ?? ""));
        const refreshing = body.get("grant_type") === "refresh_token";
        if (refreshing && withoutIdToken) {
          return new Response(JSON.stringify({ access_token: "at", expires_in: 300, token_type: "Bearer" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        issued = await idTokenFor(refreshing ? undefined : capturedNonce, refreshing ? "second" : "first");
        return new Response(JSON.stringify({
          access_token: "at",
          id_token: issued,
          refresh_token: "rt",
          expires_in: 300,
          token_type: "Bearer",
        }), { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });
    const asked = await new Client(issuer, "app-hint", undefined, { fetch: fetchImpl, clock: () => now })
      .signIn.start("https://app.test/cb", { resource: "urn:api" });
    const query = new URL(asked.url).searchParams;
    assert.deepEqual([query.get("resource"), query.has("audience")], ["urn:api", false]);
    const finishWith = async (client) => {
      const { pending } = await client.signIn.start("https://app.test/cb");
      capturedNonce = pending.nonce;
      const cb = `https://app.test/cb?code=abc&state=${pending.state}&iss=${encodeURIComponent(issuer)}`;
      return await client.signIn.finish(cb, pending);
    };

    const publicClient = new Client(issuer, "app-hint", undefined, { fetch: fetchImpl, clock: () => now });
    const session = await finishWith(publicClient);
    const first = issued;
    assert.equal(session.idToken, first);
    let url = new URL(await publicClient.signOut.url(session, "https://app.test/"));
    assert.equal(url.searchParams.get("id_token_hint"), first);
    assert.equal(url.searchParams.get("client_id"), "app-hint");
    assert.equal(url.searchParams.get("post_logout_redirect_uri"), "https://app.test/");

    url = new URL(await publicClient.signOut.url({ ...session, issuer: "https://auth.other.test" }, "https://app.test/"));
    assert.equal(url.searchParams.get("id_token_hint"), null, "another issuer's token is not sent");

    const refreshed = await publicClient.session.refresh(session);
    assert.equal(refreshed.idToken, issued);
    assert.notEqual(refreshed.idToken, first);

    withoutIdToken = true;
    const quiet = await publicClient.session.refresh(session);
    assert.equal(quiet.idToken, first, "a refresh that brings no ID token keeps the one the session has");
    withoutIdToken = false;

    const key = generateSessionKey();
    const sealed = await publicClient.session.seal(refreshed, key, "za_session");
    const reopened = await publicClient.session.open(sealed.cookies, key, "za_session");
    assert.equal(reopened.idToken, undefined);
    assert.equal(reopened.refreshToken, "rt");
    url = new URL(await publicClient.signOut.url(reopened, "https://app.test/"));
    assert.equal(url.searchParams.get("id_token_hint"), null);

    const confidential = new Client(issuer, "app-hint", "secret", { fetch: fetchImpl, clock: () => now });
    const withSecret = await finishWith(confidential);
    assert.equal(withSecret.idToken, undefined);
    url = new URL(await confidential.signOut.url(withSecret, "https://app.test/"));
    assert.equal(url.searchParams.get("id_token_hint"), null);
  });

  it("completes signIn, refresh, signOut, authenticate, and machine flows", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-flow");
    const m2m = await makeKeyAndJwk("EdDSA", "m2m-1");
    let capturedNonce = "";

    const { fetchImpl, counts } = mockFetchFor(issuer, [ed.pubJwk], {
      token: async (init, headers) => {
        const body = new URLSearchParams(String(init?.body ?? ""));
        const grant = body.get("grant_type");
        if (grant === "authorization_code") {
          assert.ok(body.get("code_verifier"));
          const idToken = (issuedIdToken = await signJwt(
            { alg: "EdDSA", typ: "JWT", kid: "kid-flow" },
            { iss: issuer, sub: "person-42", aud: "app-flow", nonce: capturedNonce, iat: now, exp: now + 300 },
            "EdDSA",
            ed.kp.privateKey,
          ));
          const accessToken = await signJwt(
            { alg: "EdDSA", typ: "at+jwt", kid: "kid-flow" },
            { iss: issuer, sub: "person-42", aud: "https://api.test", iat: now, exp: now + 300 },
            "EdDSA",
            ed.kp.privateKey,
          );
          return new Response(JSON.stringify({
            access_token: accessToken,
            id_token: idToken,
            refresh_token: "rt-1",
            expires_in: 300,
            token_type: "Bearer",
          }), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        if (grant === "refresh_token") {
          assert.equal(body.get("refresh_token"), "rt-1");
          return new Response(JSON.stringify({
            access_token: "at-rotated",
            refresh_token: "rt-2",
            expires_in: 300,
            token_type: "Bearer",
          }), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        if (grant === "client_credentials") {
          assert.equal(body.get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
          assert.ok(body.get("client_assertion"));
          return new Response(JSON.stringify({
            access_token: "m2m-at-1",
            expires_in: 300,
            token_type: "Bearer",
            scope: body.get("scope"),
          }), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        assert.ok(headers);
        return new Response(JSON.stringify({ error: "unsupported_grant_type" }), { status: 400 });
      },
      introspect: async () =>
        new Response(
          JSON.stringify({
            active: true, sub: "person-42", aud: "https://api.test", client_id: "c-1", scope: "a b",
            exp: now + 9, token_type: "Bearer",
          }),
          { status: 200 },
        ),
    });

    const client = new Client(
      issuer,
      "app-flow",
      { type: "private_key", key: m2m.privJwk, alg: "EdDSA", kid: "m2m-1" },
      { fetch: fetchImpl, clock: () => now },
    );

    // Sign-in start
    const { url, pending } = await client.signIn.start("https://app.test/cb");
    const authUrl = new URL(url);
    assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
    assert.equal(authUrl.searchParams.get("state"), pending.state);
    capturedNonce = pending.nonce;

    // Missing iss on callback rejected (RFC 9207)
    await assert.rejects(
      () => client.signIn.finish(`https://app.test/cb?code=abc&state=${pending.state}`, pending),
      (err) => err instanceof ZanAuthError && err.code === "invalid_issuer",
    );

    // Valid callback succeeds
    const cbUrl = `https://app.test/cb?code=abc&state=${pending.state}&iss=${encodeURIComponent(issuer)}`;
    const session = await client.signIn.finish(cbUrl, pending);
    assert.equal(session.refreshToken, "rt-1");
    assert.equal(pending.expiresAt, now + 7500);

    // Authenticate via Bearer header
    const authOk = await client.request.authenticate(
      { headers: { Authorization: `Bearer ${session.accessToken}` } },
      "https://api.test",
    );
    assert.equal(authOk.signedIn, true);
    assert.equal(authOk.claims.subject, "person-42");
    assert.deepEqual(Object.keys(authOk), ["signedIn", "claims", "token"]);

    // Authenticate via sealed cookie with AAD binding
    const key = generateSessionKey();
    const sealed = (await client.session.seal(session, key, "za_session")).cookies.za_session;
    const cookieAuth = await client.request.authenticate(
      { headers: { cookie: `za_session=${sealed}` } },
      "https://api.test",
      { sessionKeys: key },
    );
    assert.equal(cookieAuth.signedIn, true);
    assert.equal(cookieAuth.token, session.accessToken);
    const nobody = await client.request.authenticate({ headers: {} }, "https://api.test", { sessionKeys: key });
    assert.deepEqual(nobody, {
      signedIn: false,
      code: "missing_credential",
      reason: "Request has no Bearer token or session cookie.",
      requestId: undefined,
    });

    // ID token offered as an access token with the right key fails with token_type_invalid
    await assert.rejects(client.tokens.verifyAccessToken(issuedIdToken, "app-flow"), { code: "invalid_token_type" });

    // Refresh rotates refresh token
    const refreshed = await client.session.refresh(session);
    assert.equal(refreshed.refreshToken, "rt-2");

    // Sign-out URL
    const signOutUrl = new URL(await client.signOut.url(session, "https://app.test/"));
    assert.equal(signOutUrl.origin, issuer);
    assert.equal(signOutUrl.searchParams.get("post_logout_redirect_uri"), "https://app.test/");
    assert.equal(signOutUrl.searchParams.get("id_token_hint"), null);
    assert.equal(signOutUrl.searchParams.get("client_id"), "app-flow");
    assert.equal(session.claims.subject, session.subject);

    // Machine token cached
    const t1 = await client.machine.token(["b", "a"], "https://api.test");
    const t2 = await client.machine.token(["a", "b"], "https://api.test");
    assert.equal(t1.token, t2.token);
    assert.equal(counts.token, 3); // 1 auth_code + 1 refresh + 1 client_credentials

    // Introspect static API key directly and via request.authenticate fallback
    const info = await client.tokens.introspect("zanauth_dev_static_key_example");
    const { raw, ...fields } = info;
    assert.deepEqual(fields, { active: true, subject: "person-42", clientId: "c-1", scope: "a b", expiresAt: now + 9 });
    assert.equal(raw.token_type, "Bearer");

    const secretClient = new Client(issuer, "app-flow", "app-secret", { fetch: fetchImpl, clock: () => now });
    const staticAuth = await secretClient.request.authenticate(
      { headers: { Authorization: "Bearer zanauth_dev_static_key_example" } },
      "https://api.test",
    );
    assert.equal(staticAuth.signedIn, true);
    assert.equal(staticAuth.claims.subject, "person-42");
    const forAnother = await secretClient.request.authenticate(
      { headers: { Authorization: "Bearer zanauth_dev_static_key_example" } },
      "https://other.test",
    );
    assert.deepEqual([forAnother.signedIn, forAnother.code], [false, "invalid_audience"]);
    assert.deepEqual([staticAuth.claims.hasScope("b"), staticAuth.claims.hasScope("c")], [true, false]);

    // Standalone client assertion sanity
    const assertion = await createClientAssertion({
      clientId: "app-flow",
      tokenEndpoint: `${issuer}/oauth2/token`,
      alg: "EdDSA",
      privateKey: m2m.privJwk,
      kid: "m2m-1",
      nowSeconds: now,
    });
    assert.equal(assertion.split(".").length, 3);
  });

  it("reads discovery and JWKS again after 10 minutes and keeps the copy when that fails", async () => {
    const issuer = "https://auth.test.zanauth.com";
    let now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const keys = [ed.pubJwk];
    const { fetchImpl, counts } = mockFetchFor(issuer, keys);
    let down = false;
    const client = new Client(issuer, "app-1", undefined, {
      fetch: async (url, init) => {
        if (down) {
          counts.failed = (counts.failed ?? 0) + 1;
          throw new TypeError("fetch failed");
        }
        return await fetchImpl(url, init);
      },
      clock: () => now,
    });
    const verify = async () => {
      const token = await signJwt(
        { alg: "EdDSA", typ: "at+jwt", kid: "kid-1" },
        { iss: issuer, sub: "u", aud: "api", iat: now, exp: now + 60 },
        "EdDSA",
        ed.kp.privateKey,
      );
      return await client.tokens.verifyAccessToken(token, "api");
    };

    await verify();
    now += 599;
    await verify();
    assert.deepEqual([counts.discovery, counts.jwks], [1, 1]);

    // The read fails: the cached copy goes on serving, and the next try waits a minute.
    down = true;
    now += 1;
    await verify();
    const failed = counts.failed;
    assert.ok(failed >= 1);
    now += 59;
    await verify();
    assert.equal(counts.failed, failed, "no new try within a minute");

    // ZanAuth removes the key: the next successful read stops trusting it.
    down = false;
    keys.length = 0;
    now += 1;
    await assert.rejects(verify(), { code: "unknown_key_id" });
    assert.deepEqual([counts.discovery, counts.jwks], [2, 2]);
  });

  it("compares iss with the configured issuer exactly", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const { fetchImpl } = mockFetchFor(issuer, [ed.pubJwk]);
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl, clock: () => now });
    const token = await signJwt(
      { alg: "EdDSA", typ: "at+jwt", kid: "kid-1" },
      { iss: `${issuer}/`, sub: "u", aud: "api", iat: now, exp: now + 60 },
      "EdDSA",
      ed.kp.privateKey,
    );
    await assert.rejects(client.tokens.verifyAccessToken(token, "api"), { code: "invalid_issuer" });

    const { pending } = await client.signIn.start("https://app.test/callback");
    const callback = new URL("https://app.test/callback");
    callback.search = new URLSearchParams({ code: "c", state: pending.state, iss: `${issuer}/` }).toString();
    await assert.rejects(client.signIn.finish(callback, pending), { code: "invalid_issuer" });
  });

  it("starts the sign-in an initiate_login_uri request asks for", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const { fetchImpl, counts } = mockFetchFor(issuer, []);
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl });
    const map = new Map([[issuer, client]]);
    const object = { [issuer]: client };
    const redirect = "https://app.test/cb";
    const lookups = [(i) => map.get(i), (i) => object[i], () => client];

    const unknown = [undefined, null, "", "/", `${issuer}//`, `${issuer}/x`, issuer.toUpperCase(), issuer.slice(0, -1),
      `${issuer}.evil.test`, "__proto__", "constructor", "toString", [issuer]];
    for (const iss of unknown) {
      for (const lookup of lookups) {
        await assert.rejects(startFromInitiateLogin(iss, "a", lookup, redirect), { name: "ZanAuthError", code: "unknown_issuer" });
      }
    }
    assert.equal(counts.discovery, 0);

    const options = { scopes: ["openid"] };
    for (const iss of [issuer, `${issuer}/`]) {
      const { url, pending } = await startFromInitiateLogin(iss, "a@b.test", async (i) => map.get(i), redirect, options);
      const query = new URL(url).searchParams;
      assert.equal(query.get("login_hint"), "a@b.test");
      assert.equal(query.get("scope"), "openid");
      assert.equal(query.get("state"), pending.state);
      assert.equal(query.get("nonce"), pending.nonce);
      assert.equal(query.get("code_challenge_method"), "S256");
    }
    assert.deepEqual(options, { scopes: ["openid"] });
    const bare = await startFromInitiateLogin(issuer, undefined, (i) => ({ [`${issuer}/`]: client })[i], redirect);
    assert.equal(new URL(bare.url).searchParams.has("login_hint"), false);
    assert.equal(new URL(bare.url).searchParams.get("scope"), "openid profile email");
    const extra = await client.signIn.start(redirect, { extraParameters: { max_age: "0" } });
    assert.equal(new URL(extra.url).searchParams.get("max_age"), "0");
    // An invite key is sent, counts over one among the extra parameters, and an empty one is left out.
    const invited = await client.signIn.start(redirect, { inviteKey: "k1", extraParameters: { za_invite_key: "k0" } });
    assert.equal(new URL(invited.url).searchParams.get("za_invite_key"), "k1");
    const plain = await startFromInitiateLogin(issuer, "a@b.test", () => client, redirect, { inviteKey: "" });
    assert.equal(new URL(plain.url).searchParams.has("za_invite_key"), false);
  });

  it("checks an ID token's nonce, typ and azp", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const { fetchImpl } = mockFetchFor(issuer, [ed.pubJwk]);
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl, clock: () => now });
    const check = async (header, claims, nonce = "n-1") => {
      const token = await signJwt(
        { alg: "EdDSA", kid: "kid-1", ...header },
        { iss: issuer, sub: "u", aud: "app-1", iat: now, exp: now + 60, nonce: "n-1", ...claims },
        "EdDSA",
        ed.kp.privateKey,
      );
      return await client.tokens.verifyIdToken(token, nonce).then(() => "ok", (err) => err.code);
    };

    // The nonce is required.
    assert.equal(await check({}, {}), "ok");
    assert.equal(await check({}, {}, ""), "invalid_nonce");
    assert.equal(await check({}, {}, null), "invalid_nonce");

    // typ is absent or JWT.
    assert.equal(await check({ typ: "JWT" }, {}), "ok");
    assert.equal(await check({ typ: "at+jwt" }, {}), "invalid_token_type");

    // azp is required with several audiences.
    assert.equal(await check({}, { aud: ["app-1", "other"] }), "invalid_audience");
    assert.equal(await check({}, { aud: ["app-1", "other"], azp: "other" }), "invalid_audience");
    assert.equal(await check({}, { aud: ["app-1", "other"], azp: "app-1" }), "ok");
  });

  it("refuses a refresh whose ID token is for another subject", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const idToken = (sub) =>
      signJwt({ alg: "EdDSA", typ: "JWT", kid: "kid-1" }, { iss: issuer, sub, aud: "app-1", iat: now, exp: now + 60 }, "EdDSA", ed.kp.privateKey);
    let answer = {};
    const { fetchImpl } = mockFetchFor(issuer, [ed.pubJwk], {
      token: () => new Response(JSON.stringify({ access_token: "a2", expires_in: 60, ...answer }), { status: 200 }),
    });
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl, clock: () => now });
    const session = { accessToken: "a1", accessTokenExpiresAt: now, refreshToken: "r1", subject: "u-1", issuer, expiresAt: now + 600 };

    answer = { id_token: await idToken("u-2") };
    await assert.rejects(client.session.refresh(session), { code: "subject_mismatch" });
    answer = { id_token: await idToken("u-1") };
    assert.equal((await client.session.refresh(session)).claims.subject, "u-1");
    answer = {};
    assert.equal((await client.session.refresh(session)).subject, "u-1");
    answer = { id_token: await idToken("u-2") };
    await assert.rejects(client.session.refresh({ ...session, subject: "", issuer: "" }), { code: "subject_mismatch" });
    await assert.rejects(client.session.refresh({ ...session, subject: undefined }), { code: "subject_mismatch" });
  });

  it("refuses a plain-http endpoint, serves the cached copy during a read, and takes the session end from ZanAuth", async () => {
    const issuer = "https://auth.test.zanauth.com";
    let now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const { fetchImpl } = mockFetchFor(issuer, [ed.pubJwk], {
      token: () => new Response(JSON.stringify({ access_token: "a2", expires_in: 60, za_session_exp: now + 1234 }), { status: 200 }),
    });

    const plain = new Client(issuer, "app-1", undefined, {
      fetch: async (url, init) => {
        const res = await fetchImpl(url, init);
        const doc = await res.json();
        doc.token_endpoint = doc.token_endpoint.replace("https:", "http:");
        return new Response(JSON.stringify(doc), { status: 200 });
      },
    });
    await assert.rejects(plain.discover(), { code: "discovery_failed" });

    let release;
    let hold = false;
    const client = new Client(issuer, "app-1", undefined, {
      clock: () => now,
      fetch: async (url, init) => {
        if (hold) await new Promise((resolve) => (release = resolve));
        return await fetchImpl(url, init);
      },
    });
    const first = await client.discover();
    now += 600;
    hold = true;
    const reading = client.discover();
    assert.equal(await client.discover(), first);
    hold = false;
    release();
    await reading;

    const session = await client.session.refresh({ accessToken: "a1", accessTokenExpiresAt: now, refreshToken: "r1", expiresAt: now + 5 });
    assert.equal(session.expiresAt, now + 1234);
  });

  it("refuses extraParameters that name a parameter the SDK sets itself", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const { fetchImpl, counts } = mockFetchFor(issuer, []);
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl });
    const names = ["response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge",
      "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource"];
    for (const name of names) {
      const options = { extraParameters: { [name]: "x" } };
      const refused = { code: "invalid_config", message: new RegExp(`"${name}"`) };
      await assert.rejects(client.signIn.start("https://app.test/cb", options), refused);
      await assert.rejects(startFromInitiateLogin(issuer, "a", () => client, "https://app.test/cb", options), refused);
    }
    assert.equal(counts.discovery, 0);
  });

  it("refuses an access token or ID token without sub or iat", async () => {
    const issuer = "https://auth.test.zanauth.com";
    const now = 1_760_000_000;
    const ed = await makeKeyAndJwk("EdDSA", "kid-1");
    const { fetchImpl } = mockFetchFor(issuer, [ed.pubJwk]);
    const client = new Client(issuer, "app-1", undefined, { fetch: fetchImpl, clock: () => now });
    const full = { iss: issuer, sub: "u", aud: "app-1", iat: now, exp: now + 60, nonce: "n" };
    const sign = (typ, claims) => signJwt({ alg: "EdDSA", typ, kid: "kid-1" }, claims, "EdDSA", ed.kp.privateKey);
    for (const change of [{ sub: undefined }, { sub: "" }, { sub: 7 }, { iat: undefined }]) {
      const claims = { ...full, ...change };
      await assert.rejects(client.tokens.verifyAccessToken(await sign("at+jwt", claims), "app-1"), { code: "invalid_token" });
      await assert.rejects(client.tokens.verifyIdToken(await sign("JWT", claims), "n"), { code: "invalid_token" });
    }
  });
});
