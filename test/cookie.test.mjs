import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Client, generateSessionKey } from "../dist/index.js";
import { openCookie, sealCookie } from "../dist/session.js";

/** A session whose access token is about as long as an ML-DSA-44 one, or longer. */
const session = (tokenLength) => ({
  access_token: "a".repeat(tokenLength),
  access_token_ends: 2_000_000_000,
  refresh_token: "r",
  sub: "u-1",
  iss: "https://auth.test.zanauth.com",
  ends: 2_000_000_000,
});
describe("session cookies", () => {
  const key = generateSessionKey();

  it("uses one cookie when it fits, and clears the second", async () => {
    const { cookies, clear } = await sealCookie(session(100), key, "za_session");
    assert.deepEqual(Object.keys(cookies), ["za_session"]);
    assert.deepEqual(clear, ["za_session.1"]);
    assert.deepEqual(await openCookie(cookies, key, "za_session"), session(100));
    assert.deepEqual(await openCookie(cookies.za_session, key, "za_session"), session(100));
  });

  it("splits a larger session into two cookies and joins them", async () => {
    const { cookies, clear } = await sealCookie(session(4200), key, "za_session");
    assert.deepEqual(Object.keys(cookies), ["za_session", "za_session.1"]);
    assert.deepEqual(clear, []);
    assert.equal(cookies.za_session.length, 3800);
    assert.ok(cookies["za_session.1"].length <= 3800);
    assert.deepEqual(await openCookie(cookies, key, "za_session"), session(4200));
    await assert.rejects(openCookie({ za_session: cookies.za_session }, key, "za_session"), {
      code: "invalid_session",
    });

    const client = new Client(session(1).iss, "app", undefined, {
      fetch: async () => new Response("{}", { status: 500 }),
    });
    const header = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
    const result = await client.request.authenticate({ headers: { cookie: header } }, "app", { sessionKeys: key });
    assert.notEqual(result.code, "invalid_session", "both cookies were read");
  });

  it("refuses a session too large for two cookies", async () => {
    await assert.rejects(sealCookie(session(6000), key, "za_session"), { code: "invalid_config" });
  });
});

describe("public session and pending sign-in", () => {
  const client = new Client("https://auth.test.zanauth.com", "app", undefined, { clock: () => 1760000000 });

  // Sealed by the SDK as it was before the public fields were renamed, with the key 0, 1, … 31.
  const oldKey = Uint8Array.from({ length: 32 }, (_, i) => i);
  const oldSession =
    "ARyoI_SaFqla3bYj3ewYaImlwTuitbbCLSQICFWNoGQVOuDMeXjmkUImhWW18GFoiO7ClEiwzrI2DUJSmLckb_9d-xInFc-K4mGprfejVBfafzp0ATIukYv0XAYoxaSjV-gsk-aYNVcBviEf7qczhsMhSkZ11yjgmsAp1ZH-cISmCcmMaSNI40WlQ5qwEYTM0EbRLjfgLMzUpRX1UQ96K6ePB9XFflE3dgxA6r6V1HF32g";
  const oldPending =
    "ARJM6ANp2cdpEtQqGNPLfWHvr3UdQce5wmBI6DHdNS8Ux-xjTv4c1Zpmo69IC14OxLJdyZZy3fwJiZdKn-dbPDMcVKnmWgDAkcQTsIvS40rR55-8soLuNduy6wBpYkzxM9SjS9Zfe9KDEFO8rX9kVR9JXJekR-8V88u69FKP1IZ9KbdWsUmUb8NOfz_jDTAXGNT_I_CyaDR_sefS";
  const session = {
    accessToken: "at-old",
    accessTokenExpiresAt: 1760000300,
    refreshToken: "rt-old",
    subject: "u-1",
    issuer: "https://auth.test.zanauth.com",
    expiresAt: 1760086400,
  };
  const pending = {
    state: "state-old",
    nonce: "nonce-old",
    codeVerifier: "verifier-old",
    redirectUri: "https://app.test/cb",
    expiresAt: 1760007500,
  };

  it("opens cookies sealed before the rename", async () => {
    assert.deepEqual(await client.session.open(oldSession, oldKey), session);
    assert.deepEqual(await client.session.openPending(oldPending, oldKey), pending);
  });

  it("stores the field names every ZanAuth SDK reads, under the default cookie names", async () => {
    const key = generateSessionKey();
    const sealed = await client.session.seal({ ...session, claims: {}, idToken: "never stored" }, key);
    assert.deepEqual(await openCookie(sealed.cookies, key, "za_session"), {
      access_token: "at-old",
      access_token_ends: 1760000300,
      refresh_token: "rt-old",
      sub: "u-1",
      iss: "https://auth.test.zanauth.com",
      ends: 1760086400,
    });
    const waiting = await client.session.seal(pending, key);
    assert.deepEqual(await openCookie(waiting.cookies, key, "za_pending"), {
      state: "state-old",
      nonce: "nonce-old",
      code_verifier: "verifier-old",
      redirect_uri: "https://app.test/cb",
      ends: 1760007500,
    });
    assert.deepEqual(await client.session.open(sealed.cookies, key), session);
    assert.deepEqual(await client.session.openPending(waiting.cookies, key), pending);
  });

  it("refuses an expired session", async () => {
    const key = generateSessionKey();
    const at = (seconds) => new Client("https://auth.test.zanauth.com", "app", undefined, { clock: () => seconds });
    const { cookies } = await client.session.seal(session, key);
    await at(session.expiresAt - 1).session.open(cookies, key);
    await assert.rejects(at(session.expiresAt).session.open(cookies, key), { code: "token_expired" });
    const header = `za_session=${cookies.za_session}`;
    const result = await at(session.expiresAt).request.authenticate({ headers: { cookie: header } }, "api", { sessionKeys: key });
    assert.equal(result.code, "token_expired");
  });

  it("refuses an expired pending sign-in", async () => {
    const key = generateSessionKey();
    const at = (seconds) => new Client("https://auth.test.zanauth.com", "app", undefined, { clock: () => seconds });
    const { cookies } = await client.session.seal(pending, key);
    await at(pending.expiresAt - 1).session.openPending(cookies, key);
    await assert.rejects(at(pending.expiresAt).session.openPending(cookies, key), { code: "pending_expired" });
  });

  it("refuses a cookie that holds the other kind of value", async () => {
    const key = generateSessionKey();
    const sealed = await client.session.seal(pending, key, "one");
    await assert.rejects(client.session.open(sealed.cookies, key, "one"), { code: "invalid_session" });
    const other = await client.session.seal(session, key, "two");
    await assert.rejects(client.session.openPending(other.cookies, key, "two"), { code: "invalid_session" });
  });
});
