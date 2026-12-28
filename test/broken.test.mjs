// broken-tokens.json, the list all seven SDKs refuse with the same codes.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { Client, generateSessionKey } from "../dist/index.js";

const issuer = "https://auth.example.test";
const entries = JSON.parse(readFileSync(new URL("broken-tokens.json", import.meta.url), "utf8"));
const b64 = (value) => Buffer.from(value).toString("base64url");
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
// The same bytes, with a bit set in the last character that no byte takes.
const anotherSpelling = (part) => part.slice(0, -1) + alphabet[alphabet.indexOf(part.at(-1)) ^ 1];

describe("broken tokens", () => {
  it("every one is refused with its code, as a bearer token, an ID token and both cookies", async () => {
    const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "EdDSA", use: "sig" };
    const answers = {
      [`${issuer}/.well-known/openid-configuration`]: { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, id_token_signing_alg_values_supported: ["EdDSA"] },
      [`${issuer}/jwks`]: { keys: [jwk] },
    };
    const client = new Client(issuer, "app-1", undefined, { fetch: async (url) => Response.json(answers[String(url)] ?? {}) });
    const now = Math.floor(Date.now() / 1000);
    const sign = async (header, payload) => {
      const input = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
      return `${input}.${b64(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, Buffer.from(input))))}`;
    };
    const claims = { iss: issuer, aud: "api", sub: "u1", iat: now, exp: now + 300 };
    const access = await sign({ alg: "EdDSA", kid: "k1", typ: "at+jwt" }, claims);
    const identity = await sign({ alg: "EdDSA", kid: "k1" }, { ...claims, aud: "app-1", nonce: "nonce" });
    const cookieKey = generateSessionKey();

    for (const entry of entries) {
      const filled = (source) => {
        const [H, P, S] = source.split(".");
        const real = { H, P, S };
        const header = b64((entry.header ?? "").replace("{alg}", "EdDSA"));
        return entry.token
          .replace("{header}", header)
          .replace("{header!}", header && anotherSpelling(header))
          .replace(/\{A\}|\{([HPS])(-\d+|~\d+|8|!)?\}/g, (found, name, cut) => {
            if (found === "{A}") return "a".repeat(20000);
            if (!cut) return real[name];
            if (cut === "!") return anotherSpelling(real[name]);
            if (cut.startsWith("~")) return real[name].slice(-Number(cut.slice(1)));
            return real[name].slice(0, Number(cut));
          });
      };
      const token = filled(access);
      const found = await client.request.authenticate({ headers: { authorization: `Bearer ${token}` } }, "api");
      assert.equal(found.signedIn, false, entry.name);
      assert.ok(entry.code.includes(found.code), `${entry.name}: bearer answered ${found.code}`);
      await assert.rejects(client.tokens.verifyIdToken(filled(identity), "nonce"), (error) => {
        assert.ok((entry.id_code ?? entry.code).includes(error.code), `${entry.name}: ID token answered ${error.code}`);
        return true;
      });
      const half = Math.floor(token.length / 2);
      for (const [cookie, open] of [["za_session", "open"], ["za_pending", "openPending"]]) {
        for (const jar of [{ [cookie]: token }, { [cookie]: token.slice(0, half), [`${cookie}.1`]: token.slice(half) }]) {
          await assert.rejects(async () => client.session[open](jar, cookieKey), { code: "invalid_session" }, `${entry.name}: ${cookie}`);
        }
      }
    }
  });
});
