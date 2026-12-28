import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { Client } from "../dist/index.js";

const answer = (status, body, headers = {}) =>
  new Response(body === null ? null : JSON.stringify(body), { status, headers });

function client(handler) {
  const seen = [];
  const made = new Client("https://auth.test.zanauth.com", "app", undefined, {
    apiUrl: "https://site.test",
    apiToken: async () => "key",
    fetch: async (url, init) => {
      seen.push({ url, init, headers: new Headers(init.headers) });
      return handler(seen.length, url, init);
    },
  });
  return { made, seen };
}

// refused-input.json, the answer all seven SDKs make the same message from.
const refused = JSON.parse(readFileSync(new URL("refused-input.json", import.meta.url), "utf8"));

describe("client.api", () => {
  it("names each refused field in the error's message", async () => {
    const { made } = client(() => answer(422, refused.answer));
    await assert.rejects(made.api.galaxies.update("g", { client_secret: "a-secret-nobody-repeats" }), (error) => {
      assert.equal(error.message, refused.message);
      assert.ok(!error.message.includes("a-secret-nobody-repeats"));
      assert.deepEqual(error.problem, refused.answer);
      return true;
    });
  });

  it("builds the path, sends the token and an idempotency key on writes only", async () => {
    const { made, seen } = client(() => answer(200, {}));
    await made.api.galaxies.solarSystems.planets.update("g/1", "s", "p", { display_name: "x" });
    await made.api.galaxies.solarSystems.planets.get("g", "s", "p");
    assert.equal(seen[0].url, "https://site.test/galaxies/g%2F1/solar_systems/s/planets/p");
    assert.equal(seen[0].init.method, "PATCH");
    assert.equal(seen[0].headers.get("authorization"), "Bearer key");
    assert.ok(seen[0].headers.get("idempotency-key"));
    assert.equal(seen[1].headers.get("idempotency-key"), null);
    assert.throws(() => made.api.galaxies.get(".."), { code: "invalid_config" });
  });

  it("pages a list by itself and reads one page with listPage", async () => {
    const { made, seen } = client((n, url, init) => {
      const page = JSON.parse(init.body).page ?? 1;
      return answer(200, { rows: [page], pagination: { next_page: page < 3 ? page + 1 : null } });
    });
    const rows = [];
    for await (const row of made.api.galaxies.solarSystems.roles.list("g", "s")) rows.push(row);
    assert.deepEqual(rows, [1, 2, 3]);
    await made.api.galaxies.solarSystems.roles.listPage("g", "s", { page: 2 });
    assert.equal(seen.length, 4);
    assert.equal(seen[0].headers.get("idempotency-key"), null);
  });

  it("answers the new thing's id for a create with no body", async () => {
    const { made } = client(() => answer(201, null, { location: "/galaxies/g/solar_systems/s/planets/77" }));
    assert.deepEqual(await made.api.galaxies.solarSystems.planets.create("g", "s", {}), {
      id: "77",
      location: "https://site.test/galaxies/g/solar_systems/s/planets/77",
    });
  });

  it("answers null for 204, throws the problem, and keeps the token at home on a redirect", async () => {
    const problem = { title: "Unprocessable Entity", detail: "Fix this.", errors: {} };
    const { made } = client((n) =>
      n === 1
        ? answer(204, null)
        : n === 2
          ? answer(422, problem)
          : answer(307, null, { location: "https://elsewhere.test/x" }),
    );
    assert.equal(await made.api.galaxies.delete("g"), null);
    await assert.rejects(made.api.galaxies.create({}), { code: "http_error", status: 422, problem });
    await assert.rejects(made.api.galaxies.create({}), { code: "http_error", status: 307 });
  });
});

describe("client.account", () => {
  const issuer = "https://auth.test.zanauth.com";
  const home = `${issuer}/account`;
  const discovery = {
    issuer,
    authorization_endpoint: `${issuer}/oauth2/authorize`,
    token_endpoint: `${issuer}/oauth2/token`,
    userinfo_endpoint: `${issuer}/oauth2/userinfo`,
    za_account_endpoint: home,
    jwks_uri: `${issuer}/jwks`,
  };
  const account = () =>
    client((n, url) =>
      answer(200, url.includes("/.well-known/") ? discovery : { rows: [], pagination: { next_page: null }, sub: "7" }),
    );
  const sent = (seen) =>
    seen
      .filter((one) => !one.url.includes("/.well-known/"))
      .map((one) => [one.init.method, one.url, one.headers.get("authorization"), one.headers.has("idempotency-key")]);

  it("sends each call below the account page with the account token, never the api key", async () => {
    const { made, seen } = account();
    const calls = made.account;
    await calls.get("person");
    await calls.credentials.create("person", { kind: "client_secret", name: "x" });
    await calls.credentials.listPage("person");
    for await (const row of calls.credentials.list("person")) assert.fail(row);
    await calls.credentials.delete("person", "c/1");
    await calls.roleInvites.accept("person", "r");
    await calls.roleInvites.decline("person", "r");
    await calls.deleteSatellite("person", "s");
    assert.deepEqual(sent(seen), [
      ["GET", home, "Bearer person", false],
      ["POST", `${home}/credentials`, "Bearer person", true],
      ["POST", `${home}/credentials/search`, "Bearer person", false],
      ["POST", `${home}/credentials/search`, "Bearer person", false],
      ["DELETE", `${home}/credentials/c%2F1`, "Bearer person", true],
      ["POST", `${home}/role_invites/r/accept`, "Bearer person", true],
      ["POST", `${home}/role_invites/r/decline`, "Bearer person", true],
      ["DELETE", `${home}/satellites/s`, "Bearer person", true],
    ]);
  });

  it("reads userinfo with the access token and sends nothing without a token", async () => {
    const { made, seen } = account();
    assert.equal((await made.account.userinfo("access")).sub, "7");
    assert.deepEqual(sent(seen), [["GET", `${issuer}/oauth2/userinfo`, "Bearer access", false]]);
    assert.throws(() => made.account.get(""), { code: "missing_credential" });
    await assert.rejects(made.account.userinfo(undefined), { code: "missing_credential" });
    assert.equal(sent(seen).length, 1);
  });
});
