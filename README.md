# ZanAuth SDK for JavaScript and TypeScript

This package is the official JavaScript and TypeScript SDK for [ZanAuth](https://zanauth.com). Because ZanAuth implements standard OpenID Connect, you can connect with any OpenID Connect library and don't need to use this SDK. It is an optional, open-source shortcut that helps you sign users in, store sessions in sealed cookies, verify access tokens on your API, and call the ZanAuth management API. The same package works in **Node 22+**, **browsers**, **Deno**, and **Bun**. It runs on standard WebCrypto and `fetch` with **no dependencies**.

```sh
npm install @zanhosting/zanauth
```

## Before you start

Before you run the examples or integrate the SDK, register an app in your ZanAuth account (see [the documentation](https://zanauth.com/docs)) and collect four values:

- Your **issuer**: the base URL for your ZanAuth organization, such as `https://auth.example.com`. The SDK discovers the remaining endpoints automatically from `<issuer>/.well-known/openid-configuration`.
- Your **client ID**, plus a **client secret** if your app runs on a server. Public apps (such as single-page apps or command-line tools) don't use a secret and rely on PKCE alone.
- Your app's **redirect URI**, registered with ZanAuth as the URL users return to after signing in. The examples use `http://localhost:3000/callback`; the public-app example uses `http://127.0.0.1:8765/callback` and reads its client ID from `ZANAUTH_PUBLIC_CLIENT_ID`.
- Your app's **sign-out redirect URI**, registered the same way as the URL users return to after signing out. The examples use `http://localhost:3000/`. ZanAuth requires an exact match, including the trailing slash.

The runnable examples read these settings from the `ZANAUTH_ISSUER`, `ZANAUTH_CLIENT_ID`, and `ZANAUTH_CLIENT_SECRET` environment variables.

## Quickstart

[QUICKSTART.md](QUICKSTART.md) walks through adding sign-in, callback handling, and request authentication to a server-side web app. The examples are in the repository, not in the installed package: get it with `git clone https://github.com/zanhosting/zanauth-js`. To try a complete working example right away, run [examples/01-web-app-sign-in.mjs](examples/01-web-app-sign-in.mjs):

```sh
export ZANAUTH_ISSUER=https://auth.example.com
export ZANAUTH_CLIENT_ID=...
export ZANAUTH_CLIENT_SECRET=...
npm install && npm run build
node examples/01-web-app-sign-in.mjs   # then open http://localhost:3000
```

On your first visit, choose **Create an account** on the sign-in page, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 3000 is already in use, update the port in `examples/01-web-app-sign-in.mjs` and update the redirect URI registered for your app in ZanAuth.

## Features

- **Standards first:** Every sign-in uses OAuth 2.0 with PKCE (`S256`), `state`, and `nonce`, along with RFC 9207 `iss` callback validation. Sign-in asks for the scopes `openid profile email` unless you pass `scopes`, a list. The SDK also supports local verification of RFC 9068 `at+jwt` access tokens, RFC 7662 token introspection, and RFC 7523 `private_key_jwt` client authentication.
- **No silent downgrades:** Token verification rejects `alg: "none"`, enforces exact issuer and audience matching, checks `exp` strictly, and allows a 30-second clock leeway on `nbf` and `iat`.
- **No token or secret leaks:** Errors include a stable `code`, a human-readable message, and, when ZanAuth returned them, the HTTP `status`, `requestId`, `oauthError`, and `problem`. They never include tokens, secrets, or authorization codes.
- **Same shape across languages:** Every ZanAuth SDK exposes the same core structure (`Client`, `signIn`, `session`, `signOut`, `tokens`, `request`, `machine`, and `account`), plus a generated `api` client. ZanAuth also publishes SDKs for Python, PHP, Ruby, C#, Java, and Go.
- **Session cookie shared across languages:** Sessions use the shared format `base64url_nopad( 0x01 || 12-byte nonce || AES-256-GCM ciphertext+tag )` with the cookie name bound as additional authenticated data (AAD), identical JSON shapes across all SDKs, and support for rotating through a list of keys. A session sealed by one ZanAuth SDK can be opened by any other.

## Supported signature algorithms

| Algorithm | Node 22+ | Browsers, Deno, and Bun |
|---|---|---|
| `EdDSA` (Ed25519) | WebCrypto | WebCrypto |
| `ES256` / `ES384` | WebCrypto | WebCrypto |
| `RS256` | WebCrypto | WebCrypto |
| `ML-DSA-44` / `65` / `87` | WebCrypto (Node 24.7+) | Depends on the runtime |

If your runtime's WebCrypto implementation doesn't support an algorithm, verifying a token signed with that algorithm fails with the `unsupported_algorithm` error code and a message explaining how to fix it. On Node 22 and 23, this applies to ML-DSA: either change your app's signing algorithm in ZanAuth (for example, to EdDSA) or upgrade to Node 24.7+.

## Build and test

Run these commands from the package directory to build the library and run the test suite:

```sh
npm install      # TypeScript, the only development dependency
npm run build    # tsc -p tsconfig.json, into dist/
npm test         # builds, then runs node --test on test/
```

## API Overview

Anything marked as internal may change at any time.

```ts
import { Client, generateSessionKey } from "@zanhosting/zanauth";

const client = new Client("https://auth.example.com", "your-client-id", "your-client-secret");
```

- `client.signIn.start(redirectUri, options?)`: Starts an authorization code flow and returns `{ url, pending }`. The options are `scopes` (a list), `prompt`, `loginHint`, `inviteKey` (the `za_invite_key` of an invite link), `uiLocales`, `resource` (the API the access token is for), and `extraParameters` (further query parameters for the authorize URL, such as `max_age`; naming one the SDK sets itself, such as `scope` or `resource`, throws `invalid_config`).
- `client.signIn.finish(callbackUrl, pending, options?)`: Validates the callback parameters and exchanges the authorization code for a `Session`. The option is `clientIp` (see below).
- `client.session.seal(value, keys, cookieName?)`: Encrypts a `Session` or a `PendingSignIn` into cookies bound to `cookieName` via AAD (using the first key if you pass a list) and returns `{ cookies, clear }` with the cookies to set and any leftover cookie names to delete. The cookie name is `za_session` for a session and `za_pending` for a pending sign-in unless you pass one. Values longer than 3,800 characters are split across `cookieName` and `cookieName.1`. If a value still exceeds two cookies, the method throws `invalid_config`, and you should store the session in your own backend instead.
- `client.session.open(source, keys, cookieName?)`: Decrypts and returns the `Session` in `source`, which can be a map of request cookies by name or a single joined cookie string. An expired session throws `token_expired`.
- `client.session.openPending(source, keys, cookieName?)`: The same for a `PendingSignIn`. An expired one throws `pending_expired`, as `signIn.finish` does.
- `client.session.refresh(session, options?)`: Refreshes the session and returns a rotated `Session`. The option is `clientIp` (see below).
- `client.signOut.url(session, returnTo)`: Builds the `end_session_endpoint` URL for signing the user out. `session` may be `undefined`.
- `client.tokens.verifyAccessToken(token, audience)`: Verifies a JWT access token locally. Returns its `Claims`, or throws a `ZanAuthError`.
- `client.tokens.verifyIdToken(token, nonce)`: Verifies an ID token using the sign-in flow's required nonce. Returns its `Claims`, or throws a `ZanAuthError`.
- `client.tokens.introspect(staticKey, options?)`: Asks ZanAuth about a static API key and returns an `Introspection`. JWT access tokens are verified locally instead.
- `client.request.authenticate(req, audience, options?)`: Authenticates an incoming HTTP request. Returns `{ signedIn: true, claims, token }` or `{ signedIn: false, code, reason, requestId }`; it does not throw for a request that is not signed in. The options are `sessionKeys` (give it to authenticate from the session cookie), `cookieName` (default `za_session`) and `clientIp` (see below). When the client has a secret, a bearer value that is not a JWT is sent to `introspect`.
- `client.machine.token(scopes, resource?)`: Requests and caches a client-credentials `AccessToken`.
- `client.account.url()`: Returns the `za_account_endpoint` URL from discovery.
- `generateSessionKey()`: Returns a new 32-byte key for sealing cookies.

The SDK reads `/.well-known/openid-configuration` and the issuer's keys when it needs them and keeps them for up to 10 minutes. If a token uses an unknown `kid`, the SDK reads the keys again at most once per minute. If a read fails, the SDK continues using its copy until 24 hours after the last good read, and then refuses tokens until it can read them again.

**Slow connections on Node.** Node gives each of a name's addresses 250 ms to connect. On a server that needs longer to reach ZanAuth, a call fails with the code `network_error`, and the error's `cause.cause.code` is `ETIMEDOUT`. Node's own option gives it more time: `node --network-family-autoselection-attempt-timeout=2000 app.js`.

### The user's IP address

ZanAuth needs the user's IP address when the organization or the app has the IP address check on, or a static key is limited to address ranges: without it, such a session is refused at its refresh and such a key reads as not active. Pass it as `clientIp` when you finish the sign-in (`signIn.finish`) and at every `session.refresh`, and to `tokens.introspect` and `request.authenticate`. An app that passes it only at the refresh can still sign out a user who has both IPv4 and IPv6. Pass the address your server saw the request come from. If your app is behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set. ZanAuth uses it only when your app has a client secret.

### What the calls return

Times are Unix seconds.

| Type | Fields |
|---|---|
| `Session` | `accessToken`, `accessTokenExpiresAt`, `refreshToken`, `subject`, `issuer`, `expiresAt`, `claims`, `idToken`. `claims` is present after `finish`, and after a `refresh` that returned an ID token. The cookie does not store `claims` or `idToken`. |
| `PendingSignIn` | `state`, `nonce`, `codeVerifier`, `redirectUri`, `expiresAt` |
| `Claims` | `subject`, `issuer`, `audience` (a list), `issuedAt`, `expiresAt`, `notBefore`, `scope`, `clientId`, `tokenId`, `raw` (every claim under its name in the token), `hasScope(name)` |
| `AccessToken` | `token`, `tokenType`, `expiresAt`, `scope` |
| `Introspection` | `active`, `subject`, `clientId`, `scope`, `expiresAt`, `raw` (the whole answer) |

### Client options

The third argument of `new Client`, the credential, is the client secret as a string or `{ type: "private_key", key, alg, kid }`, where `key` is a JWK or a WebCrypto `CryptoKey`; a public app leaves it out. The fourth argument takes `apiUrl`, `apiToken`, `fetch`, and `clock` (returns the time in Unix seconds, for tests).

## Signing out without a confirmation prompt

Web apps sign users out immediately because the browser's `Referer` header identifies the calling app. If your pages omit `Referer` (for example, with `Referrer-Policy: no-referrer`), or if your app runs on mobile or desktop with no `Referer` at all, ZanAuth asks the user to confirm before signing them out unless the request includes `id_token_hint`. For public apps (clients with no client credential), the session keeps the latest ID token and `signOut.url(session, returnTo)` passes it (`session.idToken`) as `id_token_hint` automatically. Store the returned session as-is (for example, in your own session store) and sign-out skips the confirmation prompt. `session.seal` never writes the ID token into the cookie, so cookie-backed sessions keep their existing behavior and size. Apps with a client credential do not retain the ID token, and a token from another issuer is never sent.

## ZanAuth-initiated sign-in

If your app registers an `initiate_login_uri`, ZanAuth can initiate sign-in by redirecting the user to that URL with `iss` and `login_hint` query parameters. An invite link also leads there and carries `za_invite_key`. Pass it on, or the invited user can't sign up.

```ts
const clients = new Map([first, second].map((client) => [client.issuer, client])); // one client per issuer
const query = new URL(req.url, "https://app.example").searchParams;
const { url, pending } = await startFromInitiateLogin(
  query.get("iss"), query.get("login_hint"), (issuer) => clients.get(issuer), redirectUri,
  { inviteKey: query.get("za_invite_key") ?? undefined });
// Seal pending and redirect to url, just like after client.signIn.start.
```

If no client matches the issuer, the function throws a `ZanAuthError` with `code` set to `unknown_issuer` without sending any network request. Issuer URLs are compared verbatim, except that a single trailing slash is ignored.

## Examples

1. [examples/01-web-app-sign-in.mjs](examples/01-web-app-sign-in.mjs): Runs a web app with sign-in, sealed session cookies, session refresh, and sign-out.
2. [examples/02-protect-api.mjs](examples/02-protect-api.mjs): Protects an API endpoint with `request.authenticate`.
3. [examples/03-machine-to-machine.mjs](examples/03-machine-to-machine.mjs): Requests a `client_credentials` access token using a client secret or `private_key_jwt`.
4. [examples/04-manage-api.mjs](examples/04-manage-api.mjs): Lists an organization's apps and reads one of them using a static key from your ZanAuth account.
5. [examples/05-public-app-pkce.mjs](examples/05-public-app-pkce.mjs): Demonstrates public-app sign-in (for a single-page, command-line, or mobile app) using PKCE without a client secret.
6. [examples/06-account.mjs](examples/06-account.mjs): Uses an account token so a service can read its own account and list its client secrets. Run it with a service's client ID and secret, not a web app's.

## Protecting APIs and machine-to-machine tokens

Set `ZANAUTH_AUDIENCE` to your API's audience value, which is shown on that app's page in ZanAuth. To call the API as a machine, create a **service** and assign it a role in that API. [The Machines guide](https://zanauth.com/docs/guides/machines) explains how to configure both. Note that an access token carrying roles has an empty `scope`.

To see an API accept a machine's token, start example 2 and run the machine token example with `EXAMPLE_API_URL=http://localhost:3001/`; it sends the token there and prints the answer.

The machine-token example signs with a key instead of the secret when `ZANAUTH_KEY_FILE` names one: a private key as a JWK (JSON), Ed25519 unless `ZANAUTH_KEY_ALG` says otherwise. This makes the key and prints the public half, which you add to the machine in ZanAuth (adding a secret or a key to a machine takes the Credentials manager role):

```sh
node -e "const c=require('crypto'),k=c.generateKeyPairSync('ed25519');require('fs').writeFileSync('machine-key.jwk',JSON.stringify(k.privateKey.export({format:'jwk'})),{mode:0o600});console.log(k.publicKey.export({type:'spki',format:'pem'}))"
```

## Management API (`client.api`)

The `client.api` namespace exposes ZanAuth's customer-area management API and is generated from ZanAuth's OpenAPI document. Each method mirrors its HTTP route: fixed path segments become property names, and path IDs become function arguments. For searchable collections, `list` iterates through all pages automatically, `listPage` fetches a single page, and `getOverview` returns the summary data shown alongside the list. Create methods return the new resource's `id` and `location`.

Requests go to `https://zanauth.com` by default, and you can override that URL with `apiUrl` (https; plain http only for localhost). Unless you pass a key, the client authenticates with its own machine token, which works only when the client's issuer is ZanAuth's own organization. For any other client, pass an `apiToken` callback that returns a static key from your ZanAuth account.

```ts
const zanauth = new Client("https://auth.zanauth.com", "manage", undefined, { apiToken: async () => process.env.ZANAUTH_KEY });
for await (const planet of zanauth.api.galaxies.solarSystems.planets.list(galaxyId, solarSystemId)) { }
await zanauth.api.galaxies.solarSystems.planets.update(galaxyId, solarSystemId, planetId, { display_name: "Shop" });
```

To run the example, create a static key under **Advanced** on your ZanAuth account page (it is shown only once), copy your organization's two IDs from its dashboard URL (`/galaxies/GALAXY_ID/solar_systems/SOLAR_SYSTEM_ID/…`), and run `node examples/04-manage-api.mjs` with `ZANAUTH_KEY`, `ZANAUTH_GALAXY_ID`, and `ZANAUTH_SOLAR_SYSTEM_ID` set (plus `ZANAUTH_API_URL` if you aren't targeting `zanauth.com`). The program lists your apps and reads the first one.

A refused input (HTTP 422) names each field in the error's message. The message contains the API's own explanation, which can repeat a value you sent, such as a redirect URI. A program reads the fields from `problem.errors`:

```js
try {
  await client.api.galaxies.update(galaxyId, { display_name: "" });
} catch (error) {
  if (error.status !== 422) throw error;
  console.log(error.problem.errors.body.children.display_name.messages);
}
```

## Account API (`client.account`)

With `client.account`, a service can manage its own account just as a user does on the account page. Every call requires an account token obtained for the service's own account (don't use an organization API key or a user's sign-in token). Request one from the token endpoint using the service's own credentials, passing the account page URL as the resource:

```ts
const { token: accountToken } = await client.machine.token([], await client.account.url());
```

| Call | Description |
|---|---|
| `get(token)` | Read the program's account details. |
| `credentials.create(token, body)` | Create a new credential. |
| `credentials.list(token, body)` | Search credentials, one kind at a time. |
| `credentials.delete(token, id)` | Revoke a credential. |
| `roleInvites.accept(token, id)` | Accept a pending role invite. |
| `roleInvites.decline(token, id)` | Decline a pending role invite. |
| `deleteSatellite(token, id)` | Revoke an authorized app and end all of its active sessions. |
| `endSignIn(token, id)` | Sign the account out of one browser and the apps signed in through it. |

`client.account.userinfo(accessToken)` returns ZanAuth's userinfo answer for the user of an app's access token. See [examples/06-account.mjs](examples/06-account.mjs) for a full example.

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) for build instructions and how to submit changes. To report a security vulnerability, follow the process in [SECURITY.md](SECURITY.md) instead of opening a public issue. For release notes, see [CHANGELOG.md](CHANGELOG.md). This SDK is licensed under the [Apache License 2.0](LICENSE).
