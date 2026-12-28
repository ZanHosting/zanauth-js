# Quickstart: Sign users in (JavaScript, Node 22+)

1. Install the SDK in your project:

```sh
npm install @zanhosting/zanauth
```

You'll need the issuer URL, client ID, and client secret from your ZanAuth app, along with your redirect URI registered in ZanAuth (see [README, "Before you start"](README.md#before-you-start)).

2. Create a client and a 32-byte session cookie key:

```js
import { Client, generateSessionKey } from "@zanhosting/zanauth";

const sessionKey = generateSessionKey(); // Store this with your other secrets; changing it signs everyone out.
const client = new Client(
  process.env.ZANAUTH_ISSUER,
  process.env.ZANAUTH_CLIENT_ID,
  process.env.ZANAUTH_CLIENT_SECRET,
);
```

3. Start the sign-in flow and store `pending` in a short-lived cookie. `seal` returns both the cookies to set (`cookies`, mapped from name to value) and any cookie names to delete (`clear`):

```js
const { url, pending } = await client.signIn.start("https://app.example.com/callback");
const sealed = await client.session.seal(pending, sessionKey, "za_pending");
for (const [name, value] of Object.entries(sealed.cookies)) {
  // Set-Cookie: <name>=<value>; HttpOnly; Secure; SameSite=Lax; Max-Age=7500; Path=/   (as long as pending.expiresAt)
}
// Redirect the browser to `url`.
```

4. When the user returns to your callback URL, open the pending cookie, finish the sign-in (which verifies `iss`, `state`, `nonce`, and the ID token), and seal the session. Large sessions are split across two cookies (`za_session` and `za_session.1`), so set every cookie in `cookies` and clear every name listed in `clear`:

```js
const savedPending = await client.session.openPending(pendingCookieValue, sessionKey, "za_pending");
const session = await client.signIn.finish(fullCallbackUrl, savedPending);
const sealed = await client.session.seal(session, sessionKey, "za_session");
// Set-Cookie: <name>=<value>; HttpOnly; Secure; SameSite=Lax; Path=/   for each entry in sealed.cookies
// Set-Cookie: za_pending=; Max-Age=0; Path=/                            to clear the pending cookie
```

5. On later requests, see who is signed in by opening the session cookie. `cookies` is the request's cookies by name:

```js
const signedIn = await client.session.open(cookies, sessionKey); // throws token_expired once the session has ended
console.log("Signed in as:", signedIn.subject);
```

To call an API of your own with the signed-in user's token, ask for that API when the sign-in starts, `client.signIn.start(redirectUri, { resource: "https://api.example.com" })`, with your API's audience as ZanAuth shows it. The API then checks each request with `client.request.authenticate(req, "https://api.example.com")`.

[examples/01-web-app-sign-in.mjs](examples/01-web-app-sign-in.mjs) combines all of these steps into a single runnable file that also handles session refresh and sign-out.
