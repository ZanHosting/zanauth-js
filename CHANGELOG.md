# Changelog

Versions follow [Calendar Versioning](https://calver.org): year, month, and a number that counts up within the month.

## 2027.1.0

- The library itself is unchanged since 2026.12.2.
- The web sign-in example passes the user's IP address when it finishes the sign-in and at every refresh, as ZanAuth's IP address check needs.
- The README says that adding a secret or a key to a machine takes the Credentials manager role.
- The README says what Node does on a slow connection, and names its option that gives it more time.
- The sign-up fields and an app's profile fields take only -1 (off), 1 (optional) or 100 (required), as their descriptions say.

## 2026.12.2

- The sign-in options take `inviteKey`, the `za_invite_key` of an invite link, so that an invited user can sign up.
- The customer area takes back a role invite to a team: `team.deleteRoleInvite`, for a galaxy and for a solar system.
- The token, refresh and introspection calls follow no redirect.
- A printed client leaves out the client secret, the private key and the machine tokens it holds.
- The issuer takes plain http only for localhost: an app that reaches ZanAuth on another machine over plain http stops working until the address is https.
- `apiUrl` takes plain http only for localhost: an app that reaches another machine over plain http stops working until the address is https.
- An app that hasn't been able to read ZanAuth's keys for 24 hours refuses tokens until it can.
- `signIn.finish`, `session.refresh`, `tokens.introspect` and `request.authenticate` take the user's IP address as `clientIp`, which ZanAuth needs when the IP address check is on or a static key is limited to address ranges.
- The web sign-in example signs out only on a POST from its own page.

## 2026.12.1

- A token whose header has `crit` is refused, as RFC 7515 requires.
- The web sign-in example keeps the session when a refresh fails for a passing reason, and ends it only when ZanAuth answers `invalid_grant`.
- The web sign-in example keeps running after a request it can't read.

## 2026.12.0

Initial release.

- OAuth 2.0 sign-in that always uses PKCE (`S256`), `state`, and `nonce`, with RFC 9207 `iss` callback validation and ZanAuth-initiated sign-in (`initiate_login_uri`).
- Stores sessions in AES-256-GCM sealed cookies compatible with ZanAuth's other SDKs, with key rotation, session refresh, and sign-out.
- Verifies access tokens (RFC 9068) and ID tokens locally using EdDSA, ES256, ES384, RS256, and (where supported by the runtime) ML-DSA-44, ML-DSA-65, and ML-DSA-87, along with token introspection and machine tokens using a client secret or `private_key_jwt`.
- Provides `client.api` for the management API and `client.account` for a program's own account.
- Works on Node 22 or newer, browsers, Deno, and Bun with no dependencies.
- Public app sessions now retain the latest ID token so the sign-out URL can send `id_token_hint` automatically, letting mobile and desktop apps sign users out without a confirmation prompt. Sealed session cookies still omit the ID token so cookie sizes do not grow.
