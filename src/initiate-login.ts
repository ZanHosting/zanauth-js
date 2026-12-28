import type { Client } from "./client.js";
import { ZanAuthError } from "./errors.js";
import type { SignInOptions, SignInStart } from "./types.js";

/**
 * Starts a sign-in triggered by a request to the app's `initiate_login_uri` (OpenID Connect
 * Core section 4). `iss` and `loginHint` are the request parameters; `clientFor` returns the
 * client for an issuer, or null/undefined. The returned client's issuer must match `iss`
 * (ignoring a single trailing slash), otherwise this throws `unknown_issuer` and starts nothing.
 */
export async function startFromInitiateLogin(
  iss: string | null | undefined,
  loginHint: string | null | undefined,
  clientFor: (issuer: string) => Client | null | undefined | Promise<Client | null | undefined>,
  redirectUri: string,
  options?: SignInOptions,
): Promise<SignInStart> {
  if (typeof iss === "string" && iss !== "") {
    const slashed = iss.endsWith("/");
    const bare = slashed ? iss.slice(0, -1) : iss;
    for (const candidate of [iss, slashed ? bare : `${iss}/`]) {
      const client = await clientFor(candidate);
      // Also guards against inherited properties such as "__proto__" or "constructor" on plain objects.
      if (client?.issuer !== bare) {
        continue;
      }
      return await client.signIn.start(
        redirectUri,
        typeof loginHint === "string" && loginHint !== "" ? { ...options, loginHint } : options,
      );
    }
  }
  throw new ZanAuthError("unknown_issuer", "No sign-in client is configured for this issuer.");
}
