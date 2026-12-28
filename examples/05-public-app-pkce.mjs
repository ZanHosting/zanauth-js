// Example 5: Public app (SPA, mobile app, or CLI tool) — sign in with PKCE S256 and no client secret.
// Register http://127.0.0.1:8765/callback (or ZANAUTH_REDIRECT_URI) as the app's redirect URI. Nothing listens there:
// after signing in, the browser shows a connection error page and you paste its full URL below.
import { createInterface } from "node:readline/promises";
import { Client } from "@zanhosting/zanauth";

/** Reads a required environment variable, exiting with an error message if it is missing. */
function required(name) {
  const value = process.env[name];
  if (!value) {
    console.error(`Set ${name} first. See the README's "Before you start".`);
    process.exit(1);
  }
  return value;
}

const ISSUER = required("ZANAUTH_ISSUER");
const PUBLIC_CLIENT_ID = required("ZANAUTH_PUBLIC_CLIENT_ID");
const REDIRECT_URI = process.env.ZANAUTH_REDIRECT_URI ?? "http://127.0.0.1:8765/callback";

// Omit the credential argument for public apps.
const client = new Client(ISSUER, PUBLIC_CLIENT_ID);

const { url, pending } = await client.signIn.start(REDIRECT_URI);
console.log("Open this address in your browser:\n", url);

const ask = createInterface({ input: process.stdin, output: process.stdout });
const callbackUrl = (await ask.question("Paste the full callback address: ")).trim();
ask.close();

const session = await client.signIn.finish(callbackUrl, pending);
console.log("Signed in as", session.subject, "- the access token expires at", new Date(session.accessTokenExpiresAt * 1000).toISOString());
