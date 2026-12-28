// Example 3: Machine-to-machine access token request (client_credentials).
// Use a client secret (ZANAUTH_CLIENT_SECRET), or better, a key pair: ZANAUTH_KEY_FILE holds
// the private key as a JWK (JSON), ZANAUTH_KEY_ALG sets its algorithm (default EdDSA), and ZanAuth holds the public key.
// Generate a key pair with this command (writes machine-key.jwk and prints the public key to upload to ZanAuth):
// node -e "const c=require('crypto'),k=c.generateKeyPairSync('ed25519');require('fs').writeFileSync('machine-key.jwk',JSON.stringify(k.privateKey.export({format:'jwk'})),{mode:0o600});console.log(k.publicKey.export({type:'spki',format:'pem'}))"
import { readFileSync } from "node:fs";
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

const credential = process.env.ZANAUTH_KEY_FILE
  ? {
      type: "private_key",
      key: JSON.parse(readFileSync(process.env.ZANAUTH_KEY_FILE, "utf8")),
      alg: process.env.ZANAUTH_KEY_ALG ?? "EdDSA",
    }
  : required("ZANAUTH_CLIENT_SECRET");
const client = new Client(required("ZANAUTH_ISSUER"), required("ZANAUTH_CLIENT_ID"), credential);

// Scopes defined by the API resource (ZANAUTH_SCOPES is space-separated); audience is the API URL.
const scopes = (process.env.ZANAUTH_SCOPES ?? "").split(" ").filter(Boolean);
const audience = required("ZANAUTH_AUDIENCE");

const token = await client.machine.token(scopes, audience);
console.log("Got a token for", audience, "that expires at", new Date(token.expiresAt * 1000).toISOString());

// A second call reuses the cached token until shortly before it expires.
const cached = await client.machine.token(scopes, audience);
console.log("Reused the cached token:", token.token === cached.token);
// Set EXAMPLE_API_URL to the address of an API, such as example 2's http://localhost:3001/, to send it the token.
// Never log or print the token.
const api = process.env.EXAMPLE_API_URL;
if (api) {
  const answer = await fetch(api, { headers: { Authorization: `Bearer ${token.token}` } });
  console.log(`${api} answered ${answer.status}: ${await answer.text()}`);
}
