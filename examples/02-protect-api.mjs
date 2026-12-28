// Example 2: Protect an API using local JWT verification (JWKS cached, no network call per request).
import http from "node:http";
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
const CLIENT_ID = required("ZANAUTH_CLIENT_ID");
const API_AUDIENCE = process.env.ZANAUTH_AUDIENCE ?? "https://api.example.com";

const client = new Client(ISSUER, CLIENT_ID);

const server = http.createServer(async (req, res) => {
  const auth = await client.request.authenticate(req, API_AUDIENCE);
  if (!auth.signedIn) {
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: auth.code, message: auth.reason }));
    return;
  }

  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ subject: auth.claims.subject, scope: auth.claims.scope }));
});

server.listen(3001, () => {
  console.log("API listening on http://localhost:3001");
});
