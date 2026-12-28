// Example 6: Read a service's own account and list its client secrets using an account token.
// ZANAUTH_CLIENT_ID and ZANAUTH_CLIENT_SECRET are a service's here: a web app's do not open the account.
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

const client = new Client(required("ZANAUTH_ISSUER"), required("ZANAUTH_CLIENT_ID"), required("ZANAUTH_CLIENT_SECRET"));

// Obtain an account token (a machine token targeting the account page audience). Never pass the organization's API key here.
const { token: accountToken } = await client.machine.token([], await client.account.url());

const account = await client.account.get(accountToken);
console.log("Account", account.username, "in", account.solar_system_name);
for await (const credential of client.account.credentials.list(accountToken, { kind: "client_secret" })) {
  console.log(credential.credential_id, credential.name);
}
