// Example 4: Customer-area API — list an organization's apps and fetch the first one.
// ZANAUTH_KEY is a static API key from your ZanAuth account, not an app secret.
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

const client = new Client("https://auth.zanauth.com", "manage", undefined, {
  apiUrl: process.env.ZANAUTH_API_URL ?? "https://zanauth.com",
  apiToken: async () => required("ZANAUTH_KEY"),
});
const galaxyId = required("ZANAUTH_GALAXY_ID");
const solarSystemId = required("ZANAUTH_SOLAR_SYSTEM_ID");
const planets = client.api.galaxies.solarSystems.planets;

for await (const planet of planets.list(galaxyId, solarSystemId)) {
  console.log(planet.planet_id, planet.display_name);
  console.log(await planets.get(galaxyId, solarSystemId, planet.planet_id));
  break;
}
