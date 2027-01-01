// Example 1: Server-side web app sign-in, sealed cookie session, refresh, and sign-out.
import http from "node:http";
import { Client, generateSessionKey } from "@zanhosting/zanauth";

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
const CLIENT_SECRET = required("ZANAUTH_CLIENT_SECRET");
const BASE_URL = process.env.APP_BASE_URL ?? "http://localhost:3000";
const REDIRECT_URI = `${BASE_URL}/callback`;
// Key used to seal cookies. Generated fresh on each start here (so restarts sign everyone out);
// in production, store a persistent key as a secret and rotate it using a list of keys.
const SESSION_KEY = generateSessionKey();
// Set Secure everywhere except plain http://localhost, where Safari drops Secure cookies.
// On any other plain HTTP address sign-in will fail, which is intentional: serve your app over HTTPS.
const SECURE = BASE_URL.startsWith("http://localhost") ? "" : "; Secure";

const client = new Client(ISSUER, CLIENT_ID, CLIENT_SECRET);

function parseCookie(header, name) {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx !== -1 && part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return undefined;
}

/** Reassembles a sealed session value from one cookie or the two cookies it was split across. */
function sessionValue(header) {
  const first = parseCookie(header, "za_session");
  return first && first + (parseCookie(header, "za_session.1") ?? "");
}

const clearCookies = (names) => names.map((name) => `${name}=; HttpOnly; Max-Age=0; Path=/`);

const setCookies = ({ cookies, clear }, extra = "") => [
  ...Object.entries(cookies).map(([name, value]) => `${name}=${value}; HttpOnly; SameSite=Lax; Path=/${SECURE}${extra}`),
  ...clearCookies(clear),
];

/** Opens the sealed session. One that has ended, or that another key sealed, is removed, so the next visit starts over. */
async function openSession(res, raw) {
  try {
    return await client.session.open(raw, SESSION_KEY, "za_session");
  } catch (err) {
    res.setHeader("Set-Cookie", clearCookies(["za_session", "za_session.1"]));
    throw err;
  }
}

// The user's IP address, as this server saw the request come from. Behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.
function clientIp(req) {
  // A link-local IPv6 address comes with its network interface after a %, which is no part of the address.
  return req.socket.remoteAddress?.split("%")[0];
}

const escape = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function page(res, body) {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  try {
    // Inside the try: an address such as "//" can't be read, and an error out here would end the server.
    const url = new URL(req.url ?? "/", BASE_URL);

    if (url.pathname === "/login") {
      const { url: authorizeUrl, pending } = await client.signIn.start(REDIRECT_URI);
      const sealed = await client.session.seal(pending, SESSION_KEY, "za_pending");
      res.writeHead(302, {
        Location: authorizeUrl,
        "Set-Cookie": setCookies(sealed, `; Max-Age=${pending.expiresAt - Math.floor(Date.now() / 1000)}`),
      });
      res.end();
      return;
    }

    if (url.pathname === "/callback") {
      const rawPending = parseCookie(req.headers.cookie, "za_pending");
      if (!rawPending) {
        res.writeHead(400, { "Content-Type": "text/plain" });
        res.end("Missing pending sign-in cookie.");
        return;
      }
      const pending = await client.session.openPending(rawPending, SESSION_KEY, "za_pending");
      const session = await client.signIn.finish(url, pending, { clientIp: clientIp(req) });
      const sealed = await client.session.seal(session, SESSION_KEY, "za_session");
      res.writeHead(302, {
        Location: "/",
        "Set-Cookie": [
          ...setCookies(sealed),
          "za_pending=; HttpOnly; Max-Age=0; Path=/",
        ],
      });
      res.end();
      return;
    }

    if (url.pathname === "/logout") {
      const rawSession = sessionValue(req.headers.cookie);
      // Only this app's own form signs out: another site's link is a GET, and its POST brings no SameSite=Lax cookie.
      if (req.method !== "POST" || !rawSession) {
        res.writeHead(302, { Location: "/" }).end();
        return;
      }
      // An expired or unreadable cookie still signs out, without the session.
      const session = await client.session.open(rawSession, SESSION_KEY, "za_session").catch(() => undefined);
      const logoutUrl = await client.signOut.url(session, `${BASE_URL}/`);
      res.writeHead(302, {
        Location: logoutUrl,
        "Set-Cookie": clearCookies(["za_session", "za_session.1"]),
      });
      res.end();
      return;
    }

    if (url.pathname === "/refresh") {
      const rawSession = sessionValue(req.headers.cookie);
      if (!rawSession) {
        res.writeHead(401).end("Not signed in.");
        return;
      }
      const session = await openSession(res, rawSession);
      let refreshed;
      try {
        refreshed = await client.session.refresh(session, { clientIp: clientIp(req) });
      } catch (err) {
        // Only invalid_grant ends the session. After anything else, such as an outage, it stays and the next request tries again.
        if (err.oauthError !== "invalid_grant") {
          console.error(`Refresh failed: ${err.code} ${err.oauthError ?? ""}: ${err.message}`);
          res.writeHead(503, { "Content-Type": "text/plain" }).end("We couldn't refresh your session right now. Reload the page to try again.");
          return;
        }
        res.setHeader("Set-Cookie", clearCookies(["za_session", "za_session.1"]));
        throw err;
      }
      const sealed = await client.session.seal(refreshed, SESSION_KEY, "za_session");
      res.writeHead(200, {
        "Content-Type": "text/plain",
        "Set-Cookie": setCookies(sealed),
      });
      res.end("Session refreshed.");
      return;
    }

    const rawSession = sessionValue(req.headers.cookie);
    if (!rawSession) {
      page(res, '<a href="/login">Sign in</a>');
      return;
    }
    const session = await openSession(res, rawSession);
    const accountUrl = await client.account.url();
    // The button's request says which site it comes from, so ZanAuth signs the user out without asking.
    page(res, `Signed in as ${escape(session.subject)}. <a href="${escape(accountUrl)}">Account</a> <form method="post" action="/logout"><button>Sign out</button></form>`);
  } catch (err) {
    res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`${escape(err.code ?? "unknown")}: ${escape(err.message)} <a href="/login">Sign in again</a>`);
  }
});

server.listen(3000, "localhost", () => {
  console.log(`Listening on ${BASE_URL}`);
});
