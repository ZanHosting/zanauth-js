import type { RequestLike } from "./types.js";

function readHeader(req: RequestLike, name: string): string | undefined {
  const target = name.toLowerCase();
  if (typeof Headers !== "undefined" && req.headers instanceof Headers) {
    return req.headers.get(target) ?? undefined;
  }
  const record = req.headers as Record<string, string | string[] | undefined>;
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() === target) {
      if (Array.isArray(value)) {
        return value[0];
      }
      return value;
    }
  }
  return undefined;
}

export function extractBearerToken(req: RequestLike): string | undefined {
  const auth = readHeader(req, "authorization");
  if (!auth) {
    return undefined;
  }
  // A space or line break inside the value stays in the token, which is then refused as badly spelled.
  const match = /^Bearer\s+([\s\S]+)$/i.exec(auth.trim());
  return match?.[1];
}

export function extractCookie(req: RequestLike, cookieName: string): string | undefined {
  const header = readHeader(req, "cookie");
  if (!header) {
    return undefined;
  }
  const parts = header.split(";");
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) {
      continue;
    }
    const name = part.slice(0, eq).trim();
    if (name === cookieName) {
      return part.slice(eq + 1).trim();
    }
  }
  return undefined;
}
