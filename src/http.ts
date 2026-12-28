import { SDK_USER_AGENT, ZanAuthError } from "./errors.js";

// Default request timeout for calls to ZanAuth.
const REQUEST_TIMEOUT_MS = 15_000;

export function getRequestId(headers: Headers): string | undefined {
  return headers.get("x-request-id") ?? headers.get("X-Request-Id") ?? undefined;
}

export async function safeFetch(
  fetchImpl: typeof globalThis.fetch,
  url: string,
  init?: RequestInit,
): Promise<Response> {
  const headers = new Headers(init?.headers);
  if (!headers.has("user-agent")) {
    headers.set("User-Agent", SDK_USER_AGENT);
  }
  try {
    return await fetchImpl(url, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), ...init, headers });
  } catch (cause) {
    throw new ZanAuthError("network_error", `Network request to ${safeOriginPath(url)} failed.`, { cause });
  }
}

/** Strip query strings and fragments before putting a URL in an error message. */
function safeOriginPath(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  } catch {
    return "endpoint";
  }
}

export async function readJsonResponse<T>(response: Response, errorCode: "discovery_failed" | "jwks_failed" | "oauth_error" | "http_error"): Promise<T> {
  const requestId = getRequestId(response.headers);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    if (!response.ok) {
      throw new ZanAuthError(errorCode, `HTTP ${response.status} from ZanAuth.`, {
        status: response.status,
        requestId,
      });
    }
    throw new ZanAuthError("http_error", "Expected JSON response from ZanAuth.", {
      status: response.status,
      requestId,
    });
  }

  if (!response.ok) {
    const obj = typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
    const oauthErr = typeof obj.error === "string" ? obj.error : undefined;
    const desc =
      typeof obj.error_description === "string"
        ? obj.error_description
        : typeof obj.message === "string"
          ? obj.message
          : oauthErr
            ? `ZanAuth error: ${oauthErr}`
            : `HTTP ${response.status} from ZanAuth.`;
    throw new ZanAuthError(oauthErr ? "oauth_error" : errorCode, desc, {
      status: response.status,
      requestId,
      oauthError: oauthErr,
    });
  }

  return body as T;
}
