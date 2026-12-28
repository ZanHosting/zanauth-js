// Hand-written transport layer for `client.api`, sending generated API calls to ZanAuth.
import { ZanAuthError } from "../errors.js";
import { getRequestId, safeFetch } from "../http.js";

export type Body = Record<string, unknown>;

export interface CallOptions {
  /** Idempotency key sent with write requests. Generated automatically if omitted. */
  readonly idempotencyKey?: string;
  readonly signal?: AbortSignal;
}

export interface RequestOptions extends CallOptions {
  readonly body?: Body;
  readonly query?: Record<string, string | undefined>;
  /** Marks a POST request as read-only (for example, a search endpoint). */
  readonly read?: boolean;
}

export type Request = <T = any>(method: string, path: string, options?: RequestOptions) => Promise<T>;

/** Encodes a single path segment and rejects values that could traverse to another route. */
export function segment(value: string): string {
  if (typeof value !== "string" || value === "" || value === "." || value === "..") {
    throw new ZanAuthError("invalid_config", "An id in the path is empty or not an id.");
  }
  return encodeURIComponent(value);
}

export function createRequest(
  fetchImpl: typeof globalThis.fetch,
  apiUrl: string,
  token: () => Promise<string>,
): Request {
  const base = new URL(apiUrl);
  return async <T>(method: string, path: string, options: RequestOptions = {}): Promise<T> => {
    let url = new URL(path, base);
    for (const [name, value] of Object.entries(options.query ?? {})) {
      if (value !== undefined) url.searchParams.set(name, value);
    }
    const headers = new Headers({ Accept: "application/json", Authorization: `Bearer ${await token()}` });
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    if (method !== "GET" && !options.read) {
      headers.set("Idempotency-Key", options.idempotencyKey ?? globalThis.crypto.randomUUID());
    }
    const init: RequestInit = { method, headers, redirect: "manual" };
    if (options.body !== undefined) init.body = JSON.stringify(options.body);
    if (options.signal) init.signal = options.signal;

    let response = await safeFetch(fetchImpl, url.toString(), init);
    // Follow a 307 redirect only on the same origin so the Bearer token never leaves ZanAuth.
    const moved = response.headers.get("location");
    if (response.status === 307 && moved) {
      url = new URL(moved, url);
      if (url.origin !== base.origin) {
        throw new ZanAuthError("http_error", "ZanAuth redirected the call to another address.", { status: 307 });
      }
      response = await safeFetch(fetchImpl, url.toString(), init);
    }
    const requestId = getRequestId(response.headers);
    if (response.status === 303) {
      return { location: new URL(response.headers.get("location") ?? "", url).toString() } as T;
    }
    if (response.status === 204) return null as T;
    const text = await response.text();
    // Create responses return no body, only the new resource's Location URL.
    const made = response.headers.get("location");
    if (response.ok && text === "") {
      if (!made) return null as T;
      const location = new URL(made, url);
      return { id: location.pathname.split("/").pop(), location: location.toString() } as T;
    }
    let body: any;
    try {
      body = JSON.parse(text);
    } catch (cause) {
      throw new ZanAuthError("http_error", `HTTP ${response.status} from ZanAuth without a JSON answer.`, {
        status: response.status,
        requestId,
        cause,
      });
    }
    if (!response.ok) {
      let message = String(body?.detail ?? body?.error_description ?? body?.title ?? `HTTP ${response.status} from ZanAuth.`);
      if (response.status === 422) message = withFields(message, body?.errors);
      throw new ZanAuthError("http_error", message, { status: response.status, requestId, problem: body });
    }
    return body as T;
  };
}

/** Creates a request function for account API calls under the hosted account URL using the app's account token. */
export function createAccountRequest(
  fetchImpl: typeof globalThis.fetch,
  accountUrl: () => Promise<string>,
  accountToken: string,
): Request {
  if (typeof accountToken !== "string" || accountToken === "") {
    throw new ZanAuthError("missing_credential", "An account call needs an account token.");
  }
  return async (method, path, options) => {
    const home = new URL(await accountUrl());
    const request = createRequest(fetchImpl, home.origin, async () => accountToken);
    return request(method, home.pathname.replace(/\/+$/, "") + path, options);
  };
}

/** A refused input's message goes on to name each field and say what is wrong with it, the first ten of them. */
function withFields(message: string, errors: any): string {
  const fields: string[] = [];
  const add = (name: string, messages: unknown) => {
    if (!Array.isArray(messages) || messages.length === 0) return;
    const text = messages.join(" ");
    fields.push(name ? `${name}: ${text}` : text);
  };
  const walk = (node: any, path: string) => {
    add(path, node?.messages);
    for (const [key, child] of Object.entries(node?.children ?? {})) walk(child, path ? `${path}.${key}` : key);
  };
  for (const [part, value] of Object.entries<any>(errors ?? {})) {
    if (part === "body") walk(value, "");
    else if (part === "parameters" && Array.isArray(value)) for (const one of value) add(String(one?.name ?? ""), one?.messages);
  }
  if (fields.length === 0) return message;
  const more = fields.length > 10 ? `; and ${fields.length - 10} more.` : "";
  return `${message} ${fields.slice(0, 10).join("; ")}${more}`;
}

/** Yields every row from a paginated search endpoint, fetching one page at a time. */
export async function* pages(
  request: Request,
  path: string,
  body: Body,
  options?: CallOptions,
): AsyncGenerator<any, void, undefined> {
  let page: unknown = body.page ?? 1;
  while (typeof page === "number") {
    const answer: any = await request("POST", path, { ...options, body: { ...body, page }, read: true });
    yield* answer.rows;
    const next: unknown = answer.pagination.next_page;
    page = typeof next === "number" && next > page ? next : null;
  }
}
