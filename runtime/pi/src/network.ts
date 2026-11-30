import { EventEmitter } from "node:events";
import { Client, EnvHttpProxyAgent, Pool, install, setGlobalDispatcher, type Dispatcher } from "undici";

// Model credentials may use arbitrary custom header names. Fetch's default
// redirect handling only protects selected standard headers, so the isolated
// worker follows redirects explicitly and only within the original origin.
const redirects = new Set([301, 302, 303, 307, 308]);
const PRE_TLS_RETRY_DELAYS_MS = [200, 600];
const AUTO_SELECT_FAMILY_TIMEOUT_MS = 2_000;

function blocked(message: string): Response {
  return new Response(JSON.stringify({ error: { type: "invalid_request_error", message: "Local model transport: " + message } }),
    { status: 400, headers: { "Content-Type": "application/json" } });
}

// Only retry errors that provably occurred before TLS handshake completion or
// TCP/CONNECT tunnel setup, where zero HTTP request bytes reached the origin.
export function isPreResponseConnectError(error: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (typeof current === "object" && current !== null && !seen.has(current)) {
    seen.add(current);
    const err = current as { message?: unknown; code?: unknown; name?: unknown; cause?: unknown };
    const message = typeof err.message === "string" ? err.message.toLowerCase() : "";
    const code = typeof err.code === "string" ? err.code.toLowerCase() : "";
    const name = typeof err.name === "string" ? err.name.toLowerCase() : "";
    if (/cert_|certificate|self[- ]signed|altname|untrusted/.test(message + " " + code)) {
      return false;
    }
    if (
      message.includes("before secure tls connection was established") ||
      message.includes("tls handshake") ||
      message.includes("reset before headers") ||
      message.includes("upstream connect") ||
      code === "und_err_connect_timeout" ||
      code === "econnrefused" ||
      code === "eai_again" ||
      name === "connecttimeouterror" ||
      name === "proxyconnectionerror" ||
      /\bconnect\s+(?:econnreset|econnaborted|econnrefused|etimedout)\b/.test(message)
    ) {
      return true;
    }
    current = err.cause;
  }
  return false;
}

function abortableDelay(ms: number, signal?: AbortSignal | null): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException("The operation was aborted.", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function fetchHop(
  upstreamFetch: typeof fetch,
  url: URL,
  method: string,
  headers: Headers,
  body: ArrayBuffer | undefined,
  signal: AbortSignal | undefined,
): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted?.();
    const request = new Request(url, {
      method,
      headers,
      body: method === "GET" || method === "HEAD" ? undefined : body,
      signal,
      redirect: "manual",
    });
    try {
      return await upstreamFetch(request);
    } catch (error) {
      if (signal?.aborted || attempt >= PRE_TLS_RETRY_DELAYS_MS.length || !isPreResponseConnectError(error)) {
        throw error;
      }
      await abortableDelay(PRE_TLS_RETRY_DELAYS_MS[attempt], signal);
    }
  }
}

async function modelFetch(upstreamFetch: typeof fetch, input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const initial = new Request(input, { ...init, redirect: "manual" });
  let currentUrl = new URL(initial.url);
  const origin = currentUrl.origin;
  let method = initial.method;
  let headers = new Headers(initial.headers);
  const signal = initial.signal;
  const body = initial.body ? await initial.clone().arrayBuffer() : undefined;
  for (let hop = 0; hop <= 10; hop++) {
    const response = await fetchHop(upstreamFetch, currentUrl, method, headers, body, signal);
    if (!redirects.has(response.status)) return response;
    const location = response.headers.get("location");
    if (!location) return response;
    const target = new URL(location, currentUrl);
    await response.body?.cancel();
    if (target.origin !== origin) return blocked("cross-origin redirect blocked; use the final trusted model endpoint");
    if (hop === 10) return blocked("redirect limit exceeded");
    const dropBody = response.status === 303 || ((response.status === 301 || response.status === 302) && method === "POST");
    method = dropBody && method !== "HEAD" ? "GET" : method;
    headers = new Headers(headers);
    if (dropBody) { headers.delete("content-type"); headers.delete("content-length"); }
    currentUrl = target;
  }
  return blocked("redirect limit exceeded");
}

const ignoreUndiciDispatcherError = () => {};

function withUndiciErrorListener<T extends Dispatcher>(dispatcher: T): T {
  if (dispatcher instanceof EventEmitter) {
    EventEmitter.prototype.on.call(dispatcher, "error", ignoreUndiciDispatcherError);
  }
  return dispatcher;
}

function createUndiciClient(origin: URL | string, options: Client.Options): Dispatcher {
  return withUndiciErrorListener(new Client(origin, options));
}

function createUndiciOriginDispatcher(origin: URL | string, options: Pool.Options): Dispatcher {
  if (options.connections === 1) {
    return createUndiciClient(origin, options);
  }
  return withUndiciErrorListener(new Pool(origin, {
    ...options,
    factory: createUndiciClient,
  }));
}

export function installModelFetchPolicy(): void {
  const tlsConnectOpts = { autoSelectFamilyAttemptTimeout: AUTO_SELECT_FAMILY_TIMEOUT_MS };
  const proxyConnectorOpts = tlsConnectOpts as unknown as EnvHttpProxyAgent.Options["proxyTls"];
  setGlobalDispatcher(withUndiciErrorListener(new EnvHttpProxyAgent({
    allowH2: false,
    proxyTunnel: true,
    headersTimeout: 300_000,
    bodyTimeout: 300_000,
    connect: tlsConnectOpts,
    proxyTls: proxyConnectorOpts,
    requestTls: proxyConnectorOpts,
    clientFactory: (origin, opts) => createUndiciOriginDispatcher(origin, opts as Pool.Options),
    factory: createUndiciOriginDispatcher,
  })));
  // The Pi SDK does not run its CLI dispatcher setup. Install npm Undici's
  // fetch and matching web types before wrapping fetch for the model SDKs.
  install();
  const upstreamFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => modelFetch(upstreamFetch, input, init);
}
