// The BFF's core proxy logic (P12-D1, T12.1.5): an explicit allow-list (bffRoutes.ts),
// cookie forwarding both ways, unbuffered SSE, a timeout well above Azure's ~240s ingress
// cutoff (DEC-006), an access_token stripped from login/register bodies as defense in depth
// (V15 -- the backend itself stopped returning one at all in T12.5.3, which also removed
// the Bearer path entirely; this stays a no-op safety net against a future regression), and
// a signed client IP header (T5/V7, T12.1.6).
//
// Kept as a plain, testable module (C5): the actual Next.js route handlers
// (app/api/[...path]/route.ts, app/api/health/route.ts) are thin wrappers around this file
// and bffConfig.ts, so `node --test` can exercise the real logic against a fake upstream
// without the Next.js runtime.

import { isAllowedUpstreamPath } from "./bffRoutes.ts";
import { extractClientIp, signClientIp } from "./clientIp.ts";

// T15.11.3 (15-H-containers): server-only guard -- see bffConfig.ts's own comment for the
// full reasoning (this module forwards cookies/signs the client IP; it must never run in a
// browser).
if (typeof window !== "undefined") {
  throw new Error("bffProxy.ts is server-only and must never run in the browser");
}

export interface ProxyRequest {
  method: string;
  path: string; // upstream path, e.g. "/auth/login" -- no "/api" prefix
  search: string; // "" or "?a=b"
  headers: Headers;
  body: ReadableStream<Uint8Array> | null;
}

export interface ProxyConfig {
  backendUrl: string;
  timeoutMs: number;
  // Current key first; previous key(s) kept verifiable during a rotation. Empty = signing
  // disabled (today's normal path until the feature is adopted, matching the backend).
  clientIpKeys: readonly string[];
  trustedHops: number;
  fetchImpl?: typeof fetch;
  now?: () => number; // seconds; overridable for deterministic tests
}

// L1 (security review 2026-12-22): `req.path` is built by the caller from Next.js's
// already-decoded catch-all segments (app/api/[...path]/route.ts's own `path.join("/")`) --
// `GET /api/conversations/%2e%2e` arrives here as the literal segment "..", which the
// allow-list's `[^/]+` pattern happily matches, and `fetch()`'s own WHATWG URL parsing then
// normalises `${backendUrl}${req.path}` to `GET /` upstream (same for a decoded "?"/"#",
// which would start a query string/fragment instead of staying part of the path). Checked
// BEFORE the allow-list below, on every method, so a future backend route that happens to
// match the normalised target can never become reachable this way.
const UNSAFE_SEGMENT_CHARS = /[?#\\]/;

function isUnsafeSegment(segment: string): boolean {
  if (segment === "" || segment === "." || segment === "..") return true;
  if (UNSAFE_SEGMENT_CHARS.test(segment)) return true;
  // One extra decode pass on top of Next's own: catches a double-encoded traversal
  // ("%252e%252e" arrives here as the literal "%2e%2e", not yet "..") as well as a
  // double-encoded "?"/"#"/"\"/"/" -- a malformed percent sequence fails closed (rejected).
  // Known limit (DA-sec-bff-walker-4): a LITERAL "%" left after Next's decode (client sent
  // "%25", e.g. "50%") is a malformed sequence here, so it is a 404 too. Fine while every
  // path param is a UUID or slug-like id; a future free-text path param must not rely on
  // carrying "%" in the path (send it in the body/query instead).
  // DA-sec-bff-walker-3: `encodeURIComponent` (used by `safeEncodedPath` below) throws on a
  // lone UTF-16 surrogate -- reject it here as a 404 rather than let the later fetch `try`
  // turn it into a misleading 502 "upstream unreachable".
  let decodedAgain: string;
  try {
    encodeURIComponent(segment);
    decodedAgain = decodeURIComponent(segment);
  } catch {
    return true;
  }
  if (decodedAgain === segment) return false;
  return (
    decodedAgain === "" ||
    decodedAgain === "." ||
    decodedAgain === ".." ||
    decodedAgain.includes("/") ||
    UNSAFE_SEGMENT_CHARS.test(decodedAgain)
  );
}

/** `path` always starts with "/" (see `ProxyRequest`'s own doc) -- the leading empty
 * element from that slash is dropped before checking each real segment. */
function pathSegments(path: string): string[] {
  return path.split("/").slice(1);
}

function hasUnsafeSegment(path: string): boolean {
  return pathSegments(path).some(isUnsafeSegment);
}

/** Rebuilds the upstream path from its own validated segments, each through
 * `encodeURIComponent` -- defense in depth so a residual special character can never be
 * reinterpreted structurally by `fetch()`'s own URL parsing, even if a future change to the
 * check above missed it. */
function safeEncodedPath(path: string): string {
  return "/" + pathSegments(path).map(encodeURIComponent).join("/");
}

const STRIP_ACCESS_TOKEN_PATHS = new Set(["/auth/register", "/auth/login"]);
// Only these are ever forwarded upstream -- never a client-supplied Host/Connection/etc.
// `user-agent` (15-B-fix4, DA-15-B-verify-1) feeds `device_hint_from_user_agent`
// (rag_app.sessions), which only ever derives a short, fixed-vocabulary label
// ("<Browser> on <OS>" / "Unknown device") -- it never stores or echoes the raw header, so
// no extra length cap is added here: a pathologically long User-Agent costs one bounded
// regex scan server-side and is discarded, never persisted or logged verbatim.
const FORWARDED_REQUEST_HEADERS = [
  "cookie",
  "x-csrf-token",
  "origin",
  "content-type",
  "accept",
  "user-agent",
  // T15.13.2 (block 15-stream-fe): streaming v2's reconnect (`GET /stream/v2/{task_id}`)
  // sends this to replay events by `seq` -- without it every reconnect would silently
  // restart from the beginning (`Last-Event-ID` absent -> `since_seq=0` server-side).
  "last-event-id",
];
const CLIENT_IP_HEADER = "x-secrag-client-ip";

// FE-M1 (bugs-now, 2026-12-23): neither this file nor the backend capped a request body
// before T15-era review -- an anonymous, CSRF-exempt POST (`/csp-report`) with no declared
// `Content-Length` could stream an unbounded chunked body all the way to the backend, which
// buffered the whole thing in memory before its own size check ran. These caps are enforced
// here too (not only on the backend) so an oversized body never even reaches the upstream
// `fetch` call. Matches `backend/src/rag_app/api/body_limit.py`'s caps; kept as separate
// constants on purpose (a Python module and a TypeScript one cannot share a literal).
const CSP_REPORT_BODY_LIMIT = 8 * 1024;
const DEFAULT_BODY_LIMIT = 64 * 1024;
const BODY_LIMIT_OVERRIDES: Record<string, number> = { "/csp-report": CSP_REPORT_BODY_LIMIT };
// rag_app.csp_report's own contract: a bad/oversized report is ALWAYS a silent 204, never a
// distinguishable error -- matches `backend/src/rag_app/api/body_limit.py`'s
// `SILENT_REJECT_PATHS`. Every other route gets a plain 413.
const SILENT_REJECT_PATHS = new Set<string>(["/csp-report"]);

function bodyLimitFor(path: string): number {
  return BODY_LIMIT_OVERRIDES[path] ?? DEFAULT_BODY_LIMIT;
}

function bodyTooLargeResponse(path: string): Response {
  if (SILENT_REJECT_PATHS.has(path)) return new Response(null, { status: 204 });
  return jsonResponse(413, "request body too large");
}

/** Reads `stream` ahead of time, up to `limit + 1` bytes: `null` once the running total
 * passes `limit` (the caller never forwards it anywhere), otherwise a fresh stream replaying
 * the exact bytes read -- the only way to know a stream with no declared length stays within
 * the cap is to read it, and reading stops the moment the cap is exceeded, so memory use is
 * always bounded by `limit`, never by whatever the client chooses to send. */
async function readWithinLimit(
  stream: ReadableStream<Uint8Array>,
  limit: number,
): Promise<ReadableStream<Uint8Array> | null> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      // Without this, the rest of an oversized body is left unread on the underlying
      // connection -- cancel() tells the source there is nothing more to send.
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
}

function jsonResponse(status: number, detail: string): Response {
  return new Response(JSON.stringify({ detail }), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function buildUpstreamHeaders(req: ProxyRequest, config: ProxyConfig): Headers {
  // A fresh Headers object with only the names in FORWARDED_REQUEST_HEADERS copied over:
  // an incoming X-SecRAG-Client-IP (or anything else) from the client is never forwarded --
  // the ONLY way this header reaches the backend is the signing block below, by the BFF
  // itself, from X-Forwarded-For.
  const headers = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = req.headers.get(name);
    if (value) headers.set(name, value);
  }
  const currentKey = config.clientIpKeys.find((key) => key);
  if (currentKey) {
    const ip = extractClientIp(req.headers.get("x-forwarded-for"), config.trustedHops);
    if (ip) {
      const now = config.now ? config.now() : undefined;
      headers.set(CLIENT_IP_HEADER, signClientIp(currentKey, ip, req.method, req.path, now));
    }
  }
  return headers;
}

function getSetCookies(headers: Headers): string[] {
  const withGetSetCookie = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof withGetSetCookie.getSetCookie === "function") return withGetSetCookie.getSetCookie();
  const single = headers.get("set-cookie");
  return single ? [single] : [];
}

function forwardResponseHeaders(upstream: Response): Headers {
  const out = new Headers();
  upstream.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === "set-cookie" || lower === "content-length") return;
    out.set(key, value);
  });
  for (const cookie of getSetCookies(upstream.headers)) out.append("set-cookie", cookie);
  return out;
}

async function stripAccessToken(upstream: Response, headers: Headers): Promise<Response> {
  const text = await upstream.text();
  let body = text;
  try {
    const data = JSON.parse(text) as Record<string, unknown>;
    if (data && typeof data === "object" && "access_token" in data) {
      delete data.access_token;
      body = JSON.stringify(data);
    }
  } catch {
    // not JSON: forward unchanged
  }
  return new Response(body, { status: upstream.status, headers });
}

/** Proxy one request to the backend, or 404 when its (method, path) is not allow-listed. */
export async function proxyToBackend(req: ProxyRequest, config: ProxyConfig): Promise<Response> {
  if (hasUnsafeSegment(req.path) || !isAllowedUpstreamPath(req.method, req.path)) {
    return jsonResponse(404, "not found");
  }

  const limit = bodyLimitFor(req.path);
  const declaredLength = req.headers.get("content-length");
  let body = req.body;
  if (declaredLength !== null) {
    const declared = Number(declaredLength);
    if (!Number.isFinite(declared) || declared > limit) {
      return bodyTooLargeResponse(req.path);
    }
  } else if (body) {
    const capped = await readWithinLimit(body, limit);
    if (capped === null) return bodyTooLargeResponse(req.path);
    body = capped;
  }

  const fetchImpl = config.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);
  let upstream: Response;
  try {
    upstream = await fetchImpl(`${config.backendUrl}${safeEncodedPath(req.path)}${req.search}`, {
      method: req.method,
      headers: buildUpstreamHeaders(req, config),
      body,
      // Node's fetch (undici) requires `duplex` to send a streamed request body.
      duplex: body ? "half" : undefined,
      signal: controller.signal,
    } as RequestInit & { duplex?: "half" });
  } catch (err) {
    clearTimeout(timer);
    const aborted = err instanceof Error && err.name === "AbortError";
    return jsonResponse(502, aborted ? "upstream timed out" : "upstream unreachable");
  }
  // The timeout only guards "the upstream never even answered" (DEC-006): once headers
  // arrive, the BFF must pass the (possibly slow, token-by-token) body through unbuffered
  // with no further cutoff of its own -- the Azure ingress stays the only limit.
  clearTimeout(timer);

  const headers = forwardResponseHeaders(upstream);
  if (STRIP_ACCESS_TOKEN_PATHS.has(req.path)) return stripAccessToken(upstream, headers);
  return new Response(upstream.body, { status: upstream.status, headers });
}
