import assert from "node:assert/strict";
import { test } from "node:test";

import { proxyToBackend } from "./bffProxy.ts";
import type { ProxyConfig, ProxyRequest } from "./bffProxy.ts";

function baseConfig(overrides: Partial<ProxyConfig> = {}): ProxyConfig {
  return {
    backendUrl: "http://backend:8000",
    timeoutMs: 240_000,
    clientIpKeys: [],
    trustedHops: 0,
    ...overrides,
  };
}

function baseRequest(overrides: Partial<ProxyRequest> = {}): ProxyRequest {
  return {
    method: "GET",
    path: "/conversations",
    search: "",
    headers: new Headers(),
    body: null,
    ...overrides,
  };
}

test("a non-allow-listed path is a 404 before any fetch happens", async () => {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response("should never be reached");
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "GET", path: "/metrics" }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 404);
  assert.equal(called, false);
});

// --- L1 (security review 2026-12-22): decoded "..", "?", "#" inside a segment -------------
//
// `GET /api/conversations/%2e%2e` reaches this function with `req.path ===
// "/conversations/.."` (Next.js's own catch-all param decoding, done before bffProxy ever
// sees it) -- the allow-list's `[^/]+` pattern matches that segment just like a real id, and
// `fetch()`'s own WHATWG URL parsing would then normalise the upstream target to `GET /`
// unless this is rejected first.

async function assertRejectedBeforeFetch(path: string, method = "GET"): Promise<void> {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response("should never be reached");
  }) as typeof fetch;

  const response = await proxyToBackend(baseRequest({ method, path }), baseConfig({ fetchImpl }));
  assert.equal(response.status, 404, `expected ${method} ${path} to be rejected`);
  assert.equal(called, false, `expected ${method} ${path} to never reach fetch`);
}

test("a decoded '..' segment is rejected before any fetch happens (path traversal)", async () => {
  await assertRejectedBeforeFetch("/conversations/..");
  await assertRejectedBeforeFetch("/admin/switches/..", "DELETE");
});

test("a bare '.' segment is rejected", async () => {
  await assertRejectedBeforeFetch("/conversations/.");
});

test("an empty segment (double slash) is rejected", async () => {
  await assertRejectedBeforeFetch("/conversations//abc-123");
});

test("a decoded '?' or '#' inside a segment is rejected (would start a query/fragment upstream)", async () => {
  await assertRejectedBeforeFetch("/conversations/?");
  await assertRejectedBeforeFetch("/conversations/#");
  await assertRejectedBeforeFetch("/conversations/abc?evil=1");
  await assertRejectedBeforeFetch("/conversations/abc#evil");
});

test("a decoded backslash inside a segment is rejected", async () => {
  await assertRejectedBeforeFetch("/conversations/abc\\..\\admin");
});

test("a double-encoded '..' segment is rejected (Next's own decode left one layer behind)", async () => {
  // The client sent "%252e%252e"; Next.js decodes ONE layer, so this function receives the
  // literal text "%2e%2e" as the segment -- still not ".." yet, but one more decode away.
  await assertRejectedBeforeFetch("/conversations/%2e%2e");
});

test("a double-encoded '?' segment is rejected the same way", async () => {
  // The client sent "%253f"; Next.js decodes ONE layer ("%25" -> "%"), so this function
  // receives the literal text "%3f" as the segment -- still not "?" yet, but one decode away.
  await assertRejectedBeforeFetch("/conversations/%3f");
});

test("a lone UTF-16 surrogate in a segment is a 404, not a misleading 502 (DA-sec-bff-walker-3)", async () => {
  // `encodeURIComponent` throws URIError on it; before the fix that surfaced inside the fetch
  // `try` as 502 "upstream unreachable".
  await assertRejectedBeforeFetch("/conversations/abc\uD800");
});

test("a literal '%' segment is a 404 (documented limit, DA-sec-bff-walker-4)", async () => {
  await assertRejectedBeforeFetch("/conversations/50%");
});

test("an ordinary id-shaped segment (no '.', no '%') is never rejected by the safety check", async () => {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200 });
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "GET", path: "/conversations/abc-123" }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 200);
  assert.equal(called, true);
});

test("the upstream fetch URL re-encodes each segment (defense in depth)", async () => {
  let requestedUrl = "";
  const fetchImpl = (async (url: string) => {
    requestedUrl = url;
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200 });
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({ method: "GET", path: "/conversations/abc-123" }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(requestedUrl, "http://backend:8000/conversations/abc-123");
});

test("Set-Cookie passes through, the incoming Cookie header is forwarded upstream", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    const upstreamHeaders = new Headers();
    upstreamHeaders.append("set-cookie", "a=1; Path=/");
    upstreamHeaders.append("set-cookie", "b=2; Path=/");
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200, headers: upstreamHeaders });
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({
      method: "POST",
      path: "/auth/logout",
      headers: new Headers({ cookie: "__Host-secrag_session=raw" }),
    }),
    baseConfig({ fetchImpl }),
  );

  assert.equal(sentHeaders?.get("cookie"), "__Host-secrag_session=raw");
  const setCookies = response.headers.getSetCookie
    ? response.headers.getSetCookie()
    : [response.headers.get("set-cookie") ?? ""];
  assert.deepEqual(setCookies.sort(), ["a=1; Path=/", "b=2; Path=/"]);
});

test("Origin and X-CSRF-Token are forwarded to the upstream call", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200 });
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({
      method: "POST",
      path: "/auth/logout",
      headers: new Headers({
        origin: "http://localhost:3000",
        "x-csrf-token": "abc123",
      }),
    }),
    baseConfig({ fetchImpl }),
  );

  assert.equal(sentHeaders?.get("origin"), "http://localhost:3000");
  assert.equal(sentHeaders?.get("x-csrf-token"), "abc123");
});

test("access_token is stripped from the login response body (V15)", async () => {
  const fetchImpl = (async () =>
    new Response(JSON.stringify({ access_token: "jwt-secret", other: "kept" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "POST", path: "/auth/login" }),
    baseConfig({ fetchImpl }),
  );
  const body = (await response.json()) as Record<string, unknown>;
  assert.equal("access_token" in body, false);
  assert.equal(body.other, "kept");
});

test("access_token is stripped from the register response body too", async () => {
  const fetchImpl = (async () =>
    new Response(JSON.stringify({ access_token: "jwt-secret" }), { status: 201 })) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "POST", path: "/auth/register" }),
    baseConfig({ fetchImpl }),
  );
  const body = (await response.json()) as Record<string, unknown>;
  assert.equal("access_token" in body, false);
});

test("a non-auth response body is passed through byte-for-byte, untouched", async () => {
  const fetchImpl = (async () =>
    new Response(JSON.stringify({ access_token: "not-really-login-related" }), {
      status: 200,
    })) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "GET", path: "/conversations" }),
    baseConfig({ fetchImpl }),
  );
  const body = (await response.json()) as Record<string, unknown>;
  // /conversations is not a stripping path: an access_token-shaped field (unlikely in
  // practice, but this proves the allow-list -- not a generic key name -- decides stripping.
  assert.equal(body.access_token, "not-really-login-related");
});

test("SSE chunks pass through progressively, unbuffered, in order", async () => {
  const encoder = new TextEncoder();
  const chunks = ['data: {"type":"conversation"}\n\n', 'data: {"type":"token"}\n\n', "data: {\"type\":\"done\"}\n\n"];
  const fetchImpl = (async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
        controller.close();
      },
    });
    return new Response(body, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "POST", path: "/chat/stream" }),
    baseConfig({ fetchImpl }),
  );
  assert.ok(response.body);
  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  const received: string[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    received.push(decoder.decode(value));
  }
  assert.deepEqual(received, chunks);
});

test("a signed X-SecRAG-Client-IP is attached once CLIENT_IP_HMAC_KEYS is configured", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    return new Response(JSON.stringify({ detail: "ok" }));
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({
      method: "GET",
      path: "/conversations",
      headers: new Headers({ "x-forwarded-for": "203.0.113.5" }),
    }),
    baseConfig({ fetchImpl, clientIpKeys: ["a-shared-secret-key"], now: () => 1_700_000_000 }),
  );
  const header = sentHeaders?.get("x-secrag-client-ip");
  assert.ok(header?.startsWith("203.0.113.5|1700000000|"));
});

test("T15.8.2: two simulated clients behind the BFF get two DIFFERENT signed client IPs (BFF-level proof that per-client rate-limit buckets on the backend are even possible)", async () => {
  const sentHeadersByClient: Record<string, Headers> = {};
  const fetchImpl = (async (_url, init) => {
    const headers = new Headers(init?.headers as HeadersInit);
    // Tag which simulated client this upstream call came from via its own XFF-derived IP,
    // recovered from the signed header itself (the proxy never leaks XFF upstream directly).
    const signed = headers.get("x-secrag-client-ip") ?? "";
    sentHeadersByClient[signed.split("|")[0]] = headers;
    return new Response(JSON.stringify({ detail: "ok" }));
  }) as typeof fetch;

  const config = baseConfig({ fetchImpl, clientIpKeys: ["a-shared-secret-key"], now: () => 1_700_000_000 });

  await proxyToBackend(
    baseRequest({ path: "/conversations", headers: new Headers({ "x-forwarded-for": "203.0.113.5" }) }),
    config,
  );
  await proxyToBackend(
    baseRequest({ path: "/conversations", headers: new Headers({ "x-forwarded-for": "198.51.100.9" }) }),
    config,
  );

  const headerA = sentHeadersByClient["203.0.113.5"]?.get("x-secrag-client-ip");
  const headerB = sentHeadersByClient["198.51.100.9"]?.get("x-secrag-client-ip");
  assert.ok(headerA, "client A's signed header was sent upstream");
  assert.ok(headerB, "client B's signed header was sent upstream");
  assert.notEqual(headerA, headerB);
  // The backend keys its rate limiter on exactly this resolved IP
  // (rag_app.api.deps._client_ip -> rate_limit_chat/rate_limit_account/etc.), proven
  // separately at the backend level by
  // backend/tests/security/test_client_ip.py::test_rate_limit_chat_buckets_two_signed_clients_separately
  // and backend/tests/security/test_register_client_ip.py::test_two_signed_client_ips_get_separate_signup_buckets
  // -- together these two levels prove the full BFF-signs / backend-verifies chain end to end.
});

test("no X-SecRAG-Client-IP is sent when signing is disabled (no keys configured)", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    return new Response(JSON.stringify({ detail: "ok" }));
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({
      method: "GET",
      path: "/conversations",
      headers: new Headers({ "x-forwarded-for": "203.0.113.5" }),
    }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(sentHeaders?.has("x-secrag-client-ip"), false);
});

test("User-Agent is forwarded upstream (15-B-fix4: device_hint_from_user_agent needs it)", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200 });
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({
      method: "POST",
      path: "/auth/login",
      headers: new Headers({ "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0" }),
    }),
    baseConfig({ fetchImpl }),
  );

  assert.equal(sentHeaders?.get("user-agent"), "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0");
});

test("Last-Event-ID is forwarded upstream (T15.13.2: streaming v2's reconnect replays by seq)", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200 });
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({
      method: "GET",
      path: "/conversations", // any allow-listed path: this proves generic header passthrough
      headers: new Headers({ "last-event-id": "42" }),
    }),
    baseConfig({ fetchImpl }),
  );

  assert.equal(sentHeaders?.get("last-event-id"), "42");
});

test("a client-supplied X-SecRAG-Client-IP is never forwarded (negative control: only the allow-listed headers above, plus the BFF's own signed value, ever reach the upstream call)", async () => {
  let sentHeaders: Headers | undefined;
  const fetchImpl = (async (_url, init) => {
    sentHeaders = new Headers(init?.headers as HeadersInit);
    return new Response(JSON.stringify({ detail: "ok" }), { status: 200 });
  }) as typeof fetch;

  await proxyToBackend(
    baseRequest({
      method: "GET",
      path: "/conversations",
      headers: new Headers({
        "user-agent": "Mozilla/5.0",
        "x-secrag-client-ip": "9.9.9.9|0|forged-by-the-client",
      }),
    }),
    // No clientIpKeys configured, same as production's default-off path -- proves the BFF
    // never simply passes a client-supplied value through under its own name.
    baseConfig({ fetchImpl }),
  );

  assert.equal(sentHeaders?.has("x-secrag-client-ip"), false);
});

test("FE-M1: a declared oversized Content-Length is rejected before fetch runs", async () => {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response("should never be reached");
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({
      method: "POST",
      path: "/auth/login",
      headers: new Headers({ "content-length": String(64 * 1024 + 1) }),
    }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 413);
  assert.equal(called, false);
});

test("FE-M1: /csp-report has a tighter declared-length cap than the default route, rejected as a silent 204", async () => {
  // rag_app.csp_report's own contract: a bad/oversized report is ALWAYS a silent 204, never
  // a distinguishable error -- the BFF-level cap must not change that for a caller that
  // skips the BFF/backend split (e.g. a probe hitting the BFF route directly).
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response("should never be reached");
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({
      method: "POST",
      path: "/csp-report",
      headers: new Headers({ "content-length": String(8 * 1024 + 1) }),
    }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 204);
  assert.equal(called, false);
});

test("FE-M1: a chunked body (no Content-Length) over the cap is rejected without draining the whole stream", async () => {
  let called = false;
  let pulled = 0;
  // Far more chunks than needed to pass the 8 KiB /csp-report cap (6000 * 20 = 120000
  // bytes): a ReadableStream may read one chunk ahead of what the consumer asked for
  // (its own internal queueing strategy), so this only asserts the stream is NOT drained
  // to the end -- the bounded-memory property the fix is actually for -- rather than
  // pinning an exact, implementation-specific prefetch depth.
  const totalChunks = 20;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulled >= totalChunks) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(6000));
      pulled += 1;
    },
  });
  const fetchImpl = (async () => {
    called = true;
    return new Response("should never be reached");
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "POST", path: "/csp-report", body }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 204); // silent, like every other over-cap csp-report report
  assert.equal(called, false);
  assert.ok(pulled < totalChunks, `expected a bounded read, got all ${pulled} chunks`);
});

test("FE-M1: an over-cap chunked body is cancelled, not left half-read, once the cap is passed", async () => {
  let cancelled = false;
  let pulled = 0;
  const totalChunks = 20; // far more than needed to pass the 8 KiB /csp-report cap
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulled >= totalChunks) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(6000));
      pulled += 1;
    },
    cancel() {
      // Only invoked if the BFF calls reader.cancel() on its reader -- without that call,
      // the rest of this body stays unread on the underlying connection.
      cancelled = true;
    },
  });
  const fetchImpl = (async () => {
    throw new Error("must never be called");
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "POST", path: "/csp-report", body }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 204);
  assert.equal(cancelled, true);
});

test("FE-M1: a chunked body within the cap still reaches the upstream fetch unchanged", async () => {
  const encoder = new TextEncoder();
  const payload = encoder.encode('{"csp-report":{"violated-directive":"img-src"}}');
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(payload);
      controller.close();
    },
  });
  let sentBody: Uint8Array | null = null;
  const fetchImpl = (async (_url, init) => {
    const reader = (init?.body as ReadableStream<Uint8Array>).getReader();
    const parts: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
    }
    sentBody = parts[0] ?? new Uint8Array();
    return new Response(null, { status: 204 });
  }) as typeof fetch;

  const response = await proxyToBackend(
    baseRequest({ method: "POST", path: "/csp-report", body }),
    baseConfig({ fetchImpl }),
  );
  assert.equal(response.status, 204);
  assert.deepEqual(sentBody, payload);
});

test("DEC-006: the BFF's own timeout never fires before the configured duration", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });

  let capturedSignal: AbortSignal | undefined;
  let resolveFetch: (value: Response) => void = () => {};
  const fetchImpl = ((_url: string, init?: RequestInit) => {
    capturedSignal = init?.signal ?? undefined;
    return new Promise<Response>((resolve) => {
      resolveFetch = resolve;
    });
  }) as typeof fetch;

  const resultPromise = proxyToBackend(
    baseRequest({ method: "POST", path: "/chat/stream" }),
    baseConfig({ fetchImpl, timeoutMs: 240_000 }),
  );

  t.mock.timers.tick(239_999);
  assert.equal(capturedSignal?.aborted, false);
  t.mock.timers.tick(1); // now exactly at the configured timeout
  assert.equal(capturedSignal?.aborted, true);

  resolveFetch(new Response("late but still here", { status: 200 }));
  return resultPromise.then((response) => {
    assert.equal(response.status, 200);
  });
});
