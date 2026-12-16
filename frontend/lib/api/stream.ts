// Streaming v2 API client (T15.13.2, block 15-stream-fe): the three dormant `/stream/v2/*`
// routes (`backend/src/rag_app/api/features/stream_v2.py`, 15-stream-be). Built on `api.ts`'s
// own exported `request()` helper for the two JSON calls (start/stop) -- same CSRF/same-
// origin-cookie machinery as every other call in this codebase, the same "a future feature's
// own API-client file" pattern `lib/api/dataExport.ts`'s header comment names explicitly.
// The SSE GET uses a raw `fetch` instead (a streaming body, not JSON) -- the same reason
// `api.ts`'s own `streamChat` does not go through `request()` either.
//
// DEC-125 (2026-12-13): dormant until stream-v2 launches -- `bffRoutesFeatures.ts` only
// forwards these paths in the `previewAll` shape, never in a real deployment, so none of the
// calls below ever reach the backend today. Not unit-tested here (same as `api.ts`'s own
// `streamChat`): the pure, testable logic lives in `lib/chatStream.ts` (`consumeStreamV2`
// etc, exercised by `node --test`); this file is network-only wiring, verified via the e2e
// spec (`frontend/e2e/stream-v2.spec.ts`, network-mocked -- the real route does not exist to
// call, by design) and manual review.

import { request } from "../api.ts";
import { consumeStreamV2, type StreamV2Handlers } from "../chatStream.ts";

export interface StartStreamChatBody {
  question: string;
  conversation_id?: string;
  version?: string;
}

export interface StartStreamChatResponse {
  task_id: string;
  conversation_id: string;
}

export function startStreamChat(body: StartStreamChatBody): Promise<StartStreamChatResponse> {
  return request("/stream/v2/chat", { method: "POST", body: JSON.stringify(body) });
}

export function stopStreamTask(taskId: string): Promise<{ task_id: string; detail: string }> {
  return request(`/stream/v2/${taskId}/stop`, { method: "POST" });
}

/** Opens the SSE GET with `Last-Event-ID` set to `sinceSeq` -- not JSON, so this bypasses
 * `request()` and talks to the BFF directly (same-origin, cookie-based auth, no CSRF needed
 * for a GET). Returns the raw `Response`; the caller (`runStreamV2` below) checks `.ok`/
 * `.body` itself, same shape `api.ts`'s own `streamChat` already uses for its POST. Exported
 * (not just used internally) so the DEBT-073-style BFF-allow-list guard in `bffRoutes.test.ts`
 * can capture its real (method, path) the same way it does for every other route-calling
 * export, rather than only exercising it indirectly through `runStreamV2`'s reconnect loop. */
export function openStreamEvents(taskId: string, sinceSeq: number): Promise<Response> {
  return fetch(`/api/stream/v2/${taskId}`, {
    method: "GET",
    credentials: "same-origin",
    headers: { "Last-Event-ID": String(sinceSeq) },
  });
}

export interface RunStreamV2Handlers extends StreamV2Handlers {
  /** Called once per reconnect attempt (never on the very first connection) -- lets the UI
   * show a distinct "reconnecting" state for a genuinely dropped SSE connection. */
  onReconnecting?: () => void;
}

export interface RunStreamV2Options {
  maxAttempts?: number;
  sleep?: (ms: number) => Promise<void>;
}

// A dropped connection is retried with a short, bounded backoff -- never an unbounded
// reconnect loop (the same "bounded wait, never unbounded" discipline the backend's own
// `MAX_FOLLOW_SECONDS` uses for the follow-polling side of the same route).
const RECONNECT_BACKOFF_MS = [250, 500, 1000, 2000];

/** Runs one streaming v2 task end to end: opens the SSE GET, consumes it, and -- if the
 * connection drops before a terminal event -- reconnects with `Last-Event-ID` set to the
 * last `seq` actually dispatched (idempotent by construction: `consumeStreamV2` drops any
 * replayed event up to and including that `seq`). Gives up only after `maxAttempts` total
 * connection attempts, reporting `onError` exactly once. */
export async function runStreamV2(
  taskId: string,
  handlers: RunStreamV2Handlers,
  options: RunStreamV2Options = {},
): Promise<void> {
  const maxAttempts = options.maxAttempts ?? RECONNECT_BACKOFF_MS.length + 1;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  let lastSeq = 0;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    let response: Response | null = null;
    try {
      response = await openStreamEvents(taskId, lastSeq);
    } catch {
      response = null;
    }
    if (response && response.ok && response.body) {
      const result = await consumeStreamV2(response.body, handlers, lastSeq);
      lastSeq = result.lastSeq;
      if (result.finished) return;
    }
    if (attempt === maxAttempts - 1) {
      handlers.onError?.("stream_unreachable");
      return;
    }
    // Reported BEFORE the backoff wait (not at the top of the next loop iteration): the UI
    // should show "reconnecting" for the whole gap between the dropped connection and the
    // next attempt actually being sent, not just the instant it fires.
    handlers.onReconnecting?.();
    await sleep(RECONNECT_BACKOFF_MS[Math.min(attempt, RECONNECT_BACKOFF_MS.length - 1)]);
  }
}
