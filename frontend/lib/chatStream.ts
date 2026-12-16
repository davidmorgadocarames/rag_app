// Server-Sent Events consumer for POST /chat/stream (T11.2.16).
//
// Contract: the first event is {"type":"conversation","conversation_id":...}; then stage /
// token events; the stream ends with exactly one "done" or "error" event, both carrying the
// conversation id. This consumer guarantees the UI one terminal callback in every case:
// a stream that ends (or breaks) without "done"/"error" is reported as an error, so the UI
// never hangs on a stage. Comment frames (": keep-alive", sent while a stage takes long)
// carry no data line and are ignored.
//
// Plain TypeScript with no imports, so `node --test` can run it with type stripping.

export interface StreamEvent {
  type: string;
  [key: string]: unknown;
}

export interface StreamHandlers {
  onConversation?: (id: string) => void;
  onStage?: (stage: string) => void;
  // T13.12.5 (DEBT-062): a real sub-step boundary WITHIN the current stage (today
  // retrieving/embed_query, the dominant cold-start cost, plus T14.4.1's four plan-panel
  // steps). Additive to the SSE contract -- an older client (or this one, before 13-J3b)
  // simply never wires `onStep` and ignores the frame entirely (see `dispatch` below: an
  // unrecognised `type` does nothing). `detail` (T14.4.1, block 14-D2): an optional
  // human-readable string for the chat UI's visible-plan panel -- `undefined` for the
  // pre-existing embed_query start/end pair (the server sends JSON `null`, normalised to
  // `undefined` here so callers can use a simple `??` default).
  onStep?: (stage: string, step: string, phase: "start" | "end", detail?: string) => void;
  onToken?: (text: string) => void;
  onDone?: (event: StreamEvent) => void;
  onError?: (detail: string, conversationId: string | null) => void;
}

export const STREAM_INTERRUPTED =
  "The connection to the server was interrupted before the answer finished. Please try again.";

export const CONVERSATION_GONE =
  "This conversation no longer exists (it was deleted). " +
  "Your next message starts a new conversation.";

export const CONVERSATION_UNREADABLE =
  "This conversation cannot be decrypted right now, so it cannot be shown or continued. " +
  "Start a new chat, or delete it from the list.";

// The global daily answer cap (R6-1): the server sends this code, with its own message, when
// the day's answers are used up; no answer was generated. The fallback keeps the bubble clear.
export const DAILY_CAP_CODE = "daily_cap_reached";
export const DAILY_CAP_REACHED =
  "SecRAG has reached its daily answer limit (a cost guard for this public demo). " +
  "Please come back after midnight UTC.";

/** The message an `error` event shows: the server's detail, else one for its code. */
export function errorDetail(event: StreamEvent): string {
  if (typeof event.detail === "string" && event.detail) return event.detail;
  if (event.code === DAILY_CAP_CODE) return DAILY_CAP_REACHED;
  return "Something went wrong.";
}

/**
 * A /chat/stream request refused before any streaming (DA-G2-7): the message to show and the
 * conversation the NEXT message should continue. A 404 means the conversation is gone
 * (deleted elsewhere): the id is dropped, so the next message starts a new conversation
 * instead of failing with 404 again. Any other failure keeps the id.
 */
export function refusedStream(
  status: number,
  detail: string,
  conversationId: string | null,
): { detail: string; conversationId: string | null; dropConversation: boolean } {
  if (status === 404) {
    return { detail: CONVERSATION_GONE, conversationId: null, dropConversation: true };
  }
  return { detail, conversationId, dropConversation: false };
}

/**
 * Loading a conversation failed (DA-G2-7): 409 = its data cannot be decrypted (a clear
 * message instead of a blank view); 404 = it is gone. `clear` = leave that conversation (the
 * thread is emptied, so nothing is sent into it).
 */
export function conversationLoadError(
  status: number | undefined,
  detail: string,
): { message: string; clear: boolean } {
  if (status === 409) return { message: CONVERSATION_UNREADABLE, clear: true };
  if (status === 404) return { message: CONVERSATION_GONE, clear: true };
  return { message: detail, clear: false };
}

/** Split complete SSE frames off the buffer; returns [events, rest of the buffer]. */
export function parseFrames(buffer: string): [StreamEvent[], string] {
  const events: StreamEvent[] = [];
  let rest = buffer;
  let sep: number;
  while ((sep = rest.indexOf("\n\n")) >= 0) {
    const frame = rest.slice(0, sep);
    rest = rest.slice(sep + 2);
    const line = frame.split("\n").find((l) => l.startsWith("data:"));
    if (!line) continue;
    try {
      const event = JSON.parse(line.slice(5).trim()) as StreamEvent;
      if (event && typeof event.type === "string") events.push(event);
    } catch {
      // a malformed frame is skipped; the missing terminal event is reported at the end
    }
  }
  return [events, rest];
}

/** Read the SSE body to the end, dispatching events; always ends in onDone or onError. */
export async function consumeChatStream(
  body: ReadableStream<Uint8Array>,
  handlers: StreamHandlers,
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let conversationId: string | null = null;
  let finished = false;

  const dispatch = (event: StreamEvent) => {
    const id = typeof event.conversation_id === "string" ? event.conversation_id : null;
    if (id && id !== conversationId) {
      conversationId = id;
      handlers.onConversation?.(id);
    }
    if (event.type === "stage") handlers.onStage?.(String(event.stage));
    else if (event.type === "step") {
      const phase = event.phase === "end" ? "end" : "start";
      const detail = typeof event.detail === "string" ? event.detail : undefined;
      handlers.onStep?.(String(event.stage), String(event.step), phase, detail);
    } else if (event.type === "token") handlers.onToken?.(String(event.text));
    else if (event.type === "done") {
      finished = true;
      handlers.onDone?.(event);
    } else if (event.type === "error") {
      finished = true;
      handlers.onError?.(errorDetail(event), conversationId);
    }
  };

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const [events, rest] = parseFrames(buffer);
      buffer = rest;
      for (const event of events) {
        if (!finished) dispatch(event);
      }
    }
    const [events] = parseFrames(buffer + decoder.decode() + "\n\n");
    for (const event of events) {
      if (!finished) dispatch(event);
    }
  } catch {
    // network error mid-stream: reported below
  }
  if (!finished) handlers.onError?.(STREAM_INTERRUPTED, conversationId);
}

// --- Streaming v2 (T15.13.2, block 15-stream-fe) -------------------------------------------
//
// Consumer for the dormant `/stream/v2/*` routes (`backend/src/rag_app/api/features/
// stream_v2.py`, 15-stream-be). Different framing from v1 above: each SSE frame carries
// `id:` (the event's `seq`, a plain integer, echoed back as the `Last-Event-ID` request
// header on reconnect -- see `lib/api/stream.ts`'s `runStreamV2`) and `event:` (the type) as
// their OWN lines, with `data:` holding only the event's payload (no `type` key inside it,
// unlike v1's single combined JSON line). DEC-125 (2026-12-13): this stays dormant -- not
// wired into `app/chat/page.tsx`'s real send flow, and refused at the BFF
// (`bffRoutesFeatures.ts`) outside the `previewAll` shape -- until stream-v2 launches, when it
// REPLACES the v1 consumer above entirely (`/chat/stream` retired then, per that decision).
//
// Plain TypeScript, no imports, so `node --test` can run it directly (same discipline as v1).

export interface StreamV2Event {
  seq: number;
  type: string;
  data: Record<string, unknown>;
}

export interface StreamV2Done {
  answer: string;
  abstained: boolean;
  grounded: boolean;
  ttft_ms: number | null;
  // Not yet on `next` (lands with blk/abstain-contract) -- read if present, never required: a
  // server that does not send it simply leaves this `undefined`.
  abstention_reason?: string;
}

export interface StreamV2Handlers {
  onStage?: (stage: string) => void;
  onStep?: (stage: string, step: string, phase: "start" | "end", detail?: string) => void;
  onToken?: (text: string) => void;
  onDone?: (data: StreamV2Done) => void;
  onStopped?: (text: string) => void;
  onError?: (code: string) => void;
}

// Matches `rag_app.streaming.runner.STOPPED_TEXT` exactly (T15.13.1's own done-when: "Stop
// freezes text" -- the client never invents its own wording for this state).
export const STOPPED_BY_USER = "stopped by user";

/** Split complete v2 SSE frames (`id:`/`event:`/`data:` lines) off the buffer; returns
 * [events, rest of the buffer]. A frame missing `id:` or `event:` (a keep-alive comment, or
 * one this client does not understand) is skipped -- same forward-compat discipline as v1's
 * `parseFrames`. */
export function parseV2Frames(buffer: string): [StreamV2Event[], string] {
  const events: StreamV2Event[] = [];
  let rest = buffer;
  let sep: number;
  while ((sep = rest.indexOf("\n\n")) >= 0) {
    const frame = rest.slice(0, sep);
    rest = rest.slice(sep + 2);
    const lines = frame.split("\n");
    const idLine = lines.find((l) => l.startsWith("id:"));
    const eventLine = lines.find((l) => l.startsWith("event:"));
    const dataLine = lines.find((l) => l.startsWith("data:"));
    if (!idLine || !eventLine || !dataLine) continue;
    const seq = Number(idLine.slice(3).trim());
    const type = eventLine.slice(6).trim();
    if (!Number.isFinite(seq) || !type) continue;
    try {
      const data = JSON.parse(dataLine.slice(5).trim()) as Record<string, unknown>;
      events.push({ seq, type, data });
    } catch {
      // a malformed data line is skipped, same as v1's parseFrames
    }
  }
  return [events, rest];
}

export interface StreamV2Result {
  /** The highest `seq` actually dispatched -- the next `Last-Event-ID` to reconnect with. */
  lastSeq: number;
  /** `true` once a terminal event (`done`/`stopped`/`error`) was dispatched. `false` means
   * the connection ended (or never opened) before one arrived -- the caller should reconnect
   * with `lastSeq`, never treat this alone as a final failure. */
  finished: boolean;
}

/** Consumes ONE SSE connection's body, dispatching events in order. Idempotent by `seq`
 * (T15.13.1's own done-when, "a reconnect replays ... without duplicates"): any event whose
 * `seq` is not strictly greater than the highest one already dispatched is dropped -- this is
 * what makes it safe to call this function again, after a reconnect, with the events replayed
 * from `Last-Event-ID` (which always include the last one already seen). Unlike v1's
 * `consumeChatStream`, an unterminated stream is NOT reported as an error here: the caller
 * (`lib/api/stream.ts`'s `runStreamV2`) reconnects instead of giving up immediately. */
export async function consumeStreamV2(
  body: ReadableStream<Uint8Array>,
  handlers: StreamV2Handlers,
  sinceSeq = 0,
): Promise<StreamV2Result> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let lastSeq = sinceSeq;
  let finished = false;

  const dispatch = (event: StreamV2Event) => {
    if (event.seq <= lastSeq) return; // duplicate/out-of-order replay: dropped, never re-rendered
    lastSeq = event.seq;
    if (event.type === "stage") handlers.onStage?.(String(event.data.stage));
    else if (event.type === "step") {
      const phase = event.data.phase === "end" ? "end" : "start";
      const detail = typeof event.data.detail === "string" ? event.data.detail : undefined;
      handlers.onStep?.(String(event.data.stage), String(event.data.step), phase, detail);
    } else if (event.type === "token") handlers.onToken?.(String(event.data.text));
    else if (event.type === "done") {
      finished = true;
      handlers.onDone?.(event.data as unknown as StreamV2Done);
    } else if (event.type === "stopped") {
      finished = true;
      handlers.onStopped?.(
        typeof event.data.text === "string" ? event.data.text : STOPPED_BY_USER,
      );
    } else if (event.type === "error") {
      finished = true;
      handlers.onError?.(typeof event.data.code === "string" ? event.data.code : "unknown");
    }
    // an unrecognised type is ignored -- the same older-client forward-compat rule as v1.
  };

  try {
    outer: for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const [events, rest] = parseV2Frames(buffer);
      buffer = rest;
      for (const event of events) {
        if (finished) break outer;
        dispatch(event);
      }
    }
  } catch {
    // network error mid-stream: the caller reconnects using `lastSeq`
  }
  return { lastSeq, finished };
}
