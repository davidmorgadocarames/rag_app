"use client";

// T15.13.2 (block 15-stream-fe, DEC-125): a review/screenshot harness for streaming v2's
// three new UI states (streaming, stopped by user, reconnected), built on `lib/chatStream.ts`'s
// `consumeStreamV2` and `lib/api/stream.ts`'s `runStreamV2`/`startStreamChat`/`stopStreamTask`.
//
// Never linked from `app/chat/page.tsx` or anywhere else in the real nav -- v1 users see no
// change (DEC-125: the v1 send flow in `app/chat/page.tsx` is untouched; stream-v2 replaces it
// only when launched). The underlying `/stream/v2/*` routes are themselves dormant (X13) and
// refused at the BFF outside the `previewAll` shape (`bffRoutesFeatures.ts`), so this page's
// own network calls 404 in any real deployment today -- the SAME "does not exist" guarantee
// `/account/export` (block dsar-export) already ships for its own dormant feature's page.
// Reachable only by typing this URL directly; exercised in review via `frontend/e2e/
// stream-v2.spec.ts` with the backend mocked at the browser's network layer (the real route
// has nothing to call, by design -- see that spec's own header comment).
//
// Same bubble/button Tailwind classes as `app/chat/page.tsx` ("existing chat look", no new
// mockup -- monospace kept, it is a global font, see app/globals.css).
//
// Wrapped in `FeatureGate` under the backend's own
// `streaming-v2` registry id (`rag_app.api.features.stream_v2.FEATURE_ID`) -- dormant today
// (no `/me/features` row at all), so this renders the same not-found content as a real 404
// in the prod shape too, on top of the pre-existing "network calls 404" guarantee above.
import { useRef, useState } from "react";

import FeatureGate from "@/components/FeatureGate";
import { startStreamChat, stopStreamTask, runStreamV2 } from "@/lib/api/stream";
import { STOPPED_BY_USER, type StreamV2Done } from "@/lib/chatStream";

type RunState = "idle" | "streaming" | "reconnecting" | "stopping" | "stopped" | "done" | "error";

const BUSY_STATES: ReadonlySet<RunState> = new Set(["streaming", "reconnecting", "stopping"]);

const STREAMING_V2_FEATURE_ID = "streaming-v2";

export default function StreamV2PreviewPage() {
  return (
    <FeatureGate featureId={STREAMING_V2_FEATURE_ID}>
      <StreamV2PreviewContent />
    </FeatureGate>
  );
}

function StreamV2PreviewContent() {
  const [input, setInput] = useState("");
  const [content, setContent] = useState("");
  const [stage, setStage] = useState<string | null>(null);
  const [state, setState] = useState<RunState>("idle");
  const [done, setDone] = useState<StreamV2Done | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const taskIdRef = useRef<string | null>(null);

  async function onStart() {
    const question = input.trim();
    if (!question || BUSY_STATES.has(state)) return;
    setContent("");
    setStage(null);
    setDone(null);
    setErrorCode(null);
    setState("streaming");

    const { task_id } = await startStreamChat({ question });
    taskIdRef.current = task_id;

    await runStreamV2(task_id, {
      onStage: (s) => setStage(s),
      onStep: () => {},
      // Append-only: every token batch is appended to the current block, never replacing it
      // (T15.13.2's own done-when, "append-only render of the last block").
      onToken: (t) => setContent((c) => c + t),
      onDone: (d) => {
        setDone(d);
        setContent(d.answer);
        setState("done");
      },
      onStopped: (text) => {
        setContent((c) => (c ? `${c}\n${text}` : text));
        setState("stopped");
      },
      onError: (code) => {
        setErrorCode(code);
        setState("error");
      },
      onReconnecting: () => setState("reconnecting"),
    });
  }

  async function onStop() {
    const taskId = taskIdRef.current;
    if (!taskId) return;
    setState("stopping");
    await stopStreamTask(taskId);
    // The server observes `cancel_requested` between pipeline events and emits a `stopped`
    // event through the SAME (or a reconnected) stream -- `runStreamV2`'s own `onStopped`
    // above is what actually freezes the block's text; this call only requests it.
  }

  const busy = BUSY_STATES.has(state);
  const canStop = state === "streaming" || state === "reconnecting";

  return (
    <main className="flex h-screen flex-col bg-vault-bg px-4 py-6">
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-5">
        <h1 className="text-lg font-bold tracking-[0.12em] text-vault-steel-light">
          SecRAG — streaming v2 preview
        </h1>

        <div
          data-testid="stream-v2-block"
          className="border border-vault-steel-dark bg-vault-plate/40 p-4"
        >
          <p className="whitespace-pre-wrap text-vault-steel-light">
            {content}
            {state === "streaming" && <span className="animate-pulse text-vault-amber"> ▍</span>}
          </p>
          {done && (
            <p className="mt-2 text-[10px] text-vault-steel-dark">
              {done.ttft_ms !== null ? `ttft ${done.ttft_ms} ms` : "ttft n/a"}
            </p>
          )}
        </div>

        {state === "reconnecting" && (
          <p
            data-testid="stream-v2-reconnecting"
            className="text-xs tracking-[0.1em] text-vault-amber"
          >
            Reconnecting…
          </p>
        )}
        {stage && busy && state !== "reconnecting" && (
          <p className="text-xs tracking-[0.1em] text-vault-amber">{stage}</p>
        )}
        {state === "stopped" && (
          <p data-testid="stream-v2-stopped" className="text-xs tracking-[0.1em] text-vault-steel">
            {STOPPED_BY_USER}
          </p>
        )}
        {errorCode && (
          <p role="alert" data-testid="stream-v2-error" className="text-sm text-vault-danger-text">
            {errorCode}
          </p>
        )}

        <div className="flex items-end gap-3">
          <textarea
            rows={2}
            placeholder="Ask a security question…"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={busy}
            className="flex-1 resize-none border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light outline-none placeholder:text-vault-steel-dark focus:border-vault-amber"
          />
          <button
            type="button"
            onClick={() => void onStart()}
            disabled={busy}
            data-testid="stream-v2-start"
            className="cursor-pointer border border-vault-amber px-6 py-2.5 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright disabled:opacity-40"
          >
            START
          </button>
          <button
            type="button"
            onClick={() => void onStop()}
            disabled={!canStop}
            data-testid="stream-v2-stop"
            className="cursor-pointer border border-vault-danger px-6 py-2.5 text-xs tracking-[0.18em] text-vault-danger-text transition-colors disabled:opacity-40"
          >
            STOP
          </button>
        </div>
      </div>
    </main>
  );
}
