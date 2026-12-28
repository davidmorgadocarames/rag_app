"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";

import ChatSidebar from "@/components/ChatSidebar";
import ModelPicker from "@/components/ModelPicker";
import PlanPanel from "@/components/PlanPanel";
import WakeBanner from "@/components/WakeBanner";
import {
  type Citation,
  type ConversationSummary,
  deleteConversation as apiDeleteConversation,
  ApiError,
  getConversation,
  isAdmin as checkIsAdmin,
  isForcedPasswordChangeError,
  isMfaEnrollmentRequiredError,
  isMfaVerificationRequiredError,
  listConversations,
  renameConversation as apiRenameConversation,
  streamChat,
} from "@/lib/api";
import { formatCostFooter, type TurnUsage } from "@/lib/chatCost";
import { conversationLoadError } from "@/lib/chatStream";
import { hiddenTextTooltip, isFlaggedCitation } from "@/lib/hiddenTextCitation";
import { createLatestWinsGuard } from "@/lib/latestWins";
import { createRetryGuard } from "@/lib/retryGuard";
import { usePlanSteps } from "@/lib/usePlanSteps";
import { useWakeState } from "@/lib/useWakeState";
import { useWakeSteps } from "@/lib/useWakeSteps";
import { sendWakePing } from "@/lib/wakePing";

interface UiMessage {
  role: "user" | "assistant";
  content: string;
  citations?: Citation[];
  abstained?: boolean;
  grounded?: boolean;
  tokens?: number;
  streaming?: boolean;
  error?: boolean;
}

const STAGE_LABELS: Record<string, string> = {
  classifying: "Classifying…",
  responding: "Responding…",
  retrieving: "Retrieving sources…",
  reranking: "Reranking…",
  generating: "Generating…",
  checking: "Checking grounding…",
};

// A citation whose source document the hidden-text detector flagged at ingestion time
// renders the "hidden text detected" mark instead of the normal chip -- clicking it expands
// an explanation (collapsed/expanded states). Visual tokens reused from the EXISTING vault
// palette (vault-warn*, already used by the admin dashboard's status pills) -- the full
// mixed-typography re-skin has not landed yet on this page; this mark will be re-styled with
// it, same precedent as components/admin/AuditPanel.tsx's own "reuse the existing pattern"
// note.
function Citations({ citations }: { citations: Citation[] }) {
  const [expandedMarker, setExpandedMarker] = useState<number | null>(null);
  if (!citations || citations.length === 0) return null;
  return (
    <div className="mt-3 flex flex-col gap-1">
      <p className="text-xs uppercase tracking-[0.18em] text-vault-steel">Sources</p>
      <div className="flex flex-wrap gap-1.5">
        {citations.map((c) => {
          const flagged = isFlaggedCitation(c);
          const expanded = expandedMarker === c.marker;
          return (
            <div key={c.marker} className="flex flex-col gap-1">
              {flagged ? (
                <button
                  type="button"
                  aria-expanded={expanded}
                  onClick={() => setExpandedMarker(expanded ? null : c.marker)}
                  className="w-fit rounded-full border border-vault-warn-border bg-vault-warn-bg px-2.5 py-1 text-xs text-vault-warn"
                >
                  [{c.marker}] {c.heading} <span aria-hidden="true">⚠</span> hidden text
                </button>
              ) : (
                <span className="w-fit border border-vault-steel-dark bg-vault-plate px-2 py-1 text-xs text-vault-steel">
                  [{c.marker}] {c.heading} · {c.version}
                  {c.effective_date ? ` · ${c.effective_date}` : ""}
                </span>
              )}
              {flagged && expanded && (
                <div className="w-fit max-w-md rounded-lg border border-vault-warn-border bg-vault-plate px-3 py-2 text-xs text-vault-steel">
                  <strong className="text-vault-steel-light">
                    Hidden text detected in this source.
                  </strong>{" "}
                  {hiddenTextTooltip(c.hidden_text_reasons ?? [])}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default function ChatPage() {
  const router = useRouter();
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [messages, setMessages] = useState<UiMessage[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<string | null>(null);
  const [convTotal, setConvTotal] = useState(0);
  // T14.5.4: the LAST answer's own tokens in/out + estimated cost (never a historical/
  // persisted aggregate -- "token cost per answer", per-turn by design); null before the
  // first turn in this session.
  const [lastUsage, setLastUsage] = useState<TurnUsage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  // T15.2.10 (DEBT-055e): role-only probe, no role string ever read from any response body
  // (same discipline as /account/security's own `adminPing`-based `isAdmin` flag) -- false
  // by default, flips true only on a genuine 200 from `/account/is-admin`.
  const [isAdmin, setIsAdmin] = useState(false);
  const threadRef = useRef<HTMLDivElement>(null);
  // T13.9.1 (DEBT-056): the shared wake-up state. A cold-start-shaped failure retries
  // automatically (wake.state "waking") WITHOUT resubmitting the question a second time --
  // only the single in-flight attempt is retried, never a duplicate. If that gives up
  // (wake.state "failed"), the question is never auto-resent (it may already have reached
  // the LLM): the Retry button below re-sends the SAME, still-visible question exactly once,
  // on the user's own explicit click.
  const wake = useWakeState();
  // T13.12.6 (DEBT-062): the real pipeline sub-steps shown INSIDE the wake banner above, once
  // it is actually visible (`wake.state !== "idle"`) -- chat only, see lib/useWakeSteps.ts.
  const wakeSteps = useWakeSteps();
  // T14.4.1/T14.4.2 (block 14-D2): the visible "plan" panel -- a SEPARATE transcript from
  // the wake banner above (different purpose: "what is the assistant doing", not "is the
  // server still cold"), fed by the SAME `onStep` SSE events, see lib/usePlanSteps.ts.
  const planSteps = usePlanSteps();
  const lastQuestionRef = useRef<{ question: string; conversationId: string | null } | null>(
    null,
  );
  // DA-13-H-1 fix (13-H-fix): a synchronous in-flight guard for the Retry button specifically
  // -- `busy` alone is not enough (by the time the Retry banner renders, `busy` is already
  // false again; two clicks in the same tick would both read that stale value and both
  // re-send the SAME question). `retrying` (React state) only drives the button's `disabled`
  // look; `retryGuardRef` (a plain ref) is the actual guard.
  const retryGuardRef = useRef(createRetryGuard());
  const [retrying, setRetrying] = useState(false);
  // FE-M2 (bugs-now, 2026-12-23): `selectConversation` has no cancellation of its own --
  // two quick sidebar clicks fire two `getConversation` calls, and a slower one for the
  // FIRST click can resolve after a faster one for the SECOND, overwriting the screen with
  // the wrong conversation. Only the most recently started call is ever applied.
  const selectGuardRef = useRef(createLatestWinsGuard());

  const refreshConversations = useCallback(async () => {
    try {
      setConversations(await listConversations());
    } catch (err) {
      // T12.1.8/T12.1.9: the middleware already redirects a visitor with no session cookie
      // at all; this is what catches a present-but-invalid/forged/expired one (it still
      // passes the middleware's UX-only guard) -- the backend's own 401 is the real check.
      if (err instanceof ApiError && err.status === 401) {
        router.replace("/login");
        return;
      }
      // T15.9.5: a forced-change session goes to /change-password instead.
      if (isForcedPasswordChangeError(err)) {
        router.replace("/change-password");
        return;
      }
      // T15.24.1 (ASVS V6.3.3, DEC-156 Q1): a session with no MFA enabled yet goes to the
      // forced enrolment flow (DEC-157: the existing /account/security screen, reused
      // verbatim); one that has MFA enabled but has not yet verified THIS login goes back
      // to /login, which shows the code step again (LoginPanel has no state to resume a
      // mid-login session across a full page navigation -- a fresh /login visit re-asks
      // for the password, same UX as any other re-authentication).
      if (isMfaEnrollmentRequiredError(err)) {
        router.replace("/account/security");
        return;
      }
      if (isMfaVerificationRequiredError(err)) {
        router.replace("/login");
        return;
      }
      // other list errors are ignored; the thread still works
    }
  }, [router]);

  useEffect(() => {
    // T15.5.2 (Next 16 upgrade, eslint-plugin-react-hooks v7): deliberate data-load-on-mount
    // effect, re-run only if `refreshConversations` itself changes identity (router change) --
    // the new `set-state-in-effect` rule's static call-graph analysis cannot see that the
    // actual `setConversations` call inside it happens after an `await`, so it flags this as
    // a synchronous setState even though it is not. Accepted pattern, not a behaviour change.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refreshConversations();
  }, [refreshConversations]);

  // T13.13.2 (DEBT-061): same one-per-page-load wake ping as /login (lib/wakePing.ts) --
  // nudges the backend container awake as soon as the chat page itself loads. DEC-050
  // (T13.J4-fix): the Ollama/bge-m3 warm-up itself comes from `refreshConversations`'s own
  // authenticated `GET /conversations` call just above, never from this unauthenticated
  // ping.
  useEffect(() => {
    sendWakePing();
  }, []);

  // T15.2.10 (DEBT-055e): shows the "Admin" button only for an actual admin -- a 403/401
  // (ordinary user, or the probe racing a cold start) leaves it hidden, never shown
  // optimistically and never retried as a wake signal (a missing button is not a user-
  // visible failure the way a chat answer would be).
  useEffect(() => {
    checkIsAdmin()
      .then(() => setIsAdmin(true))
      .catch(() => setIsAdmin(false));
  }, []);

  useEffect(() => {
    threadRef.current?.scrollTo({ top: threadRef.current.scrollHeight });
  }, [messages, stage]);

  async function selectConversation(id: string) {
    // FE-M2 (bugs-now, 2026-12-23): never switch away from the conversation an answer is
    // still streaming into -- the stream's callbacks (onToken/onDone/...) always write to
    // "whatever thread is currently shown", so switching mid-stream silently appended A's
    // remaining tokens to B's last bubble and then sent the next question into the wrong
    // conversation. `ChatSidebar`'s own `disabled` prop already hides this from a mouse
    // click; this guard also covers a keyboard activation or a future programmatic caller.
    if (busy) return;
    setSidebarOpen(false);
    const token = selectGuardRef.current.start();
    try {
      const detail = await getConversation(id);
      if (!selectGuardRef.current.isCurrent(token)) return; // a later click already won
      setActiveId(id);
      setMessages(
        detail.messages.map((m) => ({
          role: m.role,
          content: m.content,
          citations: m.citations,
          abstained: m.abstained,
          grounded: m.grounded,
          error: m.error,
          tokens: (m.prompt_tokens ?? 0) + (m.completion_tokens ?? 0) || undefined,
        })),
      );
      setConvTotal(
        detail.messages.reduce(
          (sum, m) => sum + (m.prompt_tokens ?? 0) + (m.completion_tokens ?? 0),
          0,
        ),
      );
      // T14.5.4: a stored message carries no persisted cost (per-answer, live-only display)
      // -- switching to another conversation starts with no "last answer" to show.
      setLastUsage(null);
    } catch (err) {
      if (!selectGuardRef.current.isCurrent(token)) return; // a later click already won
      const status = err instanceof ApiError ? err.status : undefined;
      if (status === 401) {
        router.replace("/login");
        return;
      }
      // DA-G2-7: an unreadable (409) or vanished (404) conversation gets a clear message and
      // an empty thread, so nothing is sent into it.
      const detail = err instanceof Error ? err.message : "Could not load conversation";
      const outcome = conversationLoadError(status, detail);
      if (outcome.clear) {
        setActiveId(null);
        setMessages([]);
        setConvTotal(0);
        setLastUsage(null);
        if (status === 404) void refreshConversations();
      }
      setError(outcome.message);
    }
  }

  function newChat() {
    if (busy) return; // FE-M2: never abandon a conversation that is still streaming
    selectGuardRef.current.start(); // invalidates any in-flight selectConversation() call too
    setActiveId(null);
    setMessages([]);
    setConvTotal(0);
    setLastUsage(null);
    setError(null);
    setSidebarOpen(false);
  }

  async function onDelete(id: string) {
    if (busy) return; // FE-M2: never delete out from under a streaming conversation
    await apiDeleteConversation(id);
    if (id === activeId) newChat();
    void refreshConversations();
  }

  async function onRename(id: string, title: string) {
    await apiRenameConversation(id, title);
    void refreshConversations();
  }

  function patchLastAssistant(patch: Partial<UiMessage>) {
    setMessages((prev) => {
      const next = [...prev];
      for (let i = next.length - 1; i >= 0; i--) {
        if (next[i].role === "assistant") {
          next[i] = { ...next[i], ...patch };
          break;
        }
      }
      return next;
    });
  }

  async function sendQuestion(question: string, conversationId: string | null) {
    // A question can be submitted while an earlier sidebar click's own
    // `getConversation()` is still in flight (clicking B, then pressing Enter before it
    // resolves, with `busy` still false at that point). Without this, the late
    // `selectConversation` resolution still looks "current" (nothing invalidated its token)
    // and overwrites `activeId`/`messages` with B's content mid-stream, so this turn's
    // onToken/onDone callbacks then patch the wrong conversation's bubble. Starting a new
    // token here invalidates any such in-flight select, exactly like `newChat()` already
    // does for the same reason.
    selectGuardRef.current.start();
    lastQuestionRef.current = { question, conversationId };
    setBusy(true);
    setStage("classifying");
    wake.reset();
    wakeSteps.reset();
    planSteps.reset();
    // T13.11.5 (DEBT-060): purely visual -- pending "until the first byte/token arrives"
    // (never until the full answer: a real cold start is exactly as likely to HOLD the
    // request, with no error at all, as to refuse it -- see lib/pendingWake.ts's header).
    // T13.12.6 (DEBT-062): UNLIKE 13-J2, this is no longer cleared on the first SSE event
    // (conversation/stage) -- it stays pending (showing the real pipeline steps below, once
    // visible) until the FIRST TOKEN, or `done` (the one path with no tokens at all: an
    // abstention with no matching chunks), or `error`.
    wake.startPending();

    await streamChat(
      { question, conversation_id: conversationId ?? undefined },
      {
        // The id arrives first (T11.2.16): keep it even if the turn then fails, so the next
        // message continues this conversation instead of starting a new one.
        onConversation: (id) => {
          wakeSteps.onOther();
          setActiveId(id);
        },
        onStage: (s) => {
          wakeSteps.onStage(s);
          setStage(s);
        },
        onStep: (stage, step, phase, detail) => {
          wakeSteps.onStep(stage, step, phase);
          planSteps.onStep(step, detail);
        },
        onToken: (t) => {
          wake.clearPending();
          wakeSteps.onOther();
          appendToken(t);
        },
        onDone: (d) => {
          wake.clearPending();
          wakeSteps.onOther();
          patchLastAssistant({
            content: d.answer,
            citations: d.citations,
            abstained: d.abstained,
            grounded: d.grounded,
            tokens: d.usage.total_tokens,
            streaming: false,
          });
          setConvTotal(d.conversation_total_tokens);
          // T14.5.4: this turn's own tokens in/out + estimated cost for the chat footer.
          setLastUsage({
            prompt_tokens: d.usage.prompt_tokens,
            completion_tokens: d.usage.completion_tokens,
            estimated_cost: d.estimated_cost,
            cost_currency: d.cost_currency,
          });
          setActiveId(d.conversation_id);
          void refreshConversations();
          wake.reset();
          setBusy(false);
          setStage(null);
        },
        onError: (detail, conversationId, dropConversation) => {
          wake.clearPending();
          wakeSteps.onOther();
          patchLastAssistant({ content: detail, streaming: false, error: true });
          // After a 404 (the conversation was deleted elsewhere) the id is dropped, so the
          // next message starts a new conversation instead of failing again (DA-G2-7).
          if (dropConversation) setActiveId(null);
          else if (conversationId) setActiveId(conversationId);
          void refreshConversations();
          wake.reset();
          setBusy(false);
          setStage(null);
        },
        // T13.9.1: onWaking/onRecovered bracket an automatic retry of the SAME attempt (a
        // connect-level failure that never reached the backend) -- the assistant bubble
        // stays in its normal "streaming" placeholder the whole time, the banner below adds
        // the explanation. onWakeFailed means the retry budget ran out, or the failure was
        // ambiguous (may have reached the backend): the question is NOT auto-resent --
        // instead the empty assistant placeholder is dropped and the Retry button (bound to
        // the SAME question + conversation, via lastQuestionRef) takes its place.
        onWaking: wake.onWaking,
        onRecovered: wake.onRecovered,
        onWakeFailed: () => {
          wake.clearPending(); // cancel/clear the visual timer -- onFailed below wins either way
          setMessages((prev) => prev.slice(0, -1)); // drop the empty "streaming" placeholder
          wake.onFailed();
          setBusy(false);
          setStage(null);
        },
      },
    );
  }

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const question = input.trim();
    if (!question || busy) return;

    setInput("");
    setError(null);
    setMessages((prev) => [
      ...prev,
      { role: "user", content: question },
      { role: "assistant", content: "", streaming: true },
    ]);
    await sendQuestion(question, activeId);
  }

  async function onRetryWake() {
    await retryGuardRef.current.run(async () => {
      const last = lastQuestionRef.current;
      if (!last) return;
      setRetrying(true);
      try {
        setMessages((prev) => [...prev, { role: "assistant", content: "", streaming: true }]);
        await sendQuestion(last.question, last.conversationId);
      } finally {
        setRetrying(false);
      }
    });
  }

  function appendToken(t: string) {
    setMessages((prev) => {
      const next = [...prev];
      for (let i = next.length - 1; i >= 0; i--) {
        if (next[i].role === "assistant") {
          next[i] = { ...next[i], content: next[i].content + t };
          break;
        }
      }
      return next;
    });
  }

  return (
    <main className="flex h-screen bg-vault-bg">
      <div
        className={`${sidebarOpen ? "block" : "hidden"} absolute inset-y-0 left-0 z-10 w-64 bg-vault-bg md:static md:block`}
      >
        <ChatSidebar
          conversations={conversations}
          activeId={activeId}
          onSelect={selectConversation}
          onNew={newChat}
          onDelete={onDelete}
          onRename={onRename}
          // FE-M2: select/new/delete all silently no-op while busy (the guards above); this
          // also disables them visually instead of a click that does nothing.
          disabled={busy}
        />
      </div>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-vault-steel-dark px-4 py-3">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen((v) => !v)}
              className="cursor-pointer text-vault-steel md:hidden"
              aria-label="Toggle conversations"
            >
              ☰
            </button>
            <Link href="/" className="text-lg font-bold tracking-[0.12em] text-vault-steel-light">
              SecRAG
            </Link>
          </div>
          <div className="flex items-center gap-4">
            <span className="text-xs text-vault-steel-dark">{convTotal} tokens</span>
            <ModelPicker conversationId={activeId} />
            {isAdmin && (
              <Link
                href="/account/security"
                className="text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
              >
                Admin
              </Link>
            )}
            <Link
              href="/account"
              className="text-sm text-vault-steel transition-colors hover:text-vault-steel-light"
            >
              Account
            </Link>
          </div>
        </header>

        <div ref={threadRef} data-testid="chat-thread" className="flex-1 overflow-y-auto px-4 py-6">
          <div className="mx-auto flex max-w-2xl flex-col gap-5">
            {messages.length === 0 && (
              <p className="mt-10 text-center text-sm text-vault-steel-dark">
                Ask a security question — e.g. &ldquo;How do I prevent SQL injection?&rdquo;
              </p>
            )}
            {messages.map((m, i) =>
              m.role === "user" ? (
                <div key={i} className="self-end border border-vault-steel-dark px-3 py-2 text-vault-steel-light">
                  {m.content}
                </div>
              ) : m.error ? (
                <div key={i} role="alert" className="border border-vault-danger bg-vault-plate/40 p-4">
                  <p className="text-xs uppercase tracking-[0.18em] text-vault-danger-text">Error</p>
                  <p className="mt-1 text-sm text-vault-steel-light">{m.content}</p>
                </div>
              ) : m.abstained ? (
                <div key={i} className="border border-vault-amber bg-vault-plate/40 p-4 text-vault-amber">
                  <p className="font-medium tracking-[0.06em]">No reliable source in the corpus</p>
                  <p className="mt-1 text-sm text-vault-steel-light">{m.content}</p>
                </div>
              ) : (
                <div key={i} className="border border-vault-steel-dark bg-vault-plate/40 p-4">
                  <p className="whitespace-pre-wrap text-vault-steel-light">
                    {m.content}
                    {m.streaming && <span className="animate-pulse text-vault-amber"> ▍</span>}
                  </p>
                  {!m.streaming && <Citations citations={m.citations ?? []} />}
                  {m.tokens ? (
                    <p className="mt-2 text-[10px] text-vault-steel-dark">{m.tokens} tokens</p>
                  ) : null}
                </div>
              ),
            )}
            {busy && stage && wake.state === "idle" && (
              <p className="text-xs tracking-[0.1em] text-vault-amber">{STAGE_LABELS[stage] ?? stage}</p>
            )}
            {wake.state === "idle" && <PlanPanel state={planSteps.state} />}
            <WakeBanner
              state={wake.state}
              onRetry={() => void onRetryWake()}
              retrying={retrying}
              steps={wakeSteps.state}
              elapsedSeconds={wakeSteps.elapsedSeconds}
            />
            {error && <p className="text-sm text-vault-danger-text">{error}</p>}
          </div>
        </div>

        <form onSubmit={onSubmit} className="border-t border-vault-steel-dark px-4 py-3">
          {lastUsage && (
            // T14.5.4: "token cost per answer" -- the LAST answer's own tokens in/out +
            // estimated cost for the active provider (local Ollama always shows €0), same
            // small, muted text style the header's own `{convTotal} tokens` already uses (no
            // mockup for this footer -- existing chat style, exactly).
            <p
              data-testid="chat-cost-footer"
              className="mx-auto mb-2 max-w-2xl text-xs text-vault-steel-dark"
            >
              {formatCostFooter(lastUsage)}
            </p>
          )}
          <div className="mx-auto flex max-w-2xl items-end gap-3">
            <textarea
              rows={2}
              placeholder="Ask a security question…"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  e.currentTarget.form?.requestSubmit();
                }
              }}
              className="flex-1 resize-none border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light outline-none placeholder:text-vault-steel-dark focus:border-vault-amber"
            />
            <button
              type="submit"
              disabled={busy}
              className="cursor-pointer border border-vault-amber px-6 py-2.5 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright disabled:opacity-40"
            >
              {busy ? "…" : "SEND"}
            </button>
          </div>
        </form>
      </div>
    </main>
  );
}
