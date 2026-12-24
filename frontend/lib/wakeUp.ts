// Wake-up UX after scale-to-zero (T13.9.1, DEBT-056, DEC-048): a single shared retry/backoff
// mechanism for every BFF/`/api/*` call, instead of a per-page copy, so the policy and the
// idempotency reasoning live in exactly one place.
//
// Azure runs the 3 Container Apps with minReplicas 0 -- after an idle cooldown the backend is
// scaled to zero and the next request hits a cold start. What the BFF (lib/bffProxy.ts)
// actually returns in that case, by construction:
//   - the backend has no replica yet and the connect itself fails (no process is listening) ->
//     the BFF's own `fetch` throws BEFORE any byte of the request could have been sent -> the
//     BFF's catch block returns 502 with the exact body `{"detail":"upstream unreachable"}`.
//     This is the common scale-from-zero signature: provably safe to retry, even for a
//     non-idempotent call, because nothing ever reached the backend.
//   - the connect succeeds (a replica is booting/warm) but the full round trip takes longer
//     than the BFF's own abort timer (`bffConfig().timeoutMs`, DEC-006, >= 240s) -> the BFF
//     returns 502 with `{"detail":"upstream timed out"}`. The request MAY already have been
//     received and be mid-processing on the backend -- retrying a non-idempotent call here
//     could duplicate its side effect (e.g. answering/charging a chat question twice).
//   - any other 502/503/504 that is NOT the BFF's own two messages above is a pass-through of
//     whatever status the backend itself returned (e.g. its own startup gate) -- same
//     "might already have been processed" uncertainty as a timeout.
// A real 4xx (401/403/404/422/429/...) is never any of the above and must never be treated as
// "waking up".
//
// FE-M4 (bugs-now, 2026-12-23): the browser's own `fetch()` to the BFF route ALSO rejects
// with no response at all after the request has already reached the BFF and been forwarded
// -- a connection reset or network change mid-flight, an HTTP/2 GOAWAY, the BFF process
// itself restarting while it waits for headers, a mobile network handover. In every one of
// those cases the backend may already be mid-processing a non-idempotent call. The ONLY
// signal that actually proves "never reached the backend" is the BFF's OWN 502 `upstream
// unreachable` body (classified "safe" below) -- a bare rejection from the browser's `fetch`
// itself is classified "unsafe" instead, exactly like a BFF timeout/pass-through.
//
// Idempotency policy (the "explain your choice" the block's prompt asks for):
//   - "safe" (provably never reached the backend) -> ALWAYS retried automatically, with
//     backoff, up to a bounded total budget, whatever the HTTP method.
//   - "unsafe" (might have reached the backend) -> retried automatically ONLY when the caller
//     declares the call `idempotent` (every GET by default -- see api.ts's `request()` --
//     plus login, explicitly, because repeating it has no harmful side effect). For anything
//     else (chat, register, admin mutations, forms) a single "unsafe" failure is surfaced
//     immediately as a `WakeUpError` with NO automatic resend -- the caller shows the
//     "waking up" state with an explicit Retry button, so a duplicate is at most one real
//     extra human click, never a silent automatic one.
//
// Plain TypeScript, no DOM/Next.js imports, so `node --test` exercises the real logic.

export type WakeClass = "none" | "safe" | "unsafe";

/**
 * Classify a failed BFF response. `status === null` means the client's own `fetch()` to the
 * BFF route itself rejected (no HTTP response at all). FE-M4: this does NOT prove the BFF
 * route handler never started -- a connection reset or similar can happen after the request
 * was already forwarded upstream -- so it is "unsafe", never "safe" (see this module's own
 * header comment for the full reasoning; only the BFF's own `upstream unreachable` 502 is a
 * real proof of "never reached the backend").
 */
export function classifyWakeSignal(status: number | null, detail: string | null): WakeClass {
  if (status === null) return "unsafe";
  if (status !== 502 && status !== 503 && status !== 504) return "none";
  if (status === 502 && detail === "upstream unreachable") return "safe";
  return "unsafe";
}

// Exponential backoff, base 1s, factor 1.8, capped at 8s per step, +/-20% jitter (injectable
// `rand` for deterministic tests). Attempt 1 is the first RETRY (after the initial attempt).
const BASE_DELAY_MS = 1_000;
const MAX_DELAY_MS = 8_000;
const BACKOFF_FACTOR = 1.8;

export function backoffDelayMs(attempt: number, rand: () => number = Math.random): number {
  const raw = Math.min(MAX_DELAY_MS, BASE_DELAY_MS * Math.pow(BACKOFF_FACTOR, attempt - 1));
  const jitter = 1 + (rand() * 2 - 1) * 0.2; // 0.8x - 1.2x
  return Math.max(0, Math.round(raw * jitter));
}

// Total wall-clock budget before giving up and showing a real error + Retry button. 60s
// comfortably covers the backend's own cold start (seconds); a fully cold Ollama can take
// longer (P11.6b: embed wait up to 170s) -- callers on the chat path may pass a larger
// `budgetMs` (see api.ts's `CHAT_WAKE_BUDGET_MS`).
export const DEFAULT_WAKE_BUDGET_MS = 60_000;

export class WakeUpError extends Error {
  // "exhausted": retried in the "safe" (or safe-equivalent idempotent) loop until the budget
  // ran out. "unsafe": a single non-retryable failure for a non-idempotent call -- the caller
  // must show a manual Retry, never resend automatically.
  readonly phase: "exhausted" | "unsafe";

  constructor(phase: "exhausted" | "unsafe") {
    super(
      phase === "unsafe"
        ? "The server is waking up. Please retry."
        : "The server is taking longer than usual to wake up. Please retry.",
    );
    this.name = "WakeUpError";
    this.phase = phase;
  }
}

export interface WakeRetryOptions<T> {
  /** Performs one attempt; attempt number (0-based) is passed for logging/diagnostics only. */
  attempt: (attemptNumber: number) => Promise<T>;
  /** Maps a thrown error to a wake classification ("none" = rethrow it unchanged). */
  classifyError: (err: unknown) => WakeClass;
  /** True when retrying the SAME call again, even after an "unsafe" signal, is harmless. */
  idempotent: boolean;
  /** Bypasses the whole classify/retry loop: the very first failure is rethrown unchanged,
   * even one `classifyError` would call "safe". "Safe" means "provably never reached the
   * backend" for a genuine network-level failure (DNS, connection refused) -- that
   * assumption can be wrong for a call whose own route handler runs in the SAME process as
   * the fetch that reports the failure (a same-origin BFF route under heavy local resource
   * contention can forward the request and get a real answer from downstream, yet still
   * fail to deliver the response back to the browser in time): a caller whose action has a
   * single-use side effect (consuming a one-time code, say) needs that one attempt to be
   * final rather than guessed-safe, because resending it after a REAL success only ever
   * produces a confusing failure, never a second success. */
  neverRetry?: boolean;
  /** Called once, the first time the loop enters the waking state. */
  onWaking?: () => void;
  /** Called when an attempt finally succeeds after at least one waking retry. */
  onRecovered?: () => void;
  budgetMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  rand?: () => number;
}

const realSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** Runs `attempt`, retrying cold-start-shaped failures per the policy documented above. */
export async function withWakeRetry<T>(opts: WakeRetryOptions<T>): Promise<T> {
  const budgetMs = opts.budgetMs ?? DEFAULT_WAKE_BUDGET_MS;
  const now = opts.now ?? Date.now;
  const sleep = opts.sleep ?? realSleep;
  const start = now();
  let waking = false;
  let attemptNumber = 0;

  for (;;) {
    try {
      const value = await opts.attempt(attemptNumber);
      if (waking) opts.onRecovered?.();
      return value;
    } catch (err) {
      if (opts.neverRetry) throw err;
      const cls = opts.classifyError(err);
      if (cls === "none") throw err;

      if (cls === "unsafe" && !opts.idempotent) {
        // A single soft failure: show the waking state, but never resend automatically.
        opts.onWaking?.();
        throw new WakeUpError("unsafe");
      }

      // "safe", or "unsafe" treated as safe because the caller marked the call idempotent.
      if (!waking) {
        waking = true;
        opts.onWaking?.();
      }
      attemptNumber += 1;
      const elapsed = now() - start;
      if (elapsed >= budgetMs) throw new WakeUpError("exhausted");
      const delay = Math.min(backoffDelayMs(attemptNumber, opts.rand), budgetMs - elapsed);
      await sleep(delay);
    }
  }
}

// Follow-up fix: a caller with `neverRetry: true` (a single-use TOTP/recovery code, see the
// doc on `neverRetry` above) used to lose the onWaking/onRecovered banner outright, because
// `withWakeRetry` rethrows unchanged on the VERY FIRST failure when `neverRetry` is set --
// it never even reaches the classify step that would otherwise flip into the waking state.
// `wakeThenRunOnce` fixes this without weakening the single-use guarantee: it first proves
// the backend is awake with a harmless, freely-retryable `probe` (the normal safe/idempotent
// loop above, so a genuine cold start still shows the banner and recovers on its own), and
// only once that probe has resolved does it send `payload` -- still exactly once, still never
// retried whatever the failure looks like.
export interface WakeThenOnceOptions<T> {
  /** A harmless, repeatable call -- its own resolved value is discarded; only "it eventually
   * succeeded" matters. Retried exactly like any other idempotent call while cold-starting. */
  probe: () => Promise<unknown>;
  /** Classifies a `probe` failure, same contract as `WakeRetryOptions.classifyError`. */
  classifyProbeError: (err: unknown) => WakeClass;
  /** The single-use call -- sent exactly once, after `probe` resolves, and never resent even
   * on a failure that would otherwise look "safe" to retry. Never attempted at all if `probe`
   * never resolves (its own WakeUpError propagates instead). */
  payload: () => Promise<T>;
  onWaking?: () => void;
  onRecovered?: () => void;
  budgetMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  rand?: () => number;
}

export async function wakeThenRunOnce<T>(opts: WakeThenOnceOptions<T>): Promise<T> {
  await withWakeRetry({
    attempt: opts.probe,
    classifyError: opts.classifyProbeError,
    idempotent: true,
    onWaking: opts.onWaking,
    onRecovered: opts.onRecovered,
    budgetMs: opts.budgetMs,
    now: opts.now,
    sleep: opts.sleep,
    rand: opts.rand,
  });
  return withWakeRetry({
    attempt: opts.payload,
    classifyError: () => "none", // irrelevant: neverRetry bypasses the classify step entirely
    idempotent: false,
    neverRetry: true,
  });
}
