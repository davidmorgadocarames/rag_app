// Idle-timeout watch (T15.2.9, DEBT-055d): pure, DOM/Next.js-import-free state machine so
// `node --test` drives it with a fake clock/fake timer pair instead of real wall-clock
// waits -- same DI discipline `wakeUp.ts`'s `withWakeRetry` already uses (`now`/`sleep`
// there, `setTimer`/`clearTimer` here, since this needs a CANCELLABLE scheduled callback,
// not a one-shot awaited delay).
//
// The matching backend timeout (`rag_app.sessions.IDLE_TIMEOUT_MINUTES`) is now the SAME
// 15 minutes for every role (T15.2.9 unified it), so the frontend needs no role input at
// all -- one constant, no "am I an admin" check.
//
// This module only tracks elapsed-since-last-activity and fires `onExpire` once; it never
// calls the API itself and never redirects -- `components/IdleGuard.tsx` (thin, Next.js-
// import-free logic kept out of it on purpose) wires DOM activity events, the actual
// `logout()` call and the modal UI around it.

export interface IdleWatchOptions {
  timeoutMs: number;
  onExpire: () => void;
  setTimer?: (cb: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

export interface IdleWatch {
  /** Call on every detected user-activity event; (re)arms the timeout from now. */
  touch: () => void;
  /** Cancels the pending timeout; `touch()` after this is a no-op. Idempotent. */
  stop: () => void;
}

const realSetTimer = (cb: () => void, ms: number): unknown => setTimeout(cb, ms);
const realClearTimer = (handle: unknown): void => clearTimeout(handle as ReturnType<typeof setTimeout>);

/** Starts already armed (equivalent to a `touch()` at creation time) -- the caller does not
 * have to remember to call `touch()` once just to begin the countdown. */
export function createIdleWatch(opts: IdleWatchOptions): IdleWatch {
  const setTimer = opts.setTimer ?? realSetTimer;
  const clearTimer = opts.clearTimer ?? realClearTimer;
  let handle: unknown = null;
  let stopped = false;

  function arm(): void {
    if (stopped) return;
    if (handle !== null) clearTimer(handle);
    handle = setTimer(() => {
      handle = null;
      if (!stopped) opts.onExpire();
    }, opts.timeoutMs);
  }

  arm();

  return {
    touch(): void {
      if (stopped) return;
      arm();
    },
    stop(): void {
      stopped = true;
      if (handle !== null) clearTimer(handle);
      handle = null;
    },
  };
}
