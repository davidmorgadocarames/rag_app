// Fix for a stale-closure bug found in review on a page with more than one single-use
// action sharing one <WakeBanner> Retry button (account/security/page.tsx: first enrol,
// re-enrol, confirm, step-up): storing the FAILED attempt's own closure (e.g. `doReenroll`,
// captured at the render where the attempt started) in a ref and calling it straight from
// Retry replays whatever the input field held AT THAT TIME -- if the user edits the field
// after the failure and before pressing Retry, the OLD value is resent, not the new one.
//
// `createPendingRetry` only ever remembers WHICH action failed (a plain key), never a
// closure over its field value. `retry()` takes a FRESH map of `{ isEmpty, run }` on every
// call -- the caller rebuilds it inline, every render, from its current state -- so the
// field value `isEmpty`/`run` observe is always whatever is on screen the instant Retry is
// pressed, never a snapshot from the failed attempt. `set()` with a new key also discards
// any older pending key outright (starting a DIFFERENT action always wins), and `clear()`
// lets the caller drop the pending key once an action actually succeeds.
//
// Reuses `createRetryGuard` (not a second, parallel guard) for the same synchronous,
// same-tick double-click protection it already gives every other Retry button in the app --
// a second `retry()` call while the first has not settled is a silent no-op.
//
// Plain TypeScript, no DOM/React imports, so `node --test` exercises the real logic.

import { createRetryGuard } from "./retryGuard.ts";

export interface PendingRetryAction<T> {
  /** Read fresh, at the instant `retry()` is called -- never cached. */
  isEmpty: () => boolean;
  /** Read fresh, at the instant `retry()` is called -- never cached. */
  run: () => Promise<T>;
}

export interface PendingRetry<K extends string> {
  /** Marks `key` as the action to retry if this attempt fails -- discards any other
   * previously-pending key (starting any action always replaces what came before). */
  set: (key: K) => void;
  /** Drops the pending key (e.g. once the action actually succeeds). */
  clear: () => void;
  /** The currently pending key, or `null` if none. */
  current: () => K | null;
  /**
   * Resolves the pending key's own `{ isEmpty, run }` out of `actions` (built fresh by the
   * caller, every call) and runs it -- UNLESS there is no pending key, or its field is
   * currently empty, in which case this is a no-op: nothing is sent. A second call while a
   * previous one is still in flight is also a no-op (the shared `createRetryGuard`).
   */
  retry: <T>(actions: Readonly<Record<K, PendingRetryAction<T>>>) => Promise<void>;
}

export function createPendingRetry<K extends string>(): PendingRetry<K> {
  let pending: K | null = null;
  const guard = createRetryGuard();
  return {
    set(key) {
      pending = key;
    },
    clear() {
      pending = null;
    },
    current() {
      return pending;
    },
    async retry(actions) {
      await guard.run(async () => {
        if (pending === null) return;
        const action = actions[pending];
        if (!action || action.isEmpty()) return;
        await action.run();
      });
    },
  };
}
