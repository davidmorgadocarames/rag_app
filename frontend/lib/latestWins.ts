// FE-M2 (bugs-now, 2026-12-23): a "last call wins" guard for an async operation that can be
// started again before an earlier call has resolved (`ChatPage.selectConversation`: two quick
// sidebar clicks fire two `getConversation` requests with no cancellation, and the slower one
// can resolve LAST -- the screen then ends on whichever response arrived last over the wire,
// not on the conversation the user actually clicked last).
//
// `start()` is called synchronously, before the `await`, exactly like `retryGuard.ts`'s own
// in-flight flag; the token it returns is only ever "current" until the NEXT `start()` call,
// regardless of how long either call takes to resolve -- so a caller's `.then`/`catch` can
// simply check `isCurrent(token)` before applying its result and silently drop a stale one.
//
// Plain TypeScript, no DOM/React imports, so `node --test` exercises the real logic.

export interface LatestWinsGuard {
  /** Starts a new attempt, invalidating whichever token was current before. */
  start: () => number;
  /** True only for the token returned by the MOST RECENT `start()` call. */
  isCurrent: (token: number) => boolean;
}

export function createLatestWinsGuard(): LatestWinsGuard {
  let current = 0;
  return {
    start: () => {
      current += 1;
      return current;
    },
    isCurrent: (token: number) => token === current,
  };
}
