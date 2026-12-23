// FE-M5 (bugs-now, 2026-12-23): coordinates the idle-timeout watch (`lib/idleTimer.ts`)
// across every tab/window sharing the one session cookie. Before this fix each tab armed
// its own 15-minute watch fed only by ITS OWN `mousedown`/`keydown`/`scroll`/`touchstart` --
// an idle tab (e.g. a chat page left open in the background) would call `POST /auth/logout`
// after 15 minutes even while the user was actively working in another tab, killing the
// server-side session both tabs shared.
//
// `BroadcastChannel` is a same-origin, cross-tab message bus with no server round trip and
// no state of its own to leak or desync -- this is a per-viewer UX convenience only (the
// real security boundary stays the server's own `idle_expires_at`, see IdleGuard.tsx's own
// header comment); a tab that never receives a ping (an ancient browser with no
// `BroadcastChannel`, or one opened before any other activity happened) still falls back to
// its own local timer exactly like before this fix, never less safe than today.
//
// Plain TypeScript, no Next.js imports; `BroadcastChannel` is a real, built-in global in the
// `node --test` runtime too (two instances of the same channel name within one process
// deliver messages to each other, proven in crossTabActivity.test.ts), so this is tested
// against the REAL API, not a DOM-only mock.

export interface CrossTabActivity {
  /** Tells every OTHER tab "the user is active right now" -- call on every local activity
   * event, alongside the local `IdleWatch.touch()`. */
  notify: () => void;
  /** Runs `onActivity` whenever ANOTHER tab calls `notify()`. Returns an unsubscribe
   * function. Never fires for this same instance's own `notify()` calls. */
  subscribe: (onActivity: () => void) => () => void;
  /** Releases the underlying channel; safe to call more than once. */
  close: () => void;
}

const CHANNEL_NAME = "secrag-idle-activity";
const ACTIVITY_MESSAGE = "activity";

/** `null` (never a stub object) when `BroadcastChannel` does not exist in this runtime --
 * callers must treat that the same as "no other tabs to coordinate with", not an error. */
export function createCrossTabActivity(
  channelName: string = CHANNEL_NAME,
): CrossTabActivity | null {
  if (typeof BroadcastChannel === "undefined") return null;
  const channel = new BroadcastChannel(channelName);
  return {
    notify(): void {
      channel.postMessage(ACTIVITY_MESSAGE);
    },
    subscribe(onActivity: () => void): () => void {
      const handler = (event: MessageEvent) => {
        if (event.data === ACTIVITY_MESSAGE) onActivity();
      };
      channel.addEventListener("message", handler);
      return () => channel.removeEventListener("message", handler);
    },
    close(): void {
      channel.close();
    },
  };
}
