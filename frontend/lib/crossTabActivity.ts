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
// header comment). A runtime with no working `BroadcastChannel` (Safari < 15.4, or one that
// throws constructing it in a sandboxed/opaque-origin frame) falls back to `localStorage`'s
// `storage` event instead -- without this fallback, an idle BACKGROUND tab in such a browser
// would still log out the tab the user is actively using in, which is exactly the bug this
// module exists to prevent. Only when neither primitive is available at all does a tab fall
// back to its own local timer alone, exactly like before this module existed.
//
// Plain TypeScript, no Next.js imports; `BroadcastChannel` is a real, built-in global in the
// `node --test` runtime too (two instances of the same channel name within one process
// deliver messages to each other, proven in crossTabActivity.test.ts), so this is tested
// against the REAL API, not a DOM-only mock.

export interface CrossTabActivity {
  /** Tells every OTHER tab "the user is active right now" -- call on every local activity
   * event, alongside the local `IdleWatch.touch()`. Throttled (`NOTIFY_THROTTLE_MS`): a
   * high-frequency event like `scroll` must not post/write on every single firing. */
  notify: () => void;
  /** Runs `onActivity` whenever ANOTHER tab calls `notify()`. Returns an unsubscribe
   * function. Never fires for this same instance's own `notify()` calls. */
  subscribe: (onActivity: () => void) => () => void;
  /** Releases the underlying channel/listener; safe to call more than once. */
  close: () => void;
}

const CHANNEL_NAME = "secrag-idle-activity";
const ACTIVITY_MESSAGE = "activity";
const STORAGE_KEY = "secrag-idle-activity-at";
// `notify()` is called from a `scroll` listener (IdleGuard.tsx), which can fire dozens of
// times a second -- one ping per few seconds is enough to keep every other tab's watch armed,
// so this bounds both the BroadcastChannel traffic and (fallback path) the localStorage writes.
const NOTIFY_THROTTLE_MS = 5_000;

function throttled(fn: () => void): () => void {
  let last = -Infinity; // never equal to a mocked clock starting at epoch 0 in tests
  return () => {
    const now = Date.now();
    if (now - last < NOTIFY_THROTTLE_MS) return;
    last = now;
    fn();
  };
}

function createBroadcastChannelActivity(channelName: string): CrossTabActivity | null {
  if (typeof BroadcastChannel === "undefined") return null;
  let channel: BroadcastChannel;
  try {
    // A sandboxed iframe or an opaque-origin page can throw a SecurityError constructing one
    // even though the global exists -- treated exactly like "no BroadcastChannel in this
    // runtime", never an uncaught throw inside IdleGuard's effect.
    channel = new BroadcastChannel(channelName);
  } catch {
    return null;
  }
  return {
    notify: throttled(() => channel.postMessage(ACTIVITY_MESSAGE)),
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

/** Same contract over `localStorage`'s `storage` event, which a browser fires in every OTHER
 * window/tab sharing the origin (never the one that wrote the key) -- the fallback for a
 * runtime with no working `BroadcastChannel` (e.g. Safari < 15.4). Takes the storage/
 * event-target explicitly so it is testable without a DOM. */
export function createStorageFallbackActivity(
  storage: Pick<Storage, "setItem">,
  target: Pick<typeof window, "addEventListener" | "removeEventListener">,
): CrossTabActivity {
  return {
    notify: throttled(() => {
      try {
        storage.setItem(STORAGE_KEY, String(Date.now()));
      } catch {
        // Safari private-mode quota errors etc. -- same effect as "no other tabs to notify".
      }
    }),
    subscribe(onActivity: () => void): () => void {
      const handler = (event: Event) => {
        if ((event as StorageEvent).key === STORAGE_KEY) onActivity();
      };
      target.addEventListener("storage", handler);
      return () => target.removeEventListener("storage", handler);
    },
    close(): void {
      // Nothing to release here -- the listener is removed by subscribe()'s own unsubscribe.
    },
  };
}

/** `null` only when NEITHER `BroadcastChannel` nor the `localStorage`-fallback's own
 * prerequisites (`window`, `localStorage`) are available -- callers must treat that the same
 * as "no other tabs to coordinate with", not an error. */
export function createCrossTabActivity(
  channelName: string = CHANNEL_NAME,
): CrossTabActivity | null {
  const broadcast = createBroadcastChannelActivity(channelName);
  if (broadcast) return broadcast;
  if (typeof window === "undefined") return null;
  try {
    // Merely reading `localStorage` (even via `typeof`) can throw a SecurityError in a
    // sandboxed/opaque-origin frame or with storage blocked -- exactly the case this
    // fallback exists for, so it must degrade to `null` like "no BroadcastChannel", never
    // let the error escape into IdleGuard's effect.
    if (typeof localStorage === "undefined") return null;
    return createStorageFallbackActivity(localStorage, window);
  } catch {
    return null;
  }
}
