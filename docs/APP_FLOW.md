# App Flow — SecRAG

This maps the user journey: the screens, what each does, what happens on each action, and which page
comes next.

> **Companion:** [`docs/FEATURE_MAP.md`](FEATURE_MAP.md) is the per-feature index generated from the
> feature registry (`backend/src/rag_app/features.py`) and this file: for any one feature it lists the
> page/prerequisites/steps/observable result/key files and which `frontend/e2e/*.spec.ts` file(s) cover
> it, plus how to re-verify it with `scripts/dev/verify.sh <feature-id>`.

## 1. Screen map

```
Landing (/)  — static vault-door hero + "Inside the vault" corpus explainer
  ├─▶ Register (/register?invite=…) ─▶ Login (/login)   [DEC-072 = D1, demo mode only — §2.1]
  ├─▶ Login (/login) ─────────────────────────────────▶ Chat (/chat)
  ├─▶ Login (/login) ─▶ Forgot password (/forgot-password) ─▶ Reset (/reset) ─▶ Login (/login)
  └─▶ (public) About / docs links

Chat (/chat)              [authenticated]
  ├─ ask a question ─▶ answer with citations  OR  abstention
  ├─▶ History (/history)
  └─▶ Account (/account) ─▶ Delete my data (confirm) ─▶ Landing

Change password (/change-password)  [authenticated, must_change_password set — T15.9.5]
  └─ every other authenticated page redirects here until a new password is set, or
     "Sign out instead"

Admin dashboard (/admin)  [authenticated, role=admin, MFA set on the session]
  ├─ overview + feature cards + banner alerts (erasure/lockout/probe/email/daily-cap)
  ├─▶ Latency / Security / Quality panels (read-only, "now" on Azure — R6-4)
  ├─▶ Erasure panel ─▶ Purge now / Retry / Erase an account (DEBT-002)
  ├─▶ Audit panel (read-only security audit log, T15.3.6)
  ├─▶ Accounts panel ─▶ Create user / Create, copy, revoke invite (DEC-072, T15.9.5)
  └─▶ Defence lab tab (local only, LAB_ENABLED — absent, not just hidden, elsewhere)
```

## 2. Flows

### 2.1 Sign up — closed, by invitation or admin-created only (DEC-072 = E1 + D1, T15.9.1-6)

There is **no open public sign-up page any more** — `POST /auth/register` always refuses
unless it carries a valid, unredeemed, unrevoked, unexpired `invite` token AND the
deployment's `AUTH_MODE` is `invite` (T15.10.3/DEC-078: renamed from `demo`). Both
`enterprise` (E1) and `invite` (D1) without a usable invite give the SAME generic 403, never
distinguishing the two modes or a real address from
a fake one by response or timing (F3/F11, user enumeration — DEC-072's own extension of it).
There are exactly two ways into the app:

**(a) Enterprise mode (E1) — an administrator creates the account.** The admin opens
**`/admin`**'s **Accounts** panel, enters an email under **Create a user**, and submits. The
backend creates the row with no usable password and `must_change_password = true`, and
e-mails a one-time set-password link (reusing the password-reset token machinery, 72 h
TTL) — or, if no SMTP server is configured at all, shows the raw link once in the admin's
own browser instead, with a copy button and a "you will not be able to see this link again"
note (never stored client-side). The new user opens that link → **`/reset?token=…`** (the
SAME page `/forgot-password` already uses) → sets a password → **`/login`**. Who may be
given an account is entirely the deploying organisation's own decision — there is no
built-in domain allow-list.

**(b) Demo mode (D1) — a one-time invite link.** The admin's Accounts panel also offers
**Create an invite** (default 72 h, max 7 days); the raw register link
(`/register?invite=<token>`) is shown once, the same way, and is never e-mailed (it is
handed to the intended visitor however the operator chooses). Opening that link renders
**`/register`** with a real sign-up form (email + password); with no `invite` in the URL at
all, the SAME page shows a neutral "Registration is by invitation. Ask an administrator for
an invite link." message instead, with **no form** — a visitor cannot tell "enterprise
mode" from "demo mode, no link issued yet" from this screen either. On submit, the token is
redeemed exactly once (a reused/expired/revoked one gets the same generic 403 as closed
signup); a brand-new account's row is created (`email_verified = false`) and a verification
email is sent to it — **no session is opened**, same as every registration outcome always
behaved; the UI shows the generic response and a link back to `/login`.

The scrubbed email of an ERASED account is free again at once: re-registering (either way
above) it right after an erasure creates a genuinely new account (D-ER). The global daily
new-account cap (`NEW_ACCOUNT_DAILY_CAP`) counts every successful creation from both paths.

### 2.2 Verify email

1. User clicks the emailed link → **`/verify?token=…`** (a GET: it only renders the page,
   never consumes the token — a mail scanner pre-fetching it can do no harm).
2. The page's own **Verify email** button issues `POST /auth/verify` with the token in the
   body. The server validates it (unexpired, unused) → sets `email_verified = true`,
   consumes the token.
3. A link to **`/login`** appears on success. Invalid/expired token → an error message.
   **Resend verification** is reachable two ways, both posting the email (never an
   authenticated session, T12.4.4) and showing the same generic response either way:
   `/account`, once signed in (`ENV=dev` only — `ENV=prod` blocks login before verification,
   so there is no session to reach it with); or directly on `/login`, which offers it the
   moment a sign-in attempt fails with "email not verified" — the only UI path left once
   nothing has a session yet.

### 2.3 Login

1. User opens **`/login`**: the **vault door** fills the screen (idles with a periodic "clic"). This is
   a purely visual layer — the auth logic below is unchanged.
2. User presses **ABRIR** → the wheel spins, the bolts retract, the view zooms into the vault, and a
   minimal **access panel** (email + password, ENTER) fades in, plus a plain "Need access?" link to
   **`/register`** (§2.1 — DEC-072: no inline open-registration form here any more) and "Forgot
   password?". With `prefers-reduced-motion`, ABRIR reveals the panel immediately (no spin/zoom).
3. User enters credentials. On **ENTER**:
   - Server checks **login rate limit** (token bucket) for the IP/account.
   - Verifies argon2 hash; requires `email_verified = true`.
   - Success → creates a server-side **session** and sets the `__Host-secrag_session`
     cookie (`HttpOnly`, `Secure`, `SameSite=Lax`) plus the readable
     `__Host-secrag_csrf` cookie the browser echoes back as `X-CSRF-Token` on every later
     state-changing request (Phase 12a, TRD §8.1) → redirect to **`/chat`**. The response
     body still carries a JWT for the **pre-BFF rollback frontend** (the current,
     BFF-fronted frontend strips it before the browser ever sees it).
   - Failure → generic error (no user enumeration); increment `login_attempts`.

### 2.3b Forgot / reset password (T12.4.6)

1. **`/login`**'s "Forgot password?" link opens **`/forgot-password`** — an email field and
   a **Send reset link** button.
2. `POST /auth/forgot-password` — **generic response whatever the outcome** (no account, an
   unverified account, or a real reset email sent), the same enumeration-safe discipline as
   sign up (F3/F11): "If that address has an account, you'll receive a password reset
   email." A live, verified account gets a real reset link; any other address gets a
   harmless "no account uses this address" notice instead — the caller cannot tell which.
3. User clicks the emailed link → **`/reset?token=…`** (a GET: it only renders the page,
   never consumes the token — same pre-fetch-safety reasoning as `/verify`).
4. The page's own **Set new password** button issues `POST /auth/reset` with the token and
   the new password in the body. The server validates the token (unexpired, unused, hashed
   single-use, 30-minute TTL) and the password policy against the token's REAL owner, then
   consumes it atomically (X10): sets the new password hash, **revokes every session** of the
   account and **clears any login lockout**.
5. A link to **`/login`** appears on success. Invalid/expired/already-used token → an error
   message; the token is NOT consumed by a rejected password (the user can retry with the
   same link).

### 2.3c Forced password change (T15.9.2/T15.9.5)

1. While an account's `must_change_password` flag is set, every authenticated route except
   `/auth/logout`/`/auth/change-password`/the MFA-enrol routes refuses with a 403 — every
   protected page redirects to **`/change-password`** instead of showing that error: the
   one true server-rendered page (`/admin`) redirects server-side, every client-rendered
   page (`/chat`, `/account*`) redirects on the next API call that hits the same 403.
2. **`/change-password`** needs no token — the session cookie + CSRF header are the proof.
   On **Set new password**: `POST /auth/change-password` sets the new hash, clears the
   flag, and (same "logout everywhere" discipline as `/reset`) revokes every session
   including this one → the page shows the server's own confirmation and a link to
   `/login`. "Sign out instead" is always available too.
3. **Self-reported boundary:** today's only account-creation path that sets this flag (an
   admin-created account, §2.1(a)) already clears it in the SAME step that first makes the
   account usable (`/reset`'s own consume) — so this screen is reachable, generic,
   defence-in-depth infrastructure, not yet exercised end to end by any real flow in this
   phase. See `docs/adr/adr_phase15_security_advanced.md`'s 15-G1/15-G3 sections.

### 2.4 Ask a question (core loop)

1. On **`/chat`** (a message thread with the input pinned at the bottom), the user types a question and
   presses **Send** (Enter; Shift+Enter for a newline). Requires auth → redirects to `/login` otherwise.
2. Client → `POST /api/chat/stream` (relative; the request never leaves the frontend's own
   origin). The Next.js **BFF** route handler forwards it to the backend, carrying the
   session cookie and a `X-CSRF-Token` header it read back from the readable CSRF cookie, and
   adds a **signed client-IP header** derived from `X-Forwarded-For` so backend rate limits
   key on the real caller, not the shared Azure address (TRD §8.1). The BFF streams the
   response body through unbuffered, so the SSE events below still arrive progressively. The
   pre-BFF rollback frontend used to call the backend directly with a Bearer token; that
   path was removed entirely in 12b (T12.5.3) — the cookie, via the BFF, is the only way to
   authenticate now. Server:
   - Applies the **per-user rate limit / quota** (cost-aware). Over limit → 429.
   - Checks the **global daily answer cap** (`DAILY_ANSWER_CAP` answers per UTC day for all
     users together — a cost guard for the public demo; 150 by default). The answer is
     counted **before** any LLM call, after the user's data key is known to unwrap. Once the
     cap is reached the stream sends the `conversation` event and one `error` event
     (`daily_cap_reached`, "SecRAG has reached its daily answer limit … come back after
     midnight UTC") and stores nothing (the legacy, non-streaming `POST /chat` and its own
     synchronous `429`/`Retry-After` shape were removed, guardrail-fix-1, T15.21.5 — `/chat/
     stream` is the only chat entry point now). An EXACT greeting/thanks/farewell (fast path)
     is exempt from the cap (14-B2-fix, TRD §6.2) — a typo'd greeting or any router-classified
     chit-chat turn still counts, since T14.2.2 even a chit-chat reply is a small real LLM
     call, not a free canned one.
   - **Understands the message** (TRD §6.2): an EXACT greeting/thanks/farewell (en/es —
     "hello", "hola", "thanks") takes the **fast path** and skips the router only; a typo'd
     greeting ("hol"), a follow-up, an ambiguous or off-topic message all go through the **LLM
     router** instead, which classifies intent/language and rewrites an English standalone
     query. Every reply is in the user's own detected language (D14.1): a chit-chat-classified
     message gets a brief, honest, LLM-generated reply (template fallback on failure) — no
     retrieval, no citations, no abstention. An **ambiguous** message gets a FIXED clarifying
     question instead of the router's own free text — asks, rather than guessing, with a
     static, code-defined example-topics list (guardrail-fix-1, T15.21.2, DEC-118: important
     reply text is code, never an LLM's own wording). An **off-topic** message gets a FIXED,
     polite redirect, never an uncited answer (TRD §6.5) — same reasoning, no LLM call either.
     A misclassified or adversarial router reply can never bypass retrieval/citation: any
     failure degrades to the conservative "security" fallback carrying the user's raw message.
     Every reply (grounded/abstention/chit-chat/off-topic/clarification) also passes through
     one external exit filter (`rag_app.assistant.output_guard`, guardrail-fix-1, T15.21.3/
     T15.21.4) before the user ever sees it — PII redaction, link stripping, a canary-leak
     re-check and a citation-validity check, failing closed to a fixed template on any check's
     failure; chit-chat's own extra check (no URL/digit/security-claim shape) is deterministic,
     so it costs no extra LLM call.
   - **Remembers the conversation** (TRD §6.3, block 14-C1 — `/chat/stream` only, now the one
     and only chat entry point). Before the
     router runs, the server reads this conversation's own bounded summary (topics/entities/
     OWASP edition/open questions) and its last clean turn — never another conversation's,
     even for the same account. After the turn is answered and stored, the summary is updated
     (one more small LLM call) **before** the `done`/`error` event below — best-effort: if that
     update fails or comes back invalid, the OLD summary is kept untouched and the turn is
     unaffected either way.
   - Security and follow-up questions run the grounded RAG pipeline: retrieve → rerank →
     generate → groundedness check. An abstention from that pipeline (no matching source, or
     an ungrounded answer) is now an LLM-phrased, honest reply in the user's own language —
     never the same fixed English sentence for everyone — that may suggest rephrasing or a
     related topic retrieval actually found, but never invents a fact (TRD §6.5).
   - Streams **Server-Sent Events** back. The **first** event is `conversation` with the
     `conversation_id` (the conversation and the user message are stored first, in one
     transaction); then `stage` (classifying/retrieving/reranking/generating/checking) and `token`
     deltas; the stream ends with exactly one `done` (the authoritative answer) or `error` event, both
     carrying the `conversation_id`. A security question ALSO carries a `step` event
     (`{"stage":"retrieving","step":"embed_query","phase":"start"|"end"}`, T13.12.5, DEBT-062):
     the one real sub-step boundary the UI needs — the moment the backend's embedder call
     (the one that wakes Ollama's own scaled-to-zero `bge-m3` replica on a cold start) starts
     and ends. Additive to the contract above: an older/other client simply ignores an
     unrecognised event type.
   - **Visible plan (T14.4.1/T14.4.2, block 14-D2):** the SAME `step` event also carries four
     more steps, each with an optional, human-readable `detail` built only from already-
     classified/derived values (never a prompt): `understood` (every turn — the detected
     intent/language), `searching`/`found_sources` (security/follow-up turns only — the
     English standalone query + detected OWASP edition, then the retrieved chunk count),
     `writing_answer` (right before generation). The chat UI's collapsed-by-default "plan"
     panel renders these as a short, expandable transcript of what the assistant is doing —
     never the system prompt, never raw retrieved text.
   - **Every failure** — data key cannot be unwrapped, storage, embeddings/retrieval, reranking, LLM —
     ends the stream with an `error` event (`code` + user-facing `detail`), never a cut stream. The
     failed turn is stored as an **assistant error marker**, so no conversation holds a user message
     without a reply. When the data key cannot be unwrapped nothing is stored (nothing can be
     encrypted) and the event carries the requested id, or `null` for a new conversation.
   - A client that goes away mid-stream (closed tab, network drop) still gets its turn answered:
     the server stores an `interrupted` error marker. While a stage takes long (e.g. the reranker
     download at a cold start) the server sends an SSE comment `: keep-alive` every 15 s, so no
     proxy cuts the idle connection; the client ignores it.
   - The request's own database session is closed before streaming starts; the pipeline uses its
     own session and ends its read transaction after every event, so no connection stays idle
     in a transaction while the model generates.
3. Response rendering (streamed live):
   - A **stage indicator** shows the current step so the wait is legible.
   - **Answered** → answer text + **citations** (heading, version, effective date) + **token usage** for
     that answer; a **running conversation total** shows in the header.
   - **Abstained** → dignified card ("No reliable source in the corpus") — no fabricated content.
   - **Error** → the assistant bubble shows the error message (also for a stream that breaks without a
     final event); nothing partial is presented as authoritative. The client keeps the
     `conversation_id` from the first event, so the next message continues the same conversation.
   - **Waking up after scale-to-zero** (T13.9.1, DEBT-056, DEC-048): Azure runs every
     Container App with `minReplicas 0`/`cooldownPeriod 300 s`, so a request after ~5 min
     idle hits a cold start. The frontend's shared retry policy (`frontend/lib/wakeUp.ts`)
     classifies a failed BFF/`/api/*` call by what `lib/bffProxy.ts` actually returns: a
     connect-level failure (502 `"upstream unreachable"` — the request provably never
     reached the backend) is **always** retried automatically with bounded backoff, showing
     a "Waking the server up…" banner (`aria-live="polite"`); a BFF timeout (502
     `"upstream timed out"`) or any other pass-through 502/503/504 is ambiguous — the
     request may already be mid-flight — so a chat question or login is **never**
     auto-resubmitted in that case: the banner switches to a Retry button (typed input is
     never lost; one click resends the exact same request exactly once). A real 4xx
     (401/403/404/422/429…) is never treated as waking up. The same mechanism covers login,
     the admin dashboard's data loads, and every other `/api/*` call through
     `lib/api.ts`'s shared `request()`.
   - **Also showing the same banner for a HELD (never refused) cold start** (T13.11.5,
     DEBT-060, 13-J2): the retry policy above only reacts to a FAILED attempt, but a Container
     Apps scale-from-zero does not always fail — the activator can instead just HOLD the
     request (no byte sent back at all) until the replica is ready, so the retry policy never
     fires either. A separate, purely-visual timer (`frontend/lib/pendingWake.ts`) flips the
     SAME `<WakeBanner>` into "waking" if any BFF call (login, chat send/stream, or an admin
     dashboard load) is still pending ~3 s later. For login and the admin dashboard it clears
     the instant the response (or first byte) arrives. No retry, no resend: it never touches
     the network, so a chat question still cannot be duplicated by it. The two mechanisms
     share one banner, never two (a real retry's own "waking"/"failed" state always wins over
     the visual timer).
     If the conversation was deleted elsewhere (404 before streaming), the client drops the id and
     says so; the next message starts a new conversation. Opening a conversation that cannot be
     decrypted (409) shows a clear message and an empty thread instead of a blank view.
   - **The real pipeline, inside that same banner, for chat specifically** (T13.12.5–T13.12.7,
     DEBT-062): unlike login/admin, the chat banner does NOT clear on the first SSE event — it
     stays up for the whole slow pipeline, listing six real steps under its text (done ✓,
     the current one with an elapsed-seconds tick, pending muted): *Backend starting*
     (container + reranker warm-up, shown until the first SSE event of any kind arrives) →
     *Waking the embeddings model* (current exactly while the `step` event above is open) →
     *Retrieving* → *Reranking* → *Generating* → *Checking*. It clears on the **first streamed
     token** instead (or on `done`/`error` for the one path with no tokens at all — an
     abstention with no matching chunks, or a failure) — so a fast, warm turn still never
     shows it (the 3 s timer is long since cancelled by then), while a genuinely slow cold
     start keeps the user informed the whole time instead of going quiet right as the real
     wait begins.
   - **Cold-start warm-up, started earlier still** (T13.13.1/T13.13.2, DEBT-061; narrowed by
     DEC-050/T13.J4-fix): the pipeline above is serial by nature (backend start → classify →
     retrieve → embed) — every cold start used to stack the backend's OWN wake-up on top of
     Ollama's, one after the other. Two nudges remove that stacking, both sharing ONE
     single-flight guard (`rag_app.warmup.trigger_warm_up`, non-blocking, never raises on
     failure — only logged) so neither ever queues a second concurrent embed call behind an
     already-waking Ollama: (1) the API lifespan fires it the moment the backend itself
     finishes starting (same process as the reranker warm-up above); (2) it fires again,
     server-side, after a SUCCESSFUL login or when an authenticated session loads `/chat`
     (the `GET /conversations` call `/chat` already makes on every page load), in case
     Ollama went cold since the backend woke up. `/login` and `/chat` ALSO each send one
     light, rate-limited, unauthenticated `GET /wake` on page load (through the BFF's own
     `/api/wake`, `frontend/lib/wakePing.ts`) — DEC-050: this ping only wakes the BACKEND
     container (reaching it at all already proves that) and no longer triggers the Ollama
     warm-up at all, through its own much tighter rate limit (1 request/60s per key, not the
     generic bucket) — re-triggering the warm-up from an unauthenticated ping let a single
     actor keep Ollama awake indefinitely at a real Azure cost. A caller of `/wake` learns
     nothing beyond "accepted" (always 204) either way.
4. The user + assistant messages are **persisted encrypted** (per-user key). Follow-ups continue the same
   conversation; **New chat** starts a fresh one.

### 2.5 History (sidebar)

1. A **left sidebar** lists the user's conversations (most recent first) with per-conversation token
   totals; titles derive from the first message (or a user-set rename). A conversation that cannot be
   decrypted is listed as "Unreadable conversation" — one bad row never fails the list.
2. **Select** one to load its full thread; **New chat**, inline **rename**, and **delete** are available.
   Deleting a conversation cascades to its messages.

### 2.6 Account & data deletion

1. **`/account`** shows email and account controls. If the email isn't verified, a **Resend
   verification** button posts the account's own email (`POST /auth/resend-verification`,
   T12.4.4: reached by email now, not an authenticated session — a freshly registered
   account has none) and shows the same generic response whatever the outcome. The link
   only ever arrives by email (Mailpit locally), never in any API response, in any
   environment (T12.1.11) — the `/verify` page it points at (`PUBLIC_APP_URL`, T12.4.5) only
   renders on a GET; its own button issues the `POST /auth/verify` that actually consumes
   the token, so a mail scanner pre-fetching the link can never do so.
2. **Delete my data** → confirmation modal ("This is irreversible").
3. On confirm → `DELETE /api/account` → **202 Accepted** (asynchronous erasure, ADR phase 11
   decision 6). One short transaction:
   - **Crypto-shred**: delete the user's wrapped data key — every stored message and title
     is unreadable from that moment.
   - **Scrub** the email and password hash; mark the account deleted (`deleted_at`): the
     current token stops working at once and the email can be registered again.
   - Queue a **tombstone** (`pending`).
4. The page shows the server's message (`ERASURE_ACCEPTED_MESSAGE`: the data in the live
   service is unreadable from now on and the remaining rows go within 24 h; backup copies
   still hold the wrapped key and the email until they are deleted within 14 days; a minimal
   erasure record — random id, dates, status — is kept, its exports for 30 days)
   and signs the user out; **Back to the home page** leads to Landing. If another
   transaction holds the account for more than 2 s, the server answers **503** with
   `Retry-After` and nothing is deleted: the page shows the message, the user stays signed
   in and can try again.
5. The **purger** (hourly Job on Azure, compose `purger` locally) deletes the remaining rows
   in small batches, leaf-first — messages → conversations → verification tokens → password
   reset tokens → sessions → MFA rows → the user row — and marks the tombstone `done`.
   Restores replay the tombstones before reopening.

### 2.7 Admin dashboard (`/admin`, Phase 13)

1. An ordinary user visiting **`/admin`** sees a plain "you do not have access" placeholder
   — never the admin content, never even a flash of it: the SSR shell
   (`app/admin/page.tsx`) does a server-side role + MFA check through the SAME BFF proxy
   every other route uses BEFORE anything admin-shaped is rendered (T13.2.1, no
   client-side decision — T12.3.6 case 5). Tampering with `localStorage`/the DOM before
   visiting has no effect (it is never consulted).
2. An **admin whose session has no MFA step-up yet** sees the same placeholder, with a
   link to **Account security** to enrol/step up. "MFA set" — not "recently set"
   (DA-13-C-5): there is no step-up TTL, only logout/rotation/a fresh session ever clears
   `sessions.mfa_verified_at`.
3. Once in, the **Overview** panel shows registry entry counts by status, the probe-health
   count, and the live-update mode (`sse` locally, `polling` on Azure — server-decided,
   never a frontend build-time flag, TF14); on Azure a note explains every value is "this
   replica's current state only", never a time series (R6-4).
4. **Banner alerts** (T13.5.2, R6-1) sit above every panel, worst-first (red before amber):
   an open erasure request past 24 h (amber past 20 h), a lockout-hit spike, any health
   probe down on a feature that is `expected_here` (DEBT-053; excluding a feature switched
   off here by design — the defence lab locally, or an Azure-only check run off-Azure — but
   NOT one switched on here that is still down), an email send failure, or the daily answer cap
   reached. Empty when nothing is wrong — no banner at all.
5. **Feature cards** list every registry entry (id, phase, status, probe result if any).
   **Latency** shows per-stage p50/p95 from this replica's own histogram. **Security**
   summarises the identity/abuse/browser-security feature group. **Quality** shows the
   last eval run vs baseline/floors — aggregate metrics only, never a per-question
   golden-set text (T13.1.7).
6. **Erasure panel**: every open/closed request (opaque id, age, time left to 24 h,
   status, rows remaining, last purger run) with **Purge now**/**Retry** actions (run the
   batched purger in the background; if the replica scales to zero mid-way the hourly Job
   finishes it) and an **Erase an account** form (email + typed `ERASE` confirmation,
   DEBT-002) — refuses to erase the LAST remaining admin account (409, DEC-033) but allows
   self-erase (documented, consistent with the self-service `DELETE /account` already
   allowing it).
7. **Defence lab tab** (local only, `LAB_ENABLED` — DEC-028): a **Run probes** button
   re-runs every THREAT_MODEL-catalogue probe's own test and shows pass/fail per id, with
   history. With the flag off (always true on Azure) the tab itself is absent — the lab's
   routes are genuinely not mounted, a 404, not a hidden-but-present 403.
8. Live updates: locally the page holds one SSE connection open (snapshot, then a
   heartbeat every few seconds, re-checking auth/role/MFA each tick without resetting the
   idle timer) and shows a banner + prompts a reload if it closes (session expired, role
   lost, MFA lost, idle timeout); on Azure the page polls at a low frequency with a manual
   **Refresh now** button instead (Container Apps internal ingress + scale-to-zero, TF16).
   T13.9.1/DEBT-056: every `/admin/*` GET behind both the first load and the poll/Refresh
   tick is idempotent, so a cold-start-shaped failure here is always retried automatically
   (same banner as §1 above) — the SSR gate (`app/admin/page.tsx`) also no longer shows the
   misleading "you do not have access" message for a cold start, only for a real 4xx.

## 3. Route → auth matrix

| Route | Auth required | Notes |
|-------|---------------|-------|
| `/` | no | Landing |
| `/register`, `/login`, `/verify`, `/reset`, `/forgot-password` | no | `/register` (T15.9.5, DEC-072): shows a form only with a valid-looking `?invite=` in the URL, else a neutral "by invitation" message; `/verify`/`/reset` (T12.4.5/T12.4.6): a GET only renders the page, its own button POSTs the token |
| `/chat`, `/account`, `/change-password` | yes | Redirect to `/login` if not authenticated; `/change-password` (T15.9.5) also requires `must_change_password` to make any sense, but the cookie-presence guard is the same |
| `POST /chat/stream`, `GET/PATCH/DELETE /conversations…` | yes | Chat is rate-limited (cost-aware) and counted against the global daily answer cap. The legacy, non-streaming `POST /chat` was removed (guardrail-fix-1, T15.21.5, DEC-119). |
| `POST /auth/register`, `POST /auth/resend-verification`, `POST /auth/verify`, `POST /auth/forgot-password`, `POST /auth/reset`, `POST /auth/change-password` | no (register: closed, see §2.1); change-password: yes | T12.4.4/T12.4.6/T15.9.1-2: register always refuses without a valid `demo`-mode invite (DEC-072); resend-verification/forgot-password never confirm whether an address already has an account (generic response either way); resend/forgot-password are reached by email, not a session; `change-password` is the one authenticated route a forced-change session can always reach; each is rate-limited per real IP, per recipient and globally (T12.4.8) |
| `DELETE /account` | yes | |
| `GET /me/features` | yes | T15.10.6 (DEC-076): `user:base`; lists only `stage == "launched"` features + each one's current `rollout` state, for UI gating (`frontend/lib/features.ts`) — a dormant/retired feature never appears, not even to a logged-in caller ("no public feature list" extends to "never named here either") |
| `POST /api/csp-report` | no | Unauthenticated, rate-limited by real IP, CSRF-exempt (no session to protect) — the browser's CSP violation reports (Phase 12a, TRD §8.1) |
| `/admin` | yes + role=admin + MFA set on the session | SSR shell proves this server-side before any admin content renders (T13.2.1); an ordinary user or a non-stepped-up admin sees a plain denied placeholder; a forced-change session (T15.9.5) is redirected to `/change-password` instead |
| `GET /admin/features`, `GET /admin/metrics`, `GET /admin/latency`, `GET /admin/eval`, `GET /admin/erasure`, `GET /admin/alerts`, `GET /admin/stream` (local only), `GET /admin/audit/events` | yes + role=admin + MFA set | `admin:read`; read-only, no PII in any response (T13.1.7) |
| `POST /admin/erasure/{id}/purge-now`, `POST /admin/erasure/{id}/retry`, `POST /admin/users/erase`, `POST /admin/users`, `POST /admin/invites`, `GET /admin/invites`, `POST /admin/invites/{id}/revoke` | yes + role=admin + MFA set | `admin:users`; audited (`admin_actions`/`audit_events`); the invite routes are DEC-072 = D1 (T15.9.4/T15.9.5) |
| `GET /admin/lab/runs`, `POST /admin/lab/run` | yes + role=admin + MFA set, **local only** | Absent (404) with `LAB_ENABLED` off or `ENV=prod` — never a 403 (DEC-028) |
| any other page route | no | T13.10.1/T13.10.2 (DEBT-057): Next's App Router renders `app/not-found.tsx` with a real HTTP 404 — never a soft-404 200; `/admin` for a non-admin and any real `/api/...` path are unaffected (they are real routes, see below) |

Every path above the backend actually serves is also on the BFF's explicit allow-list
(`frontend/lib/bffRoutes.ts`) under `/api/...` — a path not listed there is a 404 from the
frontend itself, before it would ever reach the backend. This is a JSON 404 from the BFF's
own catch-all route handler, never the HTML page above.

### 2.8 Unknown route (404)

- Any URL that matches no route (typo, stale link, moved page) renders the custom 404 page
  (T13.10.1, DEBT-057): the ASCII vault door drawn standing ajar (same geometry formula as the
  landing page's closed door, `frontend/lib/vaultGeometry.ts`) with a confused stickman who has
  walked out of it and stopped well clear of the frame, large "404 · room not found", the
  heading "This room isn't in the vault.", one sentence of body text, and **exactly one**
  button: "Back to login" (`/login`).
- Deliberately no echo of the requested path and no other link (e.g. to `/chat`) — an error
  page is attack surface, and the page never even reads the pathname (no
  `usePathname()`/`useSearchParams()`/`headers()`) to make that structurally true, not just a
  UI choice.
- `prefers-reduced-motion`: the art is drawn once and never animates; the art itself is
  `aria-hidden` (decorative), the real content is a plain `<h1>` + paragraph + link, and it
  works down to a ~390px phone width with no horizontal scroll.
- Security headers (CSP etc., §8.1 of the TRD) are present on this response exactly like every
  other page — the per-request CSP nonce comes from the same `proxy.ts` every route goes
  through.

## 4. Key states to design for

- Loading (retrieval/generation in progress), empty (no history yet), abstention, rate-limited (429),
  daily answer cap reached (`daily_cap_reached` / 429 — the bubble shows the server's message),
  unverified-email, erasure accepted (202) or busy (503 + `Retry-After`), unreadable
  conversation (409), and error states — each screen must handle these explicitly.
- Admin dashboard: denied placeholder (no role / no MFA step-up), clean state (no banner
  alerts at all), one or more banner alerts (worst severity first), live connection closed
  (SSE, local — a reload prompt) vs. a manual "Refresh now" (polling, Azure), defence lab
  tab present vs. genuinely absent (`LAB_ENABLED`).
