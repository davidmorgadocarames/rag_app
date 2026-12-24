"use client";

// Admin MFA enrolment + step-up (T12.3.5). CSR only (T12.1.9 "SSR shell + CSR form"
// convention, like /login): the real guard is `proxy.ts` (has-a-cookie, UX only) +
// this page's own 401 handling below, and ultimately the backend (`rag_app.authz`) on
// every call.
//
// QR rendering (DEC-024 = B, phase 2): `components/QrCode.tsx` renders the `otpauth://`
// provisioning URI as an inline SVG, client-side only, no network call -- the secret never
// leaves the browser (not logged, not placed in any URL/query). The raw secret and URI are
// kept visible underneath as a manual-entry fallback for any TOTP app that cannot scan.
//
// T13.7.4/DEBT-051 (DEC-041): a returning account that already has MFA enabled used to see
// the SAME "Start enrolment" button every new session -- re-enrolling wiped the old secret
// and recovery codes with nothing but a session cookie + CSRF token (fixed on the backend
// in 13-F1; this block is the frontend half). Now the page asks `/auth/me` for its OWN
// `mfa_enabled` flag (never a role) and shows ONLY the step-up form for a returning,
// already-enabled account; (re-)enrolling sits behind a separate, explicitly warned
// action whose form sends the current TOTP/recovery code as the backend's new proof.
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useRef, useState } from "react";

import QrCode from "@/components/QrCode";
import WakeBanner from "@/components/WakeBanner";
import {
  ApiError,
  adminPing,
  isForcedPasswordChangeError,
  isMfaVerificationRequiredError,
  me,
  mfaConfirm,
  mfaEnroll,
  mfaStepUp,
} from "@/lib/api";
import { createPendingRetry } from "@/lib/pendingRetry";
import { useWakeState } from "@/lib/useWakeState";
import { WakeUpError } from "@/lib/wakeUp";

type Stage = "loading" | "firstEnroll" | "returning" | "enrolling" | "confirmed";

// DA-15-B2-2: on this page a just-used TOTP code can plausibly be re-entered moments later
// into the NEXT form down (confirm -> step-up right after enrolling, or step-up -> re-enrol
// in the "returning" stage) -- same session, same still-displayed authenticator digits,
// well within the 30s TOTP window. The backend's anti-replay correctly refuses it every
// time; only this hint changes, never the refusal.
const REUSED_CODE_HINT =
  "This code was just used -- wait for the next code in your authenticator app, then try again.";
// Matches the distinct detail api/admin.py's mfa_confirm/mfa_step_up return for exactly
// this case (a code that WAS correct but already claimed) -- safe there because only an
// already-authenticated session with an actually-correct code ever reaches that branch, so
// it adds no guessing signal for an attacker. /account/mfa/enroll's re-enrolment proof keeps
// the generic "invalid code" message on purpose, so onReenroll below shows the same hint
// without needing the backend to tell the cases apart.
const REPLAYED_CODE_DETAIL = "code already used";

export default function AccountSecurityPage() {
  const router = useRouter();
  const [stage, setStage] = useState<Stage>("loading");
  const [secret, setSecret] = useState<string | null>(null);
  const [provisioningUri, setProvisioningUri] = useState<string | null>(null);
  const [confirmCode, setConfirmCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [stepUpCode, setStepUpCode] = useState("");
  const [stepUpMessage, setStepUpMessage] = useState<string | null>(null);
  const [reenrollOpen, setReenrollOpen] = useState(false);
  const [reenrollCode, setReenrollCode] = useState("");
  // T15.24.2 (ASVS V7.5.1, require_fresh_reauth): the backend now demands the account's
  // CURRENT password on enrol/confirm/re-enrol -- one field, entered once, reused for every
  // call this visit needs (a fresh proof each time, same literal password; this is not a
  // one-time token).
  const [currentPassword, setCurrentPassword] = useState("");
  // T13.7.4 (user request 2026-11-17): shown only once this session has actually proven
  // itself against an admin-permissioned route (reuses the existing `/admin/ping`
  // step-up+role gate's pass/fail -- never a new "what is my role" read anywhere).
  const [isAdmin, setIsAdmin] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Single-use MFA calls (enrol/re-enrol/confirm/step-up): only one of the four forms below
  // is ever visible/submittable at a time (the `stage` state machine), so one shared
  // wake/pending-retry pair is enough -- same pattern `app/chat/page.tsx`'s own
  // `onRetryWake`/`lastQuestionRef` uses for a single action, generalised here to four via
  // `createPendingRetry` (`lib/pendingRetry.ts`): it remembers only WHICH action failed, never
  // a closure over its field's value, so editing the field after a failure and before Retry
  // sends the NEW value, never the one that was on screen when the attempt failed.
  const wake = useWakeState();
  const pendingRetry = useRef(createPendingRetry<"firstEnroll" | "reenroll" | "confirm" | "stepUp">()).current;
  const [retrying, setRetrying] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onRetryWake() {
    setRetrying(true);
    try {
      // Each `{ isEmpty, run }` below is built fresh on THIS render, so it reads whatever is
      // on screen right now -- never a snapshot from whichever attempt originally failed.
      await pendingRetry.retry({
        firstEnroll: { isEmpty: () => !currentPassword, run: doStartFirstEnroll },
        reenroll: {
          isEmpty: () => !currentPassword || !reenrollCode.trim(),
          run: doReenroll,
        },
        confirm: { isEmpty: () => !currentPassword || !confirmCode.trim(), run: doConfirm },
        stepUp: { isEmpty: () => !stepUpCode.trim(), run: doStepUp },
      });
    } finally {
      setRetrying(false);
    }
  }

  function handleError(err: unknown) {
    // T15.9.5: a forced-change session goes to /change-password, never /login (it IS
    // authenticated -- it is just blocked everywhere else until it changes its password).
    if (isForcedPasswordChangeError(err)) {
      router.replace("/change-password");
      return;
    }
    // T15.24.1: a session with MFA enabled but not yet verified THIS login (e.g. this page
    // reached directly, without finishing /auth/login/mfa) goes back to /login.
    if (isMfaVerificationRequiredError(err)) {
      router.replace("/login");
      return;
    }
    if (err instanceof ApiError && err.status === 401) {
      router.replace("/login");
      return;
    }
    setError(err instanceof Error ? err.message : "Something went wrong");
  }

  useEffect(() => {
    // Same "CSR re-check" pattern as /account (T12.1.9): the middleware already redirected
    // a visitor with no session cookie at all before this ever renders.
    me()
      .then((info) => setStage(info.mfa_enabled ? "returning" : "firstEnroll"))
      .catch(() => {
        router.replace("/login");
      });
  }, [router]);

  async function probeAdmin() {
    try {
      await adminPing();
      setIsAdmin(true);
    } catch {
      setIsAdmin(false);
    }
  }

  async function doStartFirstEnroll() {
    pendingRetry.clear(); // a fresh attempt starting discards any older pending retry
    setBusy(true);
    setError(null);
    try {
      const res = await mfaEnroll(currentPassword, undefined, {
        onWaking: wake.onWaking,
        onRecovered: wake.onRecovered,
      });
      wake.reset();
      setSecret(res.secret);
      setProvisioningUri(res.provisioning_uri);
      setStage("enrolling");
    } catch (err) {
      if (err instanceof WakeUpError) {
        pendingRetry.set("firstEnroll");
        wake.onFailed();
        return;
      }
      handleError(err);
    } finally {
      setBusy(false);
    }
  }

  async function onStartFirstEnroll() {
    await doStartFirstEnroll();
  }

  async function doReenroll() {
    pendingRetry.clear();
    setBusy(true);
    setError(null);
    try {
      const res = await mfaEnroll(currentPassword, reenrollCode.trim() || undefined, {
        onWaking: wake.onWaking,
        onRecovered: wake.onRecovered,
      });
      wake.reset();
      setSecret(res.secret);
      setProvisioningUri(res.provisioning_uri);
      setReenrollOpen(false);
      setReenrollCode("");
      setStage("enrolling");
    } catch (err) {
      if (err instanceof WakeUpError) {
        // The probe never proved the backend awake -- the re-enrolment code was never sent,
        // so it is still valid; keep it typed in, just show the failed/Retry banner. Retry
        // itself reads the CURRENT `reenrollCode` (lib/pendingRetry.ts), never this attempt's.
        pendingRetry.set("reenroll");
        wake.onFailed();
        return;
      }
      if (err instanceof ApiError && err.status === 403) {
        // DA-15-B2-2: /account/mfa/enroll's re-enrolment proof keeps the generic "invalid
        // code" detail on purpose (no distinct backend signal here) -- this hint covers
        // BOTH "that was wrong" and "that was already used elsewhere (e.g. on the step-up
        // form above)" without creating a guessing oracle.
        setReenrollCode("");
        setError(`That code didn't match, or it was already used. ${REUSED_CODE_HINT}`);
      } else {
        handleError(err);
      }
    } finally {
      setBusy(false);
    }
  }

  async function onReenroll(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    await doReenroll();
  }

  async function doConfirm() {
    pendingRetry.clear();
    setBusy(true);
    setError(null);
    try {
      const res = await mfaConfirm(confirmCode, currentPassword, {
        onWaking: wake.onWaking,
        onRecovered: wake.onRecovered,
      });
      wake.reset();
      setRecoveryCodes(res.recovery_codes);
      setStage("confirmed");
    } catch (err) {
      if (err instanceof WakeUpError) {
        pendingRetry.set("confirm");
        wake.onFailed();
        return;
      }
      if (err instanceof ApiError && err.message === REPLAYED_CODE_DETAIL) {
        setConfirmCode("");
        setError(REUSED_CODE_HINT);
      } else {
        handleError(err);
      }
    } finally {
      setBusy(false);
    }
  }

  async function onConfirm(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    await doConfirm();
  }

  async function doStepUp() {
    pendingRetry.clear();
    setBusy(true);
    setError(null);
    setStepUpMessage(null);
    try {
      const res = await mfaStepUp(stepUpCode, { onWaking: wake.onWaking, onRecovered: wake.onRecovered });
      wake.reset();
      setStepUpMessage(res.detail);
      await probeAdmin();
    } catch (err) {
      if (err instanceof WakeUpError) {
        pendingRetry.set("stepUp");
        wake.onFailed();
        return;
      }
      if (err instanceof ApiError && err.message === REPLAYED_CODE_DETAIL) {
        setStepUpCode("");
        setError(REUSED_CODE_HINT);
      } else {
        handleError(err);
      }
    } finally {
      setBusy(false);
    }
  }

  async function onStepUp(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    await doStepUp();
  }

  const stepUpForm = (
    <form onSubmit={onStepUp} className="flex flex-col gap-3 border border-vault-steel-dark p-4">
      <label className="text-sm text-vault-steel-light">
        Step up this session now (code or a recovery code):
        <input
          value={stepUpCode}
          onChange={(e) => setStepUpCode(e.target.value)}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
        />
      </label>
      <button
        type="submit"
        disabled={busy}
        className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light disabled:opacity-40"
      >
        Step up
      </button>
      {stepUpMessage && <p className="text-sm text-vault-steel">{stepUpMessage}</p>}
    </form>
  );

  const adminPanelLink = isAdmin && (
    <a
      href="/admin"
      className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
    >
      Admin panel
    </a>
  );

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
        Two-factor authentication
      </h1>
      <p className="text-sm text-vault-steel">
        Required for admin routes. Set up a TOTP authenticator app (e.g. a password
        manager&apos;s built-in authenticator) below.
      </p>

      {error && <p className="text-sm text-vault-danger-text">{error}</p>}
      {/* One shared banner for all four single-use calls below -- only one is ever in
          flight at a time (see `pendingRetry`'s own comment above). */}
      <WakeBanner state={wake.state} onRetry={() => void onRetryWake()} retrying={retrying} />

      {stage === "loading" && <p className="text-sm text-vault-steel">Loading…</p>}

      {stage === "firstEnroll" && (
        <>
          {/* T15.24.2 (require_fresh_reauth): proving the CURRENT password before this
              session can start an enrolment -- reused for the confirm step right after. */}
          <label className="text-sm text-vault-steel-light">
            Confirm your current password to continue:
            <input
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
            />
          </label>
          <button
            type="button"
            onClick={onStartFirstEnroll}
            disabled={busy}
            className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light disabled:opacity-40"
          >
            Start enrolment
          </button>
        </>
      )}

      {stage === "returning" && (
        <>
          {stepUpForm}
          {adminPanelLink}

          <div className="border border-vault-danger p-4">
            <p className="text-sm text-vault-danger-text">
              Only replace two-factor authentication if you have lost access to your
              authenticator app or recovery codes. This invalidates your current secret and
              every existing recovery code.
            </p>
            {!reenrollOpen ? (
              <button
                type="button"
                onClick={() => setReenrollOpen(true)}
                className="mt-3 w-fit cursor-pointer border border-vault-danger bg-transparent px-4 py-2 text-sm tracking-[0.1em] text-vault-danger-text transition-colors hover:bg-vault-danger hover:text-vault-bg"
              >
                Replace my two-factor authentication
              </button>
            ) : (
              <form onSubmit={onReenroll} className="mt-3 flex flex-col gap-3">
                {/* T15.24.2 (require_fresh_reauth): the password check added ALONGSIDE the
                    existing current-code check below (DEC-041), never instead of it. */}
                <label className="text-sm text-vault-steel-light">
                  Confirm your current password:
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
                  />
                </label>
                <label className="text-sm text-vault-steel-light">
                  Current 6-digit code or a recovery code:
                  <input
                    value={reenrollCode}
                    onChange={(e) => setReenrollCode(e.target.value)}
                    className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
                  />
                </label>
                <div className="flex gap-2">
                  <button
                    type="submit"
                    disabled={busy}
                    className="cursor-pointer border border-vault-danger bg-transparent px-4 py-2 text-sm tracking-[0.1em] text-vault-danger-text transition-colors hover:bg-vault-danger hover:text-vault-bg disabled:opacity-40"
                  >
                    Confirm and replace
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setReenrollOpen(false);
                      setReenrollCode("");
                    }}
                    className="cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm text-vault-steel transition-colors hover:text-vault-steel-light"
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </div>
        </>
      )}

      {stage === "enrolling" && secret && provisioningUri && (
        <form
          onSubmit={onConfirm}
          className="flex flex-col gap-3 border border-vault-steel-dark p-4"
        >
          <p className="text-sm text-vault-steel-light">
            Scan this QR code with your authenticator app, or enter the secret manually below
            if your app cannot scan.
          </p>
          <div className="flex justify-center bg-white p-2" data-testid="mfa-qr-code">
            <QrCode data={provisioningUri} />
          </div>
          <p className="break-all text-xs text-vault-steel">Secret: {secret}</p>
          <p className="break-all text-xs text-vault-steel">URI: {provisioningUri}</p>
          <label className="text-sm text-vault-steel-light">
            Enter the 6-digit code your app shows:
            <input
              value={confirmCode}
              onChange={(e) => setConfirmCode(e.target.value)}
              maxLength={6}
              className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
            />
          </label>
          <button
            type="submit"
            disabled={busy}
            className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright disabled:opacity-40"
          >
            CONFIRM
          </button>
        </form>
      )}

      {stage === "confirmed" && recoveryCodes && (
        <div className="flex flex-col gap-3 border border-vault-steel-dark p-4">
          <p className="text-sm text-vault-steel-light">
            Two-factor authentication is enabled. Save these single-use recovery codes
            somewhere safe -- they are shown only once:
          </p>
          <ul className="grid grid-cols-2 gap-1 text-xs text-vault-steel">
            {recoveryCodes.map((code) => (
              <li key={code} className="font-mono">
                {code}
              </li>
            ))}
          </ul>

          <form onSubmit={onStepUp} className="mt-2 flex flex-col gap-3">
            <label className="text-sm text-vault-steel-light">
              Step up this session now (code or a recovery code):
              <input
                value={stepUpCode}
                onChange={(e) => setStepUpCode(e.target.value)}
                className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light disabled:opacity-40"
            >
              Step up
            </button>
            {stepUpMessage && <p className="text-sm text-vault-steel">{stepUpMessage}</p>}
          </form>
          {adminPanelLink}
          {/* T15.24.1 (DEC-156 Q1): the forced-enrolment flow's own exit -- a first login
              that just confirmed its enrolment here already satisfies this session's
              login-time MFA proof (rag_app.api.admin.mfa_confirm), so the app is reachable
              right away, no second code entry. */}
          <a
            href="/chat"
            className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
          >
            Continue to the app
          </a>
        </div>
      )}
    </main>
  );
}
