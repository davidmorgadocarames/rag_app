"use client";

// T15.19.1 (block dsar-export): "Export my data" (GDPR/UK GDPR arts. 15 + 20). No mockup
// exists for this screen (follow-mockup-exactly rule: "if a screen has no mockup, keep the
// existing account-page style and say so") -- kept in the SAME CSR-after-middleware-guard
// convention and vault-steel/border styling as /account, /account/security and
// /account/sessions. Dormant (X13): these three routes do not exist in the normal shape until
// a reviewed promotion flips the backend's own registration to "launched" -- this page is
// unreachable in prod until then, same as the feature itself.
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useRef, useState } from "react";

import WakeBanner from "@/components/WakeBanner";
import {
  ApiError,
  isForcedPasswordChangeError,
  isMfaEnrollmentRequiredError,
  isMfaVerificationRequiredError,
  me,
  mfaStepUp,
} from "@/lib/api";
import {
  type DataExportOut,
  dataExportDownloadUrl,
  dataExportStatus,
  requestDataExport,
} from "@/lib/api/dataExport";
import { createRetryGuard } from "@/lib/retryGuard";
import { useWakeState } from "@/lib/useWakeState";
import { WakeUpError } from "@/lib/wakeUp";

type Stage = "loading" | "noMfa" | "ready";

export default function AccountExportPage() {
  const router = useRouter();
  const [stage, setStage] = useState<Stage>("loading");
  const [stepUpCode, setStepUpCode] = useState("");
  const [exportStatus, setExportStatus] = useState<DataExportOut | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Single-use step-up code, same wake-first shape as the other MFA pages.
  const wake = useWakeState();
  const retryGuardRef = useRef(createRetryGuard());
  const [retrying, setRetrying] = useState(false);
  const [busy, setBusy] = useState(false);

  function handleError(err: unknown) {
    if (isForcedPasswordChangeError(err)) {
      router.replace("/change-password");
      return;
    }
    // T15.24.1: an unenrolled session goes to the forced enrolment flow; one that has not
    // yet verified THIS login goes back to /login.
    if (isMfaEnrollmentRequiredError(err)) {
      router.replace("/account/security");
      return;
    }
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

  async function refreshStatus() {
    try {
      setExportStatus(await dataExportStatus());
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setExportStatus(null); // no export has been requested yet -- not an error
        return;
      }
      handleError(err);
    }
  }

  useEffect(() => {
    me()
      .then((info) => {
        setStage(info.mfa_enabled ? "ready" : "noMfa");
        if (info.mfa_enabled) void refreshStatus();
      })
      .catch(() => router.replace("/login"));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- refreshStatus/handleError are stable enough here
  }, [router]);

  async function stepUpAndRequest() {
    setBusy(true);
    setError(null);
    try {
      await mfaStepUp(stepUpCode, { onWaking: wake.onWaking, onRecovered: wake.onRecovered });
      wake.reset();
      setStepUpCode("");
      setExportStatus(await requestDataExport());
    } catch (err) {
      if (err instanceof WakeUpError) {
        // The probe never proved the backend awake -- the step-up code was never sent, so it
        // is still valid; keep it typed in, just show the failed/Retry banner.
        wake.onFailed();
        return;
      }
      handleError(err);
    } finally {
      setBusy(false);
    }
  }

  async function onStepUpAndRequest(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    await stepUpAndRequest();
  }

  async function onRetryWake() {
    await retryGuardRef.current.run(async () => {
      setRetrying(true);
      try {
        await stepUpAndRequest();
      } finally {
        setRetrying(false);
      }
    });
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">Export my data</h1>
      <p className="text-sm text-vault-steel">
        Download a copy of your account data (GDPR/UK GDPR arts. 15 and 20): profile,
        conversations, and your own security history. A fresh code from your authenticator
        app is required, and you can request one export every 24 hours. The link is never
        e-mailed -- it only ever appears here, for 15 minutes, and works once.
      </p>

      {error && <p className="text-sm text-vault-danger-text">{error}</p>}
      <WakeBanner state={wake.state} onRetry={() => void onRetryWake()} retrying={retrying} />

      {stage === "loading" && <p className="text-sm text-vault-steel">Loading…</p>}

      {stage === "noMfa" && (
        <div className="border border-vault-danger p-4">
          <p className="text-sm text-vault-danger-text">
            Two-factor authentication is not enabled on this account. Enable it before
            requesting an export.
          </p>
          <a
            href="/account/security"
            className="mt-3 inline-block w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light"
          >
            Two-factor authentication
          </a>
        </div>
      )}

      {stage === "ready" && (
        <>
          <form
            onSubmit={onStepUpAndRequest}
            className="flex flex-col gap-3 border border-vault-steel-dark p-4"
          >
            <label className="text-sm text-vault-steel-light">
              Enter your authenticator code to request a new export:
              <input
                value={stepUpCode}
                onChange={(e) => setStepUpCode(e.target.value)}
                className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright disabled:opacity-40"
            >
              Request export
            </button>
          </form>

          {exportStatus && (
            <div className="flex flex-col gap-2 border border-vault-steel-dark p-4" data-testid="export-status">
              <p className="text-sm text-vault-steel-light">Status: {exportStatus.status}</p>
              {exportStatus.error && (
                <p className="text-sm text-vault-danger-text">Error: {exportStatus.error}</p>
              )}
              {exportStatus.download_token ? (
                <a
                  href={dataExportDownloadUrl(exportStatus.download_token)}
                  className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
                >
                  Download
                </a>
              ) : (
                exportStatus.status === "done" && (
                  <p className="text-sm text-vault-steel">
                    This export has already been downloaded or its link has expired.
                  </p>
                )
              )}
              <button
                type="button"
                onClick={() => void refreshStatus()}
                className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light"
              >
                Refresh status
              </button>
            </div>
          )}
        </>
      )}
    </main>
  );
}
