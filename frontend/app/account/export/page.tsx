"use client";

// T15.19.1 (block dsar-export): "Export my data" (GDPR/UK GDPR arts. 15 + 20). No mockup
// exists for this screen (follow-mockup-exactly rule: "if a screen has no mockup, keep the
// existing account-page style and say so") -- kept in the SAME CSR-after-middleware-guard
// convention and vault-steel/border styling as /account, /account/security and
// /account/sessions. Dormant (X13): these three routes do not exist in the normal shape until
// a reviewed promotion flips the backend's own registration to "launched" -- hardened by block
// sec-dsar-export (FE-L2): the page itself now mirrors that SAME `stage` gate (`PAGE_STAGE`
// below) instead of relying only on its API calls 404ing -- `notFound()` renders the real
// vault 404 page (app/not-found.tsx) with a real HTTP 404 whenever the feature is not mounted,
// exactly as if the backend router never existed. There is no live `previewAll` wiring from a
// real request into this frontend today (see this block's ADR "self-reported boundaries"), so
// `PAGE_STAGE` is checked with no previewAll argument -- same convention as
// `rag_app.api.features.data_export`'s own `register_router(..., stage="dormant")` call site:
// a future, reviewed promotion flips this ONE constant to "launched".
import { notFound, useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";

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
  dataExportStatus,
  downloadDataExport,
  requestDataExport,
} from "@/lib/api/dataExport";
import { isMounted, type Stage } from "@/lib/stage";

const PAGE_STAGE: Stage = "dormant";

type ViewState = "loading" | "noMfa" | "ready";

export default function AccountExportPage() {
  if (!isMounted(PAGE_STAGE)) {
    notFound();
  }

  const router = useRouter();
  const [state, setState] = useState<ViewState>("loading");
  const [stepUpCode, setStepUpCode] = useState("");
  const [exportStatus, setExportStatus] = useState<DataExportOut | null>(null);
  const [downloadCode, setDownloadCode] = useState("");
  const [justDownloaded, setJustDownloaded] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
      setJustDownloaded(false);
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
        setState(info.mfa_enabled ? "ready" : "noMfa");
        if (info.mfa_enabled) void refreshStatus();
      })
      .catch(() => router.replace("/login"));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- refreshStatus/handleError are stable enough here
  }, [router]);

  async function onStepUpAndRequest(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    try {
      await mfaStepUp(stepUpCode);
      setStepUpCode("");
      setJustDownloaded(false);
      setExportStatus(await requestDataExport());
    } catch (err) {
      handleError(err);
    }
  }

  // P10 part 1-3 (block sec-dsar-export): the download now needs a fresh one-time code,
  // claimed at download time -- no more token URL. A failure (wrong code, wrong session,
  // expired) shows the backend's own generic message inline; the SAME code can be retried
  // if the failure was not the code's own fault (see rag_app.api.data_export's docstring).
  async function onDownload(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    if (!exportStatus) return;
    try {
      const blob = await downloadDataExport(exportStatus.id, downloadCode);
      setDownloadCode("");
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `secrag-export-${new Date().toISOString().slice(0, 10)}.zip`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setJustDownloaded(true);
    } catch (err) {
      handleError(err);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">Export my data</h1>
      <p className="text-sm text-vault-steel">
        Download a copy of your account data (GDPR/UK GDPR arts. 15 and 20): profile,
        conversations, and your own security history. A fresh code from your authenticator
        app is required both to request an export and to download it, and you can request one
        export every 24 hours. The file is never e-mailed -- it only ever appears here, for 15
        minutes, and downloads once.
      </p>

      {error && <p className="text-sm text-vault-danger-text">{error}</p>}

      {state === "loading" && <p className="text-sm text-vault-steel">Loading…</p>}

      {state === "noMfa" && (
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

      {state === "ready" && (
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
              className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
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
              {exportStatus.status === "done" && !justDownloaded && (
                <form onSubmit={onDownload} className="flex flex-col gap-3">
                  <label className="text-sm text-vault-steel-light">
                    Enter a fresh authenticator or recovery code to download:
                    <input
                      value={downloadCode}
                      onChange={(e) => setDownloadCode(e.target.value)}
                      className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
                    />
                  </label>
                  <button
                    type="submit"
                    className="w-fit cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
                  >
                    Download
                  </button>
                </form>
              )}
              {justDownloaded && <p className="text-sm text-vault-steel">Downloaded.</p>}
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
