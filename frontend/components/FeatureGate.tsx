"use client";

// CSR-after-guard for a rollout-gated page. This repo
// has no Next.js `middleware.ts` -- every page guard runs in the client, same convention
// `app/account/page.tsx`'s own `useEffect` + `me()` check already uses. Wraps a switchable
// feature's page (and its own nav link): while the caller's `/me/features` state is still
// loading, nothing renders (never a flash of the real page before the check completes);
// once loaded, a caller this feature is not `enabled_for_me` for sees the SAME not-found
// content `app/not-found.tsx` renders (never a different "feature disabled" message, which
// would itself leak the feature's existence). The backend route itself is ALSO rollout-
// gated for real (`rag_app.rollout.require_rollout`, a genuine 404) -- this is UI
// convenience layered on top of real enforcement, never a substitute for it.
import Link from "next/link";
import { type ReactNode, useEffect, useState } from "react";

import NotFoundVault from "@/components/NotFoundVault";
import { meFeatures } from "@/lib/features.ts";
import { resolveFeatureGateState } from "@/lib/featureGate.ts";
import type { MeFeaturesResponse } from "@/lib/features.ts";
import {
  BACK_TO_LOGIN_HREF,
  BACK_TO_LOGIN_LABEL,
  NOT_FOUND_BODY,
  NOT_FOUND_CODE,
  NOT_FOUND_HEADING,
  NOT_FOUND_LABEL,
} from "@/lib/notFoundContent";

interface FeatureGateProps {
  featureId: string;
  children: ReactNode;
}

export default function FeatureGate({ featureId, children }: FeatureGateProps) {
  const [response, setResponse] = useState<MeFeaturesResponse | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    meFeatures()
      .then((res) => {
        if (!cancelled) setResponse(res);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [featureId]);

  const state = resolveFeatureGateState(featureId, response, failed);
  if (state === "loading") return null;
  if (state === "visible") return <>{children}</>;

  return (
    <main
      data-testid="feature-gate-not-found"
      className="mx-auto flex min-h-screen max-w-3xl flex-col items-center justify-center gap-6 px-4 py-10"
    >
      <NotFoundVault />

      <section
        aria-labelledby="feature-gate-not-found-heading"
        className="flex max-w-[60ch] flex-col items-center gap-4 text-center"
      >
        <div className="flex flex-col items-center gap-1.5">
          <b className="text-[clamp(56px,12vw,96px)] leading-none tracking-[0.12em] text-vault-amber">
            {NOT_FOUND_CODE}
          </b>
          <span className="text-[clamp(13px,2vw,16px)] uppercase tracking-[0.32em] text-vault-steel">
            {NOT_FOUND_LABEL}
          </span>
        </div>

        <h1
          id="feature-gate-not-found-heading"
          className="text-balance text-[clamp(20px,3.6vw,28px)] tracking-[0.08em] text-vault-steel-light"
        >
          {NOT_FOUND_HEADING}
        </h1>

        <p className="text-sm leading-relaxed text-vault-steel">{NOT_FOUND_BODY}</p>

        <Link
          href={BACK_TO_LOGIN_HREF}
          className="border border-vault-amber px-6 py-2.5 text-xs uppercase tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-vault-amber"
        >
          {BACK_TO_LOGIN_LABEL}
        </Link>
      </section>
    </main>
  );
}
