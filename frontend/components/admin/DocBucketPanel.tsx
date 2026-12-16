"use client";

// T17.3b.6 (block docgen-bucket, dormant/X13): the admin "Doc bucket" section -- look up one
// account's document-request token buckets (web + mcp, independent) and edit their
// capacity/refill limits. No mockup exists for this section (same no-mockup precedent
// SwitchesPanel.tsx/AccountsPanel.tsx already set): reuses their exact
// card/table/form/confirm shapes rather than inventing a new style.
//
// Dormant (X13): `AdminDashboard.tsx`'s own `SECTION_DEFS` marks this section
// `stage: "dormant"` -- it is filtered out of the nav entirely unless `previewAll`, same as
// the existing `dummy-feature` entry. The backend routes this panel calls are themselves
// registered `stage="dormant"` (404 in the normal shape) -- there is no real account-type
// signal (`21-B`) and no document-generation consumer yet, so this is reachable only in a
// preview/review build, never product traffic.

import { useState } from "react";

import { ApiError } from "@/lib/api";
import {
  type DocBucketChannel,
  type DocBucketOut,
  adminDocBucketGet,
  adminDocBucketSet,
} from "@/lib/api/docBucket";

const CHANNELS: DocBucketChannel[] = ["web", "mcp"];

const STEP_UP_MESSAGE =
  "Admin routes require a fresh two-factor step-up. Verify again in Account security, then retry.";

function stepUpAwareMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return STEP_UP_MESSAGE;
    return err.message;
  }
  return "Something went wrong.";
}

function ErrorLine({ error }: { error: string | null }) {
  if (!error) return null;
  return <p className="text-xs text-vault-danger-text">{error}</p>;
}

function formatNextToken(iso: string | null): string {
  if (!iso) return "full";
  return new Date(iso).toLocaleString();
}

/** One channel's current status + its own capacity/refill_seconds edit form. */
function ChannelCard({
  userId,
  bucket,
  onChanged,
}: {
  userId: string;
  bucket: DocBucketOut;
  onChanged: () => void;
}) {
  const [capacity, setCapacity] = useState(String(bucket.capacity));
  const [refillSeconds, setRefillSeconds] = useState(String(bucket.refill_seconds));
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await adminDocBucketSet(userId, bucket.channel, {
        capacity: Number(capacity),
        refill_seconds: Number(refillSeconds),
      });
      onChanged();
    } catch (err) {
      setError(stepUpAwareMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      data-testid={`doc-bucket-channel-${bucket.channel}`}
      className="flex flex-col gap-2 border border-vault-line p-3"
    >
      <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">
        {bucket.channel.toUpperCase()}
      </h3>
      <p className="text-xs text-vault-text-muted">
        {bucket.tokens_available} / {bucket.capacity} tokens available
        {!bucket.exists && " (default, never used yet)"}
      </p>
      <p className="text-xs text-vault-text-muted">Next token: {formatNextToken(bucket.next_token_at)}</p>
      <form onSubmit={onSubmit} className="flex flex-col gap-2">
        <label className="text-xs text-vault-text-muted">
          Capacity
          <input
            type="number"
            min={0}
            value={capacity}
            onChange={(e) => setCapacity(e.target.value)}
            className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
          />
        </label>
        <label className="text-xs text-vault-text-muted">
          Refill every (seconds)
          <input
            type="number"
            min={1}
            value={refillSeconds}
            onChange={(e) => setRefillSeconds(e.target.value)}
            className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
          />
        </label>
        <button
          type="submit"
          disabled={submitting}
          className="w-fit cursor-pointer border border-vault-amber px-3 py-1 text-xs tracking-[0.1em] text-vault-amber disabled:opacity-50"
        >
          Save limits
        </button>
        <ErrorLine error={error} />
      </form>
    </div>
  );
}

export default function DocBucketPanel() {
  const [userId, setUserId] = useState("");
  const [buckets, setBuckets] = useState<Record<DocBucketChannel, DocBucketOut> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    if (!userId.trim()) return;
    setError(null);
    setLoading(true);
    try {
      const result = await adminDocBucketGet(userId.trim());
      const byChannel = Object.fromEntries(
        result.buckets.map((b) => [b.channel, b]),
      ) as Record<DocBucketChannel, DocBucketOut>;
      setBuckets(byChannel);
    } catch (err) {
      setBuckets(null);
      setError(stepUpAwareMessage(err));
    } finally {
      setLoading(false);
    }
  }

  return (
    <section
      data-testid="admin-doc-bucket-panel"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">DOC BUCKET</h2>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void load();
        }}
        className="flex flex-wrap items-end gap-2"
      >
        <label className="text-xs text-vault-text-muted">
          Account id
          <input
            type="text"
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            className="mt-1 w-72 border border-vault-steel-dark bg-transparent px-2 py-1 font-mono text-vault-steel-light"
          />
        </label>
        <button
          type="submit"
          disabled={loading || !userId.trim()}
          className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel disabled:opacity-50"
        >
          {loading ? "Loading…" : "Look up"}
        </button>
      </form>
      <ErrorLine error={error} />

      {buckets && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {CHANNELS.map((channel) => (
            <ChannelCard
              key={channel}
              userId={userId.trim()}
              bucket={buckets[channel]}
              onChanged={() => void load()}
            />
          ))}
        </div>
      )}
    </section>
  );
}
