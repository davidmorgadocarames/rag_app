"use client";

// The chat composer's per-conversation model choice. No mockup exists for this control
// (the same "no mockup, reuse the existing style" precedent the admin panels already set):
// placed alongside the header's other small per-conversation affordances (the token count,
// the Admin/Account links), the existing chat look exactly.
//
// Self-gating, not a feature switch: the underlying routes are dormant on the backend
// today, so `listModels`/`getConversationModel` 404 through the BFF in the real, running
// app. This component treats that (and any other failed call) as "nothing to show yet" and
// renders null -- no error banner, no broken control. Once those routes launch, the exact
// same code starts rendering real data with no frontend change at all.
//
// Only shown once a conversation actually exists: there is nothing to attach a model choice
// to before the first message creates one.

import { useEffect, useState } from "react";

import { getConversationModel, listModels, setConversationModel, type ModelSummary } from "@/lib/api/models";

export default function ModelPicker({ conversationId }: { conversationId: string | null }) {
  const [models, setModels] = useState<ModelSummary[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let cancelled = false;
    listModels()
      .then((result) => {
        if (!cancelled) setModels(result);
      })
      .catch(() => {
        if (!cancelled) setModels(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    // No conversation selected yet: the component renders null below regardless (nothing
    // to show `selected` for), so there is nothing to fetch or reset here.
    if (!conversationId) return;
    let cancelled = false;
    getConversationModel(conversationId)
      .then((result) => {
        if (!cancelled) setSelected(result.model_id);
      })
      .catch(() => {
        if (!cancelled) setSelected(null);
      });
    return () => {
      cancelled = true;
    };
  }, [conversationId]);

  if (!conversationId || !models || models.length === 0) return null;

  async function onChange(modelId: string) {
    if (!conversationId) return;
    setSaving(true);
    try {
      const result = await setConversationModel(conversationId, modelId);
      setSelected(result.model_id);
    } catch {
      // Best-effort: an additive control never blocks the chat itself -- the select below
      // simply keeps showing whatever was last confirmed.
    } finally {
      setSaving(false);
    }
  }

  return (
    <label className="flex items-center gap-1 text-xs text-vault-steel-dark">
      Model
      {/* An explicit aria-label, same fix every other <select> wrapped by its own <label>
          in this app already applies: without it, the accessible name is the label's full
          text PLUS every rendered option, concatenated. */}
      <select
        aria-label="Model"
        data-testid="model-picker-select"
        value={selected ?? ""}
        disabled={saving}
        onChange={(e) => void onChange(e.target.value)}
        className="border border-vault-steel-dark bg-transparent px-1 py-0.5 text-xs text-vault-steel-light"
      >
        <option value="" disabled>
          Choose a model…
        </option>
        {models.map((m) => (
          <option key={m.id} value={m.id}>
            {m.label}
          </option>
        ))}
      </select>
    </label>
  );
}
