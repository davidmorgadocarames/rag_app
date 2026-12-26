"use client";

// The admin "Models" section: a read-only list of the models currently offered to users --
// the same `GET /models` call the chat picker itself uses (id + label only; provider,
// per-model limits and the evaluation result live only in the reviewed catalogue file
// today, never served over any admin route, so there is nothing here yet to edit). No
// mockup exists for this section (the same precedent the Switches/Accounts/Audit sections
// already set): reuses their card/table shape rather than inventing a new one.
//
// Retiring one of these models is already possible today, from the Switches section
// ("Models" category, "Retire a model") -- this panel links there instead of duplicating
// that control with no new backend behind it.
//
// Self-gating, not a feature switch: `GET /models` is dormant on the backend today, so a
// failed call here just means "nothing to show yet" -- see ModelPicker.tsx's own header
// comment for the same reasoning.

import { useEffect, useState } from "react";

import { listModels, type ModelSummary } from "@/lib/api/models";
import { modelsPanelMessage } from "@/lib/adminModels";

export default function ModelsPanel() {
  const [models, setModels] = useState<ModelSummary[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    listModels()
      .then((result) => {
        if (!cancelled) setModels(result);
      })
      .catch(() => {
        if (!cancelled) setModels([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <section
      data-testid="admin-models-panel"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">MODELS</h2>
      <p className="text-xs text-vault-text-muted">{modelsPanelMessage(models)}</p>
      {models && models.length > 0 && (
        <table className="w-full text-left text-xs text-vault-steel-light">
          <thead>
            <tr className="text-vault-text-muted">
              <th className="py-1 font-normal">Id</th>
              <th className="py-1 font-normal">Label</th>
            </tr>
          </thead>
          <tbody>
            {models.map((m) => (
              <tr key={m.id} data-testid={`model-row-${m.id}`} className="border-t border-vault-line">
                <td className="py-1 font-mono">{m.id}</td>
                <td className="py-1">{m.label}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="text-xs text-vault-text-muted">
        To retire a model, use the Switches section (Models category, &ldquo;Retire a
        model&rdquo;).
      </p>
    </section>
  );
}
