// Pure, DOM-free logic behind the admin "Models" section (the same C5 extraction pattern
// as adminAudit.ts/adminSwitches.ts/adminKpi.ts etc. -- this repo's only unit-test
// convention, `node --test`, no component-rendering harness exists).

import type { ModelSummary } from "./api/models.ts";

/** The panel's one status line -- `null` while the list is still loading, an empty list
 * once it loaded but nothing is currently offered, or a count otherwise. Never infers
 * anything the backend did not actually say (an empty list and "still loading" look
 * different on purpose). */
export function modelsPanelMessage(models: readonly ModelSummary[] | null): string {
  if (models === null) return "Loading…";
  if (models.length === 0) return "No models are currently offered to users.";
  return `${models.length} model${models.length === 1 ? "" : "s"} currently offered to users.`;
}
