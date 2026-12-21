// T15.11.3 (15-H-containers): proves the server-only guard each bff*.ts module added at its
// own top level (see bffConfig.ts's own comment for the full reasoning) actually throws when
// the module is evaluated in a browser-like environment. Every other *.test.ts file in this
// directory imports these modules STATICALLY with no `window` global defined (a plain
// `node --test` process), so this is the one place that constructs the failure case --
// `globalThis.window` is set BEFORE each dynamic `import()` below, and each module must be
// imported here for the first time in this process (a module already cached from an earlier,
// window-less import would silently skip its own top-level code on a second import).

import assert from "node:assert/strict";
import { test } from "node:test";

const MODULES = ["./bffConfig.ts", "./bffProxy.ts", "./bffRoutes.ts", "./bffRoutesFeatures.ts"];

for (const specifier of MODULES) {
  test(`${specifier} refuses to load in a browser-like environment`, async () => {
    (globalThis as { window?: unknown }).window = {};
    try {
      await assert.rejects(() => import(specifier), /is server-only/);
    } finally {
      delete (globalThis as { window?: unknown }).window;
    }
  });
}
