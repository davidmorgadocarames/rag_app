// T15.11.3 (15-H-containers): proves the server-only guard each bff*.ts module added at its
// own top level (see bffConfig.ts's own comment for the full reasoning) actually throws when
// the module is evaluated in a browser-like environment.
//
// DA-15-H-containers-5: ES modules evaluate their dependencies FIRST, so a plain
// `window = {}` + `import("./bffProxy.ts")` rejects with bffRoutesFeatures.ts's error and would
// stay green even if bffProxy.ts lost its own guard. Each module is therefore probed ALONE:
// it is imported under a unique `?serverOnlyProbe=` URL (a fresh module instance, even if
// another test already loaded it), and `window` is a getter that is defined only while that
// probe URL is on the call stack -- its dependencies (plain URLs) see no `window` and load
// normally, so the rejection can only come from the probed module's own guard, matched by
// its own module-specific message.

import assert from "node:assert/strict";
import { test } from "node:test";

const MODULES = ["bffConfig.ts", "bffProxy.ts", "bffRoutes.ts", "bffRoutesFeatures.ts"];
const PROBE = "serverOnlyProbe=";

for (const name of MODULES) {
  test(`${name} refuses to load in a browser-like environment (its own guard)`, async () => {
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      get: () => ((new Error().stack ?? "").includes(PROBE) ? {} : undefined),
    });
    try {
      await assert.rejects(
        () => import(`./${name}?${PROBE}${name}`),
        new RegExp(`^Error: ${name.replace(".", "\\.")} is server-only`),
      );
    } finally {
      delete (globalThis as { window?: unknown }).window;
    }
  });
}

test("the same modules load normally without a window (server side)", async () => {
  for (const name of MODULES) {
    await import(`./${name}`);
  }
});
