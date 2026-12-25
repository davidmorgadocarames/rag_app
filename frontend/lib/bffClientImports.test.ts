// T15.11.3 (15-H-containers, DA-15-H-containers-4): build-time half of the bff*.ts
// server-only guard. The `typeof window` throw in each bff module only fires in the browser
// at run time -- by then the module (its constants, the upstream allow-list) is already in
// the client bundle. This test fails the gate (`npm test` in step_frontend) as soon as any
// "use client" file reaches a bff module, directly or through other app modules, so the
// mistake is caught before `next build` ever ships it. Plain node, no new dependency (the
// npm `server-only` package would break `node --test`, which imports these modules
// directly). `import type`/`export type` lines are skipped: TypeScript erases them, so they
// never put code into a bundle.

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const FRONTEND_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SKIP_DIRS = new Set(["node_modules", ".next", "e2e", "test-results", "playwright-report"]);
const USE_CLIENT = /^(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*["']use client["']/;
const STATIC_FROM = /^\s*(?:import|export)\s+(?!type\b)[^;]*?\bfrom\s+["']([^"']+)["']/gm;
const SIDE_EFFECT = /^\s*import\s+["']([^"']+)["']/gm;
const DYNAMIC = /\bimport\(\s*["']([^"']+)["']\s*\)/g;
const BFF_MODULE = /(^|\/)lib\/bff[^/]*\.tsx?$/;

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...sourceFiles(full));
    else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

function resolveImport(root: string, fromFile: string, spec: string): string | null {
  let base: string;
  if (spec.startsWith("@/")) base = join(root, spec.slice(2));
  else if (spec.startsWith("./") || spec.startsWith("../")) base = resolve(dirname(fromFile), spec);
  else return null; // a package import -- not app code
  for (const candidate of [base, `${base}.ts`, `${base}.tsx`, join(base, "index.ts"), join(base, "index.tsx")]) {
    try {
      if (statSync(candidate).isFile()) return candidate;
    } catch {
      // not this candidate
    }
  }
  return null;
}

function importsOf(root: string, file: string): string[] {
  const text = readFileSync(file, "utf8");
  const specs = [...text.matchAll(STATIC_FROM), ...text.matchAll(SIDE_EFFECT), ...text.matchAll(DYNAMIC)].map(
    (m) => m[1],
  );
  return specs.map((s) => resolveImport(root, file, s)).filter((f): f is string => f !== null);
}

/** Every "use client" file that reaches a lib/bff* module, with the import chain. */
function clientBffViolations(root: string): string[] {
  const violations: string[] = [];
  for (const entry of sourceFiles(root)) {
    if (!USE_CLIENT.test(readFileSync(entry, "utf8"))) continue;
    const seen = new Set<string>([entry]);
    const queue: string[][] = [[entry]];
    while (queue.length > 0) {
      const chain = queue.shift() as string[];
      for (const next of importsOf(root, chain[chain.length - 1])) {
        if (seen.has(next)) continue;
        seen.add(next);
        const nextChain = [...chain, next];
        if (BFF_MODULE.test(relative(root, next).split("\\").join("/"))) {
          violations.push(nextChain.map((f) => relative(root, f)).join(" -> "));
        } else {
          queue.push(nextChain);
        }
      }
    }
  }
  return violations;
}

test("no \"use client\" file reaches a server-only lib/bff* module", () => {
  assert.deepEqual(clientBffViolations(FRONTEND_ROOT), []);
});

test("the walker catches a direct and a transitive client import, and ignores type-only ones", () => {
  const root = mkdtempSync(join(tmpdir(), "bff-client-imports-"));
  mkdirSync(join(root, "lib"));
  mkdirSync(join(root, "components"));
  writeFileSync(join(root, "lib", "bffConfig.ts"), "export const x = 1;\n");
  writeFileSync(join(root, "lib", "helper.ts"), 'import { x } from "./bffConfig";\nexport const y = x;\n');
  writeFileSync(
    join(root, "components", "Direct.tsx"),
    '// header\n"use client";\nimport {\n  x,\n} from "@/lib/bffConfig";\nexport const D = x;\n',
  );
  writeFileSync(join(root, "components", "Transitive.tsx"), '"use client";\nimport { y } from "../lib/helper";\n');
  writeFileSync(join(root, "components", "TypeOnly.tsx"), '"use client";\nimport type { x } from "@/lib/bffConfig";\n');
  writeFileSync(join(root, "components", "Server.tsx"), 'import { x } from "@/lib/bffConfig";\n');
  assert.deepEqual(clientBffViolations(root).sort(), [
    join("components", "Direct.tsx") + " -> " + join("lib", "bffConfig.ts"),
    join("components", "Transitive.tsx") + " -> " + join("lib", "helper.ts") + " -> " + join("lib", "bffConfig.ts"),
  ]);
});
