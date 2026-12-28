// T12.1.10: the gate's `e2e` step (--full only) starts the real backend + frontend itself
// (scripts/gate.sh's step_e2e) and passes their base URL here; `webServer` is deliberately
// NOT configured -- this file never starts anything on its own, so a stray `npx playwright
// test` run outside the gate step fails fast on a connection error instead of silently
// spinning up something unexpected.
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  // 90s (was 60s, T12.1.10): `auth.spec.ts`'s real-security-question test (12a-E, DEBT-035)
  // now waits out a genuinely cold Ollama generate call on top of register/login/navigation
  // -- 60s left too little margin once the chat turn alone can legitimately take several
  // seconds (see the `latency` gate step's own p95 numbers).
  timeout: 90_000,
  retries: 0,
  reporter: "list",
  // F103: the gate's single native e2e run shares this one machine with ~78 headless
  // Chromium processes + Ollama. Playwright's own default worker count (~half the CPU
  // cores) pushed load to 50-298 and caused random spec timeouts on specs that pass
  // cleanly 43/43-44/44 when run alone idle. Pinned to a small fixed number so the gate's
  // e2e run no longer competes with itself; overridable via PLAYWRIGHT_WORKERS (e.g. for a
  // dedicated CI runner) -- CI (.github/workflows/ci.yml) does not run `e2e` today, only
  // `gate.sh --only <fast steps>`, so this has no effect there yet.
  // DA-tiny-fix-2-1: a non-numeric, zero, negative or non-integer PLAYWRIGHT_WORKERS (e.g. a
  // typo'd env var) must not silently hand Playwright 0/NaN/a negative count -- fall back to
  // the same safe default of 4.
  workers: (() => {
    const n = Number.parseInt(process.env.PLAYWRIGHT_WORKERS ?? "", 10);
    return Number.isInteger(n) && n > 0 ? n : 4;
  })(),
  use: {
    // "localhost", not "127.0.0.1": Next.js's own middleware redirects canonicalise to
    // "localhost" regardless of the actual Host header (see scripts/gate.sh's step_e2e) --
    // visiting "localhost" from the start keeps the browser's origin consistent throughout.
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:18101",
    headless: true,
    // VaultDoor's open-sequence is driven by requestAnimationFrame, which never progressed
    // in a real headless run here (reproduced: the component stayed stuck at "unlocking…"
    // until the test's own 60s timeout, confirmed by the page snapshot) -- rather than
    // masking that with a longer timeout, use the component's OWN existing accessibility
    // affordance (components/VaultDoor.tsx checks prefers-reduced-motion and skips straight
    // to the open state, synchronously, when it matches): deterministic and fast, not a
    // blanket timeout raise.
    reducedMotion: "reduce",
  },
  // DEC-170 (block e2e-fake-llm): the gate's e2e backend runs on the deterministic fake chat
  // provider; only the @real-llm spec talks to the real model. scripts/gate.sh's step_e2e
  // runs the "e2e" project first, then restarts the backend on the real provider and runs
  // `--project real-llm` alone, with one worker (a real model under parallel load is exactly
  // what made the old specs flaky -- F94/F95/F103/F117).
  projects: [
    {
      name: "e2e",
      testIgnore: /real-llm\.spec\.ts$/,
      grepInvert: /@real-llm/,
    },
    {
      name: "real-llm",
      testMatch: /real-llm\.spec\.ts$/,
      grep: /@real-llm/,
      workers: 1,
    },
  ],
});
