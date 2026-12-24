// T15.5.2 (Next 16 upgrade): `next lint` was removed in Next 16 -- the ESLint CLI now reads
// this flat config directly (`npm run lint` -> `eslint .`). `eslint-config-next@16` ships its
// `core-web-vitals` preset as a ready flat-config array (no FlatCompat/legacy-shim needed, since
// we never used anything beyond that single preset in the old `.eslintrc.json`).
import nextCoreWebVitals from "eslint-config-next/core-web-vitals";

/** @type {import('eslint').Linter.Config[]} */
const eslintConfig = [
  {
    ignores: [
      ".next/**",
      "node_modules/**",
      "playwright-report/**",
      "test-results/**",
      "next-env.d.ts",
    ],
  },
  ...nextCoreWebVitals,
  // Client-side output-rendering hardening (DEC-215 c): fail the build if any future renderer
  // reaches for `dangerouslySetInnerHTML` or a literal `javascript:` string instead of
  // `SafeAssistantOutput.tsx`/`lib/safeAssistantOutput.ts`. `react/no-danger` is provided by
  // the `react` plugin `nextCoreWebVitals` already registers for every `.{js,jsx,ts,tsx}` file
  // above; `no-script-url` is an ESLint core rule, always available.
  {
    rules: {
      "react/no-danger": "error",
      "no-script-url": "error",
    },
  },
];

export default eslintConfig;
