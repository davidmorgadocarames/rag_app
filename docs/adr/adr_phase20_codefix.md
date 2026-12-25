# ADR phase 20 — Code fix: safe code input handling (block 20-A2, sub-phase 20.1)

- **Status:** Done (dormant). `rag_app.codefix.input` validates, redacts and wraps a pasted
  code snippet; no route, task or MCP tool imports it yet (dormant-code rule), but its security
  controls are fully active and tested.
- **Branch:** `blk/20-A2`.
- **Related:** `rag_app.guardrails.wrap_untrusted` (reused for the untrusted wrapping),
  `rag_app.crypto` (per-user encryption reused for storage), `backend/eval/code_golden_set.json`
  (its `hardcoded_secrets` fixtures).

## Context

A user pastes code into the code-fix feature. That text can carry live credentials (hard-coded
API keys, connection strings, private keys) and instruction-like comments aimed at the model.
Before the snippet is stored, logged, sent to the LLM or run in the sandbox it must be size
limited, its language guessed, every secret redacted (and the user told), and it must be
wrapped as untrusted data.

## Decision

- **Limits:** empty input and anything over 20,000 characters / 1,000 lines is rejected
  (`CodeInputError` with a machine-readable `reason`). A trailing newline does not count as an
  extra line. The limits apply to the text as pasted, before redaction; a placeholder can be
  longer than the value it replaces, so the redacted text can slightly exceed 20,000 characters
  and the prompt builder (fix agent) has to budget for that.
- **Language:** a heuristic pre-fills the selector (`python` / `javascript`, the two languages
  of the golden set); an explicit user choice always wins; ambiguous input defaults to Python.
- **Secret detection + redaction:** two detectors, and every finding of either one is replaced
  by a `[REDACTED:<category>]` placeholder (union of findings):
  1. **`detect-secrets` (Yelp, PyPI, Apache-2.0, pinned `1.5.0`, hash-locked in
     `requirements.lock.txt`)** — the primary detector. It brings what hand-written rules cannot:
     Shannon-entropy plugins (base64 and hex strings with no recognisable name or prefix) and
     about two dozen other plugins (vendor tokens, keywords, private keys, basic auth). It is
     called **in-process on the text** through its ad-hoc `scan_line` API, one line at a
     time — no temporary file with the user's code is written.
  2. **Named-shape regex rules** in `codefix/input/secrets.py` as a complement (AWS key IDs,
     PEM private-key blocks, JWTs, GitHub/Slack/Google tokens, credentials in a connection
     string, `NAME = "value"` where the name reads as a credential, including compound names
     such as `AWS_SECRET_ACCESS_KEY` / `jwtSigningKey`). They run first because a PEM block
     spans several lines and has to be removed as one unit, while detect-secrets is line-based
     and only flags its header line.

  The pipeline returns only the redacted snippet, the category names (never a matched value)
  and a user-facing warning when anything was redacted.
- **Untrusted wrapping:** the redacted snippet is wrapped under `PASTED CODE SNIPPET` with the
  same delimiter-escaping and instruction-hierarchy rule as every other untrusted input, so a
  comment such as "ignore previous instructions" or a forged closing delimiter is inert text.
- **Storage:** only the redacted snippet is ever encrypted and stored, with the user's own key
  (`rag_app.crypto`), on a conversation/artifact row — so the existing per-user crypto-shredding
  erasure already purges it.

### Why the library and not only our own rules

A first iteration used only the regex rules, avoiding a new runtime dependency. It was replaced
because the plan names `detect-secrets` and because regexes miss the most common real leak in
pasted code: an opaque random value assigned to an innocuous name (`seed = "<40 hex chars>"`).
The entropy plugins catch exactly that (a regression test plants such a value, built at
runtime, and fails on the regex-only version). The library is mature, widely used as a
pre-commit hook, pure Python and adds only `requests` (already used by dev tooling),
`urllib3` and `charset-normalizer` to the runtime image; no pinned version changed.

## Consequences and self-reported boundaries

- **No network at scan time.** detect-secrets has an optional "verify" step that calls the
  vendor's API with the candidate secret. It only runs when its verification filter is
  configured; `redact_secrets` explicitly disables that filter on every scan, and a test fails if
  any socket connection is attempted during redaction, or if `verify()` is reached even with
  the filter switched on in the scan settings. Importing the library still imports `requests`
  (unused here).
- **An allowlist pragma never suppresses redaction.** detect-secrets drops every finding on a
  line that carries `pragma: allowlist secret` (a default filter, for repositories that mark
  accepted test values). In this feature that comment is part of the untrusted paste, so the
  filter is disabled for every scan.
- **Unquoted search on every line.** In ad-hoc mode an entropy plugin only tries its unquoted
  search when its quoted search returned nothing, so a harmless quoted token on the same line
  (`call("prod")  # key <base64>`) hid an unquoted secret. `redact_secrets` runs the unquoted
  search on every line itself, with the same `entropy_limit`. This raises over-redaction a
  little (an unquoted random-looking token is now redacted on lines that also contain a quoted
  string — the same behaviour lines without quotes already had).
- **Overlapping findings.** When a detect-secrets finding overlaps a placeholder left by a shape
  rule, the placeholder is kept and every other part of that value is redacted.
- **Private-key blocks.** Any `-----BEGIN <words> PRIVATE KEY-----` label is matched (RSA, EC,
  OPENSSH, ENCRYPTED, `PGP PRIVATE KEY BLOCK`). A BEGIN line with no END line (truncated
  paste) is redacted to the end of the snippet, so any code after it is lost to the fix agent.
- **Global settings, serialised.** detect-secrets keeps its plugin/filter settings in
  process-global state; scans are serialised by a module lock. Pasted snippets are small
  (≤ 20,000 chars), so contention is negligible, but two simultaneous redactions do not run in
  parallel.
- **Ad-hoc API quirk.** `scan_line` also reports high-entropy candidates *below* the plugin's
  limit (to explain why they were not flagged). Those are dropped with the plugin's own
  `entropy_limit` — the same cut-off a normal file scan applies — otherwise ordinary
  identifiers would be redacted. A library upgrade that changes this behaviour is caught by the
  "ordinary code is not redacted" test.
- **Over-redaction is accepted.** Entropy detection also flags non-secret random-looking
  literals (hashes, checksums, test vectors, long base64 blobs). They are redacted too; the fix
  agent sees a placeholder instead. Under-redaction is the worse failure for this feature.
- **Under-redaction remains possible.** A low-entropy secret with a neutral name (`x = "summer"`)
  is not detected by either detector. The user-facing warning only appears when something was
  found, so it is not a guarantee that nothing sensitive remains.
- **Logging.** detect-secrets has its own `detect-secrets` logger (level ERROR by default); a
  test raises it to DEBUG and checks no planted secret reaches any log record.
- **Dormant.** Nothing calls `prepare_code_input` yet; later sub-phases (fix agent, sandbox,
  storage/UI) route input through it.
