# Dependency vulnerability remediation policy

ASVS V15.1.1 (a documented, risk-based remediation time frame for vulnerable third-party
components) and V15.2.1 (continuously checking every component is still within its time
frame). The enforcement already existed before this policy was written — see
"What the gate already checks" below — this document adds the one missing piece: a written
severity-to-days SLA, and a new gate check that holds every exception to it.

## Fix first; an exception is the backstop

An `audit-exceptions.toml` entry is **not** the default response to a new CVE. The default
response is to fix the dependency — bump the lock file to a patched version (see
`deps-cve-transformers`, which bumped `transformers` to 5.25.0 for CVE-2026-145808 with no
exception entry at all: the smallest lockfile update, same convention as `dep-semver`). An
exception exists only for the genuine backstop case: no fixed version exists yet, or the only
available fix is itself too risky to take immediately. Reach for the version bump before the
exceptions file.

## Severity-to-lifetime SLA (DEC-156)

When a dependency genuinely needs an exception, its maximum lifetime (`expires - added`) is
bounded by the advisory's own severity:

| Severity | Max `expires - added` |
|---|---|
| critical | 7 days |
| high | 30 days |
| medium | 90 days |
| low | 180 days |

These bound the exception's *total planned lifetime*, not "time since the advisory was
published" — an exception can (and for anything above `low` risk, should) be written with an
`expires` well inside its severity's limit; the limit is the ceiling, not a target.

Severity source: the advisory's own reported severity (pip-audit/npm audit/OSV responses carry
a CVSS severity where available). The person writing the exception transcribes it into the new
`severity` field by hand — the same manual-entry trust model `reason` and `expires` already
use. `dependency_audit.py` does not auto-derive severity from the OSV/pip-audit JSON: not every
advisory source reliably exposes a normalized severity, so automatic lookup would silently
under- or over-state risk; a human reads the advisory and writes the severity down.

## The `added` field

`added` is a new required TOML key, written by hand at exception-creation time (same
manual-entry model as `expires`/`reason`/`severity` — there is no automated "when was this
file first edited" mechanism in this project, and deriving it from git history would make the
check depend on git state at evaluation time, which `dependency_audit.py` otherwise never
does). Both `added` and `expires` must be TOML dates (`YYYY-MM-DD`); a missing or malformed
`added`/`severity` is a load error, the same shape as a missing `advisory`/`package`/`reason`.

## What the gate already checks (unchanged by this policy)

`dependency_audit.py`'s `evaluate()` already:

- fails on **any** finding that matches no exception (fix it or add a dated entry), and
- fails on **any** exception whose `expires` date is in the past, even if the advisory is no
  longer reported — an exception cannot be forgotten.

This policy adds one more `evaluate()` check: for every exception, `expires - added` must not
exceed the table above for that exception's `severity` — an exception can be written with a
valid, not-yet-expired `expires` and still fail the gate if its total planned lifetime exceeds
what its own severity is allowed.

## Status today

`audit-exceptions.toml` has zero live `[[exception]]` entries as of this policy (2026-12-22):
every entry that used to exist was closed by a version bump (see the file's own header
comments). The severity-SLA check above is therefore validated against fixtures in
`backend/tests/test_devtools.py`, not a real entry — the first real exception added after this
policy should be deliberately checked against `severity`/`added` by whoever reviews it.
