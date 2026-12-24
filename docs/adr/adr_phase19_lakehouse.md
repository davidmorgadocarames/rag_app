# ADR phase 19 — Lakehouse: source catalogue + bronze layer

- **Status:** In progress. Source catalogue, own-venv project scaffold and bronze Delta
  tables with their Dagster assets/definitions and the `lakehouse` gate step are done; the
  silver/gold layers are a later phase of work.
- **Related:** `lakehouse/README.md` (design + self-reported boundaries, kept alongside
  the code); `docs/corpus/SOURCES.md` (the catalogue itself); `docs/DEFINITION_OF_DONE.md`
  (the `lakehouse` gate step's own description).

## Context

Phase 19 adds CWE, CAPEC, CISA KEV and NVD to the security-standards corpus at scale,
alongside the OWASP documents the project already fetches. These sources are an order of
magnitude bigger than the curated OWASP corpus and update on a different cadence (NVD/KEV
daily, CWE/CAPEC a few times a year) — ingesting them straight into the same pipeline that
feeds the live corpus would conflate "what did upstream serve on a given day" (history) with
"what the app currently answers from" (the active corpus version), which Postgres's
`corpus_versions.active` already owns. A separate bronze/silver/gold lakehouse keeps that
history layer out of the request path entirely.

## Decision

**Bronze is history/audit only.** Nothing under `lakehouse/` is ever read by the app at
request time, and nothing here decides which corpus version is active — only a later,
human-reviewed promotion (a manually-triggered load into the live corpus, a later phase of
work) moves anything from this lakehouse into what the app actually serves.

**The allow-list is enforced at THREE points, not two.** `lakehouse.catalogue.get_source()`
rejects any `source_id` outside the catalogue (fetchers can only read a cataloged source),
and every catalogue row's `personal_data` field must be the literal string `"none"` (checked
at load time) — the five rejected categories (CVs, e-mail drafts, uploads, conversations,
traces, images) can never enter this store. The Dagster asset factories (`lakehouse.assets.
make_bronze_asset`/`make_nvd_asset`/`make_owasp_family_asset`) call `get_source()` again, at
DEFINITION-LOAD time: an asset for an unknown `source_id` fails to even load, not just to
materialize. Neither of those two points checks the actual URL an OWASP-family item fetches,
though — that URL comes from Dagster RUN CONFIG at materialization time, not from the fixed
catalogue, so it is untrusted input even once the `source_id` itself is known-good. The third
point, `fetchers.fetch_owasp_family`, validates every item's URL before any network request:
scheme must be `https`, no userinfo, no IP-literal host, and the host must exactly match
`OWASP_ALLOWED_HOST` (`raw.githubusercontent.com`, the only host the real corpus fetcher ever
builds a URL for) — a lookalike/subdomain host, an `http://` downgrade or an embedded
credential are all refused outright (`UntrustedManifestItemUrl`). The request itself disables
redirects, so a 3xx response is never followed onto a different host either
(`RedirectRefused`).

**Append-only with sha256-keyed idempotency, not a dedup-on-write overwrite — and safe under
concurrent writers.** `lakehouse.bronze.append_bronze` appends one row per fetched payload,
but skips a payload whose sha256 is unchanged from the latest known row for the same URL —
fetching the same upstream document twice yields one row; a genuine upstream change always
appends a new row, so the table stays a full, append-only history. The read-latest/decide/
write sequence is a check-then-act, and Delta's own optimistic-concurrency commit protocol
does not prevent two overlapping writers from each independently deciding "no row yet" and
each appending the same unchanged payload (appending is commutative at the Delta level, so
both commits simply land as two distinct versions — no conflict is ever raised). The whole
critical section is instead serialised per `table_uri` with a real OS file lock
(`filelock.FileLock`) rather than relying on a Delta commit-conflict retry: a lock is simpler
to reason about and test than depending on exactly how the pinned store's commit semantics
behave under contention, which is unproven for the real S3 store (the same TF55 evidence gap
already recorded). This only serialises writers on the same host; real multi-host safety
still depends on the store's own conditional-PUT support or a single-concurrent-run Dagster
queue, exactly as already documented.

**Public rate limits get backoff, never a crash.** NVD and CISA both rate-limit (403/429);
`lakehouse.fetchers._get_with_backoff` retries with exponential backoff instead of raising
on the first rate-limited response, honouring a `Retry-After` response header (seconds or
HTTP-date form, capped at 120 seconds) when the server sends one, and only raises
`FetchFailed` once the retry budget is exhausted. NVD stays keyless by default — an optional
API key, if the user typed one into their own local `.env`, is sent as a request header but
is never written to a log line (a fetch failure's own log message names only the URL and
HTTP status).

**The re-fetch dry run's hash wording.** `data/corpus_manifest.json`/
`data/corpus_manifest_extended.json` carry no hash field at all (their fields are `slug,
url, filename, kind, title, version, effective_date, category_rank, notes,
downloaded_bytes, status` [+ `pinned_ref, rejected_fields`]) — a literal "hashes match the
corpus manifest" check could not be built against that shape. The `lakehouse` gate step
instead re-fetches every OWASP-family manifest item over the network and compares ITS OWN
sha256 against the sha256 of the LOCAL raw file the same manifest item already points to
(`data/raw_md*/<filename>`, keyed by slug) — a drift check between what is committed locally
and what upstream serves today, never a manifest format change. Zero compared items is
always a FAIL: a missing manifest or raw file must never look like "nothing to check". The
git-ignored extended manifest is copied in from the main checkout first when a throwaway
worktree does not have it.

**NVD's CWE filter is run-config, not auto-derived.** `make_nvd_asset`'s config takes a
plain list of CWE ids a human supplies when starting a run — this does not wire an automatic
"read the CWEs already in the corpus" step (that needs a real, typed CWE table to read from,
which does not exist yet); shipping that auto-derivation here would be scope nothing asked
for yet.

## Self-reported boundaries (written alongside the design)

- **The dry run needs the lakehouse store to be set up first.** The gate step port-forwards
  to the real lakehouse S3 store and will FAIL until the user has sealed the lakehouse
  identity and created the bucket (a boundary `lakehouse/README.md` already records from the
  scaffold work) — this is expected on a fresh checkout, not a defect in the step.
- **Bronze payloads are stored inline, not offloaded to a large-object path.** CWE's ~15 MB
  zip and NVD's larger JSON pages are a size risk; this stores the raw payload bytes directly
  in the Delta table (the simplest correct shape for the volumes involved) rather than adding
  an object-store-plus-key indirection nothing asked for. Revisit if a real payload size
  turns out to strain the lakehouse store's PVC.
- **Local-dev-only, nothing dormant in the app-feature sense.** `lakehouse` is a
  `--k8s`-only gate step, never part of `--fast`/`--full`/CI, and never touches Azure. There
  is no app route or job to mount at all, so the dormant-code rule does not apply here — the
  KEV/NVD refresh schedule exists in code but is `DefaultScheduleStatus.STOPPED`, only ever
  turned on by a human running Dagster locally.
