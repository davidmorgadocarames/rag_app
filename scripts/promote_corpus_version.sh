#!/usr/bin/env bash
# Corpus version promotion (T17.pre.3/T17.pre.5, block 17-B): activate a newly-ingested
# corpus version ONLY if the eval gate (old golden sets, v1 + v2) still passes against it --
# "old metrics >= previous baseline" (T17.pre.5). A new corpus version must
# already be ingested first (python -m rag_app.indexing --chunks ... --corpus-version N,
# see docs/corpus/CORPUS_VERSIONS.md "Promotion procedure") -- this script only activates +
# checks + rolls back, it never ingests.
#
#   scripts/promote_corpus_version.sh <new_version> <rollback_version>
#
# Steps (run under the SAME repo-wide lock scripts/gate.sh uses -- DA-17-B-2, block 17-B fix
# round 1 -- so this never races a concurrent gate.sh/with-lock.sh run touching the active
# flag / HNSW index):
#   0. PRE-FLIGHT (T-corpus-eval-process, DEC-151, `corpus-change` skill step 2): fails loud,
#      in seconds, BEFORE touching the active flag at all -- manifests present (F113),
#      v1 slugs subset of v2 (DEC-149), every golden expected_doc(s) resolves in
#      <new_version>, and the eval environment itself (`rag_app.eval.exam_env` +
#      `scripts/ci/check_ollama_num_parallel.sh`, F6: this script used to call
#      `rag_app.eval.gate` directly, skipping both). A pre-flight FAIL refuses to activate
#      at all -- <new_version> is never touched.
#   0b. SHADOW EXAM (skill step 3): runs the eval against <new_version> WITHOUT activating
#       it and writes a per-item diff report vs <rollback_version>'s own last results
#       (`eval/shadow_report.json`) -- for human review before continuing (same "deliberate,
#       reviewed step" discipline as the baseline write below); a failure to even RUN the
#       shadow exam refuses to activate, same as a pre-flight FAIL.
#   1. activates <new_version> (rebuilds the partial HNSW index to match it)
#   2. runs the eval gate (--require-stack) against the now-active <new_version> -- the SAME
#      default golden sets (eval/golden_set.jsonl, eval/golden_set_v2.jsonl) every other gate
#      run uses, so a regression on EXISTING questions against the new corpus is caught
#   3a. PASS -> <new_version> stays active; prints the exact command to write a new baseline
#       for it (NOT run automatically -- writing a baseline is a deliberate, reviewed step,
#       never a side effect of a script a human might re-run)
#   3b. FAIL -> re-activates <rollback_version> (the explicit rollback
#       rag_app.indexing.activate_corpus_version's own docstring describes) and exits
#       non-zero; <new_version>'s chunks stay loaded (nothing is deleted), only inactive;
#       --reject <new_version> keeps it from ever being marked "previously live", so the
#       agent tool compare_corpus_versions keeps refusing it (DA-SAB-1, same for 3c)
#   3c. INTERRUPTED (Ctrl-C / SIGTERM) between step 1 and step 2's verdict -- DA-17-B-2:
#       re-activates <rollback_version> too, since <new_version> would otherwise be left
#       active with NO eval verdict ever recorded for it.
#
# Needs the real stack (Postgres + Ollama) reachable, same as `scripts/gate.sh --only eval
# --require-stack` -- start it first (docker compose up / native ollama serve).
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <new_version> <rollback_version>" >&2
  exit 2
fi
NEW_VERSION="$1"
ROLLBACK_VERSION="$2"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# DA-17-B-2: take the same repo-wide lock scripts/gate.sh/scripts/dev/with-lock.sh use
# BEFORE touching the DB at all -- re-exec exactly once under the lock wrapper (guarded by
# an env var so the re-exec'd process does not re-wrap itself). The trap below is installed
# AFTER this re-exec, inside the process that actually holds the lock, so an interrupt
# during steps 1-2 is caught by the same process running them.
if [ -z "${PROMOTE_CORPUS_VERSION_LOCKED:-}" ]; then
  export PROMOTE_CORPUS_VERSION_LOCKED=1
  exec "$ROOT/scripts/dev/with-lock.sh" "$0" "$NEW_VERSION" "$ROLLBACK_VERSION"
fi

GIT_COMMON="$(cd "$ROOT" && git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || echo "$ROOT/.git")"
MAIN_ROOT="${GATE_MAIN_ROOT:-$(dirname "$GIT_COMMON")}"
VENV="${GATE_VENV:-$MAIN_ROOT/backend/.venv}"
PY="$VENV/bin/python"
export PYTHONPATH="$ROOT/backend/src"

# DA-17-B-2: a SIGINT/SIGTERM between "activate NEW_VERSION" and the eval gate's verdict
# must not leave NEW_VERSION active with no eval verdict ever recorded for it -- roll back
# to ROLLBACK_VERSION the same way an eval FAIL does. Cleared once the eval gate's own
# if/else below has started (it handles FAIL/rollback on its own exit code from then on).
VERDICT_PENDING=1
# shellcheck disable=SC2329  # invoked indirectly by `trap ... INT TERM` below
rollback_on_interrupt() {
  if [ "$VERDICT_PENDING" = 1 ]; then
    echo
    echo "== interrupted: re-activating corpus version $ROLLBACK_VERSION (no eval verdict was ever recorded for version $NEW_VERSION) =="
    (cd "$ROOT/backend" && "$PY" -m rag_app.indexing --activate "$ROLLBACK_VERSION" --reject "$NEW_VERSION") || true
  fi
  exit 130
}
trap rollback_on_interrupt INT TERM

# T-corpus-eval-process (DEC-151, `corpus-change` skill step 2): fails loud, before
# <new_version> is ever activated. Never wrapped in the interrupt trap above -- nothing has
# touched the active flag yet, so a FAIL/interrupt here needs no rollback at all.
echo "== pre-flight checks for corpus version $NEW_VERSION =="
if ! (cd "$ROOT/backend" && "$PY" -m rag_app.eval.preflight --corpus-version "$NEW_VERSION" --require-stack); then
  echo "== pre-flight FAIL: refusing to activate corpus version $NEW_VERSION =="
  exit 1
fi
if ! "$ROOT/scripts/ci/check_ollama_num_parallel.sh"; then
  echo "== pre-flight FAIL (OLLAMA_NUM_PARALLEL): refusing to activate corpus version $NEW_VERSION =="
  exit 1
fi

# Skill step 3: the shadow exam searches <new_version> explicitly WITHOUT activating it --
# the active flag is still untouched at this point. A failure to even RUN it (a crash) and
# a clean run that found an unaccepted regression (rag_app.eval.shadow's own "pass_to_fail
# item(s) not accepted" line) both refuse to activate, but the operator reading the
# terminal gets a different message for each -- the shadow exam's own stdout is captured to
# tell the two apart.
echo "== shadow exam: corpus version $NEW_VERSION vs active results (rollback target $ROLLBACK_VERSION) =="
SHADOW_OUTPUT="$(mktemp)"
if ! (cd "$ROOT/backend" && "$PY" -m rag_app.eval.shadow --candidate-version "$NEW_VERSION" --active-version "$ROLLBACK_VERSION" --out "$ROOT/eval/shadow_report.json") | tee "$SHADOW_OUTPUT"; then
  if grep -q "pass_to_fail item(s) not accepted" "$SHADOW_OUTPUT"; then
    echo "== shadow exam found an unaccepted regression: refusing to activate corpus version $NEW_VERSION (see $ROOT/eval/shadow_report.json) =="
  else
    echo "== shadow exam FAILED TO RUN: refusing to activate corpus version $NEW_VERSION =="
  fi
  rm -f "$SHADOW_OUTPUT"
  exit 1
fi
rm -f "$SHADOW_OUTPUT"
echo "Review the shadow report above (and $ROOT/eval/shadow_report.json) before continuing."

echo "== activating corpus version $NEW_VERSION =="
(cd "$ROOT/backend" && "$PY" -m rag_app.indexing --activate "$NEW_VERSION")

echo "== running the eval gate against corpus version $NEW_VERSION (existing golden sets) =="
if (cd "$ROOT/backend" && "$PY" -m rag_app.eval.gate --require-stack); then
  VERDICT_PENDING=0
  echo
  echo "== eval PASS: corpus version $NEW_VERSION stays active =="
  echo "Review the metrics above, then write the new baseline deliberately if accepted:"
  echo "  (cd backend && PYTHONPATH=\"$ROOT/backend/src\" \"$PY\" -m rag_app.eval.gate --update-baseline --update-v2-baseline)"
  exit 0
else
  rc=$?
  VERDICT_PENDING=0
  echo
  echo "== eval FAIL: rolling back to corpus version $ROLLBACK_VERSION =="
  # --reject: the failed candidate must never be marked "previously live" (DA-SAB-1).
  (cd "$ROOT/backend" && "$PY" -m rag_app.indexing --activate "$ROLLBACK_VERSION" --reject "$NEW_VERSION")
  echo "corpus version $ROLLBACK_VERSION re-activated; version $NEW_VERSION's chunks are still loaded, just inactive"
  exit "$rc"
fi
