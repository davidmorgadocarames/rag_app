#!/usr/bin/env bash
# Corpus version promotion (T17.pre.3/T17.pre.5, block 17-B): activate a newly-ingested
# corpus version ONLY if the eval gate (old golden sets, v1 + v2) still passes against it --
# "old metrics >= previous baseline" (PHASE_TASKS.md T17.pre.5). A new corpus version must
# already be ingested first (python -m rag_app.indexing --chunks ... --corpus-version N,
# see docs/corpus/CORPUS_VERSIONS.md "Promotion procedure") -- this script only activates +
# checks + rolls back, it never ingests.
#
#   scripts/promote_corpus_version.sh <new_version> <rollback_version>
#
# Steps:
#   1. activates <new_version> (rebuilds the partial HNSW index to match it)
#   2. runs the eval gate (--require-stack) against the now-active <new_version> -- the SAME
#      default golden sets (eval/golden_set.jsonl, eval/golden_set_v2.jsonl) every other gate
#      run uses, so a regression on EXISTING questions against the new corpus is caught
#   3a. PASS -> <new_version> stays active; prints the exact command to write a new baseline
#       for it (NOT run automatically -- writing a baseline is a deliberate, reviewed step,
#       never a side effect of a script a human might re-run)
#   3b. FAIL -> re-activates <rollback_version> (the explicit rollback
#       rag_app.indexing.activate_corpus_version's own docstring describes) and exits
#       non-zero; <new_version>'s chunks stay loaded (nothing is deleted), only inactive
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
GIT_COMMON="$(cd "$ROOT" && git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || echo "$ROOT/.git")"
MAIN_ROOT="${GATE_MAIN_ROOT:-$(dirname "$GIT_COMMON")}"
VENV="${GATE_VENV:-$MAIN_ROOT/backend/.venv}"
PY="$VENV/bin/python"
export PYTHONPATH="$ROOT/backend/src"

echo "== activating corpus version $NEW_VERSION =="
(cd "$ROOT/backend" && "$PY" -m rag_app.indexing --activate "$NEW_VERSION")

echo "== running the eval gate against corpus version $NEW_VERSION (existing golden sets) =="
if (cd "$ROOT/backend" && "$PY" -m rag_app.eval.gate --require-stack); then
  echo
  echo "== eval PASS: corpus version $NEW_VERSION stays active =="
  echo "Review the metrics above, then write the new baseline deliberately if accepted:"
  echo "  (cd backend && PYTHONPATH=\"$ROOT/backend/src\" \"$PY\" -m rag_app.eval.gate --update-baseline --update-v2-baseline)"
  exit 0
else
  rc=$?
  echo
  echo "== eval FAIL: rolling back to corpus version $ROLLBACK_VERSION =="
  (cd "$ROOT/backend" && "$PY" -m rag_app.indexing --activate "$ROLLBACK_VERSION")
  echo "corpus version $ROLLBACK_VERSION re-activated; version $NEW_VERSION's chunks are still loaded, just inactive"
  exit "$rc"
fi
