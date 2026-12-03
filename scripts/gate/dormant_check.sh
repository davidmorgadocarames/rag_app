#!/usr/bin/env bash
# T15.10.6 (DEC-076): the gate's own dormant-code check. Pure registry introspection --
# never touches a DB, never brings up a stack -- so this is safe to run in --fast too.
#
#   scripts/gate/dormant_check.sh --warn    print overdue launch_target warnings, exit 0
#                                           regardless (the normal --fast/--full/--only case)
#   scripts/gate/dormant_check.sh --final   same warnings, PLUS: exit 1 if any REGISTRY
#                                           entry is still `stage == "dormant"` (the
#                                           "zero dormant features" promotion gate, T15.10.6's
#                                           own done-when)
#
# Called from scripts/gate.sh's own `step_dormant` -- $PY is exported by gate.sh before any
# step runs; falls back to `python3` for a direct, manual invocation.
set -euo pipefail

MODE="${1:---warn}"
case "$MODE" in
  --warn | --final) ;;
  *) echo "usage: dormant_check.sh [--warn|--final]" >&2; exit 2 ;;
esac

PYBIN="${PY:-python3}"

"$PYBIN" - "$MODE" <<'PYEOF'
import sys

mode = sys.argv[1] if len(sys.argv) > 1 else "--warn"

from rag_app.features import REGISTRY, overdue_dormant_features

dormant = sorted(e.id for e in REGISTRY if e.stage == "dormant")

for message in overdue_dormant_features():
    print(f"WARNING: {message}")

print(f"dormant features in REGISTRY: {len(dormant)} ({', '.join(dormant) or 'none'})")

if mode == "--final" and dormant:
    print(
        "FAIL: --final requires zero dormant features (T15.10.6) -- still dormant: "
        + ", ".join(dormant)
    )
    sys.exit(1)

sys.exit(0)
PYEOF
