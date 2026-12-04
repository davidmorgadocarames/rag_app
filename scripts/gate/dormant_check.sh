#!/usr/bin/env bash
# T15.10.6 (DEC-076): the gate's own dormant-code check. Pure registry introspection --
# never touches a DB, never brings up a stack -- so this is safe to run in --fast too.
#
#   scripts/gate/dormant_check.sh --warn    print overdue launch_target warnings, exit 0
#                                           regardless (the normal --fast/--full/--only case)
#                                           -- UNLESS a launched, non-grandfathered feature
#                                           has a missing/stale security sign-off
#                                           (DA-15-dormant-1): that fails EVERY mode, --warn
#                                           included, because it is a security control, not
#                                           a process reminder.
#   scripts/gate/dormant_check.sh --final   same warnings/sign-off check, PLUS: exit 1 if any
#                                           REGISTRY entry is still `stage == "dormant"` (the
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

from rag_app.security_signoff import dormant_gate_report

exit_code, messages = dormant_gate_report(mode)
for message in messages:
    print(message)
sys.exit(exit_code)
PYEOF
