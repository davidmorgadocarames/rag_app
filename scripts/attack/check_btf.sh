#!/usr/bin/env bash
# scripts/attack/check_btf.sh — T22.0.7 (block 22-A): checks whether the kernel exposes BTF
# (/sys/kernel/btf/vmlinux), which Falco's modern eBPF probe needs. No BTF -> plan B
# (PHASE_PLANNING.md 22.0: "k8s API audit only + DEBT row"); this script only reports, it never
# decides plan B on its own (a DEBT row needs the user's OK, not a script).
set -euo pipefail

BTF_PATH="/sys/kernel/btf/vmlinux"

if [[ -e "$BTF_PATH" ]]; then
  echo "BTF present: $BTF_PATH ($(stat -c '%s bytes, mode %a' "$BTF_PATH" 2>/dev/null || echo 'stat unavailable'))"
  echo "Falco may use its modern eBPF probe (no plan B needed)."
  exit 0
fi

echo "BTF missing: $BTF_PATH does not exist."
echo "Falco plan B applies: k8s API audit only (PHASE_PLANNING.md 22.0) + a DEBT row with the user's OK."
exit 1
