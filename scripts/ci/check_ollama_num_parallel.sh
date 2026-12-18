#!/usr/bin/env bash
# F6 (corpus-eval-process, DEC-151): a native `ollama serve` process that started without
# OLLAMA_NUM_PARALLEL=1 makes the deterministic eval non-reproducible under concurrent
# requests (DEC-089 A) -- scripts/gate.sh's step_eval/step_exam-env already enforce this hard
# fail for a `gate.sh` run (its own `require_ollama_num_parallel`), but
# scripts/promote_corpus_version.sh calls `rag_app.eval.gate`/the pre-flight checks directly,
# never through gate.sh -- this is the cascade's own hypothesis (status/proposals/
# 2026-12-18_corpus-v2-eval-revision-en-cascada.md §4 F6) for why "capital of France" failed
# in a real exam run but not in a direct probe (the probe went through neither check either).
#
# Deliberately a SEPARATE, standalone script rather than a second sourced copy of gate.sh's
# own `require_ollama_num_parallel`: gate.sh takes its own repo-wide lock unconditionally at
# the top of every invocation (`acquire_gate_lock`), and promote_corpus_version.sh already
# holds that SAME lock (scripts/dev/with-lock.sh) before this would ever run -- invoking
# gate.sh from here would self-deadlock. Self-reported, narrower than gate.sh's own check:
# this only inspects a NATIVE `ollama serve` process (no containerised-Ollama fallback via
# `docker inspect`) -- this project's documented dev workflow always runs Ollama natively
# (CLAUDE.md: "gate.sh --full ... needs the native Ollama: run ~/.local/bin/ollama serve").
#
# Usage: scripts/ci/check_ollama_num_parallel.sh
# Exit 0 = OLLAMA_NUM_PARALLEL=1 confirmed on the native ollama serve process. Exit 1 = FAIL.
#
# Test-only override (never set by real code, same convention as gate.sh's own
# GATE_OLLAMA_PID_FOR_TEST): CHECK_OLLAMA_PID_FOR_TEST names a pid to inspect instead of
# searching for a real `ollama serve` process.
set -euo pipefail

_native_pid() {
  if [ -n "${CHECK_OLLAMA_PID_FOR_TEST:-}" ]; then
    echo "$CHECK_OLLAMA_PID_FOR_TEST"
    return 0
  fi
  pgrep -f "[o]llama serve" | head -1
}

pid="$(_native_pid || true)"
if [ -z "$pid" ]; then
  echo "FAIL: no native 'ollama serve' process found -- cannot verify OLLAMA_NUM_PARALLEL=1." >&2
  echo "  Start it via tools/ops/resume.sh before promoting a corpus version." >&2
  exit 1
fi
if [ ! -r "/proc/$pid/environ" ]; then
  echo "FAIL: found pid $pid but cannot read /proc/$pid/environ." >&2
  exit 1
fi
val="$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n 's/^OLLAMA_NUM_PARALLEL=//p' | tail -1)"
if [ "$val" != "1" ]; then
  echo "FAIL: the native 'ollama serve' (pid $pid) was started without OLLAMA_NUM_PARALLEL=1" >&2
  echo "  (current value: '${val:-unset}'). DEC-089 A: the deterministic eval is not" >&2
  echo "  reproducible under concurrent requests otherwise." >&2
  echo "  Fix: restart Ollama via tools/ops/resume.sh (never a bare 'ollama serve')." >&2
  exit 1
fi
echo "check-ollama-num-parallel: PASS (native pid $pid, OLLAMA_NUM_PARALLEL=1)"
