#!/usr/bin/env bash
# scripts/dev/worktree.sh add|list|remove <block> [<branch>] [--base <ref>]
#
# One throwaway `git worktree` per concurrent block under ~/proyectos/wt/<block> (Paralelo
# problem #1: agents share one working tree -- a second full clone would duplicate the
# venv/npm caches and the .gate/ seed for nothing). `add`:
#   - creates the worktree (checks out <branch> if it exists, else creates it from HEAD,
#     or from the asserted `--base <ref>` -- see below);
#   - symlinks .env / backend/.env / status from the main tree, the same way the pre-push
#     hook's own temporary worktree does (.githooks/pre-push);
#   - `npm ci` in frontend/, using npm's already-shared, per-user cache (~/.npm by default
#     -- no override needed, every worktree already shares it);
#   - warms the backend venv via scripts/gate.sh's own hash-keyed cache instead of
#     duplicating that logic here: a cheap `--only environment` run resolves it as a side
#     effect (reused unchanged when the worktree's pins match the main venv, built once
#     into the shared cache otherwise -- see gate.sh's resolve_venv/build_venv).
#
# `add --base <ref>` (T13.20.3, Par-C; the orchestration rules' Concurrency C4): the orchestrator's own
# way to create `blk/<block>` from the integration branch (normally `--base next`). Unlike
# the plain `add <block> [<branch>]` form:
#   - the branch defaults to `blk/<block>` (not `<block>`), and must NOT already exist --
#     --base always creates a fresh branch, never reuses/rebases one;
#   - the base is ASSERTED in sync with origin before anything is created: the local
#     `<ref>` and `refs/remotes/origin/<ref>` must resolve to the SAME commit. This script
#     never fetches (C4: "only the orchestrator fetches") -- a mismatch means the caller
#     must fetch first, and the command refuses rather than silently building on a stale or
#     diverged base;
#   - `git worktree add --no-track` (never git's own autoSetupMerge/autoSetupRebase
#     inheritance), then the upstream is set BY CONFIG ONLY to `origin/blk/<block>` --
#     never an actual `git push`/`fetch` -- so the branch is pre-wired to push there the
#     first time without ever tracking `origin/main` (F53: a worktree branch created from a
#     ref that itself tracks `origin/main` can silently inherit that tracking unless
#     --no-track is used; this is additionally guarded by refusing outright if the
#     resulting upstream ever resolves to `main`).
#
# `remove` refuses when the worktree has uncommitted changes (pass --force to override)
# and always prunes stale worktree metadata afterwards. Both `add` and `remove` refuse any
# computed worktree path that resolves to the main working tree, an ancestor of it, or
# anywhere outside SECRAG_WT_ROOT (DA-PB-1) -- `remove` additionally only ever deletes a
# directory that `git worktree list --porcelain` confirms is a registered (or
# prunable-stale) linked worktree of THIS repo; it never blind-`rm -rf`s on an unconfirmed
# path, and never swallows `git worktree remove`'s stderr.
#
# Usage:
#   scripts/dev/worktree.sh add <block> [<branch>]     branch defaults to the block id
#   scripts/dev/worktree.sh add <block> [<branch>] --base <ref>
#                                                       branch defaults to blk/<block>;
#                                                       <ref> asserted == origin/<ref>
#   scripts/dev/worktree.sh list
#   scripts/dev/worktree.sh remove <block> [--force]
#   scripts/dev/worktree.sh refresh <block>            re-run `npm ci` in <block>'s
#                                                       frontend/ ONLY if frontend/
#                                                       node_modules no longer matches
#                                                       frontend/package-lock.json
#                                                       (F77: a merge into the block's branch
#                                                       can change package-lock.json without
#                                                       anyone re-running `npm ci` in that
#                                                       worktree); idempotent -- a second call
#                                                       with nothing changed does not reinstall.
#
# Env: SECRAG_WT_ROOT overrides the worktree root (default ~/proyectos/wt).
set -uo pipefail

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
MAIN_ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)" || exit 1
WT_ROOT="${SECRAG_WT_ROOT:-$HOME/proyectos/wt}"

usage() { sed -n '2,33p' "$SELF" | sed 's/^# \{0,1\}//'; }

# Resolve $WT_ROOT/$block to an absolute path (via `realpath -m`, so it works even before
# the directory exists) and refuse it when it is the main working tree, an ancestor of the
# main working tree, or outside $WT_ROOT. On success prints the resolved path on stdout.
# On failure prints a FAIL message to stderr and returns 1 -- never silently proceeds.
resolve_wt_path() {
  local block="$1" wt wt_real main_real wt_root_real
  wt="$WT_ROOT/$block"
  wt_real="$(realpath -m -- "$wt")" || { echo "FAIL: cannot resolve $wt" >&2; return 1; }
  main_real="$(realpath -- "$MAIN_ROOT")" || { echo "FAIL: cannot resolve $MAIN_ROOT" >&2; return 1; }
  mkdir -p "$WT_ROOT" || { echo "FAIL: cannot create $WT_ROOT" >&2; return 1; }
  wt_root_real="$(realpath -- "$WT_ROOT")" || { echo "FAIL: cannot resolve $WT_ROOT" >&2; return 1; }

  case "$main_real" in
    "$wt_real")
      echo "FAIL: refusing to use $wt -- it is the main working tree" >&2
      return 1
      ;;
    "$wt_real"/*)
      echo "FAIL: refusing to use $wt -- it is an ancestor of the main working tree" >&2
      return 1
      ;;
  esac

  case "$wt_real" in
    "$wt_root_real"/*) : ;;
    *)
      echo "FAIL: refusing to use $wt_real -- it is outside SECRAG_WT_ROOT ($wt_root_real)" >&2
      return 1
      ;;
  esac

  printf '%s\n' "$wt_real"
}

# base_in_sync_with_origin <ref>: prints the shared commit sha on stdout and returns 0 iff
# the local <ref> and refs/remotes/origin/<ref> resolve to the SAME commit. Never fetches.
base_in_sync_with_origin() {
  local ref="$1" base_sha origin_sha
  base_sha="$(git -C "$MAIN_ROOT" rev-parse --verify "${ref}^{commit}" 2>/dev/null)" \
    || { echo "FAIL: cannot resolve base ref $ref" >&2; return 1; }
  origin_sha="$(git -C "$MAIN_ROOT" rev-parse --verify "refs/remotes/origin/${ref}^{commit}" 2>/dev/null)" \
    || { echo "FAIL: refs/remotes/origin/$ref does not exist locally -- only the orchestrator fetches; fetch first, then retry" >&2; return 1; }
  if [ "$base_sha" != "$origin_sha" ]; then
    echo "FAIL: base $ref ($base_sha) is not in sync with origin/$ref ($origin_sha) -- fetch first" >&2
    return 1
  fi
  printf '%s\n' "$base_sha"
}

cmd_add() {
  local block="" branch="" base_ref="" wt positional=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --base)
        [ $# -ge 2 ] && [ -n "$2" ] || { echo "usage: worktree.sh add <block> [<branch>] --base <ref>" >&2; return 2; }
        base_ref="$2"; shift 2 ;;
      --base=*)
        base_ref="${1#--base=}"; shift ;;
      --)
        shift
        while [ $# -gt 0 ]; do positional+=("$1"); shift; done
        ;;
      -*)
        echo "FAIL: unknown option $1" >&2; return 2 ;;
      *)
        positional+=("$1"); shift ;;
    esac
  done
  block="${positional[0]:-}"
  branch="${positional[1]:-}"
  [ -n "$block" ] || { echo "usage: worktree.sh add <block> [<branch>] [--base <ref>]" >&2; return 2; }

  if [ -n "$base_ref" ]; then
    branch="${branch:-blk/$block}"
  else
    branch="${branch:-$block}"
  fi

  wt="$WT_ROOT/$block"
  resolve_wt_path "$block" >/dev/null || return 1

  if [ -e "$wt" ]; then
    echo "FAIL: $wt already exists (worktree.sh remove $block first)" >&2
    return 1
  fi
  mkdir -p "$WT_ROOT" || return 1

  if [ -n "$base_ref" ]; then
    # --base always creates a FRESH branch -- never silently reuses or rebases one.
    if git -C "$MAIN_ROOT" show-ref --verify --quiet "refs/heads/$branch"; then
      echo "FAIL: branch $branch already exists -- refusing to reuse it for a --base worktree" >&2
      return 1
    fi

    local base_sha
    base_sha="$(base_in_sync_with_origin "$base_ref")" || return 1

    git -C "$MAIN_ROOT" worktree add --no-track -b "$branch" "$wt" "$base_sha" \
      || { echo "FAIL: git worktree add failed" >&2; return 1; }

    # Upstream set BY CONFIG ONLY -- never an actual push or fetch (F53 guard: --no-track
    # above already stops git's own autoSetupMerge/rebase inheritance from a tracking base,
    # and this belt-and-braces check refuses outright if the result ever names main).
    git -C "$wt" config "branch.$branch.remote" origin
    git -C "$wt" config "branch.$branch.merge" "refs/heads/$branch"
    local up_merge
    up_merge="$(git -C "$wt" config --get "branch.$branch.merge" 2>/dev/null || true)"
    if [ "$up_merge" = "refs/heads/main" ]; then
      echo "FAIL (F53): refusing -- $branch's upstream resolved to main" >&2
      return 1
    fi
    echo "worktree.sh: $branch upstream set by config to origin/$branch (no push, no fetch)"
  elif git -C "$MAIN_ROOT" show-ref --verify --quiet "refs/heads/$branch"; then
    git -C "$MAIN_ROOT" worktree add "$wt" "$branch" \
      || { echo "FAIL: git worktree add failed" >&2; return 1; }
  else
    git -C "$MAIN_ROOT" worktree add --no-track -b "$branch" "$wt" \
      || { echo "FAIL: git worktree add failed" >&2; return 1; }
  fi

  for envfile in .env backend/.env; do
    if [ -f "$MAIN_ROOT/$envfile" ] && [ ! -e "$wt/$envfile" ]; then
      ln -s "$MAIN_ROOT/$envfile" "$wt/$envfile"
    fi
  done
  if [ -e "$MAIN_ROOT/status" ] && [ ! -e "$wt/status" ]; then
    ln -s "$MAIN_ROOT/status" "$wt/status"
  fi

  if [ -f "$wt/frontend/package-lock.json" ]; then
    echo "worktree.sh: npm ci (shared cache) in $wt/frontend"
    (cd "$wt/frontend" && PATH="$HOME/.local/bin:$PATH" \
      NODE_OPTIONS=--dns-result-order=ipv4first npm ci --no-audit --no-fund --loglevel=error) \
      || echo "worktree.sh: npm ci failed -- run it by hand before using this worktree" >&2
  fi

  if [ -x "$wt/scripts/gate.sh" ]; then
    echo "worktree.sh: warming the backend venv (gate.sh's own hash cache)"
    GATE_MAIN_ROOT="$MAIN_ROOT" GATE_LOCK_LABEL="worktree-add:$block" \
      bash "$wt/scripts/gate.sh" --only environment \
      || echo "worktree.sh: venv warm-up failed (non-fatal -- the first real gate run retries)" >&2
  fi

  # A short note printed, not written as a file: a file under $wt would show up as an
  # untracked change in `git status`, which `remove`'s uncommitted-changes check (below)
  # would then refuse to remove without --force.
  cat <<NOTE
worktree.sh: $wt ready (branch $branch)
  This directory is a throwaway \`git worktree\`, not a separate clone: it shares this
  repository's git objects and the backend-venv / npm caches. Remove it from the main
  tree with:  scripts/dev/worktree.sh remove $block
NOTE
}

cmd_list() {
  git -C "$MAIN_ROOT" worktree list | awk -v root="$WT_ROOT/" 'index($1, root) == 1'
}

cmd_remove() {
  local block="${1:-}" force=0 wt wt_real
  [ -n "$block" ] || { echo "usage: worktree.sh remove <block> [--force]" >&2; return 2; }
  [ "${2:-}" = "--force" ] && force=1
  wt="$WT_ROOT/$block"

  wt_real="$(resolve_wt_path "$block")" || return 1

  if [ ! -e "$wt" ]; then
    echo "FAIL: no worktree at $wt" >&2
    return 1
  fi
  if [ "$force" -eq 0 ] && [ -n "$(git -C "$wt" status --porcelain 2>/dev/null)" ]; then
    echo "FAIL: $wt has uncommitted changes -- commit/stash them or pass --force" >&2
    return 1
  fi

  # Never delete a directory on trust alone: only proceed when `git worktree list
  # --porcelain` (run against the MAIN repo, not $wt itself) confirms $wt_real is a
  # linked worktree it knows about -- registered or stale-but-still-listed
  # ("prunable"). This is the one check that stops a misconfigured/overridden
  # SECRAG_WT_ROOT + block from resolving to an arbitrary directory and having it
  # force-deleted (DA-PB-1).
  if ! git -C "$MAIN_ROOT" worktree list --porcelain | grep -Fqx "worktree $wt_real"; then
    echo "FAIL: $wt_real is not a worktree registered with $MAIN_ROOT -- refusing to delete it" >&2
    return 1
  fi

  # stderr is never swallowed: a real failure (e.g. a lock held by another process)
  # must be visible. Only fall back to rm -rf for the specific case git itself still
  # considers this path a worktree of this repo (checked above) but `remove` failed
  # on stale metadata -- not for every failure.
  if ! git -C "$MAIN_ROOT" worktree remove --force "$wt"; then
    echo "worktree.sh: git worktree remove failed for a confirmed worktree ($wt_real) -- falling back to rm -rf" >&2
    rm -rf "$wt" || { echo "FAIL: rm -rf $wt also failed" >&2; return 1; }
  fi
  git -C "$MAIN_ROOT" worktree prune
  echo "worktree.sh: removed $wt"
}

# frontend_node_modules_fresh <frontend dir>: 0 iff <dir>/node_modules/.package-lock.json
# (npm's own record of what it actually installed, written on every successful `npm
# ci`/`npm install`) matches every non-optional package version pinned in
# <dir>/package-lock.json -- 1 otherwise (missing node_modules, missing/stale
# .package-lock.json, or a version mismatch). Same check, same reasoning as
# `frontend_lock_fresh()` in scripts/gate.sh (F77) -- duplicated here (not sourced from
# gate.sh) because worktree.sh is run before a worktree's own copy of gate.sh necessarily
# exists (a brand-new `add`), and the two scripts are otherwise independent.
frontend_node_modules_fresh() {
  local lock="$1/package-lock.json" installed="$1/node_modules/.package-lock.json"
  [ -f "$lock" ] || return 1
  [ -f "$installed" ] || return 1
  command -v node >/dev/null 2>&1 || return 1
  local mismatch
  mismatch="$(node -e '
    const fs = require("fs");
    const lock = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const installed = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    for (const [key, val] of Object.entries(lock.packages || {})) {
      if (key === "" || val.optional) continue;
      const got = installed.packages && installed.packages[key];
      if (!got || got.version !== val.version) { console.log(key); process.exit(0); }
    }
  ' "$lock" "$installed" 2>/dev/null)"
  [ -z "$mismatch" ]
}

cmd_refresh() {
  local block="${1:-}" wt
  [ -n "$block" ] || { echo "usage: worktree.sh refresh <block>" >&2; return 2; }
  wt="$(resolve_wt_path "$block")" || return 1
  [ -e "$wt" ] || { echo "FAIL: no worktree at $wt" >&2; return 1; }

  if [ ! -f "$wt/frontend/package-lock.json" ]; then
    echo "worktree.sh: $wt/frontend/package-lock.json not found -- nothing to refresh"
    return 0
  fi

  if frontend_node_modules_fresh "$wt/frontend"; then
    echo "worktree.sh: $wt/frontend/node_modules already matches package-lock.json -- nothing to do"
    return 0
  fi

  echo "worktree.sh: $wt/frontend/node_modules is stale (package-lock.json changed) -- npm ci"
  (cd "$wt/frontend" && PATH="$HOME/.local/bin:$PATH" \
    NODE_OPTIONS=--dns-result-order=ipv4first npm ci --no-audit --no-fund --loglevel=error) \
    || { echo "FAIL: npm ci failed in $wt/frontend" >&2; return 1; }
  echo "worktree.sh: $wt/frontend/node_modules refreshed"
}

case "${1:-}" in
  add) shift; cmd_add "$@" ;;
  list) cmd_list ;;
  remove) shift; cmd_remove "$@" ;;
  refresh) shift; cmd_refresh "$@" ;;
  -h | --help | "") usage ;;
  *) echo "unknown command: $1" >&2; usage >&2; exit 2 ;;
esac
