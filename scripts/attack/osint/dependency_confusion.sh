#!/usr/bin/env bash
# scripts/attack/osint/dependency_confusion.sh — T22.0.5: checks whether any of OUR internal
# package names are already claimed on the public PyPI / npm registries. Read-only GET
# requests only (never publishes, never installs) -- this project has no private package
# index of its own, so a "dependency confusion" attack here would need a FUTURE internal
# tool to resolve one of these names from a public registry by mistake; today neither
# backend nor frontend is ever installed BY NAME from a registry (both are local
# path/lockfile installs), so this is a forward-looking check, not a live gap.
set -euo pipefail

# Names actually used today (backend/pyproject.toml [project].name,
# frontend/package.json .name) plus the bare import/distribution-style spellings an attacker
# would plausibly try (PyPI normalises "-"/"_" to the same project).
PYPI_NAMES=(rag-app-backend rag_app rag-app)
NPM_NAMES=(rag-app-frontend rag-app)

check_pypi() {
  local name="$1" code
  code="$(curl -s -o /dev/null -w '%{http_code}' "https://pypi.org/pypi/${name}/json")"
  printf 'pypi\t%s\t%s\n' "$name" "$code"
}

check_npm() {
  local name="$1" code
  code="$(curl -s -o /dev/null -w '%{http_code}' "https://registry.npmjs.org/${name}")"
  printf 'npm\t%s\t%s\n' "$name" "$code"
}

echo -e "registry\tname\thttp_status (404 = unclaimed, 200 = EXISTS -- review)"
for n in "${PYPI_NAMES[@]}"; do check_pypi "$n"; done
for n in "${NPM_NAMES[@]}"; do check_npm "$n"; done
