"""BFF <-> backend route parity (L2, 2026-12-22 security review): the backend route walker
(`test_route_walker.py`) and the BFF's own allow-list guard (`frontend/lib/bffRoutes.test.ts`)
each enforce auth/permission/CSRF/MFA, but nothing tied the TWO lists together --
`GET /admin/alerts` existed on the backend with zero BFF entry (unreachable, a functional
gap) and nothing would have caught the opposite mistake either (a BFF entry with no backend
route behind it).

Single source of truth on each side, no hand-kept mirror (DA-sec-bff-walker-1):

* Backend routes: ``frontend/lib/backend_routes.json``, a COMMITTED file generated from
  ``create_app(preview_all=True)`` with ``LAB_ENABLED=true`` (the widest shape --
  preview-all covers dormant X13 features, the env var covers the dev-only lab).
  ``test_backend_routes_json_matches_the_live_app`` fails as soon as it differs from the
  live app; regenerate it with::

      cd backend && SECRAG_REGENERATE_BACKEND_ROUTES=1 PYTHONPATH=src \\
          .venv/bin/python -m pytest tests/security/test_bff_parity.py -k matches_the_live_app

  It lives next to ``bffRoutes.ts`` because the BFF allow-list is its consumer:
  ``bffRoutes.test.ts`` reads the same file for the BFF -> backend direction. Every CI job
  checks out the whole repository, so both the backend and frontend jobs see it.
* BFF allow-list: parsed here straight from ``frontend/lib/bffRoutes.ts`` and
  ``frontend/lib/bffRoutesFeatures.ts`` (every ``{ method: "...", pattern: /^...$/ }``
  literal, any stage). A literal the parser cannot read fails the test instead of being
  silently skipped (the parsed count must equal the number of ``method:`` keys)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest
from fastapi.routing import APIRoute

from rag_app.api.app import create_app
from rag_app.features import iter_routes

pytestmark = pytest.mark.security

_REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROUTES_JSON = _REPO_ROOT / "frontend" / "lib" / "backend_routes.json"
_BFF_TS_FILES = (
    _REPO_ROOT / "frontend" / "lib" / "bffRoutes.ts",
    _REPO_ROOT / "frontend" / "lib" / "bffRoutesFeatures.ts",
)
_REGENERATE_ENV = "SECRAG_REGENERATE_BACKEND_ROUTES"

_SKIPPED_METHODS = {"HEAD", "OPTIONS"}
_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")
# ``{ method: "GET", pattern: /^\/auth\/me$/`` -- every allow-list pattern is anchored
# ``^...$``, which is what lets the non-greedy match stop at the closing ``$/`` even though
# the source itself contains ``/`` (``[^/]+``).
_TS_ROUTE_RE = re.compile(r'method:\s*"([A-Z]+)",\s*pattern:\s*/(\^.*?\$)/')
_TS_METHOD_KEY_RE = re.compile(r"\bmethod:\s*\"")

# /docs, /redoc, /openapi.json exist only with ENV=dev (rag_app.api.app); they are left out
# of the committed JSON so it does not depend on the ambient ENV, and stay excluded below.
_ENV_DEPENDENT_ROUTES = frozenset({("GET", "/docs"), ("GET", "/redoc"), ("GET", "/openapi.json")})

# L2's own resolution for GET /admin/alerts: the admin dashboard reads alerts from
# GET /admin/features instead (rag_app.api.admin.admin_alerts's own docstring, DA-13-E-2) --
# this route is kept as a stand-alone API/CLI-only read, deliberately NOT reachable through
# the web UI/BFF (frontend/lib/bffRoutes.test.ts has a negative-control assertion for
# exactly this). /health and /wake each have their OWN dedicated BFF route file that calls
# the backend directly without going through bffRoutes.ts's allow-list, and /health/ready is
# hit directly by the k8s/compose readiness probe, never through the frontend. The dev-only
# docs routes are never proxied for the same reason the BFF never forwards /metrics
# (frontend/lib/bffRoutes.ts's own header comment).
EXCLUDED_BACKEND_ROUTES: dict[tuple[str, str], str] = {
    ("GET", "/admin/alerts"): (
        "the admin dashboard reads alerts via GET /admin/features instead "
        "(rag_app.api.admin.admin_alerts docstring, DA-13-E-2) -- kept as a "
        "stand-alone API/CLI-only read, never reachable through the web UI"
    ),
    ("GET", "/health"): (
        "served by its own BFF route file (app/api/health/route.ts), not the generic proxy"
    ),
    ("GET", "/health/ready"): (
        "hit directly by the k8s/compose readiness probe, never through the frontend"
    ),
    ("GET", "/wake"): (
        "served by its own BFF route file (app/api/wake/route.ts), not the generic proxy"
    ),
    ("GET", "/docs"): "dev-only API docs, never proxied by design (ENV=dev only)",
    ("GET", "/redoc"): "dev-only API docs, never proxied by design (ENV=dev only)",
    ("GET", "/openapi.json"): "dev-only API docs, never proxied by design (ENV=dev only)",
    # Model-catalogue backend routes (rag_app.api.models): registered stage="dormant", so
    # plain prod never mounts them at all; the frontend model picker that would call them
    # through the BFF has not landed yet. Drop this exclusion once a BFF allow-list entry
    # exists for these paths.
    ("GET", "/models"): "dormant backend route, no BFF/frontend caller exists yet",
    ("GET", "/conversations/{conversation_id}/model"): (
        "dormant backend route, no BFF/frontend caller exists yet"
    ),
    ("PATCH", "/conversations/{conversation_id}/model"): (
        "dormant backend route, no BFF/frontend caller exists yet"
    ),
}


def _parse_bff_allow_list(sources: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    """Every ``{ method, pattern }`` literal of the given TS sources. JS regex source such as
    ``\\/`` and ``[^/]+`` is valid, identical Python ``re`` syntax for every pattern used."""
    parsed: list[tuple[str, re.Pattern[str]]] = []
    for text in sources:
        found = _TS_ROUTE_RE.findall(text)
        keys = len(_TS_METHOD_KEY_RE.findall(text))
        assert len(found) == keys, (
            f"parsed {len(found)} allow-list literals but saw {keys} `method:` keys -- an "
            "entry is written in a shape _TS_ROUTE_RE cannot read (keep each entry as "
            '`{ method: "X", pattern: /^...$/ ... }`)'
        )
        parsed.extend((method, re.compile(pattern)) for method, pattern in found)
    return parsed


def _bff_allow_list() -> list[tuple[str, re.Pattern[str]]]:
    return _parse_bff_allow_list([p.read_text(encoding="utf-8") for p in _BFF_TS_FILES])


def _example_path(path: str) -> str:
    """A FastAPI path template's path-param placeholders (``{conversation_id}``) replaced by
    a concrete, slash-free token -- comparable against the BFF's ``[^/]+`` patterns."""
    return _PATH_PARAM_RE.sub("x", path)


def _live_backend_routes(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, str]]:
    """Every (method, path) the backend serves in its widest shape: preview-all (X13 dormant
    features included, same as ``test_dormant_two_shape_walkers.py``) plus the dev-only
    defence lab (``LAB_ENABLED``, same pattern as ``test_lab_api.py``'s own fixture), sorted,
    in the committed JSON's own shape."""
    monkeypatch.setenv("LAB_ENABLED", "true")
    app = create_app(preview_all=True)
    found: set[tuple[str, str]] = set()
    for route in iter_routes(app):
        if not isinstance(route, APIRoute):
            continue
        for method in (route.methods or set()) - _SKIPPED_METHODS:
            if (method, route.path) not in _ENV_DEPENDENT_ROUTES:
                found.add((method, route.path))
    return [{"method": m, "path": p} for m, p in sorted(found)]


def _committed_backend_routes() -> list[tuple[str, str]]:
    data = json.loads(BACKEND_ROUTES_JSON.read_text(encoding="utf-8"))
    return [(r["method"], r["path"]) for r in data["routes"]]


def _render_json(routes: list[dict[str, str]]) -> str:
    return (
        json.dumps(
            {
                "_comment": (
                    "GENERATED -- do not edit by hand. Every backend route of "
                    "create_app(preview_all=True) with LAB_ENABLED=true (minus the ENV=dev-only "
                    "docs routes). Regenerate: cd backend && SECRAG_REGENERATE_BACKEND_ROUTES=1 "
                    "PYTHONPATH=src .venv/bin/python -m pytest "
                    "tests/security/test_bff_parity.py -k matches_the_live_app"
                ),
                "routes": routes,
            },
            indent=2,
        )
        + "\n"
    )


def _is_covered(method: str, path: str, allow_list: list[tuple[str, re.Pattern[str]]]) -> bool:
    example = _example_path(path)
    return any(m == method and pattern.match(example) for m, pattern in allow_list)


def test_backend_routes_json_matches_the_live_app(monkeypatch: pytest.MonkeyPatch) -> None:
    live = _live_backend_routes(monkeypatch)
    # Non-vacuous floor (same style as test_route_walker.py): a route-discovery regression
    # must never silently pass this check by seeing almost nothing.
    assert len(live) >= 50, f"far fewer backend routes than expected (got {len(live)})"
    rendered = _render_json(live)
    if os.environ.get(_REGENERATE_ENV) == "1":
        BACKEND_ROUTES_JSON.write_text(rendered, encoding="utf-8", newline="\n")
    committed = BACKEND_ROUTES_JSON.read_text(encoding="utf-8")
    assert committed == rendered, (
        f"{BACKEND_ROUTES_JSON.relative_to(_REPO_ROOT)} is stale -- the backend's routes "
        "changed. Regenerate it (cd backend && SECRAG_REGENERATE_BACKEND_ROUTES=1 "
        "PYTHONPATH=src .venv/bin/python -m pytest tests/security/test_bff_parity.py "
        "-k matches_the_live_app), commit it, then make the BFF allow-list "
        "(frontend/lib/bffRoutes.ts / bffRoutesFeatures.ts) or EXCLUDED_BACKEND_ROUTES agree."
    )


def test_every_backend_route_is_allow_listed_or_explicitly_excluded() -> None:
    allow_list = _bff_allow_list()
    assert len(allow_list) >= 50, f"suspiciously few BFF allow-list entries ({len(allow_list)})"
    unaccounted = [
        (method, path)
        for method, path in _committed_backend_routes()
        if (method, path) not in EXCLUDED_BACKEND_ROUTES
        and not _is_covered(method, path, allow_list)
    ]
    assert not unaccounted, (
        "these backend routes are neither on the BFF allow-list (frontend/lib/bffRoutes.ts / "
        "bffRoutesFeatures.ts) nor in EXCLUDED_BACKEND_ROUTES with a reason: "
        f"{sorted(unaccounted)}"
    )


def test_every_excluded_route_is_genuinely_absent_from_the_bff_allow_list() -> None:
    """The exclusion list is not a silent duplicate of something already covered -- each
    excluded route really is uncovered by the real allow-list, otherwise its reason is stale."""
    allow_list = _bff_allow_list()
    for method, path in EXCLUDED_BACKEND_ROUTES:
        assert not _is_covered(method, path, allow_list), (
            f"{method} {path} is listed in EXCLUDED_BACKEND_ROUTES but IS on the BFF "
            "allow-list -- drop the stale exclusion"
        )


def test_every_non_env_exclusion_is_a_real_backend_route() -> None:
    """An exclusion for a route the backend no longer serves is stale, too."""
    committed = set(_committed_backend_routes())
    for key in EXCLUDED_BACKEND_ROUTES.keys() - _ENV_DEPENDENT_ROUTES:
        assert key in committed, f"{key} is excluded but is not a backend route any more"


def test_an_unlisted_unexcluded_route_is_not_covered() -> None:
    """Proves the check has teeth: a route in neither allow-list nor exclusion list is flagged."""
    assert not _is_covered("GET", "/totally/not/a/real/route", _bff_allow_list())
    assert ("GET", "/totally/not/a/real/route") not in EXCLUDED_BACKEND_ROUTES


def test_a_parametrised_route_is_covered_through_its_example_path() -> None:
    """Proves the ``{param}`` -> example-path substitution actually drives a real match."""
    allow_list = _bff_allow_list()
    assert _is_covered("GET", "/conversations/{conversation_id}", allow_list)
    assert _is_covered("PUT", "/admin/doc-bucket/{user_id}/{channel}", allow_list)


def test_the_ts_parser_reads_both_files_and_refuses_an_unreadable_entry() -> None:
    """The parser sees both the always-on list and the feature fragments, and an entry in a
    shape it cannot read (not an anchored regex literal) fails loudly instead of vanishing."""
    allow_list = _bff_allow_list()
    assert _is_covered("GET", "/auth/me", allow_list)  # bffRoutes.ts
    assert _is_covered("GET", "/dummy-feature/ping", allow_list)  # bffRoutesFeatures.ts
    unreadable = '{ method: "GET", pattern: new RegExp("^/x$") }'
    with pytest.raises(AssertionError, match="cannot read"):
        _parse_bff_allow_list([unreadable])
