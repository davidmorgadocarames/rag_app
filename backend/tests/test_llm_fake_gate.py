"""DEC-170 (block e2e-fake-llm): the gate wiring of the fake chat provider.

Static checks (the e2e step itself needs the whole native stack, --full only): the gate's
e2e backend defaults to LLM_PROVIDER=fake, step_e2e's main pass never names the @real-llm
spec, and its second pass restarts the backend on the real provider and runs only the
"real-llm" Playwright project with one worker.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GATE = (REPO / "scripts" / "gate.sh").read_text(encoding="utf-8")
PLAYWRIGHT_CONFIG = (REPO / "frontend" / "playwright.config.ts").read_text(encoding="utf-8")


def _function_body(name: str) -> str:
    match = re.search(rf"^{re.escape(name)}\(\) \{{\n(.*?)^\}}", GATE, re.M | re.S)
    assert match, f"{name} not found in scripts/gate.sh"
    return match.group(1)


def test_e2e_backend_defaults_to_the_fake_provider_and_stays_env_dev() -> None:
    body = _function_body("e2e_start_backend")
    assert 'LLM_PROVIDER="${E2E_LLM_PROVIDER:-fake}"' in body
    # The fake is refused unless ENV=dev; the e2e backend must keep running as dev.
    assert "ENV=dev" in body


def test_step_e2e_main_pass_never_runs_the_real_llm_spec() -> None:
    body = _function_body("step_e2e")
    main_pass = body.split("local rc=$?", 1)[0]
    assert "npx playwright test e2e/auth.spec.ts" in main_pass
    assert "real-llm.spec.ts" not in main_pass


def test_step_e2e_second_pass_uses_the_real_provider_and_one_worker() -> None:
    body = _function_body("step_e2e")
    second_pass = body.split("local rc=$?", 1)[1]
    assert "E2E_LLM_PROVIDER=ollama e2e_start_backend" in second_pass
    assert "npx playwright test --project real-llm --workers 1" in second_pass
    assert 'return "$rc"' in second_pass


def test_playwright_projects_split_the_real_llm_spec_out() -> None:
    assert 'name: "real-llm"' in PLAYWRIGHT_CONFIG
    assert "testIgnore: /real-llm\\.spec\\.ts$/" in PLAYWRIGHT_CONFIG
    assert "testMatch: /real-llm\\.spec\\.ts$/" in PLAYWRIGHT_CONFIG
    assert "workers: 1" in PLAYWRIGHT_CONFIG
