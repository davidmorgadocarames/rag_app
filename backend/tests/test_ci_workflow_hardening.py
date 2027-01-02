"""T15.12.2 (15-OSS-ci): workflow hardening -- fork-PR secret isolation, least-privilege
top-level `permissions:`, every action reference pinned to a commit SHA, no git-credential
persistence past checkout, and the local `workflow-lint` gate step (actionlint + zizmor)
wired into CI's own `cheap-checks` job as a server-side backstop (same pattern as
DA-16-C-1's `manifests`).

Azure-only workflows (`cd.yml`, `demo-guard.yml`) were already removed from `next` by
AZ-freeze-fix (DEC-098 = B) before this block started -- `.github/workflows/` on `next`
holds only `ci.yml`, which is what every test below checks. `environment: azure-prod` is
out of scope here (it only ever existed in the removed `cd.yml`, kept on branch `azure`).

Every test here fails against the pre-T15.12.2 `ci.yml` (no top-level `permissions:`,
every `uses:` pinned to a floating tag, `persist-credentials` left at its default `true`,
and `cheap-checks`' own `gate.sh --only` list missing `workflow-lint`/`parity`/`dormant`).
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _ci() -> dict:
    return yaml.safe_load(CI_YML.read_text(encoding="utf-8"))


def _all_steps(ci: dict) -> list[dict]:
    return [step for job in ci["jobs"].values() for step in job.get("steps", [])]


def test_only_azure_free_workflow_remains_on_next() -> None:
    """Sanity check for every test below: AZ-freeze-fix (DEC-098) already removed
    cd.yml/demo-guard.yml from `next` -- this suite only ever reads ci.yml."""
    workflows = sorted(p.name for p in (REPO_ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows == ["ci.yml"]


def test_top_level_permissions_is_contents_read_only() -> None:
    """Least privilege (T15.12.2): the workflow-level default GITHUB_TOKEN permission is
    exactly `contents: read` -- no job needs anything broader (no push, no PR comment, no
    package/release write), and none of them declares its own `permissions:` override."""
    ci = _ci()
    assert ci.get("permissions") == {"contents": "read"}, (
        "ci.yml must declare a workflow-level `permissions: {contents: read}` -- "
        "its absence means every job's GITHUB_TOKEN defaults to the repo-wide (often "
        "read+write) setting"
    )
    for job_id, job in ci["jobs"].items():
        assert "permissions" not in job, (
            f"job {job_id!r} declares its own `permissions:` -- either it needs more than "
            "the workflow-level contents:read (justify it here) or the override is dead code"
        )


def test_no_pull_request_target_trigger_and_only_github_token_is_used() -> None:
    """Fork-PR secret isolation (T15.12.2 done-when): a real fork PR cannot be simulated
    locally, so this is the static proof instead. Two conditions together guarantee a fork
    PR gets no secrets: (1) the workflow only reacts to `pull_request` (GitHub itself denies
    repository secrets and gives a READ-ONLY GITHUB_TOKEN to a fork PR under this trigger --
    `pull_request_target` would hand it the full token instead) and (2) no step anywhere
    references any secret other than the auto-injected GITHUB_TOKEN (so there is no secret
    a fork PR could reach even if that assumption ever changed)."""
    text = CI_YML.read_text(encoding="utf-8")
    ci = _ci()
    # PyYAML (YAML 1.1) parses the bare scalar key `on` as the boolean `True`, not the
    # string "on" -- this is a real PyYAML gotcha, not a typo.
    on = ci[True]
    assert "pull_request_target" not in on, (
        "ci.yml must never use pull_request_target -- it hands a fork PR the full, "
        "writable GITHUB_TOKEN and any repository secret, unlike plain pull_request"
    )
    assert "pull_request" in on
    secret_refs = set(re.findall(r"secrets\.(\w+)", text))
    # F109 (2026-12-16): the `gitleaks` job used to be the only `secrets.GITHUB_TOKEN`
    # reference (gitleaks-action needed it); it now downloads+runs a pinned gitleaks
    # binary directly and needs no secret at all, so `secret_refs` can legitimately be
    # empty -- a strict `== {"GITHUB_TOKEN"}` would wrongly fail on that STRICTER (fewer
    # secrets touched), not weaker, state. The real requirement is "never anything else".
    assert secret_refs <= {"GITHUB_TOKEN"}, (
        f"ci.yml references secrets other than GITHUB_TOKEN: {secret_refs - {'GITHUB_TOKEN'}} "
        "-- a fork PR must never be able to reach a repository secret"
    )


def test_every_action_reference_is_pinned_to_a_commit_sha_with_a_version_comment() -> None:
    """zizmor `unpinned-uses` (high confidence): a floating tag (`@v5`) can be moved by the
    upstream maintainer (or an attacker who compromises their account) to point at
    different code without any change on our side. Every `uses:` must pin a full 40-hex
    commit SHA, with a trailing `# vN` comment so a human reading the file still sees the
    human-readable version (Dependabot updates both together)."""
    text = CI_YML.read_text(encoding="utf-8")
    ci = _ci()
    for step in _all_steps(ci):
        uses = step.get("uses")
        if not uses:
            continue
        name, _, ref = uses.partition("@")
        assert SHA_RE.match(ref), f"{uses!r} is not pinned to a 40-hex commit SHA"
        # The YAML parser drops comments -- find this exact `uses:` line in the raw text
        # and check it carries a trailing `# vN` (or `# vN.N...`) human-readable version.
        pattern = re.compile(rf"uses:\s*{re.escape(uses)}\s*#\s*v?\d")
        assert pattern.search(text), f"{uses!r} has no trailing '# vN' version comment"


def test_checkout_steps_disable_persist_credentials() -> None:
    """zizmor `artipacked`: actions/checkout's default `persist-credentials: true` leaves a
    git credential (the job's GITHUB_TOKEN) usable by every later step/tool in the same job
    (e.g. embedded in .git/config, which a careless later step could upload as an artifact
    or log). None of these jobs ever `git push`, so every checkout disables it."""
    ci = _ci()
    checkouts = [s for s in _all_steps(ci) if (s.get("uses") or "").startswith("actions/checkout@")]
    assert checkouts, "no actions/checkout step found -- test fixture assumption broke"
    for step in checkouts:
        with_block = step.get("with") or {}
        assert (
            with_block.get("persist-credentials") is False
        ), f"checkout step {step!r} does not set persist-credentials: false"


def test_cheap_checks_runs_workflow_lint_parity_and_dormant() -> None:
    """T15.12.2 adds the `workflow-lint` step (actionlint + zizmor over this very file);
    X12-intro's follow-up note on this same block also flagged `parity`/`dormant` as
    missing from cheap-checks' own `gate.sh --only` list (a local-only regression, like
    DA-16-C-1's `manifests` before it)."""
    ci = _ci()
    steps = ci["jobs"]["cheap-checks"]["steps"]
    gate_step = next(s for s in steps if "gate.sh --only" in s.get("run", ""))
    only_list = gate_step["run"].split("--only", 1)[1].strip().split()[0].split(",")
    for step_name in ("workflow-lint", "parity", "dormant"):
        assert step_name in only_list, f"{step_name!r} missing from cheap-checks' --only list"
    # actionlint must be installed (checksum-verified, same installer as the local dev
    # toolchain) before the gate step runs, or `workflow-lint` fails closed on a missing tool.
    install_step = next(s for s in steps if "install.sh actionlint" in s.get("run", ""))
    assert steps.index(install_step) < steps.index(gate_step)


# ci.yml used to interpolate `${{ github.sha }}` directly inside a run: script even
# though github.sha itself is a GitHub-controlled, non-attacker-shaped value (unlike
# github.event.*/head_ref/event_name/inputs.*/steps.*.outputs.*, which the old,
# narrower version of this test already rejected). `github.sha`/`github.ref` are trusted
# per GitHub's own docs, but a plain grep (and zizmor/actionlint-style tooling) cannot
# tell a trusted context apart from an attacker-shaped one by the expression text alone --
# so the rule is now "no `${{ ... }}` expression of any kind inside run:, no exceptions by
# default", with a reviewed, hard-coded allow-list for the rare provably-constant case.
# Empty today: GH_SHA now travels through env: like every other context value in that step.
ALLOWED_CONSTANT_EXPRESSIONS_IN_RUN: frozenset[str] = frozenset()

_EXPRESSION_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


def _interpolated_expressions_in_run(
    ci: dict, allowed: frozenset[str] = ALLOWED_CONSTANT_EXPRESSIONS_IN_RUN
) -> list[tuple[str, str]]:
    """(step name, expression text) for every `${{ ... }}` found inside a step's `run:`
    script that is not in `allowed`. Only inspects `run:` -- `env:`/`with:` are where an
    expression belongs."""
    hits: list[tuple[str, str]] = []
    for step in _all_steps(ci):
        run = step.get("run", "")
        for match in _EXPRESSION_RE.finditer(run):
            expr = match.group(1)
            if expr not in allowed:
                hits.append((step.get("name", "<unnamed>"), expr))
    return hits


def test_no_expression_interpolated_directly_in_a_run_script() -> None:
    """Any `${{ ... }}` expression -- attacker-controlled or not --
    pasted directly into a `run:` script is either shell-injected before the script runs
    (if attacker-shaped) or simply indistinguishable from that case by any static tool (if
    not). GitHub's own fix is always to pass the value through `env:` first; ci.yml's real
    sandbox-image step does this for GH_EVENT_NAME/GH_BASE_SHA/GH_BEFORE_SHA/GH_SHA."""
    hits = _interpolated_expressions_in_run(_ci())
    assert (
        not hits
    ), f"step(s) interpolate an expression directly inside run: instead of env: -- {hits}"


def test_bare_github_sha_or_ref_literal_inside_run_is_rejected() -> None:
    """Common-failure regression case: a bare `github.sha`/`github.ref` literal pasted
    into run: (single line, no other context around it) must
    be caught even though github.sha/github.ref are themselves GitHub-controlled, not
    attacker-shaped -- the old, narrower regex explicitly special-cased them out."""
    ci = yaml.safe_load(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - name: sha\n"
        '        run: git diff --quiet "$base" "${{ github.sha }}"\n'
        "      - name: ref\n"
        '        run: echo "${{ github.ref }}"\n'
    )
    hits = _interpolated_expressions_in_run(ci)
    assert hits == [("sha", "github.sha"), ("ref", "github.ref")]


def test_expression_buried_deep_in_a_multiline_literal_run_block_is_caught() -> None:
    """Edge case: a literal block scalar (`run: |`) run script with the expression on a
    line far from the first -- the checker must not only look at the first line."""
    ci = yaml.safe_load(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - name: multiline\n"
        "        run: |\n"
        '          echo "step 1"\n'
        '          echo "step 2"\n'
        '          echo "${{ github.sha }}"\n'
    )
    hits = _interpolated_expressions_in_run(ci)
    assert hits == [("multiline", "github.sha")]


def test_expression_inside_a_folded_scalar_run_block_is_caught() -> None:
    """Edge case: a folded block scalar (`run: >`) joins its lines with spaces before this
    checker ever sees the string -- confirm the expression is still found regardless of
    the YAML scalar style used to write the run: script."""
    ci = yaml.safe_load(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - name: folded\n"
        "        run: >\n"
        "          echo\n"
        '          "${{ github.ref }}"\n'
    )
    hits = _interpolated_expressions_in_run(ci)
    assert hits == [("folded", "github.ref")]


def test_expression_inside_env_is_not_flagged() -> None:
    """The fix this rule enforces: the same value moved into env: (and referenced from
    run: as a shell variable) must stay allowed -- only the literal `${{ ... }}` inside
    run: is the problem."""
    ci = yaml.safe_load(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - name: env-only\n"
        "        env:\n"
        "          GH_SHA: ${{ github.sha }}\n"
        "        run: |\n"
        '          echo "$GH_SHA"\n'
    )
    assert _interpolated_expressions_in_run(ci) == []


def test_allow_list_mechanism_exempts_only_the_listed_expression() -> None:
    """Documents and proves the one escape hatch: an expression explicitly passed in
    `allowed` is exempt, but every other expression in the same run: script still is not."""
    ci = yaml.safe_load(
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - name: mixed\n"
        '        run: echo "${{ some.constant }}" "${{ github.sha }}"\n'
    )
    hits = _interpolated_expressions_in_run(ci, allowed=frozenset({"some.constant"}))
    assert hits == [("mixed", "github.sha")]


def test_ci_pins_the_same_actionlint_as_the_local_installer() -> None:
    """Same drift risk as test_ci_pins_the_same_shellcheck_as_the_local_installer in
    test_gate_script.py: local and CI actionlint results can only agree on one version."""
    install = (REPO_ROOT / "scripts" / "prereqs" / "install.sh").read_text(encoding="utf-8")
    version_match = re.search(r'^ACTIONLINT_VERSION="([^"]+)"', install, re.M)
    assert version_match, "ACTIONLINT_VERSION not found in scripts/prereqs/install.sh"
    version = version_match.group(1)

    ci = _ci()
    steps = ci["jobs"]["cheap-checks"]["steps"]
    install_step = next(s for s in steps if "install.sh actionlint" in s.get("run", ""))
    tool_versions_step = next(s for s in steps if s.get("name") == "Tool versions")
    assert f'actionlint --version | grep -qx "{version}"' in tool_versions_step["run"]
    assert steps.index(install_step) < steps.index(tool_versions_step)


def test_actionlint_config_declares_no_self_hosted_runners() -> None:
    """.github/actionlint.yaml is the one source of truth actionlint auto-discovers (local
    `workflow-lint` gate step and CI's own `workflow-lint`-equivalent step both rely on
    this). Every job in ci.yml runs on `ubuntu-latest` -- an empty self-hosted label list
    must stay empty, or actionlint would silently accept a typo'd self-hosted label."""
    config_path = REPO_ROOT / ".github" / "actionlint.yaml"
    assert config_path.exists()
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert config["self-hosted-runner"]["labels"] == []
    ci = _ci()
    for job in ci["jobs"].values():
        assert job["runs-on"] == "ubuntu-latest", (
            "a non ubuntu-latest runner showed up -- revisit "
            "self-hosted-runner.labels in .github/actionlint.yaml"
        )
