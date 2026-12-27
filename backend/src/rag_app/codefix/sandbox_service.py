"""Static-verification sandbox runner service (block 20-C1).

Long-lived, generic "analyse this snippet" HTTP service. Deployed as its own container inside a
dedicated ``secrag-sandbox`` k3d namespace (``deploy/k8s/sandbox/**``): own namespace, a
namespace-wide default-deny ``NetworkPolicy`` with **no egress at all** and ingress only from the
backend/worker pod, Pod Security ``restricted`` on that namespace, a read-only root filesystem
with a ``tmpfs`` scratch mount, CPU/memory/time limits, no ServiceAccount token
(``automountServiceAccountToken: false``). A standing project rule: analysers must never sit
next to secrets or user data -- this module never imports ``rag_app.config``/
``rag_app.settings``/any DB or HTTP-client library, so even a fully compromised analyser
subprocess has nothing reachable in this process's own memory or imports
(``test_sandbox_service.py::test_module_has_no_egress_capable_imports`` pins this at the source
level, independent of the k8s NetworkPolicy).

Generic by design (split out from the diff/judge workflow on purpose): this module knows ONLY
"statically analyse one snippet of source code in one language". It has no knowledge of 20-B's
diff format, before/after comparison or the behaviour-preservation judge -- those live in
``sandbox_client.py`` (block 20-C2), a separate thin HTTP client that calls this service.

**Code is never executed here or anywhere else in SecRAG** (a project-wide design goal):
every analyser below (Bandit, ESLint, Semgrep CE) is a pure static-analysis tool over the
snippet's *text* -- none of them runs the snippet as a program.

Dormant (X13, DEC-076): this module is not imported by ``rag_app.api.app`` and is not started by
the backend process. It is only ever run as the entrypoint of the separate sandbox image
(``deploy/k8s/sandbox/image/Dockerfile``), and that image's ``Deployment`` is deliberately NOT
added to ``deploy/k8s/base/kustomization.yaml``'s ``resources:`` list, so
``kubectl apply -k deploy/k8s/base`` (or any overlay built on it) never creates it. A later block
(20-C2/20-D, once ``CODE_FIX_ENABLED`` exists) decides how/when ``deploy/k8s/sandbox/**`` gets
applied. Security controls inside this module (size limits, timeout + process-group kill,
resource limits, no-root refusal, fail-closed on a missing/crashed/unparseable tool) are never
dormant -- they are exercised by this block's own unit tests today, independent of whether the
service is ever deployed.

Size limit (``MAX_CODE_CHARS``) mirrors ``codefix/input/limits.py``'s ``MAX_SNIPPET_CHARS``
(block 20-A2, not yet merged into ``next`` as of this block) -- kept as an independent constant
here on purpose: this service must never trust that its caller already enforced the limit (a
different trust boundary), and reconciling the two values is 20-C2's job once both blocks land.
Likewise ``SUPPORTED_LANGUAGES`` mirrors ``codefix/input/language.py``'s two-value set (Python and
JavaScript; TypeScript snippets are tagged ``"javascript"`` and analysed by ESLint configured with
the TypeScript parser -- the self-contained ESLint config content itself, like the Semgrep CE own
rule pack, ships with the image and is out of this infra-only block's scope; see the
Dockerfile comments).
"""

from __future__ import annotations

import contextlib
import json
import os
import resource
import shutil
import signal
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

# --- constants --------------------------------------------------------------------------------

# Mirrors codefix/input/language.py::SUPPORTED_LANGUAGES (block 20-A2).
SUPPORTED_LANGUAGES: tuple[str, ...] = ("python", "javascript")

# Mirrors codefix/input/limits.py::MAX_SNIPPET_CHARS (block 20-A2) -- independent constant, see
# module docstring.
MAX_CODE_CHARS = 20_000

_FILE_SUFFIX: dict[str, str] = {"python": ".py", "javascript": ".js"}

# Per-tool subprocess limits (env-overridable so the k8s/compose manifest can tune them without a
# code change; defaults are deliberately tight -- a single snippet never needs more).
TOOL_TIMEOUT_SECONDS = int(os.environ.get("SANDBOX_TOOL_TIMEOUT_SECONDS", "20"))
TOOL_CPU_SECONDS = int(os.environ.get("SANDBOX_TOOL_CPU_SECONDS", "10"))
# 2 GiB (not the previous 512 MiB): this is a virtual-ADDRESS-SPACE cap (RLIMIT_AS), not a
# physical-memory one -- Node/V8 reserves several GiB of virtual address space up front for its
# code range/pointer-compression cage on process start regardless of how little JS it actually
# runs, so ESLint crashed immediately ("Fatal process out of memory: Failed to reserve virtual
# memory for CodeRange") under the previous cap on a real container run; the pod's own cgroup
# memory limit (deploy/k8s/sandbox/deployment.yaml, 256Mi) still bounds actual physical usage.
TOOL_MEMORY_BYTES = int(os.environ.get("SANDBOX_TOOL_MEMORY_BYTES", str(2 * 1024 * 1024 * 1024)))
# Caps how many EXTRA processes/threads the analyser (and anything it
# forks) may create under this UID, on top of whatever that UID already owns the moment the tool
# starts (RLIMIT_NPROC is a per-UID ceiling on Linux -- it counts every process AND thread for
# that UID system-wide, not just this subprocess's own descendants, so an ABSOLUTE cap would
# break on any UID that already runs other processes -- e.g. a shared dev/test user -- even
# though it is safe in the sandbox's own dedicated, near-empty UID 10001). A fork-bomb-shaped
# analyser invocation still hits this relative ceiling quickly. 64 (not the previous 16): on a
# real container run, semgrep's own startup overhead (background threads for its disabled
# telemetry client) needed >16 (measured floor ~24) and Node/ESLint's own worker-thread pool
# needed even more (measured floor ~40); 64 keeps a safety margin above both measured floors.
TOOL_MAX_EXTRA_PROCESSES = int(os.environ.get("SANDBOX_TOOL_MAX_EXTRA_PROCESSES", "64"))
MAX_TOOL_OUTPUT_BYTES = 1_000_000

# Where the Semgrep rule pack / self-contained ESLint config live inside the image (their own
# content is out of this infra block's scope -- see the Dockerfile).
SEMGREP_RULES_DIR = Path(os.environ.get("SANDBOX_SEMGREP_RULES_DIR", "/opt/sandbox/semgrep-rules"))
ESLINT_CONFIG_PATH = Path(os.environ.get("SANDBOX_ESLINT_CONFIG", "/opt/sandbox/eslint.config.js"))

SANDBOX_WORKDIR = Path(os.environ.get("SANDBOX_WORKDIR", tempfile.gettempdir()))


# --- errors (fail-closed: every failure mode raises, none silently returns an empty result) ----


class SandboxError(Exception):
    """Base class for every error this service can raise."""


class UnsupportedLanguageError(SandboxError):
    def __init__(self, language: str) -> None:
        super().__init__(f"unsupported language: {language!r} (supported: {SUPPORTED_LANGUAGES})")
        self.language = language


class EmptySnippetError(SandboxError):
    def __init__(self) -> None:
        super().__init__("snippet is empty")


class SnippetTooLargeError(SandboxError):
    def __init__(self, size: int) -> None:
        super().__init__(f"snippet too large ({size} chars, max {MAX_CODE_CHARS})")
        self.size = size


class ToolTimeoutError(SandboxError):
    """Raised when a tool subprocess exceeds its wall-clock budget. ``_run_tool`` kills the
    child's entire process GROUP (``os.killpg``, not a lone ``proc.kill()``) before raising this
    ("time-limit overrun killed"; DA-20-C1 medium finding: a plain ``proc.kill()`` only
    reaches the direct child, leaving any grandchild process it forked running)."""

    def __init__(self, tool: str, timeout: float) -> None:
        super().__init__(f"{tool} exceeded its {timeout}s time limit and was killed")
        self.tool = tool


class ToolMissingError(SandboxError):
    """Raised when a required analyser binary is not on PATH -- never silently skipped (a
    standing project rule: an analyser that is absent must never be mistaken for "no findings")."""

    def __init__(self, tool: str) -> None:
        super().__init__(f"{tool} is not installed in this image")
        self.tool = tool


class ToolOutputError(SandboxError):
    def __init__(self, tool: str, excerpt: str) -> None:
        super().__init__(f"{tool} produced unparseable output: {excerpt[:200]!r}")
        self.tool = tool


class ToolCrashedError(SandboxError):
    """DA-20-C1-1 (blocker fix): raised when a tool subprocess exits with a code outside its
    ``accepted_exit_codes`` (bandit/semgrep/eslint all use 0 = clean, 1 = ran fine with findings
    -- any OTHER code means the tool itself crashed: bad rule-pack path, missing config, an
    internal error). Checked BEFORE the output is parsed, so a crash that happens to produce
    empty/unparseable stdout on a non-zero exit is never mistaken for "ran fine, zero findings"
    (the actual fail-open bug this closes -- every parser's own "empty stdout -> no results"
    fallback exists only for a genuinely clean exit, not a crash)."""

    def __init__(self, tool: str, returncode: int, stderr_excerpt: str) -> None:
        super().__init__(
            f"{tool} exited with unexpected code {returncode}: {stderr_excerpt[:200]!r}"
        )
        self.tool = tool
        self.returncode = returncode


# --- data models --------------------------------------------------------------------------------


class Finding(BaseModel):
    tool: str
    rule_id: str
    severity: str
    line: int | None = None
    message: str


class AnalyseRequest(BaseModel):
    language: str
    code: str

    @field_validator("language")
    @classmethod
    def _language_supported(cls, value: str) -> str:
        if value not in SUPPORTED_LANGUAGES:
            raise ValueError(f"unsupported language: {value!r}")
        return value

    @field_validator("code")
    @classmethod
    def _code_within_limits(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("snippet is empty")
        if len(value) > MAX_CODE_CHARS:
            raise ValueError(f"snippet too large ({len(value)} chars, max {MAX_CODE_CHARS})")
        return value


class AnalyseResponse(BaseModel):
    findings: list[Finding]
    tools_run: list[str] = Field(default_factory=list)


# --- tool registry (command construction + output parsing, no execution of the snippet) --------


@dataclass(frozen=True)
class ToolSpec:
    name: str
    build_command: Callable[[Path], list[str]]
    parse_output: Callable[[str], list[Finding]]
    # DA-20-C1-1: bandit/semgrep/eslint all exit 0 (clean) or 1 (ran fine, findings present) --
    # any other code means the tool crashed rather than ran, checked in `_run_tool` BEFORE
    # `parse_output` ever sees the (possibly empty) stdout.
    accepted_exit_codes: frozenset[int] = field(default_factory=lambda: frozenset({0, 1}))


def _severity(value: Any, mapping: dict[str, str] | None = None) -> str:
    text = str(value).strip().lower()
    if mapping and text in mapping:
        return mapping[text]
    return text or "undefined"


def _parse_bandit_output(stdout: str) -> list[Finding]:
    parsed = json.loads(stdout) if stdout.strip() else {"results": []}
    results = parsed.get("results", [])
    return [
        Finding(
            tool="bandit",
            rule_id=str(result.get("test_id", "unknown")),
            severity=_severity(result.get("issue_severity", "undefined")),
            line=result.get("line_number"),
            message=str(result.get("issue_text", "")),
        )
        for result in results
    ]


_ESLINT_SEVERITY = {"1": "medium", "2": "high"}


def _parse_eslint_output(stdout: str) -> list[Finding]:
    parsed = json.loads(stdout) if stdout.strip() else []
    findings: list[Finding] = []
    for file_result in parsed:
        for msg in file_result.get("messages", []):
            findings.append(
                Finding(
                    tool="eslint",
                    rule_id=str(msg.get("ruleId") or "unknown"),
                    severity=_severity(msg.get("severity", 1), _ESLINT_SEVERITY),
                    line=msg.get("line"),
                    message=str(msg.get("message", "")),
                )
            )
    return findings


_SEMGREP_SEVERITY = {"info": "info", "warning": "medium", "error": "high"}


def _parse_semgrep_output(stdout: str) -> list[Finding]:
    parsed = json.loads(stdout) if stdout.strip() else {"results": []}
    findings: list[Finding] = []
    for result in parsed.get("results", []):
        extra = result.get("extra", {})
        start = result.get("start") or {}
        findings.append(
            Finding(
                tool="semgrep",
                rule_id=str(result.get("check_id", "unknown")),
                severity=_severity(extra.get("severity", "undefined"), _SEMGREP_SEVERITY),
                line=start.get("line"),
                message=str(extra.get("message", "")),
            )
        )
    return findings


def _bandit_spec() -> ToolSpec:
    return ToolSpec(
        name="bandit",
        build_command=lambda path: ["bandit", "-f", "json", "-q", str(path)],
        parse_output=_parse_bandit_output,
    )


def _eslint_spec() -> ToolSpec:
    return ToolSpec(
        name="eslint",
        # ESLint 9's flat config (the "eslint.config.js"-style file ESLINT_CONFIG_PATH points
        # at) already ignores any ambient .eslintrc.* file on its own -- unlike
        # ESLint 8's classic config mode, flat config has no "--no-eslintrc" flag at all. Passing
        # it is a hard CLI parse error on ESLint 9 (exit code 2, "Invalid option"), which the
        # ToolCrashedError check below (code outside {0, 1}) would otherwise report as a crash
        # against every JavaScript snippet.
        build_command=lambda path: [
            "eslint",
            "--format",
            "json",
            "-c",
            str(ESLINT_CONFIG_PATH),
            str(path),
        ],
        parse_output=_parse_eslint_output,
    )


def _semgrep_spec() -> ToolSpec:
    return ToolSpec(
        name="semgrep",
        # --metrics=off + --disable-version-check: no telemetry call AND no "is a newer version
        # available" lookup against semgrep.dev, even if egress were ever permitted (defense in
        # depth alongside the NetworkPolicy's own default-deny egress) -- with no network at all
        # (the NetworkPolicy's real deny, or local --network none), the version-check's own HTTP
        # client otherwise blocks for several times its own configured timeout before giving up,
        # instead of failing instantly. --jobs 1: semgrep's default parallelism is one worker
        # process per host CPU core, which on any multi-core host (the sandbox pod itself only
        # requests a quarter of one CPU, never bursts) forks far more processes than
        # `_apply_resource_limits`'s RLIMIT_NPROC headroom allows, crashing with "Resource
        # temporarily unavailable" before the scan even starts -- single-file, single-snippet
        # analysis gets no benefit from parallel workers anyway.
        build_command=lambda path: [
            "semgrep",
            "--config",
            str(SEMGREP_RULES_DIR),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            "--jobs",
            "1",
            str(path),
        ],
        parse_output=_parse_semgrep_output,
    )


TOOL_REGISTRY: dict[str, tuple[ToolSpec, ...]] = {
    "python": (_bandit_spec(), _semgrep_spec()),
    "javascript": (_eslint_spec(), _semgrep_spec()),
}


# --- subprocess execution (resource limits, timeout, no writes outside the given workdir) ------


def _count_processes_for_current_uid() -> int:
    """Number of processes/threads ``/proc`` currently attributes to this process's own UID.
    Best-effort: any error (no ``/proc``, a race where an entry disappears mid-scan) returns
    ``0`` so the caller falls back to treating the ceiling as "no extra headroom", which only
    makes ``RLIMIT_NPROC`` stricter, never silently skips it."""
    uid = os.getuid()
    count = 0
    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        return 0
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            with open(f"/proc/{entry.name}/status", encoding="utf-8") as handle:
                for line in handle:
                    if line.startswith("Uid:"):
                        if int(line.split()[1]) == uid:
                            count += 1
                        break
        except (OSError, ValueError, IndexError):
            continue
    return count


def _apply_resource_limits() -> None:
    """``preexec_fn`` run in the forked child before exec: caps CPU time, address space and
    process count so a runaway/malicious analyser invocation cannot exhaust the pod's resources
    even if the k8s-level container limits (``deploy/k8s/sandbox/**``) were ever misconfigured --
    defense in depth, not a substitute for them. ``RLIMIT_NPROC`` (DA-20-C1 medium finding) caps a
    fork bomb at "whatever this UID already had" + a fixed headroom (see
    ``TOOL_MAX_EXTRA_PROCESSES``), combined with ``start_new_session=True`` in ``_run_tool`` (own
    process group, so a timeout kill reaches every process the tool forked, not just itself)."""
    resource.setrlimit(resource.RLIMIT_CPU, (TOOL_CPU_SECONDS, TOOL_CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (TOOL_MEMORY_BYTES, TOOL_MEMORY_BYTES))
    nproc_ceiling = _count_processes_for_current_uid() + TOOL_MAX_EXTRA_PROCESSES
    resource.setrlimit(resource.RLIMIT_NPROC, (nproc_ceiling, nproc_ceiling))


def _run_tool(
    spec: ToolSpec, path: Path, *, timeout: float = TOOL_TIMEOUT_SECONDS
) -> list[Finding]:
    command = spec.build_command(path)
    if shutil.which(command[0]) is None:
        raise ToolMissingError(spec.name)
    # Popen (not subprocess.run) + start_new_session=True: the child becomes its own session
    # leader, so its pid is also its process group id -- a timeout can then os.killpg() the WHOLE
    # group (the tool and anything it forked), not just the direct child (DA-20-C1 medium
    # finding: subprocess.run's own timeout handling only ever calls proc.kill() on the direct
    # child, which leaves a grandchild process running).
    proc = subprocess.Popen(  # noqa: S603 -- fixed, non-shell argv; no snippet content on argv
        command,
        cwd=str(path.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        preexec_fn=_apply_resource_limits,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()  # reap, avoid a zombie
        raise ToolTimeoutError(spec.name, timeout) from None
    # DA-20-C1-1 (blocker): checked BEFORE parse_output -- a crash (bad config, internal error)
    # that happens to exit non-zero with empty/unparseable stdout must never be read as "ran
    # fine, zero findings" (every parser's own "empty stdout -> no results" fallback is only
    # correct for an actually-clean exit).
    if proc.returncode not in spec.accepted_exit_codes:
        raise ToolCrashedError(spec.name, proc.returncode, stderr)
    output = stdout[:MAX_TOOL_OUTPUT_BYTES]
    try:
        return spec.parse_output(output)
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as exc:
        raise ToolOutputError(spec.name, output) from exc


def _write_snippet(code: str, language: str, workdir: Path) -> Path:
    workdir.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=str(workdir), suffix=_FILE_SUFFIX[language])
    path = Path(name)
    try:
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(code)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def run_analysis(language: str, code: str, *, workdir: Path | None = None) -> AnalyseResponse:
    """Validate, run every registered tool for ``language`` over ``code``, and return the combined
    findings. Fail-closed: any tool error (missing binary, timeout, unparseable output) aborts the
    whole analysis rather than returning a partial, falsely-reassuring result. The snippet is
    written only inside ``workdir`` (the pod's tmpfs scratch mount in production) and is always
    removed again, even on error."""
    if language not in SUPPORTED_LANGUAGES:
        raise UnsupportedLanguageError(language)
    if not code or not code.strip():
        raise EmptySnippetError()
    if len(code) > MAX_CODE_CHARS:
        raise SnippetTooLargeError(len(code))

    target_dir = workdir or SANDBOX_WORKDIR
    path = _write_snippet(code, language, target_dir)
    try:
        findings: list[Finding] = []
        tools_run: list[str] = []
        for spec in TOOL_REGISTRY[language]:
            findings.extend(_run_tool(spec, path))
            tools_run.append(spec.name)
        return AnalyseResponse(findings=findings, tools_run=tools_run)
    finally:
        path.unlink(missing_ok=True)


# --- HTTP service ---------------------------------------------------------------------------


def _refuse_root() -> None:
    """Security control, never dormant (X13): the sandbox image's own process refuses to run as
    root even if the k8s/compose manifest's ``runAsNonRoot``/``USER`` were ever misconfigured."""
    getuid = getattr(os, "getuid", None)
    if getuid is not None and getuid() == 0:
        raise RuntimeError("sandbox runner service refuses to start as root (uid 0)")


_STATUS_MAP = {
    UnsupportedLanguageError: 400,
    EmptySnippetError: 400,
    SnippetTooLargeError: 413,
    ToolTimeoutError: 504,
    ToolMissingError: 500,
    ToolOutputError: 500,
    ToolCrashedError: 500,
}


def create_app() -> FastAPI:
    # No interactive docs/schema exposed: this service has no legitimate caller besides the
    # worker (enforced at the NetworkPolicy level too -- defense in depth).
    app = FastAPI(title="secrag-sandbox-runner", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health() -> dict[str, str]:
        # Process-only check (mirrors rag_app.api.app's own liveness contract): never touches the
        # filesystem or spawns a subprocess, so a slow/stuck analyser never fails liveness.
        return {"status": "ok"}

    @app.post("/v1/analyse", response_model=AnalyseResponse)
    def analyse(request: AnalyseRequest) -> AnalyseResponse:
        try:
            return run_analysis(request.language, request.code)
        except SandboxError as exc:
            status_code = _STATUS_MAP.get(type(exc), 500)
            # Internal tool errors (missing binary / unparseable output) never leak the raw
            # message to the caller (could contain a filesystem path); client errors are safe to
            # echo back since they only describe the caller's own request.
            detail = str(exc) if status_code < 500 else "analysis failed"
            raise HTTPException(status_code=status_code, detail=detail) from exc

    return app


def main() -> None:
    _refuse_root()
    import uvicorn

    uvicorn.run(create_app(), host="0.0.0.0", port=int(os.environ.get("SANDBOX_PORT", "8090")))


if __name__ == "__main__":
    main()
