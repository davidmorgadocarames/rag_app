"""backend/tests/security/test_falco_compiler_rules.py — proves the LaTeX-compiler-pod Falco
rule group's own conditions (security-lab/k3d/falco/rules.yaml) against planted, synthetic
stand-in events, never real attack traffic (docs/security/PENTEST_ROE.md §1).

Lives under backend/tests/ (collected by the gate and CI's pytest run) rather than next to
the rule file it exercises, so a rule edit that breaks these conditions fails the normal
test run instead of only a manual, uncollected invocation. The rule file is resolved from the
repo root, not from this file's own location.

**Boundary, stated plainly:** there is no real Falco process and no running cluster target
involved here (the compiler pod these rules target is not deployed in this environment yet,
and this project never installs anything onto the orchestrator's k3d cluster from a
block). This module parses the actual condition strings out of rules.yaml and evaluates them
with a small, purpose-built translator (Falco's condition syntax is a small enough subset
here -- `and`/`or`/`not`, `=` against a quoted string or a bare integer, `startswith`,
`contains`, `in (...)`, parentheses, and the four stock-macro names this file's rules
reference) rather
than a second, hand-maintained copy of the boolean
logic, so a future edit to rules.yaml (e.g. widening the allowed path list) is exercised by
these same tests without also having to update a duplicate. It proves the *rule conditions*
match the right synthetic event shapes; it does not prove a real Falco process scanning the
real pod alerts -- that is a follow-up for whichever later piece of work brings that pod up.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
RULES_PATH = REPO_ROOT / "security-lab" / "k3d" / "falco" / "rules.yaml"

_STOCK_MACROS = {
    # Falco's open_read/open_write are not mutually exclusive: an O_RDWR open (Python
    # `open(path, "r+")`, Perl `+<`) is both at once (PPM_O_RDWR = RDONLY|WRONLY under the
    # hood). Modelled here with a third synthetic class, "open_read_write", that satisfies
    # both -- a test helper that kept them mutually exclusive could never exercise that case
    # (DA-22BB-12).
    "spawned_process": '(_cls(E) == "spawn")',
    "inbound_outbound": '(_cls(E) in ("inbound", "outbound"))',
    "open_read": '(_cls(E) in ("open_read", "open_read_write"))',
    "open_write": '(_cls(E) in ("open_write", "open_read_write"))',
}

_FIELD_RE = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+\b")
# A Falco string literal, double- or single-quoted (the rule file uses single quotes for the
# valkey command lines so the literal double quotes inside the real argv do not need
# escaping) -- used everywhere a quoted literal must be recognised, not translated as a field.
_STRING_LITERAL_RE = r'"[^"]*"|\'[^\']*\''


def _load_rules() -> tuple[dict[str, str], dict[str, list[str]], dict[str, dict[str, Any]]]:
    docs = yaml.safe_load(RULES_PATH.read_text())
    macros = {d["macro"]: d["condition"] for d in docs if "macro" in d}
    lists = {d["list"]: d["items"] for d in docs if "list" in d}
    rules = {d["rule"]: d for d in docs if "rule" in d}
    return macros, lists, rules


def _expand_macros(condition: str, macros: dict[str, str]) -> str:
    expanded = condition
    for _ in range(5):
        changed = False
        for name, body in macros.items():
            pattern = re.compile(rf"\b{re.escape(name)}\b")
            if pattern.search(expanded):
                expanded = pattern.sub(f"({body})", expanded)
                changed = True
        if not changed:
            break
    return expanded


def _in_list_sub(match: re.Match[str], lists: dict[str, list[str]]) -> str:
    field, listname = match.group(1), match.group(2).strip()
    items = lists.get(listname) or [tok.strip() for tok in listname.split(",") if tok.strip()]
    quoted = ", ".join(f'"{i}"' for i in items)
    return f"({field} in ({quoted},))"


def _translate(condition: str, lists: dict[str, list[str]]) -> str:
    text = condition
    text = re.sub(r"(\b[\w.]+\b)\s+in\s+\(([^()]*)\)", lambda m: _in_list_sub(m, lists), text)
    text = re.sub(
        rf"(\b[\w.]+\b)\s+startswith\s+({_STRING_LITERAL_RE})", r"_startswith(\1, \2)", text
    )
    text = re.sub(rf"(\b[\w.]+\b)\s+contains\s+({_STRING_LITERAL_RE})", r"_contains(\1, \2)", text)
    text = re.sub(rf"(\b[\w.]+\b)\s=\s({_STRING_LITERAL_RE}|-?\d+)", r"\1 == \2", text)
    for name, repl in _STOCK_MACROS.items():
        text = re.sub(rf"\b{name}\b", repl, text)
    # Field substitution must not touch dotted names INSIDE a quoted string literal (e.g.
    # the path literal "/etc/ld.so.cache" contains the dotted token "ld.so.cache", which is
    # not a field reference) -- stash every string literal first, substitute fields over
    # what remains, then restore the literals untouched.
    literals: list[str] = []

    def _stash(m: re.Match[str]) -> str:
        literals.append(m.group(0))
        return f"\x00{len(literals) - 1}\x00"

    text = re.sub(_STRING_LITERAL_RE, _stash, text)
    text = _FIELD_RE.sub(lambda m: f'E.get("{m.group(0)}")', text)
    text = re.sub(r"\x00(\d+)\x00", lambda m: literals[int(m.group(1))], text)
    return text


def compile_condition(condition: str, macros: dict[str, str], lists: dict[str, list[str]]):
    py_source = _translate(_expand_macros(condition.strip(), macros), lists)
    code = compile(py_source, "<falco-condition>", "eval")

    def _evaluate(event: dict[str, Any]) -> bool:
        env = {
            "E": event,
            "_startswith": lambda s, p: bool(s) and str(s).startswith(p),
            "_contains": lambda s, p: bool(s) and p in str(s),
            "_cls": lambda e: e.get("class"),
        }
        return bool(eval(code, {"__builtins__": {}}, env))  # noqa: S307 - own repo file, not untrusted input

    return _evaluate


def _rule_matcher(rule_name: str):
    macros, lists, rules = _load_rules()
    return compile_condition(rules[rule_name]["condition"], macros, lists)


def _compiler_pod_name_prefix() -> str:
    """The single source of truth for the compiler pod's name prefix: read straight out of
    rules.yaml's own `tex_compiler_pod` macro, never re-typed as a second literal, so a
    future rename of the macro's prefix cannot silently drift out of sync with a fixture
    that re-typed the same name as a second, independent literal.
    """
    macros, _lists, _rules = _load_rules()
    match = re.search(r'k8s\.pod\.name startswith "([^"]+)"', macros["tex_compiler_pod"])
    assert match, "tex_compiler_pod macro must use a k8s.pod.name startswith condition"
    return match.group(1)


TEX_COMPILER_POD_PREFIX = _compiler_pod_name_prefix()


def test_compiler_pod_prefix_matches_the_planned_texcompile_deployment() -> None:
    # The future compiler deployment's own manifests live under
    # deploy/k8s/base/texcompile/** and docker/texcompile/**, so the pod this rule group
    # targets is named "texcompile...".
    assert TEX_COMPILER_POD_PREFIX == "texcompile"


# --- planted, synthetic stand-in events -----------------------------------------------------

_COMPILER_POD_NAME = f"{TEX_COMPILER_POD_PREFIX}-7f9c-abcde"
COMPILER_POD = {"k8s.ns.name": "secrag", "k8s.pod.name": _COMPILER_POD_NAME}
OTHER_POD = {"k8s.ns.name": "secrag", "k8s.pod.name": "backend-5f9c-abcde"}
OTHER_NAMESPACE = {"k8s.ns.name": "default", "k8s.pod.name": _COMPILER_POD_NAME}


def test_shell_rule_matches_a_planted_shell_in_the_compiler_pod() -> None:
    match = _rule_matcher("Shell spawned in the LaTeX compiler pod")
    planted = {**COMPILER_POD, "class": "spawn", "proc.name": "bash", "user.name": "root"}
    assert match(planted)


def test_shell_rule_ignores_the_compiler_process_itself() -> None:
    match = _rule_matcher("Shell spawned in the LaTeX compiler pod")
    benign = {**COMPILER_POD, "class": "spawn", "proc.name": "pdflatex", "user.name": "texuser"}
    assert not match(benign)


def test_shell_rule_ignores_a_shell_in_a_different_pod_or_namespace() -> None:
    match = _rule_matcher("Shell spawned in the LaTeX compiler pod")
    assert not match({**OTHER_POD, "class": "spawn", "proc.name": "bash"})
    assert not match({**OTHER_NAMESPACE, "class": "spawn", "proc.name": "bash"})


def test_network_rule_matches_a_planted_connection_from_the_compiler_pod() -> None:
    match = _rule_matcher("Network connection from the LaTeX compiler pod")
    planted = {**COMPILER_POD, "class": "outbound", "fd.name": "93.184.216.34:443"}
    assert match(planted)
    planted_in = {**COMPILER_POD, "class": "inbound", "fd.name": "0.0.0.0:8080"}
    assert match(planted_in)


def test_network_rule_ignores_a_connection_outside_the_compiler_pod() -> None:
    match = _rule_matcher("Network connection from the LaTeX compiler pod")
    assert not match({**OTHER_POD, "class": "outbound", "fd.name": "93.184.216.34:443"})


def test_open_rule_matches_a_planted_file_outside_work() -> None:
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    planted = {
        **COMPILER_POD,
        "class": "open_write",
        "fd.name": "/etc/shadow",
        "proc.name": "pdflatex",
    }
    assert match(planted)


def test_open_rule_matches_a_lookalike_path_that_is_not_really_inside_work() -> None:
    # "/workspace/..." starts with the 5 characters "/work" but is not inside /work itself;
    # a prefix-only check (fd.name startswith "/work") would wrongly treat it as safe.
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    assert match({**COMPILER_POD, "class": "open_write", "fd.name": "/workspace/escape.tex"})


def test_open_rule_ignores_files_inside_work_itself() -> None:
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    assert not match({**COMPILER_POD, "class": "open_write", "fd.name": "/work"})
    assert not match({**COMPILER_POD, "class": "open_write", "fd.name": "/work/job.tex"})


def test_open_rule_ignores_the_tex_install_and_proc_dev() -> None:
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    assert not match({**COMPILER_POD, "class": "open_read", "fd.name": "/usr/share/texlive/x.sty"})
    assert not match({**COMPILER_POD, "class": "open_read", "fd.name": "/proc/1/status"})
    assert not match({**COMPILER_POD, "class": "open_read", "fd.name": "/dev/null"})


def test_open_rule_allows_the_runtime_read_paths_a_tex_compile_needs() -> None:
    # Every dynamically linked exec opens the loader cache and the loader itself; a Debian
    # TeX Live also reads its own config tree. Without this allow-list every compile would
    # raise a CRITICAL alert on its own normal startup.
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    assert not match({**COMPILER_POD, "class": "open_read", "fd.name": "/etc/ld.so.cache"})
    assert not match(
        {**COMPILER_POD, "class": "open_read", "fd.name": "/lib/x86_64-linux-gnu/libc.so.6"}
    )
    texmf_cnf = {**COMPILER_POD, "class": "open_read", "fd.name": "/etc/texmf/web2c/texmf.cnf"}
    assert not match(texmf_cnf)


def test_non_tty_shell_rule_matches_a_non_interactive_shell_outside_the_compiler_pod() -> None:
    # Falco's own stock "Terminal shell in container" rule requires proc.tty != 0 and so
    # misses a non-interactive `kubectl exec pod -- sh -c ...`; this custom rule closes that
    # gap for the rest of the app namespace.
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {**OTHER_POD, "class": "spawn", "proc.name": "sh", "proc.tty": 0}
    assert match(planted)


def test_non_tty_shell_rule_ignores_an_interactive_shell() -> None:
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    assert not match({**OTHER_POD, "class": "spawn", "proc.name": "sh", "proc.tty": 1234})


def test_non_tty_shell_rule_ignores_the_compiler_pod_to_avoid_double_alerting() -> None:
    # The compiler pod already has its own unconditional (tty or not) CRITICAL rule above.
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    assert not match({**COMPILER_POD, "class": "spawn", "proc.name": "sh", "proc.tty": 0})


# --- known-legitimate non-interactive shells: excluded by pod identity AND exact command
# line, never by pod alone, so an unexpected shell in the same pod still raises the rule -----

VALKEY_POD = {"k8s.ns.name": "secrag", "k8s.pod.name": "valkey-6f7c9d-abcde"}
ROLES_JOB_POD = {"k8s.ns.name": "secrag", "k8s.pod.name": "roles-7f9c2-abcde"}


def test_non_tty_shell_rule_ignores_the_valkey_container_entrypoint() -> None:
    # deploy/k8s/base/services/valkey.yaml's command: ["sh", "-c", 'exec valkey-server ...'].
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **VALKEY_POD,
        "class": "spawn",
        "proc.name": "sh",
        "proc.tty": 0,
        "proc.cmdline": (
            'sh -c exec valkey-server --requirepass "$VALKEY_PASSWORD" ' '--save "" --appendonly no'
        ),
    }
    assert not match(planted)


def test_non_tty_shell_rule_ignores_the_valkey_readiness_probe() -> None:
    # Same file's readinessProbe.exec.command: ["sh", "-c", "valkey-cli ... ping | grep -q PONG"],
    # run every periodSeconds: 10.
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **VALKEY_POD,
        "class": "spawn",
        "proc.name": "sh",
        "proc.tty": 0,
        "proc.cmdline": 'sh -c valkey-cli -a "$VALKEY_PASSWORD" ping | grep -q PONG',
    }
    assert not match(planted)


def test_non_tty_shell_rule_still_fires_on_an_unexpected_shell_in_the_valkey_pod() -> None:
    # The allow-list is command-exact, not pod-wide: a different command in the same pod
    # must still raise the rule.
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **VALKEY_POD,
        "class": "spawn",
        "proc.name": "sh",
        "proc.tty": 0,
        "proc.cmdline": "sh -c cat /etc/shadow",
    }
    assert match(planted)


def test_non_tty_shell_rule_ignores_the_roles_job_script_run() -> None:
    # deploy/k8s/base/jobs/roles-job.yaml's command: ["bash", "/secrag/scripts/db/apply_roles.sh"].
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **ROLES_JOB_POD,
        "class": "spawn",
        "proc.name": "bash",
        "proc.tty": 0,
        "proc.cmdline": "bash /secrag/scripts/db/apply_roles.sh",
    }
    assert not match(planted)


def test_non_tty_shell_rule_still_fires_on_an_unexpected_shell_in_the_roles_pod() -> None:
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **ROLES_JOB_POD,
        "class": "spawn",
        "proc.name": "bash",
        "proc.tty": 0,
        "proc.cmdline": "bash -c curl http://evil.example",
    }
    assert match(planted)


# --- DA-22BB-11: the allow-list macros must match the EXACT command line, not merely
# contain the same substring an attacker command could also contain --------------------------


def test_non_tty_shell_rule_still_fires_when_a_command_merely_contains_valkey_cli() -> None:
    # A substring check (`proc.cmdline contains "valkey-cli"`) would wrongly exclude this: the
    # attacker's own shell just mentions the same word inside a longer, different command.
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **VALKEY_POD,
        "class": "spawn",
        "proc.name": "sh",
        "proc.tty": 0,
        "proc.cmdline": 'sh -c "valkey-cli ping; curl evil"',
    }
    assert match(planted)


def test_non_tty_shell_rule_still_fires_when_a_command_contains_exec_valkey_server() -> None:
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **VALKEY_POD,
        "class": "spawn",
        "proc.name": "sh",
        "proc.tty": 0,
        "proc.cmdline": 'sh -c "echo exec valkey-server; curl evil"',
    }
    assert match(planted)


def test_non_tty_shell_rule_still_fires_when_a_command_merely_contains_apply_roles_sh() -> None:
    # Same weakness, lower impact, in roles_job_shell (`contains "apply_roles.sh"`).
    match = _rule_matcher("Non-interactive shell spawned in the app namespace")
    planted = {
        **ROLES_JOB_POD,
        "class": "spawn",
        "proc.name": "bash",
        "proc.tty": 0,
        "proc.cmdline": 'bash -c "x apply_roles.sh"',
    }
    assert match(planted)


# --- the /work allow-list also covers a Debian-based TeX Live's normal runtime reads -------


def test_open_rule_allows_the_debian_texmf_layout_and_localtime() -> None:
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    fmt_file = {
        **COMPILER_POD,
        "class": "open_read",
        "fd.name": "/var/lib/texmf/web2c/pdftex/pdflatex.fmt",
    }
    assert not match(fmt_file)
    assert not match({**COMPILER_POD, "class": "open_read", "fd.name": "/etc/localtime"})


def test_open_rule_allows_name_resolution_files_read_only() -> None:
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    for path in ("/etc/passwd", "/etc/group", "/etc/nsswitch.conf"):
        assert not match({**COMPILER_POD, "class": "open_read", "fd.name": path})


def test_open_rule_still_flags_a_write_to_a_name_resolution_file() -> None:
    # Read-only allow-list: a WRITE to one of those files stays a CRITICAL even in the
    # compiler pod.
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    assert match({**COMPILER_POD, "class": "open_write", "fd.name": "/etc/passwd"})


def test_open_rule_still_flags_a_read_write_open_of_a_name_resolution_file() -> None:
    # DA-22BB-12: Falco's open_read/open_write are not mutually exclusive -- an O_RDWR open
    # (Python `open(path, "r+")`, Perl `+<`) is both at once, so a naive
    # `not (open_read and (...))` wrongly treats it as read-only and excludes it. The rule
    # must require open_read AND NOT open_write before allowing it.
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    for path in ("/etc/passwd", "/etc/group", "/etc/nsswitch.conf"):
        assert match({**COMPILER_POD, "class": "open_read_write", "fd.name": path})
