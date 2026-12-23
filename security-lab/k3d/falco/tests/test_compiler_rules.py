"""security-lab/k3d/falco/tests/test_compiler_rules.py — proves the LaTeX-compiler-pod Falco
rule group's own conditions (security-lab/k3d/falco/rules.yaml) against planted, synthetic
stand-in events, never real attack traffic (docs/security/PENTEST_ROE.md §1).

**Boundary, stated plainly:** there is no real Falco process and no running cluster target
involved here (the compiler pod these rules target is not deployed in this environment yet,
and this project never installs anything onto the orchestrator's k3d cluster from a
block). This module parses the actual condition strings out of rules.yaml and evaluates them
with a small, purpose-built translator (Falco's condition syntax is a small enough subset
here -- `and`/`or`/`not`, `=`, `startswith`, `in (...)`, parentheses, and the four stock-macro
names this file's rules reference) rather than a second, hand-maintained copy of the boolean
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

RULES_PATH = Path(__file__).resolve().parent.parent / "rules.yaml"

_STOCK_MACROS = {
    "spawned_process": '(_cls(E) == "spawn")',
    "inbound_outbound": '(_cls(E) in ("inbound", "outbound"))',
    "open_read": '(_cls(E) == "open_read")',
    "open_write": '(_cls(E) == "open_write")',
}

_FIELD_RE = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+\b")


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
    text = re.sub(r"(\b[\w.]+\b)\s+startswith\s+(\"[^\"]*\")", r"_startswith(\1, \2)", text)
    text = re.sub(r"(\b[\w.]+\b)\s=\s(\"[^\"]*\")", r"\1 == \2", text)
    for name, repl in _STOCK_MACROS.items():
        text = re.sub(rf"\b{name}\b", repl, text)
    text = _FIELD_RE.sub(lambda m: f'E.get("{m.group(0)}")', text)
    return text


def compile_condition(condition: str, macros: dict[str, str], lists: dict[str, list[str]]):
    py_source = _translate(_expand_macros(condition.strip(), macros), lists)
    code = compile(py_source, "<falco-condition>", "eval")

    def _evaluate(event: dict[str, Any]) -> bool:
        env = {
            "E": event,
            "_startswith": lambda s, p: bool(s) and str(s).startswith(p),
            "_cls": lambda e: e.get("class"),
        }
        return bool(eval(code, {"__builtins__": {}}, env))  # noqa: S307 - own repo file, not untrusted input

    return _evaluate


def _rule_matcher(rule_name: str):
    macros, lists, rules = _load_rules()
    return compile_condition(rules[rule_name]["condition"], macros, lists)


# --- planted, synthetic stand-in events -----------------------------------------------------

COMPILER_POD = {"k8s.ns.name": "secrag", "k8s.pod.name": "tex-compiler-7f9c-abcde"}
OTHER_POD = {"k8s.ns.name": "secrag", "k8s.pod.name": "backend-5f9c-abcde"}
OTHER_NAMESPACE = {"k8s.ns.name": "default", "k8s.pod.name": "tex-compiler-7f9c-abcde"}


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


def test_open_rule_ignores_files_inside_work_or_the_tex_install() -> None:
    match = _rule_matcher("File opened outside /work in the LaTeX compiler pod")
    assert not match({**COMPILER_POD, "class": "open_write", "fd.name": "/work/job.tex"})
    assert not match({**COMPILER_POD, "class": "open_read", "fd.name": "/usr/share/texlive/x.sty"})
