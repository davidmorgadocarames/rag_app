"""backend/tests/security/test_k3d_audit_policy.py — the k8s API audit policy is narrowed to
the app's own namespace ("secrag") rather than matching every namespace in the cluster, and
secret/configmap VALUES are still never logged (docs/security/PENTEST_ROE.md §5). No
cluster involved: this only parses the committed YAML file (never applied from this block,
see security-lab/k3d/README.md).

Lives under backend/tests/ (collected by the gate and CI's pytest run) rather than next to
the policy file it exercises, so an edit that breaks the narrowing fails the normal test run
instead of only a manual, uncollected invocation. The policy file is resolved from the repo
root, not from this file's own location.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
POLICY_PATH = REPO_ROOT / "security-lab" / "k3d" / "audit-policy.yaml"


def _load_rules() -> list[dict]:
    policy = yaml.safe_load(POLICY_PATH.read_text())
    assert policy["apiVersion"] == "audit.k8s.io/v1"
    assert policy["kind"] == "Policy"
    return policy["rules"]


def _resource_names(rule: dict) -> set[str]:
    names: set[str] = set()
    for group in rule.get("resources", []):
        names.update(group.get("resources", []))
    return names


def test_namespaced_app_resources_are_scoped_to_the_app_namespace() -> None:
    rules = _load_rules()
    namespaced_rules = [r for r in rules if {"pods", "pods/exec"} & _resource_names(r)]
    assert namespaced_rules, "expected a rule covering pods/pods-exec"
    for rule in namespaced_rules:
        assert rule.get("namespaces") == ["secrag"]


def test_cluster_scoped_rbac_resources_have_no_namespace_filter() -> None:
    rules = _load_rules()
    cluster_rules = [r for r in rules if "clusterroles" in _resource_names(r)]
    assert cluster_rules, "expected a rule covering clusterroles"
    for rule in cluster_rules:
        assert "namespaces" not in rule


def test_secrets_and_configmaps_are_never_logged_above_metadata_level() -> None:
    rules = _load_rules()
    for rule in rules:
        if {"secrets", "configmaps"} & _resource_names(rule):
            assert rule["level"] == "Metadata"


def test_secrets_configmaps_rule_is_scoped_to_the_app_namespace() -> None:
    rules = _load_rules()
    secret_rules = [r for r in rules if "secrets" in _resource_names(r)]
    assert secret_rules
    for rule in secret_rules:
        assert rule.get("namespaces") == ["secrag"]
