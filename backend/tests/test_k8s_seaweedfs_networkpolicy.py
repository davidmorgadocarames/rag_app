"""16a-s3-auth (DEC-147 A3): a pure YAML-shape assertion on
``deploy/k8s/base/services/seaweedfs.yaml``'s ``seaweedfs-ingress`` NetworkPolicy -- no cluster
needed (live enforcement was verified directly against the real k3d cluster, see
docs/BACKUP_RESTORE.md "16a-s3-auth"). Same convention as
test_k8s_backend_egress_policy.py: this guards against a future edit silently dropping one of
the three legitimate ingress sources or the self-rule SeaweedFS's own master/volume/filer
sub-components need (they register with each other via the pod's own IP, not only loopback)."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "deploy" / "k8s" / "base" / "services" / "seaweedfs.yaml"


def _documents() -> list[dict]:
    text = MANIFEST.read_text(encoding="utf-8")
    return [doc for doc in yaml.safe_load_all(text) if doc]


def _network_policy() -> dict:
    policies = [doc for doc in _documents() if doc.get("kind") == "NetworkPolicy"]
    assert len(policies) == 1, "expected exactly one NetworkPolicy in seaweedfs.yaml"
    return policies[0]


def test_manifest_has_deployment_service_and_networkpolicy() -> None:
    kinds = {doc["kind"] for doc in _documents()}
    assert kinds == {"Deployment", "Service", "NetworkPolicy"}


def test_networkpolicy_targets_the_seaweedfs_pod() -> None:
    policy = _network_policy()
    assert policy["spec"]["podSelector"]["matchLabels"] == {"app.kubernetes.io/name": "seaweedfs"}
    assert policy["spec"]["policyTypes"] == ["Ingress"]


def _ingress_rules() -> list[dict]:
    return _network_policy()["spec"]["ingress"]


def test_self_traffic_is_allowed_on_every_port() -> None:
    """SeaweedFS's own master/volume/filer/S3 sub-components dial each other via the pod's own
    IP (confirmed live, not just loopback) -- a rule restricted to the self label with NO
    `ports` key (meaning: all ports) must be present, or the policy would also block
    SeaweedFS's own internal registration/heartbeat traffic."""
    self_from = [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "seaweedfs"}}}]
    rules = _ingress_rules()
    self_rules = [rule for rule in rules if rule.get("from") == self_from]
    assert self_rules, "no ingress rule allows SeaweedFS's own pod as a source"
    assert "ports" not in self_rules[0], "the self rule must not be restricted to a single port"


def test_only_the_three_legitimate_sources_reach_the_s3_port() -> None:
    rules = _ingress_rules()
    s3_rules = [rule for rule in rules if any(p.get("port") == 8333 for p in rule.get("ports", []))]
    assert len(s3_rules) == 1, "expected exactly one rule scoped to the S3 port"
    rule = s3_rules[0]
    selectors = {tuple(sorted(src["podSelector"]["matchLabels"].items())) for src in rule["from"]}
    expected = {
        (("cnpg.io/cluster", "secrag-pg"),),
        (("app.kubernetes.io/name", "backup-objlock-init"),),
        (("app.kubernetes.io/name", "backup-objlock-drill"),),
    }
    assert selectors == expected
    protocols = {p.get("protocol") for p in rule["ports"]}
    assert protocols == {"TCP"}


def test_no_other_ingress_rules_exist() -> None:
    """Regression guard: exactly two rules (self, the three S3-port sources) -- nothing else
    should be able to reach seaweedfs at all."""
    assert len(_ingress_rules()) == 2
