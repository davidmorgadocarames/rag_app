"""T19.1.1 (DEC-175 Q2, DEC-147 boundary): a pure YAML-shape assertion on
``deploy/k8s/base/services/lakehouse-s3.yaml``'s NetworkPolicy -- no cluster needed. Same
convention as test_k8s_seaweedfs_networkpolicy.py for the BACKUP store's own NetworkPolicy:
guards against a future edit silently widening the lakehouse store's ingress (it must stay
reachable from nothing except its own pod -- host access is `kubectl port-forward` only) or
blurring the DEC-147 boundary between the two independent stores (neither NetworkPolicy may
ever name the other store's pod label)."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
LAKEHOUSE_MANIFEST = REPO_ROOT / "deploy" / "k8s" / "base" / "services" / "lakehouse-s3.yaml"
BACKUP_MANIFEST = REPO_ROOT / "deploy" / "k8s" / "base" / "services" / "seaweedfs.yaml"


def _documents(path: Path) -> list[dict]:
    return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]


def _network_policy(path: Path) -> dict:
    policies = [doc for doc in _documents(path) if doc.get("kind") == "NetworkPolicy"]
    assert len(policies) == 1, f"expected exactly one NetworkPolicy in {path.name}"
    return policies[0]


def test_lakehouse_manifest_has_deployment_pvc_service_and_networkpolicy() -> None:
    kinds = {doc["kind"] for doc in _documents(LAKEHOUSE_MANIFEST)}
    assert kinds == {"Deployment", "PersistentVolumeClaim", "Service", "NetworkPolicy"}


def test_networkpolicy_targets_the_lakehouse_s3_pod() -> None:
    policy = _network_policy(LAKEHOUSE_MANIFEST)
    assert policy["spec"]["podSelector"]["matchLabels"] == {"app.kubernetes.io/name": "lakehouse-s3"}
    assert policy["spec"]["policyTypes"] == ["Ingress"]


def test_only_the_pods_own_self_traffic_is_allowed() -> None:
    """Deny-all except the pod's own internal master/volume/filer traffic -- no other pod in
    the namespace (CNPG, the backup store, the backend, anything) may reach this Service; host
    access is `kubectl port-forward` only (unaffected by this policy)."""
    rules = _network_policy(LAKEHOUSE_MANIFEST)["spec"]["ingress"]
    assert len(rules) == 1, "exactly one ingress rule expected (self-traffic only)"
    self_from = [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "lakehouse-s3"}}}]
    assert rules[0]["from"] == self_from
    assert "ports" not in rules[0], "the self rule must not be restricted to a single port"


def test_the_two_stores_never_reference_each_others_pod_label() -> None:
    """DEC-147: the lakehouse store and the backup store must stay fully independent -- neither
    NetworkPolicy may grant the other store's pod ingress."""
    lakehouse_policy_text = yaml.dump(_network_policy(LAKEHOUSE_MANIFEST))
    backup_policy_text = yaml.dump(_network_policy(BACKUP_MANIFEST))
    assert "seaweedfs" not in lakehouse_policy_text
    assert "lakehouse" not in backup_policy_text


def test_backup_store_networkpolicy_unchanged_by_the_lakehouse_addition() -> None:
    """DEC-147 guard: the backup store's own NetworkPolicy keeps exactly its pre-existing three
    legitimate sources (CNPG, backup-objlock-init, backup-objlock-drill) plus its self-rule --
    nothing about adding the lakehouse store may touch it."""
    rules = _network_policy(BACKUP_MANIFEST)["spec"]["ingress"]
    assert len(rules) == 2
    s3_rule = next(r for r in rules if any(p.get("port") == 8333 for p in r.get("ports", [])))
    selectors = {tuple(sorted(src["podSelector"]["matchLabels"].items())) for src in s3_rule["from"]}
    assert selectors == {
        (("cnpg.io/cluster", "secrag-pg"),),
        (("app.kubernetes.io/name", "backup-objlock-init"),),
        (("app.kubernetes.io/name", "backup-objlock-drill"),),
    }
