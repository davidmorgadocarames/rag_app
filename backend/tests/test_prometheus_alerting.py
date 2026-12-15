"""T16.7.6 (16a-alerting) -- Alertmanager -> SMTP + shared Prometheus rule files, on BOTH
targets (X12 dual-target parity; DEC-123: Azure is frozen, no Azure variant). Pure YAML
parsing, no cluster/compose up, no kustomize/promtool binary needed (neither is in the gate
toolchain) -- wired into the ``pytest`` gate step, mirroring ``test_k8s_rollout_resources.py``'s
own "pure YAML parsing" approach.

Fails on the pre-block tree (no ``alertmanager`` compose service, no
``deploy/k8s/base/alertmanager/``, no ``rule_files``/``alerting`` block anywhere, no
``deploy/prometheus/alerts/``) -- confirmed by running this file against ``git show
f3285e9:...`` copies of the touched files (this block's own base commit).
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ALERTS_DIR = REPO_ROOT / "deploy" / "prometheus" / "alerts"
RULE_FILES = ["cnpg.yml", "backup.yml", "cert.yml", "limiter.yml"]


def _load_all(path: Path) -> list[dict]:
    return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]


def _compose_services() -> dict:
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return compose["services"]


# ---------------------------------------------------------------------------------------
# Shared rule files (deploy/prometheus/alerts/**) -- the "YAML/schema test" this block's
# brief asks for in place of promtool (not in the gate toolchain, confirmed absent).
# ---------------------------------------------------------------------------------------


def test_every_expected_rule_file_exists_and_parses_as_a_prometheus_rule_group() -> None:
    assert {p.name for p in ALERTS_DIR.glob("*.yml")} == set(RULE_FILES)
    for name in RULE_FILES:
        doc = yaml.safe_load((ALERTS_DIR / name).read_text(encoding="utf-8"))
        assert isinstance(doc.get("groups"), list) and doc["groups"], name
        for group in doc["groups"]:
            assert group["name"]
            assert group["rules"], f"{name}: group {group['name']!r} has no rules"
            for rule in group["rules"]:
                # Minimal Prometheus rule-file schema (promtool's own "check rules" shape):
                # every alerting rule needs a name, a non-empty PromQL expr and a `for`.
                assert rule["alert"] and isinstance(rule["alert"], str)
                assert rule["expr"] and isinstance(rule["expr"], str)
                assert "for" in rule
                assert rule["labels"]["severity"] in {"critical", "warning"}
                assert rule["annotations"]["summary"]


def test_dormant_rules_are_marked_pending_and_name_the_contract_metric() -> None:
    """16a-tls cert expiry, 16-D limiter store and 16a-backup (drill + failure) have no
    producer in `next` yet -- DEC-123/this block's brief: never a fake "firing" proof, just
    the contract metric name in a clearly marked comment."""
    for name, metric in [
        ("cert.yml", "certmanager_certificate_expiration_timestamp_seconds"),
        ("limiter.yml", "secrag_limiter_store_up"),
        ("backup.yml", "secrag_backup_last_success_timestamp_seconds"),
        ("backup.yml", "secrag_backup_drill_last_run_timestamp_seconds"),
    ]:
        text = (ALERTS_DIR / name).read_text(encoding="utf-8")
        assert "DORMANT/PENDING" in text, name
        assert metric in text, f"{name} does not mention {metric}"


def test_cnpg_rule_is_live_against_the_already_scraped_kube_state_metrics() -> None:
    """The one rule that does NOT need a new producer: kube-state-metrics is already
    deployed + scraped (deploy/k8s/base/services/{kube-state-metrics,prometheus}.yaml)."""
    text = (ALERTS_DIR / "cnpg.yml").read_text(encoding="utf-8")
    assert "DORMANT/PENDING" not in text
    assert "kube_pod_status_ready" in text
    assert "secrag-pg-" in text


# ---------------------------------------------------------------------------------------
# Docker target
# ---------------------------------------------------------------------------------------


def test_compose_has_an_alertmanager_service_pinned_by_digest_on_loopback() -> None:
    services = _compose_services()
    am = services["alertmanager"]
    assert am["image"].split("@", 1)[0] == "prom/alertmanager"
    assert am["image"].split("@", 1)[1].startswith("sha256:")
    assert am["ports"] == ["127.0.0.1:${DEV_ALERTMANAGER_PORT:-9093}:9093"]
    assert am["depends_on"] == ["mailpit"]


def test_compose_prometheus_mounts_the_shared_alert_rules_and_depends_on_alertmanager() -> None:
    prom = _compose_services()["prometheus"]
    assert "./deploy/prometheus/alerts:/etc/prometheus/alerts:ro" in prom["volumes"]
    assert "alertmanager" in prom["depends_on"]


def test_compose_prometheus_config_has_rule_files_and_points_at_the_alertmanager_service() -> None:
    config = yaml.safe_load(
        (REPO_ROOT / "deploy" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8")
    )
    assert config["rule_files"] == ["/etc/prometheus/alerts/*.yml"]
    targets = config["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"]
    assert targets == ["alertmanager:9093"]


def test_docker_alertmanager_config_routes_to_the_local_mailpit_sink_not_a_real_relay() -> None:
    config = yaml.safe_load(
        (REPO_ROOT / "deploy" / "prometheus" / "alertmanager.yml").read_text(encoding="utf-8")
    )
    assert config["global"]["smtp_smarthost"] == "mailpit:1025"
    assert config["global"]["smtp_require_tls"] is False
    assert config["route"]["receiver"] == "email"


# ---------------------------------------------------------------------------------------
# Kubernetes target (X12 parity: same receiver shape, same shared rule files, different
# in-cluster DNS hostnames -- same convention prometheus.yml itself already follows).
# ---------------------------------------------------------------------------------------


def test_k8s_prometheus_config_has_rule_files_and_points_at_the_alertmanager_service() -> None:
    docs = _load_all(REPO_ROOT / "deploy" / "k8s" / "base" / "services" / "prometheus.yaml")
    cm = next(
        d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "prometheus-config"
    )
    config = yaml.safe_load(cm["data"]["prometheus.yml"])
    assert config["rule_files"] == ["/etc/prometheus/alerts/*.yml"]
    targets = config["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"]
    assert targets == ["alertmanager.secrag.svc.cluster.local:9093"]

    deployment = next(d for d in docs if d["kind"] == "Deployment")
    mounts = deployment["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
    expected_mount = {
        "name": "alert-rules",
        "mountPath": "/etc/prometheus/alerts",
        "readOnly": True,
    }
    assert expected_mount in mounts
    volumes = deployment["spec"]["template"]["spec"]["volumes"]
    alert_rules_vol = next(v for v in volumes if v["name"] == "alert-rules")
    assert alert_rules_vol["configMap"]["name"] == "secrag-alert-rules"


def test_k8s_alertmanager_manifests_exist_and_are_hardened_like_the_rest_of_the_base() -> None:
    base = REPO_ROOT / "deploy" / "k8s" / "base" / "alertmanager"
    docs = _load_all(base / "deployment.yaml")
    deployment = next(d for d in docs if d["kind"] == "Deployment")
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert container["image"].split("@", 1)[0] == "prom/alertmanager"
    assert container["image"].split("@", 1)[1].startswith("sha256:")
    assert deployment["spec"]["template"]["spec"]["automountServiceAccountToken"] is False
    sc = container["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["capabilities"]["drop"] == ["ALL"]

    service = next(d for d in docs if d["kind"] == "Service")
    assert service["spec"]["ports"][0]["port"] == 9093

    cm = _load_all(base / "configmap.yaml")[0]
    config = yaml.safe_load(cm["data"]["alertmanager.yml"])
    assert config["global"]["smtp_smarthost"] == "mailpit.secrag.svc.cluster.local:1025"
    assert config["route"]["receiver"] == "email"


def test_k8s_alertmanager_kustomization_generates_the_rules_configmap_from_the_real_files() -> None:
    base = REPO_ROOT / "deploy" / "k8s" / "base" / "alertmanager"
    kust = yaml.safe_load((base / "kustomization.yaml").read_text(encoding="utf-8"))
    [generator] = kust["configMapGenerator"]
    assert generator["name"] == "secrag-alert-rules"
    for entry in generator["files"]:
        alias, rel_path = entry.split("=", 1)
        assert alias in RULE_FILES
        resolved = (base / rel_path).resolve()
        assert resolved == (ALERTS_DIR / alias).resolve(), entry
        assert resolved.exists()
    assert kust["generatorOptions"]["disableNameSuffixHash"] is True


def test_k8s_base_kustomization_includes_the_alertmanager_directory() -> None:
    kust = yaml.safe_load(
        (REPO_ROOT / "deploy" / "k8s" / "base" / "kustomization.yaml").read_text(encoding="utf-8")
    )
    assert "alertmanager" in kust["resources"]
