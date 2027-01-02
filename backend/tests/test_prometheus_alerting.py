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
RULE_FILES = ["cnpg.yml", "backup.yml", "cert.yml", "limiter.yml", "email.yml"]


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
    """16a-tls cert expiry and 16-D limiter store have no producer in `next` yet --
    DEC-123/this block's brief: never a fake "firing" proof, just the contract metric name
    in a clearly marked comment."""
    for name, metric in [
        ("cert.yml", "certmanager_certificate_expiration_timestamp_seconds"),
        ("limiter.yml", "secrag_limiter_store_up"),
    ]:
        text = (ALERTS_DIR / name).read_text(encoding="utf-8")
        assert "DORMANT/PENDING" in text, name
        assert metric in text, f"{name} does not mention {metric}"


def test_email_rule_is_live_no_dormant_marker_since_the_metric_already_exists() -> None:
    """T15.12.3 (15-OSS-migr, DEC-127): secrag_email_failed_total (rag_app.metrics, T12.4.7)
    is already scraped on both targets via the pre-existing `secrag-backend` job -- unlike
    cert/limiter above, this rule has a real producer from day one, so it is never marked
    DORMANT/PENDING."""
    text = (ALERTS_DIR / "email.yml").read_text(encoding="utf-8")
    assert "DORMANT/PENDING" not in text
    assert "secrag_email_failed_total" in text


def test_email_rule_never_carries_a_recipient_address_label() -> None:
    """The only label on the counter (and therefore the only label this rule can reference)
    is `kind`, a small fixed vocabulary -- never an e-mail address (log/metric hygiene,
    rag_app/emailer.py's own docstring)."""
    doc = yaml.safe_load((ALERTS_DIR / "email.yml").read_text(encoding="utf-8"))
    [group] = doc["groups"]
    assert group["name"] == "secrag-email"
    [rule] = group["rules"]
    assert rule["alert"] == "EmailSendFailuresHigh"
    assert "secrag_email_failed_total" in rule["expr"]
    assert "to_email" not in rule["expr"] and "address" not in rule["expr"].lower()
    assert "{{ $labels.kind }}" in rule["annotations"]["description"]
    assert rule["labels"]["severity"] in {"critical", "warning"}


def test_cnpg_rule_is_live_against_the_already_scraped_kube_state_metrics() -> None:
    """The one rule that does NOT need a new producer: kube-state-metrics is already
    deployed + scraped (deploy/k8s/base/services/{kube-state-metrics,prometheus}.yaml)."""
    text = (ALERTS_DIR / "cnpg.yml").read_text(encoding="utf-8")
    assert "DORMANT/PENDING" not in text
    assert "kube_pod_status_ready" in text
    assert "secrag-pg-" in text


def _backup_group(name: str) -> dict:
    doc = yaml.safe_load((ALERTS_DIR / "backup.yml").read_text(encoding="utf-8"))
    return next(g for g in doc["groups"] if g["name"] == name)


def test_backup_rules_are_live_on_kubernetes_with_real_metric_names() -> None:
    """DA-16a-alerting-1 fix: the K8s backup/drill rules use 16a-backup's own documented
    real producers (its CronJob manifest + docs/BACKUP_RESTORE.md "Signals for alerting"),
    never an invented `secrag_backup_*` gauge nobody implements."""
    text = (ALERTS_DIR / "backup.yml").read_text(encoding="utf-8")
    assert "secrag_backup_drill_last_run_timestamp_seconds" not in text
    for metric in [
        "cnpg_collector_last_failed_backup_timestamp",
        "cnpg_collector_last_available_backup_timestamp",
        'kube_cronjob_status_last_successful_time{namespace="secrag", '
        'cronjob="backup-objlock-drill"}',
        'kube_cronjob_status_last_schedule_time{namespace="secrag", '
        'cronjob="backup-objlock-drill"}',
    ]:
        assert metric in text, metric
    assert "DEC-145" in text
    k8s_group = _backup_group("secrag-backup")
    assert {rule["alert"] for rule in k8s_group["rules"]} == {
        "CNPGBackupFailed",
        "CNPGBackupTooOld",
        "RestoreDrillOverdue",
        "RestoreDrillFailed",
    }


def test_restore_drill_failed_reads_the_cronjob_not_a_stale_failed_job() -> None:
    """A failed Job object survives `failedJobsHistoryLimit: 3`
    newer failures, so the old `kube_job_status_failed{job_name=~"...-.*"} > 0` expression
    kept this CRITICAL alert firing for weeks after the drill recovered. Fixed to read the
    CronJob's own schedule-vs-success timestamps, which self-clear on the next success."""
    text = (ALERTS_DIR / "backup.yml").read_text(encoding="utf-8")
    assert "kube_job_status_failed" not in text
    rule = next(
        r for r in _backup_group("secrag-backup")["rules"] if r["alert"] == "RestoreDrillFailed"
    )
    assert "kube_cronjob_status_last_schedule_time" in rule["expr"]
    assert "kube_cronjob_status_last_successful_time" in rule["expr"]
    assert rule["for"] == "2h"


def test_docker_backup_rules_use_the_real_node_exporter_textfile_metric() -> None:
    """DEC-145 = A (2026-12-16, block gaps-ops): the Docker-mode group is the X12 parity
    counterpart of the Kubernetes group above, driven by the SAME metric name
    push.sh/drill.sh actually write (secrag_backup_write_metric in
    scripts/backup/local/metrics.sh), labelled by `backup_job` -- never an invented gauge,
    and never the reserved `job` label."""
    docker_group = _backup_group("secrag-backup-docker")
    assert {rule["alert"] for rule in docker_group["rules"]} == {
        "SecragBackupPushFailed",
        "SecragBackupPushTooOld",
        "SecragBackupDrillOverdue",
        "SecragBackupDrillFailed",
    }
    for rule in docker_group["rules"]:
        assert "secrag_backup_last_success_timestamp_seconds" in rule["expr"]
        assert rule["labels"]["severity"] in {"critical", "warning"}
    push_failed = next(r for r in docker_group["rules"] if r["alert"] == "SecragBackupPushFailed")
    assert 'backup_job="push"' in push_failed["expr"]
    drill_failed = next(r for r in docker_group["rules"] if r["alert"] == "SecragBackupDrillFailed")
    assert 'backup_job="drill"' in drill_failed["expr"]


def test_no_backup_metric_ever_uses_the_reserved_job_or_instance_label() -> None:
    """`job`/`instance` are RESERVED Prometheus target labels --
    Prometheus renames a scraped `job` to `exported_job` (default `honor_labels: false`), so
    a metric written with `job="push"` is stored as `exported_job="push"` and every rule
    selecting `{job="push"}` matches nothing. Neither metrics.sh/purger.py's writer nor any
    rule in backup.yml may use `job=`/`instance=` as the backup/drill/purge identifier, and
    this file must never opt into `honor_labels: true` (which would remove the protection for
    every metric on that scrape, not just this one)."""
    import re as _re

    metrics_sh = (REPO_ROOT / "scripts" / "backup" / "local" / "metrics.sh").read_text(
        encoding="utf-8"
    )
    purger_py = (REPO_ROOT / "backend" / "src" / "rag_app" / "purger.py").read_text(
        encoding="utf-8"
    )
    prometheus_yml = (REPO_ROOT / "deploy" / "prometheus" / "prometheus.yml").read_text(
        encoding="utf-8"
    )
    backup_yml = (ALERTS_DIR / "backup.yml").read_text(encoding="utf-8")
    # The actual metric-emission/selection shape, never prose explaining the bug: a metric
    # NAME immediately followed by `{job="` (or `{instance="`) is the bug signature itself.
    bad = _re.compile(r'_timestamp_seconds\{(job|instance)="')
    for source, name in [
        (metrics_sh, "metrics.sh"),
        (purger_py, "purger.py"),
        (backup_yml, "backup.yml"),
    ]:
        assert not bad.search(
            source
        ), f"{name} must label with backup_job, never the reserved job/instance"
    assert "backup_job=" in backup_yml
    assert "honor_labels" not in prometheus_yml


def test_purge_alerts_exist_on_both_targets() -> None:
    """The hourly erasure purge (24h GDPR promise,
    PURGE_DEADLINE_HOURS) had no alert on either target before this fix."""
    k8s_purge = _backup_group("secrag-purge")
    assert {rule["alert"] for rule in k8s_purge["rules"]} == {"PurgeOverdue"}
    rule = k8s_purge["rules"][0]
    assert 'cronjob="purge"' in rule["expr"]

    docker_purge = _backup_group("secrag-purge-docker")
    assert {rule["alert"] for rule in docker_purge["rules"]} == {
        "SecragPurgeFailed",
        "SecragPurgeTooOld",
    }
    for rule in docker_purge["rules"]:
        assert 'backup_job="purge"' in rule["expr"]


def test_target_down_and_drill_never_succeeded_watchdog_rules() -> None:
    """Every "too old/overdue" rule above is silent when its own
    series is missing entirely -- correct for a fresh install, wrong when the exporter is
    simply down, or when a job has never once succeeded while its exporter is confirmed up."""
    watchdog = _backup_group("secrag-backup-watchdog")
    rules = {r["alert"]: r for r in watchdog["rules"]}
    assert set(rules) == {
        "TargetDown",
        "RestoreDrillNeverSucceeded",
        "SecragBackupPushNeverSucceeded",
        "SecragPurgeNeverSucceeded",
    }

    target_down = rules["TargetDown"]
    assert "up{job=~" in target_down["expr"]
    for job in ("secrag-backup-node-exporter", "kube-state-metrics", "cnpg"):
        assert job in target_down["expr"]
    assert target_down["expr"].strip().endswith("== 0")

    # Fix round 1: a "never succeeded" rule must never fire on a deployment target whose own
    # exporter does not run that series at all (e.g. the Kubernetes drill rule firing on
    # Docker, which never runs kube-state-metrics) -- every such rule carries an
    # `and on() (up{job="..."} == 1)` guard naming the exporter that actually produces the
    # series it is checking for, on top of the "for: equals the lookback window" arming.
    never_succeeded_expectations = {
        "RestoreDrillNeverSucceeded": (
            "kube_cronjob_status_last_successful_time",
            "kube-state-metrics",
        ),
        "SecragBackupPushNeverSucceeded": (
            'secrag_backup_last_success_timestamp_seconds{backup_job="push"}',
            "secrag-backup-node-exporter",
        ),
        "SecragPurgeNeverSucceeded": (
            'secrag_backup_last_success_timestamp_seconds{backup_job="purge"}',
            "secrag-backup-node-exporter",
        ),
    }
    for alert, (metric, guard_job) in never_succeeded_expectations.items():
        rule = rules[alert]
        assert "absent_over_time(" in rule["expr"]
        assert metric in rule["expr"]
        assert f'and on() (up{{job="{guard_job}"}} == 1)' in rule["expr"]
        window = rule["expr"].split("[", 1)[1].split("]", 1)[0]
        assert rule["for"] == window, alert


def test_every_absent_over_time_rule_in_every_file_carries_a_target_guard() -> None:
    """Generic guard against a future "never succeeded" rule repeating the same mistake: an
    `absent_over_time(...)` expression with no target-up guard is true forever on EVERY
    deployment target that simply does not run the producer at all, not only on the one
    target the rule was actually written for."""
    for name in RULE_FILES:
        doc = yaml.safe_load((ALERTS_DIR / name).read_text(encoding="utf-8"))
        for group in doc["groups"]:
            for rule in group["rules"]:
                if "absent_over_time(" in rule["expr"]:
                    assert "and on() (up{job=" in rule["expr"], (
                        f"{name}: {rule['alert']} uses absent_over_time() with no "
                        "target-up guard -- it will fire forever on any deployment target "
                        "that never runs the producer at all"
                    )


def test_compose_has_a_node_exporter_service_scraping_the_textfile_collector_dir() -> None:
    """DEC-145 = A: node-exporter scrapes ONLY the textfile-collector directory
    push.sh/drill.sh write into, mounted read-only -- never the host's real filesystem/
    processes/network (--collector.disable-defaults, same minimal-surface convention as the
    rest of this compose file)."""
    services = _compose_services()
    ne = services["node-exporter"]
    assert ne["image"].split("@", 1)[0] == "prom/node-exporter"
    assert ne["image"].split("@", 1)[1].startswith("sha256:")
    assert "--collector.disable-defaults" in ne["command"]
    assert "--collector.textfile" in ne["command"]
    textfile_dir_arg = next(
        c for c in ne["command"] if c.startswith("--collector.textfile.directory=")
    )
    container_dir = textfile_dir_arg.split("=", 1)[1]
    ro_mount = next(
        v for v in ne["volumes"] if v.endswith(":ro") and v.split(":")[1] == container_dir
    )
    assert ro_mount.startswith("./deploy/prometheus/textfile-collector")


def test_purger_service_writes_into_the_same_textfile_collector_directory() -> None:
    """`rag_app.erasure loop` needs BACKUP_METRICS_DIR set and a
    WRITABLE (no `:ro`) mount of the same host directory node-exporter scrapes read-only --
    otherwise its metric write is silently a no-op (best-effort, see purger.py)."""
    purger = _compose_services()["purger"]
    assert purger["environment"]["BACKUP_METRICS_DIR"] == "/secrag-backup-metrics"
    mount = next(v for v in purger["volumes"] if v.split(":")[1] == "/secrag-backup-metrics")
    assert not mount.endswith(":ro")
    assert mount.startswith("./deploy/prometheus/textfile-collector")


def test_prometheus_scrapes_the_node_exporter_service() -> None:
    config = yaml.safe_load(
        (REPO_ROOT / "deploy" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8")
    )
    job = next(
        j for j in config["scrape_configs"] if j["job_name"] == "secrag-backup-node-exporter"
    )
    assert job["static_configs"][0]["targets"] == ["node-exporter:9100"]


def test_cnpg_backup_too_old_stays_silent_on_a_fresh_cluster() -> None:
    """DA-16a-alerting-r2-1 fix: on a FRESH cluster, before the first CNPG backup ever
    completes, cnpg_collector_last_available_backup_timestamp is exported as 0 (not absent).
    A plain `time() - 0 > threshold` would immediately and permanently fire CNPGBackupTooOld,
    which is wrong -- there has been no backup to be "too old" yet. The rule must guard
    against the gauge being exactly 0."""
    k8s_group = _backup_group("secrag-backup")
    rule = next(r for r in k8s_group["rules"] if r["alert"] == "CNPGBackupTooOld")
    assert "unless" in rule["expr"]
    assert "cnpg_collector_last_available_backup_timestamp == 0" in rule["expr"]
    assert "fresh cluster" in rule["annotations"]["description"].lower()


def test_k8s_prometheus_scrapes_the_cnpg_exporter_via_a_new_metrics_service() -> None:
    """The CNPG exporter (port 9187, real on every secrag-pg-* pod) had no Service exposing
    it before this fix -- without a scrape target, backup.yml's two CNPG rules would never
    resolve against any series. secrag-pg-metrics is a new Service, independent of the
    CNPG-operator-managed secrag-pg-r/-ro/-rw Services (never a port added to those)."""
    docs = _load_all(REPO_ROOT / "deploy" / "k8s" / "base" / "services" / "prometheus.yaml")
    cm = next(
        d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "prometheus-config"
    )
    config = yaml.safe_load(cm["data"]["prometheus.yml"])
    cnpg_job = next(j for j in config["scrape_configs"] if j["job_name"] == "cnpg")
    assert cnpg_job["static_configs"][0]["targets"] == [
        "secrag-pg-metrics.secrag.svc.cluster.local:9187"
    ]

    service = next(
        d for d in docs if d["kind"] == "Service" and d["metadata"]["name"] == "secrag-pg-metrics"
    )
    assert service["spec"]["selector"] == {
        "cnpg.io/cluster": "secrag-pg",
        "cnpg.io/podRole": "instance",
    }
    assert service["spec"]["ports"][0]["port"] == 9187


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
