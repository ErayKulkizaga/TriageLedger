"""Integrity & security-hardening tests for the TriageLedger Kubernetes Helm v3 chart."""

from pathlib import Path

import yaml

CHART_DIR = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "triageledger"
TEMPLATES_DIR = CHART_DIR / "templates"


def test_helm_chart_metadata_and_values_are_valid_yaml() -> None:
    """`Chart.yaml` and `values.yaml` must parse cleanly with hardened defaults."""
    chart = yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["apiVersion"] == "v2"
    assert chart["name"] == "triageledger"
    assert chart["type"] == "application"

    values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
    assert values["service"]["port"] == 8000
    assert values["image"]["tag"] != "latest"
    assert values["probes"]["livenessPath"] == "/healthz"
    assert values["probes"]["readinessPath"] in {"/healthz", "/readyz"}
    assert values["podSecurityContext"]["runAsNonRoot"] is True
    assert values["containerSecurityContext"]["allowPrivilegeEscalation"] is False
    assert values["containerSecurityContext"]["readOnlyRootFilesystem"] is True
    assert "ALL" in values["containerSecurityContext"]["capabilities"]["drop"]
    assert values["autoscaling"]["minReplicas"] >= 2
    assert values["outboxWorker"]["batchSize"] > 0


def test_helm_chart_contains_required_k8s_templates_and_probes() -> None:
    """Required templates must exist and configure health probes, HPA, and outbox relay."""
    expected_files = [
        "_helpers.tpl",
        "configmap.yaml",
        "deployment.yaml",
        "outbox-worker-deployment.yaml",
        "service.yaml",
        "hpa.yaml",
        "ingress.yaml",
    ]
    for filename in expected_files:
        path = TEMPLATES_DIR / filename
        assert path.exists(), f"Missing Helm template: {filename}"

    deploy_tpl = (TEMPLATES_DIR / "deployment.yaml").read_text(encoding="utf-8")
    assert "automountServiceAccountToken: false" in deploy_tpl
    assert "livenessProbe:" in deploy_tpl
    assert "readinessProbe:" in deploy_tpl
    assert ".Values.probes.livenessPath" in deploy_tpl
    assert ".Values.probes.readinessPath" in deploy_tpl
    assert "podSecurityContext" in deploy_tpl
    assert "containerSecurityContext" in deploy_tpl

    worker_tpl = (TEMPLATES_DIR / "outbox-worker-deployment.yaml").read_text(encoding="utf-8")
    assert "automountServiceAccountToken: false" in worker_tpl
    assert "triageledger.ledger.outbox_worker" in worker_tpl
    assert ".Values.outboxWorker.enabled" in worker_tpl
