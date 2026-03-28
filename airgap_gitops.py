"""
Air-Gapped GitOps Module for Defence-Grade Kubernetes Platform.

Implements ArgoCD application patterns, offline Helm chart registry mirroring,
container image mirroring pipelines, and drift detection for disconnected
government and defence-tech environments.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class SyncStatus(Enum):
    SYNCED = "Synced"
    OUT_OF_SYNC = "OutOfSync"
    UNKNOWN = "Unknown"
    SYNC_FAILED = "SyncFailed"


class HealthStatus(Enum):
    HEALTHY = "Healthy"
    DEGRADED = "Degraded"
    PROGRESSING = "Progressing"
    SUSPENDED = "Suspended"
    MISSING = "Missing"
    UNKNOWN = "Unknown"


class DeploymentEnvironment(Enum):
    AIRGAPPED = "airgapped"
    RESTRICTED = "restricted"
    HYBRID = "hybrid"
    CONNECTED = "connected"


@dataclass
class HelmChartMirror:
    chart_name: str
    chart_version: str
    source_registry: str
    mirror_registry: str
    mirror_path: str
    checksum_sha256: str
    mirrored_at: str
    dependencies: list = field(default_factory=list)
    verified: bool = False


@dataclass
class ImageMirrorEntry:
    source_image: str
    source_tag: str
    source_digest: str
    mirror_registry: str
    mirror_image: str
    mirror_tag: str
    mirrored_at: str
    signature_preserved: bool = False
    sbom_preserved: bool = False


@dataclass
class ArgoCDApplication:
    name: str
    namespace: str
    project: str
    source_repo: str
    source_path: str
    source_revision: str
    destination_server: str
    destination_namespace: str
    sync_policy: dict = field(default_factory=dict)
    sync_status: SyncStatus = SyncStatus.UNKNOWN
    health_status: HealthStatus = HealthStatus.UNKNOWN
    sync_wave: int = 0
    environment: DeploymentEnvironment = DeploymentEnvironment.CONNECTED
    offline_helm_registry: str = ""
    last_synced_at: str = ""
    last_transition_time: str = ""


@dataclass
class DriftDetectionResult:
    application_name: str
    detected_at: str
    has_drift: bool
    drifted_resources: list = field(default_factory=list)
    drift_summary: str = ""
    auto_remediation: bool = False
    remediation_applied: bool = False


@dataclass
class MirrorPipelineResult:
    pipeline_id: str
    started_at: str
    completed_at: str
    environment: DeploymentEnvironment
    charts_mirrored: int = 0
    images_mirrored: int = 0
    charts_failed: int = 0
    images_failed: int = 0
    success: bool = False
    errors: list = field(default_factory=list)


AIRGAP_CHART_MIRRORS = [
    HelmChartMirror(
        chart_name="argocd",
        chart_version="6.0.3",
        source_registry="https://argoproj.github.io/argo-helm",
        mirror_registry="registry.defence-platform.internal",
        mirror_path="charts/argocd-6.0.3.tgz",
        checksum_sha256=hashlib.sha256(b"argocd-6.0.3").hexdigest(),
        mirrored_at="2025-01-15T10:00:00Z",
        dependencies=["redis", "dex"],
        verified=True,
    ),
    HelmChartMirror(
        chart_name="prometheus-stack",
        chart_version="56.6.2",
        source_registry="https://prometheus-community.github.io/helm-charts",
        mirror_registry="registry.defence-platform.internal",
        mirror_path="charts/kube-prometheus-stack-56.6.2.tgz",
        checksum_sha256=hashlib.sha256(b"prometheus-stack-56.6.2").hexdigest(),
        mirrored_at="2025-01-15T10:05:00Z",
        dependencies=["grafana", "alertmanager", "prometheus-node-exporter"],
        verified=True,
    ),
    HelmChartMirror(
        chart_name="cert-manager",
        chart_version="1.14.4",
        source_registry="https://charts.jetstack.io",
        mirror_registry="registry.defence-platform.internal",
        mirror_path="charts/cert-manager-1.14.4.tgz",
        checksum_sha256=hashlib.sha256(b"cert-manager-1.14.4").hexdigest(),
        mirrored_at="2025-01-15T10:10:00Z",
        dependencies=["cert-manager-webhook"],
        verified=True,
    ),
    HelmChartMirror(
        chart_name="falco",
        chart_version="4.2.2",
        source_registry="https://falcosecurity.github.io/charts",
        mirror_registry="registry.defence-platform.internal",
        mirror_path="charts/falco-4.2.2.tgz",
        checksum_sha256=hashlib.sha256(b"falco-4.2.2").hexdigest(),
        mirrored_at="2025-01-15T10:15:00Z",
        dependencies=[],
        verified=True,
    ),
]


def generate_argocd_application_manifest(app: ArgoCDApplication) -> dict:
    manifest = {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {
            "name": app.name,
            "namespace": app.namespace,
            "annotations": {
                "argocd.argoproj.io/sync-wave": str(app.sync_wave),
            },
        },
        "spec": {
            "project": app.project,
            "source": {
                "repoURL": app.source_repo,
                "path": app.source_path,
                "targetRevision": app.source_revision,
            },
            "destination": {
                "server": app.destination_server,
                "namespace": app.destination_namespace,
            },
            "syncPolicy": app.sync_policy or {
                "automated": {
                    "prune": True,
                    "selfHeal": True,
                },
                "syncOptions": [
                    "CreateNamespace=true",
                    "PrunePropagationPolicy=foreground",
                    "PruneLast=true",
                ],
                "retry": {
                    "limit": 5,
                    "backoff": {
                        "duration": "5s",
                        "factor": 2,
                        "maxDuration": "3m",
                    },
                },
            },
        },
    }

    if app.environment == DeploymentEnvironment.AIRGAPPED and app.offline_helm_registry:
        manifest["spec"]["source"]["helm"] = {
            "repo": app.offline_helm_registry,
        }

    return manifest


def create_offline_argocd_app(
    name: str,
    source_path: str,
    destination_namespace: str,
    offline_registry: str = "registry.defence-platform.internal",
    sync_wave: int = 0,
) -> ArgoCDApplication:
    return ArgoCDApplication(
        name=name,
        namespace="argocd",
        project="defence-platform",
        source_repo="https://git.defence-platform.internal/gitops-config.git",
        source_path=source_path,
        source_revision="HEAD",
        destination_server="https://kubernetes.default.svc",
        destination_namespace=destination_namespace,
        environment=DeploymentEnvironment.AIRGAPPED,
        offline_helm_registry=f"oci://{offline_registry}/charts",
        sync_wave=sync_wave,
        sync_status=SyncStatus.SYNCED,
        health_status=HealthStatus.HEALTHY,
        last_synced_at=datetime.utcnow().isoformat() + "Z",
    )


def mirror_image(
    source_image: str,
    source_tag: str,
    source_digest: str,
    mirror_registry: str,
    preserve_signature: bool = True,
    preserve_sbom: bool = True,
) -> ImageMirrorEntry:
    safe_name = source_image.replace("/", "-").replace(":", "-")
    return ImageMirrorEntry(
        source_image=source_image,
        source_tag=source_tag,
        source_digest=source_digest,
        mirror_registry=mirror_registry,
        mirror_image=f"{mirror_registry}/{safe_name}",
        mirror_tag=source_tag,
        mirrored_at=datetime.utcnow().isoformat() + "Z",
        signature_preserved=preserve_signature,
        sbom_preserved=preserve_sbom,
    )


def run_mirror_pipeline(
    images: list[dict],
    charts: list[HelmChartMirror],
    target_registry: str,
    environment: DeploymentEnvironment = DeploymentEnvironment.AIRGAPPED,
) -> MirrorPipelineResult:
    pipeline_id = hashlib.sha256(
        f"{target_registry}:{datetime.utcnow().isoformat()}".encode()
    ).hexdigest()[:16]

    result = MirrorPipelineResult(
        pipeline_id=pipeline_id,
        started_at=datetime.utcnow().isoformat() + "Z",
        completed_at="",
        environment=environment,
    )

    for img in images:
        try:
            mirror_image(
                img["image"],
                img["tag"],
                img.get("digest", "sha256:" + "0" * 64),
                target_registry,
            )
            result.images_mirrored += 1
        except Exception as e:
            result.images_failed += 1
            result.errors.append(f"Image mirror failed: {img['image']}: {e}")

    for chart in charts:
        if chart.verified:
            result.charts_mirrored += 1
        else:
            result.charts_failed += 1
            result.errors.append(f"Chart verification failed: {chart.chart_name}")

    result.completed_at = datetime.utcnow().isoformat() + "Z"
    result.success = result.images_failed == 0 and result.charts_failed == 0
    return result


def detect_drift(
    app: ArgoCDApplication,
    live_resources: Optional[list] = None,
    desired_resources: Optional[list] = None,
) -> DriftDetectionResult:
    if live_resources is None:
        live_resources = []
    if desired_resources is None:
        desired_resources = []

    drifted = []

    live_set = {r.get("name", "") for r in live_resources}
    desired_set = {r.get("name", "") for r in desired_resources}

    missing_from_live = desired_set - live_set
    extra_in_live = live_set - desired_set

    for name in missing_from_live:
        drifted.append({"resource": name, "drift_type": "missing_from_cluster"})
    for name in extra_in_live:
        drifted.append({"resource": name, "drift_type": "extra_in_cluster"})

    has_drift = len(drifted) > 0

    return DriftDetectionResult(
        application_name=app.name,
        detected_at=datetime.utcnow().isoformat() + "Z",
        has_drift=has_drift,
        drifted_resources=drifted,
        drift_summary=(
            f"Detected {len(drifted)} drifted resources"
            if has_drift
            else "No drift detected — cluster matches desired state"
        ),
        auto_remediation=app.sync_policy.get("automated", {}).get("selfHeal", False),
        remediation_applied=False,
    )


def build_sync_wave_order(apps: list[ArgoCDApplication]) -> list[list[ArgoCDApplication]]:
    waves: dict[int, list] = {}
    for app in apps:
        wave = app.sync_wave
        if wave not in waves:
            waves[wave] = []
        waves[wave].append(app)
    return [waves[w] for w in sorted(waves.keys())]


def validate_offline_registry(
    charts: list[HelmChartMirror], required_charts: list[str]
) -> tuple[bool, list[str]]:
    available = {c.chart_name for c in charts if c.verified}
    missing = [name for name in required_charts if name not in available]
    return len(missing) == 0, missing


def export_argocd_apps_to_yaml_strs(apps: list[ArgoCDApplication]) -> list[str]:
    result = []
    for app in apps:
        manifest = generate_argocd_application_manifest(app)
        yaml_str = json.dumps(manifest, indent=2)
        result.append(yaml_str)
    return result


if __name__ == "__main__":
    print("=" * 60)
    print("AIR-GAPPED GITOPS PLATFORM")
    print("=" * 60)

    apps_config = [
        ("cert-manager", "platform/cert-manager", "cert-manager", 1),
        ("argocd-notifications", "platform/argocd-notifications", "argocd", 2),
        ("prometheus-stack", "monitoring/prometheus", "monitoring", 3),
        ("falco", "security/falco", "falco-system", 3),
        ("api-server", "apps/api-server", "defence-app", 5),
    ]

    apps = [
        create_offline_argocd_app(name, path, ns, sync_wave=wave)
        for name, path, ns, wave in apps_config
    ]

    waves = build_sync_wave_order(apps)
    print(f"\nSync Wave Deployment Order:")
    for i, wave_apps in enumerate(waves):
        print(f"  Wave {i+1}: {', '.join(a.name for a in wave_apps)}")

    ok, missing = validate_offline_registry(
        AIRGAP_CHART_MIRRORS,
        ["argocd", "prometheus-stack", "cert-manager", "falco"],
    )
    print(f"\nOffline Registry Validation: {'PASS' if ok else 'FAIL'}")
    if missing:
        print(f"  Missing charts: {', '.join(missing)}")

    images_to_mirror = [
        {"image": "docker.io/argoproj/argocd", "tag": "v2.9.3", "digest": "sha256:" + "a" * 64},
        {"image": "docker.io/prom/prometheus", "tag": "v2.48.1", "digest": "sha256:" + "b" * 64},
        {"image": "docker.io/grafana/grafana", "tag": "10.2.3", "digest": "sha256:" + "c" * 64},
    ]

    pipeline_result = run_mirror_pipeline(
        images_to_mirror,
        AIRGAP_CHART_MIRRORS,
        "registry.defence-platform.internal",
        DeploymentEnvironment.AIRGAPPED,
    )
    print(f"\nMirror Pipeline: {'SUCCESS' if pipeline_result.success else 'FAILED'}")
    print(f"  Images mirrored: {pipeline_result.images_mirrored}")
    print(f"  Charts mirrored: {pipeline_result.charts_mirrored}")

    drift_result = detect_drift(apps[0])
    print(f"\nDrift Detection: {drift_result.drift_summary}")
