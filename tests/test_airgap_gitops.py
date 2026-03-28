"""
Tests for Air-Gapped GitOps Module.
Covers ArgoCD application generation, image mirroring, Helm chart mirroring,
drift detection, and sync wave ordering for disconnected environments.
"""

import pytest
from airgap_gitops import (
    SyncStatus,
    HealthStatus,
    DeploymentEnvironment,
    HelmChartMirror,
    ImageMirrorEntry,
    ArgoCDApplication,
    DriftDetectionResult,
    MirrorPipelineResult,
    AIRGAP_CHART_MIRRORS,
    generate_argocd_application_manifest,
    create_offline_argocd_app,
    mirror_image,
    run_mirror_pipeline,
    detect_drift,
    build_sync_wave_order,
    validate_offline_registry,
    export_argocd_apps_to_yaml_strs,
)


# ---------------------------------------------------------------------------
# ArgoCD Application Tests
# ---------------------------------------------------------------------------

class TestArgoCDApplicationManifest:
    def test_manifest_has_correct_api_version(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        manifest = generate_argocd_application_manifest(app)
        assert manifest["apiVersion"] == "argoproj.io/v1alpha1"

    def test_manifest_kind_is_application(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        manifest = generate_argocd_application_manifest(app)
        assert manifest["kind"] == "Application"

    def test_manifest_name_set_correctly(self):
        app = create_offline_argocd_app("cert-manager", "platform/cert-manager", "cert-manager")
        manifest = generate_argocd_application_manifest(app)
        assert manifest["metadata"]["name"] == "cert-manager"

    def test_manifest_has_destination_namespace(self):
        app = create_offline_argocd_app("test-app", "apps/test", "target-ns")
        manifest = generate_argocd_application_manifest(app)
        assert manifest["spec"]["destination"]["namespace"] == "target-ns"

    def test_manifest_has_source_path(self):
        app = create_offline_argocd_app("test-app", "apps/test", "target-ns")
        manifest = generate_argocd_application_manifest(app)
        assert manifest["spec"]["source"]["path"] == "apps/test"

    def test_manifest_has_sync_policy(self):
        app = create_offline_argocd_app("test-app", "apps/test", "target-ns")
        manifest = generate_argocd_application_manifest(app)
        assert "syncPolicy" in manifest["spec"]

    def test_airgapped_manifest_has_helm_registry(self):
        app = create_offline_argocd_app(
            "test-app", "apps/test", "target-ns",
            offline_registry="registry.internal"
        )
        manifest = generate_argocd_application_manifest(app)
        assert "helm" in manifest["spec"]["source"]

    def test_sync_wave_annotation_present(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns", sync_wave=3)
        manifest = generate_argocd_application_manifest(app)
        assert manifest["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"] == "3"

    def test_create_offline_argocd_app_environment(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        assert app.environment == DeploymentEnvironment.AIRGAPPED

    def test_create_offline_argocd_app_synced_status(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        assert app.sync_status == SyncStatus.SYNCED

    def test_create_offline_argocd_app_healthy_status(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        assert app.health_status == HealthStatus.HEALTHY


# ---------------------------------------------------------------------------
# Image Mirroring Tests
# ---------------------------------------------------------------------------

class TestImageMirroring:
    def test_mirror_image_returns_entry(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert isinstance(entry, ImageMirrorEntry)

    def test_mirror_image_sets_source(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert entry.source_image == "docker.io/nginx"

    def test_mirror_image_sets_tag(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert entry.source_tag == "1.25"
        assert entry.mirror_tag == "1.25"

    def test_mirror_image_sets_mirror_registry(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert "registry.internal" in entry.mirror_image

    def test_mirror_image_preserves_signature_by_default(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert entry.signature_preserved is True

    def test_mirror_image_preserves_sbom_by_default(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert entry.sbom_preserved is True

    def test_mirror_image_has_timestamp(self):
        entry = mirror_image("docker.io/nginx", "1.25", "sha256:" + "a" * 64, "registry.internal")
        assert entry.mirrored_at.endswith("Z")


# ---------------------------------------------------------------------------
# Mirror Pipeline Tests
# ---------------------------------------------------------------------------

class TestMirrorPipeline:
    def test_pipeline_returns_result(self):
        result = run_mirror_pipeline([], [], "registry.internal")
        assert isinstance(result, MirrorPipelineResult)

    def test_empty_pipeline_succeeds(self):
        result = run_mirror_pipeline([], [], "registry.internal")
        assert result.success is True

    def test_pipeline_counts_images(self):
        images = [
            {"image": "docker.io/nginx", "tag": "1.25"},
            {"image": "docker.io/redis", "tag": "7.0"},
        ]
        result = run_mirror_pipeline(images, [], "registry.internal")
        assert result.images_mirrored == 2

    def test_pipeline_counts_verified_charts(self):
        result = run_mirror_pipeline([], AIRGAP_CHART_MIRRORS, "registry.internal")
        expected = sum(1 for c in AIRGAP_CHART_MIRRORS if c.verified)
        assert result.charts_mirrored == expected

    def test_pipeline_has_pipeline_id(self):
        result = run_mirror_pipeline([], [], "registry.internal")
        assert len(result.pipeline_id) > 0

    def test_pipeline_has_timestamps(self):
        result = run_mirror_pipeline([], [], "registry.internal")
        assert result.started_at.endswith("Z")
        assert result.completed_at.endswith("Z")


# ---------------------------------------------------------------------------
# Drift Detection Tests
# ---------------------------------------------------------------------------

class TestDriftDetection:
    def test_no_drift_when_identical(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        resources = [{"name": "deployment-a"}, {"name": "service-a"}]
        result = detect_drift(app, live_resources=resources, desired_resources=resources)
        assert result.has_drift is False

    def test_drift_detected_when_missing_from_live(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        desired = [{"name": "deployment-a"}, {"name": "service-a"}]
        live = [{"name": "deployment-a"}]
        result = detect_drift(app, live_resources=live, desired_resources=desired)
        assert result.has_drift is True

    def test_drift_detected_extra_in_live(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        desired = [{"name": "deployment-a"}]
        live = [{"name": "deployment-a"}, {"name": "extra-deployment"}]
        result = detect_drift(app, live_resources=live, desired_resources=desired)
        assert result.has_drift is True

    def test_no_drift_empty_resources(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        result = detect_drift(app, live_resources=[], desired_resources=[])
        assert result.has_drift is False

    def test_drift_result_has_application_name(self):
        app = create_offline_argocd_app("my-app", "apps/my-app", "my-ns")
        result = detect_drift(app)
        assert result.application_name == "my-app"

    def test_drift_result_has_timestamp(self):
        app = create_offline_argocd_app("test-app", "apps/test", "test-ns")
        result = detect_drift(app)
        assert result.detected_at.endswith("Z")


# ---------------------------------------------------------------------------
# Sync Wave & Registry Validation Tests
# ---------------------------------------------------------------------------

class TestSyncWaveAndRegistry:
    def test_sync_wave_order_sorted(self):
        apps = [
            create_offline_argocd_app("app-c", "apps/c", "ns-c", sync_wave=3),
            create_offline_argocd_app("app-a", "apps/a", "ns-a", sync_wave=1),
            create_offline_argocd_app("app-b", "apps/b", "ns-b", sync_wave=2),
        ]
        waves = build_sync_wave_order(apps)
        assert len(waves) == 3
        assert waves[0][0].sync_wave == 1
        assert waves[1][0].sync_wave == 2
        assert waves[2][0].sync_wave == 3

    def test_same_wave_grouped_together(self):
        apps = [
            create_offline_argocd_app("app-a", "apps/a", "ns-a", sync_wave=1),
            create_offline_argocd_app("app-b", "apps/b", "ns-b", sync_wave=1),
            create_offline_argocd_app("app-c", "apps/c", "ns-c", sync_wave=2),
        ]
        waves = build_sync_wave_order(apps)
        assert len(waves) == 2
        assert len(waves[0]) == 2

    def test_validate_registry_all_present(self):
        required = ["argocd", "prometheus-stack", "cert-manager", "falco"]
        ok, missing = validate_offline_registry(AIRGAP_CHART_MIRRORS, required)
        assert ok is True
        assert len(missing) == 0

    def test_validate_registry_missing_chart(self):
        ok, missing = validate_offline_registry(AIRGAP_CHART_MIRRORS, ["non-existent-chart"])
        assert ok is False
        assert "non-existent-chart" in missing

    def test_export_apps_returns_strings(self):
        apps = [create_offline_argocd_app("test-app", "apps/test", "test-ns")]
        yaml_strs = export_argocd_apps_to_yaml_strs(apps)
        assert len(yaml_strs) == 1
        assert isinstance(yaml_strs[0], str)
        assert "test-app" in yaml_strs[0]

    def test_airgap_charts_all_verified(self):
        for chart in AIRGAP_CHART_MIRRORS:
            assert chart.verified is True

    def test_airgap_charts_have_checksums(self):
        for chart in AIRGAP_CHART_MIRRORS:
            assert len(chart.checksum_sha256) == 64
