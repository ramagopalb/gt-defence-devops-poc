"""
Tests for Supply Chain Security Module.
Covers SBOM generation, image signing, vulnerability scanning,
deployment gates, and policy enforcement.
"""

import pytest
from supply_chain_security import (
    SeverityLevel,
    SBOMFormat,
    ScannerType,
    ComponentPackage,
    Vulnerability,
    SBOMDocument,
    ImageSignature,
    DeploymentGateResult,
    SAMPLE_COMPONENTS,
    SAMPLE_VULNERABILITIES,
    generate_sbom_id,
    generate_sbom,
    scan_image_for_vulnerabilities,
    sign_image,
    verify_image_signature,
    apply_deployment_gates,
    evaluate_gate_results,
    get_vulnerability_summary,
    filter_vulnerabilities_by_severity,
)

IMAGE = "defence-platform/api-server"
DIGEST = "sha256:" + "a" * 64


# ---------------------------------------------------------------------------
# SBOM Tests
# ---------------------------------------------------------------------------

class TestSBOMGeneration:
    def test_generate_sbom_returns_document(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert isinstance(sbom, SBOMDocument)

    def test_sbom_has_unique_id(self):
        sbom1 = generate_sbom(IMAGE, DIGEST)
        assert sbom1.sbom_id.startswith("urn:uuid:")

    def test_sbom_image_name_set(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert sbom.image_name == IMAGE

    def test_sbom_image_digest_set(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert sbom.image_digest == DIGEST

    def test_sbom_component_count_matches(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert sbom.component_count == len(sbom.components)

    def test_sbom_default_format_is_cyclonedx(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert sbom.format == SBOMFormat.CYCLONEDX

    def test_sbom_cyclonedx_spec_version(self):
        sbom = generate_sbom(IMAGE, DIGEST, fmt=SBOMFormat.CYCLONEDX)
        assert sbom.spec_version == "1.5"

    def test_sbom_spdx_spec_version(self):
        sbom = generate_sbom(IMAGE, DIGEST, fmt=SBOMFormat.SPDX)
        assert sbom.spec_version == "2.3"

    def test_sbom_custom_components(self):
        custom = [SAMPLE_COMPONENTS[0]]
        sbom = generate_sbom(IMAGE, DIGEST, components=custom)
        assert sbom.component_count == 1

    def test_sbom_generated_at_ends_with_z(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert sbom.generated_at.endswith("Z")

    def test_sbom_has_tool_name(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        assert len(sbom.tool_name) > 0

    def test_generate_sbom_id_is_string(self):
        sbom_id = generate_sbom_id(IMAGE, DIGEST)
        assert isinstance(sbom_id, str)
        assert sbom_id.startswith("urn:uuid:")


# ---------------------------------------------------------------------------
# Sample Components Tests
# ---------------------------------------------------------------------------

class TestSampleComponents:
    def test_components_not_empty(self):
        assert len(SAMPLE_COMPONENTS) > 0

    def test_all_components_have_purl(self):
        for c in SAMPLE_COMPONENTS:
            assert c.purl.startswith("pkg:")

    def test_all_components_have_versions(self):
        for c in SAMPLE_COMPONENTS:
            assert len(c.version) > 0

    def test_all_components_have_licenses(self):
        for c in SAMPLE_COMPONENTS:
            assert len(c.license) > 0


# ---------------------------------------------------------------------------
# Image Signing Tests
# ---------------------------------------------------------------------------

class TestImageSigning:
    def test_sign_image_returns_signature(self):
        sig = sign_image(IMAGE, DIGEST)
        assert isinstance(sig, ImageSignature)

    def test_signature_image_name_matches(self):
        sig = sign_image(IMAGE, DIGEST)
        assert sig.image_name == IMAGE

    def test_signature_digest_matches(self):
        sig = sign_image(IMAGE, DIGEST)
        assert sig.image_digest == DIGEST

    def test_signature_has_key_id(self):
        sig = sign_image(IMAGE, DIGEST)
        assert len(sig.key_id) > 0

    def test_signature_has_transparency_log(self):
        sig = sign_image(IMAGE, DIGEST)
        assert len(sig.transparency_log_id) > 0

    def test_signature_has_rekor_entry(self):
        sig = sign_image(IMAGE, DIGEST)
        assert len(sig.rekor_entry_id) > 0

    def test_signature_status_is_verified(self):
        sig = sign_image(IMAGE, DIGEST)
        assert sig.verification_status == "verified"

    def test_signature_has_signing_time(self):
        sig = sign_image(IMAGE, DIGEST)
        assert sig.signing_time.endswith("Z")

    def test_verify_valid_signature(self):
        sig = sign_image(IMAGE, DIGEST)
        assert verify_image_signature(IMAGE, DIGEST, sig) is True

    def test_verify_wrong_image_name_fails(self):
        sig = sign_image(IMAGE, DIGEST)
        assert verify_image_signature("wrong/image", DIGEST, sig) is False

    def test_verify_wrong_digest_fails(self):
        sig = sign_image(IMAGE, DIGEST)
        assert verify_image_signature(IMAGE, "sha256:" + "b" * 64, sig) is False

    def test_verify_unverified_signature_fails(self):
        sig = sign_image(IMAGE, DIGEST)
        sig.verification_status = "unverified"
        assert verify_image_signature(IMAGE, DIGEST, sig) is False


# ---------------------------------------------------------------------------
# Vulnerability Scanning Tests
# ---------------------------------------------------------------------------

class TestVulnerabilityScanning:
    def test_scan_returns_list(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        assert isinstance(vulns, list)

    def test_vulnerability_has_cve_id(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        for v in vulns:
            assert v.vuln_id.startswith("CVE-")

    def test_vulnerability_has_severity(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        for v in vulns:
            assert isinstance(v.severity, SeverityLevel)

    def test_vulnerability_has_cvss_score(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        for v in vulns:
            assert 0.0 <= v.cvss_score <= 10.0

    def test_vulnerability_has_remediation(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        for v in vulns:
            assert len(v.remediation) > 0

    def test_inject_custom_vulnerabilities(self):
        custom_vuln = [
            Vulnerability(
                vuln_id="CVE-2024-9999",
                package_name="test-pkg",
                package_version="1.0.0",
                fixed_version="1.0.1",
                severity=SeverityLevel.CRITICAL,
                cvss_score=9.8,
                description="Test critical vuln",
                scanner=ScannerType.TRIVY,
            )
        ]
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST, inject_vulns=custom_vuln)
        assert any(v.vuln_id == "CVE-2024-9999" for v in vulns)

    def test_get_vulnerability_summary_keys(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        summary = get_vulnerability_summary(vulns)
        for severity in SeverityLevel:
            assert severity.value in summary

    def test_filter_by_severity_high_and_above(self):
        vulns = scan_image_for_vulnerabilities(IMAGE, DIGEST)
        filtered = filter_vulnerabilities_by_severity(vulns, SeverityLevel.HIGH)
        for v in filtered:
            assert v.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH)

    def test_filter_by_critical_only(self):
        custom_vulns = [
            Vulnerability("CVE-1", "pkg", "1.0", "2.0", SeverityLevel.CRITICAL, 9.8, "desc", ScannerType.TRIVY),
            Vulnerability("CVE-2", "pkg", "1.0", "2.0", SeverityLevel.MEDIUM, 5.0, "desc", ScannerType.TRIVY),
        ]
        filtered = filter_vulnerabilities_by_severity(custom_vulns, SeverityLevel.CRITICAL)
        assert all(v.severity == SeverityLevel.CRITICAL for v in filtered)
        assert len(filtered) == 1


# ---------------------------------------------------------------------------
# Deployment Gate Tests
# ---------------------------------------------------------------------------

class TestDeploymentGates:
    def test_all_gates_pass_with_clean_image(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        sig = sign_image(IMAGE, DIGEST)
        gates = apply_deployment_gates(IMAGE, DIGEST, [], sig, sbom)
        deploy_ok, _ = evaluate_gate_results(gates)
        assert deploy_ok is True

    def test_critical_vuln_blocks_deployment(self):
        critical_vuln = Vulnerability(
            "CVE-9999", "pkg", "1.0", "2.0", SeverityLevel.CRITICAL, 9.9, "desc",
            ScannerType.TRIVY, exploited_in_wild=False,
        )
        sbom = generate_sbom(IMAGE, DIGEST)
        sig = sign_image(IMAGE, DIGEST)
        gates = apply_deployment_gates(IMAGE, DIGEST, [critical_vuln], sig, sbom)
        deploy_ok, reasons = evaluate_gate_results(gates)
        assert deploy_ok is False
        assert any("CRITICAL" in r for r in reasons)

    def test_missing_signature_blocks_deployment(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        gates = apply_deployment_gates(IMAGE, DIGEST, [], None, sbom)
        deploy_ok, reasons = evaluate_gate_results(gates)
        assert deploy_ok is False

    def test_missing_sbom_blocks_deployment(self):
        sig = sign_image(IMAGE, DIGEST)
        gates = apply_deployment_gates(IMAGE, DIGEST, [], sig, None)
        deploy_ok, reasons = evaluate_gate_results(gates)
        assert deploy_ok is False

    def test_exploited_in_wild_blocks_deployment(self):
        exploited_vuln = Vulnerability(
            "CVE-8888", "pkg", "1.0", "2.0", SeverityLevel.HIGH, 7.5, "desc",
            ScannerType.TRIVY, exploited_in_wild=True,
        )
        sbom = generate_sbom(IMAGE, DIGEST)
        sig = sign_image(IMAGE, DIGEST)
        gates = apply_deployment_gates(IMAGE, DIGEST, [exploited_vuln], sig, sbom)
        deploy_ok, _ = evaluate_gate_results(gates)
        assert deploy_ok is False

    def test_gate_names_present(self):
        sbom = generate_sbom(IMAGE, DIGEST)
        sig = sign_image(IMAGE, DIGEST)
        gates = apply_deployment_gates(IMAGE, DIGEST, [], sig, sbom)
        gate_names = {g.gate_name for g in gates}
        assert "critical_cve_gate" in gate_names
        assert "image_signature_gate" in gate_names
        assert "sbom_gate" in gate_names

    def test_evaluate_gate_results_returns_tuple(self):
        gates = [
            DeploymentGateResult(IMAGE, DIGEST, "test-gate", True, "PASS", True)
        ]
        result, reasons = evaluate_gate_results(gates)
        assert isinstance(result, bool)
        assert isinstance(reasons, list)

    def test_non_blocking_gate_failure_does_not_block(self):
        non_blocking_fail = DeploymentGateResult(
            IMAGE, DIGEST, "optional-gate", False, "Optional check failed", blocking=False
        )
        blocking_pass = DeploymentGateResult(
            IMAGE, DIGEST, "critical-gate", True, "Critical check passed", blocking=True
        )
        result, reasons = evaluate_gate_results([non_blocking_fail, blocking_pass])
        assert result is True
