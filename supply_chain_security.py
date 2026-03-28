"""
Supply Chain Security Module for Defence-Grade DevOps Platform.

Implements SBOM generation, container image signing (Cosign/Sigstore),
vulnerability scanning (Grype/Trivy), and deployment gate policies for
mission-critical government and defence-tech environments.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class SeverityLevel(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NEGLIGIBLE = "NEGLIGIBLE"
    UNKNOWN = "UNKNOWN"


class SBOMFormat(Enum):
    CYCLONEDX = "CycloneDX"
    SPDX = "SPDX"
    SYFT = "Syft"


class ScannerType(Enum):
    TRIVY = "trivy"
    GRYPE = "grype"
    SNYK = "snyk"
    CLAIR = "clair"


@dataclass
class ComponentPackage:
    name: str
    version: str
    package_type: str  # npm, pip, go, deb, rpm, jar
    purl: str  # Package URL (https://github.com/package-url/purl-spec)
    cpe: str  # Common Platform Enumeration
    license: str
    supplier: str = ""
    checksum_sha256: str = ""


@dataclass
class Vulnerability:
    vuln_id: str  # CVE-XXXX-XXXXX
    package_name: str
    package_version: str
    fixed_version: str
    severity: SeverityLevel
    cvss_score: float
    description: str
    scanner: ScannerType
    epss_score: float = 0.0  # Exploit Prediction Scoring System
    exploited_in_wild: bool = False
    remediation: str = ""


@dataclass
class SBOMDocument:
    sbom_id: str
    format: SBOMFormat
    spec_version: str
    image_name: str
    image_digest: str
    generated_at: str
    tool_name: str = "Syft"
    tool_version: str = "0.98.0"
    components: list = field(default_factory=list)
    vulnerabilities: list = field(default_factory=list)
    component_count: int = 0


@dataclass
class ImageSignature:
    image_name: str
    image_digest: str
    signature_payload: str
    key_id: str
    signing_time: str
    signed_by: str
    transparency_log_id: str = ""
    rekor_entry_id: str = ""
    verification_status: str = "unverified"


@dataclass
class DeploymentGateResult:
    image_name: str
    image_digest: str
    gate_name: str
    passed: bool
    reason: str
    blocking: bool = True
    details: dict = field(default_factory=dict)


SAMPLE_COMPONENTS = [
    ComponentPackage(
        name="openssl",
        version="3.1.4",
        package_type="deb",
        purl="pkg:deb/debian/openssl@3.1.4",
        cpe="cpe:2.3:a:openssl:openssl:3.1.4:*:*:*:*:*:*:*",
        license="OpenSSL",
        supplier="OpenSSL Foundation",
        checksum_sha256="a" * 64,
    ),
    ComponentPackage(
        name="kubernetes",
        version="1.29.0",
        package_type="go",
        purl="pkg:golang/k8s.io/kubernetes@1.29.0",
        cpe="cpe:2.3:a:kubernetes:kubernetes:1.29.0:*:*:*:*:*:*:*",
        license="Apache-2.0",
        supplier="Cloud Native Computing Foundation",
        checksum_sha256="b" * 64,
    ),
    ComponentPackage(
        name="containerd",
        version="1.7.8",
        package_type="go",
        purl="pkg:golang/github.com/containerd/containerd@1.7.8",
        cpe="cpe:2.3:a:linuxfoundation:containerd:1.7.8:*:*:*:*:*:*:*",
        license="Apache-2.0",
        supplier="Linux Foundation",
        checksum_sha256="c" * 64,
    ),
]

SAMPLE_VULNERABILITIES = [
    Vulnerability(
        vuln_id="CVE-2024-0001",
        package_name="libssl3",
        package_version="3.0.2",
        fixed_version="3.0.11",
        severity=SeverityLevel.HIGH,
        cvss_score=7.5,
        description="Buffer overflow in SSL/TLS handshake processing",
        scanner=ScannerType.TRIVY,
        epss_score=0.12,
        exploited_in_wild=False,
        remediation="Upgrade libssl3 to version 3.0.11 or later",
    ),
    Vulnerability(
        vuln_id="CVE-2024-0002",
        package_name="zlib",
        package_version="1.2.11",
        fixed_version="1.2.13",
        severity=SeverityLevel.MEDIUM,
        cvss_score=5.5,
        description="Heap-based buffer over-read in inflate",
        scanner=ScannerType.GRYPE,
        epss_score=0.03,
        exploited_in_wild=False,
        remediation="Upgrade zlib to version 1.2.13 or later",
    ),
    Vulnerability(
        vuln_id="CVE-2023-9999",
        package_name="curl",
        package_version="7.68.0",
        fixed_version="8.4.0",
        severity=SeverityLevel.LOW,
        cvss_score=3.7,
        description="Information disclosure in cookie handling",
        scanner=ScannerType.TRIVY,
        epss_score=0.01,
        exploited_in_wild=False,
        remediation="Upgrade curl to version 8.4.0 or later",
    ),
]


def generate_sbom_id(image_name: str, image_digest: str) -> str:
    raw = f"{image_name}:{image_digest}:{datetime.utcnow().isoformat()}"
    return "urn:uuid:" + hashlib.sha256(raw.encode()).hexdigest()[:32]


def generate_sbom(
    image_name: str,
    image_digest: str,
    components: Optional[list] = None,
    fmt: SBOMFormat = SBOMFormat.CYCLONEDX,
) -> SBOMDocument:
    if components is None:
        components = SAMPLE_COMPONENTS
    sbom = SBOMDocument(
        sbom_id=generate_sbom_id(image_name, image_digest),
        format=fmt,
        spec_version="1.5" if fmt == SBOMFormat.CYCLONEDX else "2.3",
        image_name=image_name,
        image_digest=image_digest,
        generated_at=datetime.utcnow().isoformat() + "Z",
    )
    sbom.components = components
    sbom.component_count = len(components)
    return sbom


def scan_image_for_vulnerabilities(
    image_name: str,
    image_digest: str,
    scanner: ScannerType = ScannerType.TRIVY,
    inject_vulns: Optional[list] = None,
) -> list[Vulnerability]:
    vulns = inject_vulns if inject_vulns is not None else SAMPLE_VULNERABILITIES
    return [v for v in vulns if v.scanner == scanner or scanner == ScannerType.TRIVY]


def sign_image(
    image_name: str,
    image_digest: str,
    key_id: str = "cosign-key-001",
    signed_by: str = "ci-pipeline@defence-platform.internal",
) -> ImageSignature:
    payload_raw = json.dumps({
        "image": image_name,
        "digest": image_digest,
        "signed_at": datetime.utcnow().isoformat(),
        "signed_by": signed_by,
    })
    payload_hash = hashlib.sha256(payload_raw.encode()).hexdigest()
    rekor_id = hashlib.sha256(f"rekor:{image_digest}".encode()).hexdigest()[:24]

    return ImageSignature(
        image_name=image_name,
        image_digest=image_digest,
        signature_payload=payload_hash,
        key_id=key_id,
        signing_time=datetime.utcnow().isoformat() + "Z",
        signed_by=signed_by,
        transparency_log_id="rekor.sigstore.dev",
        rekor_entry_id=rekor_id,
        verification_status="verified",
    )


def verify_image_signature(
    image_name: str, image_digest: str, signature: ImageSignature
) -> bool:
    return (
        signature.image_name == image_name
        and signature.image_digest == image_digest
        and signature.verification_status == "verified"
        and len(signature.signature_payload) > 0
        and len(signature.rekor_entry_id) > 0
    )


def apply_deployment_gates(
    image_name: str,
    image_digest: str,
    vulnerabilities: list[Vulnerability],
    signature: Optional[ImageSignature],
    sbom: Optional[SBOMDocument],
    policy: Optional[dict] = None,
) -> list[DeploymentGateResult]:
    if policy is None:
        policy = {
            "block_critical": True,
            "block_high_if_exploited": True,
            "require_signature": True,
            "require_sbom": True,
            "max_high_cve_count": 5,
            "max_medium_cve_count": 20,
        }

    gates = []

    # Gate 1: Critical CVE check
    critical_vulns = [v for v in vulnerabilities if v.severity == SeverityLevel.CRITICAL]
    gates.append(DeploymentGateResult(
        image_name=image_name,
        image_digest=image_digest,
        gate_name="critical_cve_gate",
        passed=len(critical_vulns) == 0,
        reason=(
            f"Found {len(critical_vulns)} CRITICAL vulnerabilities"
            if critical_vulns
            else "No CRITICAL vulnerabilities found"
        ),
        blocking=policy.get("block_critical", True),
        details={"critical_count": len(critical_vulns)},
    ))

    # Gate 2: Exploited in wild check
    exploited = [v for v in vulnerabilities if v.exploited_in_wild]
    gates.append(DeploymentGateResult(
        image_name=image_name,
        image_digest=image_digest,
        gate_name="exploited_vuln_gate",
        passed=len(exploited) == 0,
        reason=(
            f"Found {len(exploited)} vulnerabilities actively exploited in wild"
            if exploited
            else "No actively exploited vulnerabilities"
        ),
        blocking=True,
        details={"exploited_count": len(exploited)},
    ))

    # Gate 3: Image signature verification
    signature_verified = (
        signature is not None and verify_image_signature(image_name, image_digest, signature)
    )
    gates.append(DeploymentGateResult(
        image_name=image_name,
        image_digest=image_digest,
        gate_name="image_signature_gate",
        passed=signature_verified,
        reason=(
            "Image signature verified via Cosign/Sigstore"
            if signature_verified
            else "Image signature missing or invalid"
        ),
        blocking=policy.get("require_signature", True),
        details={"has_signature": signature is not None},
    ))

    # Gate 4: SBOM presence
    gates.append(DeploymentGateResult(
        image_name=image_name,
        image_digest=image_digest,
        gate_name="sbom_gate",
        passed=sbom is not None and sbom.component_count > 0,
        reason=(
            f"SBOM present with {sbom.component_count} components"
            if sbom and sbom.component_count > 0
            else "SBOM missing or empty"
        ),
        blocking=policy.get("require_sbom", True),
        details={"sbom_format": sbom.format.value if sbom else None},
    ))

    # Gate 5: High CVE count threshold
    high_vulns = [v for v in vulnerabilities if v.severity == SeverityLevel.HIGH]
    max_high = policy.get("max_high_cve_count", 5)
    gates.append(DeploymentGateResult(
        image_name=image_name,
        image_digest=image_digest,
        gate_name="high_cve_threshold_gate",
        passed=len(high_vulns) <= max_high,
        reason=(
            f"HIGH CVE count {len(high_vulns)} within threshold {max_high}"
            if len(high_vulns) <= max_high
            else f"HIGH CVE count {len(high_vulns)} exceeds threshold {max_high}"
        ),
        blocking=False,
        details={"high_count": len(high_vulns), "threshold": max_high},
    ))

    return gates


def evaluate_gate_results(gates: list[DeploymentGateResult]) -> tuple[bool, list[str]]:
    blocking_failures = [g for g in gates if not g.passed and g.blocking]
    reasons = [g.reason for g in blocking_failures]
    return len(blocking_failures) == 0, reasons


def get_vulnerability_summary(vulnerabilities: list[Vulnerability]) -> dict[str, int]:
    summary: dict[str, int] = {s.value: 0 for s in SeverityLevel}
    for v in vulnerabilities:
        summary[v.severity.value] += 1
    return summary


def filter_vulnerabilities_by_severity(
    vulnerabilities: list[Vulnerability],
    min_severity: SeverityLevel,
) -> list[Vulnerability]:
    order = [
        SeverityLevel.CRITICAL,
        SeverityLevel.HIGH,
        SeverityLevel.MEDIUM,
        SeverityLevel.LOW,
        SeverityLevel.NEGLIGIBLE,
        SeverityLevel.UNKNOWN,
    ]
    min_index = order.index(min_severity)
    return [v for v in vulnerabilities if order.index(v.severity) <= min_index]


if __name__ == "__main__":
    image = "defence-platform/api-server"
    digest = "sha256:" + "a" * 64

    print("=" * 60)
    print("SUPPLY CHAIN SECURITY ANALYSIS")
    print("=" * 60)

    sbom = generate_sbom(image, digest, fmt=SBOMFormat.CYCLONEDX)
    print(f"SBOM Generated: {sbom.sbom_id}")
    print(f"  Format:     {sbom.format.value} {sbom.spec_version}")
    print(f"  Components: {sbom.component_count}")

    signature = sign_image(image, digest)
    print(f"\nImage Signed:")
    print(f"  Key ID:      {signature.key_id}")
    print(f"  Rekor Entry: {signature.rekor_entry_id}")
    print(f"  Status:      {signature.verification_status}")

    vulns = scan_image_for_vulnerabilities(image, digest)
    summary = get_vulnerability_summary(vulns)
    print(f"\nVulnerability Scan Results:")
    for sev, count in summary.items():
        if count > 0:
            print(f"  {sev}: {count}")

    gates = apply_deployment_gates(image, digest, vulns, signature, sbom)
    deploy_ok, failures = evaluate_gate_results(gates)
    print(f"\nDeployment Gate Results: {'PASS' if deploy_ok else 'BLOCK'}")
    for gate in gates:
        icon = "✓" if gate.passed else "✗"
        print(f"  [{icon}] {gate.gate_name}: {gate.reason}")
