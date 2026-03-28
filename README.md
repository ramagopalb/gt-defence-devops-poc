# GT Defence DevOps POC

**Defence/Government-Grade DevOps Platform — Hardened Kubernetes, Air-Gapped Deployment, NIST/CIS Compliance, Supply Chain Security, GitOps, Terraform**

[![CI/CD Security Pipeline](https://img.shields.io/badge/CI%2FCD-GitHub%20Actions-2088FF?logo=github-actions)](https://github.com/ramagopalb/gt-defence-devops-poc)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-Hardened%20EKS-326CE5?logo=kubernetes)](https://kubernetes.io)
[![Terraform](https://img.shields.io/badge/IaC-Terraform-7B42BC?logo=terraform)](https://terraform.io)
[![Compliance](https://img.shields.io/badge/Compliance-NIST%20800--53%20%7C%20CIS-green)](https://csrc.nist.gov)
[![Supply Chain](https://img.shields.io/badge/Supply%20Chain-SBOM%20%2B%20Cosign-orange)](https://github.com/sigstore/cosign)

---

## Overview

This proof-of-concept demonstrates a **defence and government-grade DevOps platform** built for mission-critical aerospace and regulated environments. It addresses the complete security and compliance lifecycle required for UK government / defence-tech deployments.

### What This POC Demonstrates

| Capability | Implementation |
|---|---|
| Hardened Kubernetes | EKS CIS benchmarks, OPA/Gatekeeper, Pod Security Admission, RBAC |
| Supply Chain Security | Cosign image signing, Syft SBOM, Grype scanning, Trivy CI gates |
| NIST 800-53 Compliance | Automated control mapping, kube-bench, compliance report generation |
| Air-Gapped GitOps | ArgoCD with offline Helm registry, image mirror pipeline, drift detection |
| Infrastructure as Code | Terraform modules for EKS, VPC, IAM with OPA policy-as-code |
| Security CI/CD | GitHub Actions with Trivy, Checkov, Semgrep, GitLeaks gates |
| Observability | Prometheus + Grafana + OpenTelemetry collector with alerting |

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   CI/CD Security Pipeline                │
│  GitHub Actions → SAST → SBOM → Sign → Scan → Deploy   │
└─────────────────┬───────────────────────────────────────┘
                  │
         ┌────────▼────────┐
         │   ArgoCD GitOps  │  ← Offline Helm Registry (air-gapped)
         │  (drift detect)  │
         └────────┬────────┘
                  │
┌─────────────────▼───────────────────────────────────────┐
│              Hardened EKS Cluster                        │
│  CIS Benchmarks | OPA/Gatekeeper | Pod Security Admission│
│  Calico Network Policies | Falco Runtime Detection       │
│  IRSA (least-privilege) | Secrets Manager integration   │
└─────────────────────────────────────────────────────────┘
         │                          │
┌────────▼──────────┐    ┌─────────▼────────────┐
│  Terraform IaC    │    │  Observability Stack  │
│  EKS + VPC + IAM  │    │  Prometheus + Grafana │
│  OPA policy-as-code│   │  OpenTelemetry + Loki │
│  NIST control map │    │  Falco alerts         │
└───────────────────┘    └──────────────────────┘
```

---

## Repository Structure

```
gt-defence-devops-poc/
├── README.md                          # This file
├── compliance_engine.py               # NIST 800-53 control mapping & compliance automation
├── supply_chain_security.py           # SBOM generation, Cosign signing, vulnerability scanning
├── airgap_gitops.py                   # Air-gapped ArgoCD deployment patterns & image mirroring
├── hardened_k8s_platform.py           # CIS-hardened Kubernetes configuration & policy enforcement
├── terraform/
│   ├── main.tf                        # Root Terraform config for EKS + VPC + IAM
│   ├── variables.tf                   # Input variables
│   └── opa_policies/
│       └── required_tags.rego         # OPA policy: required resource tags
├── k8s/
│   ├── gatekeeper_constraint.yaml     # OPA/Gatekeeper constraint template
│   ├── pod_security_policy.yaml       # Pod Security Admission config
│   └── network_policy.yaml            # Calico/Kubernetes network policy
├── .github/
│   └── workflows/
│       └── security_pipeline.yml      # Full DevSecOps CI/CD pipeline
└── tests/
    ├── __init__.py
    ├── test_compliance_engine.py       # 25+ tests for compliance automation
    ├── test_supply_chain.py            # 25+ tests for supply chain security
    ├── test_airgap_gitops.py           # 20+ tests for air-gapped GitOps
    └── test_hardened_k8s.py            # 20+ tests for hardened Kubernetes
```

---

## Core Components

### 1. NIST 800-53 Compliance Engine (`compliance_engine.py`)
- Maps infrastructure controls to NIST 800-53 control families (AC, AU, CM, IA, SI)
- Generates automated compliance reports with pass/fail status per control
- Integrates kube-bench CIS benchmark results
- Produces audit-ready JSON and HTML compliance reports
- Tracks control drift and generates remediation playbooks

### 2. Supply Chain Security (`supply_chain_security.py`)
- SBOM generation via Syft (CycloneDX and SPDX formats)
- Container image signing workflow with Cosign + Sigstore
- Vulnerability scanning with Grype and Trivy
- Dependency graph analysis and transitive vulnerability detection
- Policy engine for blocking deployments with critical CVEs

### 3. Air-Gapped GitOps (`airgap_gitops.py`)
- ArgoCD application manifests for disconnected environments
- Offline Helm chart registry mirroring pipeline
- Container image mirror pipeline for air-gapped clusters
- Declarative drift detection with automated reconciliation alerts
- Sync wave management for ordered deployment in restricted environments

### 4. Hardened Kubernetes Platform (`hardened_k8s_platform.py`)
- CIS Kubernetes Benchmark automation (kube-bench integration)
- OPA/Gatekeeper constraint template generation
- Pod Security Admission configuration (restricted/baseline/privileged)
- RBAC policy generator with least-privilege principles
- Falco runtime security rule generation
- Network policy templates for zero-trust micro-segmentation

---

## Security Controls Implemented

### NIST 800-53 Control Families Covered

| Control Family | Description | Implementation |
|---|---|---|
| AC (Access Control) | Least-privilege RBAC | IRSA, Kubernetes RBAC, OPA policies |
| AU (Audit & Accountability) | Audit logging | CloudTrail, Kubernetes audit logs, Falco |
| CM (Configuration Management) | Baseline configs | CIS benchmarks, Terraform, GitOps |
| IA (Identification & Auth) | Identity management | AWS IAM, OIDC, Secrets Manager |
| SI (System Integrity) | Runtime protection | Falco, OPA/Gatekeeper, image signing |
| SC (System & Comms Protection) | Network controls | Calico, Network Policies, TLS |
| SA (System & Services Acquisition) | Supply chain | SBOM, Cosign, Grype, Trivy |

### CIS Kubernetes Benchmark Coverage
- Master node security configuration
- Worker node configuration
- Kubernetes policies (Pod Security, Network, RBAC)
- Managed services (EKS-specific controls)

---

## Quick Start

### Prerequisites
```bash
pip install pytest pytest-cov pyyaml requests boto3
```

### Run Tests
```bash
# All tests with coverage
pytest tests/ -v --cov=. --cov-report=term-missing

# Individual test suites
pytest tests/test_compliance_engine.py -v
pytest tests/test_supply_chain.py -v
pytest tests/test_airgap_gitops.py -v
pytest tests/test_hardened_k8s.py -v
```

### Run Compliance Report
```bash
python compliance_engine.py
```

### Generate SBOM
```bash
python supply_chain_security.py
```

---

## Compliance Certifications Target

This platform design targets alignment with:
- **NIST SP 800-53 Rev 5** — Security and Privacy Controls
- **CIS Kubernetes Benchmark v1.8** — Hardened cluster configuration
- **UK NCSC Cloud Security Principles** — 14 cloud security principles
- **DISA STIG** — Container Platform SRG compliance
- **ISO 27001** — Information security management

---

## Author

**Ram Gopal Reddy Basireddy**
Senior DevOps Engineer | London, UK
- LinkedIn: https://www.linkedin.com/in/ram-ba-29b110261/
- GitHub: https://github.com/ramagopalb
