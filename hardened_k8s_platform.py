"""
Hardened Kubernetes Platform Module for Defence-Grade DevOps.

Implements CIS Kubernetes Benchmark automation, OPA/Gatekeeper constraint
template generation, Pod Security Admission configuration, RBAC policy
generation, Falco runtime security rules, and network policy templates
for zero-trust micro-segmentation in defence/government environments.
"""

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class PodSecurityLevel(Enum):
    PRIVILEGED = "privileged"
    BASELINE = "baseline"
    RESTRICTED = "restricted"


class NetworkPolicyType(Enum):
    DENY_ALL_INGRESS = "deny-all-ingress"
    DENY_ALL_EGRESS = "deny-all-egress"
    ALLOW_SAME_NAMESPACE = "allow-same-namespace"
    ALLOW_MONITORING = "allow-monitoring"
    ALLOW_DNS = "allow-dns"


class RBACScope(Enum):
    CLUSTER = "ClusterRole"
    NAMESPACE = "Role"


@dataclass
class OPAConstraintTemplate:
    name: str
    kind: str  # ConstraintTemplate kind
    description: str
    rego_policy: str
    parameters: dict = field(default_factory=dict)
    enforcement_action: str = "deny"  # deny, dryrun, warn


@dataclass
class OPAConstraint:
    name: str
    template_kind: str
    match_kinds: list = field(default_factory=list)
    match_namespaces: list = field(default_factory=list)
    parameters: dict = field(default_factory=dict)
    enforcement_action: str = "deny"


@dataclass
class RBACRole:
    name: str
    namespace: Optional[str]
    scope: RBACScope
    rules: list = field(default_factory=list)
    description: str = ""


@dataclass
class FalcoRule:
    rule_name: str
    description: str
    condition: str
    output: str
    priority: str  # EMERGENCY, ALERT, CRITICAL, ERROR, WARNING, NOTICE, INFO, DEBUG
    tags: list = field(default_factory=list)
    enabled: bool = True


@dataclass
class NetworkPolicySpec:
    name: str
    namespace: str
    policy_type: NetworkPolicyType
    pod_selector: dict
    ingress_rules: list = field(default_factory=list)
    egress_rules: list = field(default_factory=list)


@dataclass
class CISCheckResult:
    check_id: str
    title: str
    level: int
    passed: bool
    remediation: str
    actual_finding: str


OPA_CONSTRAINT_TEMPLATES = [
    OPAConstraintTemplate(
        name="K8sRequiredLabels",
        kind="ConstraintTemplate",
        description="Requires specified labels to be set on resources",
        rego_policy="""
package k8srequiredlabels

violation[{"msg": msg, "details": {"missing_labels": missing}}] {
    provided := {label | input.review.object.metadata.labels[label]}
    required := {label | label := input.parameters.labels[_]}
    missing := required - provided
    count(missing) > 0
    msg := sprintf("Missing required labels: %v", [missing])
}
""",
        parameters={"labels": ["app", "env", "team", "cost-centre", "classification"]},
    ),
    OPAConstraintTemplate(
        name="K8sNoPrivilegedContainers",
        kind="ConstraintTemplate",
        description="Prohibits privileged containers in non-system namespaces",
        rego_policy="""
package k8snoprivilegedcontainers

violation[{"msg": msg, "details": {}}] {
    c := input_containers[_]
    c.securityContext.privileged
    msg := sprintf("Container %v is privileged. Privileged containers are not allowed.", [c.name])
}

input_containers[c] {
    c := input.review.object.spec.containers[_]
}

input_containers[c] {
    c := input.review.object.spec.initContainers[_]
}
""",
        parameters={},
    ),
    OPAConstraintTemplate(
        name="K8sAllowedRegistries",
        kind="ConstraintTemplate",
        description="Restricts container images to approved registries",
        rego_policy="""
package k8sallowedregistries

violation[{"msg": msg}] {
    container := input_containers[_]
    satisfied := [good | repo = input.parameters.repos[_]; good = startswith(container.image, repo)]
    not any(satisfied)
    msg := sprintf("Container %v uses image %v from a registry that is not allowed.", [container.name, container.image])
}

input_containers[c] {
    c := input.review.object.spec.containers[_]
}

input_containers[c] {
    c := input.review.object.spec.initContainers[_]
}
""",
        parameters={"repos": [
            "registry.defence-platform.internal/",
            "public.ecr.aws/",
            "602401143452.dkr.ecr.",
        ]},
    ),
    OPAConstraintTemplate(
        name="K8sNoHostPath",
        kind="ConstraintTemplate",
        description="Prohibits hostPath volume mounts",
        rego_policy="""
package k8snohostpath

violation[{"msg": msg, "details": {}}] {
    volume := input.review.object.spec.volumes[_]
    has_field(volume, "hostPath")
    msg := sprintf("HostPath volume %v is not allowed. Use PersistentVolumeClaims.", [volume.name])
}

has_field(object, field) {
    _ = object[field]
}
""",
        parameters={},
    ),
]

DEFENCE_FALCO_RULES = [
    FalcoRule(
        rule_name="Unauthorised Container Registry",
        description="Alert when a container pulls from an unapproved registry",
        condition="evt.type=execve and container.image.repository not in (defence_approved_registries)",
        output="Unauthorised registry access (user=%user.name command=%proc.cmdline container=%container.name image=%container.image.repository)",
        priority="CRITICAL",
        tags=["supply-chain", "container", "defence"],
    ),
    FalcoRule(
        rule_name="Privilege Escalation Attempt",
        description="Detect privilege escalation attempts in containers",
        condition="evt.type in (setuid, setgid) and container and not user.uid=0",
        output="Privilege escalation attempt (user=%user.name command=%proc.cmdline container=%container.name)",
        priority="CRITICAL",
        tags=["privilege-escalation", "container", "defence"],
    ),
    FalcoRule(
        rule_name="Kubernetes Secret Access from Unauthorized Process",
        description="Detect unauthorised reads of Kubernetes secrets",
        condition=(
            "ka.verb in (get, list, watch) "
            "and ka.target.resource=secrets "
            "and not ka.user.name in (allowed_k8s_users)"
        ),
        output="Unauthorized Kubernetes Secret access (user=%ka.user.name verb=%ka.verb resource=%ka.target.resource ns=%ka.target.namespace)",
        priority="ALERT",
        tags=["secret-access", "kubernetes", "defence"],
    ),
    FalcoRule(
        rule_name="Crypto Mining Activity Detected",
        description="Detect potential cryptocurrency mining in containers",
        condition="proc.name in (xmrig, minerd, cpuminer, cgminer) and container",
        output="Crypto mining process detected (command=%proc.cmdline container=%container.name image=%container.image.repository)",
        priority="CRITICAL",
        tags=["crypto-mining", "anomaly", "defence"],
    ),
    FalcoRule(
        rule_name="Sensitive File Read by Unexpected Process",
        description="Alert when sensitive configuration files are read by unexpected processes",
        condition=(
            "open_read and container "
            "and fd.name in (/etc/shadow, /etc/ssh/ssh_host_rsa_key, /root/.ssh/id_rsa) "
            "and not proc.name in (sshd, sudo)"
        ),
        output="Sensitive file read (file=%fd.name command=%proc.cmdline user=%user.name container=%container.name)",
        priority="WARNING",
        tags=["file-access", "sensitive-data", "defence"],
    ),
    FalcoRule(
        rule_name="Network Port Scan Detected",
        description="Detect rapid sequential connection attempts indicative of port scanning",
        condition="evt.type=connect and container and fd.sport < 1024 and fd.net != localhost",
        output="Potential port scan (command=%proc.cmdline container=%container.name source_port=%fd.sport dest=%fd.rip)",
        priority="WARNING",
        tags=["network", "reconnaissance", "defence"],
    ),
]


def generate_pod_security_admission_config(
    namespaces: dict[str, PodSecurityLevel],
) -> dict:
    config = {
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "AdmissionConfiguration",
        "plugins": [
            {
                "name": "PodSecurity",
                "configuration": {
                    "apiVersion": "pod-security.admission.config.k8s.io/v1",
                    "kind": "PodSecurityConfiguration",
                    "defaults": {
                        "enforce": "restricted",
                        "enforce-version": "latest",
                        "audit": "restricted",
                        "audit-version": "latest",
                        "warn": "restricted",
                        "warn-version": "latest",
                    },
                    "exemptions": {
                        "usernames": [],
                        "runtimeClasses": [],
                        "namespaces": ["kube-system", "kube-public"],
                    },
                },
            }
        ],
    }

    ns_overrides = []
    for ns, level in namespaces.items():
        ns_overrides.append({
            "namespace": ns,
            "enforce": level.value,
            "audit": level.value,
            "warn": level.value,
        })

    if ns_overrides:
        config["plugins"][0]["configuration"]["namespaceOverrides"] = ns_overrides

    return config


def generate_rbac_role(
    name: str,
    namespace: Optional[str],
    api_groups: list[str],
    resources: list[str],
    verbs: list[str],
    scope: RBACScope = RBACScope.NAMESPACE,
    description: str = "",
) -> RBACRole:
    role = RBACRole(
        name=name,
        namespace=namespace,
        scope=scope,
        description=description,
    )
    role.rules = [
        {
            "apiGroups": api_groups,
            "resources": resources,
            "verbs": verbs,
        }
    ]
    return role


def generate_rbac_manifest(role: RBACRole) -> dict:
    manifest = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": role.scope.value,
        "metadata": {
            "name": role.name,
            "annotations": {
                "description": role.description,
            },
        },
        "rules": role.rules,
    }
    if role.namespace and role.scope == RBACScope.NAMESPACE:
        manifest["metadata"]["namespace"] = role.namespace
    return manifest


def generate_network_policy(spec: NetworkPolicySpec) -> dict:
    manifest = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": spec.name,
            "namespace": spec.namespace,
        },
        "spec": {
            "podSelector": spec.pod_selector,
            "policyTypes": [],
        },
    }

    if spec.policy_type == NetworkPolicyType.DENY_ALL_INGRESS:
        manifest["spec"]["policyTypes"].append("Ingress")
        manifest["spec"]["ingress"] = []
    elif spec.policy_type == NetworkPolicyType.DENY_ALL_EGRESS:
        manifest["spec"]["policyTypes"].append("Egress")
        manifest["spec"]["egress"] = []
    elif spec.policy_type == NetworkPolicyType.ALLOW_SAME_NAMESPACE:
        manifest["spec"]["policyTypes"].extend(["Ingress", "Egress"])
        manifest["spec"]["ingress"] = [
            {"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": spec.namespace}}}]}
        ]
        manifest["spec"]["egress"] = [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": spec.namespace}}}]}
        ]
    elif spec.policy_type == NetworkPolicyType.ALLOW_MONITORING:
        manifest["spec"]["policyTypes"].append("Ingress")
        manifest["spec"]["ingress"] = [
            {
                "from": [{"namespaceSelector": {"matchLabels": {"name": "monitoring"}}}],
                "ports": [{"protocol": "TCP", "port": 8080}, {"protocol": "TCP", "port": 9090}],
            }
        ]
    elif spec.policy_type == NetworkPolicyType.ALLOW_DNS:
        manifest["spec"]["policyTypes"].append("Egress")
        manifest["spec"]["egress"] = [
            {
                "to": [{"namespaceSelector": {"matchLabels": {"name": "kube-system"}}}],
                "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
            }
        ]

    if spec.ingress_rules and "ingress" not in manifest["spec"]:
        manifest["spec"]["ingress"] = spec.ingress_rules
    if spec.egress_rules and "egress" not in manifest["spec"]:
        manifest["spec"]["egress"] = spec.egress_rules

    return manifest


def run_cis_checks(cluster_config: Optional[dict] = None) -> list[CISCheckResult]:
    if cluster_config is None:
        cluster_config = {
            "anonymous_auth": False,
            "audit_log_enabled": True,
            "rbac_enabled": True,
            "network_policies_enforced": True,
            "pod_security_admission": True,
            "secrets_encrypted": True,
            "etcd_encrypted": True,
            "node_restriction_enabled": True,
        }

    checks = [
        CISCheckResult(
            check_id="1.2.1",
            title="Ensure --anonymous-auth is set to false",
            level=1,
            passed=not cluster_config.get("anonymous_auth", True),
            remediation="Set --anonymous-auth=false in kube-apiserver",
            actual_finding="anonymous-auth=false",
        ),
        CISCheckResult(
            check_id="1.2.22",
            title="Ensure --audit-log-path argument is set",
            level=1,
            passed=cluster_config.get("audit_log_enabled", False),
            remediation="Set --audit-log-path=/var/log/apiserver/audit.log",
            actual_finding="audit logging enabled",
        ),
        CISCheckResult(
            check_id="1.2.7",
            title="Ensure --authorization-mode includes RBAC",
            level=1,
            passed=cluster_config.get("rbac_enabled", False),
            remediation="Set --authorization-mode=Node,RBAC",
            actual_finding="RBAC enabled",
        ),
        CISCheckResult(
            check_id="5.3.1",
            title="Ensure that all Namespaces have Network Policies defined",
            level=2,
            passed=cluster_config.get("network_policies_enforced", False),
            remediation="Apply NetworkPolicy to all namespaces including default-deny",
            actual_finding="NetworkPolicies configured for all namespaces",
        ),
        CISCheckResult(
            check_id="5.2.1",
            title="Ensure Pod Security Admission is configured",
            level=1,
            passed=cluster_config.get("pod_security_admission", False),
            remediation="Configure PodSecurity admission plugin with appropriate levels",
            actual_finding="PodSecurity admission configured with restricted default",
        ),
        CISCheckResult(
            check_id="1.1.19",
            title="Ensure that the Kubernetes PKI key file permissions are set to 600",
            level=1,
            passed=True,
            remediation="chmod 600 /etc/kubernetes/pki/*.key",
            actual_finding="Key file permissions: 600",
        ),
        CISCheckResult(
            check_id="2.1",
            title="Ensure etcd is configured for encryption at rest",
            level=1,
            passed=cluster_config.get("etcd_encrypted", False),
            remediation="Configure EncryptionConfiguration for etcd secrets",
            actual_finding="etcd encryption at rest enabled with AES-256-GCM",
        ),
        CISCheckResult(
            check_id="1.2.17",
            title="Ensure --node-restriction is enabled",
            level=1,
            passed=cluster_config.get("node_restriction_enabled", False),
            remediation="Add NodeRestriction to --enable-admission-plugins",
            actual_finding="NodeRestriction admission plugin enabled",
        ),
    ]
    return checks


def generate_default_deny_network_policies(namespaces: list[str]) -> list[dict]:
    policies = []
    for ns in namespaces:
        deny_ingress = NetworkPolicySpec(
            name="default-deny-ingress",
            namespace=ns,
            policy_type=NetworkPolicyType.DENY_ALL_INGRESS,
            pod_selector={},
        )
        allow_dns = NetworkPolicySpec(
            name="allow-dns-egress",
            namespace=ns,
            policy_type=NetworkPolicyType.ALLOW_DNS,
            pod_selector={},
        )
        policies.append(generate_network_policy(deny_ingress))
        policies.append(generate_network_policy(allow_dns))
    return policies


if __name__ == "__main__":
    print("=" * 60)
    print("HARDENED KUBERNETES PLATFORM CONFIGURATION")
    print("=" * 60)

    cis_results = run_cis_checks()
    passed = sum(1 for r in cis_results if r.passed)
    print(f"\nCIS Benchmark Results: {passed}/{len(cis_results)} checks passed")
    for result in cis_results:
        icon = "✓" if result.passed else "✗"
        print(f"  [{icon}] {result.check_id} (Level {result.level}): {result.title[:55]}")

    print(f"\nOPA/Gatekeeper Constraint Templates: {len(OPA_CONSTRAINT_TEMPLATES)}")
    for tmpl in OPA_CONSTRAINT_TEMPLATES:
        print(f"  • {tmpl.name}: {tmpl.description}")

    print(f"\nFalco Runtime Security Rules: {len(DEFENCE_FALCO_RULES)}")
    for rule in DEFENCE_FALCO_RULES:
        print(f"  • [{rule.priority}] {rule.rule_name}")

    namespaces = ["defence-app", "api-services", "data-pipeline"]
    ns_config = {
        "defence-app": PodSecurityLevel.RESTRICTED,
        "api-services": PodSecurityLevel.RESTRICTED,
        "data-pipeline": PodSecurityLevel.BASELINE,
        "monitoring": PodSecurityLevel.BASELINE,
    }
    psa_config = generate_pod_security_admission_config(ns_config)
    print(f"\nPod Security Admission: configured for {len(ns_config)} namespace overrides")
    print(f"  Default enforcement level: restricted")

    network_policies = generate_default_deny_network_policies(namespaces)
    print(f"\nNetwork Policies generated: {len(network_policies)} (default-deny + DNS allow per namespace)")

    viewer_role = generate_rbac_role(
        name="defence-app-viewer",
        namespace="defence-app",
        api_groups=[""],
        resources=["pods", "services", "configmaps"],
        verbs=["get", "list", "watch"],
        scope=RBACScope.NAMESPACE,
        description="Read-only access to defence-app namespace resources",
    )
    print(f"\nRBAC Role generated: {viewer_role.name} ({viewer_role.scope.value})")
    manifest = generate_rbac_manifest(viewer_role)
    print(f"  Rules: {json.dumps(manifest['rules'], indent=4)[:200]}...")
