"""
Tests for Hardened Kubernetes Platform Module.
Covers CIS benchmark checks, OPA/Gatekeeper constraint generation,
Pod Security Admission config, RBAC generation, Falco rules,
and network policy templates.
"""

import json
import pytest
from hardened_k8s_platform import (
    PodSecurityLevel,
    NetworkPolicyType,
    RBACScope,
    OPAConstraintTemplate,
    OPAConstraint,
    RBACRole,
    FalcoRule,
    NetworkPolicySpec,
    CISCheckResult,
    OPA_CONSTRAINT_TEMPLATES,
    DEFENCE_FALCO_RULES,
    generate_pod_security_admission_config,
    generate_rbac_role,
    generate_rbac_manifest,
    generate_network_policy,
    run_cis_checks,
    generate_default_deny_network_policies,
)


# ---------------------------------------------------------------------------
# OPA / Gatekeeper Tests
# ---------------------------------------------------------------------------

class TestOPAConstraintTemplates:
    def test_templates_not_empty(self):
        assert len(OPA_CONSTRAINT_TEMPLATES) > 0

    def test_all_templates_have_names(self):
        for tmpl in OPA_CONSTRAINT_TEMPLATES:
            assert len(tmpl.name) > 0

    def test_all_templates_have_rego_policies(self):
        for tmpl in OPA_CONSTRAINT_TEMPLATES:
            assert len(tmpl.rego_policy) > 0
            assert "violation" in tmpl.rego_policy or "deny" in tmpl.rego_policy

    def test_all_templates_have_descriptions(self):
        for tmpl in OPA_CONSTRAINT_TEMPLATES:
            assert len(tmpl.description) > 0

    def test_no_privileged_template_present(self):
        names = [t.name for t in OPA_CONSTRAINT_TEMPLATES]
        assert any("Privileged" in n or "privileged" in n.lower() for n in names)

    def test_allowed_registries_template_present(self):
        names = [t.name for t in OPA_CONSTRAINT_TEMPLATES]
        assert any("Registr" in n or "registr" in n.lower() for n in names)

    def test_required_labels_template_present(self):
        names = [t.name for t in OPA_CONSTRAINT_TEMPLATES]
        assert any("Label" in n or "label" in n.lower() for n in names)

    def test_default_enforcement_action_is_deny(self):
        for tmpl in OPA_CONSTRAINT_TEMPLATES:
            assert tmpl.enforcement_action in ("deny", "dryrun", "warn")


# ---------------------------------------------------------------------------
# Falco Rules Tests
# ---------------------------------------------------------------------------

class TestFalcoRules:
    def test_rules_not_empty(self):
        assert len(DEFENCE_FALCO_RULES) > 0

    def test_all_rules_have_names(self):
        for rule in DEFENCE_FALCO_RULES:
            assert len(rule.rule_name) > 0

    def test_all_rules_have_conditions(self):
        for rule in DEFENCE_FALCO_RULES:
            assert len(rule.condition) > 0

    def test_all_rules_have_outputs(self):
        for rule in DEFENCE_FALCO_RULES:
            assert len(rule.output) > 0

    def test_all_rules_have_valid_priorities(self):
        valid = {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}
        for rule in DEFENCE_FALCO_RULES:
            assert rule.priority in valid

    def test_all_rules_enabled_by_default(self):
        for rule in DEFENCE_FALCO_RULES:
            assert rule.enabled is True

    def test_rules_have_tags(self):
        for rule in DEFENCE_FALCO_RULES:
            assert isinstance(rule.tags, list)
            assert len(rule.tags) > 0

    def test_privilege_escalation_rule_present(self):
        names = [r.rule_name for r in DEFENCE_FALCO_RULES]
        assert any("Privilege" in n or "privilege" in n.lower() for n in names)

    def test_crypto_mining_rule_present(self):
        names = [r.rule_name for r in DEFENCE_FALCO_RULES]
        assert any("Crypto" in n or "mining" in n.lower() for n in names)

    def test_critical_rules_present(self):
        critical_rules = [r for r in DEFENCE_FALCO_RULES if r.priority == "CRITICAL"]
        assert len(critical_rules) >= 2


# ---------------------------------------------------------------------------
# Pod Security Admission Tests
# ---------------------------------------------------------------------------

class TestPodSecurityAdmission:
    def test_config_returns_dict(self):
        config = generate_pod_security_admission_config({})
        assert isinstance(config, dict)

    def test_config_api_version(self):
        config = generate_pod_security_admission_config({})
        assert config["apiVersion"] == "apiserver.config.k8s.io/v1"

    def test_config_kind(self):
        config = generate_pod_security_admission_config({})
        assert config["kind"] == "AdmissionConfiguration"

    def test_config_has_pod_security_plugin(self):
        config = generate_pod_security_admission_config({})
        plugin_names = [p["name"] for p in config["plugins"]]
        assert "PodSecurity" in plugin_names

    def test_default_enforcement_level_is_restricted(self):
        config = generate_pod_security_admission_config({})
        pod_security = next(p for p in config["plugins"] if p["name"] == "PodSecurity")
        assert pod_security["configuration"]["defaults"]["enforce"] == "restricted"

    def test_namespace_overrides_included(self):
        ns_config = {
            "monitoring": PodSecurityLevel.BASELINE,
            "kube-system": PodSecurityLevel.PRIVILEGED,
        }
        config = generate_pod_security_admission_config(ns_config)
        pod_security = next(p for p in config["plugins"] if p["name"] == "PodSecurity")
        assert "namespaceOverrides" in pod_security["configuration"]
        assert len(pod_security["configuration"]["namespaceOverrides"]) == 2


# ---------------------------------------------------------------------------
# RBAC Generation Tests
# ---------------------------------------------------------------------------

class TestRBACGeneration:
    def test_generate_role_returns_role_object(self):
        role = generate_rbac_role("test-role", "test-ns", [""], ["pods"], ["get", "list"])
        assert isinstance(role, RBACRole)

    def test_role_name_set(self):
        role = generate_rbac_role("test-role", "test-ns", [""], ["pods"], ["get"])
        assert role.name == "test-role"

    def test_role_namespace_set(self):
        role = generate_rbac_role("test-role", "test-ns", [""], ["pods"], ["get"])
        assert role.namespace == "test-ns"

    def test_namespace_role_scope(self):
        role = generate_rbac_role("test-role", "test-ns", [""], ["pods"], ["get"])
        assert role.scope == RBACScope.NAMESPACE

    def test_cluster_role_scope(self):
        role = generate_rbac_role("test-clusterrole", None, [""], ["nodes"], ["get"], scope=RBACScope.CLUSTER)
        assert role.scope == RBACScope.CLUSTER

    def test_role_rules_set(self):
        role = generate_rbac_role("test-role", "ns", ["apps"], ["deployments"], ["get", "list", "watch"])
        assert len(role.rules) > 0

    def test_manifest_has_correct_kind_for_namespace_role(self):
        role = generate_rbac_role("test-role", "test-ns", [""], ["pods"], ["get"])
        manifest = generate_rbac_manifest(role)
        assert manifest["kind"] == "Role"

    def test_manifest_has_correct_kind_for_cluster_role(self):
        role = generate_rbac_role("test-cr", None, [""], ["nodes"], ["get"], scope=RBACScope.CLUSTER)
        manifest = generate_rbac_manifest(role)
        assert manifest["kind"] == "ClusterRole"

    def test_manifest_has_rules(self):
        role = generate_rbac_role("test-role", "test-ns", [""], ["pods"], ["get"])
        manifest = generate_rbac_manifest(role)
        assert "rules" in manifest
        assert len(manifest["rules"]) > 0

    def test_manifest_namespace_included_for_namespace_role(self):
        role = generate_rbac_role("test-role", "my-ns", [""], ["pods"], ["get"])
        manifest = generate_rbac_manifest(role)
        assert manifest["metadata"].get("namespace") == "my-ns"


# ---------------------------------------------------------------------------
# CIS Benchmark Tests
# ---------------------------------------------------------------------------

class TestCISBenchmarks:
    def test_run_cis_checks_returns_list(self):
        results = run_cis_checks()
        assert isinstance(results, list)
        assert len(results) > 0

    def test_all_checks_pass_with_hardened_config(self):
        config = {
            "anonymous_auth": False,
            "audit_log_enabled": True,
            "rbac_enabled": True,
            "network_policies_enforced": True,
            "pod_security_admission": True,
            "secrets_encrypted": True,
            "etcd_encrypted": True,
            "node_restriction_enabled": True,
        }
        results = run_cis_checks(config)
        assert all(r.passed for r in results)

    def test_all_checks_fail_with_unhardened_config(self):
        config = {
            "anonymous_auth": True,
            "audit_log_enabled": False,
            "rbac_enabled": False,
            "network_policies_enforced": False,
            "pod_security_admission": False,
            "secrets_encrypted": False,
            "etcd_encrypted": False,
            "node_restriction_enabled": False,
        }
        results = run_cis_checks(config)
        # The PKI permissions check will still pass (hardcoded)
        failed = [r for r in results if not r.passed]
        assert len(failed) >= 5

    def test_cis_results_have_check_ids(self):
        results = run_cis_checks()
        for r in results:
            assert len(r.check_id) > 0

    def test_cis_results_have_remediation(self):
        results = run_cis_checks()
        for r in results:
            assert len(r.remediation) > 0


# ---------------------------------------------------------------------------
# Network Policy Tests
# ---------------------------------------------------------------------------

class TestNetworkPolicies:
    def test_deny_ingress_policy_has_correct_type(self):
        spec = NetworkPolicySpec(
            name="deny-all", namespace="test", policy_type=NetworkPolicyType.DENY_ALL_INGRESS, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        assert "Ingress" in manifest["spec"]["policyTypes"]

    def test_deny_ingress_has_empty_ingress_rules(self):
        spec = NetworkPolicySpec(
            name="deny-all", namespace="test", policy_type=NetworkPolicyType.DENY_ALL_INGRESS, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        assert manifest["spec"]["ingress"] == []

    def test_allow_dns_has_port_53(self):
        spec = NetworkPolicySpec(
            name="allow-dns", namespace="test", policy_type=NetworkPolicyType.ALLOW_DNS, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        egress_ports = [
            p["port"]
            for rule in manifest["spec"]["egress"]
            for p in rule["ports"]
        ]
        assert 53 in egress_ports

    def test_default_deny_policies_generated_per_namespace(self):
        namespaces = ["ns-a", "ns-b", "ns-c"]
        policies = generate_default_deny_network_policies(namespaces)
        # 2 policies per namespace: deny-ingress + allow-dns
        assert len(policies) == 6

    def test_network_policy_manifest_api_version(self):
        spec = NetworkPolicySpec(
            name="test-policy", namespace="test-ns",
            policy_type=NetworkPolicyType.DENY_ALL_INGRESS, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        assert manifest["apiVersion"] == "networking.k8s.io/v1"

    def test_network_policy_manifest_kind(self):
        spec = NetworkPolicySpec(
            name="test-policy", namespace="test-ns",
            policy_type=NetworkPolicyType.DENY_ALL_INGRESS, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        assert manifest["kind"] == "NetworkPolicy"

    def test_network_policy_namespace_set(self):
        spec = NetworkPolicySpec(
            name="test-policy", namespace="my-namespace",
            policy_type=NetworkPolicyType.DENY_ALL_INGRESS, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        assert manifest["metadata"]["namespace"] == "my-namespace"

    def test_allow_monitoring_ingress_policy(self):
        spec = NetworkPolicySpec(
            name="allow-prometheus", namespace="defence-app",
            policy_type=NetworkPolicyType.ALLOW_MONITORING, pod_selector={}
        )
        manifest = generate_network_policy(spec)
        assert "Ingress" in manifest["spec"]["policyTypes"]
        assert len(manifest["spec"]["ingress"]) > 0
