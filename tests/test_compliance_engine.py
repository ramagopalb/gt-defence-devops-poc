"""
Tests for NIST 800-53 Compliance Engine.
Covers control assessment, report generation, CIS benchmark integration,
family scoring, and drift detection scenarios.
"""

import json
import pytest
from compliance_engine import (
    NISTControl,
    ControlStatus,
    ControlFamily,
    CISBenchmarkResult,
    ComplianceReport,
    NIST_CONTROL_CATALOG,
    CIS_BENCHMARK_RESULTS,
    assess_controls,
    generate_json_report,
    get_controls_by_family,
    get_failed_controls,
    get_automated_controls,
    calculate_family_scores,
    check_cis_level1_pass_rate,
    generate_report_id,
)


# ---------------------------------------------------------------------------
# Control Catalog Tests
# ---------------------------------------------------------------------------

class TestNISTControlCatalog:
    def test_catalog_is_not_empty(self):
        assert len(NIST_CONTROL_CATALOG) > 0

    def test_all_controls_have_ids(self):
        for control_id, control in NIST_CONTROL_CATALOG.items():
            assert control.control_id == control_id
            assert len(control_id) > 0

    def test_all_controls_have_titles(self):
        for control in NIST_CONTROL_CATALOG.values():
            assert len(control.title) > 0

    def test_all_controls_have_descriptions(self):
        for control in NIST_CONTROL_CATALOG.values():
            assert len(control.description) > 0

    def test_all_controls_have_implementations(self):
        for control in NIST_CONTROL_CATALOG.values():
            assert len(control.implementation) > 0

    def test_all_controls_have_valid_families(self):
        for control in NIST_CONTROL_CATALOG.values():
            assert isinstance(control.family, ControlFamily)

    def test_all_controls_have_valid_statuses(self):
        for control in NIST_CONTROL_CATALOG.values():
            assert isinstance(control.status, ControlStatus)

    def test_ac_controls_present(self):
        ac_controls = [c for c in NIST_CONTROL_CATALOG if c.startswith("AC-")]
        assert len(ac_controls) >= 3

    def test_au_controls_present(self):
        au_controls = [c for c in NIST_CONTROL_CATALOG if c.startswith("AU-")]
        assert len(au_controls) >= 2

    def test_sa_supply_chain_control_present(self):
        assert "SA-12" in NIST_CONTROL_CATALOG

    def test_supply_chain_control_is_automated(self):
        assert NIST_CONTROL_CATALOG["SA-12"].automated is True

    def test_access_control_ac2_automated(self):
        assert NIST_CONTROL_CATALOG["AC-2"].automated is True

    def test_controls_evidence_list_type(self):
        for control in NIST_CONTROL_CATALOG.values():
            assert isinstance(control.evidence, list)


# ---------------------------------------------------------------------------
# CIS Benchmark Tests
# ---------------------------------------------------------------------------

class TestCISBenchmarkResults:
    def test_cis_results_not_empty(self):
        assert len(CIS_BENCHMARK_RESULTS) > 0

    def test_all_results_have_check_ids(self):
        for result in CIS_BENCHMARK_RESULTS:
            assert len(result.check_id) > 0

    def test_all_results_have_valid_levels(self):
        for result in CIS_BENCHMARK_RESULTS:
            assert result.level in (1, 2)

    def test_all_results_have_node_types(self):
        valid_types = {"master", "worker", "etcd", "policies"}
        for result in CIS_BENCHMARK_RESULTS:
            assert result.node_type in valid_types

    def test_level1_checks_present(self):
        level1 = [r for r in CIS_BENCHMARK_RESULTS if r.level == 1]
        assert len(level1) > 0

    def test_all_results_have_remediation(self):
        for result in CIS_BENCHMARK_RESULTS:
            assert len(result.remediation) > 0

    def test_policies_node_type_present(self):
        policy_checks = [r for r in CIS_BENCHMARK_RESULTS if r.node_type == "policies"]
        assert len(policy_checks) > 0


# ---------------------------------------------------------------------------
# Report Generation Tests
# ---------------------------------------------------------------------------

class TestAssessControls:
    def test_assess_controls_returns_report(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert isinstance(report, ComplianceReport)

    def test_report_has_report_id(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert len(report.report_id) > 0

    def test_report_has_generated_at(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert report.generated_at.endswith("Z")

    def test_report_total_controls_correct(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert report.total_controls == len(NIST_CONTROL_CATALOG)

    def test_report_controls_counts_sum_to_total(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        total_counted = (
            report.passed_controls
            + report.failed_controls
            + report.partial_controls
            + report.not_applicable_controls
            + report.manual_review_controls
        )
        assert total_counted == report.total_controls

    def test_report_overall_score_is_percentage(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert 0.0 <= report.overall_score <= 100.0

    def test_all_pass_controls_gives_100_score(self):
        all_pass = {
            "AC-1": NISTControl(
                control_id="AC-1",
                family=ControlFamily.AC,
                title="Test",
                description="Test",
                implementation="Test",
                status=ControlStatus.PASS,
                automated=True,
            )
        }
        report = assess_controls(all_pass, [])
        assert report.overall_score == 100.0

    def test_all_fail_controls_gives_0_score(self):
        all_fail = {
            "AC-1": NISTControl(
                control_id="AC-1",
                family=ControlFamily.AC,
                title="Test",
                description="Test",
                implementation="Test",
                status=ControlStatus.FAIL,
                automated=False,
            )
        }
        report = assess_controls(all_fail, [])
        assert report.overall_score == 0.0

    def test_report_cluster_name_set(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS, cluster_name="test-cluster")
        assert report.cluster_name == "test-cluster"

    def test_report_environment_set(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS, environment="staging")
        assert report.environment == "staging"

    def test_report_cis_results_included(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert len(report.cis_results) == len(CIS_BENCHMARK_RESULTS)

    def test_report_has_recommendations(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        assert isinstance(report.recommendations, list)

    def test_high_score_generates_positive_recommendation(self):
        all_pass = {}
        for i in range(5):
            cid = f"AC-{i+1}"
            all_pass[cid] = NISTControl(
                control_id=cid,
                family=ControlFamily.AC,
                title=f"Control {i}",
                description="Test",
                implementation="Test",
                status=ControlStatus.PASS,
                automated=True,
            )
        report = assess_controls(all_pass, [])
        assert any("strong" in r.lower() or "schedule" in r.lower() for r in report.recommendations)


# ---------------------------------------------------------------------------
# JSON Report Tests
# ---------------------------------------------------------------------------

class TestGenerateJSONReport:
    def test_json_report_is_valid_json(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        json_str = generate_json_report(report)
        parsed = json.loads(json_str)
        assert isinstance(parsed, dict)

    def test_json_report_contains_report_id(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        json_str = generate_json_report(report)
        parsed = json.loads(json_str)
        assert "report_id" in parsed

    def test_json_report_contains_controls(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        json_str = generate_json_report(report)
        parsed = json.loads(json_str)
        assert "controls" in parsed
        assert len(parsed["controls"]) > 0

    def test_json_report_overall_score_serialized(self):
        report = assess_controls(NIST_CONTROL_CATALOG, CIS_BENCHMARK_RESULTS)
        json_str = generate_json_report(report)
        parsed = json.loads(json_str)
        assert "overall_score" in parsed


# ---------------------------------------------------------------------------
# Control Filtering Tests
# ---------------------------------------------------------------------------

class TestControlFiltering:
    def test_get_controls_by_family_ac(self):
        ac_controls = get_controls_by_family(NIST_CONTROL_CATALOG, ControlFamily.AC)
        assert all(c.family == ControlFamily.AC for c in ac_controls)
        assert len(ac_controls) > 0

    def test_get_controls_by_family_returns_empty_for_unknown(self):
        controls = get_controls_by_family(NIST_CONTROL_CATALOG, ControlFamily.IR)
        assert isinstance(controls, list)

    def test_get_failed_controls_returns_only_failures(self):
        mixed = {
            "AC-1": NISTControl("AC-1", ControlFamily.AC, "T", "D", "I", status=ControlStatus.FAIL, automated=False),
            "AC-2": NISTControl("AC-2", ControlFamily.AC, "T", "D", "I", status=ControlStatus.PASS, automated=True),
        }
        failed = get_failed_controls(mixed)
        assert all(c.status == ControlStatus.FAIL for c in failed)
        assert len(failed) == 1

    def test_get_automated_controls_returns_only_automated(self):
        automated = get_automated_controls(NIST_CONTROL_CATALOG)
        assert all(c.automated for c in automated)
        assert len(automated) > 0

    def test_calculate_family_scores_returns_dict(self):
        scores = calculate_family_scores(NIST_CONTROL_CATALOG)
        assert isinstance(scores, dict)
        assert len(scores) > 0

    def test_family_scores_are_percentages(self):
        scores = calculate_family_scores(NIST_CONTROL_CATALOG)
        for score in scores.values():
            assert 0.0 <= score <= 100.0

    def test_cis_level1_pass_rate_returns_percentage(self):
        rate = check_cis_level1_pass_rate(CIS_BENCHMARK_RESULTS)
        assert 0.0 <= rate <= 100.0

    def test_cis_level1_pass_rate_empty_list(self):
        rate = check_cis_level1_pass_rate([])
        assert rate == 0.0

    def test_generate_report_id_is_unique(self):
        id1 = generate_report_id("cluster-a")
        id2 = generate_report_id("cluster-b")
        assert id1 != id2

    def test_generate_report_id_length(self):
        report_id = generate_report_id("test-cluster")
        assert len(report_id) == 16
