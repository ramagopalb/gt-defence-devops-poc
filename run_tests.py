"""
Run tests directly without pytest to avoid pytest-asyncio conflict.
"""
import sys
import os
import traceback

sys.path.insert(0, os.path.dirname(__file__))

# Import test modules
from tests.test_compliance_engine import *
from tests.test_supply_chain import *
from tests.test_airgap_gitops import *
from tests.test_hardened_k8s import *

import inspect

def run_all_tests():
    passed = 0
    failed = 0
    errors = []

    # Collect all test classes
    test_classes = [
        # compliance
        TestNISTControlCatalog,
        TestCISBenchmarkResults,
        TestAssessControls,
        TestGenerateJSONReport,
        TestControlFiltering,
        # supply chain
        TestSBOMGeneration,
        TestSampleComponents,
        TestImageSigning,
        TestVulnerabilityScanning,
        TestDeploymentGates,
        # airgap
        TestArgoCDApplicationManifest,
        TestImageMirroring,
        TestMirrorPipeline,
        TestDriftDetection,
        TestSyncWaveAndRegistry,
        # hardened k8s
        TestOPAConstraintTemplates,
        TestFalcoRules,
        TestPodSecurityAdmission,
        TestRBACGeneration,
        TestCISBenchmarks,
        TestNetworkPolicies,
    ]

    for cls in test_classes:
        instance = cls()
        methods = [m for m in dir(cls) if m.startswith("test_")]
        for method_name in methods:
            method = getattr(instance, method_name)
            try:
                method()
                passed += 1
                print(f"  PASS  {cls.__name__}::{method_name}")
            except Exception as e:
                failed += 1
                errors.append(f"{cls.__name__}::{method_name}: {e}")
                print(f"  FAIL  {cls.__name__}::{method_name}: {e}")

    print("\n" + "=" * 60)
    print(f"RESULTS: {passed} passed, {failed} failed out of {passed + failed} tests")
    if errors:
        print("\nFailed tests:")
        for err in errors:
            print(f"  - {err}")
    print("=" * 60)
    return failed == 0

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
