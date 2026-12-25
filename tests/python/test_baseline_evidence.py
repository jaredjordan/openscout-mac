import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
import shutil

SPEC = importlib.util.spec_from_file_location("regression", Path(__file__).resolve().parents[2] / "scripts/check-regression-results.py")
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class BaselineEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({"required_failure_markers": ["AUDIT_A04_TEST"], "expected_cases": {"Suite.testOne": ["AUDIT_A04_TEST"]}}))
        self.before = self.root / "before.xml"
        self.before.write_text('<testsuite><testcase classname="Suite" name="testOne"><failure message="XCTAssert: AUDIT_A04_TEST" /></testcase></testsuite>')
        self.after = self.root / "after.xml"
        self.after.write_text('<testsuite><testcase classname="Suite" name="testOne" /></testsuite>')
        self.before_log = self.root / "before.log"
        self.before_log.write_text("/tests/Test.swift:9: error: Suite.testOne : XCTAssertFalse failed - AUDIT_A04_TEST\nTest Case 'Suite.testOne' failed (0.001 seconds)\n")
        self.after_log = self.root / "after.log"
        self.after_log.write_text("Test Case 'Suite.testOne' passed (0.001 seconds)\n")

    def tearDown(self):
        self.temp.cleanup()

    def test_accepts_actual_assertion_then_same_tests_pass(self):
        module.check("before", self.manifest, self.before, "1")
        module.check("after", self.manifest, self.after, "0")

    def test_rejects_missing_report_compile_failure(self):
        with self.assertRaises(OSError):
            module.check("before", self.manifest, self.root / "missing.xml", "1")

    def test_rejects_stale_report_after_setup_failure(self):
        os.utime(self.before, ns=(1, 1))
        with self.assertRaisesRegex(ValueError, "Stale report"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_zero_tests(self):
        self.before.write_text('<testsuite />')
        with self.assertRaises(ValueError):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_unrelated_failure(self):
        self.before.write_text('<testsuite><testcase name="testOne"><failure message="unexpected error" /></testcase></testsuite>')
        with self.assertRaises(ValueError):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_skipped_candidate(self):
        self.after.write_text('<testsuite><testcase classname="Suite" name="testOne"><skipped /></testcase></testsuite>')
        with self.assertRaises(ValueError):
            module.check("after", self.manifest, self.after, "0")

    def test_rejects_different_candidate_tests(self):
        self.after.write_text('<testsuite><testcase classname="Suite" name="different" /></testsuite>')
        with self.assertRaises(ValueError):
            module.check("after", self.manifest, self.after, "0")

    def test_accepts_captured_generic_swiftpm_xml_with_correlated_assertions(self):
        fixture = Path(__file__).parent / "fixtures/swiftpm-generic-failure"
        for name in ["manifest.json", "before.xml"]:
            shutil.copyfile(fixture / name, self.root / name)
        shutil.copyfile(fixture / "before-xctest.txt", self.before_log)
        module.check("before", self.manifest, self.before, "1")

    def test_rejects_generic_failure_without_per_case_assertion(self):
        self.before.write_text('<testsuite><testcase classname="Suite" name="testOne"><failure message="failure" /></testcase></testsuite>')
        self.before_log.write_text("Test Case 'Suite.testOne' failed (0.001 seconds)\nAUDIT_A04_TEST\n")
        with self.assertRaisesRegex(ValueError, "own assertion"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_marker_belonging_to_another_case(self):
        self.before_log.write_text("/tests/Test.swift:9: error: Suite.testOther : XCTAssertFalse failed - AUDIT_A04_TEST\nTest Case 'Suite.testOne' failed (0.001 seconds)\n")
        with self.assertRaisesRegex(ValueError, "own assertion"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_unmarked_additional_assertion_in_expected_case(self):
        with self.before_log.open("a") as log:
            log.write('/tests/Test.swift:10: error: Suite.testOne : XCTAssertTrue failed - unrelated\n')
        with self.assertRaisesRegex(ValueError, "Unrelated baseline assertion"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_compile_error_even_with_marked_assertions(self):
        with self.before_log.open("a") as log:
            log.write('error: fatalError\n')
        with self.assertRaisesRegex(ValueError, "Compiler/setup/runtime"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_terminal_skip_hidden_by_swiftpm_xml(self):
        self.after_log.write_text("Test Case 'Suite.testOne' skipped (0.001 seconds)\n")
        with self.assertRaisesRegex(ValueError, "outcomes disagree"):
            module.check("after", self.manifest, self.after, "0")

    def test_rejects_stale_log(self):
        os.utime(self.before_log, ns=(1, 1))
        with self.assertRaisesRegex(ValueError, "Stale report/log"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_duplicate_xml_and_terminal_cases(self):
        with self.before_log.open("a") as log:
            log.write("Test Case 'Suite.testOne' failed (0.001 seconds)\n")
        with self.assertRaisesRegex(ValueError, "Duplicate terminal"):
            module.check("before", self.manifest, self.before, "1")
        self.after.write_text('<testsuite><testcase classname="Suite" name="testOne"/><testcase classname="Suite" name="testOne"/></testsuite>')
        with self.assertRaisesRegex(ValueError, "Duplicate or incomplete"):
            module.check("after", self.manifest, self.after, "0")

    def test_rejects_crash_exit_with_valid_assertions(self):
        with self.assertRaises(ValueError):
            module.check("before", self.manifest, self.before, "139")

    def test_macos_terminal_identity_is_normalized(self):
        self.before_log.write_text('/tests/Test.swift:9: error: -[Module.Suite testOne] : XCTAssertFalse failed - AUDIT_A04_TEST\nTest Case \'-[Module.Suite testOne]\' failed (0.001 seconds)\n')
        module.check("before", self.manifest, self.before, "1")

    def test_rejects_missing_positive_control_even_when_markers_all_fail(self):
        manifest = json.loads(self.manifest.read_text())
        manifest["expected_cases"]["Suite.testPositiveControl"] = []
        self.manifest.write_text(json.dumps(manifest))
        # Refresh evidence timestamps after altering this invocation's contract.
        for path in [self.before, self.before_log]:
            os.utime(path, None)
        with self.assertRaisesRegex(ValueError, "source-derived expected cases"):
            module.check("before", self.manifest, self.before, "1")

    def test_rejects_marker_assigned_to_wrong_case(self):
        manifest = {"required_failure_markers": ["AUDIT_A04_TEST"], "expected_cases": {"Suite.testOne": [], "Suite.testOther": ["AUDIT_A04_TEST"]}}
        self.manifest.write_text(json.dumps(manifest))
        self.before.write_text('<testsuite><testcase classname="Suite" name="testOne"><failure message="failure"/></testcase><testcase classname="Suite" name="testOther"/></testsuite>')
        self.before_log.write_text("/tests/Test.swift:9: error: Suite.testOne : XCTAssertFalse failed - AUDIT_A04_TEST\nTest Case 'Suite.testOne' failed (0.001 seconds)\nTest Case 'Suite.testOther' passed (0.001 seconds)\n")
        with self.assertRaisesRegex(ValueError, "Unrelated baseline assertion"):
            module.check("before", self.manifest, self.before, "1")

    def test_contract_includes_unmarked_positive_control(self):
        source = 'final class Example: XCTestCase { func testFailure() { XCTAssertTrue(false, "AUDIT_A04_TEST") } func testControl() { XCTAssertTrue(true) } }'
        self.assertEqual(module.test_contract(source, "Example"), {"Example.testFailure": ["AUDIT_A04_TEST"], "Example.testControl": []})

    def test_rejects_rich_xml_marker_from_other_case(self):
        self.manifest.write_text(json.dumps({"required_failure_markers": ["AUDIT_A04_TEST", "AUDIT_A08_TEST"], "expected_cases": {"Suite.testOne": ["AUDIT_A04_TEST"], "Suite.testTwo": ["AUDIT_A08_TEST"]}}))
        self.before.write_text('<testsuite><testcase classname="Suite" name="testOne"><failure message="AUDIT_A08_TEST"/></testcase><testcase classname="Suite" name="testTwo"><failure message="AUDIT_A04_TEST"/></testcase></testsuite>')
        self.before_log.write_text("/tests/Test.swift:9: error: Suite.testOne : XCTAssertFalse failed - AUDIT_A04_TEST\nTest Case 'Suite.testOne' failed (0.001 seconds)\n/tests/Test.swift:10: error: Suite.testTwo : XCTAssertFalse failed - AUDIT_A08_TEST\nTest Case 'Suite.testTwo' failed (0.001 seconds)\n")
        with self.assertRaisesRegex(ValueError, "Unrelated XML failure"):
            module.check("before", self.manifest, self.before, "1")


if __name__ == "__main__":
    unittest.main()
