import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("regression", Path(__file__).resolve().parents[2] / "scripts/check-regression-results.py")
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class BaselineEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({"required_failure_markers": ["AUDIT_A04_TEST"]}))
        self.before = self.root / "before.xml"
        self.before.write_text('<testsuite><testcase classname="Suite" name="testOne"><failure message="XCTAssert: AUDIT_A04_TEST" /></testcase></testsuite>')
        self.after = self.root / "after.xml"
        self.after.write_text('<testsuite><testcase classname="Suite" name="testOne" /></testsuite>')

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


if __name__ == "__main__":
    unittest.main()
