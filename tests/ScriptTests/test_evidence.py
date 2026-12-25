import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ci = load("ci-evidence")
smoke = load("smoke-check")


class EvidenceTests(unittest.TestCase):
    def test_required_gate_accepts_only_every_success(self):
        needs = {key: {"result": "success"} for key in ci.REQUIRED_JOBS}
        self.assertEqual(ci.validate_gate(needs)["result"], "PASS")
        for state in ["cancelled", "failure", "skipped", "", None]:
            with self.subTest(state=state), self.assertRaises(ValueError):
                ci.validate_gate({**needs, "core-macos": {"result": state}})

    def test_required_gate_rejects_missing_or_extra_or_malformed_jobs(self):
        needs = {key: {"result": "success"} for key in ci.REQUIRED_JOBS}
        for bad in [{}, {**needs, "unexpected": {"result": "success"}}, {**needs, "app": None}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ci.validate_gate(bad)

    def result(self, mode="real", names=None, status="passed", mac=False, xml_skip=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        xml, log = Path(directory.name) / "tests.xml", Path(directory.name) / "tests.log"
        root = ET.Element("testsuites")
        suite = ET.SubElement(root, "testsuite")
        cls = "RealToolTests" if mode == "real" else "ConcurrencyTests"
        names = sorted(ci.REAL_TESTS) if names is None else names
        lines = []
        for name in names:
            item = ET.SubElement(suite, "testcase", classname=f"OpenScoutCoreTests.{cls}", name=name)
            if xml_skip: ET.SubElement(item, "skipped")
            identifier = f"-[OpenScoutCoreTests.{cls} {name}]" if mac else f"{cls}.{name}"
            lines.append(f"Test Case '{identifier}' {status} (0.001 seconds).")
        ET.ElementTree(root).write(xml)
        log.write_text("\n".join(lines))
        return xml, log

    def test_real_tests_require_exact_named_cases(self):
        for mac in [False, True]:
            xml, log = self.result(mac=mac)
            self.assertEqual(ci.validate_tests(xml, "real", log)["executed"], 8)
        xml, log = self.result(names=list(ci.REAL_TESTS)[:-1])
        with self.assertRaises(ValueError): ci.validate_tests(xml, "real", log)

    def test_swiftpm_skip_cannot_pass_as_xml_success(self):
        xml, log = self.result(status="skipped")
        with self.assertRaisesRegex(ValueError, "skipped"):
            ci.validate_tests(xml, "real", log)

    def test_xml_skip_cannot_pass_as_log_success(self):
        xml, log = self.result(xml_skip=True)
        with self.assertRaisesRegex(ValueError, "skipped"):
            ci.validate_tests(xml, "real", log)

    def test_failed_zero_and_absent_terminal_evidence_are_rejected(self):
        xml, log = self.result(status="failed")
        with self.assertRaises(ValueError): ci.validate_tests(xml, "real", log)
        xml, log = self.result(names=[])
        with self.assertRaises(ValueError): ci.validate_tests(xml, "real", log)
        xml, log = self.result()
        log.write_text("Build succeeded; 0 Swift Testing tests passed")
        with self.assertRaisesRegex(ValueError, "No terminal"):
            ci.validate_tests(xml, "real", log)

    def test_duplicate_test_evidence_is_rejected(self):
        xml, log = self.result()
        log.write_text(log.read_text() + "\n" + log.read_text().splitlines()[0])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            ci.validate_tests(xml, "real", log)

    def test_missing_required_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            (path / "provenance.json").write_text("{}")
            with self.assertRaises(ValueError): ci.manifest(path, ["tests.xml"])
            (path / "tests.xml").write_text("result")
            ci.manifest(path, ["tests.xml"])
            manifest = json.loads((path / "manifest.json").read_text())
            self.assertEqual(next(x["sha256"] for x in manifest if x["path"] == "tests.xml"),
                             hashlib.sha256(b"result").hexdigest())

    def test_capture_preserves_process_failure(self):
        with tempfile.TemporaryDirectory() as d:
            result = subprocess.run(["python3", str(ROOT / "scripts/ci-evidence.py"), "run", d,
                                     "failure", "python3", "-c", "print('fixture failure'); raise SystemExit(7)"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 7)
            self.assertIn("fixture failure", (Path(d) / "failure.log").read_text())
            self.assertEqual(json.loads((Path(d) / "failure.status.json").read_text())["exit_code"], 7)


class SmokeTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.since = (self.now - dt.timedelta(seconds=2)).isoformat()
        self.path = "/synthetic/openscout-smokeTEST.plist"
        self.sha = "a" * 64
        self.item = {"id": "synthetic", "foundAt": self.now.isoformat(), "evidence": {
            "path": self.path, "sha256": self.sha, "engine": "Startup watcher", "ruleID": "OS-STARTUP-0004"}}

    def check(self, state):
        return smoke.finding(state, self.path, self.sha, self.since, "Startup watcher", "OS-STARTUP-000[124]")

    def test_current_finding_positive_control(self):
        self.assertEqual(self.check({"findings": [self.item]})["finding_id"], "synthetic")

    def test_baseline_only_is_not_a_finding(self):
        with self.assertRaises(ValueError):
            self.check({"findings": [], "startupBaseline": [{"label": "com.openscout.smokeTEST"}]})

    def test_activity_only_is_not_a_finding(self):
        with self.assertRaises(ValueError):
            self.check({"findings": [], "activity": [{"text": self.path + ", clean"}]})

    def test_stale_wrong_bytes_wrong_engine_wrong_rule_wrong_path_rejected(self):
        for key, value in [("sha256", "b" * 64), ("engine", "ClamAV"), ("ruleID", "OS-STARTUP-0006"),
                           ("path", "/another/file")]:
            item = {**self.item, "evidence": {**self.item["evidence"], key: value}}
            with self.subTest(field=key), self.assertRaises(ValueError): self.check({"findings": [item]})
        for date in [self.now - dt.timedelta(days=1), self.now + dt.timedelta(days=1)]:
            with self.assertRaises(ValueError):
                self.check({"findings": [{**self.item, "foundAt": date.isoformat()}]})

    def test_eicar_requires_detection_and_exact_definitions_version(self):
        item = {**self.item, "evidence": {**self.item["evidence"], "engine": "ClamAV",
                "ruleID": "Win.Test.EICAR_HDB-1", "definitionsVersion": "v1"}}
        state = {"findings": [item]}
        self.assertEqual(smoke.finding(state, self.path, self.sha, self.since, "ClamAV", "(?i).*eicar.*", "v1")["rule_id"],
                         "Win.Test.EICAR_HDB-1")
        for version in ["v2", ""]:
            with self.assertRaises(ValueError):
                smoke.finding(state, self.path, self.sha, self.since, "ClamAV", "(?i).*eicar.*", version)

    def test_definitions_timestamp_alone_is_insufficient(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(OSError):
                smoke.definitions({"lastDefinitionsUpdate": self.now.isoformat()}, Path(d))

    def test_definitions_require_matching_bytes_and_engine_health(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            (path / "tiny.cvd").write_bytes(b"harmless synthetic definitions")
            data = {"source": "clamav", "version": "v1", "files": {
                "tiny.cvd": hashlib.sha256((path / "tiny.cvd").read_bytes()).hexdigest()}}
            (path / "manifest.json").write_text(json.dumps(data))
            state = {"lastDefinitionsUpdate": self.now.isoformat(), "engineSelfTestPassed": True}
            self.assertEqual(smoke.definitions(state, path)["version"], "v1")
            with self.assertRaises(ValueError):
                smoke.definitions({**state, "engineSelfTestPassed": False}, path)
            (path / "tiny.cvd").write_bytes(b"changed")
            with self.assertRaises(ValueError): smoke.definitions(state, path)

    def test_shell_failure_still_exits_nonzero_after_successful_echo(self):
        source = (ROOT / "scripts/smoke-test.sh").read_text()
        # Execute exactly the production reporting functions and EXIT trap, not macOS operations.
        functions = source[source.index("failures=0"):source.index("wait_for()")]
        with tempfile.TemporaryDirectory() as d:
            results = Path(d) / "results.txt"
            prefix = 'RESULTS="$1"\nRUN=synthetic\n: > "$RESULTS"\n'
            result = subprocess.run(["bash", "-c", prefix + functions + '\nfail "synthetic failure"\necho "Next: manual checks"',
                                     "test", str(results)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(results.with_suffix(".json").read_text())
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["checks"][0]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
