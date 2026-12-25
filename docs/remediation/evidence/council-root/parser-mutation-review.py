"""Independent parser mutations of captured CI evidence; not Swift execution."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import xml.etree.ElementTree as ET

REPO = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location("review_checker", REPO / "scripts/check-regression-results.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
fixture = REPO / "tests/python/fixtures/swiftpm-generic-failure"
manifest = json.loads((fixture / "manifest.json").read_text())
xml = (fixture / "before.xml").read_text()
log = (fixture / "before-xctest.txt").read_text()
results = []
for entry in manifest["tests"]:
    assert hashlib.sha256((REPO / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]


def run(name, change, should_accept=False, stale=None):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        changed_xml, changed_log = change(xml, log)
        (root / "manifest.json").write_text(json.dumps(manifest))
        (root / "before.xml").write_text(changed_xml)
        (root / "before.log").write_text(changed_log)
        if stale:
            os.utime(root / stale, ns=(1, 1))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                checker.check("before", root / "manifest.json", root / "before.xml", "1")
        except (ValueError, OSError) as error:
            assert not should_accept, str(error)
            results.append({"case": name, "outcome": "rejected", "reason": str(error)})
        else:
            assert should_accept, f"Unexpected acceptance: {name}"
            results.append({"case": name, "outcome": "accepted"})


def remove_control(x, text):
    root = ET.fromstring(x)
    name = "testOrdinarySmallArchiveRemainsChecked"
    for suite in root.iter("testsuite"):
        for case in list(suite):
            if case.get("name") == name:
                suite.remove(case)
    return ET.tostring(root, encoding="unicode"), "\n".join(line for line in text.splitlines() if name not in line)


def swap_markers(x, text):
    return x, text.replace("AUDIT_A03_STALE", "PLACEHOLDER").replace("AUDIT_A03_RECORD_ID", "AUDIT_A03_STALE").replace("PLACEHOLDER", "AUDIT_A03_RECORD_ID")


def rich_xml_mismatch(x, text):
    root = ET.fromstring(x)
    for case in root.iter("testcase"):
        if case.get("name") == "testStaleFindingCannotMoveChangedBytes":
            case.find("failure").set("message", "XCTAssert failed - AUDIT_A03_RECORD_ID")
    return ET.tostring(root, encoding="unicode"), text


unchanged = lambda x, text: (x, text)
run("captured-12-case-baseline", unchanged, should_accept=True)
run("omitted-positive-control-in-xml-and-log", remove_control)
run("swapped-terminal-markers", swap_markers)
run("compiler-error-with-valid-xml", lambda x, text: (x, text + "\nerror: compiler failure\n"))
run("terminal-skip-hidden-in-xml", lambda x, text: (x, text.replace("testOrdinarySmallArchiveRemainsChecked' passed", "testOrdinarySmallArchiveRemainsChecked' skipped")))
run("mismatched-rich-xml-marker", rich_xml_mismatch)
run("stale-xml", unchanged, stale="before.xml")
run("stale-log", unchanged, stale="before.log")
print(json.dumps({"kind": "parser-fixture-review-not-swift-execution", "test_source_hashes_match": True, "checks": results}, indent=2))
