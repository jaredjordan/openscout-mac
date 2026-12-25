#!/usr/bin/env python3
"""Require actual XCTest assertion evidence; never accept a missing or zero-test report."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

FILES = ["CoverageRegressionTests.swift", "AuditQuarantineBaselineTests.swift",
         "ArchiveCoverageRegressionTests.swift"]


def test_contract(source, class_name):
    """Extract the deliberately simple baseline XCTest methods, including controls."""
    classes = re.findall(r"\bclass\s+(\w+)\s*:\s*XCTestCase\b", source)
    if classes != [class_name]:
        raise ValueError("Expected one filename-matching XCTestCase class")
    methods = list(re.finditer(r"\bfunc\s+(\w+)\s*\(", source))
    result = {}
    for index, method in enumerate(methods):
        name = method[1]
        if not name.startswith("test"):
            continue
        body = source[method.end():methods[index + 1].start() if index + 1 < len(methods) else len(source)]
        key = f"{class_name}.{name}"
        if key in result:
            raise ValueError("Duplicate baseline testcase")
        result[key] = sorted(set(re.findall(r'"(AUDIT_[A-Z0-9_]+)(?=[:"])', body)))
    if not result:
        raise ValueError("No baseline test methods")
    return result


def prepare(repo, baseline, destination):
    repo, baseline = Path(repo), Path(baseline)
    entries = []
    markers = []
    expected_cases = {}
    for name in FILES:
        rel = Path("tests/OpenScoutCoreTests") / name
        src = repo / rel
        data = src.read_bytes()
        found = re.findall(r'"(AUDIT_[A-Z0-9_]+)(?=[:"])', data.decode())
        if not found:
            raise ValueError(f"No expected assertion markers in {name}")
        markers.extend(found)
        expected_cases.update(test_contract(data.decode(), Path(name).stem))
        shutil.copyfile(src, baseline / rel)
        entries.append({"path": str(rel), "sha256": hashlib.sha256(data).hexdigest()})
    markers = sorted(set(markers))
    manifest = {"baseline_sha": "8f4bd00a9b476e432235f266b81bd1f9c459f6c2",
                "candidate_sha": subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip(),
                "tests": entries, "required_failure_markers": markers, "expected_cases": expected_cases}
    Path(destination).write_text(json.dumps(manifest, indent=2) + "\n")


def identity(raw):
    if raw.startswith("-[") and raw.endswith("]"):
        cls, name = raw[2:-1].rsplit(" ", 1)
    else:
        cls, name = raw.rsplit(".", 1)
    return cls.rsplit(".", 1)[-1], name.removesuffix("()")


def log_evidence(path):
    outcomes, assertions = {}, {}
    for line in Path(path).read_text(errors="replace").splitlines():
        terminal = re.search(r"Test Case '([^']+)' (passed|failed|skipped)(?: |$)", line)
        if terminal:
            key = identity(terminal[1])
            if key in outcomes:
                raise ValueError(f"Duplicate terminal testcase: {key}")
            outcomes[key] = terminal[2]
        assertion = re.search(r": error: (.+?) : (.+)$", line)
        if assertion:
            key, detail = identity(assertion[1]), assertion[2]
            if not re.match(r"(?:XCTAssert\w*|XCTFail) failed(?:[: -]|$)", detail):
                raise ValueError("Setup/runtime error is not assertion evidence: " + line[:200])
            assertions.setdefault(key, []).append(detail)
        elif re.search(r"(?:^|\s)error:", line):
            raise ValueError("Compiler/setup/runtime error in test log: " + line[:200])
    return outcomes, assertions


def case_id(case):
    return case.get("classname", "").rsplit(".", 1)[-1], case.get("name", "").removesuffix("()")


def check(phase, manifest_path, xml_path, status):
    manifest = json.loads(Path(manifest_path).read_text())
    contract = {identity(key): set(markers) for key, markers in manifest["expected_cases"].items()}
    if not contract or set().union(*contract.values()) != set(manifest["required_failure_markers"]):
        raise ValueError("Invalid source-derived test/marker contract")
    log_path = Path(xml_path).with_suffix(".log")
    for path in [Path(xml_path), log_path]:
        if path.stat().st_mtime_ns < Path(manifest_path).stat().st_mtime_ns:
            raise ValueError("Stale report/log predates this replay invocation")
    root = ET.parse(xml_path).getroot()
    cases = list(root.iter("testcase"))
    if not cases:
        raise ValueError("No test cases executed")
    if any(list(c.iter("error")) or list(c.iter("skipped")) or c.get("status") == "skipped" for c in cases):
        raise ValueError("Setup/runtime errors and skipped tests are not regression evidence")
    keys = [case_id(c) for c in cases]
    if len(set(keys)) != len(keys) or any(not all(key) for key in keys):
        raise ValueError("Duplicate or incomplete XML testcase identity")
    if set(keys) != set(contract):
        raise ValueError("Executed cases differ from source-derived expected cases (including controls)")
    outcomes, assertions = log_evidence(log_path)
    if set(keys) != set(outcomes):
        raise ValueError("XML and terminal testcase identities differ")
    for case in cases:
        expected = "failed" if list(case.iter("failure")) else "passed"
        if outcomes[case_id(case)] != expected:
            raise ValueError("XML and terminal outcomes disagree (including skipped tests)")
    failed_keys = {case_id(c) for c in cases if list(c.iter("failure"))}
    if set(assertions) != failed_keys:
        raise ValueError("Every failed testcase must have its own assertion evidence")
    failures = [f for c in cases for f in c.iter("failure")]
    if phase == "before":
        if int(status) != 1 or not failures:
            raise ValueError("Baseline unexpectedly passed or has no assertion failures")
        remaining = set(manifest["required_failure_markers"])
        for key, details in assertions.items():
            for detail in details:
                matched = set(re.findall(r"\bAUDIT_[A-Z0-9_]+\b", detail))
                if not matched or not matched <= contract[key]:
                    raise ValueError("Unrelated baseline assertion: " + detail[:200])
                remaining -= matched
        # SwiftPM emits generic XML failures; the verbose log supplies assertion
        # text, bound above to each XML case and its actual terminal outcome.
        for case in cases:
            key = case_id(case)
            logged_markers = set(re.findall(r"\bAUDIT_[A-Z0-9_]+\b", "\n".join(assertions.get(key, []))))
            for failure in case.iter("failure"):
                if failure.get("message") == "failure" and not (failure.text or "").strip():
                    continue
                detail = ET.tostring(failure, encoding="unicode")
                matched = set(re.findall(r"\bAUDIT_[A-Z0-9_]+\b", detail))
                if not matched or not matched <= contract[key] or not matched <= logged_markers:
                    raise ValueError("Unrelated XML failure: " + detail[:200])
        if remaining:
            raise ValueError("Expected baseline failures not demonstrated: " + ", ".join(sorted(remaining)))
    elif phase == "after":
        if int(status) != 0 or failures:
            raise ValueError("Candidate regression tests failed")
        # Ensure the same suite was actually selected, including positive controls.
        before = list(ET.parse(Path(xml_path).with_name("before.xml")).getroot().iter("testcase"))
        if sorted(case_id(c) for c in cases) != sorted(case_id(c) for c in before):
            raise ValueError("Candidate did not execute exactly the baseline test cases")
    else:
        raise ValueError("Unknown phase")
    print(json.dumps({"phase": phase, "verified": True, "test_cases": len(cases),
                      "assertion_failures": len(failures), "process_exit": int(status),
                      "assertion_lines": sum(map(len, assertions.values())),
                      "report_sha256": hashlib.sha256(Path(xml_path).read_bytes()).hexdigest(),
                      "log_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest()}, indent=2))


if __name__ == "__main__":
    try:
        if sys.argv[1] == "prepare": prepare(*sys.argv[2:])
        elif sys.argv[1] == "check": check(*sys.argv[2:])
        else: raise ValueError("Expected prepare or check")
    except (ValueError, OSError, ET.ParseError, KeyError, IndexError) as exc:
        print(f"EVIDENCE FAILURE: {exc}", file=sys.stderr)
        sys.exit(1)
