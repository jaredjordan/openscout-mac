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


def prepare(repo, baseline, destination):
    repo, baseline = Path(repo), Path(baseline)
    entries = []
    markers = []
    for name in FILES:
        rel = Path("tests/OpenScoutCoreTests") / name
        src = repo / rel
        data = src.read_bytes()
        found = re.findall(r'"(AUDIT_[A-Z0-9_]+)(?=[:"])', data.decode())
        if not found:
            raise ValueError(f"No expected assertion markers in {name}")
        markers.extend(found)
        shutil.copyfile(src, baseline / rel)
        entries.append({"path": str(rel), "sha256": hashlib.sha256(data).hexdigest()})
    markers = sorted(set(markers))
    manifest = {"baseline_sha": "8f4bd00a9b476e432235f266b81bd1f9c459f6c2",
                "candidate_sha": subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip(),
                "tests": entries, "required_failure_markers": markers}
    Path(destination).write_text(json.dumps(manifest, indent=2) + "\n")


def check(phase, manifest_path, xml_path, status):
    manifest = json.loads(Path(manifest_path).read_text())
    if Path(xml_path).stat().st_mtime_ns < Path(manifest_path).stat().st_mtime_ns:
        raise ValueError("Stale report predates this replay invocation")
    root = ET.parse(xml_path).getroot()
    cases = list(root.iter("testcase"))
    if not cases:
        raise ValueError("No test cases executed")
    if any(list(c.iter("error")) or list(c.iter("skipped")) for c in cases):
        raise ValueError("Setup/runtime errors and skipped tests are not regression evidence")
    failures = [f for c in cases for f in c.iter("failure")]
    if phase == "before":
        if int(status) == 0 or not failures:
            raise ValueError("Baseline unexpectedly passed or has no assertion failures")
        remaining = set(manifest["required_failure_markers"])
        for failure in failures:
            detail = ET.tostring(failure, encoding="unicode")
            matched = {m for m in manifest["required_failure_markers"] if m in detail}
            if not matched:
                raise ValueError("Unrelated baseline failure: " + detail[:200])
            remaining -= matched
        if remaining:
            raise ValueError("Expected baseline failures not demonstrated: " + ", ".join(sorted(remaining)))
    elif phase == "after":
        if int(status) != 0 or failures:
            raise ValueError("Candidate regression tests failed")
        # Ensure the same suite was actually selected, including positive controls.
        before = list(ET.parse(Path(xml_path).with_name("before.xml")).getroot().iter("testcase"))
        identities = lambda items: sorted((c.get("classname"), c.get("name")) for c in items)
        if identities(cases) != identities(before):
            raise ValueError("Candidate did not execute exactly the baseline test cases")
    else:
        raise ValueError("Unknown phase")
    print(json.dumps({"phase": phase, "verified": True, "test_cases": len(cases),
                      "assertion_failures": len(failures), "process_exit": int(status),
                      "report_sha256": hashlib.sha256(Path(xml_path).read_bytes()).hexdigest()}, indent=2))


if __name__ == "__main__":
    try:
        if sys.argv[1] == "prepare": prepare(*sys.argv[2:])
        elif sys.argv[1] == "check": check(*sys.argv[2:])
        else: raise ValueError("Expected prepare or check")
    except (ValueError, OSError, ET.ParseError, KeyError, IndexError) as exc:
        print(f"EVIDENCE FAILURE: {exc}", file=sys.stderr)
        sys.exit(1)
