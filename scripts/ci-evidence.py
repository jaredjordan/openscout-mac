#!/usr/bin/env python3
"""Fail-closed CI evidence helpers. Standard library only; never changes GitHub state."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

REQUIRED_JOBS = {"core-macos", "core-linux", "app", "real-tools", "scripts", "changelog"}
REAL_TESTS = {
    "testRealClamAVFindsTheTestFileAndNamesItsRule",
    "testRealClamAVLimitAlertsAreSkippedNeverCleanOrFailed",
    "testRealClamAVReadsALongBatchFromAList",
    "testRealClamAVBrokenDefinitionsAlwaysFailTheirTest",
    "testRealClamAVTimeoutInstallsNothing",
    "testRealClamAVHeldFirstInstallReleasesAndFlagsTheApp",
    "testValidlySignedThirdPartyAppsStillReadAsSigned",
    "testAdHocAndTamperedProgramsAreNotTreatedAsSigned",
}


def validate_tests(path, mode, log_path):
    root = ET.parse(path).getroot()
    cases = list(root.iter("testcase"))
    if not cases:
        raise ValueError("No XCTest cases were recorded")
    # SwiftPM's parallel xUnit writer omits XCTSkip. Use verbose XCTest terminal
    # lines as the independent execution/skip oracle, and require both sources.
    log = Path(log_path).read_text(errors="replace")
    outcomes = {}
    for raw, status in re.findall(r"Test Case '([^']+)' (passed|failed|skipped)", log):
        if raw.startswith("-[") and raw.endswith("]"):
            cls, name = raw[2:-1].rsplit(" ", 1)
        else:
            cls, name = raw.rsplit(".", 1)
        key = (cls.rsplit(".", 1)[-1], name.removesuffix("()"))
        if key in outcomes:
            raise ValueError(f"Duplicate terminal test result: {key}")
        outcomes[key] = status
    seen = set()
    skipped = []
    failed = []
    for case in cases:
        key = (case.get("classname", "").rsplit(".", 1)[-1], case.get("name", "").removesuffix("()"))
        if key in seen:
            raise ValueError(f"Duplicate XML test case: {key}")
        seen.add(key)
        if key not in outcomes:
            raise ValueError(f"No terminal XCTest evidence for {key}")
        if case.find("failure") is not None or case.find("error") is not None or outcomes[key] == "failed":
            failed.append(key)
        if case.find("skipped") is not None or case.get("status") == "skipped" or outcomes[key] == "skipped":
            skipped.append(key)
    if failed:
        raise ValueError(f"{len(failed)} XCTest cases failed")
    if mode == "core":
        if len(cases) - len(skipped) < 100:
            raise ValueError(f"Expected at least 100 executed core cases, recorded {len(cases) - len(skipped)}")
        if any(cls != "RealToolTests" for cls, _ in skipped):
            raise ValueError("A core test outside the explicitly optional RealToolTests suite was skipped")
    else:
        if skipped:
            raise ValueError(f"Required {mode} tests were skipped")
        suite = "RealToolTests" if mode == "real" else "ConcurrencyTests"
        names = {name for cls, name in seen if cls == suite}
        expected = REAL_TESTS if mode == "real" else {"testSharedValueCanBeWrittenAndReadFromManyThreads"}
        missing = expected - names
        if missing:
            raise ValueError(f"Missing required {mode} tests: {sorted(missing)}")
    return {"cases": len(cases), "executed": len(cases) - len(skipped), "failures": len(failed),
            "skipped": len(skipped), "skipped_cases": [f"{cls}.{name}" for cls, name in skipped],
            "skip_reason_evidence": str(log_path)}


def validate_gate(needs):
    if set(needs) != REQUIRED_JOBS:
        raise ValueError(f"Required job set differs: expected {sorted(REQUIRED_JOBS)}, got {sorted(needs)}")
    incomplete = {name: job.get("result", "missing") if isinstance(job, dict) else "malformed" for name, job in needs.items()
                  if not isinstance(job, dict) or job.get("result") != "success"}
    if incomplete:
        raise ValueError(f"Required jobs did not all succeed: {incomplete}")
    return {"result": "PASS", "required_jobs": sorted(needs)}


def provenance(directory):
    directory.mkdir(parents=True, exist_ok=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    keys = ["GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB",
            "GITHUB_EVENT_NAME", "GITHUB_REF", "GITHUB_SHA", "PR_HEAD_SHA", "BASE_SHA",
            "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion"]
    data = {key.lower(): os.environ.get(key) for key in keys}
    data.update(checkout_sha=sha, recorded_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                architecture=platform.machine(), platform=platform.platform())
    (directory / "provenance.json").write_text(json.dumps(data, indent=2) + "\n")


def capture(directory, name, command):
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", name) or not command:
        raise ValueError("A safe log name and command are required")
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / f"{name}.log").open("wb") as log:
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            # read() can wait for a full buffer or EOF, losing short progress logs
            # when CI interrupts a long command. Retain each available chunk.
            for chunk in iter(lambda: process.stdout.read1(65536), b""):
                log.write(chunk)
                log.flush()
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
            code = process.wait()
        except OSError as error:
            log.write(str(error).encode())
            code = 127
    (directory / f"{name}.status.json").write_text(json.dumps({"command": command, "exit_code": code}) + "\n")
    return code if code >= 0 else 1


def manifest(directory, required):
    for name in ["provenance.json"] + required:
        path = directory / name
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Required evidence missing or empty: {name}")
    resolution = Path("Package.resolved")
    if resolution.is_file():
        (directory / "Package.resolved").write_bytes(resolution.read_bytes())
    records = [{"path": str(p.relative_to(directory)), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                "bytes": p.stat().st_size} for p in sorted(directory.rglob("*"))
               if p.is_file() and p != directory / "manifest.json"]
    (directory / "manifest.json").write_text(json.dumps(records, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("provenance"); p.add_argument("directory", type=Path)
    p = sub.add_parser("run"); p.add_argument("directory", type=Path); p.add_argument("name"); p.add_argument("command", nargs=argparse.REMAINDER)
    p = sub.add_parser("tests"); p.add_argument("path", type=Path); p.add_argument("mode", choices=["core", "real", "concurrency"]); p.add_argument("log", type=Path)
    p = sub.add_parser("manifest"); p.add_argument("directory", type=Path); p.add_argument("required", nargs="*")
    sub.add_parser("gate")
    args = parser.parse_args()
    try:
        if args.action == "provenance": provenance(args.directory)
        elif args.action == "run": return capture(args.directory, args.name, args.command)
        elif args.action == "tests": print(json.dumps(validate_tests(args.path, args.mode, args.log), indent=2))
        elif args.action == "manifest": manifest(args.directory, args.required)
        elif args.action == "gate": print(json.dumps(validate_gate(json.loads(os.environ["NEEDS_JSON"])), indent=2))
    except (ValueError, OSError, ET.ParseError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Evidence validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
