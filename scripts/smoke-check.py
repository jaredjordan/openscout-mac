#!/usr/bin/env python3
"""Check actual current-run findings and installed definitions, never free-text state matches."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import sys


def timestamp(value):
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp has no timezone")
    return parsed


def finding(state, path, sha, since, engine, rule_pattern, definitions_version=None):
    cutoff = timestamp(since)
    now = dt.datetime.now(dt.timezone.utc)
    for item in state.get("findings", []):
        if not isinstance(item, dict):
            continue
        evidence = item.get("evidence", {})
        if not isinstance(evidence, dict):
            continue
        try:
            found_at = timestamp(item["foundAt"])
        except (KeyError, TypeError, ValueError):
            continue
        if (evidence.get("path") == path and evidence.get("sha256") == sha
                and evidence.get("engine") == engine
                and re.fullmatch(rule_pattern, evidence.get("ruleID", ""))
                and cutoff <= found_at <= now
                and (definitions_version is None or evidence.get("definitionsVersion") == definitions_version)):
            return {"finding_id": item.get("id"), "path": path, "sha256": sha, "engine": engine,
                    "rule_id": evidence["ruleID"], "found_at": item["foundAt"],
                    "definitions_version": evidence.get("definitionsVersion")}
    raise ValueError("No current-run finding matched path, bytes, engine, rule and time")


def definitions(state, directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    if manifest.get("source") != "clamav" or not manifest.get("version") or not manifest.get("files"):
        raise ValueError("Missing installed ClamAV version or files")
    updated = timestamp(state["lastDefinitionsUpdate"])
    age = dt.datetime.now(dt.timezone.utc) - updated
    if age.total_seconds() < 0 or age.total_seconds() > 3 * 24 * 60 * 60:
        raise ValueError("Installed definitions freshness is invalid or stale")
    if state.get("engineSelfTestPassed") is not True:
        raise ValueError("The helper did not record a successful engine self-test")
    for name, expected in manifest["files"].items():
        if not isinstance(name, str) or Path(name).name != name or name.startswith(".") or "\\" in name:
            raise ValueError("Unsafe manifest name")
        if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
            raise ValueError("Invalid manifest digest")
        target = directory / name
        if target.is_symlink() or not target.is_file():
            raise ValueError("Missing or symbolic-link definition file")
        digest = hashlib.sha256()
        with target.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected.lower():
            raise ValueError("Installed definitions do not match their manifest")
    return {"version": manifest["version"], "files": len(manifest["files"]), "updated_at": state["lastDefinitionsUpdate"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("finding")
    p.add_argument("state", type=Path); p.add_argument("path"); p.add_argument("sha"); p.add_argument("since")
    p.add_argument("engine"); p.add_argument("rule_pattern"); p.add_argument("--definitions-version")
    p = sub.add_parser("definitions"); p.add_argument("state", type=Path); p.add_argument("directory", type=Path)
    p = sub.add_parser("sha256"); p.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "sha256":
            print(hashlib.sha256(args.path.read_bytes()).hexdigest()); return 0
        state = json.loads(args.state.read_text())
        if args.action == "finding":
            result = finding(state, args.path, args.sha, args.since, args.engine, args.rule_pattern, args.definitions_version)
        else:
            result = definitions(state, args.directory)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"Smoke check not satisfied: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
