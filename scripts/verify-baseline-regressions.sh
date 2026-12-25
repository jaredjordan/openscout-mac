#!/usr/bin/env bash
# Replay identical, existing-API regression tests against the audited commit and this checkout.
# Never treat setup/compile failure as proof of the old bug.
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
base=8f4bd00a9b476e432235f266b81bd1f9c459f6c2
mkdir -p "$repo/evidence/baseline"
out=$(mktemp -d "$repo/evidence/baseline/run.XXXXXX")
command -v swift >/dev/null || { echo 'BLOCKED: Swift is required' >&2; exit 2; }
temp=$(mktemp -d "${TMPDIR:-/tmp}/openscout-baseline.XXXXXX")
cleanup() {
  git -C "$repo" worktree remove --force "$temp/before" >/dev/null 2>&1 || true
  rm -rf "$temp"
}
trap cleanup EXIT
git -C "$repo" worktree add --detach "$temp/before" "$base"
python3 "$repo/scripts/check-regression-results.py" prepare "$repo" "$temp/before" "$out/manifest.json"
if [ -f "$repo/Package.resolved" ]; then cp "$repo/Package.resolved" "$temp/before/Package.resolved"; fi
filter='CoverageRegressionTests|AuditQuarantineBaselineTests|ArchiveCoverageRegressionTests'
set +e
(cd "$temp/before" && swift test --parallel --num-workers 1 --verbose --filter "$filter" --xunit-output "$out/before.xml") >"$out/before.log" 2>&1
before_status=$?
set -e
python3 "$repo/scripts/check-regression-results.py" check before "$out/manifest.json" "$out/before.xml" "$before_status" >"$out/before-result.json"
set +e
(cd "$repo" && swift test --parallel --num-workers 1 --verbose --filter "$filter" --xunit-output "$out/after.xml") >"$out/after.log" 2>&1
after_status=$?
set -e
python3 "$repo/scripts/check-regression-results.py" check after "$out/manifest.json" "$out/after.xml" "$after_status" >"$out/after-result.json"
cat "$out/before-result.json" "$out/after-result.json"
