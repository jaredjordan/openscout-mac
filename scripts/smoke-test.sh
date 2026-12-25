#!/usr/bin/env bash
# OpenScout smoke test, automated half. Run on a Mac from the repo root:
#   bash scripts/smoke-test.sh
# Builds a Debug app, launches it, and checks what a script can check:
# the helper starts and restarts, startup items are caught, definitions download, and
# a test file in Downloads is detected. The rest of docs/SMOKE_TEST.md needs clicks.
# Results go to a unique owner-only ~/Desktop/openscout-smoke-<run>/ folder.
set -uo pipefail
umask 077
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
command -v python3 >/dev/null || { echo "FAIL Python 3 is required"; exit 1; }

RUN="$(date -u +%Y%m%dT%H%M%SZ)-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
RESULTS_DIR="$HOME/Desktop/openscout-smoke-$RUN"
mkdir -p "$RESULTS_DIR" || exit 1
RESULTS="$RESULTS_DIR/results.txt"
STATE="$HOME/Library/Application Support/OpenScout/state.json"
LABEL="com.jaredjordan.openscout.helper"
TARGET="gui/$(id -u)/$LABEL"
# New names on every run. Findings stay in the state file, so a reused name would let an old
# finding pass checks 6 and 9.
TEST_LABEL="com.openscout.smoke$RUN"
TEST_PLIST="$HOME/Library/LaunchAgents/$TEST_LABEL.plist"
EICAR_FILE="$HOME/Downloads/openscout-eicar-$RUN.txt"

: > "$RESULTS"
failures=0
pass() { printf 'PASS\t%s\n' "$1" | tee -a "$RESULTS"; }
fail() { failures=$((failures + 1)); printf 'FAIL\t%s\n' "$1" | tee -a "$RESULTS"; }
note() { printf 'NOTE\t%s\n' "$1" | tee -a "$RESULTS"; }
finish() {
  local status=$?
  trap - EXIT
  if [ "$failures" -gt 0 ]; then status=1; fi
  python3 - "$RESULTS" "$status" "$RUN" <<'PYREPORT'
import json, pathlib, sys
source, status, run = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
checks = [{"status": line.split("\t", 1)[0], "check": line.split("\t", 1)[1]}
          for line in source.read_text().splitlines() if "\t" in line]
source.with_suffix(".json").write_text(json.dumps({"run_id": run, "exit_code": status,
    "scope": "automated Debug smoke only; signed Release/manual checks are separate",
    "checks": checks}, indent=2) + "\n")
PYREPORT
  if [ "$?" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for() { # seconds, command...
  local limit=$1; shift
  local started=$SECONDS
  while [ "$((SECONDS - started))" -lt "$limit" ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

echo "OpenScout smoke test, $(date), macOS $(sw_vers -productVersion), commit $(git rev-parse --short HEAD)" | tee -a "$RESULTS"

# 0. Tools
command -v brew >/dev/null || { fail "Homebrew is required (https://brew.sh)"; exit 1; }
for pkg in xcodegen clamav yara; do
  brew list "$pkg" >/dev/null 2>&1 || brew install "$pkg" || { fail "Install $pkg"; exit 1; }
done
pass "Tools installed: xcodegen, clamav, yara"

# 1. Build
xcodegen generate >/dev/null || { fail "xcodegen generate"; exit 1; }
# Sign with an Apple Development certificate when there is one. macOS pins an ad-hoc signed
# login item to one exact build, so every ad-hoc rebuild is refused until it re-registers.
# A team signature stays valid across rebuilds.
SIGN=(CODE_SIGN_IDENTITY="-")
DEV_CERT=$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development: .*\)"/\1/p' | head -1)
if [ -n "$DEV_CERT" ]; then
  TEAM=$(security find-certificate -c "$DEV_CERT" -p | openssl x509 -noout -subject | sed -n 's/.*OU *= *\([A-Z0-9]*\).*/\1/p')
  SIGN=(CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$DEV_CERT" DEVELOPMENT_TEAM="$TEAM" OPENSCOUT_TEAM_ID="$TEAM")
  note "Signing with the selected Apple Development identity"
else
  note "No Apple Development certificate. Building ad hoc, so each rebuild needs the helper re-registered."
fi
if xcodebuild -quiet -project OpenScout.xcodeproj -scheme OpenScout -configuration Debug \
     -derivedDataPath build "${SIGN[@]}" build; then
  pass "Debug build"
else
  fail "Debug build"; exit 1
fi
APP="$PWD/build/Build/Products/Debug/OpenScout.app"
test -x "$APP/Contents/MacOS/OpenScoutHelper" && test -f "$APP/Contents/Library/LaunchAgents/$LABEL.plist" \
  && pass "Bundle contains the helper and its launchd plist" || fail "Bundle layout"

# 2. Launch and helper registration
open "$APP" || { fail "Launch Debug app"; exit 1; }
echo
echo ">>> The setup window should open. Click Continue, then allow OpenScout in"
echo ">>> System Settings > General > Login Items if macOS asks. Waiting up to 5 minutes."
# Registered isn't enough: launchd can hold a job it refuses to start. Require it running.
if wait_for 300 sh -c "launchctl print '$TARGET' | grep -q 'state = running'"; then
  pass "Check 2: helper registered and running ($TARGET)"
else
  fail "Check 2: helper never started. Did you click Continue and allow it in Login Items?"
  exit 1
fi

# 14. Helper restarts after being killed (KeepAlive)
launchctl kill SIGKILL "$TARGET" >/dev/null 2>&1 || fail "Could not stop the helper for restart check"
sleep 2
if wait_for 20 sh -c "launchctl print '$TARGET' | grep -q 'state = running'"; then
  pass "Check 14a: launchd restarted the helper after SIGKILL"
else
  fail "Check 14a: helper didn't come back after SIGKILL"
fi

# 6. Startup item detection. A matching baseline label is not a finding.
STARTUP_SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
(set -C; sed "s/com.update.helper/$TEST_LABEL/" tests/OpenScoutCoreTests/Fixtures/com.update.helper.plist > "$TEST_PLIST") \
  || { fail "Create unique startup fixture"; exit 1; }
STARTUP_SHA=$(python3 "$SCRIPT_DIR/smoke-check.py" sha256 "$TEST_PLIST") || exit 1
startup_finding() {
  python3 "$SCRIPT_DIR/smoke-check.py" finding "$STATE" "$TEST_PLIST" "$STARTUP_SHA" "$STARTUP_SINCE" \
    'Startup watcher' 'OS-STARTUP-000[124]' > "$RESULTS_DIR/startup-finding.json"
}
if wait_for 10 startup_finding; then
  pass "Check 6: current startup finding matched its path, bytes, engine and rule within 10 seconds"
else
  fail "Check 6: no matching current startup finding within 10 seconds"
fi

# 5. Definitions must exist, match their manifest and have passed the helper self-test.
DEFINITIONS="$HOME/Library/Application Support/OpenScout/Definitions/clamav/current"
definitions_ready() {
  python3 "$SCRIPT_DIR/smoke-check.py" definitions "$STATE" "$DEFINITIONS" > "$RESULTS_DIR/definitions.json"
}
echo ">>> Waiting up to 15 minutes for valid installed definitions."
DB_VERSION=""
if wait_for 900 definitions_ready; then
  DB_VERSION=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$RESULTS_DIR/definitions.json")
  pass "Check 5: installed definitions match their manifest and the engine self-test passed"
else
  fail "Check 5: no valid installed definitions after 15 minutes"
fi

# 9. A current ClamAV EICAR finding proves detection with the installed set.
EICAR_SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
(set -C; printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$EICAR_FILE") \
  || { fail "Create unique EICAR fixture"; exit 1; }
EICAR_SHA=$(python3 "$SCRIPT_DIR/smoke-check.py" sha256 "$EICAR_FILE") || exit 1
eicar_finding() {
  [ -n "$DB_VERSION" ] || return 1
  python3 "$SCRIPT_DIR/smoke-check.py" finding "$STATE" "$EICAR_FILE" "$EICAR_SHA" "$EICAR_SINCE" \
    'ClamAV' '(?i).*eicar.*' --definitions-version "$DB_VERSION" > "$RESULTS_DIR/eicar-finding.json"
}
if wait_for 60 eicar_finding; then
  pass "Check 9: current EICAR finding matched path, bytes, engine, rule and definitions version"
else
  fail "Check 9: no matching current EICAR detection after 60 seconds"
fi

# Clean up only the files this script created. Anything quarantined stays in Quarantine.
[ -f "$EICAR_FILE" ] && rm -f "$EICAR_FILE"
note "Left $TEST_PLIST in place for checks 7 and 8 (quarantine, then restore, in the app). Delete it afterward."
echo
echo "Results saved to $RESULTS"
echo "Next: the clicked checks in docs/SMOKE_TEST.md (1, 3, 4, 7, 8, 10, 11, 12, 13, 14b)."
