#!/usr/bin/env bash
# OpenScout smoke test, automated half. Run on a Mac from the repo root:
#   bash scripts/smoke-test.sh
# Builds a Debug app, launches it, and checks what a script can check:
# the helper starts and restarts, startup items are caught, definitions download, and
# a test file in Downloads is detected. The rest of docs/SMOKE_TEST.md needs clicks.
# Results go to ~/Desktop/openscout-smoke-results.txt.
set -uo pipefail

RESULTS="$HOME/Desktop/openscout-smoke-results.txt"
STATE="$HOME/Library/Application Support/OpenScout/state.json"
LABEL="com.jaredjordan.openscout.helper"
TARGET="gui/$(id -u)/$LABEL"
# New names on every run. Findings stay in the state file, so a reused name would let an old
# finding pass checks 6 and 9.
RUN=$(date +%Y%m%d%H%M%S)
TEST_LABEL="com.openscout.smoke$RUN"
TEST_PLIST="$HOME/Library/LaunchAgents/$TEST_LABEL.plist"
EICAR_FILE="$HOME/Downloads/openscout-eicar-$RUN.txt"

: > "$RESULTS"
pass() { echo "PASS  $1" | tee -a "$RESULTS"; }
fail() { echo "FAIL  $1" | tee -a "$RESULTS"; }
note() { echo "NOTE  $1" | tee -a "$RESULTS"; }

wait_for() { # seconds, command...
  local limit=$1; shift
  for _ in $(seq 1 "$limit"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

echo "OpenScout smoke test, $(date), macOS $(sw_vers -productVersion), commit $(git rev-parse --short HEAD)" | tee -a "$RESULTS"

# 0. Tools
command -v brew >/dev/null || { fail "Homebrew is required (https://brew.sh)"; exit 1; }
for pkg in xcodegen clamav yara; do
  brew list "$pkg" >/dev/null 2>&1 || brew install "$pkg"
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
  SIGN=(CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY="$DEV_CERT" DEVELOPMENT_TEAM="$TEAM")
  note "Signing with $DEV_CERT"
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
open "$APP"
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
launchctl kill SIGKILL "$TARGET" >/dev/null 2>&1
sleep 2
if wait_for 20 sh -c "launchctl print '$TARGET' | grep -q 'state = running'"; then
  pass "Check 14a: launchd restarted the helper after SIGKILL"
else
  fail "Check 14a: helper didn't come back after SIGKILL"
fi

# 6. Startup item detection
sed "s/com.update.helper/$TEST_LABEL/" tests/OpenScoutCoreTests/Fixtures/com.update.helper.plist > "$TEST_PLIST"
if wait_for 20 grep -q "$TEST_LABEL" "$STATE"; then
  pass "Check 6: new startup item recorded as a finding within 20 seconds"
else
  fail "Check 6: no finding for the test startup item after 20 seconds"
fi

# 5. Definitions download (first run downloads the full ClamAV set, which can take a while)
echo ">>> Waiting up to 15 minutes for the first ClamAV definitions download."
if wait_for 900 grep -q '"lastDefinitionsUpdate"' "$STATE"; then
  pass "Check 5: definitions downloaded and installed"
  ls "$HOME/Library/Application Support/OpenScout/Definitions/clamav/current" | sed 's/^/      /' | tee -a "$RESULTS"
else
  fail "Check 5: no definitions after 15 minutes. See Recent Activity in the menu"
fi

# 9. Download detection with the standard EICAR test string (harmless by design)
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$EICAR_FILE"
if wait_for 60 grep -q "$(basename "$EICAR_FILE")" "$STATE"; then
  pass "Check 9: EICAR test file in Downloads produced a finding"
else
  fail "Check 9: no finding for the EICAR test file after 60 seconds"
fi

# Clean up only the files this script created. Anything quarantined stays in Quarantine.
[ -f "$EICAR_FILE" ] && rm -f "$EICAR_FILE"
note "Left $TEST_PLIST in place for checks 7 and 8 (quarantine, then restore, in the app). Delete it afterward."
echo
echo "Results saved to $RESULTS"
echo "Next: the clicked checks in docs/SMOKE_TEST.md (1, 3, 4, 7, 8, 10, 11, 12, 13, 14b)."
