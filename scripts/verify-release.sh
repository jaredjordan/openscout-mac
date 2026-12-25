#!/usr/bin/env bash
# Read-only verification of an already signed, notarized release candidate. Does not sign,
# submit to Apple, install, register a helper, or publish anything.
set -euo pipefail
if [ "$(uname -s)" != Darwin ]; then echo 'BLOCKED: release verification requires macOS' >&2; exit 2; fi
if [ "$#" -ne 2 ]; then echo 'Usage: verify-release.sh /path/OpenScout.app EXPECTED_TEAM_ID' >&2; exit 2; fi
app=$1
team=$2
case "$team" in ''|*[!A-Z0-9]*) echo 'Expected team ID must be explicit uppercase letters/digits' >&2; exit 2;; esac
[ "${#team}" -eq 10 ] || { echo 'Expected team ID must have 10 characters' >&2; exit 2; }
[ -d "$app" ] && [ ! -L "$app" ] || { echo 'Expected a real app bundle' >&2; exit 1; }
helper="$app/Contents/MacOS/OpenScoutHelper"
[ -f "$helper" ] && [ ! -L "$helper" ] || { echo 'Missing regular embedded helper' >&2; exit 1; }
verify_identity() {
  local path=$1 identifier=$2 details
  /usr/bin/codesign --verify --strict --verbose=4 \
    -R="anchor apple generic and identifier \"$identifier\" and certificate leaf[subject.OU] = \"$team\"" "$path"
  details=$(/usr/bin/codesign --display --verbose=4 "$path" 2>&1)
  printf '%s\n' "$details"
  printf '%s\n' "$details" | grep -E 'flags=.*runtime' >/dev/null || { echo 'Hardened runtime missing' >&2; return 1; }
}
verify_identity "$app" com.jaredjordan.openscout
verify_identity "$helper" com.jaredjordan.openscout.helper
/usr/bin/plutil -lint "$app/Contents/Library/LaunchAgents/com.jaredjordan.openscout.helper.plist"
/usr/sbin/spctl --assess --type execute --verbose=4 "$app"
/usr/bin/xcrun stapler validate "$app"
/usr/bin/shasum -a 256 "$app/Contents/MacOS/OpenScout" "$helper"
echo 'PASS: artifact identity, hardened runtime, Gatekeeper and stapled ticket.'
echo 'Native XPC, permissions, install/update/uninstall and UI checks remain separate required gates.'
