#!/bin/bash
# Records what codesign and spctl say about the third-party apps on this machine, so a
# signature result OpenScout reports can be checked against Apple's own tools.
set -u
for app in "/Applications/Google Chrome.app" "/Applications/Firefox.app" "/Applications/Microsoft Edge.app" "/Applications/Visual Studio Code.app"; do
  [ -d "$app" ] || continue
  echo "=== $app"
  echo "--- codesign -dv --verbose=2"
  /usr/bin/codesign -dv --verbose=2 -- "$app" 2>&1 | grep -E '^(Identifier|Authority|TeamIdentifier|Signature|Format|Sealed Resources)=' 
  echo "--- codesign --verify --strict --verbose=4"
  /usr/bin/codesign --verify --strict --verbose=4 -- "$app" 2>&1 | head -40; echo "exit=${PIPESTATUS[0]}"
  echo "--- codesign --verify --verbose=4 (not strict)"
  /usr/bin/codesign --verify --verbose=4 -- "$app" 2>&1 | head -40; echo "exit=${PIPESTATUS[0]}"
  echo "--- spctl --assess --type execute -vv"
  /usr/sbin/spctl --assess --type execute -vv -- "$app" 2>&1; echo "exit=$?"
  echo "--- xattr on the bundle"
  /usr/bin/xattr -l "$app" 2>&1 | head -5
done
