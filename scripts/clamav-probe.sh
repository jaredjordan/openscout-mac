#!/bin/bash
# Prints exactly what real clamscan reports for each fixture, with the arguments OpenScout uses.
# Evidence for how ClamAV handles its limits. Usage: clamav-probe.sh FIXTURES_DIR
set -u
dir="$1"
clamscan --version
for f in eicar.com clean.txt deep-nesting.zip many-files.zip big-entry.zip big-total.zip; do
  echo "=== $f"
  out="$(clamscan --no-summary --infected --max-filesize=512M --max-scansize=1024M \
    --alert-exceeds-max=yes --database="$dir/db" -- "$dir/files/$f" 2>"$dir/stderr.txt")"
  echo "exit: $?"
  echo "stdout: $out"
  echo "stderr: $(cat "$dir/stderr.txt")"
done
