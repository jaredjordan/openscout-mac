#!/usr/bin/env python3
"""Builds harmless files that exercise real clamscan for the integration tests.

Nothing here is malware. The only "detection" is the EICAR test string, which every antivirus
treats as a test file by agreement, matched by a one-line signature database written here.
The archives push past ClamAV's limits with zeros and tiny text files.

Usage: make-clamav-fixtures.py OUTPUT_DIR
"""
import hashlib
import io
import os
import sys
import zipfile

# Split so this source file is not itself the test string.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def zip_of_zeros(path, entry_bytes, entries=1):
    """A small zip whose entries inflate to entry_bytes of zeros each. Sizes are written into
    each entry's local header, which clamscan needs to unpack it."""
    zeros = path + ".zeros"
    with open(zeros, "wb") as f:
        f.truncate(entry_bytes)
    try:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            for i in range(entries):
                z.write(zeros, f"zeros-{i}.bin")
    finally:
        os.remove(zeros)


def main(out):
    os.makedirs(out, exist_ok=True)
    db = os.path.join(out, "db")
    # hdb format: MD5:size:name. clamscan adds .UNOFFICIAL to names from a local database.
    write(os.path.join(db, "openscout-test.hdb"),
          f"{hashlib.md5(EICAR).hexdigest()}:{len(EICAR)}:OpenScout.Test.EICAR\n".encode())

    files = os.path.join(out, "files")
    write(os.path.join(files, "eicar.com"), EICAR)
    write(os.path.join(files, "clean.txt"), b"nothing to see here\n")

    # Archive nesting past --max-recursion (default 17).
    data, name = EICAR, "eicar.com"
    for level in range(25):
        data, name = zip_bytes([(name, data)]), f"level{level}.zip"
    write(os.path.join(files, "deep-nesting.zip"), data)

    # More entries than --max-files (default 10000).
    write(os.path.join(files, "many-files.zip"),
          zip_bytes([(f"f{i}.txt", b"x") for i in range(10050)]))

    # One entry past --max-filesize=512M, and a total past --max-scansize=1024M.
    zip_of_zeros(os.path.join(files, "big-entry.zip"), 600 * 1024 * 1024)
    zip_of_zeros(os.path.join(files, "big-total.zip"), 400 * 1024 * 1024, entries=3)

    # A fake app whose program is the EICAR file, for the definitions test and the held install.
    write(os.path.join(out, "apps", "Fake.app", "Contents", "MacOS", "Fake"), EICAR)
    write(os.path.join(out, "apps", "Clean.app", "Contents", "MacOS", "Clean"), b"#!/bin/sh\nexit 0\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
