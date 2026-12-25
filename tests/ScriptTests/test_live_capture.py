"""A running command must leave observable evidence before it exits."""
import json
import os
from pathlib import Path
import subprocess
import signal
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


class LiveCaptureTests(unittest.TestCase):
    def test_partial_output_is_retained_before_child_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ready, release = root / "ready", root / "release"
            child = (
                "from pathlib import Path; import sys,time\n"
                "print('live evidence marker', flush=True)\n"
                "Path(sys.argv[1]).touch()\n"
                "deadline=time.monotonic()+15\n"
                "while not Path(sys.argv[2]).exists() and time.monotonic()<deadline: time.sleep(.01)\n"
            )
            process = subprocess.Popen(
                [sys.executable, str(ROOT / "scripts/ci-evidence.py"), "run", directory,
                 "live", sys.executable, "-c", child, str(ready), str(release)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(ready.exists(), "child setup must finish before checking capture")
                log = root / "live.log"
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    if log.exists() and "live evidence marker" in log.read_text():
                        break
                    time.sleep(.01)
                self.assertIsNone(process.poll(), "fixture must still be running")
                self.assertIn("live evidence marker", log.read_text(),
                              "AUDIT_CI_STREAM: output must be retained before command exit")
            finally:
                release.touch()
                try:
                    stdout, stderr = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0, stderr)
            self.assertIn("live evidence marker", stdout)
            self.assertEqual(json.loads((root / "live.status.json").read_text())["exit_code"], 0)
