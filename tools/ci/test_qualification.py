"""Verify the same qualification decisions with Python optimizations enabled."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ScaleChecks(unittest.TestCase):
    def test_optimized_verifier_rejects_missing_duplicate_and_inconsistent_samples(self):
        verifier = Path(__file__).resolve().parents[1] / "scale" / "qualify.py"
        row = dict(phase="delta", size=128, repetition=1, result=dict(payload_bytes=203))
        cases = [
            ([], "missing repetitions"),
            ([row], "incomplete workload"),
            ([row, row], "duplicate"),
            ([dict(row, result=dict(payload_bytes=0))], "delta payload"),
            ([row, dict(row, repetition=2, result=dict(payload_bytes=203, head="other"))],
             "inconsistent"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            for samples, message in cases:
                with self.subTest(message=message):
                    report = dict(archive_format="manifest", qualification_version=3, samples=samples)
                    path.write_text(json.dumps(report), encoding="utf-8")
                    result = subprocess.run([sys.executable, "-B", "-O", verifier, path, "--verify-saved"],
                                            capture_output=True, text=True, timeout=30)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
