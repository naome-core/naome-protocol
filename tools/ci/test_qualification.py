"""Exercise the scale qualification checks."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from package_release import ROOT, verify_readme_targets


class SpecificationChecks(unittest.TestCase):
    def test_release_requires_all_declared_modules_and_resources(self):
        index = json.loads((ROOT / "spec/protocol.json").read_bytes())
        components = [entry["path"] for entry in index["modules"].values()]
        for item in components + list(index["resources"]):
            def read_packaged(path):
                if path == f"spec/{item}":
                    raise KeyError(path)
                return (ROOT / path).read_bytes()

            with self.subTest(item=item), self.assertRaisesRegex(ValueError, "missing release"):
                verify_readme_targets(read_packaged)

    def test_altered_module_is_rejected(self):
        def altered(path):
            raw = (ROOT / path).read_bytes()
            return raw + b" " if path == "spec/modules/exchange.json" else raw

        with self.assertRaisesRegex(ValueError, "altered release"):
            verify_readme_targets(altered)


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
