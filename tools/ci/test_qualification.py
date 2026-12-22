"""Exercise the installed search runtime and scale qualification checks."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from packaging.requirements import Requirement

import audit_search_runtime


class SearchRuntimeChecks(unittest.TestCase):
    @patch.object(audit_search_runtime, "distribution")
    def test_require_the_installed_source_and_digest_before_querying_osv(self, distribution):
        url = "https://example.org/source.tar.gz"
        digest = "a" * 64
        req = Requirement(f"example @ {url}#sha256={digest}")
        dist = distribution.return_value
        dist.version = "1.1.dev0"
        dist.requires = []
        archive = {"hashes": {"sha256": digest}}
        origin = {"url": url, "archive_info": archive}
        dist.read_text.return_value = json.dumps(origin)
        self.assertEqual(audit_search_runtime.installed_packages([req]), [("example", "1.1.dev0")])
        dist.read_text.assert_called_once_with("direct_url.json")
        for data in [None, {}, dict(origin, url=url + ".other"), dict(origin, archive_info={}),
                     dict(origin, archive_info={"hashes": {"sha256": "b" * 64}})]:
            dist.read_text.return_value = json.dumps(data) if data is not None else None
            with self.subTest(data=data), self.assertRaises(ValueError):
                audit_search_runtime.installed_packages([req])
        dist.read_text.return_value = json.dumps(origin)
        with self.assertRaises(ValueError):
            audit_search_runtime.installed_packages([Requirement(f"example @ {url}")])

    @patch.object(audit_search_runtime, "distribution")
    def test_cpu_wheels_still_require_the_pinned_public_version(self, distribution):
        distribution.return_value.version = "2.0+cpu"
        distribution.return_value.requires = []
        self.assertEqual(audit_search_runtime.installed_packages([Requirement("torch==2.0")]),
                         [("torch", "2.0")])
        with self.assertRaises(ValueError):
            audit_search_runtime.installed_packages([Requirement("torch==2.1")])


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
