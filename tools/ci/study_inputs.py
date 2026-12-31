"""Supply external inputs to the CLI under test, never a packaged demo command."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2]

# Exact reference commitments under the public read grant. SQLite file layout can vary.
# The catalogue commits to every pinned head, query, budget and argument ID.
PINS = {
    "cases.json": "abdbe249456ab6380e35680bd2c6e3a14fcfe8629a0ffb868681d7f3cd7f291b",
    "evidence.json": "80a1d7e6516ff66211f7108239b926696c66a2a270e4e4f903576b402ff99262",
}


def generate(directory):
    directory = directory.resolve()
    subprocess.run(
        ["cargo", "test", "--locked", "--test", "conformance", "export_studies", "--", "--ignored", "--exact"],
        env={**os.environ, "NAO_TEST_STUDIES": str(directory)}, cwd=ROOT, check=True,
    )
    for file, pin in PINS.items():
        raw = (directory / "conformance" / file).read_bytes()
        if len(json.loads(raw)) != 37 or hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError(f"changed blind reference corpus: {file}")
    return json.loads((directory / "study.json").read_bytes())


@contextmanager
def blind_inputs(suite):
    """Give the solver a catalogue and archives only. Keep the key for grade."""
    with TemporaryDirectory() as work:
        for path in [suite / "cases.json", *suite.glob("*.nao")]:
            shutil.copyfile(path, Path(work) / path.name)
        yield Path(work)


def check_transcripts(submissions):
    raw = json.dumps(submissions, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(raw).hexdigest() != "86e2521e0407f2de18d1e1efcb731c1d52a3033274cb343d37f838ca273d58dc":
        raise ValueError("the 37 original scientific transcripts changed")
