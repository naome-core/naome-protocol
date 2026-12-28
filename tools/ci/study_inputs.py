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
    "cases.json": "4f3d07472e2b8decf7cdd832f48fb7de50b862f4254f31ac66b694772fd8ce49",
    "evidence.json": "68ddd934b23c411a311091e9ef4eda8568d272a7a26636630675da19c3c57503",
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
    if hashlib.sha256(raw).hexdigest() != "7c3460fc2de8ca3d77a5007e04b67d83bc85c6311543993b9ea02b095fa9a437":
        raise ValueError("the 37 original scientific transcripts changed")
