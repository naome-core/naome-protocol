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

# Exact reference commitments from ae68ec98. SQLite file layout can vary.
# The catalogue commits to every pinned head, query, budget and argument ID.
PINS = {
    "cases.json": "bbee763a265b4e4df431fcd59d2a5cf1572b6f1bfa517248110402dc7513c9ba",
    "evidence.json": "6b4a6cca0672f647b087f49e5e55769997489a37d134b612d805983fe83ab58a",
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
    if hashlib.sha256(raw).hexdigest() != "172b44029fa1863341d6e4c4a1874a2213e46866dd238df1c4ed971ac56defc7":
        raise ValueError("the 37 original scientific transcripts changed")
