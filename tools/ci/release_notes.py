"""Print the release notes for the Cargo package at this checkout."""

import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

from pinned_tool import executable

ROOT = Path(__file__).resolve().parents[2]
VERSION = "1.27.0"
ASSETS = {
    ("Darwin", "arm64"): ("darwin_arm64", "4cda4f60b7b84266ee746fdb3cf57979340d48ccbf29c41bc2c0843431135ec0"),
    ("Darwin", "x86_64"): ("darwin_amd64", "b2ccd31fa71c61e85b84ef2a27b67f4faf206fbc5c6df137512835459498f795"),
    ("Linux", "aarch64"): ("linux_arm64", "e736a97c92c387d84761c7595e19589c487dd655a15f68d4ff88b803c13ef33e"),
    ("Linux", "x86_64"): ("linux_amd64", "c913a4147606a1a4e692ae232b99af5b8c539416f5110d7e94cff431d0b3d685"),
}


def main():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT,
    ))
    package = next(p for p in metadata["packages"] if Path(p["manifest_path"]) == ROOT / "Cargo.toml")
    tag = "v" + package["version"]
    directory = ROOT / ".changes" / tag
    if not directory.is_dir():
        raise SystemExit(f"Missing release notes in .changes/{tag}")
    summary = directory / "summary.txt"
    if not summary.is_file() or not summary.read_text(encoding="utf-8").strip():
        raise SystemExit(f"Missing release summary in .changes/{tag}/summary.txt")
    for path in directory.glob("*.yml"):
        raise SystemExit(f"Rename {path.name} to use .yaml so Changie can include it")

    def preview(binary):
        result = subprocess.run(
            [binary, "batch", tag, "--dry-run", "--allow-no-changes=false"],
            cwd=directory, env={**os.environ, "CHANGIE_CONFIG_PATH": str(ROOT / "tools/ci/changie.yaml")},
            stdout=subprocess.PIPE,
        )
        if result.returncode:
            raise SystemExit(result.returncode)
        sys.stdout.buffer.write(result.stdout)

    installed = shutil.which("changie")
    if installed and subprocess.check_output([installed, "--version"], text=True).strip() == f"changie version v{VERSION}":
        return preview(installed)
    asset = ASSETS.get((platform.system(), platform.machine()))
    if not asset:
        raise SystemExit(f"Install Changie v{VERSION} on this platform to preview the release notes")
    host, checksum = asset
    url = f"https://github.com/miniscruff/changie/releases/download/v{VERSION}/changie_{VERSION}_{host}.tar.gz"
    with executable(url, checksum, "changie") as binary:
        preview(binary)


if __name__ == "__main__":
    main()
