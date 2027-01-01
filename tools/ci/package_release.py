"""Stage a native nao download and exercise the executable from the archive."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from independent.wire import identifier, read, resolve
from study_inputs import blind_inputs, check_transcripts, generate


ROOT = Path(__file__).resolve().parents[2]
PUBLISHED_PROFILES = {
    "profile": "1:1:48cbf2fa3d839164400f6baf3618033b5ab740a5a0d7a868a7ff347207b29546",
}


def admit_file(run, head, name, receiver, *selection, sender=None):
    origin = ["--db", sender] if sender else []
    report = run(*origin, "extract", head, name, *selection)
    point = selection if "--member" in selection else ()
    opened = run("--db", name, "open", head, *point)
    merge = ["--db", receiver, "merge", "--source", name, head, *point]
    accepted, = run(*merge)
    if (opened != accepted or accepted != run(*merge)[0] or report["head"] != head
            or accepted["head"] != head or accepted["supplied"] != report["supplied"]):
        raise ValueError("archive verification, admission and retry disagree")
    return accepted


def verify_research_handoff(run, invoke, inputs):
    study = generate(inputs)
    suite = inputs / "conformance"
    with blind_inputs(suite) as blind:
        submission = invoke("suite", blind, "--raw", stdout=subprocess.PIPE, check=True).stdout
    check_transcripts(json.loads(submission))
    score = run("grade", suite, "-", data=submission)
    if score["total"] != 37 or score["correct"] != 37:
        raise ValueError("packaged grader disagrees with the external reference key")
    fixture = study["fixture"]
    origin = inputs / "east.nao"
    receiver = "research receiver.nao"
    initial = fixture["published"]
    admit_file(run, initial, "initial-research.nao", receiver, sender=origin)
    receipt = fixture["receipts"][2]
    replay = ["--db", receiver, "replay", receipt, "--require-match"]
    historical = run(*replay, "--head", initial)
    if not historical["matches"] or historical["head"] != fixture["s0"]:
        raise ValueError("received archive did not replay the historical receipt")

    # Import the first correction separately from the later competing report.
    corrected = study["S1"]
    admit_file(run, corrected, "first-correction.nao", receiver, sender=inputs / "west.nao")
    current = run("--db", origin, "snapshot", "release correction review")
    admit_file(run, current, "corrected-research.nao", receiver, sender=origin)
    run("--db", receiver, "index", "--head", current)
    criteria = {"all": [
        {"kind": "notice"},
        {"link": {"direction": "out", "role": "calibration", "filter": {"id": fixture["calibration"]}}},
    ]}
    page = run("--db", receiver, "search", "-", "--head", current,
               data=json.dumps({"filter": criteria, "since": initial}).encode())
    notices = {hit["id"] for hit in page["hits"]}
    if (page["index"] != "ready" or page["limited"] or page["stop"] is not None
            or notices != {study["N"], study["M"]}):
        raise ValueError("packaged search did not identify both new calibration notices")
    impact = run("--db", receiver, "impact", page["head"], study["N"])
    affected = {item for ids in impact["by_kind"].values() for item in ids}
    if not set(fixture["receipts"]) <= affected or fixture["control"] in affected:
        raise ValueError("received correction did not route original assessments")
    if run(*replay, "--head", current) != historical:
        raise ValueError("received correction changed historical replay")

    query = fixture["queries"][2]
    revised = run("--db", receiver, "assess", corrected, "-", data=json.dumps(study["native_queries"][2]).encode())
    if (revised["id"] != study["corrected_receipts"][2] or revised["receipt"]["result"] != "refuted"
            or revised["receipt"]["applicable_notices"] != [study["N"]]):
        raise ValueError("the first correction did not reverse the measurement")
    checked = run("--db", receiver, "replay", revised["id"], "--head", current, "--require-match")
    if checked["head"] != corrected or checked["replayed"] != revised["receipt"]:
        raise ValueError("a later competing correction changed the prior assessment")
    requests = "".join(json.dumps({"head": head, "query": query}) + "\n" for head in (initial, current))
    result = invoke("--full-ids", "--db", receiver, "assess-session", input=requests, text=True,
                    stdout=subprocess.PIPE, check=True)
    first, second = [json.loads(line)["data"] for line in result.stdout.splitlines()]
    if (first["receipt"]["result"] != "supported"
            or second["receipt"]["result"] != "contested"
            or set(second["receipt"]["applicable_notices"]) != {study["N"], study["M"]}
            or not second["receipt"]["horizon_complete"]
            or second["notice_scan_work"]["reused_records"] == 0):
        raise ValueError("packaged assessment session did not reuse the received evidence")


def verify_readme_targets(read_packaged, cli=None):
    readme = (ROOT / "README.md").read_bytes()
    paths = set(re.findall(r"\]\((spec/[^)]+)\)", readme.decode("utf-8")))
    if "spec/protocol.json" not in paths:
        raise ValueError("README does not link the technical specification")
    index = (ROOT / "spec/protocol.json").read_bytes()
    spec = read(index)
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        if spec["version"] != tomllib.load(manifest)["package"]["version"]:
            raise ValueError("specification version differs from Cargo")
    paths.update(("README.md", "spec/research-evidence-protocol.tex"))
    names = spec["modules"]
    pins = list(names.values()) + list(spec["resources"].values())
    if len({pin["id"] for pin in pins}) != len(pins):
        raise ValueError("duplicate specification identity")
    selectors = {f"spec/{path}": ("--resource", path) for path in spec["resources"]}
    for name, binding in names.items():
        if binding["path"] != f"modules/{name}.json":
            raise ValueError(f"incorrect module path for {name}")
        selectors[f"spec/{binding['path']}"] = ("--module", name)
    # Resolve exclusively from the files inside the actual archive. No fallback
    # to the checkout or to the executable's embedded specification is allowed.
    packaged = {}
    for path in sorted(paths | selectors.keys()):
        if not (ROOT / path).resolve().is_relative_to(ROOT) or "\\" in path or ".." in Path(path).parts:
            raise ValueError(f"invalid documentation path: {path}")
        try:
            actual = read_packaged(path)
        except (FileNotFoundError, KeyError) as error:
            raise ValueError(f"missing release documentation: {path}") from error
        if actual != (ROOT / path).read_bytes():
            raise ValueError(f"altered release documentation: {path}")
        if cli and path in selectors and cli("--raw", *selectors[path]) != actual:
            raise ValueError(f"embedded bytes differ: {path}")
        packaged[path] = actual
    for name in [*names, None]:
        pending = [name] if name else list(names)
        required, assets = set(), set()
        while pending:
            module = pending.pop()
            if module not in required:
                required.add(module)
                pending.extend(names[module]["requires"])
                assets.update(names[module]["resources"])
        files = assets | {names[item]["path"] for item in required}
        with tempfile.TemporaryDirectory() as isolated:
            root = Path(isolated)
            for path in {"spec/protocol.json"} | {f"spec/{item}" for item in files}:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(packaged[path])
            document, resources, loaded = resolve(
                root / "spec/protocol.json", name, hashlib.sha256(index).hexdigest()
            )
            if set(loaded) != required or resources.keys() != assets:
                raise ValueError("specification dependencies differ from index")
            if name == "archive" and set(loaded) != {"encoding", "archive"}:
                raise ValueError("archive requires unrelated modules")
            options = ["--module", name] if name else []
            if cli and read(cli("--resolve", *options))["data"] != document:
                raise ValueError(f"offline resolution differs for {name or 'full edition'}")
    if resources.keys() != spec["resources"].keys():
        raise ValueError("unreferenced specification resource")
    return document


def verify(nao, directory, version):
    environment = os.environ.copy()
    environment.pop("NAO_ARCHIVE", None)

    def invoke(*args, **options):
        return subprocess.run([nao, *args], cwd=directory, env=environment, timeout=60, **options)

    def frame(*args, data=None):
        return json.loads(invoke("--full-ids", *args, input=data, stdout=subprocess.PIPE, check=True).stdout)

    def run(*args, data=None):
        return frame(*args, data=data)["data"]

    def specification(*args):
        return invoke("specification", *args, stdout=subprocess.PIPE, check=True).stdout

    spec = verify_readme_targets(lambda path: (directory / path).read_bytes(), specification)

    version_line = invoke("--version", stdout=subprocess.PIPE, text=True, check=True).stdout
    help_text = invoke("--help", stdout=subprocess.PIPE, text=True, check=True).stdout
    usage = next((line for line in help_text.splitlines() if line.startswith("Usage: ")), "")
    if version_line.strip() != f"nao {version}" or not usage.startswith("Usage: nao "):
        raise ValueError(f"unexpected packaged version or help: {version_line.strip()!r}, {usage!r}")

    capabilities = run(*spec["generated"]["capabilities"]["cli"]["runtime"])
    interface = capabilities["cli"]
    extract, = run(*interface["discovery"], "extract")["commands"]
    if (extract["path"] != ["extract"] or extract["operation"]["output"] not in spec["schema"]["$defs"]
            or interface["report"]["result"] not in spec["schema"]["$defs"]):
        raise ValueError("packaged command discovery does not describe archive extraction")
    failure = invoke("trial", "retired", capture_output=True)
    if (failure.returncode != 2 or failure.stdout or json.loads(failure.stderr)["code"] != "invalid_arguments"
            or (directory / "retired").exists() or (directory / "evidence.nao").exists() or re.search(r"(?m)^ +trial\b", help_text)
            or "trial" in json.dumps(capabilities).split('"')):
        raise ValueError("packaged CLI exposes the retired study generator")
    reject_study_code(nao.read_bytes())
    encoded = specification(interface["report"]["raw"])
    expected = spec["generated"]["capabilities"]
    expected["version"] = spec["version"]
    expected["specification"] = {
        "path": "spec/protocol.json", "id": identifier(encoded),
    }
    if encoded != (directory / "spec/protocol.json").read_bytes() or capabilities != expected:
        raise ValueError("packaged CLI and technical specification differ")
    if capabilities["version"] != version:
        raise ValueError("packaged executable and source versions differ")
    if "measurement_profile" in capabilities or (directory / "spec/kits/measurement-profile.txt").exists():
        raise ValueError("packaged executable or specification retains a retired measurement profile")
    for name, expected in PUBLISHED_PROFILES.items():
        if capabilities[name] != expected:
            raise ValueError(f"packaged executable changed the published {name} identifier")

    if "selector_profiles" in capabilities or any(
        (directory / "spec/kits" / name).exists() for name in ("instrument-time.txt", "table-rows.txt")
    ):
        raise ValueError("packaged release retains a built-in selector")

    reading = "Kalibrierung bei 80 µm\n".encode()
    (directory / "Messung µ.txt").write_bytes(reading)
    object_id = run("blob", "Messung µ.txt")["id"]
    head = run("snapshot", "release smoke", "--root", object_id)
    if run("status")["archive"]["full_snapshot"] is not None:
        raise ValueError("packaged CLI treated a root selection as a full working snapshot")
    working = run("snapshot", "release workspace")
    local = json.loads(invoke("status", stdout=subprocess.PIPE, check=True).stdout)
    latest = local["data"]["archive"]["full_snapshot"]
    if not latest or latest["id"] == working or run("refs", "--snapshots", latest["id"]) != [working]:
        raise ValueError("packaged CLI failed to resolve its working snapshot")
    for label, selection in [("study", ()), ("point", ("--member", object_id))]:
        receiver = f"{label} receiver.nao"
        checked = admit_file(run, head, f"{label}.nao", receiver, *selection)
        if checked["point_read"] != bool(selection) or checked["complete"] == bool(selection):
            raise ValueError("wrong archive scope")
        framed = frame("--db", f"{label}.nao", "open", head, *selection)
        if (framed["data"] != checked or framed["effect"] != "none"
                or framed["status"] != ("partial" if selection else "complete")
                or framed["next_action"] != checked["next_action"]):
            raise ValueError("packaged archive report disagrees with verified admission")
        resolved = f"{label} reading.txt"
        run("--db", receiver, "show", head, object_id, "--output", resolved)
        if (directory / resolved).read_bytes() != reading:
            raise ValueError("different reading after admission")

    retired = run("blob", "README.md")["id"]
    cut = run("snapshot", "selective release", "--root", object_id, "--root", retired)
    run("withdraw", retired)
    view = admit_file(run, cut, "partial.nao", "reader.nao")
    if view["omitted"] != 1 or view["complete"] or retired not in view["gaps"]:
        raise ValueError("wrong accounting for a withdrawn member")
    run("--db", "reader.nao", "show", cut, object_id, "--output", "visible.txt")
    if (directory / "visible.txt").read_bytes() != reading:
        raise ValueError("selection changed the available payload")
    unavailable = invoke("--db", "reader.nao", "show", cut, retired, "--output", "withdrawn.txt", capture_output=True)
    if unavailable.returncode == 0 or (directory / "withdrawn.txt").exists():
        raise ValueError("withdrawn evidence became available")

    with tempfile.TemporaryDirectory() as external:
        verify_research_handoff(run, invoke, Path(external))

    subprocess.run([sys.executable, ROOT / "tools/examples/investigation.py", nao],
                   env=environment, check=True, stdout=subprocess.PIPE, timeout=180)
    print("Verified short investigation references, missing evidence and replay after exchange")

    (directory / "stream.txt").write_bytes(b"instrument capture stream")
    stream = run("blob", "stream.txt")["id"]
    manifest = [{"id": stream, "access": capabilities["public"], "file": "stream.txt"}]
    (directory / "members.json").write_text(json.dumps(manifest), encoding="utf-8")
    origin = ["--db", "origin.nao"]
    receiver = ["--db", "receiver.nao"]
    first = run(*origin, "custody", "append", "lab", "members.json")["head"]
    captured = run(*origin, "capture", "stream", "lab", stream, "Messung µ.txt", "--parent", first)
    tip = captured["head"]
    merged = admit_file(run, tip, "measurement.nao", "receiver.nao", sender="origin.nao")
    if not merged["complete"] or run(*receiver, "custody", "head", tip)["parent"] != first:
        raise ValueError("failed to reconstruct the laboratory history")
    run(*receiver, "recover", "stream", tip, stream, "0", str(len(reading)), "range.bin")
    if (directory / "range.bin").read_bytes() != reading:
        raise ValueError("custody transfer changed the captured bytes")
    (directory / "sources.json").write_text(json.dumps([{"head": tip, "db": "receiver.nao"}]))
    result = run(*receiver, "custody", "trace", "sources.json", object_id, "--corrections", "--receipt")
    if result["report"]["standing"] != "outside":
        raise ValueError("custody review reported the wrong standing")
    receipt = run(*receiver, "custody", "receipt", result["receipt"])
    if receipt["heads"] != [tip]:
        raise ValueError("custody receipt names a different head")

    key_directory = directory / "key check"
    key_directory.mkdir()
    if os.name == "nt":
        subprocess.run(["icacls", str(key_directory), "/grant", "*S-1-1-0:(OI)(CI)R"], check=True)
    seed = key_directory / "signing seed"
    run("keygen", str(seed))
    if os.name == "nt":
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", """
            $ErrorActionPreference = 'Stop'
            $acl = Get-Acl -LiteralPath $env:NAO_KEY_CHECK_PATH
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
            if (-not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or
                $rules[0].IdentityReference -ne $sid -or $rules[0].IsInherited -or
                $rules[0].AccessControlType -ne 'Allow' -or
                $rules[0].FileSystemRights -ne 'FullControl') { throw 'Unexpected key permissions' }
        """], env={**os.environ, "NAO_KEY_CHECK_PATH": str(seed)}, check=True)
    elif seed.stat().st_mode & 0o077:
        raise ValueError("group or other permissions on signing seed")
    if seed.stat().st_size != 45 or not seed.read_bytes().startswith(b"ML-DSA-44-v1\0"):
        raise ValueError("key generation did not write an ML-DSA-44-v1 key file")
    print(f"Verified {nao.name}: profiles, pinned archives, 37 graded cases, correction impact, replay and key generation")


def cargo_target_directory():
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"], cwd=ROOT
    )
    return Path(json.loads(metadata)["target_directory"])


def reject_study_code(data):
    for marker in (b"Trial investigators", b"fixture_key", b"Households on the survey roster",
                   b"MS Alder", b"Least element of a finite set", b"sample-reports", b"raw-change-above",
                   b"add_adjudicated_archive", b"pub mod fixture", b"ArchiveCommand::Trial",
                   b"independent-custody", b"non-rider-coverage", b"restricted-theorem"):
        if marker in data:
            raise ValueError(f"release contains test material: {marker!r}")


def check_source_package(package, name, version):
    for member in package.getmembers():
        relative = Path(member.name).relative_to(name)
        if (relative.parts[0] in ("tests", "tools", "examples", "benches")
                or relative.suffix == ".nao" or "fixture" in relative.parts or relative.name == "fixture.rs"):
            raise ValueError(f"test input in crate: {relative}")
        if relative.suffix in (".rs", ".toml", ".json", ".txt"):
            with package.extractfile(member) as file:
                reject_study_code(file.read())
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        package.extractall(root, filter="data")
        source = root / name
        # Packed sources have normalized timestamps. A shared target can reuse
        # an executable or tests from a different crate with the same version.
        manifest = ["--manifest-path", source / "Cargo.toml"]
        for args in (
            ["build", "--no-default-features", "--lib", *manifest],
            ["test", "--lib", *manifest],
            ["install", "--path", source, "--root", root],
        ):
            subprocess.run(["cargo", *args, "--locked", "--target-dir", root / "target"], cwd=ROOT, check=True)
        verify(root / "bin" / ("nao.exe" if os.name == "nt" else "nao"), source, version)


def source_package():
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        version = tomllib.load(manifest)["package"]["version"]
    name = f"naome-protocol-{version}"
    archive = cargo_target_directory() / "package" / f"{name}.crate"
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    with tarfile.open(archive, "r:gz") as package:
        with package.extractfile(f"{name}/.cargo_vcs_info.json") as info:
            git = json.load(info)["git"]
        if git.get("sha1") != commit or git.get("dirty"):
            raise ValueError(f"source package does not match clean checkout {commit}")

        def read_packaged(path):
            with package.extractfile(f"{name}/{path}") as member:
                return member.read()

        verify_readme_targets(read_packaged)
        check_source_package(package, name, version)
    output = cargo_target_directory() / "source-distribution"
    output.mkdir(parents=True, exist_ok=True)
    shutil.copy2(archive, output)
    shutil.copy2(ROOT / "spec/research-evidence-protocol.pdf", output)
    print(f"Staged {archive.name} from {commit}")


def package(target):
    rust_version = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    host = next(line.removeprefix("host: ") for line in rust_version.splitlines()
                if line.startswith("host: "))
    if host != target:
        raise ValueError(f"expected a native {target} runner, found {host}")
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        metadata = tomllib.load(manifest)["package"]
    version = metadata["version"]
    name = "nao.exe" if os.name == "nt" else "nao"
    archive_format = "zip" if os.name == "nt" else "gztar"
    build_directory = cargo_target_directory() / os.environ.get("CARGO_BUILD_TARGET", "")
    output = cargo_target_directory() / "distribution"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nao-release-") as temporary:
        root = Path(temporary)
        staging = root / "staging"
        staging.mkdir()
        shutil.copy2(build_directory / "release" / name, staging)
        for path in [ROOT / "LICENSE", ROOT / "README.md"]:
            shutil.copy2(path, staging)
        for pattern in metadata["include"]:
            if pattern.startswith("spec/"):
                for path in ROOT.glob(pattern):
                    destination = staging / path.relative_to(ROOT)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, destination)

        package_path = Path(shutil.make_archive(
            str(root / f"nao-v{version}-{target}"), archive_format, root_dir=staging
        ))
        unpacked = root / "Test workspace µ"
        if archive_format == "gztar":
            shutil.unpack_archive(package_path, unpacked, filter="data")
        else:
            shutil.unpack_archive(package_path, unpacked)
        nao = unpacked / name
        files = {path.relative_to(unpacked).as_posix() for path in unpacked.rglob("*") if path.is_file()}
        index = json.loads((ROOT / "spec/protocol.json").read_bytes())
        allowed = {name, "README.md", "LICENSE", "spec/protocol.json",
                   "spec/research-evidence-protocol.tex", "spec/research-evidence-protocol.pdf"}
        allowed.update("spec/" + key for key in index["resources"])
        allowed.update("spec/" + module["path"] for module in index["modules"].values())
        if files != allowed:
            raise ValueError(f"unexpected native contents: {files ^ allowed}")
        verify(nao, unpacked, version)
        with package_path.open("rb") as contents:
            digest = hashlib.file_digest(contents, "sha256").hexdigest()
        (output / f"{package_path.name}.sha256").write_bytes(
            f"{digest}  {package_path.name}\n".encode("ascii")
        )
        shutil.copy2(package_path, output)
        print(f"Staged {package_path.name} ({digest})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    platform = parser.add_mutually_exclusive_group(required=True)
    platform.add_argument("target", nargs="?")
    platform.add_argument("--source", action="store_true")
    args = parser.parse_args()
    if args.source:
        source_package()
    else:
        package(args.target)
