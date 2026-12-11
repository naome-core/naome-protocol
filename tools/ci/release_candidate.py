"""Prepare a release from qualified files. Only the approved main job may publish it."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
REPO = "naome-core/naome-protocol"
WEB = f"https://github.com/{REPO}"
PAPER = "research-evidence-protocol.pdf"
MAX_MANIFEST_BYTES = 64 * 1024
MAX_NOTES_BYTES = 256 * 1024
MAX_CANDIDATE_BYTES = 64 * 1024 * 1024
# Allow room for ZIP headers and compression overhead around a full-size candidate.
MAX_ZIP_BYTES = MAX_CANDIDATE_BYTES + 1024 * 1024
TARGETS = {
    "aarch64-apple-darwin": ("macOS ARM64", ".tar.gz"),
    "x86_64-unknown-linux-gnu": ("Linux x86-64", ".tar.gz"),
    "x86_64-pc-windows-msvc": ("Windows x86-64", ".zip"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def api(path, *, token=None, paginate=False):
    env = None if token is None else {**os.environ, "GH_TOKEN": token}
    flags = ["--paginate", "--slurp"] if paginate else []
    data = json.loads(subprocess.check_output(["gh", "api", *flags, f"repos/{REPO}/{path}"], env=env))
    return [item for page in data for item in page] if paginate else data


def version(tag):
    require(re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag), f"Invalid stable tag: {tag}")
    return tuple(map(int, tag[1:].split(".")))


def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def previous_release(tag, published, reachable):
    candidates = [t for t in set(published) & set(reachable)
                  if re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", t) and version(t) < version(tag)]
    require(candidates, "No earlier stable release in this commit's history")
    return max(candidates, key=version)


def downloads(tag):
    """The public files and the CI artifact that owns each one."""
    files = []
    for target, (label, ext) in TARGETS.items():
        name = f"nao-{tag}-{target}{ext}"
        files.append((label, "nao-" + target, name, name + ".sha256"))
    files.extend([("Rust source package", "nao-source", f"naome-protocol-{tag[1:]}.crate", None),
                  ("Protocol whitepaper", "nao-source", PAPER, None)])
    return files


def names(tag):
    return {f for _, _, name, sidecar in downloads(tag) for f in (name, sidecar) if f}


def check_candidate_sizes(sizes):
    require(sizes["candidate.json"] <= MAX_MANIFEST_BYTES, f"Manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    require(sizes["release-notes.md"] <= MAX_NOTES_BYTES, f"Release notes exceed {MAX_NOTES_BYTES} bytes")
    require(sum(sizes.values()) <= MAX_CANDIDATE_BYTES, f"Unpacked candidate exceeds {MAX_CANDIDATE_BYTES} bytes")


def prepare(packages, output, tag, previous, commit, run_id, editorial):
    require(version(tag) > version(previous), f"{tag} must follow {previous}")
    require(run_id.isascii() and run_id.isdecimal() and int(run_id) > 0, "Invalid qualification run ID")
    files = downloads(tag)
    expected = {f"{owner}/{f}" for _, owner, name, sidecar in files for f in (name, sidecar) if f}
    actual = {p.relative_to(packages).as_posix() for p in packages.rglob("*") if not p.is_dir()}
    require(actual == expected, f"Unexpected qualified files: {sorted(actual ^ expected)}")
    base = f"{WEB}/releases/download/{tag}"
    rows = []
    for label, owner, name, sidecar in files:
        path = packages / owner / name
        digest = sha256(path)
        if sidecar:
            require((path.parent / sidecar).read_text().split() == [digest, name], f"Invalid checksum for {name}")
        elif name.endswith(".crate"):
            prefix = name.removesuffix(".crate")
            with tarfile.open(path, "r:gz") as archive:
                info = json.load(archive.extractfile(f"{prefix}/.cargo_vcs_info.json"))["git"]
                require(info.get("sha1") == commit and not info.get("dirty"), "Crate does not identify the qualified commit")
                pdf = archive.extractfile(f"{prefix}/spec/{PAPER}").read()
                require(pdf == (path.parent / PAPER).read_bytes(), "Crate and standalone whitepapers differ")
        checksum_link = f" · [checksum file]({base}/{sidecar})" if sidecar else ""
        rows.append(f"| [{label}]({base}/{name}) | `{digest}`{checksum_link} |")
    footer = "\n".join(["### Downloads and SHA-256 checksums", "", "| Download | SHA-256 |", "| --- | --- |", *rows, "",
                        f"[Getting started]({WEB}/blob/{tag}/README.md) · "
                        f"[Changes since {previous}]({WEB}/compare/{previous}...{tag}) · "
                        f"[Release qualification]({WEB}/actions/runs/{run_id})"])
    notes = (editorial.rstrip() + "\n\n" + footer + "\n").encode()
    assets = sorted((packages / rel for rel in expected), key=lambda p: p.name)
    manifest = candidate_manifest(assets, notes, tag, previous, commit, run_id)
    encoded = (json.dumps(manifest, indent=2) + "\n").encode()
    check_candidate_sizes({p.name: p.stat().st_size for p in assets} |
                          {"candidate.json": len(encoded), "release-notes.md": len(notes)})
    (output / "assets").mkdir(parents=True, exist_ok=False)
    for path in assets:
        shutil.copyfile(path, output / "assets" / path.name)
    (output / "release-notes.md").write_bytes(notes)
    (output / "candidate.json").write_bytes(encoded)


def candidate_manifest(assets, notes, tag, previous, commit, run_id):
    return dict(repository=REPO, tag=tag, previous_tag=previous, commit=commit, workflow_run_id=run_id,
                notes_sha256=hashlib.sha256(notes).hexdigest(), assets={p.name: sha256(p) for p in assets})


def inspect_candidate(candidate, tag, previous, commit, run_id):
    require(version(tag) > version(previous), "Invalid version order")
    require(re.fullmatch(r"[a-f0-9]{40}", commit) and re.fullmatch(r"[1-9][0-9]*", run_id), "Invalid commit or run ID")
    assets = sorted((candidate / "assets").iterdir())
    require({p.name for p in assets} == names(tag) and all(p.is_file() for p in assets), "Wrong release files")
    manifest = json.loads((candidate / "candidate.json").read_text())
    require(manifest == candidate_manifest(assets, (candidate / "release-notes.md").read_bytes(), tag, previous, commit, run_id),
            "Candidate manifest does not match the approved run, commit, notes and assets")
    return manifest


def unpack_artifact(directory, artifact_id, digest, run_id, archive=None):
    """Verify the exact GitHub ZIP before reading or extracting any candidate files."""
    require(re.fullmatch(r"[1-9][0-9]*", artifact_id) and re.fullmatch(r"[a-f0-9]{64}", digest),
            "Invalid artifact ID or SHA-256")
    endpoint = f"actions/artifacts/{artifact_id}"
    metadata = api(endpoint)
    require(str(metadata["id"]) == artifact_id and metadata["name"] == "release-candidate"
            and str(metadata["workflow_run"]["id"]) == run_id and metadata["digest"] == "sha256:" + digest,
            "Artifact does not match the qualification run, ID and SHA-256")
    require(metadata["size_in_bytes"] <= MAX_ZIP_BYTES, f"Candidate ZIP exceeds {MAX_ZIP_BYTES} bytes")
    if archive is None:
        archive = directory / "candidate.zip"
        with archive.open("xb") as file:
            subprocess.run(["gh", "api", f"repos/{REPO}/{endpoint}/zip"], stdout=file, check=True)
    candidate = directory / "candidate"
    with archive.open("rb") as file:
        require(os.fstat(file.fileno()).st_size <= MAX_ZIP_BYTES, f"Candidate ZIP exceeds {MAX_ZIP_BYTES} bytes")
        require(hashlib.file_digest(file, "sha256").hexdigest() == digest, "Downloaded artifact SHA-256 differs")
        file.seek(0)
        with zipfile.ZipFile(file) as zipped:
            entries = zipped.infolist()
            sizes = {entry.filename: entry.file_size for entry in entries}
            require(len(entries) == len(sizes), "Duplicate candidate ZIP members")
            check_candidate_sizes(sizes)
            require(not any(entry.flag_bits & 1 for entry in entries), "Encrypted candidate ZIP members are not supported")
            require(all(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for entry in entries),
                    "Candidate ZIP members must be stored or deflated")
            with zipped.open("candidate.json") as source:
                tag = json.loads(source.read(MAX_MANIFEST_BYTES))["tag"]
            version(tag)
            expected = {"candidate.json", "release-notes.md"} | {"assets/" + name for name in names(tag)}
            require(set(sizes) - {"assets/"} == expected, "Wrong candidate ZIP members")
            (candidate / "assets").mkdir(parents=True)
            for name in sorted(expected):
                with zipped.open(name) as source, (candidate / name).open("xb") as dest:
                    shutil.copyfileobj(source, dest)
    return candidate


def check_approval(env, commit, reviews, runs):
    require(env.get("GITHUB_REPOSITORY") == REPO and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_REF") == "refs/heads/main" and env.get("GITHUB_SHA") == commit,
            "Publication requires the dispatched commit on main")
    require(any(r["state"].lower() == "approved" and any(e["name"] == "protocol-release" for e in r["environments"])
                for r in reviews), "Missing recorded protocol-release approval")
    require(any(r["event"] == "push" and r["head_branch"] == "main" and r["head_sha"] == commit
                and r["conclusion"] == "success" for r in runs), "Main CI has not passed for the qualified commit")


def verify_published(release, tag, notes, digests, tagged_commit, commit):
    require(release["tag_name"] == tag and not release["draft"] and not release["prerelease"]
            and release["immutable"] and tagged_commit == commit, "Published release or tag does not match the candidate")
    require(release["body"].encode() == notes, "Published notes differ from the approved notes")
    actual = {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded"}
    require(actual == digests and len(release["assets"]) == len(digests), "Published asset digests differ")


class DraftConflict(ValueError):
    def __init__(self, release_id, tag, problem):
        super().__init__(problem)
        self.details = dict(status="draft_conflict", next_action="reconcile_draft_with_approved_candidate_and_retry",
                            release_id=release_id, keep_tag=tag, problem=problem)


def missing_draft_assets(draft, tag, body, digests):
    if (draft["draft"] is not True or draft["tag_name"] != tag or draft["prerelease"] is not False
            or draft["name"] != f"nao {tag}" or draft["body"] != body.decode("utf-8")):
        raise DraftConflict(draft["id"], tag, "Release metadata differs from the approved draft")
    missing = set(digests)
    for asset in draft["assets"]:
        name = asset["name"]
        if name not in missing or asset["state"] != "uploaded" or asset.get("digest") != digests[name]:
            raise DraftConflict(draft["id"], tag, f"Unexpected, incomplete or mismatched asset: {name}")
        missing.remove(name)
    return sorted(missing)


def check_publish_target(tag, previous, commit, policy_token):
    require(api("releases/latest")["tag_name"] == previous, "Previous stable release changed")
    require(any(r["ref"] == f"refs/tags/{tag}" for r in api(f"git/matching-refs/tags/{tag}")),
            "A release operator must create the protected tag at the qualified commit before approval")
    require(api(f"commits/refs/tags/{tag}")["sha"] == commit, "Protected tag points to another commit")
    require(policy_token, "Set PROTOCOL_RELEASE_POLICY_TOKEN in the protocol-release environment to read the immutable release setting")
    require(api("immutable-releases", token=policy_token).get("enabled") is True,
            "Repository release immutability must be enabled before publishing")


def publish(candidate, tag, previous, commit, run_id, *, policy_token):
    check_approval(os.environ, commit, api(f"actions/runs/{run_id}/approvals"),
                   api(f"actions/workflows/ci.yml/runs?event=push&branch=main&head_sha={commit}&per_page=1")["workflow_runs"])
    manifest = inspect_candidate(candidate, tag, previous, commit, run_id)
    assets = [candidate / "assets" / name for name in sorted(manifest["assets"])]
    notes = candidate / "release-notes.md"
    body = notes.read_bytes()
    digests = {name: "sha256:" + digest for name, digest in manifest["assets"].items()}
    # The publisher's contents-write token can list drafts as well as published releases.
    matches = [r for r in api("releases?per_page=100", paginate=True) if r["tag_name"] == tag]
    require(len(matches) <= 1, f"Resolve ambiguous release records for {tag} without changing the tag")
    if not matches or matches[0]["draft"]:
        check_publish_target(tag, previous, commit, policy_token)
        if not matches:
            subprocess.run(["gh", "release", "create", tag, *assets, "--repo", REPO, "--verify-tag",
                            "--title", f"nao {tag}", "--notes-file", notes, "--latest"], check=True)
        else:
            release_id = matches[0]["id"]
            endpoint = f"releases/{release_id}"
            missing = missing_draft_assets(api(endpoint), tag, body, digests)
            for name in missing:
                # All names come from the approved, fixed release inventory.
                asset = candidate / "assets" / name
                url = f"https://uploads.github.com/repos/{REPO}/{endpoint}/assets?name={name}"
                subprocess.run(["gh", "api", "--method", "POST", url, "--input", asset,
                                "-H", "Content-Type: application/octet-stream", "-H", f"Content-Length: {asset.stat().st_size}",
                                "--silent"], check=True)
            check_publish_target(tag, previous, commit, policy_token)
            remaining = missing_draft_assets(api(endpoint), tag, body, digests)
            if remaining:
                raise DraftConflict(release_id, tag, f"Missing assets after upload: {', '.join(remaining)}")
            subprocess.run(["gh", "api", "--method", "PATCH", f"repos/{REPO}/{endpoint}",
                            "-F", "draft=false", "-f", "make_latest=true", "--silent"], check=True)
    verify_published(api(f"releases/tags/{tag}"), tag, body, digests, api(f"commits/refs/tags/{tag}")["sha"], commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("previous")
    build = commands.add_parser("prepare")
    build.add_argument("packages", type=Path)
    build.add_argument("candidate", type=Path)
    build.add_argument("previous")
    publication = commands.add_parser("publish")
    publication.add_argument("previous")
    review = commands.add_parser("inspect", help="Verify the exact candidate ZIP identified by qualification",
        description=(f"Verify a stored or deflated candidate ZIP of at most {MAX_ZIP_BYTES} bytes "
                     f"({MAX_CANDIDATE_BYTES} bytes unpacked). The manifest is limited to {MAX_MANIFEST_BYTES} bytes "
                     f"and the release notes to {MAX_NOTES_BYTES} bytes."))
    for sub in (publication, review):
        sub.add_argument("--artifact-id", required=True)
        sub.add_argument("--sha256", required=True, help="Artifact ZIP digest from the qualification summary")
    review.add_argument("--archive", type=Path, help="Verify an existing ZIP instead of downloading by artifact ID")
    review.add_argument("--commit", required=True)
    review.add_argument("--run", required=True)
    args = parser.parse_args()
    # Pass the administration-read credential only to the settings request.
    policy_token = os.environ.pop("PROTOCOL_RELEASE_POLICY_TOKEN", None)
    if args.command == "inspect":
        try:
            with tempfile.TemporaryDirectory() as tmp:
                candidate = unpack_artifact(Path(tmp), args.artifact_id, args.sha256, args.run, args.archive)
                manifest = json.loads((candidate / "candidate.json").read_text())
                result = inspect_candidate(candidate, manifest["tag"], manifest["previous_tag"], args.commit, args.run)
                print(json.dumps(dict(status="verified", next_action="review_release_notes", artifact_id=args.artifact_id,
                                      artifact_sha256=args.sha256, candidate=result,
                                      release_notes=(candidate / "release-notes.md").read_text(encoding="utf-8")), indent=2))
        except (OSError, EOFError, KeyError, TypeError, ValueError, zipfile.BadZipFile, zlib.error, subprocess.CalledProcessError) as error:
            print(json.dumps(dict(status="invalid_candidate", next_action="inspect_qualification", error=str(error))))
            sys.exit(1)
        return
    tag = "v" + tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    if args.command == "previous":
        released = subprocess.check_output(["gh", "api", "--paginate", f"repos/{REPO}/releases?per_page=100",
                                            "--jq", ".[] | select(.draft == false and .prerelease == false) | .tag_name"], text=True)
        print(previous_release(tag, released.splitlines(), git("tag", "--merged", "HEAD").splitlines()))
        return
    commit = git("rev-parse", "HEAD")
    run_id = os.environ["GITHUB_RUN_ID"]
    if args.command == "prepare":
        version(args.previous)
        git("merge-base", "--is-ancestor", args.previous, commit)
        editorial = subprocess.check_output([sys.executable, ROOT / "tools/ci/release_notes.py"], text=True)
        prepare(args.packages, args.candidate, tag, args.previous, commit, run_id, editorial)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            candidate = unpack_artifact(Path(tmp), args.artifact_id, args.sha256, run_id)
            try:
                publish(candidate, tag, args.previous, commit, run_id, policy_token=policy_token)
            except DraftConflict as error:
                print(json.dumps(error.details))
                sys.exit(1)


if __name__ == "__main__":
    main()
