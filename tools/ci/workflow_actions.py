"""Enumerate external uses from workflow YAML and referenced local composite actions."""

import base64
from pathlib import PurePosixPath
import re


def action_references(paths, read):
    try:
        import yaml
    except ImportError as error:
        raise ValueError("Install tools/ci/requirements-policy.txt in the policy audit's Python environment") from error

    actions, visited = set(), set()

    def parse(path, content):
        try:
            return yaml.safe_load(content)
        except yaml.YAMLError as error:
            raise ValueError(f"Invalid YAML in {path}: {error}") from error

    def steps(items):
        for step in items:
            ref = step.get("uses")
            if ref is None:
                continue
            if not ref.startswith("./"):
                actions.add(ref)
                continue
            folder = PurePosixPath(ref)
            if ".." in folder.parts:
                raise ValueError(f"Local action outside repository: {ref}")
            if folder in visited:
                continue
            visited.add(folder)
            for name in ("action.yml", "action.yaml"):
                path = (folder / name).as_posix()
                content = read(path)
                if content is not None:
                    runs = parse(path, content)["runs"]
                    if runs["using"] == "composite":
                        steps(runs["steps"])
                    break
            else:
                raise ValueError(f"Cannot inspect local action: {ref}")

    workflows = sorted(p for p in paths if PurePosixPath(p).parent == PurePosixPath(".github/workflows")
                       and PurePosixPath(p).suffix in (".yml", ".yaml"))
    if not workflows:
        raise ValueError("No workflow files to audit")
    for path in workflows:
        for job in parse(path, read(path))["jobs"].values():
            # Local reusable workflows are themselves included in the directory scan.
            if "uses" in job and not job["uses"].startswith("./"):
                actions.add(job["uses"])
            steps(job.get("steps", []))
    return actions


def allowlist(selection, references):
    patterns = set(selection.get("patterns_allowed") or [])
    explicit = (selection.get("github_owned_allowed") is False and selection.get("verified_allowed") is False
                and bool(patterns) and all(re.fullmatch(r"actions/[a-z0-9-]+@(?:\*|[0-9a-f]{40})", p) for p in patterns))
    def allowed(ref):
        return ref in patterns or f"{ref.rpartition('@')[0]}@*" in patterns

    missing = {source: sorted(ref for ref in refs if not allowed(ref)) for source, refs in references.items()}
    unpinned = {source: sorted(ref for ref in refs if not re.fullmatch(r"[a-f0-9]{40}", ref.rpartition("@")[2]))
                for source, refs in references.items()}
    return explicit and not any(missing.values()), missing, unpinned


def audit_actions(api, root, selection):
    def local_read(name):
        path = (root / name).resolve()
        if not path.is_relative_to(root):
            raise ValueError(f"Workflow dependency outside repository: {name}")
        return path.read_bytes() if path.is_file() else None

    paths = (p.relative_to(root).as_posix() for p in (root / ".github/workflows").iterdir() if p.is_file())
    checkout = action_references(paths, local_read)
    # Read blobs from one upstream tree even if main advances during the audit.
    tree = api("/git/trees/main?recursive=1")
    if tree["truncated"]:
        raise ValueError("Cannot audit an incomplete main tree")
    blobs = {e["path"]: e["sha"] for e in tree["tree"] if e["type"] == "blob"}
    def upstream_read(name):
        if name in blobs:
            return base64.b64decode(api("/git/blobs/" + blobs[name])["content"])
        return None
    main = action_references(blobs, upstream_read)
    return allowlist(selection, {"main": main, "checkout": checkout})
