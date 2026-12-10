"""Enumerate external uses from workflow YAML and referenced local composite actions."""

import base64
from pathlib import PurePosixPath
import re


def action_references(paths, read, *, source="checkout"):
    try:
        import yaml
    except ImportError as error:
        raise ValueError("Install tools/ci/requirements-policy.txt in the policy audit's Python environment") from error

    class WorkflowLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            # Job identifiers are strings even when YAML 1.1 would interpret them as booleans.
            # Keep SafeLoader's type checks for values, including uses and steps.
            self.flatten_mapping(node)
            return {self.construct_scalar(key): self.construct_object(value, deep=deep) for key, value in node.value}

    actions, visited = set(), set()

    def require(value, kind, location):
        if not isinstance(value, kind) or not value:
            raise ValueError(f"{location}: expected a nonempty {kind.__name__}")
        return value

    def parse(path, content):
        if content is None:
            raise ValueError(f"Cannot read {path}")
        try:
            return require(yaml.load(content, Loader=WorkflowLoader), dict, path)
        except yaml.YAMLError as error:
            raise ValueError(f"Invalid YAML in {path}: {error}") from error

    def steps(items, location):
        for index, step in enumerate(require(items, list, location)):
            where = f"{location}[{index}]"
            if "uses" not in require(step, dict, where):
                continue
            ref = require(step["uses"], str, f"{where}.uses")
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
                    runs = require(parse(path, content).get("runs"), dict, f"{path}: runs")
                    if require(runs.get("using"), str, f"{path}: runs.using") == "composite":
                        steps(runs.get("steps"), f"{path}: runs.steps")
                    break
            else:
                raise ValueError(f"Cannot inspect local action: {ref}")

    workflows = {p for p in paths if PurePosixPath(p).parent == PurePosixPath(".github/workflows")
                 and PurePosixPath(p).suffix in (".yml", ".yaml")}
    if not workflows:
        raise ValueError("No workflow files to audit")
    for path in sorted(workflows):
        jobs = require(parse(path, read(path)).get("jobs"), dict, f"{path}: jobs")
        for name, job in jobs.items():
            where = f"{path}: jobs.{name}"
            if "uses" in require(job, dict, where):
                if "steps" in job:
                    raise ValueError(f"{where}: a reusable workflow job cannot define steps")
                ref = require(job["uses"], str, f"{where}.uses")
                if ref.startswith("./"):
                    if ref[2:] not in workflows:
                        raise ValueError(f"{source}: {where}.uses: local workflow not found: {ref}")
                else:
                    actions.add(ref)
            else:
                steps(job.get("steps"), f"{where}.steps")
    return actions


def allowlist(selection, references):
    patterns = set(selection.get("patterns_allowed") or [])
    # Name a single action or reusable workflow. Only the revision may be wildcarded.
    named_action = r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@(?:\*|[0-9a-f]{40})"
    explicit = (selection.get("github_owned_allowed") is False and selection.get("verified_allowed") is False
                and bool(patterns) and all(re.fullmatch(named_action, p) for p in patterns))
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
    main = action_references(blobs, upstream_read, source="main")
    return allowlist(selection, {"main": main, "checkout": checkout})
