"""Exercise two implementations over public interfaces in disposable archives."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from specification import compact, identifier


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
IMPLEMENTATION = HERE / "independent"
SPEC = ROOT / "spec/protocol.json"
sys.path.insert(0, str(IMPLEMENTATION))
from assessment import Horizon, replay
from custody import Archive
from exchange import Receiver, complete_transfer, receive_proof
from wire import Protocol, require


def independent(program, work, *args):
    # Give the standalone programs only their Python files and a pinned edition.
    # Their input directory is separate from the reference suite and archives.
    with tempfile.TemporaryDirectory() as isolated:
        root = Path(isolated)
        for path in IMPLEMENTATION.glob("*.py"):
            (root / path.name).write_bytes(path.read_bytes())
        raw = SPEC.read_bytes()
        pin = hashlib.sha256(raw).hexdigest()
        index = json.loads(raw)
        paths = set(index["resources"]) | {m["path"] for m in index["modules"].values()}
        for path in paths:
            target = (root / "spec" / path).resolve()
            require(target.is_relative_to((root / "spec").resolve()), "external resource")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((SPEC.parent / path).read_bytes())
        spec = root / "spec/protocol.json"
        spec.write_bytes(raw)
        subprocess.run(
            [sys.executable, "-E", "-B", root / program, "--spec", spec, "--sha256", pin, *args],
            cwd=work, check=True, timeout=180,
        )


def invoke(nao, work, db, *args, data=None, reject=False):
    result = subprocess.run(
        [nao, "--db", db, *args], input=data, capture_output=True, timeout=120,
        cwd=work, env={k: v for k, v in os.environ.items() if k != "NAO_ARCHIVE"},
    )
    if reject:
        require(result.returncode == 1, f"expected rejection of {args}")
        return json.loads(result.stderr)
    if result.returncode:
        raise ValueError(f"{args}: {result.stderr.decode()}")
    return json.loads(result.stdout) if result.stdout else None


def transfer(kind, head, path):
    return {
        "bundle": ("import", path, "--trust-sender"),
        "stream": ("import", path, "--stream", "--trust-sender"),
        "page": ("import", path, "--expected-head", head),
        "proof": ("import", path, "--member-head", head),
        "frame": ("custody", "import-step", head, path),
    }[kind]


def exchange(p, study, work, call):
    head = study["head"]
    for kind in ("bundle", "stream", "proof"):
        result = call(kind, *transfer(kind, head, work / study[kind]))
        require(result["head"] == head, kind)
    for i, path in enumerate(study["pages"]):
        args = transfer("page", head, work / path)
        result = call("page", *args)
        require(result["head"] == head and result["complete"] == (i + 1 == len(study["pages"])), path)
        if i == 0 and not result["complete"]:
            retry = call("page", *args)
            require(retry["continuation"] == result["continuation"], "retry advanced the cursor")
    for frame in study["frames"]:
        result = call("frame", *transfer("frame", head, work / frame["path"]))
        require(result["head"] == frame["head"], frame["path"])

    # Reverse direction. The receiver uses its own indexes and page verifier.
    call("frame", "custody", "share", head)
    archive = Archive(p, study["source"])
    for frame in study["frames"]:
        path = work / (frame["path"] + ".back")
        tail = ["--after", frame["cursor"]] if frame["cursor"] else []
        call("frame", "custody", "export-step", head, path, *tail)
        raw = path.read_bytes()
        require(archive.receive(raw, head) == frame["head"], "independent frame import")
        require(raw == (work / frame["path"]).read_bytes(), "non-identical delta")
    for kind, option in (("bundle", "--trusted-bundle"), ("stream", "--stream")):
        path = work / (study[kind] + ".back")
        call("frame", "export", head, path, option)
        doc = complete_transfer(p, path.read_bytes(), trusted=True, streaming=kind == "stream")
        require(doc["head"] == head and {x["id"]: x for x in doc["packets"]} == archive.entries, kind)
    path = work / (study["proof"] + ".back")
    members = json.loads((work / study["proof"]).read_bytes())["members"]
    call("frame", "export", head, path, *(arg for item in members for arg in ("--member", item)))
    proved = receive_proof(p, path.read_bytes(), head)
    require(all(proved[m] == archive.entries[m] for m in members), "member disclosure")
    receiver = Receiver(p, head)
    for i in range(len(archive.entries) + 1):
        path = work / study["name"] / f"return-{i}"
        tail = ["--after", receiver.after] if receiver.after else []
        call("frame", "export", head, path, "--limit", "11", *tail)
        receiver.accept(path.read_bytes())
        if receiver.done:
            break
    require(receiver.done and receiver.packets == archive.entries, "page reconstruction")
    return Horizon(archive)


def assessments(p, study, work, call, horizon):
    head = study["head"]
    if partial := study.get("partial"):
        imported = call("partial", *transfer("bundle", head, work / partial["path"]))
        require(imported["head"] == head, "partial horizon")
        for case in partial["cases"]:
            report = call("partial", "assess", head, "-", data=compact(case["query"]))
            require(report["receipt"] == case["receipt"], "notice classification")
            call("partial", "replay", report["id"], "--require-match")
    for case in study.get("rejections", []):
        err = call("frame", "assess", head, "-", data=compact(case["query"]), reject=True)
        require(err["code"] == case["error"], "rejection code")
    for case in study["cases"]:
        label = case["name"]
        if previous := case["reassessed_from"]:
            report = call("frame", "reassess", previous, "--head", head)
        else:
            report = call("frame", "assess", head, "-", data=compact(case["query"]))
        require(report["receipt"] == case["receipt"] and report["id"] == case["id"], label)
        result = call("frame", "replay", report["id"], "--require-match")
        require(result["matches"] and result["replayed"] == case["receipt"], label)

    if not study["cases"]:
        return
    saved = call("frame", "snapshot", "receipts")
    for i, case in enumerate(study["cases"]):
        path = work / study["name"] / f"receipt-{i}"
        call("frame", "resolve", saved, case["id"], path)
        raw = path.read_bytes()
        require(raw.hex() == case["hex"], f"receipt bytes: {case['name']}")
        packet = dict(id=case["id"], access=case["access"], hex=raw.hex())
        require(replay({head: horizon}, p, packet), f"independent replay: {case['name']}")
        if case["name"] == "exact-byte-limit":
            # Display equivalence is insufficient for a native transcript.
            doc = p.document(raw)
            doc["fields"]["original_transcript"]["open_tasks"][0]["message"] += "."
            changed = call("frame", "put", "-", "--access", case["access"], data=compact(doc))
            require(not call("frame", "replay", changed)["matches"], "modified task replayed")


def blind_suite(nao, work):
    invoke(nao, work, "trial.db", "trial", "trial")
    suite = work / "trial/conformance"
    catalogue = (suite / "cases.json").read_bytes()
    cases = json.loads(catalogue)
    # Give the solver anonymous cases and only the corresponding input packets.
    # No adjudications, expected receipts or archive handles cross this boundary.
    with tempfile.TemporaryDirectory() as blank:
        inputs = Path(blank)
        aliases = {str(i): key for i, key in enumerate(sorted(cases))}
        packets = {}
        queries = {}
        for alias, key in aliases.items():
            case = cases[key]
            name = case["packet"]
            if name not in packets:
                packet = (suite / name).read_bytes()
                packets[name] = identifier(packet)
                (inputs / packets[name][4:]).write_bytes(packet)
            queries[alias] = dict(case, family="blind", packet=packets[name][4:])
        (inputs / "cases.json").write_bytes(compact(queries))
        independent("solve.py", inputs, "--trusted-sender", "--cases", "cases.json",
                    "--packets", ".", "--out", "submission.json")
        answers = json.loads((inputs / "submission.json").read_bytes())
        require(answers.keys() == aliases.keys(), "incomplete independent answer set")
    submitted = {key: answers[a] for a, key in aliases.items()}
    suite_id = identifier(compact([
        "REP-conformance-suite", identifier(catalogue), identifier((suite / "evidence.json").read_bytes()),
        dict(sorted(packets.items())),
    ]))
    grade = invoke(nao, work, "trial.db", "grade", suite, "-", "--expected-suite", suite_id,
                   data=compact(submitted))
    require(grade["correct"] == grade["total"] == len(cases) > 0, "blind grade")
    native = invoke(nao, work, "trial.db", "suite", suite)
    mismatches = [key for key, value in submitted.items()
                  if json.dumps(value, sort_keys=True) != json.dumps(native[key], sort_keys=True)]
    require(not mismatches, f"native transcripts differ: {mismatches}")
    print(f"Verified {len(cases)} blind submissions against the key and complete native transcripts")


def verify(nao, work):
    p = Protocol(SPEC)
    independent("run.py", work, "--out", work)
    index = json.loads((work / "index.json").read_bytes())
    for case in index["invalid"]:
        args = transfer(case["format"], case["head"], work / case["path"])
        invoke(nao, work, "reject.db", *args, reject=True)
    count = 0
    for study in index["studies"]:
        def call(db, *args, **kwargs):
            return invoke(nao, work, f"{study['name']}-{db}.db", *args, **kwargs)

        horizon = exchange(p, study, work, call)
        assessments(p, study, work, call, horizon)
        count += len(study["cases"]) + len(study.get("partial", {}).get("cases", []))
    require(count > 0 and index["invalid"], "empty interoperability corpus")
    print(f"Verified {len(index['studies'])} independent archives, {count} receipts and "
          f"{len(index['invalid'])} malformed transfers")
    blind_suite(nao, work)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temporary:
        verify(Path(sys.argv[1]).resolve(), Path(temporary))
