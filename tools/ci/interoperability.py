"""Exercise two implementations over public interfaces in disposable archives."""

import hashlib
import json
import os
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile

from specification import compact, identifier
from study_inputs import blind_inputs, check_transcripts, generate


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
IMPLEMENTATION = HERE / "independent"
SPEC = ROOT / "spec/protocol.json"
sys.path.insert(0, str(IMPLEMENTATION))
from assessment import Horizon, replay
from archive import inspect, write
from custody import Archive, canonical, entry, manifest
from wire import Protocol, link, require
from solve import solve
from studies import Study
from vectors import rejects
import freedom


def independent(program, work, *args):
    # Give the standalone programs only their Python files and a pinned edition.
    # Their input directory is separate from the reference suite and archives.
    with tempfile.TemporaryDirectory() as isolated:
        root = Path(isolated)
        for path in IMPLEMENTATION.glob("*.py"):
            if program == "solve.py" and path.stem in {"run", "studies", "study_rules", "vectors"}:
                continue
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


def member_args(members):
    return [arg for key in members for arg in ("--member", key)]


def interpretation_selection(p, nao, work):
    study = Study(p, "selection")
    derivation = study.document("derivation", {"facts": {}})
    claim = study.document("claim", {"predicate": study.predicate})
    score = study.document("claim", {"predicate": study.predicate, "score_only": True},
                           [link("judgment", derivation)])
    cases = {}
    for name, edges in [("ordinary", []), ("score", []), ("primary", [link("judgment", derivation)]),
                        ("secondary", [link("synthesis", derivation)]),
                        ("named", [link("synthesis", derivation, "first")])]:
        policy = study.document("policy", {}, edges, scope="research-policy")
        query = dict(target=score if name == "score" else claim, policy=policy, arguments=[], budget=1000)
        cases[name] = dict(family="selections", archive="selections.nao", query=query)
    study.commit()
    for case in cases.values():
        case["head"] = study.archive.head
    directory = work / "selections"
    directory.mkdir()
    write(directory / "selections.nao", study.archive)
    (directory / "cases.json").write_bytes(compact(cases))
    native = invoke(nao, work, "unused.nao", "suite", directory)
    require(native["primary"]["receipt"]["result"] is None and
            native["primary"]["receipt"]["judgment"] == dict(status="open", derivation=derivation),
            "an open judgment cannot yield an ordinary standing")
    require(native["named"]["receipt"]["interpretations"]["first"]["status"] == "open" and
            any(t["key"]["code"] == "synthesis" for t in native["secondary"]["receipt"]["open_tasks"]),
            "lost an open interpretation")
    answers, errors = solve(p, cases, directory)
    require(answers == {k: native[k] for k in ("ordinary", "score")} and
            set(errors) == {"primary", "secondary", "named"} and
            all(e.startswith("NotImplementedError:") for e in errors.values()),
            "the independent ordinary-claim reader must decline unsupported policy selections")


def historical_absence(p, nao, work):
    sample = entry(b"independent later deposit", p.public)
    early = Archive(p, "prior")
    missing = dict(id=sample["id"], access=p.public, position=None, absent=True)
    pin = early.append([None], delta=[missing])
    linked = entry(canonical(p, "Manifest", manifest(p, early.tip)), p.public)
    require(pin == linked["id"], "historical identity")
    later = Archive(p, "later")
    now = later.append([linked, sample], origins=[pin])
    later.history.update(early.history)
    later.pages.update(early.pages)
    source, copy = work / "later.nao", work / "later-copy.nao"
    write(source, later)
    invoke(nao, work, "linked.nao", "merge", source, "--expected-head", now)
    invoke(nao, work, "linked.nao", "extract", now, copy)
    require(inspect(p, source, now)[:2] == inspect(p, copy, now)[:2], "linked history")
    db = sqlite3.connect(source)
    try:
        with db:
            db.execute("DELETE FROM custody_pages WHERE id=?", (early.tip["tree"],))
    finally:
        db.close()
    rejects(inspect, p, source, now)
    invoke(nao, work, "missing-path.nao", "merge", source, "--expected-head", now, reject=True)


def stream_history(p, nao, work):
    history = Archive(p, "history")
    stream = entry(b"stream", p.public)
    def append(blocks):
        items = [entry(data, p.public) for _, data in blocks]
        positions = [dict(stream=stream["id"], block=i) for i, _ in blocks]
        if not history.head:
            items.insert(0, stream)
            positions.insert(0, None)
        delta = [dict(id=item["id"], access=p.public, position=pos) for item, pos in zip(items, positions)]
        return items, delta, history.append(items, delta=delta)

    rejects(append, [(0, b"a"), (0, b"ab")])
    for blocks in [[(0, b"a")], [(0, b"ab")], [(2, b"x"), (0, b"abc")]]:
        parent = history.head
        items, delta, pin = append(blocks)
        for item in items:
            (work / item["data"].decode()).write_bytes(item["data"])
        manifest = [dict(member, file=item["data"].decode()) for member, item in zip(delta, items)]
        args = ["--parent", parent] if parent else []
        result = invoke(nao, work, "stream.nao", "custody", "append", "history", "-", *args,
                        data=compact(manifest))
        require(result["head"] == pin, "positioned block changed the authenticated history")
    rejects(append, [(0, b"abcd")])
    original, copied = work / "blocks.nao", work / "replayed.nao"
    write(original, history)
    db = sqlite3.connect(original)
    try:
        db.executescript("""DROP INDEX archive_seals_lookup;
            CREATE INDEX Archive_Seals_Lookup on archive_seals -- same index
            (source, parents, high_water, /* same order */ withdrawal_serial);""")
    finally:
        db.close()
    invoke(nao, work, "blocks-copy.nao", "merge", original, "--expected-head", pin)
    invoke(nao, work, "stream.nao", "extract", pin, copied)
    require(inspect(p, copied, pin)[:2] == inspect(p, original, pin)[:2], "stream exchange disagrees")


def archives(p, study, work, call):
    head = study["head"]
    directory = work / study["name"]
    source = directory / "study.nao"
    horizon = Horizon.from_file(p, source, head)
    for label, ids in [("study", []), ("reading", study["members"])]:
        path = directory / f"{label}.nao"
        args = ["merge", path, "--expected-head", head, *member_args(ids)]
        before = path.read_bytes()
        admitted, = call(label, *args)
        require(admitted["head"] == head and admitted["point_read"] == bool(ids), "wrong admission")
        require(call(label, *args) == [admitted] and before == path.read_bytes(), "non-idempotent admission")
        copied = directory / f"native-{label}.nao"
        call("study", "extract", head, copied, *member_args(ids))
        original = inspect(p, path, head, ids)
        result = inspect(p, copied, head, ids)
        require(result[:2] == original[:2], "different verified contents")
    return horizon


def assessments(p, study, work, call, horizon):
    head = study["head"]
    if partial := study.get("partial"):
        imported, = call("partial", "merge", work / partial["path"], "--expected-head", head)
        require(imported["head"] == head and partial["omitted"] in imported["gaps"], "partial horizon")
        for case in partial["cases"]:
            report = call("partial", "assess", head, "-", data=compact(case["query"]))
            require(report["receipt"] == case["receipt"], "notice classification")
            call("partial", "replay", report["id"], "--require-match")
    for case in study.get("rejections", []):
        err = call("study", "assess", head, "-", data=compact(case["query"]), reject=True)
        require(err["code"] == case["error"], "rejection code")
    for case in study["cases"]:
        label = case["name"]
        if previous := case["reassessed_from"]:
            report = call("study", "reassess", previous, "--head", head)
        else:
            report = call("study", "assess", head, "-", data=compact(case["query"]))
        require(report["receipt"] == case["receipt"] and report["id"] == case["id"], label)
        result = call("study", "replay", report["id"], "--require-match")
        require(result["matches"] and result["replayed"] == case["receipt"], label)

    if not study["cases"]:
        return
    saved = call("study", "snapshot", "receipts")
    for i, case in enumerate(study["cases"]):
        path = work / study["name"] / f"receipt-{i}"
        call("study", "resolve", saved, case["id"], path)
        raw = path.read_bytes()
        require(raw.hex() == case["receipt_hex"], f"receipt bytes: {case['name']}")
        original = entry(raw, case["access"], 0)
        require(replay({head: horizon}, p, original), f"independent replay: {case['name']}")
        if case["name"] == "exact-byte-limit":
            # Display equivalence is insufficient for a native transcript.
            doc = p.document(raw)
            doc["fields"]["original_transcript"]["open_tasks"][0]["message"] += "."
            changed = call("study", "put", "-", "--access", case["access"], data=compact(doc))
            require(not call("study", "replay", changed)["matches"], "modified task replayed")


def blind_suite(nao, work):
    generate(work / "studies")
    suite = work / "studies/conformance"
    catalogue = (suite / "cases.json").read_bytes()
    cases = json.loads(catalogue)
    # Give the solver anonymous cases and only the corresponding pinned files.
    # No adjudications, expected receipts or archive handles cross this boundary.
    with tempfile.TemporaryDirectory() as blank:
        inputs = Path(blank)
        aliases = {str(i): key for i, key in enumerate(sorted(cases))}
        digests = {}
        queries = {}
        for alias, key in aliases.items():
            case = cases[key]
            name = case["archive"]
            if name not in digests:
                data = (suite / name).read_bytes()
                digests[name] = identifier(data)
                (inputs / (digests[name][4:] + ".nao")).write_bytes(data)
            queries[alias] = dict(case, family="blind", archive=digests[name][4:] + ".nao")
        (inputs / "cases.json").write_bytes(compact(queries))
        independent("solve.py", inputs, "--cases", "cases.json",
                    "--archives", ".", "--out", "submission.json")
        answers = json.loads((inputs / "submission.json").read_bytes())
        require(answers.keys() == aliases.keys(), "incomplete independent answer set")
    submitted = {key: answers[a] for a, key in aliases.items()}
    suite_id = identifier(compact([
        "REP-conformance-suite", identifier(catalogue), identifier((suite / "evidence.json").read_bytes()),
        dict(sorted(digests.items())),
    ]))
    grade = invoke(nao, work, "unused.nao", "grade", suite, "-", "--expected-suite", suite_id,
                   data=compact(submitted))
    require(grade["correct"] == grade["total"] == len(cases) > 0, "blind grade")
    with blind_inputs(suite) as blind:
        native = invoke(nao, work, "unused.nao", "suite", blind)
    check_transcripts(native)
    mismatches = [key for key, value in submitted.items()
                  if json.dumps(value, sort_keys=True) != json.dumps(native[key], sort_keys=True)]
    require(not mismatches, f"native transcripts differ: {mismatches}")
    print(f"Verified {len(cases)} blind submissions against the key and complete native transcripts")


def verify(nao, work):
    p = Protocol(SPEC)
    independent("run.py", work, "--out", work)
    stream_history(p, nao, work)
    historical_absence(p, nao, work)
    interpretation_selection(p, nao, work)
    index = json.loads((work / "index.json").read_bytes())
    for case in index["invalid"]:
        path = work / case["path"]
        before = path.read_bytes()
        invoke(nao, work, "reject.nao", "merge", path, "--expected-head", case["head"],
               *member_args(case["members"]), reject=True)
        require(path.read_bytes() == before and not (work / "reject.nao").exists(),
                "invalid evidence changed a file")
    count = 0
    for study in index["studies"]:
        def call(db, *args, **kwargs):
            return invoke(nao, work, f"{study['name']}-{db}.nao", *args, **kwargs)

        horizon = archives(p, study, work, call)
        assessments(p, study, work, call, horizon)
        count += len(study["cases"]) + len(study.get("partial", {}).get("cases", []))
    require(count > 0 and index["invalid"], "empty interoperability corpus")
    print(f"Verified {len(index['studies'])} independent archives, {count} receipts and "
          f"{len(index['invalid'])} malformed archives")
    blind_suite(nao, work)
    freedom.verify(p, nao, invoke)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temporary:
        verify(Path(sys.argv[1]).resolve(), Path(temporary))
