"""Exercise two implementations over public interfaces in disposable archives."""

from fractions import Fraction
import hashlib
import json
import sqlite3
from pathlib import Path
import subprocess
import sys
import tempfile

from specification import Client, INDEX, compact, identifier
from study_inputs import blind_inputs, check_transcripts, generate


HERE = Path(__file__).resolve().parent
IMPLEMENTATION = HERE / "independent"
sys.path.insert(0, str(IMPLEMENTATION))
from assessment import Horizon, replay
from archive import inspect, write
from custody import Archive, canonical, entry, manifest
from wire import Protocol, catalog, link, require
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
        raw = INDEX.read_bytes()
        pin = hashlib.sha256(raw).hexdigest()
        index = json.loads(raw)
        paths = set(index["resources"]) | {m["path"] for m in index["modules"].values()}
        for path in paths:
            target = (root / "spec" / path).resolve()
            require(target.is_relative_to((root / "spec").resolve()), "external resource")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((INDEX.parent / path).read_bytes())
        spec = root / "spec/protocol.json"
        spec.write_bytes(raw)
        subprocess.run(
            [sys.executable, "-E", "-B", root / program, "--spec", spec, "--sha256", pin, *args],
            cwd=work, check=True, timeout=180,
        )


def member_args(members):
    return [arg for key in members for arg in ("--member", key)]


def interpretation_selection(p, invoke, work):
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
    native = invoke(work, "unused.nao", "suite", directory)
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


def checked_recipient(study, work, invoke, name, claim, default_argument):
    """Import an independently written study and replay each new recipient decision."""
    study.commit()
    head = study.archive.head
    path = work / f"{name}.nao"
    write(path, study.archive)
    db = f"{name}-recipient.nao"
    invoke(work, db, "merge", "--source", path, head)

    def evaluate(policy, arg=default_argument):
        query = dict(target=claim, policy=policy, arguments=[arg], budget=1000)
        report = invoke(work, db, "assess", head, "-", data=compact(query))
        replayed = invoke(work, db, "replay", report["id"], "--require-match")
        require(replayed["replayed"] == report["receipt"], f"{name} replay")
        return report["receipt"]

    return evaluate


def registered_checker(p, invoke, work):
    """Author a new checker in the independent writer. Check the recipient's exact answer."""
    example = p.spec["examples"]["ring_width_change"]
    study = Study(p, "dendrochronology")
    study.scope, study.subject = example["scope"], example["subject"]
    define = study.scientific_definitions(study.add(b"Adjacent widths in mm"), study.add(b"Field lab"))
    axis = define("length", dict(type="base_dimension"))
    width = define("ring width", dict(type="quantity"), link("dimension", axis))
    unit = define("millimetre", example["unit"], link("quantity", width))

    def method(name):
        body = example[name]
        return define(name, body, link("result-type", width),
                      *(link("parameter", width, key) for key in body["parameters"]))

    profile = example["checker"]
    checker = define("width change", profile, link("method", method("method")))
    claim = study.document("claim", dict(predicate=profile["predicate"]), [link("checker", checker)])

    def reading(name):
        value = example[name]
        source = study.add(compact({name: value}))
        return study.document("occurrence", dict(value=value),
                              [link("unit", unit), link("source-input", source)])

    inputs = [link("claim", claim), link("checker", checker),
              link("input", reading("earlier"), "earlier"), link("witness", reading("later"), "later")]

    def argument(result):
        return study.document("argument", dict(method=profile["method"], result=result), inputs)

    observed = argument(example["reported"])
    incorrect = argument([1, 4])
    result = study.document("derivation", dict(facts=example["facts"]),
                            [link("method", method("interpretation")), link("argument", observed, "change")])
    grants = study.admissions() + [link("admit-checker", checker)]
    accepted = study.research_policy({}, grants + [link("judgment", result)])
    ordinary = study.research_policy({}, grants)
    withheld = study.research_policy({}, study.admissions() + [link("judgment", result)])
    evaluate = checked_recipient(study, work, invoke, "ring-width", claim, observed)

    expected = Fraction(*example["later"]) - Fraction(*example["earlier"])
    value = dict(type="number", quantity=width, value=[expected.numerator, expected.denominator])
    answer = evaluate(accepted)
    require(answer["result"] is None and answer["judgment"]["status"] == "issued" and
            answer["judgment"]["calculation"]["value"] == value, "wrong ring width change")
    direct = evaluate(ordinary)
    require(direct["result"] == "unresolved" and direct["branches"] == answer["branches"],
            "a computed contribution must not vote")
    denied = evaluate(withheld)
    require(denied["judgment"] == dict(status="open", derivation=result) and
            any(t["key"]["code"] == "unadmitted_checker" for t in denied["open_tasks"]),
            "definition admission alone cannot authorize a checker")
    wrong = evaluate(ordinary, incorrect)
    require(wrong["result"] == "unresolved" and not wrong["branches"] and
            any(t["key"]["code"] == "conclusion_mismatch" and t["key"].get("argument") == incorrect
                for t in wrong["open_tasks"]),
            "incorrect reported change")


def spectral_window(p, invoke, work):
    """Use a new structured type in a checker and retain two readings of its result."""
    study = Study(p, "optical measurements")
    study.scope, study.subject = "spectrometry", "filter 3"
    define = study.scientific_definitions(study.add(b"Band edge readings"), study.add(b"Instrument team"))
    axis = define("length", dict(type="base_dimension"))
    width = define("wavelength", dict(type="quantity"), link("dimension", axis))
    unit = define("half nanometre", dict(type="unit", symbol="half-nm", factor=[1, 2]), link("quantity", width))
    plan = study.document("plan", dict(instrument="S3"))
    relation = define("acquisition", {
        "type": "relation", "role": "scan", "from": "derivation", "to": "plan",
        "meaning": "Instrument settings for this pass",
    })
    ordered = define("ordered edges", dict(type="rule", parameters=["high", "low"], steps=[
        dict(op="input", name="high"), dict(op="input", name="low"), dict(op="greater", left=0, right=1)]),
        link("parameter", width, "low"), link("parameter", width, "high"))
    window = define("spectral window", dict(type="structure"), link("field-type", width, "low"),
                    link("field-type", width, "high"), link("validator", ordered), link("relation-type", relation, "scan"))
    method = define("clearance", dict(type="method", parameters=["window", "margin"], steps=[
        dict(op="input", name="window"), dict(op="field", record=0, name="high"), dict(op="field", record=0, name="low"),
        dict(op="subtract", left=1, right=2), dict(op="input", name="margin"), dict(op="subtract", left=3, right=4)]),
                    link("parameter", window, "window"), link("parameter", width, "margin"), link("result-type", width))
    name, predicate = "bandwidth clearance", "usable width"
    checker = define("margin test", dict(type="checker", method=name, predicate=predicate, witnesses=dict(margin=None)),
                     link("method", method))
    claim = study.document("claim", dict(predicate=predicate), [link("checker", checker)])

    originals = {}

    def reading(tag, number):
        source = study.add(compact({tag: number}))
        item = study.document("occurrence", dict(value=[number, 1]), [link("unit", unit), link("source-input", source)])
        originals[item] = source
        return item

    low, high, margin = 12, 21, 4
    lower, upper, allowance = reading("lower", low), reading("upper", high), reading("allowance", margin)
    value = Fraction(high - low - margin, 2)

    def measure(left, right, context, change=value):
        edges = [link("type", window), link("field", left, "low"), link("field", right, "high")]
        if context:
            edges.extend([link("relation-type", relation, "scan"), link("scan", context)])
        span = study.document("derivation", {}, edges)
        fields = dict(method=name, result=[change.numerator, change.denominator])
        return study.document("argument", fields, [
            link("claim", claim), link("checker", checker),
            link("input", span, "window"), link("witness", allowance, "margin"),
        ])

    acceptable = measure(lower, upper, plan)
    # Even a correct arithmetic answer cannot satisfy a failed invariant or replace a missing relation.
    inadmissible = [
        (measure(lower, lower, plan, Fraction(-margin, 2)), "unmet_prerequisite"),
        (measure(upper, lower, plan, Fraction(low - high - margin, 2)), "unmet_prerequisite"),
        (measure(lower, upper, None), "invalid_science_record"),
        (measure(lower, upper, allowance), "unmet_prerequisite"),
    ]

    def interpretation(label, extra):
        program = define(label, dict(type="method", parameters=["width"], steps=[dict(op="input", name="width"), *extra]),
                         link("result-type", width), link("parameter", width, "width"))
        return study.document("derivation", dict(facts=dict(width=["value", "clearance"])),
                              [link("method", program), link("argument", acceptable, "clearance")])

    primary = interpretation("excess", [])
    opposite = interpretation("deficit", [dict(op="subtract", left=0, right=0), dict(op="subtract", left=1, right=0)])
    admitted = [link("admit-checker", checker)]
    selection = [link("judgment", primary), link("synthesis", opposite, "deficit")]
    positive = study.research_policy({}, study.admissions() + admitted + selection)
    basic = study.research_policy({}, study.admissions() + admitted)
    excluded = [study.research_policy({}, study.admissions(i) + admitted + selection) for i in [ordered, relation, window]]
    evaluate = checked_recipient(study, work, invoke, "spectral-window", claim, acceptable)
    answer = evaluate(positive)
    excess = dict(type="number", quantity=width, value=[value.numerator, value.denominator])
    deficit = dict(excess, value=[-value.numerator, value.denominator])
    calculation = answer["branches"][0]["calculation"]
    require(answer["result"] is None and answer["argument_evidence"][0]["result"] is None and
            calculation["value"] == answer["judgment"]["calculation"]["value"] == excess and
            answer["interpretations"]["deficit"]["calculation"]["value"] == deficit and
            any(t["key"]["code"] == "compare-interpretations" and set(t["key"]["inputs"]) == {primary, opposite}
                for t in answer["open_tasks"]), "lost a competing interpretation of the window")
    require(dict(calculation["sources"]) == originals and plan in answer["dependencies"] and
            {ordered, relation, window, checker, method} <= set(calculation["definitions"]),
            "missing structured input evidence")
    for arg, reason in inadmissible:
        bad = evaluate(basic, arg)
        require(bad["result"] == "unresolved" and not bad["branches"] and
                any(t["key"]["code"] == reason and t["key"].get("argument") == arg for t in bad["open_tasks"]), "invalid spectral window accepted")
    for policy in excluded:
        denied = evaluate(policy)
        require(denied["judgment"]["status"] == denied["interpretations"]["deficit"]["status"] == "open" and
                not denied["branches"] and any(t["key"]["code"] == "unadmitted_definition"
                                               for t in denied["open_tasks"]), "missing object admission")


def historical_absence(p, invoke, work):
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
    invoke(work, "linked.nao", "merge", "--source", source, now)
    invoke(work, "linked.nao", "extract", now, copy)
    require(inspect(p, source, now)[:2] == inspect(p, copy, now)[:2], "linked history")
    db = sqlite3.connect(source)
    try:
        with db:
            db.execute("DELETE FROM custody_pages WHERE id=?", (catalog(early.tip["tree"]),))
    finally:
        db.close()
    rejects(inspect, p, source, now)
    invoke(work, "missing-path.nao", "merge", "--source", source, now, reject=True)


def stream_history(p, invoke, work):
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
        result = invoke(work, "stream.nao", "custody", "append", "history", "-", *args,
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
    invoke(work, "blocks-copy.nao", "merge", "--source", original, pin)
    invoke(work, "stream.nao", "extract", pin, copied)
    require(inspect(p, copied, pin)[:2] == inspect(p, original, pin)[:2], "stream exchange disagrees")


def archives(p, study, work, call):
    head = study["head"]
    directory = work / study["name"]
    source = directory / "study.nao"
    horizon = Horizon.from_file(p, source, head)
    for label, ids in [("study", []), ("reading", study["members"])]:
        path = directory / f"{label}.nao"
        args = ["merge", "--source", path, head, *member_args(ids)]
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
        imported, = call("partial", "merge", "--source", work / partial["path"], head)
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
        call("study", "show", saved, case["id"], "--output", path)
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


def blind_suite(invoke, work):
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
    grade = invoke(work, "unused.nao", "grade", suite, "-", "--expected-suite", suite_id,
                   data=compact(submitted))
    require(grade["correct"] == grade["total"] == len(cases) > 0, "blind grade")
    with blind_inputs(suite) as blind:
        native = invoke(work, "unused.nao", "suite", blind)
    check_transcripts(native)
    mismatches = [key for key, value in submitted.items()
                  if json.dumps(value, sort_keys=True) != json.dumps(native[key], sort_keys=True)]
    require(not mismatches, f"native transcripts differ: {mismatches}")
    print(f"Verified {len(cases)} blind submissions against the key and complete native transcripts")


def verify(nao, work):
    client = Client(nao, work, Protocol)
    p, invoke = client.protocol, client.run
    independent("run.py", work, "--out", work)
    stream_history(p, invoke, work)
    historical_absence(p, invoke, work)
    interpretation_selection(p, invoke, work)
    registered_checker(p, invoke, work)
    spectral_window(p, invoke, work)
    index = json.loads((work / "index.json").read_bytes())
    for case in index["invalid"]:
        path = work / case["path"]
        before = path.read_bytes()
        invoke(work, "reject.nao", "merge", "--source", path, case["head"],
               *member_args(case["members"]), reject=True)
        require(path.read_bytes() == before and not (work / "reject.nao").exists(),
                "invalid evidence changed a file")
    count = 0
    for study in index["studies"]:
        def call(db, *args, **kwargs):
            return invoke(work, f"{study['name']}-{db}.nao", *args, **kwargs)

        horizon = archives(p, study, work, call)
        assessments(p, study, work, call, horizon)
        count += len(study["cases"]) + len(study.get("partial", {}).get("cases", []))
    require(count > 0 and index["invalid"], "empty interoperability corpus")
    print(f"Verified {len(index['studies'])} independent archives, {count} receipts and "
          f"{len(index['invalid'])} malformed archives")
    blind_suite(invoke, work)
    freedom.verify(p, invoke)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temporary:
        verify(Path(sys.argv[1]).resolve(), Path(temporary))
