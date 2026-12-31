"""Check the published schema with an independent validator and a real nao binary."""

from functools import partial
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile

from jsonschema import Draft202012Validator, ValidationError
from independent.study_rules import COUNT, WITNESSES
from independent.wire import Protocol, catalog, catalog_id, expanded, identifier, member_bytes, obj, require, resolve
from study_inputs import blind_inputs, check_transcripts, generate


INDEX = Path(__file__).resolve().parents[2] / "spec/protocol.json"


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def commands(tree, specification_id):
    """Expand metadata in argv order after checking the schema and the index pin."""
    require(tree["specification_id"] == specification_id, "unexpected CLI specification")
    defaults, shared = tree["metadata_defaults"], tree["shared"]
    require(all(arg["name"] == key for key, arg in shared.items()), "shared argument name mismatch")
    result = {}
    for entry in tree["commands"]:
        path = tuple(entry["path"])
        require(path not in result, f"duplicate command {path}")
        args = [defaults["argument"] | (shared[a] if isinstance(a, str) else a) for a in entry["arguments"]]
        result[path] = defaults["command"] | entry | {"arguments": args}
    return result


class Client:
    """One trusted edition and one validator per message type for this executable."""

    def __init__(self, nao, work, reader=Protocol, index=INDEX):
        self.nao = nao
        self.env = {k: v for k, v in os.environ.items() if k != "NAO_ARCHIVE"}
        raw = index.read_bytes()
        self.pin = hashlib.sha256(raw).hexdigest()
        self.id = identifier(raw)
        self.protocol = reader(index, self.pin)
        self.schema = self.protocol.spec["schema"]
        Draft202012Validator.check_schema(self.schema)
        self.validators = {}
        cli = self.protocol.caps["cli"]
        self.report = cli["report"]
        self.tree = self.result("CommandTree", self.invoke(work, "windows", *cli["discovery"]))
        self.nodes = commands(self.tree, self.id)

    def check(self, name, value, *, reject=False):
        if name not in self.validators:
            require(name in self.schema["$defs"], f"unknown message {name}")
            self.validators[name] = Draft202012Validator({**self.schema, "$ref": f"#/$defs/{name}"})
        validator = self.validators[name]
        if reject:
            require(not validator.is_valid(value), f"{name} accepts invalid input {value}")
        else:
            validator.validate(value)

    def result(self, name, frame):
        self.check(self.report["result"], frame)
        value = frame["data"]
        self.check(name, value)
        if name in ("CommandTree", "Capabilities"):
            pin = value["specification_id"] if name == "CommandTree" else value["specification"]["id"]
            require(pin == self.id and value["version"] == self.protocol.spec["version"],
                    "unexpected CLI edition")
        return value

    def line(self, op, frame):
        if frame["status"] == "failed":
            self.check(self.report["failure"], frame)
        else:
            self.result(op["output"], frame)
        return frame

    def select(self, args):
        # The client emits the path first and passes the working archive separately.
        for end in range(1, len(args) + 1):
            node = self.nodes[tuple(args[:end])]
            if "operation" in node:
                break
        else:
            raise ValueError("missing operation")
        variant = node.get("when_present")
        if variant:
            for token in args[end:]:
                if token == "--":
                    break
                if str(token).partition("=")[0] == variant["argument"]:
                    return node, variant["operation"]
        return node, node["operation"]

    def invoke(self, work, db, *args, data=None, reject=0, raw=False, local=False):
        location = ["--db", db] if db is not None else []
        mode = [] if local else [self.protocol.caps["cli"]["references"]["full"]]
        proc = subprocess.run([self.nao, *location, *mode, *args], input=data, capture_output=True,
                              cwd=work, env=self.env, timeout=120)
        require(proc.returncode == reject and not (proc.stdout if reject else proc.stderr),
                f"unexpected response to {args}: {proc.returncode} {proc.stderr[:400]}")
        if reject:
            error = json.loads(proc.stderr, object_pairs_hook=obj)
            self.check(self.report["failure"], error)
            return error
        return proc.stdout if raw else json.loads(proc.stdout, object_pairs_hook=obj)

    def run(self, work, db, *args, data=None, reject=False):
        if reject:
            return self.invoke(work, db, *args, data=data, reject=1)
        node, op = self.select(args)
        if "stdin" in op:
            for line in data.splitlines():
                self.check(op["stdin"], json.loads(line, object_pairs_hook=obj))
            raw = self.invoke(work, db, *args, data=data, raw=True)
            return [self.line(op, json.loads(line, object_pairs_hook=obj)) for line in raw.splitlines()]
        if data is not None:
            sources = [a for a in node["arguments"] if a.get("stdin") in args]
            arg, = ([a for a in sources if a["name"] in args] or [a for a in sources if a["position"]])
            self.check(arg["file"]["schema"], json.loads(data, object_pairs_hook=obj))
        return self.result(op["output"], self.invoke(work, db, *args, data=data))


def verify(nao, directory):
    client = Client(nao, directory)
    run = partial(client.run, directory, None)
    invoke = partial(client.invoke, directory, "windows")
    check = client.check
    protocol = client.protocol
    spec = protocol.spec
    require(spec == run("specification", "--resolve"), "full module resolution disagrees")
    for name in spec["modules"]:
        part, _, _ = resolve(INDEX, name, client.pin)
        require(part == run("specification", "--module", name, "--resolve"), f"module resolution disagrees for {name}")
        Draft202012Validator.check_schema(part["schema"])
        # Local JSON Schema pointers and named semantic references must both
        # resolve without reading any fragment outside the advertised closure.
        for path in re.findall(r"\b(?:rules|generated)(?:\.[\w-]+)+", json.dumps(part["rules"])):
            node = part
            for key in path.split("."):
                if not isinstance(node, dict) or key not in node:
                    raise ValueError(f"{name} cannot resolve {path}")
                node = node[key]

    def check_archive(path, head):
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            application = spec["generated"]["capabilities"]["archive"]["application_id"]
            require(db.execute("PRAGMA application_id").fetchone() == (application,), "wrong archive application ID")
            caps = spec["generated"]["capabilities"]["archive"]
            manifest, = db.execute("SELECT manifest FROM heads WHERE id=?", (catalog(head),)).fetchone()
            manifest = expanded(manifest, caps["manifest_bytes"])
            check("Manifest", json.loads(manifest))
            require(identifier(manifest) == head, "manifest identity mismatch")
            data, = db.execute("SELECT data FROM custody_heads WHERE id=?", (catalog(head),)).fetchone()
            data = expanded(data, caps["descriptor_bytes"])
            check("Head", json.loads(data))
            require(identifier(data) == json.loads(manifest)["custody"], "descriptor identity mismatch")
            for key, raw, size in db.execute("SELECT id,data,unpacked FROM objects WHERE data IS NOT NULL"):
                raw = member_bytes(raw, size, client.protocol.limits["bytes"])
                require(catalog_id(key) == identifier(raw, key[0]), f"object identity mismatch in {path}")
        db.close()
        return identifier(path.read_bytes())

    rule = dict(predicate="confirmed", polarity="pro", required=["signal"],
                scientific=["signal"], exemptions={}, role="reviewer")
    policy = dict(kind="policy", subject="observer", scope="research-policy",
                  fields=dict(keys={"reviewer": ["01" * 1312]}, rules={"R": rule}))
    check("SignedTestPolicy", policy)
    check("Policy", dict(policy, fields={}))
    check("SignedTestPolicy", dict(policy, fields={}), reject=True)
    for key in rule:
        incomplete = {name: value for name, value in rule.items() if name != key}
        check("SignedTestRule", incomplete, reject=True)
    for invalid in [dict(signer_role="reviewer"), dict(polarity="yes"), dict(scientific=[])]:
        check("SignedTestRule", rule | invalid, reject=True)
    for bad in [{"keys":{"assessor":["abc"]}}, {"input_correction_keys":{"my-scope":{"bad":[]}}},
                {"required_sources":[]}, {"science_limits":{"depth":-1}}]:
        check("PolicyFields", bad, reject=True)

    for vector in spec["vectors"]["research"]:
        check("Document", json.loads(vector["input"]))
    check("Document", spec["vectors"]["attestation"]["document"])
    for grant in spec["rules"]["archive"]["grants"]:
        check("Access", json.loads(grant))
    for example in spec["examples"].values():
        if isinstance(example, dict) and "type" in example:
            check("Definition", example)
        elif isinstance(example, dict) and "op" in example:
            check("Op", example)
    check("Definition", COUNT)
    for instruction in WITNESSES:
        check("Op", instruction)
    frames = spec["examples"]["portable_frames"]
    parts = bytes.fromhex(frames["bytes"]), struct.pack("<qq", *frames["number"])
    encoded = b"".join(struct.pack("<I", len(part)) + part for part in parts)
    require(encoded.hex() == frames["input_hex"], "portable frame vector differs from the little-endian encoding")
    for endpoint in [-(1 << 127), (1 << 127) - 1]:
        check("Fraction", [endpoint, 1])
        check("Fraction", [str(endpoint), 1], reject=True)
    for bad in [[1 << 127, 1], [1, 0], [1, -1], [1, 2, 3]]:
        check("Fraction", bad, reject=True)
    for bad in [{"op": "missing"}, {"op": "input"}, {"op": "input", "name": "x", "position": 1}]:
        check("Op", bad, reject=True)

    # Build the descriptor independently, including its exact record ID.
    media, data = "application/octet-stream", b"\x00abcdabcd\xff"
    (directory / "sample").write_bytes(data)

    def cli(*args, value=None):
        return client.run(directory, "windows", *args, data=None if value is None else compact(value))

    caps = cli(*protocol.caps["cli"]["runtime"])
    require(caps == protocol.caps | {"version": spec["version"], "specification": {
        "path": "spec/protocol.json", "id": client.id}}, "capabilities differ from the trusted specification")
    tree, nodes, report = client.tree, client.nodes, client.report
    check("CommandTree", tree | {"shared": {}}, reject=True)
    check("CommandTree", tree | {"commands": [tree["commands"][0] | {"arguments": ["--unknown"]}]}, reject=True)
    for resource, raw in protocol.resources.items():
        require(cli("specification", f"--resource={resource}").encode() == raw, "resource bytes differ")
    operations = {path: c for path, c in nodes.items() if c["kind"] == "operation"}
    for path, node in operations.items():
        names = {a["name"] for a in node["arguments"]}
        for arg in node["arguments"]:
            if schema := arg.get("file", {}).get("schema"):
                check(schema, False, reject=True)
            for key in ["conflicts", "requires", "required_unless"]:
                require(set(arg[key]) <= names, f"{path} has an unknown argument in {key}")
        variant = node.get("when_present")
        if variant:
            flag = variant["argument"]
            require(flag in names, f"{path} has an unknown selector")
            require(client.select((*path, flag))[1] == variant["operation"]
                    and client.select((*path, "--", flag))[1] == node["operation"], "explicit selector")
        for op in [node["operation"]] + ([variant["operation"]] if variant else []):
            check(op["output"], False, reject=True)
            if "stdin" in op:
                check(op["stdin"], False, reject=True)
        if (report["raw"] in names) != ("raw" in node["operation"]):
            raise ValueError(f"{path} has inconsistent raw output")
    require(not (directory / "windows").exists(), "discovery created a working archive")
    missing = invoke("status")
    client.result("WorkingArchive", missing)
    for name, value in [("WorkingArchive", False), ("CommandTree", tree | {"specification_id": caps["profile"]})]:
        try:
            client.result(name, missing | {"data": value})
        except (ValueError, ValidationError):
            continue
        raise ValueError(f"untrusted response accepted for {name}")
    if missing["status"] != "open" or missing["effect"] != "none" or (directory / "windows").exists():
        raise ValueError("archive inspection did not report absence without creation")
    for args, request, exit_code, code, required in [
        (["put", "--unknown"], None, 2, "invalid_arguments", "reason"),
        (["put", "-"], b"{", 1, "invalid_json", "column"),
        (["describe", "custody", "unknown"], None, 1, "unknown_command_path", "available"),
    ]:
        issue = invoke(*args, data=request, reject=exit_code)
        require(issue["code"] == code and issue["effect"] == "none", f"unexpected failure of {args}")
        check(report["failure"], {k: v for k, v in issue.items() if k != required}, reject=True)
        check(report["failure"], dict(issue, domain="execution"), reject=True)
    require(not (directory / "windows").exists(), "rejected request created a working archive")
    wrapped = invoke("blob", "sample")
    deposit = operations[("blob",)]["operation"]
    sample = client.result(deposit["output"], wrapped)
    if cli("blob", "sample") != sample or wrapped["effect"] != deposit["effect"]:
        raise ValueError("framed deposit disagrees with its contract or the repeated result")
    blob = sample["id"]
    schema_id = cli("put", "-", value=dict(
        kind="profile", subject="octets", scope=protocol.caps["science"]["scope"],
        fields=dict(domain="*", version="1", definition=dict(type="bytes")),
        inputs=[dict(role=role, target=blob) for role in ("source-input", "responsible")]))
    request = dict(receiver="recipient", definitions=[schema_id], permissions={"require_source_bytes": True})
    reader = cli("science", "admit", "-", value=request)
    for width in (2, 4):
        source = cli("capture", "file", "sample", media, "--chunk-size", str(width))
        doc = dict(kind="descriptor", scope="ordered-chunks", subject=media,
                   fields=dict(algorithm="SHA-256", media=media, length=len(data),
                               sha256=hashlib.sha256(data).hexdigest()),
                   inputs=[dict(role="chunk", qualifier=str(i), target=identifier(data[i:i+width]))
                           for i in range(0, len(data), width)])
        require(source == identifier(protocol.write(doc), 0), "capture differs from independent ordered chunks")
        for start, end in [(1, 9), (0, len(data))]:
            observation = cli("put", "-", value=dict(
                kind="occurrence", subject="sample", scope="run", fields=dict(byte_range=[start, end]),
                inputs=[dict(role="type", target=schema_id), dict(role="source-input", target=source)]))
            head = cli("snapshot", "window")
            result = cli("science", "compute", head, reader, observation)
            expected = dict(byte_range=[start, end], total_bytes=len(data),
                            payload_sha256_verified=(start == 0 and end == len(data)))
            if (result["value"]["hex"] != data[start:end].hex()
                    or result["sources"] != [[observation, source]]
                    or result["source_reads"] != {observation: expected}):
                raise ValueError("source read differs from independent byte slice")

    # Exercise the published agent grammar on independently checked observations.
    search = protocol.caps["search"]
    query = {"filter": {"all": [
        {"text": {"term": "sample"}},
        {"field": {"path": ["byte_range", 0], "test": {"range": {"min": 0, "max": 0}}}},
        {"link": {"direction": "out", "role": "type", "filter": {"id": schema_id}}},
    ]}, "limit": 1}
    check(search["query"], query)
    check(search["query"], dict(query, limit=0), reject=True)
    check(search["query"], dict(query, filter={"field": {"path": [0], "test": {"eq": None}}}), reject=True)
    check(search["query"], dict(query, filter={"id": schema_id[4:12]}), reject=True)
    before = cli(search["command"], "-", "--head", head, value=query)
    inventory = cli(search["command"], "--inventory", "100", "--head", head, "--filter", "-",
                    value={"all": query["filter"]["all"][:2]})
    require(not inventory["after"] and not inventory["limited"] and observation in inventory["ids"],
            "incomplete record inventory or incorrect local predicate")
    absent = invoke(search["command"], "-", "--require-index", "--head", head, data=compact(query), reject=1)
    require(absent["code"] == "missing_search_index", "strict lookup did not report a missing projection")
    built = cli(search["index_command"], "--head", head[4:16])
    require(built["head"] == head and built["complete"] and not built["limited"], "unexpected projection scope")
    page = cli(search["command"], "-", "--head", head, "--require-index", value=query)
    scanned = cli(search["command"], "-", "--head", head, "--scan", value=query)
    require(scanned["index"] == "bypassed" and scanned["hits"] == before["hits"],
            "explicit scan used the local projection")
    require(cli(search["command"], "-", "--head", head, value=dict(query, scan=True)) == scanned,
            "the scan option did not select the same path as the query")
    require(before["hits"] == page["hits"] and page["index"] == "ready" and page["after"],
            "the indexed and scanned first pages differ")
    # Derive the local presentation independently for these public, unique
    # objects. Keep the query hash and all user fields literally unchanged.
    refs = caps["cli"]["references"]
    slots = spec["generated"]["navigation"]
    require(refs["slots"] == "generated.navigation" and refs["full"] in tree["shared"],
            "missing local navigation discovery")

    def shorten(plan, data):
        if plan is None or data is None:
            return data
        if isinstance(plan, str):
            if plan in ("head", "member"):
                check("Id", data)
                marker = refs["blob_prefix"] if plan == "member" and data.startswith("1:1:") else ""
                return marker + data[4:4 + refs["navigation_digits"]]
            return shorten(slots[plan], data)
        if isinstance(plan, list):
            return [shorten(plan[0], row) for row in data]
        return {shorten(plan.get("$keys"), k): shorten(plan.get("$values", plan.get(k)), v)
                for k, v in data.items()}

    head_ref = shorten("head", head)
    require(cli(refs["expand"], "--snapshots", head_ref) == [head], "wrong working pin")
    local_query = shorten(search["query"], query)
    require(local_query != query, "local input did not shorten any link")
    local = invoke(search["command"], "-", "--head", head_ref, data=compact(local_query), local=True)
    check(report["result"], local)
    expected_page = shorten(search["result"], page)
    cursor = expected_page.pop("after")
    require(local["data"] == expected_page and local["resume"] == {"argument": "--after", "value": cursor},
            "wrong local witnesses or continuation")
    position = base64.b64decode(cursor[1:], altchars=b"-_", validate=True)
    require(cursor.startswith("s") and len(position) == 66 and position[0] == 1
            and catalog_id(position[33:]) == page["hits"][-1]["id"], "wrong search cursor bytes")
    local_value = invoke("science", "compute", head_ref, reader, shorten("member", observation), local=True)
    require(local_value["data"] == shorten("Calculation", result), "local calculation changed its values")
    hits = list(page["hits"])
    while page["after"]:
        page = cli(search["command"], "-", "--head", head, "--after", page["after"], value=query)
        hits.extend(page["hits"])
    require(len(hits) == 2 and observation in {hit["id"] for hit in hits}, "search lost an observation")
    short_ids = [shorten("member", hit["id"]) for hit in hits]
    require(cli(refs["expand"], "--head", head_ref, *short_ids) == [hit["id"] for hit in hits],
            "wrong batch resolution")
    for hit, name in zip(hits, short_ids):
        retrieved = cli("show", head_ref, name)
        require(invoke("show", head_ref, name, local=True)["data"] == shorten("Document", retrieved),
                "local document and independent links disagree")
        witness, = hit["links"]
        require(retrieved["inputs"][witness["input"]]["target"] == schema_id, "wrong navigation witness")
    require(cli("history", "--record", observation)["record"] == observation, "wrong history selection")
    require(cli("search", "-", "--head", head, "--since", head, value=query)["hits"] == [],
            "self comparison yielded changes")
    example = Path(__file__).resolve().parents[1] / "examples/search.py"
    demo = json.loads(subprocess.check_output([sys.executable, example, nao], cwd=directory, timeout=120))
    require(demo["combinations"] == 3 and all(not row["coverage_complete"] for row in demo["plan_omitted"]),
            "combination search example lost its coverage boundary")

    generate(directory / "studies")
    suite = directory / "studies/conformance"
    catalogue = (suite / "cases.json").read_bytes()
    evidence = (suite / "evidence.json").read_bytes()
    cases = json.loads(catalogue)
    check("Cases", cases)
    check("SuiteKey", json.loads(evidence))
    pins = {case["archive"]: case["head"] for case in cases.values()}
    archives = {name: check_archive(suite / name, pins[name]) for name in sorted(pins)}
    suite_id = identifier(compact([
        "REP-conformance-suite", identifier(catalogue), identifier(evidence), archives
    ]))
    with blind_inputs(suite) as inputs:
        submission = invoke("suite", inputs, report["raw"], raw=True)
    submitted = json.loads(submission, object_pairs_hook=obj)
    check("Submissions", submitted)
    check_transcripts(submitted)
    rules = spec["rules"]["receipt"]
    tasks = rules["task_templates"]
    codes = set(tasks).union(*(t.get("codes", []) for t in tasks.values()))
    for names in spec["generated"]["capabilities"]["science_problems"].values():
        codes.update(names)

    def matches(template, value):
        pieces = re.split(r"(\{[^{}]+\})", template)
        return re.fullmatch("".join(".+" if p.startswith("{") else re.escape(p) for p in pieces),
                            value, flags=re.DOTALL)

    for item in submitted.values():
        check("SavedQuery", item["query"])
        receipt = item["receipt"]
        for observed in receipt["checks"]:
            rows = [row for name, entries in rules["checks"].items()
                    if matches(name, observed["test"]) for row in entries]
            if not any(matches(row["basis"], observed["basis"])
                       and matches(row["status"], observed["status"]) for row in rows):
                raise ValueError(f"unpublished check {observed}")
        for task in receipt["open_tasks"]:
            code = task["key"]["code"]
            if code not in codes and task["message"] != code:
                raise ValueError(f"unpublished task {code}")
    sample = next(iter(submitted.values()))
    for form, key, field in [("Receipt", "receipt", "result"), ("SavedQuery", "query", "current_at")]:
        check(form, {k: v for k, v in sample[key].items() if k != field}, reject=True)
    grade = run("grade", suite, "-", "--expected-suite", suite_id, data=submission)
    require(grade["suite_id"] == suite_id, "the grade identifies a different suite")
    if grade["correct"] != len(cases) or grade["total"] != len(cases):
        raise ValueError(f"conformance disagreement in {grade['differences']}")
    key, case = next(iter(cases.items()))
    head, query = case["head"], case["query"]
    cli("merge", "--source", suite / case["archive"], head)
    request = compact(dict(head=head, query=query)) + b"\n"
    absent = compact(dict(head=protocol.profile, query=query)) + b"\n"
    first, failure, second = client.run(directory, "windows", "assess-session", data=request + absent + request)
    require(failure["status"] == "failed" and failure["effect"] == "none", "session failed frame")
    for frame in (first, second):
        require(frame["data"]["receipt"] == submitted[key]["receipt"], "session and suite disagree")
    check("AssessmentQuery", dict(query, arguments=[query["target"]] * 2), reject=True)
    maximum = spec["generated"]["capabilities"]["assessment_limits"]["max_steps"]
    check("AssessmentQuery", dict(query, budget=maximum + 1), reject=True)

    # Check the minimal contracts using a receipt already graded against the
    # independent corpus. Verification must use the separately held public key.
    receipt_id = first["data"]["id"]
    issued = cli("snapshot", "disclosure")
    basic = dict(horizon=issued, policy=query["policy"], cases=[dict(receipt=receipt_id, origin="observed")])
    check("ReviewRequest", basic)
    review = cli("review", "-", value=basic)
    require(len(review["rows"]) == 1 and review["rows"][0]["receipt"] == receipt_id, "missing review row")
    selected = dict(subject="sample", scope="excerpt", fields=dict(
        state=dict(source="receipt", path=["original_transcript", "result"])))
    check("DisclosureSelection", dict(selected, fields={}), reject=True)
    check("DisclosureSelection", dict(selected, fields=dict(bad=dict(source="claim", path=[0]))), reject=True)
    signer = cli("keygen", "signer")
    result = cli("project", issued, receipt_id, "signer", "excerpt.nao", "--select", "-", value=selected)
    require(not result["queries"], "field selection supplied a scoring rule")
    recipient = partial(client.run, directory, "excerpt.nao")
    recipient("verify", result["head"], result["attestation"], result["projection"],
              "selected-fields", selected["scope"], signer)
    excerpt = recipient("show", result["head"], result["projection"])
    require(excerpt["fields"] == dict(method="selected-fields", values=dict(state=submitted[key]["receipt"]["result"]))
            and not excerpt["inputs"], "field selection differs from the original assessment")
    rules = nodes[("compare",)]["arguments"]
    rule, = (arg for arg in rules if arg["name"] == "--rule")
    require(rule["choices"] == caps["science"]["comparison_rules"], "inconsistent comparison rule discovery")

    vector = spec["vectors"]["archive"]
    text = directory / "reading.txt"
    text.write_bytes(vector["text"].encode())
    item = run("blob", text)["id"]
    head = run("snapshot", vector["source"], "--root", item)
    require(item == vector["member"] and head == vector["head"], "archive reference vector mismatch")
    desc = run("custody", "head", head)
    if (desc["inventory"] != vector["inventory"] or desc["tree"] != vector["tree"]
            or identifier(compact(desc)) != vector["descriptor"]):
        raise ValueError("unexpected tree or custody commitment")
    for name, options in [("study.nao", []), ("point.nao", ["--member", item])]:
        run("extract", head, name, *options)
        report = client.run(directory, name, "open", head, *options)
        check("ArchiveReport", dict(report, head="unknown"), reject=True)
        check("ArchiveReport", dict(report, gaps={item: "unknown"}), reject=True)
        merged, = client.run(directory, "local-" + name, "merge", "--source", name, head, *options)
        if merged != report or merged["point_read"] != bool(options):
            raise ValueError("pinned archive verification disagrees with merge")
    check_scale(client, directory)
    print(f"Verified schema against {len(cases)} graded cases, custody batches, a pinned archive and a point disclosure")


def check_scale(client, directory):
    """Derive delivery identities and coverage independently of the local store."""
    protocol = client.protocol
    run = partial(client.run, directory, "batches.nao")
    invoke = partial(client.invoke, directory, "batches.nao")
    name = "repeated.bin"
    payload = bytes(range(256)) * 128
    (directory / name).write_bytes(payload)
    key = identifier(payload)
    source = "linear"
    line = compact([dict(id=key, access=protocol.public, file=name)])
    ack, = run("custody", "import", source, data=line + b"\n")
    frame = ack["data"]
    head = frame["head"]
    # Present members omit the false 'absent' flag under archive.commitment.
    delta = [dict(id=key, access=protocol.public, position=None)]
    order = protocol.spec["generated"]["field_order"]["Member"]
    delta = [{k: row[k] for k in order if k in row} for row in delta]
    batch = identifier(compact(["custody-import-1", source, None, delta]))
    require(frame["manifest"] == identifier(line) and frame["admitted"]["batch"] == batch
            and frame["end"] == 1 + len(line) and frame["admitted"]["added"] == 1, "wrong delivery")
    replay = run("custody", "append", source, "-", "--linear", data=line)
    require(replay == {**frame["admitted"], "replayed": True, "added": 0}, "linear retry changed the receipt")
    missing, = run("custody", "import", source, "--parent", head,
                   data=compact([dict(id=key, access=protocol.public, file="absent")]) + b"\n")
    require(missing["data"]["quarantined"] == "file" and missing["data"]["head"] == head,
            "quarantine changed the parent")
    stopped = invoke("custody", "import", source, data=line, reject=1)
    require(stopped["code"] == "incomplete_manifest" and stopped["import_progress"]["offset"] == 0,
            "partial frame advanced the checkpoint")
    members = sorted([protocol.public, protocol.caps["profile"], key])
    page = run("custody", "inventory", head, "--limit", "2")
    rest = run("custody", "inventory", head, "--after", page["after"])
    require(page["ids"] + rest["ids"] == members and not rest["after"], "inventory does not match")
    selection = dict(members=members)
    first = run("custody", "verify", head, "-", "--limit", "1", data=compact(selection))
    require(first["request"] == identifier(compact(["verify-members-1", head, members, head])),
            "wrong initial verification binding")
    final = run("custody", "verify", head, "-", data=compact(dict(selection, after=first["after"])))
    proved = first["verified"] + final["verified"]
    require([v["id"] for v in proved] == members and final["after"] is None
            and next(v["bytes"] for v in proved if v["id"] == key) == len(payload),
            "verification missed members or charged compressed size")
    with sqlite3.connect(directory / "batches.nao") as db:
        raw, n = db.execute("SELECT data,unpacked FROM objects WHERE id=?", [catalog(key)]).fetchone()
        require(raw[:1] == b"\x01" and member_bytes(raw, n, len(payload)) == payload,
                "independent deflate reader disagrees")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        verify(Path(sys.argv[1]).resolve(), Path(work))
