"""Check the published schema with an independent validator and a real nao binary."""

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

from jsonschema import Draft202012Validator
from independent.study_rules import COUNT, WITNESSES
from independent.wire import Protocol, resolve
from study_inputs import blind_inputs, check_transcripts, generate


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def identifier(data, kind="1"):
    domain = {"0": b"REP-record\0", "1": b"REP-blob\0"}[kind]
    return f"1:{kind}:" + hashlib.sha256(domain + data).hexdigest()


def verify(nao, directory):
    env = os.environ.copy()
    env.pop("NAO_ARCHIVE", None)

    def run(*args, data=None):
        return subprocess.check_output([nao, *args], input=data, cwd=directory, env=env, timeout=120)

    spec = json.loads(run("specification", "--resolve"))
    schema = spec["schema"]
    Draft202012Validator.check_schema(schema)
    index = Path(__file__).resolve().parents[2] / "spec/protocol.json"
    pin = hashlib.sha256(index.read_bytes()).hexdigest()
    for name in spec["modules"]:
        part, _, _ = resolve(index, name, pin)
        if part != json.loads(run("specification", "--module", name, "--resolve")):
            raise ValueError(f"module resolution disagrees for {name}")
        Draft202012Validator.check_schema(part["schema"])
        # Local JSON Schema pointers and named semantic references must both
        # resolve without reading any fragment outside the advertised closure.
        for path in re.findall(r"\b(?:rules|generated)(?:\.[\w-]+)+", json.dumps(part["rules"])):
            node = part
            for key in path.split("."):
                if not isinstance(node, dict) or key not in node:
                    raise ValueError(f"{name} cannot resolve {path}")
                node = node[key]

    def check(name, value, *, reject=False):
        validator = Draft202012Validator({**schema, "$ref": f"#/$defs/{name}"})
        if not reject:
            validator.validate(value)
        elif validator.is_valid(value):
            raise ValueError(f"{name} accepts invalid input {value}")

    def check_archive(path, head):
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            application = spec["generated"]["capabilities"]["archive"]["application_id"]
            if db.execute("PRAGMA application_id").fetchone() != (application,):
                raise ValueError("wrong archive application ID")
            manifest, = db.execute("SELECT manifest FROM heads WHERE id=?", (head,)).fetchone()
            check("Manifest", json.loads(manifest))
            if identifier(manifest) != head:
                raise ValueError("manifest identity mismatch")
            data, = db.execute("SELECT data FROM custody_heads WHERE id=?", (head,)).fetchone()
            check("Head", json.loads(data))
            if identifier(data) != json.loads(manifest)["custody"]:
                raise ValueError("descriptor identity mismatch")
            for key, raw in db.execute("SELECT id,data FROM objects WHERE data IS NOT NULL"):
                if key != identifier(raw, key.split(":")[1]):
                    raise ValueError(f"object identity mismatch in {path}")
        db.close()
        return identifier(path.read_bytes())

    rule = dict(predicate="confirmed", polarity="pro", required=["signal"],
                scientific=["signal"], exemptions={}, role="reviewer")
    policy = dict(kind="policy", subject="observer", scope="research-policy",
                  fields=dict(keys={"reviewer": ["01" * 32]}, rules={"R": rule}))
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
    if encoded.hex() != frames["input_hex"]:
        raise ValueError("portable frame vector differs from the little-endian encoding")
    for endpoint in [-(1 << 127), (1 << 127) - 1]:
        check("Fraction", [endpoint, 1])
        check("Fraction", [str(endpoint), 1], reject=True)
    for bad in [[1 << 127, 1], [1, 0], [1, -1], [1, 2, 3]]:
        check("Fraction", bad, reject=True)
    for bad in [{"op": "missing"}, {"op": "input"}, {"op": "input", "name": "x", "position": 1}]:
        check("Op", bad, reject=True)

    # Build the descriptor independently, including its exact record ID.
    protocol = Protocol(index, pin)
    media, data = "application/octet-stream", b"\x00abcdabcd\xff"
    (directory / "sample").write_bytes(data)

    def cli(*args, value=None):
        return json.loads(run("--db", "windows", *args, data=None if value is None else compact(value)))

    blob = cli("blob", "sample")["id"]
    schema_id = cli("put", "-", value=dict(
        kind="profile", subject="octets", scope=protocol.caps["science"]["scope"],
        fields=dict(domain="*", version="1", definition=dict(type="bytes")),
        inputs=[dict(role=role, target=blob) for role in ("source-input", "responsible")]))
    reader = cli("science", "admit", "recipient", "-", "--require-source-bytes", value=[schema_id])
    for width in (2, 4):
        source = cli("capture", "sample", media, "--chunk-size", str(width))
        doc = dict(kind="descriptor", scope="ordered-chunks", subject=media,
                   fields=dict(algorithm="SHA-256", media=media, length=len(data),
                               sha256=hashlib.sha256(data).hexdigest()),
                   inputs=[dict(role="chunk", qualifier=str(i), target=identifier(data[i:i+width]))
                           for i in range(0, len(data), width)])
        if source != identifier(protocol.write(doc), "0"):
            raise ValueError("capture differs from independent ordered chunks")
        for start, end in [(1, 9), (0, len(data))]:
            observation = cli("put", "-", value=dict(
                kind="occurrence", subject="sample", scope="run", fields=dict(byte_range=[start, end]),
                inputs=[dict(role="type", target=schema_id), dict(role="source-input", target=source)]))
            head = cli("snapshot", "window")
            result = cli("science", "compute", head, reader, observation)
            check("Calculation", result)
            expected = dict(byte_range=[start, end], total_bytes=len(data),
                            payload_sha256_verified=(start == 0 and end == len(data)))
            if (result["value"]["hex"] != data[start:end].hex()
                    or result["sources"] != [[observation, source]]
                    or result["source_reads"] != {observation: expected}):
                raise ValueError("source read differs from independent byte slice")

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
        submission = run("suite", inputs)
    check("Submissions", json.loads(submission))
    check_transcripts(json.loads(submission))
    rules = spec["rules"]["receipt"]
    tasks = rules["task_templates"]
    codes = set(tasks).union(*(t.get("codes", []) for t in tasks.values()))
    for names in spec["generated"]["capabilities"]["science_problems"].values():
        codes.update(names)

    def matches(template, value):
        pieces = re.split(r"(\{[^{}]+\})", template)
        return re.fullmatch("".join(".+" if p.startswith("{") else re.escape(p) for p in pieces),
                            value, flags=re.DOTALL)

    for item in json.loads(submission).values():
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
    sample = next(iter(json.loads(submission).values()))
    for form, key, field in [("Receipt", "receipt", "result"), ("SavedQuery", "query", "current_at")]:
        check(form, {k: v for k, v in sample[key].items() if k != field}, reject=True)
    grade = json.loads(run("grade", suite, "-", "--expected-suite", suite_id, data=submission))
    check("GradeReport", grade)
    if grade["suite_id"] != suite_id:
        raise ValueError("the grade identifies a different suite")
    if grade["correct"] != len(cases) or grade["total"] != len(cases):
        raise ValueError(f"conformance disagreement in {grade['differences']}")
    query = next(iter(cases.values()))["query"]
    check("AssessmentQuery", dict(query, arguments=[query["target"]] * 2), reject=True)
    maximum = spec["generated"]["capabilities"]["assessment_limits"]["max_steps"]
    check("AssessmentQuery", dict(query, budget=maximum + 1), reject=True)

    vector = spec["vectors"]["archive"]
    text = directory / "reading.txt"
    text.write_bytes(vector["text"].encode())
    item = json.loads(run("blob", text))["id"]
    head = json.loads(run("snapshot", vector["source"], "--root", item))
    if item != vector["member"] or head != vector["head"]:
        raise ValueError("archive reference vector mismatch")
    desc = json.loads(run("custody", "head", head))
    if (desc["inventory"] != vector["inventory"] or desc["tree"] != vector["tree"]
            or identifier(compact(desc)) != vector["descriptor"]):
        raise ValueError("unexpected tree or custody commitment")
    for name, options in [("study.nao", []), ("point.nao", ["--member", item])]:
        check("ArchiveReport", json.loads(run("extract", head, name, *options)))
        report = json.loads(run("--db", name, "open", head, *options))
        check("ArchiveReport", report)
        check("ArchiveReport", dict(report, head="unknown"), reject=True)
        merged, = json.loads(run("--db", "local-" + name, "merge", name, "--expected-head", head, *options))
        if merged != report or merged["point_read"] != bool(options):
            raise ValueError("pinned archive verification disagrees with merge")
    print(f"Verified schema against {len(cases)} graded cases, a pinned archive and a point disclosure")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        verify(Path(sys.argv[1]).resolve(), Path(work))
