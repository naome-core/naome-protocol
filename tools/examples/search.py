"""Run with python3 tools/examples/search.py target/debug/nao on a disposable archive.

Find method combinations and trace a correction through structural links.
See nao specification --module search --resolve for the grammar and coverage rules.
"""

import argparse
from itertools import combinations
import json
from pathlib import Path
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def example(nao, directory):
    def call(*args, request=None, archive="working.nao"):
        data = json.dumps(request).encode() if request is not None else None
        process = subprocess.run([nao, "--db", archive, *args], input=data, capture_output=True,
                                 timeout=60, cwd=directory)
        if process.returncode:
            raise ValueError(json.loads(process.stderr)["code"])
        return json.loads(process.stdout)

    def put(kind, subject, scope, fields, links=()):
        request = dict(kind=kind, subject=subject, scope=scope, fields=fields, inputs=links)
        return call("put", "-", request=request)["data"]

    def search(head, predicate, *, archive="working.nao", since=None):
        # Always finish the scan, including an empty page with a continuation.
        query = {"filter": predicate, "limit": 1}
        if since:
            query["since"] = since
        seen = set()
        hits = []
        complete = True
        resume = []
        identity = None
        while True:
            frame = call("search", "-", "--head", head, *resume, request=query, archive=archive)
            page = frame["data"]
            require(page["head"] == head and page["since"] == since, "changed search pin")
            require(identity is None or identity == page["query"], "changed query")
            identity = page["query"]
            complete &= not page["limited"]
            hits.extend(page["hits"])
            if frame["next_action"] != "continue_scan":
                return hits, complete and frame["status"] == "complete" and page["stop"] is None
            cursor = frame["resume"]["value"]
            require(cursor not in seen, "repeated search position")
            seen.add(cursor)
            resume = [frame["resume"]["argument"], cursor]

    def via(direction, role, predicate, **constraints):
        return {"link": dict(direction=direction, role=role, filter=predicate, **constraints)}

    # Free-form method descriptions. Only explicit links are counted as uses.
    methods = [put("profile", name, "study-method", {"procedure": {"name": name}})
               for name in ("median filter", "interval sampling", "drift check")]
    first = call("snapshot", "lab")["data"]
    pair = put("plan", "optical series", "trial", {"sample": [{"duration": 12, "unit": "s"}]},
               [dict(role="uses", target=m, qualifier="applied") for m in methods[:2]])
    result = put("occurrence", "optical series", "readout", {"signal": "violet band"},
                 [dict(role="plan", target=pair)])
    observed = call("snapshot", "--continue")["data"]
    notice = put("notice", "readout review", "correction", {"note": "check acquisition time"},
                 [dict(role="target", target=result)])
    corrected = call("snapshot", "--continue")["data"]
    call("index", "--head", corrected)

    discovered, covered = search(corrected, {"all": [{"kind": "profile"}, {"scope": "study-method"}]})
    require(covered and {hit["id"] for hit in discovered} == set(methods), "method universe incomplete")
    universe = {hit["subject"]: hit["id"] for hit in discovered}
    require(len(universe) == len(discovered), "example requires distinct method names")

    def pairs(archive):
        coverage = []
        for left, right in combinations(sorted(universe), 2):
            filters = [{"kind": "plan"}, {"scope": "trial"}]
            filters.extend(via("out", "uses", {"id": universe[name]}, qualifier="applied")
                           for name in (left, right))
            hits, complete = search(corrected, {"all": filters}, archive=archive)
            status = "observed" if hits else "unobserved" if complete else "unknown"
            coverage.append(dict(methods=[left, right], coverage_complete=complete, result=status,
                                 witnesses=[hit["id"] for hit in hits]))
        return coverage

    complete = pairs("working.nao")
    require([entry["result"] for entry in complete].count("unobserved") == 2, "wrong combination count")
    require([w for entry in complete for w in entry["witnesses"]] == [pair], "wrong shared plan")
    # Export requires canonical IDs. Resolve local choices before leaving this
    # archive and give a recipient the snapshot pin through a trusted channel.
    pin, = call("refs", "--snapshots", corrected)["data"]
    omitted, = call("refs", "--head", pin, pair)["data"]
    call("extract", pin, "partial.nao", "--omit", omitted)
    partial = pairs("partial.nao")
    require(all(row["result"] == "unknown" for row in partial), "mistook an omission for absence")

    # Discover an occurrence by words and a linked, unit-qualified numeric field.
    plan = {"all": [
        {"kind": "plan"},
        {"field": {"path": ["sample", 0, "duration"], "test": {"range": {"min": 10}}}},
        {"field": {"path": ["sample", 0, "unit"], "test": {"eq": "s"}}},
    ]}
    hits, covered = search(corrected, {"all": [
        {"text": {"phrase": "violet band"}}, via("out", "plan", plan),
        via("in", "target", {"kind": "notice"}),
    ]}, since=first)
    require(covered and [h["id"] for h in hits] == [result], "missing related occurrence")
    # Use the agent-facing prefix for navigation, never for a saved evidence pin.
    hit, = hits
    shown = call("show", corrected, hit["id"])["data"]
    require(shown["kind"] == "occurrence" and shown["inputs"][0]["target"] == pair,
            "failed short navigation")
    changes, covered = search(corrected, via("out", "target", via("out", "plan", plan)), since=observed)
    require(covered and [h["id"] for h in changes] == [notice], "unexpected change set")
    history = call("history", "--record", hit["id"], "--head", corrected)["data"]
    require({e["head"] for e in history["entries"] if e["readable"]} == {observed, corrected},
            "unexpected visibility history")
    return dict(head=corrected, universe=universe, combinations=len(complete),
                criterion="Two distinct applied uses on the same trial plan at this pin",
                full=complete, plan_omitted=partial, occurrence=hit, changes=changes, history=history,
                interpretation="Reported links only. Scientific applicability requires a recipient policy.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nao", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(example(args.nao.resolve(), Path(work)), indent=2))
