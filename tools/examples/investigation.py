"""Two local clients share a decision and check the recorded horizon.

Run python3 tools/examples/investigation.py target/debug/nao on a disposable archive.
The observations are synthetic. See the science module for admission and replay.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def edge(role, target, qualifier=""):
    return dict(role=role, target=target, qualifier=qualifier)


class Lab:
    def __init__(self, binary, directory, file):
        self.binary, self.directory, self.file = binary, directory, file
        self.calls = self.reply_bytes = 0

    def frame(self, *args, data=None, status="complete", compact=False):
        raw = json.dumps(data).encode() if data is not None else None
        display = [] if compact else ["--full-ids"]
        command = [self.binary, *display, "--db", self.file, *args]
        run = subprocess.run(command, cwd=self.directory, input=raw, capture_output=True, timeout=60)
        self.calls += 1
        self.reply_bytes += len(run.stdout) + len(run.stderr)
        frame = json.loads(run.stderr if run.returncode else run.stdout)
        if run.returncode or frame["status"] != status:
            raise ValueError((args[0], frame))
        return frame

    def call(self, *args, **options):
        return self.frame(*args, **options)["data"]

    def record(self, kind, fields, links=(), *, subject="instrument", scope="calibration"):
        return self.call("put", "-", data=dict(kind=kind, subject=subject, scope=scope,
                                               fields=fields, inputs=links))

    def blob(self, content):
        path = Path(self.directory) / "reading"
        path.write_bytes(content)
        return self.call("blob", str(path.resolve()))["id"]

    def seal(self):
        return self.call("snapshot", "--continue")

    def exchange(self, peer, head):
        self.call("extract", head, "exchange.nao")
        peer.call("merge", "--source", "exchange.nao", head)


def thresholds(sender, limits):
    source = sender.blob(b"calibration protocol")
    author = sender.blob(b"laboratory A")
    definitions = []

    def define(body, *links):
        result = sender.record("profile", dict(domain="calibration", version="1", definition=body),
                               [*links, edge("source-input", source), edge("responsible", author)],
                               scope="science-definition/1")
        definitions.append(result)
        return result

    dim = define(dict(type="base_dimension"))
    count = define(dict(type="quantity"), edge("dimension", dim))
    unit = define(dict(type="unit", symbol="tick", factor=[1, 1]), edge("quantity", count))

    def limit(n):
        return define(dict(type="rule", parameters=["x"], steps=[
            dict(op="input", name="x"), dict(op="constant", value=[n, 1]),
            dict(op="greater", left=0, right=1)]),
            edge("parameter", count, "x"), edge("unit", unit, "1"))

    rules = [limit(n) for n in limits]
    return definitions, unit, rules


def example(nao, directory):
    sender = Lab(nao, directory, "laboratory.nao")
    peer = Lab(nao, directory, "replication.nao")
    definitions, unit, rules = thresholds(sender, [5, 2])

    def value(n, action=None):
        raw = sender.blob(str(n).encode())
        links = [edge("source-input", raw), edge("unit", unit)]
        if action is not None:
            links.append(edge("decision", action))
        return sender.record("occurrence", dict(value=[n, 1]), links)

    policies = [sender.call("science", "admit", "-", data=dict(receiver=who, definitions=definitions))
                for who in ("proposer", "independent recipient")]
    question = sender.record("question", dict(objective="bound drift"))
    plans = {label: sender.record("plan", dict(action=action, objective="bound drift"),
                                   [edge("question", question)])
             for label, action in [("false", "repeat"), ("true", "cross-check")]}
    conditions = sender.record("plan", dict(reassess_when="Drift above five ticks"),
                               [edge("method", rules[1]), edge("trigger", rules[0], "reassess_when")])
    initial = value(4)
    head = sender.call("snapshot", "instrument")

    def choose(rule, reading):
        return dict(step="choose", question=question, rule=rule, inputs=dict(x=reading),
                    alternatives=plans, reason="Cross-check above the tolerance")

    choices = [sender.call("science", "investigate", head, policies[0], "-", data=choose(rule, initial))
               for rule in rules]
    if [c["events"][0]["finding"]["plan"] for c in choices] != list(plans.values()):
        raise ValueError("the two decision rules should disagree at four ticks")
    decision = choices[0]["events"][0]["id"]
    # Reuse the local references returned by the CLI. Keep the policy independently pinned.
    local = sender.call("status", compact=True)["archive"]["full_snapshot"]["id"]
    issue = ("science", "investigate", local, policies[0], "-")
    compact = sender.frame(*issue, data=choose(rules[0], initial), compact=True)
    event = compact["data"]["events"][0]
    request, short = event["request"], event["id"]
    if (compact["effect"] != "deposited" or local == head or short == decision
            or request["inputs"]["x"] == initial or event["policy"] != policies[0]
            or sender.call(*issue, data=request) != choices[0]):
        raise ValueError("local references changed the recorded choice")
    missing = sender.frame(*issue, data=dict(request, inputs={}), status="open")
    if (missing["next_action"] != "check_results" or missing["effect"] != "none"
            or missing["data"] != dict(state="need_evidence", events=[], notices=[])):
        raise ValueError("missing evidence must leave the choice open without a deposit")
    paused = sender.seal()
    if sender.call("science", "revisit", paused, policies[0], decision) != choices[0]:
        raise ValueError("interrupted choice changed")
    result = value(8)
    outcome = sender.call("science", "investigate", sender.seal(), policies[0], "-",
                          data=dict(step="observe", decision=decision, observation=result))
    revised = sender.record("question",
                            dict(objective="explain variation", revision_reason="The repeat doubled"),
                            [edge("revised-from", question), edge("revision-evidence", result)])
    revision = sender.call("science", "investigate", sender.seal(), policies[0], "-",
                           data=dict(step="revise", previous=outcome["events"][-1]["id"],
                                     question=revised))
    condition = dict(step="check", plan=conditions, trigger="reassess_when", inputs=dict(x=result))
    evaluated = sender.call("science", "investigate", sender.seal(), policies[0], "-", data=condition)
    if evaluated["events"][0]["finding"]["calculation"]["value"] != {"type": "truth", "value": True}:
        raise ValueError("the observed repeat must trigger reassessment")
    # The second branch explicitly binds the reading to its own earlier decision.
    other = choices[1]["events"][0]["id"]
    linked = value(1, other)
    report = sender.call("science", "investigate", sender.seal(), policies[0], "-",
                         data=dict(step="observe", decision=other, observation=linked))
    continuation = choose(rules[1], linked)
    continuation["previous"] = report["events"][-1]["id"]
    later = sender.call("science", "investigate", sender.seal(), policies[0], "-", data=continuation)
    last = later["events"][-1]
    if last["finding"]["plan"] != plans["false"]:
        raise ValueError("the new measurement should change the next action")

    def reinterpret(citations):
        # A change in the interpretation does not require another reading.
        revised = sender.record("question", dict(
            objective="bound drift", reading="exceeds the reference tolerance",
            revision_reason="The reference instrument has a tighter tolerance than the original"),
            [edge("revised-from", question), edge("test", rules[1]),
             *[edge("revision-evidence", citation) for citation in citations]])
        trace = sender.call("science", "investigate", sender.seal(), policies[0], "-",
                            data=dict(step="revise", previous=decision, question=revised))
        finding = trace["events"][-1]["finding"]
        if finding["at_basis"] != [initial] or set(finding["evidence"]) != set(citations):
            raise ValueError("expected only the first reading at the choice cut")
        return trace

    rereading = reinterpret([initial])
    combined = reinterpret([initial, result])
    final = sender.seal()
    sender.exchange(peer, final)
    if peer.call("science", "revisit", final, policies[1], last["id"]) != later:
        raise ValueError("the second workflow changed in transit")
    # A name must resolve to the original identity in the new archive too.
    if peer.call("refs", "--head", final, short) != [decision]:
        raise ValueError("the recipient could not confirm the decision identity")
    resumed = peer.call("science", "revisit", final, policies[1], short)
    if resumed != outcome or resumed["state"] != "continue":
        raise ValueError("missing report at the recipient")
    triggered = evaluated["events"][0]["id"]
    if peer.call("science", "revisit", final, policies[1], triggered) != evaluated:
        raise ValueError("the comparison with the registered boundary changed")
    branches = {}
    for label, trace in [("revision", revision), ("reinterpretation", rereading), ("mixed", combined)]:
        branches[label] = trace["events"][-1]["id"]
        if peer.call("science", "revisit", final, policies[1], branches[label]) != trace:
            raise ValueError("the revised question must preserve its basis")
    return dict(head=final, decision=decision, reassessment=triggered, report=resumed["events"][-1]["id"],
                **branches, continuation=last["id"],
                choices=[c["events"][0]["finding"]["plan"] for c in choices], state=resumed["state"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nao", type=Path)
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(example(parser.parse_args().nao.resolve(), work), indent=2))
