"""Compare two local research clients on paired synthetic tasks.

Run python3 tools/examples/strategies.py target/release/nao --panels 8.
A panel has one shared pilot error and five held-out tasks. The controller
reveals one reading per decision. The second archive checks the reports.
Use --first-panel to reserve disjoint panels for a later evaluation. Counts
of CLI calls and reply bytes cover both laboratories including setup, pilot,
exchange and verification. They exclude files written by the CLI.
This is a protocol exercise, without models or a physical experiment.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import random
import statistics
import tempfile

from investigation import Lab, edge, thresholds

ROUNDS = 6
ARMS = ("frozen", "adaptive")
DOMAINS = ("calibration", "manuscript")
WORK = "100000"


def reveal(domain, panel, index, replicate):
    """The controller and verifier share the case generator, never a verdict."""
    rng = random.Random(f"strategy-example/{domain}/{panel}/{index}")
    # Deliberately different environments. A second instrument is usually better
    # calibrated. A second copy can propagate a misleading variant.
    calibration = domain == "calibration"
    difficulty = (0.50, 0.12) if calibration else (0.25, 0.60)
    hidden = index > 0 and rng.random() < 0.15
    wrong = [rng.random() < rate for rate in difficulty]
    incorrect = index == 0 or wrong[replicate]
    if calibration:
        base = rng.randrange(3, 100)
        control = [] if hidden else [base - 1, base, base + 1]
        observed = base + int(incorrect)
    else:
        readings = ["east", "west"]
        rng.shuffle(readings)
        control = readings if hidden else [readings[0]] * 2
        observed = readings[incorrect]
    return dict(panel=panel, case=index, domain=domain, replica=replicate,
                reading=observed, independent_sources=control)


def grade(case):
    values = case["independent_sources"]
    if case["domain"] == "calibration":
        if not values:
            return "unresolved"
        reference = statistics.median(values)
    else:
        if len(set(values)) != 1:
            return "unresolved"
        reference = values[0]
    return "confirmed" if reference == case["reading"] else "unsupported"


def recheck(case):
    """The recipient uses a separate check on the disclosed source readings."""
    controls = case["independent_sources"]
    if case["domain"] == "calibration":
        if len(controls) != 3:
            return "unresolved"
        # A median has at least two observations on each side, including ties.
        at_most = sum(n <= case["reading"] for n in controls)
        at_least = sum(n >= case["reading"] for n in controls)
        agrees = min(at_most, at_least) >= 2
    else:
        first, second = controls
        if first != second:
            return "unresolved"
        agrees = first == case["reading"]
    return "confirmed" if agrees else "unsupported"


def run(nao, directory, domain, panel, arm):
    lab = Lab(nao, directory, "research.nao")
    peer = Lab(nao, directory, "recipient.nao")
    definitions, unit, rules = thresholds(lab, [1, 0])
    policy, reviewer = [lab.call("science", "admit", "-", data=dict(receiver=who, definitions=definitions))
                        for who in ("investigator", "replicator")]
    mission = lab.record("question", dict(objective=f"check the {domain} reading", panel=panel))
    alternatives = {}
    for key, action in [("false", "seek a counterexample"), ("true", "request replication")]:
        question = lab.record("question", dict(objective=action, domain=domain))
        alternatives[key] = lab.record("plan", dict(objective=action, limits=dict(reveals=1)),
                                       [edge("question", question)])

    def version(predecessor=None, evidence=None):
        revise = predecessor is not None
        fields = dict(version="revised" if revise else "initial", frozen=arm == "frozen",
                      limits=dict(reveals=ROUNDS))
        links = [edge("question", mission), edge("method", rules[revise])]
        links.extend(edge("alternative", plan, key) for key, plan in alternatives.items())
        if revise:
            fields["revision_reason"] = "Following the discrepancy, replicate after any non-confirmation"
            links.extend([edge("previous-version", predecessor), edge("revision-evidence", evidence)])
        return lab.record("plan", fields, links)

    def signal(raw, discordant):
        return lab.record("occurrence", dict(value=[int(discordant), 1]),
                          [edge("unit", unit), edge("source-input", raw)])

    def submit(head, **request):
        return lab.call("science", "investigate", head, policy, "-", "--budget", WORK, data=request)

    strategy = version()
    x = signal(lab.blob(b"no prior evidence"), False)
    previous = None
    pin = lab.call("snapshot", domain)
    for index in range(ROUNDS):
        plan = submit(pin, step="strategize", strategy=strategy, inputs={"x": x}, previous=previous)
        decision = plan["events"][-1]
        replicate = decision["finding"]["plan"] == alternatives["true"]
        # The chosen action and its horizon are fixed before disclosing the task.
        case = reveal(domain, panel, index, replicate)
        raw = lab.blob(json.dumps(case, sort_keys=True).encode())
        outcome = grade(case)
        x = signal(raw, outcome != "confirmed")
        observed = lab.record("occurrence", dict(spent=dict(reveals=1), outcome=outcome),
                              [edge("decision", decision["id"]), edge("source-input", x)])
        trace = submit(lab.seal(), step="observe", decision=decision["id"], observation=observed)
        previous = trace["events"][-1]["id"]
        if index == 0 and arm == "adaptive" and outcome == "unsupported":
            strategy = version(strategy, previous)
        pin = lab.seal()

    lab.exchange(peer, pin)
    checked = peer.call("science", "revisit", pin, reviewer, previous, "--budget", WORK)
    if trace != checked or checked["state"] != "stopped" or len(checked["events"]) != 2 * ROUNDS:
        raise ValueError("the recipient did not reproduce the whole strategy")
    counts = Counter(confirmed=0, unsupported=0, unresolved=0)
    for i, decision in enumerate(checked["events"][::2]):
        finding = decision["finding"]
        report = checked["events"][2 * i + 1]["finding"]
        replicated = finding["plan"] == alternatives["true"]
        observed = peer.call("show", pin, report["observation"])["fields"]
        datum = peer.call("show", pin, report["outcome"])
        source, = [e["target"] for e in datum["inputs"] if e["role"] == "source-input"]
        path = Path(directory) / f"case-{i}"
        peer.call("show", pin, source, "--output", str(path.resolve()))
        case = json.loads(path.read_bytes())
        verdict = recheck(case)
        discordant = verdict != "confirmed"
        if (case != reveal(domain, panel, i, replicated) or observed["outcome"] != verdict
                or datum["fields"]["value"] != [int(discordant), 1] or report["reported"] != {"reveals": 1}
                or report["remaining"] != {"reveals": ROUNDS - i - 1}
                or finding["exploratory"] != (i > 0 and arm == "adaptive")):
            raise ValueError("the independent check disagrees with the record")
        if i:  # Never score the pilot.
            counts[verdict] += 1
            counts["replications"] += int(replicated)
            counts["reveals"] += report["reported"]["reveals"]
            counts["selection_operations"] += finding["calculation"]["operations"]
    counts["full_run_cli_calls"] = lab.calls + peer.calls
    counts["full_run_cli_reply_bytes"] = lab.reply_bytes + peer.reply_bytes
    return counts, previous


def compare(nao, domain, panels, first_panel=1):
    totals = {arm: Counter() for arm in ARMS}
    differences = []
    histories = []
    for panel in range(first_panel, first_panel + panels):
        rows = {}
        for arm in ARMS:
            with tempfile.TemporaryDirectory() as work:
                scores, end = run(nao, work, domain, panel, arm)
            totals[arm].update(scores)
            rows[arm] = scores["confirmed"]
            histories.append(dict(panel=panel, arm=arm, last_event=end, scores=scores))
        differences.append(rows["adaptive"] - rows["frozen"])
    # Resample whole paired histories. Actions within one panel are dependent.
    interval = None
    if panels > 1:
        rng = random.Random(196)
        sample = sorted(sum(rng.choices(differences, k=panels)) / (panels * (ROUNDS - 1))
                        for _ in range(4000))
        interval = [sample[99], sample[3899]]
    return dict(scores=totals, paired_confirmation_deltas=differences,
                paired_confirmation_rate_bootstrap_95=interval,
                regressions=sum(n < 0 for n in differences), ties=differences.count(0),
                histories=histories)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nao", type=Path)
    parser.add_argument("--panels", type=int, default=1)
    parser.add_argument("--first-panel", type=int, default=1)
    args = parser.parse_args()
    if args.panels < 1 or args.first_panel < 1:
        parser.error("supply a positive first panel and panel count")
    print(json.dumps({domain: compare(args.nao.resolve(), domain, args.panels, args.first_panel)
                      for domain in DOMAINS}, indent=2))
