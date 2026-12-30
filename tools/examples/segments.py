"""Reproduce the same sum in one run and in three verified parts.

Run python3 tools/examples/segments.py target/debug/nao on a disposable archive.
The four inputs are synthetic traces. The independent count uses Python lengths.
"""

import argparse
import json
from pathlib import Path
import tempfile

from investigation import Lab, edge


def inputs(lab):
    author = lab.blob(b"lab A")
    source = lab.blob(b"Trace lengths in bytes")
    definitions = []

    def define(body, *links):
        profile = lab.record("profile", dict(domain="calibration", version="1", definition=body),
                             [*links, edge("source-input", source), edge("responsible", author)],
                             scope="science-definition/1")
        definitions.append(profile)
        return profile

    dimension = define(dict(type="dimension", powers=[]))
    count = define(dict(type="quantity"), edge("dimension", dimension))
    sequence = define(dict(type="sequence"), edge("item-type", count))
    length = define(dict(type="method", parameters=["s"], steps=[
        dict(op="input", name="s"), dict(op="length", sequence=0)]),
        edge("parameter", sequence, "s"), edge("result-kind", count, "1"), edge("result-type", count))
    add = define(dict(type="method", parameters=["a", "b"], steps=[
        dict(op="input", name="a"), dict(op="input", name="b"), dict(op="add", left=0, right=1)]),
        edge("parameter", count, "a"), edge("parameter", count, "b"), edge("result-type", count))

    def pair(a, b):
        return lab.record("derivation", {}, [edge("method", add), edge("input", a, "a"), edge("input", b, "b")])

    samples = [bytes([n]) * (100 + n) for n in range(1, 5)]
    values = [lab.record("occurrence", {}, [edge("source-input", lab.blob(data)), edge("interpret", length)])
              for data in samples]
    left, right = pair(*values[:2]), pair(*values[2:])
    root = pair(left, right)
    plan = lab.record("plan", dict(operations=5000, read_bytes=4096), [edge("calculation", root)])
    policies = [lab.call("science", "admit", "-", data=dict(receiver=who, definitions=definitions))
                for who in ("lab A", "lab B", "recipient")]
    head = lab.call("snapshot", "measurements")
    return head, policies, plan, (left, right, root), sum(map(len, samples))


def example(nao, directory):
    lab = Lab(nao, directory, "measurements.nao")
    peer = Lab(nao, directory, "recipient.nao")
    head, policies, plan, (left, right, root), expected = inputs(lab)
    direct = lab.call("science", "compute", head, policies[-1], root)

    def run(cut, policy, part, contributions):
        request = dict(step="compute", plan=plan, part=part, contributions=contributions)
        return lab.call("science", "investigate", cut, policy, "-", data=request)

    first = run(head, policies[0], left, [])
    second = run(head, policies[1], right, [])
    checkpoint = lab.seal()
    ids = [r["events"][0]["id"] for r in (first, second)]
    if lab.call("science", "revisit", checkpoint, policies[-1], ids[0]) != first:
        raise ValueError("the interrupted result changed")
    result = run(checkpoint, policies[-1], root, ids)
    event = result["events"][-1]
    finding = event["finding"]
    combined = finding["calculation"]
    if (not finding["complete"] or combined["value"] != direct["value"]
            or direct["value"]["value"] != [expected, 1]):
        raise ValueError("the split and direct calculations must reproduce the observed sample count")
    final = lab.seal()
    lab.exchange(peer, final)
    if peer.call("science", "revisit", final, policies[-1], event["id"]) != result:
        raise ValueError("the recipient could not verify the two contributions")
    return dict(observed=expected, direct_operations=direct["operations"],
                split_operations=combined["operations"], read_bytes=finding["read_bytes"],
                checkpoint=event["id"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nao", type=Path)
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(example(parser.parse_args().nao.resolve(), work), indent=2))
