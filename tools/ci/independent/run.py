"""Generate disposable artifacts and self-check the independent reader and writer."""

import argparse
from copy import deepcopy
from pathlib import Path

from assessment import Horizon, replay
from custody import Archive, packet
from exchange import Receiver, bundle, complete_transfer, proof, ranges, receive_proof, stream
from studies import (budget, calibrated, computed, disclosure, measurements, observations, portable, proof_trees,
                     reviewed, selected_rows, signed, survey)
from vectors import rejects, verify, verify_modules
from wire import Protocol, compact, from_hex, identifier, link, require


def export(archive, name, members, cases, root, index):
    p, head = archive.p, archive.cursor
    study = dict(name=name, source=archive.source, head=head, frames=[], pages=[], cases=cases)
    index["studies"].append(study)
    (root / name).mkdir(exist_ok=True)

    def save(filename, data):
        path = Path(name) / filename
        (root / path).write_bytes(data)
        return path.as_posix()

    def reject(label, kind, data, check):
        try:
            check(data)
        except ValueError:
            index["invalid"].append(dict(name=f"{name}-{label}", format=kind, head=head,
                                         path=save(f"invalid-{label}", data)))
            return
        raise AssertionError(f"accepted invalid {label}")

    doc = bundle(archive)
    encoded = compact(doc)
    rows = stream(p, doc)
    study["bundle"] = save("bundle.json", encoded)
    study["stream"] = save("stream.jsonl", rows)
    require(complete_transfer(p, encoded, trusted=True) == doc, "bundle round trip")
    if cases:
        horizon = Horizon.from_bundle(p, encoded, trusted=True)
        for case in cases:
            original = {key: case[key] for key in ("id", "hex", "access")}
            require(replay({head: horizon}, p, original), "bundle replay")
        forged = p.document(from_hex(cases[0]["hex"]))
        receipt = forged["fields"]["original_transcript"]
        receipt["horizon_complete"] = not receipt["horizon_complete"]
        grant = cases[0]["access"]
        changed = packet(p.write(forged, grant), grant, 0)
        require(not replay({head: horizon}, p, changed), "accepted altered receipt")
    require(complete_transfer(p, rows, trusted=True, streaming=True) == doc, "stream round trip")
    receiver = Receiver(p, head)
    for i, page in enumerate(ranges(archive, 7)):
        raw = compact(page)
        study["pages"].append(save(f"page-{i}.json", raw))
        require(receiver.accept(raw) == page["last"], "page acknowledgement")
        require(receiver.accept(raw) == page["last"], "page retry")
        if i == 0:
            bad = dict(page, last=identifier(b"wrong cursor"))
            reject("cursor", "page", compact(bad), Receiver(p, head).accept)
    require(receiver.done and receiver.packets == archive.entries, "page completion")
    point = proof(archive, members)
    raw = compact(point)
    study["proof"] = save("proof.json", raw)
    require(set(members) <= receive_proof(p, raw, head).keys(), "point disclosure")
    replica = Archive(p, archive.source)
    for i, expected in enumerate(archive.history):
        cursor = replica.cursor
        frame = archive.frame(expected)
        study["frames"].append(dict(cursor=cursor, head=expected, path=save(f"delta-{i}.naof", frame)))
        if i == 0:
            def attempt(data):
                replica.receive(data, head)
            reject("truncated", "frame", frame[:-1], attempt)
            reject("trailing", "frame", frame + b"\0", attempt)
            reject("mutation", "frame", frame[:-1] + bytes([frame[-1] ^ 1]), attempt)
            require(replica.cursor is None and not replica.entries, "failed frame mutated receiver")
        elif i == 1:
            before = replica.entries.copy()
            rejects(replica.receive, frame[:-1], head)
            require(replica.cursor == cursor and replica.entries == before, "interrupted continuation")
        require(replica.receive(frame, head) == expected, "frame head")
    require(replica.entries == archive.entries and replica.index == archive.index, "replica state")
    bad = deepcopy(doc)
    bad["packets"][0]["hex"] += "00"
    reject("packet", "bundle", compact(bad), lambda b: complete_transfer(p, b, trusted=True))
    reject("unterminated", "stream", rows[:-5], lambda b: complete_transfer(p, b, trusted=True, streaming=True))
    reject("missing-proof", "proof", compact(dict(point, packets=point["packets"][:-1])),
           lambda b: receive_proof(p, b, head))


def mixed(p, root, index):
    archive = Archive(p, "alpine-series")
    read_only = next(key for key in p.grants if key != p.public)
    previous = None
    samples = []
    for i in range(6):
        grant = p.public if i % 2 == 0 else read_only
        sources = [packet(f"{i},{j},{i * 13 + j}\n".encode(), grant) for j in range(6)]
        links = [link("source-input", s["id"], f"row-{j}") for j, s in enumerate(sources)]
        if previous:
            links.append(link("previous-result", previous))
        doc = dict(kind="occurrence", subject="alpine weather", scope="daily", fields=dict(day=i), inputs=links)
        record = packet(p.write(doc, grant), grant, 0)
        archive.append([sources[0], record, *sources[1:]])
        previous = record["id"]
        samples.append(previous)
    export(archive, "mixed", [samples[0], samples[-1]], [], root, index)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    p = Protocol(args.spec, args.sha256)
    verify_modules(args.spec, args.out, p.spec)
    verify(p)
    index = dict(studies=[], invalid=[])
    mixed(p, args.out, index)
    for study in (budget, signed, computed, reviewed, portable, survey, proof_trees,
                  measurements, observations, disclosure, calibrated, selected_rows):
        study(p, args.out, index, export)
    (args.out / "index.json").write_bytes(compact(index))
    counts = dict(studies=len(index["studies"]), invalid=len(index["invalid"]),
                  cases=sum(len(s["cases"]) for s in index["studies"]),
                  partial=sum(len(s.get("partial", {}).get("cases", [])) for s in index["studies"]))
    print(compact(counts).decode())


if __name__ == "__main__":
    main()
