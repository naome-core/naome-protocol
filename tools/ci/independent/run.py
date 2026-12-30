"""Generate disposable artifacts and self-check the independent reader and writer."""

import argparse
from contextlib import closing
import shutil
import sqlite3
from pathlib import Path

from assessment import Horizon, replay
from custody import Archive, entry
from archive import inspect, write
from studies import (budget, calibrated, computed, disclosure, measurements, observations, portable, proof_trees,
                     reviewed, selected_rows, signed, survey)
from vectors import rejects, verify, verify_modules
from wire import Protocol, catalog, compact, from_hex, identifier, link, require


def export(archive, name, members, cases, root, index):
    p, head = archive.p, archive.head
    study = dict(name=name, source=archive.source, head=head, members=sorted(members), cases=cases)
    index["studies"].append(study)
    directory = root / name
    directory.mkdir()
    full = directory / "study.nao"
    point = directory / "reading.nao"
    write(full, archive)
    write(point, archive, members=members)
    horizon = Horizon.from_file(p, full, head)
    require(horizon.entries == archive.entries, "reconstructed entries")
    proved = inspect(p, point, head, members)[1]
    require(set(members) <= proved.keys() and all(archive.entries[k] == v for k, v in proved.items()),
            "point membership")
    rejects(inspect, p, full, identifier(b"other pin"))
    rejects(inspect, p, point, head)
    if cases:
        for case in cases:
            original = entry(from_hex(case["receipt_hex"]), case["access"], 0)
            require(replay({head: horizon}, p, original), "archive replay")
        forged = p.document(from_hex(cases[0]["receipt_hex"]))
        receipt = forged["fields"]["original_transcript"]
        receipt["horizon_complete"] = not receipt["horizon_complete"]
        grant = cases[0]["access"]
        changed = entry(p.write(forged, grant), grant, 0)
        require(not replay({head: horizon}, p, changed), "accepted altered receipt")

    def reject(label, sql, *args, selected=()):
        path = directory / (label + ".nao")
        shutil.copyfile(point if selected else full, path)
        with closing(sqlite3.connect(path)) as db, db:
            values = [catalog(arg) if isinstance(arg, str) else arg for arg in args]
            require(db.execute(sql, values).rowcount == 1, "mutation did not change one row")
        rejects(inspect, p, path, head, selected)
        index["invalid"].append(dict(name=f"{name}-{label}", head=head,
                                     path=path.relative_to(root).as_posix(), members=selected))

    reject("wrong-bytes", "UPDATE objects SET data=x'00' WHERE id=?", members[0])
    reject("wrong-grant", "UPDATE objects SET access=? WHERE id=?", identifier(b"other grant"), members[0])
    reject("missing-proof", "DELETE FROM custody_pages WHERE id=?", archive.tip["tree"], selected=members)
    reject("missing-inventory", "DELETE FROM custody_pages WHERE id=?", archive.tip["inventory"])
    reject("missing-payload", "DELETE FROM objects WHERE id=?", members[0])
    if archive.tip["parent"]:
        reject("missing-predecessor", "DELETE FROM custody_heads WHERE id=?", archive.tip["parent"])
    if name == "mixed":
        reject("truncated-descriptor", "UPDATE custody_heads SET data=x'ff' WHERE id=?", head)
        reject("unknown-escape", "UPDATE heads SET manifest=? WHERE id=?", b"\xff\x02" + bytes(32), head)
        reject("short-object", "UPDATE objects SET data=x'ff00',unpacked=68 WHERE id=?", members[0])
        reject("wrong-size", "UPDATE objects SET data=?,unpacked=67 WHERE id=?",
               b"\xff" + catalog(members[0]), members[0])
        reject("short-catalog-key", "UPDATE objects SET access=? WHERE id=?", bytes(32), members[0])
        reject("long-catalog-key", "UPDATE objects SET access=? WHERE id=?", bytes(34), members[0])
        reject("wrong-bootstrap", "UPDATE objects SET data=? WHERE id=?",
               b'{"purposes":["read","train"],"version":1}', p.public)
        reject("missing-bootstrap", "DELETE FROM objects WHERE id=?", p.profile, selected=members)
        reject("private-bootstrap", "UPDATE objects SET point_only=1 WHERE id=?", p.public)
        parent, = archive.tip["origins"]
        reject("wrong-group", "INSERT INTO archive_groups VALUES(?, ?)", parent, b"{}")
        reject("oversized-group", "INSERT INTO archive_groups VALUES(?, zeroblob(?))",
               parent, p.caps["archive"]["manifest_bytes"] + 1)
        reject("oversized-header", "UPDATE heads SET manifest=zeroblob(?) WHERE id=?",
               p.caps["archive"]["manifest_bytes"] + 1, head)


def mixed(p, root, index):
    archive = Archive(p, "alpine-series")
    custom = entry(b'{"purposes":["read","audit"],"version":1}', p.public)
    previous = None
    samples = []
    for i in range(6):
        grant = p.public if i % 2 == 0 else custom["id"]
        sources = [entry(f"{i},{j},{i * 13 + j}\n".encode(), grant) for j in range(6)]
        links = [link("source-input", s["id"], f"row-{j}") for j, s in enumerate(sources)]
        if previous:
            links.append(link("previous-result", previous))
        doc = dict(kind="occurrence", subject="alpine weather", scope="daily", fields=dict(day=i), inputs=links)
        record = entry(p.write(doc, grant), grant, 0)
        archive.append(([custom] if i == 0 else []) + [sources[0], record, *sources[1:]])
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
