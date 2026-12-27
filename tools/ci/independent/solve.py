"""Blind evaluation of packet collections. No adjudication key is read here."""

import argparse
import re
from collections import defaultdict
from pathlib import Path

from assessment import Evaluation, Horizon
from wire import Protocol, compact, read, require


def solve(p, cases, packets, *, trusted):
    p.validate("Cases", cases)
    require(cases, "empty suite")
    groups = defaultdict(list)
    for name, row in cases.items():
        require(name and re.fullmatch(r"[a-zA-Z0-9-][a-zA-Z0-9.-]*", row["packet"]), "case or packet name")
        groups[row["packet"]].append((name, row["query"]))
    submissions, errors = {}, {}
    for filename, rows in groups.items():
        path = packets / filename
        require(not path.is_symlink() and path.is_file(), "not a regular packet file")
        require(path.stat().st_size <= p.caps["exchange"]["bundle_bytes"], "bundle too large")
        horizon = Horizon.from_bundle(p, path.read_bytes(), trusted=trusted)
        for name, query in rows:
            try:
                ev = Evaluation(horizon, query)
                ev.issue()
                answer = dict(head=horizon.head, query=ev.query, receipt=ev.receipt)
                p.validate("CaseReceipt", answer)
                submissions[name] = answer
            except (NotImplementedError, KeyError, ValueError) as exc:
                errors[name] = f"{type(exc).__name__}: {exc}"
    return submissions, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("spec", "cases", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--packets", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--trusted-sender", action="store_true", required=True)
    args = parser.parse_args()
    p = Protocol(args.spec, args.sha256)
    cases = read(args.cases.read_bytes())
    submissions, errors = solve(p, cases, args.packets or args.cases.parent, trusted=args.trusted_sender)
    args.out.write_bytes(compact(submissions))
    print(compact(dict(submitted=len(submissions), errors=errors)).decode())
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
