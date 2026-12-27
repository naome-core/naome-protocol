"""Blind evaluation of archive collections. No adjudication key is read here."""

import argparse
import re
from collections import defaultdict
from pathlib import Path

from assessment import Evaluation, Horizon
from wire import Protocol, compact, read, require


def solve(p, cases, archives):
    p.validate("Cases", cases)
    require(cases, "empty suite")
    groups = defaultdict(list)
    for name, row in cases.items():
        require(name and re.fullmatch(r"[a-zA-Z0-9-][a-zA-Z0-9.-]*", row["archive"]), "case or archive name")
        groups[row["archive"]].append((name, row["query"]))
    submissions, errors = {}, {}
    for filename, rows in groups.items():
        path = archives / filename
        require(not path.is_symlink() and path.is_file(), "not a regular archive file")
        heads = {cases[name]["head"] for name, _ in rows}
        require(len(heads) == 1, "conflicting archive pins")
        horizon = Horizon.from_file(p, path, heads.pop())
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
    parser.add_argument("--archives", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    p = Protocol(args.spec, args.sha256)
    cases = read(args.cases.read_bytes())
    submissions, errors = solve(p, cases, args.archives or args.cases.parent)
    args.out.write_bytes(compact(submissions))
    print(compact(dict(submitted=len(submissions), errors=errors)).decode())
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
