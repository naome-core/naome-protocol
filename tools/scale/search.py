"""Compare two local release CLIs on independently encoded copies of the Rust scale series.

python3 tools/scale/search.py target/release/nao --before path/to/previous/nao

The default control is inventory search and show in the same build. Each sample starts
a process. Timing excludes fixture setup, Python parsing and comparisons. No
system caches are cleared. Use tests/search/scale.rs for open-handle timings.
Pass --tokenizer FILE to count response tokens with an installed Python
tokenizers library and a local tokenizer.json. No vocabulary is downloaded.
"""
import argparse
from functools import cache
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/ci/independent"))
from wire import Protocol, identifier, link, require

tokenizer = None


@cache
def grammar(executable):
    tree = json.loads(subprocess.check_output([executable, "describe"]))["data"]
    return tree["shared"], {tuple(node["path"]) for node in tree["commands"]}


def inventory(client, head, size, predicate=None):
    # A previous build may only have a separate inventory command. Measure
    # the exact subject supported by both, always checking against the full scan.
    if ("discover",) in grammar(client[0])[1]:
        args = ["--subject", predicate["subject"]] if predicate else []
        return call(client, "discover", head, "--budget", str(size), *args)
    args = ["--filter", "-"] if predicate else []
    return call(client, "search", "--head", head, "--inventory", str(size), *args, request=predicate)


def call(client, *args, request=None, local=False):
    executable, archive = client
    flags = ["--full-ids"] if not local and "--full-ids" in grammar(executable)[0] else []
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as error, tempfile.TemporaryFile() as source:
        if request is not None:
            source.write(json.dumps(request, separators=(",", ":")).encode())
            source.seek(0)
        start = time.perf_counter_ns()
        child = subprocess.Popen([executable, *flags, "--db", archive, *args], cwd=archive.parent,
                                 stdin=source, stdout=output, stderr=error)
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = (time.perf_counter_ns() - start) // 1000
        output.seek(0)
        error.seek(0)
        payload, diagnostic = output.read(), error.read()
        require(not child.returncode and not diagnostic, (args, diagnostic[:500]))
        frame = json.loads(payload)
        require(frame["status"] in ("partial", "complete"), "unexpected result")
        require(frame["status"] == "complete" or frame["next_action"] == "continue_scan", frame["next_action"])
        rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        if local and "resume" in frame:
            require("after" not in frame["data"], "repeated local continuation")
            frame["data"]["after"] = frame["resume"]["value"]
        tokens = len(tokenizer.encode(payload.decode(), add_special_tokens=False).ids) if tokenizer else None
        return frame["data"], (elapsed, len(payload), rss, tokens)


def series(clients, size):
    protocol = Protocol(ROOT / "spec/protocol.json")
    methods, ids, batch = [], [], []
    head = None
    for row in range(size):
        if row < 128:
            doc = dict(kind="profile", subject=f"method {row}", scope="series", fields={}, inputs=[])
        else:
            i = row - 128
            phrase = "red channel" if i % 997 == 0 else "red shift in channel"
            doc = dict(kind="occurrence", subject=f"trial {i}", scope="series",
                       fields=dict(signal=f"{phrase} specimen{i:06}", measurements=[dict(ms=i)]),
                       inputs=[link("uses", methods[i % 64]), link("uses", methods[64 + (i // 64) % 64])])
        data = protocol.write(doc)
        key = identifier(data, 0)
        ids.append(key)
        if row < 128:
            methods.append(key)
        path = clients[0][1].parent / f"{len(batch)}.cbor"
        path.write_bytes(data)
        batch.append(dict(file=path.name, id=key, access=protocol.public, position=None))
        if len(batch) == 64:
            args = ["--parent", head] if head else []
            pins = {call(c, "custody", "append", "series", "-", *args, request=batch)[0]["head"] for c in clients}
            require(len(pins) == 1, "different custody history")
            head = pins.pop()
            batch.clear()
    return head, methods, sorted(ids)


def summary(costs):
    times, sizes, memory, counts = zip(*costs)
    return dict(calls=len(times), total_us=sum(times), response_bytes=sum(sizes), peak_rss_bytes=max(memory),
                response_tokens=sum(counts) if tokenizer else None)


def quantiles(times):
    ordered = sorted(times)
    return {f"p{p}_us": ordered[math.ceil(p * len(ordered) / 100) - 1] for p in (50, 95)}


def reference(before, head, methods, ids):
    # One exhaustive pass answers all eight requests. Interpret every returned
    # document outside both the search engine and the fixture writer.
    page, initial = inventory(before, head, len(ids))
    require(not page["after"] and not page["excluded"] and page["ids"] == ids, "incomplete control")
    expected = {key: [] for key in ("subject", "term", "phrase", "prefix", "range", "pair", "absent", "reverse")}
    reads = []
    for key in ids:
        doc, cost = call(before, "show", head, key)
        reads.append(cost)
        if doc["kind"] != "occurrence":
            continue
        signal = doc["fields"]["signal"]
        uses = {item["target"] for item in doc["inputs"] if item["role"] == "uses"}
        checks = dict(subject=doc["subject"] == "trial 19", term="specimen000019" in signal.split(),
                      phrase="red channel" in signal, prefix=any(w.startswith("specimen00000") for w in signal.split()),
                      range=16 <= doc["fields"]["measurements"][0]["ms"] <= 19,
                      pair={methods[3], methods[65]} <= uses, absent={methods[3], methods[4]} <= uses)
        if checks["subject"]:
            expected["reverse"] = sorted(uses)
        for name, match in checks.items():
            if match:
                expected[name].append(key)
    print(json.dumps(dict(case="reference", **summary([initial, *reads]), show=quantiles(c[0] for c in reads),
                          hits={k: len(v) for k, v in expected.items()})), flush=True)
    return expected


def run(before, after, size, rounds):
    head, methods, ids = series((before, after), size)
    refs = call(after, "describe", "--capabilities")[0]["cli"]["references"]
    # Each record in this generated inventory is public. Prove uniqueness
    # independently before comparing the local presentation with full answers.
    short = {key: key[4:4 + refs["navigation_digits"]] for key in ids}
    require(len(set(short.values())) == size, "fixture needs longer names")
    head_name = head[4:4 + refs["navigation_digits"]]
    print(json.dumps(dict(head=head, size=size, system=platform.system(), machine=platform.machine(),
                          archive_bytes=[c[1].stat().st_size for c in (before, after)])), flush=True)
    expected = reference(before, head, methods, ids)

    def uses(i):
        return {"link": {"direction": "out", "role": "uses", "filter": {"id": methods[i]}}}

    filters = dict(subject={"subject": "trial 19"}, term={"text": {"term": "specimen000019"}},
                   phrase={"text": {"phrase": "red channel"}}, prefix={"text": {"prefix": "specimen00000"}},
                   range={"field": {"path": ["measurements", 0, "ms"], "test": {"range": {"min": 16, "max": 19}}}},
                   pair={"all": [uses(3), uses(65)]}, absent={"all": [uses(3), uses(4)]},
                   reverse={"link": {"direction": "in", "role": "uses", "filter": {"id": expected["subject"][0]}}})

    def sample(mode, key):
        local = mode == "local"
        totals = []
        for _ in range(rounds):
            costs, hits, resume, seen = [], [], [], set()
            examined = 0
            while True:
                if mode == "inventory":
                    page, cost = inventory(before, head, size, filters[key])
                    require(not page["after"] and not page["excluded"], "incomplete discovery")
                    hits.extend(page["ids"])
                else:
                    flags = ["--scan"] if mode == "bypassed" else []
                    pin = head_name if local else head
                    page, cost = call(after, "search", "-", "--head", pin, *flags, *resume,
                                      request={"filter": filters[key]}, local=local)
                    require(page["index"] == ("ready" if local else mode)
                            and page["head"] == pin and not page["limited"], "coverage")
                    require(page["after"] or not page["stop"], "incomplete search")
                    hits.extend(hit["id"] for hit in page["hits"])
                costs.append(cost)
                examined += page["examined"]
                if not page["after"]:
                    break
                require(len(costs) <= size and page["after"] not in seen, "stalled cursor")
                seen.add(page["after"])
                resume = ["--after", page["after"]]
            exact = [short[item] for item in expected[key]] if local else expected[key]
            require(exact == hits, f"different result for {mode} {key}")
            totals.append(summary(costs))
            require(all(totals[0][k] == totals[-1][k] for k in ("calls", "response_bytes")), "unstable response")
        print(json.dumps(dict(case=key, mode=mode, rounds=rounds, hits=len(hits), examined=examined,
                              calls=len(costs), response_bytes=totals[0]["response_bytes"],
                              response_tokens=totals[0]["response_tokens"],
                              peak_rss_bytes=max(t["peak_rss_bytes"] for t in totals),
                              **quantiles(t["total_us"] for t in totals))), flush=True)

    sample("inventory", "subject")
    sample("bypassed", "subject")
    initial = after[1].stat().st_size
    report, build = call(after, "index", "--head", head, "--rebuild")
    require(report["records"] == size and not report["limited"], "incomplete build")
    print(json.dumps(dict(case="build", added_bytes=after[1].stat().st_size - initial, **summary([build]))), flush=True)
    for key in filters:
        sample("ready", key)
        sample("local", key)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nao", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--size", type=int, default=8192)
    parser.add_argument("--rounds", type=int, default=25)
    parser.add_argument("--tokenizer", type=Path)
    args = parser.parse_args()
    if args.tokenizer:
        from tokenizers import Tokenizer
        data = args.tokenizer.read_bytes()
        tokenizer = Tokenizer.from_str(data.decode())
        tokenizer.no_truncation()
        tokenizer.no_padding()
        print(json.dumps(dict(tokenizer_sha256=hashlib.sha256(data).hexdigest(),
                              vocabulary=tokenizer.get_vocab_size())), flush=True)
    require(sys.platform in ("darwin", "linux"), "wait4 measurements require macOS or Linux")
    require(1024 <= args.size <= 65536 and not args.size % 64 and args.rounds >= 1, "size or rounds")
    with tempfile.TemporaryDirectory() as work:
        run(((args.before or args.nao).resolve(), Path(work) / "before.nao"),
            (args.nao.resolve(), Path(work) / "after.nao"), args.size, args.rounds)
