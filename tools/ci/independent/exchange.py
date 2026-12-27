"""Generate and validate complete, ranged and point exchanges using pinned roots."""

from bisect import bisect_right
from itertools import islice

from custody import manifest, manifest_id, pin, validate_packet
from wire import compact, envelope, from_hex, identifier, read, require


class Paths:
    def __init__(self, p, pages):
        self.p = p
        self.limits = p.caps["exchange"]["tree"]
        self.pages = pages
        self.used = {}

    def walk(self, root, *, after=None, search=None, inventory=True):
        """For a range traverse one more entry than was requested to prove exhaustion."""
        def visit(key, depth, lo, hi):
            require(depth <= self.limits["depth"] and key in self.pages, "missing or deep witness")
            page = self.pages[key]
            if key not in self.used:
                self.p.validate("Page", page)
                raw = compact(page)
                require(len(raw) <= self.limits["node_bytes"] and identifier(raw) == key, "page identity")
                self.used[key] = page
            leaf = "Leaf" in page
            rows = page["Leaf" if leaf else "Branch"]
            keys = [k for k, _ in rows]
            require(len(rows) <= self.limits["fanout"] and keys == sorted(set(keys)), "page order")
            if not rows:
                require(depth == 0 and leaf, "empty child")
                return
            require((lo is None or keys[0] == lo) and (hi is None or keys[-1] < hi), "page bounds")
            if leaf:
                if inventory:
                    require(all(k == v for k, v in rows), "inventory key")
                for k, v in rows:
                    if (after is None or after < k) and (search is None or search == k):
                        yield k, v
                return
            if search is not None:
                i = bisect_right(keys, search) - 1
                require(i >= 0, "missing key")
                children = [i]
            else:
                children = range(len(rows))
            for i in children:
                k, child = rows[i]
                upper = keys[i + 1] if i + 1 < len(rows) else hi
                if after is None or upper is None or upper > after:
                    yield from visit(child, depth + 1, k, upper)

        yield from visit(root, 0, None, None)

    def lookup(self, root, key, expected, inventory=True):
        require(list(self.walk(root, search=key, inventory=inventory)) == [(key, expected)], "missing binding")

    def permission(self, desc, item):
        grant = item["access"]
        require(grant in self.p.grants, "unrecognized disclosure grant")
        self.lookup(desc["tree"], "o/" + item["id"], grant, False)
        self.lookup(desc["tree"], "o/" + grant, self.p.public, False)

    def complete(self, snapshot):
        ids = [key for key, _ in self.walk(snapshot["inventory"])]
        require(len(ids) == snapshot["count"], "wrong inventory count")
        return ids

    def segment(self, snapshot, after, size):
        if after is not None:
            self.lookup(snapshot["inventory"], after, after)
        ids = [k for k, _ in islice(self.walk(snapshot["inventory"], after=after), size + 1)]
        return ids[:size], len(ids) <= size

    def historical(self, packets):
        for item in packets:
            if not item["id"].startswith("1:1:") or len(item["hex"]) > 2 * self.p.caps["exchange"]["manifest_bytes"]:
                continue
            try:
                earlier = read(from_hex(item["hex"]))
                if manifest_id(self.p, earlier) != item["id"]:
                    continue
            except (ValueError, KeyError, TypeError):
                continue
            if earlier["inventory"] in self.pages:
                self.complete(earlier)


def bundle(archive):
    snapshot = manifest(archive.p, archive.tip)
    paths = Paths(archive.p, archive.pages)
    ids = paths.complete(snapshot)
    packets = [archive.entries[k] for k in ids if k in archive.entries]
    paths.historical(packets)
    return dict(snapshot=snapshot, head=archive.cursor, pages=paths.used, packets=packets)


def stream(p, document):
    header = dict(format=p.caps["exchange"]["stream"]["format"],
                  snapshot=document["snapshot"], head=document["head"])
    witnesses = [dict(page=k, data=v) for k, v in document["pages"].items()]
    return b"".join(compact(row) + b"\n" for row in [header, *witnesses, *document["packets"], None])


def ordered_packets(p, packets, ids):
    keys = [v["id"] for v in packets]
    require(keys == sorted(set(keys)) and set(keys) <= set(ids), "packet inventory order")
    for item in packets:
        validate_packet(p, item)


def complete_transfer(p, data, *, trusted, streaming=False):
    require(trusted, "sender trust required")
    limits = p.caps["exchange"]
    if streaming:
        rows = data.split(b"\n")
        require(len(rows) >= 3 and rows[-2:] == [b"null", b""], "stream termination")
        require(len(rows[0]) <= limits["stream"]["header_bytes"], "header size")
        header = read(rows[0])
        p.validate("Header", header)
        doc = dict(snapshot=header["snapshot"], head=header["head"], pages={}, packets=[])
        walk = Paths(p, doc["pages"])
        for raw in rows[1:-2]:
            require(len(raw) <= limits["stream"]["row_bytes"], "row size")
            row = read(raw)
            p.validate("StreamRow", row)
            require(row is not None, "early termination")
            if "page" in row:
                require(row["page"] not in doc["pages"], "duplicate witness")
                doc["pages"][row["page"]] = row["data"]
            else:
                walk.lookup(doc["snapshot"]["inventory"], row["id"], row["id"])
                doc["packets"].append(row)
    else:
        require(len(data) <= limits["bundle_bytes"], "bundle size")
        doc = read(data)
    p.validate("WireBundle", doc)
    require(doc.get("continuation") is None, "partial bundle")
    require(manifest_id(p, doc["snapshot"]) == doc["head"], "manifest pin")
    paths = Paths(p, doc.get("pages", {}))
    ids = paths.complete(doc["snapshot"])
    ordered_packets(p, doc["packets"], ids)
    paths.historical(doc["packets"])
    require(paths.pages == paths.used, "unused bundle witness")
    return doc


def ranges(archive, size):
    p, desc = archive.p, archive.tip
    require(not desc["restricted"] and 0 < size <= p.caps["exchange"]["page"]["members"], "range")
    snapshot = manifest(p, desc)
    after = None
    sent = set()
    while True:
        paths = Paths(p, archive.pages)
        members, complete = paths.segment(snapshot, after, size)
        packets = [archive.entries[k] for k in members if k in archive.entries]
        for item in packets:
            paths.permission(desc, item)
        paths.historical(packets)
        last = members[-1] if members else after
        pages = {k: v for k, v in paths.used.items() if k not in sent}
        yield dict(format=p.caps["exchange"]["page"]["format"], head=archive.cursor,
                   manifest=snapshot, descriptor=desc, after=after, last=last, examined=len(members),
                   complete=complete, packets=packets, pages=pages)
        if complete:
            return
        sent.update(pages)
        after = last


class Receiver:
    """Verified pages and range acknowledgments persist across interruptions."""

    def __init__(self, p, head):
        self.p, self.head = p, head
        self.pages, self.packets, self.ids = {}, {}, []
        self.after, self.done = None, False

    def accept(self, data):
        require(len(data) <= self.p.caps["exchange"]["page"]["bytes"], "page size")
        page = read(data)
        self.p.validate("ExchangePage", page)
        desc, snapshot, after = page["descriptor"], page["manifest"], page.get("after")
        require(page["head"] == self.head == pin(self.p, desc) and not desc["restricted"], "pin")
        require(manifest(self.p, desc) == snapshot, "descriptor binding")
        paths = Paths(self.p, self.pages | page["pages"])
        ids, complete = paths.segment(snapshot, after, page["examined"])
        last = ids[-1] if ids else after
        require(len(ids) == page["examined"] and (ids or complete), "range length")
        require(last == page.get("last") and complete == page["complete"], "range end")
        ordered_packets(self.p, page["packets"], ids)
        packets = {}
        for v in page["packets"]:
            paths.permission(desc, v)
            require(self.packets.get(v["id"], v) == v, "binding conflict")
            packets[v["id"]] = v
        paths.historical(page["packets"])
        require(page["pages"].keys() <= paths.used.keys(), "unused range witness")
        if after != self.after:
            if last is None or self.after is None or last > self.after:
                return self.after
        else:
            count = len(self.ids) + len(ids)
            require((count == desc["count"] if complete else count < desc["count"]), "range count")
            self.ids.extend(ids)
            self.after, self.done = last, complete
        self.pages.update(page["pages"])
        self.packets.update(packets)
        return self.after


def proof(archive, members):
    p, desc = archive.p, archive.tip
    paths = Paths(p, archive.pages)
    required = {p.public, *members}
    for key in members:
        if key.startswith("1:0:"):
            required.add(envelope(from_hex(archive.entries[key]["hex"]), p.limits)[1])
    required.update(archive.entries[k]["access"] for k in list(required))
    packets = []
    for key in sorted(required):
        item = archive.entries[key]
        paths.lookup(desc["inventory"], key, key)
        paths.permission(desc, item)
        packets.append(item)
    return dict(version=p.caps["exchange"]["member"]["version"], descriptor=desc,
                members=sorted(members), packets=packets, pages=paths.used)


def receive_proof(p, data, head):
    limits = p.caps["exchange"]["member"]
    require(len(data) <= limits["bytes"], "proof size")
    doc = read(data)
    p.validate("MemberProof", doc)
    desc, members = doc["descriptor"], doc["members"]
    require(head == pin(p, desc) and not desc["restricted"], "proof pin")
    require(members == sorted(members), "member order")
    require(len(doc["packets"]) <= limits["packets_per_member"] * len(members), "packet count")
    require(len(doc["pages"]) <= limits["pages_per_member"] * len(members), "path count")
    paths = Paths(p, doc["pages"])
    packets = {}
    required = set(members) | {p.public}
    for item in doc["packets"]:
        raw = validate_packet(p, item)
        key = item["id"]
        require(key not in packets, "duplicate proof packet")
        paths.lookup(desc["inventory"], key, key)
        paths.permission(desc, item)
        packets[key] = item
        if key in members and key.startswith("1:0:"):
            required.add(envelope(raw, p.limits)[1])
    require(required <= packets.keys(), "missing disclosure")
    required.update(packets[k]["access"] for k in list(required))
    require(packets.keys() == required and paths.pages == paths.used, "unused disclosure")
    return packets
