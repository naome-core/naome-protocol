"""Persistent REP indexes, inventory commitments and NAOF transfer."""

from bisect import bisect_right
from io import BytesIO

from wire import address, compact, envelope, from_hex, identifier, read, require


RETIRED = "1:1:4cc4186304700f17de71970c103911736ddee7161fa78ceb0f492cff6aef18df"


def packet(raw, grant, kind=1):
    return dict(id=identifier(raw, kind), access=grant, hex=raw.hex())


def validate_packet(p, item):
    p.validate("Packet", item)
    key, grant, raw = item["id"], item["access"], from_hex(item["hex"])
    require(len(raw) <= p.limits["bytes"] and grant.startswith("1:1:"), "packet bounds")
    require(identifier(raw, int(key[2])) == key, "packet ID")
    if key.startswith("1:0:"):
        _, profile, _, _, embedded, _ = envelope(raw, p.limits)
        require(embedded == grant and profile != RETIRED, "packet envelope")
    return raw


def canonical(p, kind, value):
    """Apply schema field order even if the input object has arbitrary key order."""
    fields = p.spec["generated"]["field_order"]
    def ordered(name, obj):
        obj = obj.copy()
        if name == "Head":
            obj.setdefault("parent", None)
            obj["delta"] = [ordered("Member", member) for member in obj["delta"]]
        elif name == "Member":
            if not obj.get("absent"):
                obj.pop("absent", None)
            pos = obj.get("position")
            obj["position"] = None if pos is None else ordered("StreamPosition", pos)
        return {k: obj[k] for k in fields[name] if k in obj}

    p.validate(kind, value)
    return compact(ordered(kind, value), ordered=True)


def manifest(p, descriptor):
    custody = identifier(canonical(p, "Head", descriptor))
    return dict(source=descriptor["source"], parents=descriptor["origins"],
                inventory=descriptor["inventory"], count=descriptor["count"], custody=custody)


def manifest_id(p, obj):
    data = canonical(p, "Manifest", obj)
    require(len(obj["source"].encode()) <= 256, "source length")
    require(obj["parents"] == sorted(obj["parents"]), "parent order")
    require(all(v.startswith("1:1:") for v in [*obj["parents"], obj["inventory"], obj["custody"]]),
            "manifest blob IDs")
    return identifier(data)


def pin(p, descriptor):
    limits = p.caps["exchange"]["custody"]
    head = manifest(p, descriptor)
    require(descriptor["tree"].startswith("1:1:"), "custody root")
    require(descriptor["unresolved"] == sorted(descriptor["unresolved"]), "unresolved order")
    require(len(descriptor["delta"]) <= limits["members"], "delta length")
    require(not descriptor["bootstrap"] or descriptor["delta"], "empty bootstrap")
    ancestors = descriptor["ancestors"]
    require(descriptor["sequence"] > 0 and len(ancestors) == (descriptor["sequence"] - 1).bit_length(),
            "ancestor count")
    require(all(x.startswith("1:1:") for x in ancestors), "ancestor kind")
    require(descriptor.get("parent") == (ancestors[0] if ancestors else None), "parent")
    return manifest_id(p, head)


def update(pages, root, changes, limits):
    """Replace only the child pages touched by this ordered batch."""
    def put(kind, rows):
        page = {kind: rows}
        raw = compact(page)
        require(len(raw) <= limits["node_bytes"], "page too large")
        key = identifier(raw)
        pages[key] = page
        return key

    def split(kind, rows):
        groups = (len(rows) + limits["fanout"] - 1) // limits["fanout"]
        result = []
        start = 0
        for n in range(groups, 0, -1):
            end = start + (len(rows) - start + n - 1) // n
            result.append([rows[start][0], put(kind, rows[start:end])])
            start = end
        return result

    def merge(key, additions):
        node = pages[key] if key else {"Leaf": []}
        if "Leaf" in node:
            data = dict(node["Leaf"])
            data.update(additions)
            return split("Leaf", [[k, data[k]] for k in sorted(data)])
        old = node["Branch"]
        bounds = [k for k, _ in old[1:]]
        groups = [[] for _ in old]
        for k, v in additions:
            groups[bisect_right(bounds, k)].append((k, v))
        rows = []
        for pair, group in zip(old, groups):
            rows.extend(merge(pair[1], group) if group else [pair])
        return split("Branch", rows)

    if not changes:
        return root or put("Leaf", [])
    pairs = merge(root, sorted(changes.items()))
    while len(pairs) > 1:
        pairs = split("Branch", pairs)
    return pairs[0][1]


class Archive:
    """An in-memory writer and receiver. A failed transfer leaves the prior state intact."""

    def __init__(self, p, source):
        self.p = p
        self.source = source
        self.limits = p.caps["exchange"]
        self.history = {}
        self.contents = {}
        self.entries = {}
        self.pages = {}
        self.index = {}
        self.cursor = None

    @property
    def tip(self):
        return self.history[self.cursor]

    def append(self, packets, *, origins=None, bootstrap=None, delta=None, expected=None):
        p = self.p
        prior = self.history.get(self.cursor, {})
        if origins is None:
            origins = [self.cursor] if prior else []
        if bootstrap is None:
            bootstrap = not prior
        if delta is None:
            delta = [dict(id=v["id"], access=v["access"], position=None) for v in packets]
        bodies = [b"" if v is None else validate_packet(p, v) for v in packets]
        require(len(bodies) == len(delta) <= self.limits["custody"]["members"], "batch size")
        ceiling = p.limits["bytes"] if len(delta) == 1 else self.limits["custody"]["batch_bytes"]
        require(sum(map(len, bodies)) <= ceiling, "batch bytes")
        additions = list(zip(delta, bodies))
        if bootstrap:
            require(delta, "empty bootstrap")
            roots = [*p.grants.values(), p.resources["kits/research-profile.txt"]]
            additions = [(dict(id=identifier(x), access=p.public, position=None), x)
                         for x in roots] + additions
        missing, opaque = prior.get("missing", 0), prior.get("opaque", 0)
        unresolved, restricted = set(prior.get("unresolved", [])), prior.get("restricted", False)
        budget = self.limits["staging"]["indexed_edges"]
        entries, changes, inventory, referenced = {}, {}, {}, set()

        def known(key):
            return changes.get(key, self.index.get(key))

        def bind(key, value):
            require(known(key) in (None, value), "binding conflict")
            changes[key] = value

        def arc(a, b):
            bind(f"f/{a}/{b}", b)
            bind(f"r/{b}/{a}", a)
            referenced.add(b)

        for member, raw in additions:
            p.validate("Member", member)
            key, access, pos = member["id"], member["access"], member.get("position")
            absent = member.get("absent", False)
            require(access.startswith("1:1:"), "access kind")
            item = dict(id=key, access=access, hex=raw.hex())
            if absent:
                require(pos is None and not raw, "absent payload")
            else:
                validate_packet(p, item)
            if pos is not None:
                size = self.limits["custody"]["block_bytes"]
                require(key.startswith("1:1:") and 0 < len(raw) <= size, "block payload")
                stream, block = pos["stream"], pos["block"]
                index = f"b/{stream}/{block:016x}"
                old = known(index)
                if old and old != key:
                    previous = entries.get(old, self.entries.get(old))
                    require(previous and previous["access"] == access and raw.hex().startswith(previous["hex"]),
                            "block extension")
                    require(known(f"b/{stream}/{block + 1:016x}") is None, "non-final extension")
                changes[index] = key
                arc(stream, key)
                referenced.add(stream)
            existing = known("o/" + key)
            bind("o/" + key, access)
            if existing is not None:
                continue
            inventory[key] = key
            if absent:
                opaque += 1
                restricted = True
                continue
            entries[key] = item
            restricted |= access not in p.grants
            referenced.add(access)
            if key != access:
                arc(key, access)
            if key.startswith("1:1:"):
                continue
            _, profile, _, edges, _, _ = envelope(raw, p.limits)
            if len(edges) > budget:
                opaque += 1
                continue
            budget -= len(edges)
            arc(key, profile)
            arc(key, access)
            for _, target, _ in edges:
                arc(key, address(target))
            try:
                doc = p.document(raw)
            except ValueError:
                opaque += 1
                continue
            if doc["kind"] == "mapping":
                opaque += 1
            if doc["kind"] == "notice":
                if not any(e["role"] in ("source-version", "target", "calibration") for e in doc["inputs"]):
                    opaque += 1
                for e in doc["inputs"]:
                    bind(f"c/{e['target']}/{key}", key)

        for key in inventory:
            if "d/" + key in self.index:
                missing -= 1
                unresolved.discard(key)
        for key in sorted(referenced):
            if known("o/" + key) is None and known("d/" + key) is None:
                missing += 1
                if len(unresolved) < 64:
                    unresolved.add(key)
            bind("d/" + key, key)

        pages = self.pages.copy()
        inventory_root = update(pages, prior.get("inventory"), inventory, self.limits["tree"])
        tree = update(pages, prior.get("tree"), changes, self.limits["tree"])
        history = list(self.history)
        ancestors = [history[-(1 << i)] for i in range(len(history).bit_length())]
        descriptor = dict(origins=sorted(origins), inventory=inventory_root,
                          count=prior.get("count", 0) + len(inventory), bootstrap=bootstrap,
                          source=self.source, parent=self.cursor, ancestors=ancestors,
                          sequence=len(history) + 1, tree=tree, delta=delta,
                          missing=missing, unresolved=sorted(unresolved), opaque=opaque, restricted=restricted)
        head = pin(p, descriptor)
        require(expected is None or expected == head, "reconstructed head mismatch")
        self.pages = pages
        self.index.update(changes)
        self.entries.update(entries)
        self.history[head] = descriptor
        self.contents[head] = bodies
        self.cursor = head
        return head

    def frame(self, head):
        """Write one step to head, authenticating it against the current tip."""
        data = bytearray(b"NAOF")

        def emit(raw):
            data.extend(len(raw).to_bytes(4, "big"))
            data.extend(raw)

        def header(key):
            raw = canonical(self.p, "Head", self.history[key])
            require(len(raw) <= self.limits["custody"]["frame_header_bytes"], "frame header bytes")
            emit(raw)

        header(head)
        key = self.cursor
        while key != head:
            header(key)
            d = self.history[key]["sequence"] - self.history[head]["sequence"]
            key = self.history[key]["ancestors"][d.bit_length() - 1]
        for raw in self.contents[head]:
            emit(raw)
        return bytes(data)

    def receive(self, data, tip):
        buf = BytesIO(data)
        require(buf.read(4) == b"NAOF", "frame magic")

        def field(maximum):
            length = buf.read(4)
            require(len(length) == 4, "field length")
            n = int.from_bytes(length, "big")
            require(n <= maximum, "field size")
            raw = buf.read(n)
            require(len(raw) == n, "truncated frame")
            return raw

        def header():
            value = read(field(self.limits["custody"]["frame_header_bytes"]))
            key = pin(self.p, value)
            require(value["source"] == self.source, "source mismatch")
            return key, value

        head, desc = header()
        require(desc.get("parent") == self.cursor, "cursor mismatch")
        key, sequence, hops = tip, None, 0
        while key != head:
            hops += 1
            require(hops <= 64, "ancestry depth")
            witness, ancestor = header()
            require(key == witness and sequence in (None, ancestor["sequence"]), "witness mismatch")
            d = ancestor["sequence"] - desc["sequence"]
            require(d > 0, "ancestry order")
            index = d.bit_length() - 1
            key = ancestor["ancestors"][index]
            sequence = ancestor["sequence"] - (1 << index)
        require(sequence in (None, desc["sequence"]), "ancestry sequence")
        packets = []
        remaining = self.p.limits["bytes"] if len(desc["delta"]) == 1 else self.limits["custody"]["batch_bytes"]
        for member in desc["delta"]:
            raw = field(remaining)
            remaining -= len(raw)
            if member.get("absent"):
                require(not raw, "absent bytes")
                packets.append(None)
            else:
                packets.append(dict(id=member["id"], access=member["access"], hex=raw.hex()))
        require(not buf.read(1), "trailing frame data")
        return self.append(packets, origins=desc["origins"], bootstrap=desc["bootstrap"],
                           delta=desc["delta"], expected=head)
