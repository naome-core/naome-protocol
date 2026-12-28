"""Reconstruct immutable laboratory histories from their committed batches."""

from bisect import bisect_right

from wire import address, compact, envelope, identifier, only, require


def entry(raw, grant, kind=1):
    return dict(id=identifier(raw, kind), access=grant, data=raw)


def validate_entry(p, item):
    p.validate("Id", item["id"])
    p.validate("Id", item["access"])
    key, grant, raw = item["id"], item["access"], item["data"]
    require(len(raw) <= p.limits["bytes"] and grant.startswith("1:1:"), "entry bounds")
    require(identifier(raw, int(key[2])) == key, "entry ID")
    if key.startswith("1:0:"):
        kind, profile, _, _, embedded, _ = envelope(raw, p.limits)
        require(embedded == grant and profile not in p.caps["archive"]["retired_profiles"], "entry envelope")
        if profile == p.profile and kind == p.kinds["attestation"]:
            doc = p.document(raw)
            require(p.verify(doc, only(doc, "signed-original"), doc["scope"], doc["fields"]["role"],
                             [doc["subject"]], context=doc["fields"]["context"]), "attestation signature")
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
    limits = p.caps["archive"]["custody"]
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
    """Compute canonical tree identities independently of SQLite layout."""

    def __init__(self, p, source):
        self.p = p
        self.source = source
        self.limits = p.caps["archive"]
        self.history = {}
        self.entries = {}
        self.pages = {}
        self.index = {}
        self.head = None

    @property
    def tip(self):
        return self.history[self.head]

    def append(self, items, *, origins=None, bootstrap=None, delta=None, expected=None):
        p = self.p
        prior = self.history.get(self.head, {})
        if origins is None:
            origins = [self.head] if prior else []
        if bootstrap is None:
            bootstrap = not prior
        if delta is None:
            delta = [dict(id=v["id"], access=v["access"], position=None) for v in items]
        bodies = [b"" if v is None else validate_entry(p, v) for v in items]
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
        budget = self.limits["custody"]["indexed_edges"]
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
            item = dict(id=key, access=access, data=raw)
            if absent:
                require(pos is None and not raw, "absent payload")
            else:
                validate_entry(p, item)
            if pos is not None:
                size = self.limits["custody"]["block_bytes"]
                require(key.startswith("1:1:") and 0 < len(raw) <= size, "block payload")
                stream, block = pos["stream"], pos["block"]
                index = f"b/{stream}/{block:016x}"
                require(index not in changes or changes[index] == key, "conflicting block in batch")
                old = self.index.get(index)
                if old and old != key:
                    previous = self.entries[old]
                    require(previous["access"] == access and raw.startswith(previous["data"]),
                            "block extension")
                    # All positions in the batch extend the same parent, in either order.
                    require(not any(k.startswith(f"b/{stream}/") and k > index for k in self.index),
                            "non-final extension")
                changes[index] = key
                arc(stream, key)
                referenced.add(stream)
            existing = known("o/" + key)
            bind("o/" + key, identifier(b"naome-review-withheld") if absent else access)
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
            if access not in p.grants or len(edges) > budget:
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
                if len(unresolved) < self.limits["custody"]["members"]:
                    unresolved.add(key)
            bind("d/" + key, key)

        pages = self.pages.copy()
        inventory_root = update(pages, prior.get("inventory"), inventory, self.limits["tree"])
        tree = update(pages, prior.get("tree"), changes, self.limits["tree"])
        history = list(self.history)
        ancestors = [history[-(1 << i)] for i in range(len(history).bit_length())]
        descriptor = dict(origins=sorted(origins), inventory=inventory_root,
                          count=prior.get("count", 0) + len(inventory), bootstrap=bootstrap,
                          source=self.source, parent=self.head, ancestors=ancestors,
                          sequence=len(history) + 1, tree=tree, delta=delta,
                          missing=missing, unresolved=sorted(unresolved), opaque=opaque, restricted=restricted)
        head = pin(p, descriptor)
        require(expected is None or expected == head, "reconstructed head mismatch")
        self.pages = pages
        self.index.update(changes)
        self.entries.update(entries)
        self.history[head] = descriptor
        self.head = head
        return head
