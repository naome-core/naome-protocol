"""Independent reader and writer for bounded .nao interoperability studies."""

import re
import sqlite3
import zlib
from bisect import bisect_right
from contextlib import closing

from custody import Archive, canonical, manifest, manifest_id, pin, validate_entry
from wire import catalog, catalog_id, compact, envelope, expanded, identifier, member_bytes, read, require


class Paths:
    def __init__(self, p, pages):
        self.p = p
        self.limits = p.caps["archive"]["tree"]
        self.pages = pages
        self.used = {}

    def walk(self, root, *, search=None, inventory=True):
        def visit(key, depth, lo, hi):
            require(depth <= self.limits["depth"], "deep witness")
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
                    if search is None or search == k:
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
                yield from visit(child, depth + 1, k, upper)

        yield from visit(root, 0, None, None)

    def lookup(self, root, key, expected, inventory=True):
        require(list(self.walk(root, search=key, inventory=inventory)) == [(key, expected)], "missing binding")

    def binding(self, desc, member):
        rows = list(self.walk(desc["tree"], search="o/" + member, inventory=False))
        require(len(rows) == 1, "missing access path")
        return rows[0][1]

    def permission(self, desc, item):
        grant = item["access"]
        self.lookup(desc["inventory"], item["id"], item["id"])
        self.lookup(desc["inventory"], grant, grant)
        self.lookup(desc["tree"], "o/" + item["id"], grant, False)
        self.lookup(desc["tree"], "o/" + grant, self.p.public, False)

    def complete(self, snapshot):
        ids = [key for key, _ in self.walk(snapshot["inventory"])]
        require(len(ids) == snapshot["count"], "wrong inventory count")
        return ids

def decode_page(raw, limits):
    """Expand the optional storage encodings before verifying the canonical ID."""
    maximum = limits["node_bytes"]
    require(0 < len(raw) <= maximum, "stored page size")
    if raw[0] == 3:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(raw[1:], maximum + 1)
        require(0 < len(raw) <= maximum and decoder.eof and not decoder.unused_data, "zlib bounds")
    if raw[0] not in (4, 5):
        raw = expanded(raw, maximum)
        page = read(raw)
        require(compact(page) == raw, "noncanonical page")
        return page
    dictionary, rows = [], []
    offset = 1

    def value():
        nonlocal offset
        require(offset < len(raw), "short page")
        tag = raw[offset]
        offset += 1
        if tag >= 2:
            require(tag - 2 < len(dictionary), "invalid reference")
            return dictionary[tag - 2]
        require(offset + 32 <= len(raw), "truncated digest")
        key = f"1:{tag}:" + raw[offset:offset+32].hex()
        offset += 32
        dictionary.append(key)
        return key

    while offset < len(raw):
        require(len(rows) < limits["fanout"], "dictionary page length")
        prefix = raw[offset]
        offset += 1
        require(prefix in b"\x00odrfc", "dictionary prefix")
        key = value() if not prefix else chr(prefix) + "/" + value()
        if prefix in b"rfc":
            key += "/" + value()
        rows.append([key, value()])
    require(rows, "empty dictionary")
    return {"Leaf" if raw[0] == 4 else "Branch": rows}


def point_members(p, requested, get):
    """A read grant includes policy and syntax, without following research inputs."""
    require(0 < len(requested) <= p.caps["archive"]["custody"]["members"], "point count")
    result, todo = {}, list(requested)
    while todo:
        key = todo.pop()
        if key in result:
            continue
        item = get(key)
        raw = validate_entry(p, item)
        result[key] = item
        todo.append(item["access"])
        if key.startswith("1:0:"):
            require(key in requested, "record used as syntax or policy")
            todo.append(envelope(raw, p.limits)[1])
    return result


def write(path, archive, *, omit=(), members=()):
    """Write raw canonical JSON tree pages, deliberately exercising a different physical layout."""
    p, head = archive.p, archive.head
    paths = Paths(p, archive.pages)
    if members:
        entries = point_members(p, members, archive.entries.__getitem__)
        for item in entries.values():
            paths.permission(archive.tip, item)
        pages = paths.used
        history = {head: archive.tip}
    else:
        entries = {k: v for k, v in archive.entries.items() if k not in omit}
        pages, history = archive.pages, archive.history
    path.touch(exist_ok=False)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(f'PRAGMA application_id={p.caps["archive"]["application_id"]}')
        db.executescript(p.spec["generated"]["archive_schema"])
        db.executemany("INSERT INTO custody_pages VALUES(?, ?)", ((catalog(k), compact(v)) for k, v in pages.items()))
        for key, desc in history.items():
            rebuilt = -1 if members or (omit and key != head) else int(not omit)
            db.execute("INSERT INTO custody_heads VALUES(?, ?, ?)",
                       (catalog(key), canonical(p, "Head", desc), rebuilt))
            if not (omit or members):
                db.executemany("INSERT INTO custody_jumps VALUES(?, ?, ?)",
                               ((catalog(key), i, catalog(ancestor)) for i, ancestor in enumerate(desc["ancestors"])))
        if members:
            db.executemany("INSERT INTO archive_point_access VALUES(?, ?, ?, 1)",
                           ((catalog(head), catalog(key), catalog(item["access"])) for key, item in entries.items()))
        else:
            db.execute("INSERT INTO heads VALUES(?, ?, 0)", (catalog(head), canonical(p, "Manifest", manifest(p, archive.tip))))
            db.executemany("INSERT INTO archive_omissions VALUES(?, ?)", ((catalog(head), catalog(key)) for key in omit))
        # These two local bootstrap objects exist even in a point disclosure.
        for value in [p.grants[p.public], p.resources["kits/research-profile.txt"]]:
            key = identifier(value)
            if key not in entries:
                db.execute("INSERT INTO objects(id,data,access) VALUES(?,?,?)", (catalog(key), value, catalog(p.public)))
        db.executemany("INSERT INTO objects(id,data,access,point_only) VALUES(?,?,?,?)", (
            (catalog(k), item["data"], catalog(item["access"]), bool(members) and k not in p.grants and k != p.profile)
            for k, item in entries.items()
        ))


def schema(db):
    # This edition uses no quoted names or string literals.
    tokens = re.compile(r"--[^\n]*|/\*.*?\*/|[ \t\r\n\f]+|([A-Za-z0-9_]+|[.,();=])|(.)", re.S)
    query = "SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name COLLATE NOCASE"
    for sql, in db.execute(query):
        require(isinstance(sql, str), "missing schema definition")
        words = []
        for word, invalid in tokens.findall(sql):
            require(not invalid, "unsupported schema syntax")
            if word:
                words.append(word.lower())
        yield words


def inspect(p, path, head, members=()):
    """Verify only the requested pin. This reference implementation handles small fixtures."""
    caps = p.caps["archive"]
    require(path.is_file() and path.stat().st_size <= 256 << 20, "reference archive size")
    path = path.resolve()
    for suffix in ("-wal", "-shm", "-journal"):
        adjacent = path.with_name(path.name + suffix)
        require(not adjacent.exists() and not adjacent.is_symlink(), "expected a closed, standalone archive")
    with path.open("rb") as file:
        header = file.read(20)
    require(header[:16] == b"SQLite format 3\0" and header[18:] == b"\x01\x01", "archive header")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, p.limits["bytes"] + 65536)
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("BEGIN")
        require(db.execute("PRAGMA application_id").fetchone() == (caps["application_id"],), "application ID")
        require(db.execute("PRAGMA encoding").fetchone() == ("UTF-8",), "archive encoding")
        require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",), "external journal")
        with closing(sqlite3.connect(":memory:")) as model:
            model.executescript(p.spec["generated"]["archive_schema"])
            require(list(schema(db)) == list(schema(model)), "schema does not match the edition")

        def fetch(query, *args):
            row = db.execute(query, args).fetchone()
            require(row is not None, "missing archive evidence")
            return row[0]

        for value in [p.grants[p.public], p.resources["kits/research-profile.txt"]]:
            require(fetch("SELECT data FROM objects WHERE id=? AND access=? AND point_only=0 AND unpacked IS NULL",
                          catalog(identifier(value)), catalog(p.public)) == value, "unsupported archive bootstrap")

        def descriptor(key):
            raw = fetch("SELECT data FROM custody_heads WHERE id=? AND length(data)<=?",
                        catalog(key), caps["descriptor_bytes"])
            raw = expanded(raw, caps["descriptor_bytes"])
            desc = read(raw)
            require(pin(p, desc) == key and raw == canonical(p, "Head", desc), "custody pin")
            return desc

        def content(key):
            row = db.execute("SELECT data,access,unpacked FROM objects WHERE id=?", (catalog(key),)).fetchone()
            require(row is not None and row[0] is not None, "missing member")
            return dict(id=key, data=member_bytes(row[0], row[2], p.limits["bytes"]), access=catalog_id(row[1]))

        class Pages(dict):
            def __missing__(self, key):
                data = fetch("SELECT data FROM custody_pages WHERE id=? AND length(data)<=?",
                             catalog(key), caps["tree"]["node_bytes"])
                self[key] = decode_page(data, caps["tree"])
                return self[key]

        desc = descriptor(head)
        paths = Paths(p, Pages())
        if members:
            entries = point_members(p, members, content)
            for key, item in entries.items():
                paths.permission(desc, item)
                require(fetch("SELECT access FROM archive_point_access WHERE head=? AND member=? AND issued",
                              catalog(head), catalog(key)) == catalog(item["access"]), "point scope")
            ids = sorted(entries)
        else:
            raw = fetch("SELECT manifest FROM heads WHERE id=? AND length(manifest)<=?", catalog(head), caps["manifest_bytes"])
            raw = expanded(raw, caps["manifest_bytes"])
            require(raw == canonical(p, "Manifest", manifest(p, desc)), "manifest pin")
            parents, visited = list(desc["origins"]), set()
            while parents:
                parent = parents.pop()
                if parent in visited:
                    continue
                visited.add(parent)
                row = db.execute("SELECT manifest FROM archive_groups WHERE id=?", (catalog(parent),)).fetchone()
                if row is not None:
                    raw = expanded(row[0], caps["manifest_bytes"])
                    require(identifier(raw) == parent, "group pin")
                    group = read(raw)
                    require(manifest_id(p, group) == parent, "noncanonical group")
                    parents.extend(group["parents"])
            ids, entries = paths.complete(desc), {}
            for key in ids:
                if paths.binding(desc, key) == identifier(b"naome-review-withheld"):
                    continue
                if db.execute("SELECT 1 FROM archive_omissions WHERE head=? AND member=?", (catalog(head), catalog(key))).fetchone():
                    continue
                if db.execute("SELECT 1 FROM objects WHERE id=? AND data IS NULL", (catalog(key),)).fetchone():
                    continue
                require(not db.execute("SELECT 1 FROM objects WHERE id=? AND point_only", (catalog(key),)).fetchone(),
                        "read-only point supplied as general evidence")
                item = content(key)
                validate_entry(p, item)
                paths.permission(desc, item)
                entries[key] = item
            chain = [(head, desc)]
            while prior := chain[-1][1]["parent"]:
                earlier = descriptor(prior)
                require(earlier["source"] == desc["source"] and earlier["sequence"] + 1 == chain[-1][1]["sequence"],
                        "nonconsecutive history")
                chain.append((prior, earlier))
            if len(entries) == len(ids):
                rebuilt = Archive(p, desc["source"])
                for key, batch in reversed(chain):
                    require(all(row["id"] in entries for row in batch["delta"]), "missing historical object")
                    rebuilt.append([entries[row["id"]] for row in batch["delta"]], origins=batch["origins"],
                                   bootstrap=batch["bootstrap"], delta=batch["delta"], expected=key)
                require(rebuilt.entries == entries, "recomputed contents")
            for key, item in entries.items():
                if not key.startswith("1:1:") or len(item["data"]) > caps["manifest_bytes"]:
                    continue
                try:
                    snapshot = read(item["data"])
                    if manifest_id(p, snapshot) != key:
                        continue
                except (ValueError, KeyError, TypeError):
                    continue
                if db.execute("SELECT 1 FROM custody_heads WHERE id=? AND rebuilt IN (0,1)", (catalog(key),)).fetchone():
                    earlier = descriptor(key)
                    # Check all earlier bindings, including absences. A later
                    # grant cannot stand in for the earlier custody path.
                    for member in paths.complete(snapshot):
                        paths.binding(earlier, member)
        for item in entries.values():
            grant = entries.get(item["access"])
            require(grant and grant["access"] == p.public, "missing policy")
            policy = read(grant["data"])
            p.validate("Access", policy)
            require("read" in policy["purposes"], "unreadable policy")
        return ids, entries, paths.used
