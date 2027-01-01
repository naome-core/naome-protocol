"""Public carrier vectors and small boundary tests independent of all study data."""

import re
import zlib
from hashlib import sha256

from custody import Archive, entry, manifest
from wire import (Limit, catalog, catalog_id, cbor, compact, decode, envelope, from_hex, identifier,
                  member_bytes, only, payload, read, recover_payload, require)


def tagged(value):
    if type(value) is list:
        return ["a", *map(tagged, value)]
    if type(value) is bytes:
        return ["b", value.hex()]
    return ["t", value] if type(value) is str else ["u", str(value)]


def answer(p, phase, data, context):
    try:
        if phase == "budget" and len(data) > context:
            return "unknown", b"byte-limit"
        if phase in ("term", "budget"):
            return "pass", compact(tagged(decode(data, p.limits)))
        _, profile, _, _, _, critical = envelope(data, p.limits)
        if phase == "record":
            return "pass", identifier(data, 0)[4:].encode()
        if profile == p.profile and not critical:
            return "pass", b"known-profile"
        return "unknown", b"missing-profile"
    except Limit:
        return "unknown", b"decoder-limit"
    except ValueError:
        return "fail", b"invalid"


def run_kit(p):
    raw = p.resources["kits/A.json"]
    require(sha256(raw).hexdigest() == p.caps["kits"]["A"], "kit pin")
    kit = read(raw)
    require(kit[:5] == ["REP-kit", "A", "grammar", "rules", "registry"] and compact(kit) == raw, "kit format")
    names = [name for name, _ in kit[6]]
    require(names == sorted(set(names)) and all(re.fullmatch(r"[a-zA-Z0-9.-]+", k) for k in names), "resource names")
    resources = {name: from_hex(data) for name, data in kit[6]}
    require(all(resources.get(key) for key in kit[2:5]) and resources["public"] == p.grants[p.public]
            and resources["profile"] == p.resources["kits/research-profile.txt"], "kit contents")
    seen = set()
    for name, phase, source, context, status, expected in kit[5]:
        require(name and name not in seen and phase in ("term", "record", "interpretation", "budget"), "case")
        seen.add(name)
        params = read(resources[context])
        require((type(params) is int and params >= 0) if phase == "budget" else params == [], "context")
        got = answer(p, phase, resources[source], params)
        require(got == (status, resources[expected]), f"kit case {name}")


def rejects(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError(f"expected rejection by {function.__name__}")


def verify(p):
    run_kit(p)
    for kind in (0, 1):
        key = f"1:{kind}:" + "ff00" * 16
        stored = bytes([kind]) + b"\xff\x00" * 16
        require(catalog(key) == stored and catalog_id(stored) == key, "catalog ID")
        coded = b"\x00\xff\xff\xff" + stored
        require(member_bytes(coded, 69, 69) == b"\xff" + key.encode(), "packed bytes")
        require(member_bytes(coded, None, 69) == coded, "raw bytes")
        for size in (0, 1, 68, 70):
            rejects(member_bytes, coded, size, 70)
        rejects(member_bytes, coded, 69, 68)
        rejects(member_bytes, coded[1:], 69, 69)
    original = b"repeated field\x00\xff" * 2048
    n = len(original)
    compressed = b"\x01" + zlib.compress(original, wbits=-15)
    require(member_bytes(compressed, n, n) == original, "raw deflate member")
    for data in (b"", b"\x02" + compressed[1:], compressed[:-1], compressed + b"\x00",
                 compressed + compressed[1:], b"\x01" + zlib.compress(original)):
        rejects(member_bytes, data, n, n)
    for size in (n - 1, n + 1):
        rejects(member_bytes, compressed, size, n + 1)
    chunks = [b"a", b"bcd", b"a"]
    objects = {identifier(data): data for data in chunks}
    descriptor = p.document(p.write(payload("text/plain", chunks)))
    require(recover_payload(descriptor, objects.get, 5) == b"abcda", "ordered chunks")
    require(recover_payload(payload("text/plain", []), objects.get, 0) == b"", "empty payload")
    def unexpected_read(_):
        raise AssertionError("payload read before checking header and budget")
    rejects(recover_payload, descriptor, unexpected_read, 4)
    for media in [None, "text/csv"]:
        invalid = descriptor["fields"].copy()
        del invalid["media"]
        if media:
            invalid["media"] = media
        rejects(recover_payload, dict(descriptor, fields=invalid), unexpected_read, 5)
    rejects(recover_payload, descriptor, lambda _: b"wrong bytes", 100)
    descriptor["inputs"][1]["qualifier"] = "01"
    rejects(recover_payload, descriptor, objects.get, 5)
    vector = p.spec["vectors"]["archive"]
    archive = Archive(p, vector["source"])
    reading = entry(vector["text"].encode(), vector["access"])
    require(reading["id"] == vector["member"], "reading ID")
    values = [entry(p.grants[p.public], p.public), reading]
    archive.append(sorted(values, key=lambda it: it["id"]), bootstrap=False)
    require(archive.head == vector["head"] and archive.tip["tree"] == vector["tree"]
            and archive.tip["inventory"] == vector["inventory"]
            and manifest(p, archive.tip)["custody"] == vector["descriptor"], "archive vector")
    for case in p.spec["vectors"]["research"]:
        doc = read(case["input"])
        grant = identifier(case["access"].encode())
        raw = p.write(doc, grant)
        require(identifier(raw, 0) == case["id"], "research ID")
        require(envelope(raw, p.limits)[2].hex() == case["body_hex"], "research body")
        require(p.write(p.document(raw), grant) == raw, "research round trip")
        items = decode(raw, p.limits)
        items[2] += b" "
        rejects(p.document, cbor(items))
    case = p.spec["vectors"]["attestation"]
    doc = case["document"]
    require(identifier(p.write(doc, case["access"]), 0) == case["id"], "attestation ID")
    target = only(doc, "signed-original")
    args = (doc["scope"], doc["fields"]["role"], [doc["subject"]])
    require(p.verify(doc, target, *args) and not p.verify(doc, case["id"], *args), "attestation validity")
    for value in (0, 23, 24, 255, 256, 65535, 65536, 2**32, 2**64 - 1, [b"\x00", "雪", []]):
        require(decode(cbor(value), p.limits) == value, "canonical CBOR round trip")
    for bad in (b"\x18\x17", b"\x9f\xff", b"\x00\x00", b"\x61\xff", b"\x80\x80"):
        rejects(decode, bad, p.limits)
    rejects(decode, b"\x81" * (p.limits["depth"] + 1) + b"\x00", p.limits)
    rejects(decode, cbor([0, 1]), p.limits | {"terms": 2})
    for bad in ('{"x":0,"x":1}', '1e2147483648', '0e-2147483649', '10e2147483647', 'NaN'):
        rejects(read, bad)
    require(compact(read("[-0,1.00,10e-7,1e15,1e16]")) ==
            b"[-0.0,1.0,1e-6,1000000000000000.0,1e+16]", "number boundaries")


def verify_modules(path, directory, full):
    """Test each real closure, then corrupt disposable copies of the encoding closure."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from wire import resolve

    index = read(path.read_bytes())
    pin = sha256(path.read_bytes()).hexdigest()
    for module in index["modules"]:
        doc, resources, loaded = resolve(path, module, pin)
        require(loaded[-1] == module and len(set(loaded)) == len(loaded), "module traversal")
        selected = set()
        for i, name in enumerate(loaded):
            entry = index["modules"][name]
            require(set(entry["requires"]) <= set(loaded[:i]), "dependency order")
            selected.update(entry["resources"])
        require(resources.keys() == selected, "resource closure")
        for key, definition in doc["schema"]["$defs"].items():
            require(full["schema"]["$defs"][key] == definition, "schema drift in closure")
    rejects(resolve, path, "nonexistent", pin)
    rejects(resolve, path, None, "0" * 64)
    with TemporaryDirectory(dir=directory) as tmp:
        target = Path(tmp) / path.name
        target.write_bytes(path.read_bytes())
        entry = index["modules"]["encoding"]
        for filename in [entry["path"], *entry["resources"]]:
            local = target.parent / filename
            local.parent.mkdir(exist_ok=True, parents=True)
            local.write_bytes((path.parent / filename).read_bytes())
        # No unselected files exist in this isolated directory.
        resolve(target, "encoding", pin)
        rejects(resolve, target, None, pin)
        resource = target.parent / entry["resources"][0]
        original = resource.read_bytes()
        resource.write_bytes(original + b"\n")
        rejects(resolve, target, "encoding", pin)
        resource.write_bytes(original)
        fragment = target.parent / entry["path"]
        fragment.write_bytes(fragment.read_bytes() + b"\n")
        rejects(resolve, target, "encoding", pin)
        entry["sha256"] = sha256(fragment.read_bytes()).hexdigest()
        target.write_bytes(compact(index))
        rejects(resolve, target, "encoding")  # Correct digest, wrong blob identity.
        for data in (b'{"x":0,"x":1}', b'{"version":"shadow"}', b'{"schema":{"$ref":"#/$defs/Absent"}}'):
            fragment.write_bytes(data)
            entry.update(id=identifier(data), sha256=sha256(data).hexdigest())
            target.write_bytes(compact(index))
            rejects(resolve, target, "encoding")
        fragment.write_bytes((path.parent / entry["path"]).read_bytes())
        entry.update(id=identifier(fragment.read_bytes()), sha256=sha256(fragment.read_bytes()).hexdigest())
        for dependency in ("encoding", "missing"):
            entry["requires"] = [dependency]
            target.write_bytes(compact(index))
            rejects(resolve, target, "encoding")
