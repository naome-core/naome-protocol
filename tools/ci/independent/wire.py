"""Small independent REP carrier, canonical research JSON and signed originals."""

import json
import re
import zlib
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Limit(ValueError):
    """Resource exhaustion, distinct from a malformed object."""


def limit(condition, reason):
    if not condition:
        raise Limit(reason)


def identifier(data, kind=1):
    tag = (b"REP-record\0", b"REP-blob\0")[kind]
    return f"1:{kind}:" + sha256(tag + data).hexdigest()


def from_hex(value):
    require(re.fullmatch(r"(?:[a-f0-9]{2})*", value), "invalid hex")
    return bytes.fromhex(value)


def ref(key):
    require(re.fullmatch(r"1:[01]:[a-f0-9]{64}", key), "invalid ID")
    return [1, int(key[2]), bytes.fromhex(key[4:])]


def uint(value):
    return type(value) is int and 0 <= value < 2**64


def address(item):
    require(isinstance(item, list) and len(item) == 3, "invalid reference")
    suite, kind, digest = item
    require(suite == 1 and kind in (0, 1) and type(digest) is bytes and len(digest) == 32, "invalid ID")
    return f"1:{kind}:" + digest.hex()


def catalog(key):
    _, kind, digest = ref(key)
    return bytes([kind]) + digest


def catalog_id(data):
    require(type(data) is bytes and len(data) == 33, "catalog ID size")
    return address([1, data[0], data[1:]])


def expanded(data, maximum):
    """Expand byte escapes before applying canonical decoding and identity checks."""
    require(type(data) is bytes and len(data) <= maximum, "stored size")
    result, offset = bytearray(), 0
    while (mark := data.find(b"\xff", offset)) >= 0:
        result.extend(data[offset:mark])
        offset = mark + 1
        if data[offset:offset+1] == b"\xff":
            result.append(255)
            offset += 1
        else:
            result.extend(catalog_id(data[offset:offset+33]).encode())
            offset += 33
        require(len(result) <= maximum, "expanded size")
    result.extend(data[offset:])
    require(len(result) <= maximum, "expanded size")
    return bytes(result)


def member_bytes(raw, unpacked, maximum):
    require(type(raw) is bytes and len(raw) <= maximum, "stored member size")
    if unpacked is None:
        return raw
    require(type(unpacked) is int and len(raw) < unpacked <= maximum, "unpacked member size")
    if raw[:1] == b"\x00":
        result = expanded(raw[1:], unpacked)
    elif raw[:1] == b"\x01":
        decoder = zlib.decompressobj(-15)
        try:
            result = decoder.decompress(raw[1:], unpacked + 1)
        except zlib.error as exc:
            raise ValueError("invalid deflate member") from exc
        require(decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data,
                "expected one complete raw deflate stream")
    else:
        raise ValueError("unknown member codec")
    require(len(result) == unpacked, "wrong decoded size")
    return result


@dataclass(frozen=True)
class Number:
    """An unquoted JSON number that must never pass through a float."""

    text: str


def decimal(token):
    sign = "-" if token.startswith("-") else ""
    mantissa, _, exponent = token.lstrip("-").lower().partition("e")
    exp = int(exponent or "0")
    require(-(2**31) <= exp < 2**31, "exponent out of range")
    whole, _, tail = mantissa.partition(".")
    rest = (whole + tail).lstrip("0")
    if not rest:
        return Number(sign + "0.0")
    exp += len(rest) - len(tail) - 1
    require(-(2**31) <= exp < 2**31, "normalized exponent out of range")
    digits = rest.rstrip("0")
    if exp < -5 or exp > 15:
        fraction = "." + digits[1:] if len(digits) > 1 else ""
        return Number(sign + digits[0] + fraction + f"e{exp:+}")
    point = 1 + exp
    if point < 1:
        return Number(sign + "0." + "0" * -point + digits)
    return Number(sign + digits[:point].ljust(point, "0") + "." + (digits[point:] or "0"))


def integer(token):
    if token == "-0":
        return decimal(token)
    return int(token) if len(token) < 640 else Number(token)


def obj(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate key")
    return result


def read(data):
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    return json.loads(data, object_pairs_hook=obj, parse_float=decimal, parse_int=integer,
                      parse_constant=lambda _: require(False, "invalid number"))


def compact(value, *, ordered=False):
    """Use insertion order only when the commitment has an explicit field order."""
    def encode(x):
        if type(x) is Number:
            return x.text
        if type(x) is dict:
            keys = x if ordered else sorted(x)
            return "{" + ",".join(encode(k) + ":" + encode(x[k]) for k in keys) + "}"
        if type(x) in (tuple, list):
            return "[" + ",".join(map(encode, x)) + "]"
        require(type(x) in (str, int, bool, type(None)), "non-JSON scalar")
        return json.dumps(x, ensure_ascii=False)

    return encode(value).encode("utf-8")


def header(major, value):
    require(uint(value), "CBOR range")
    if value < 24:
        return bytes([major * 32 + value])
    for code, size in enumerate((1, 2, 4, 8), 24):
        if value < 1 << (size * 8):
            return bytes([major * 32 + code]) + value.to_bytes(size, "big")


def cbor(value):
    if type(value) is int:
        return header(0, value)
    if type(value) is list:
        return header(4, len(value)) + b"".join(map(cbor, value))
    raw = value.encode("utf-8") if type(value) is str else value
    require(type(raw) is bytes, "unsupported CBOR term")
    return header(2 if type(value) is bytes else 3, len(raw)) + raw


def decode(raw, limits):
    limit(len(raw) <= limits["bytes"], "decoder-limit")
    i = count = 0

    def take(n):
        nonlocal i
        require(i + n <= len(raw), "truncated CBOR")
        i += n
        return raw[i - n:i]

    def term(depth):
        nonlocal count
        count += 1
        limit(depth <= limits["depth"] and count <= limits["terms"], "decoder-limit")
        major, code = divmod(take(1)[0], 32)
        require(major in (0, 2, 3, 4) and code <= 27, "unsupported CBOR")
        n = code
        if code >= 24:
            n = int.from_bytes(take(1 << (code - 24)), "big")
            require(n >= (24, 256, 65536, 2**32)[code - 24], "noncanonical CBOR")
        if major == 0:
            return n
        if major == 4:
            return [term(depth + 1) for _ in range(n)]
        data = take(n)
        return data if major == 2 else data.decode("utf-8")

    item = term(0)
    require(i == len(raw), "trailing CBOR")
    return item


def link(role, target, qualifier=""):
    return dict(role=role, target=target, qualifier=qualifier)


def targets(doc, role):
    return [e["target"] for e in doc.get("inputs", []) if e["role"] == role]


def only(doc, role):
    items = targets(doc, role)
    require(items, f"missing {role}")
    require(len(items) == 1, f"ambiguous {role}")
    return items[0]


def envelope(data, limits):
    items = decode(data, limits)
    require(type(items) is list and len(items) == 6, "invalid envelope")
    kind, profile, body, edges, access, critical = items
    require(uint(kind) and type(edges) is list and type(critical) is list, "envelope fields")
    require(all(map(uint, critical)) and critical == sorted(set(critical)), "critical extensions")
    for e in edges:
        require(type(e) is list and len(e) == 3 and uint(e[0]), "invalid edge")
        address(e[1])
    return kind, address(profile), body, edges, address(access), critical


def shape(value, rule, definitions):
    """Check the structural schema subset used by the wire documents."""
    if "not" in rule:
        try:
            shape(value, rule["not"], definitions)
        except ValueError:
            pass
        else:
            raise ValueError("excluded schema")
    if "$ref" in rule:
        shape(value, definitions[rule["$ref"].split("/")[-1]], definitions)
    for branch in ("oneOf", "anyOf"):
        if branch in rule:
            count = 0
            for alt in rule[branch]:
                try:
                    shape(value, alt, definitions)
                    count += 1
                except ValueError:
                    pass
            require(count == 1 if branch == "oneOf" else count, "schema alternatives")
    if "const" in rule:
        require(value == rule["const"] and type(value) is type(rule["const"]), "schema const")
    if "enum" in rule:
        require(value in rule["enum"], "schema enum")
    kind = rule.get("type")
    if kind:
        types = {"object": dict, "array": list, "string": str, "integer": int,
                 "boolean": bool, "null": type(None), "number": (int, Number)}
        require((type(value) in types[kind] if kind == "number" else type(value) is types[kind]), f"expected {kind}")
    if type(value) is dict:
        require(len(value) >= rule.get("minProperties", 0), "empty object")
        require(set(rule.get("required", [])) <= value.keys(), "missing field")
        for key, child in value.items():
            if "propertyNames" in rule:
                shape(key, rule["propertyNames"], definitions)
            sub = rule.get("properties", {}).get(key, rule.get("additionalProperties", True))
            require(sub is not False, f"unexpected property {key}")
            if sub is not True:
                shape(child, sub, definitions)
    if type(value) is list:
        require(rule.get("minItems", 0) <= len(value) <= rule.get("maxItems", len(value)), "list size")
        if rule.get("uniqueItems"):
            require(len(set(map(compact, value))) == len(value), "duplicate item")
        prefix = rule.get("prefixItems", [])
        for i, child in enumerate(value):
            sub = prefix[i] if i < len(prefix) else rule.get("items", True)
            require(sub is not False, "excess item")
            if sub is not True:
                shape(child, sub, definitions)
    if type(value) is int:
        require(rule.get("minimum", value) <= value <= rule.get("maximum", value), "numeric range")
    if type(value) is str:
        require(len(value) >= rule.get("minLength", 0), "empty text")
        if "pattern" in rule:
            require(re.fullmatch(rule["pattern"], value), "schema pattern")


def merge_objects(root, fragment):
    require(type(root) is dict and type(fragment) is dict, "module overlap outside objects")
    for name, value in fragment.items():
        if name in root:
            merge_objects(root[name], value)
        else:
            root[name] = value


def check_references(schema):
    """Check local JSON pointers after merging, without expanding recursive types."""
    pending = [schema]
    while pending:
        node = pending.pop()
        if type(node) is list:
            pending.extend(node)
        if type(node) is not dict:
            continue
        pending.extend(node.values())
        if "$ref" not in node:
            continue
        ref = node["$ref"]
        require(type(ref) is str and ref.startswith("#/"), "nonlocal reference")
        target = schema
        for part in ref[2:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            require(type(target) is dict and key in target, f"unresolved schema reference {ref}")
            target = target[key]


def resolve(path, module=None, sha256_pin=None):
    """Resolve the selected closure, trusting the supplied index path if no pin is given."""
    path = Path(path)
    root = path.parent.resolve()
    raw = path.read_bytes()
    if sha256_pin is not None:
        require(sha256(raw).hexdigest() == sha256_pin, "index digest")
    index = read(raw)
    require(index["format"] == "naome-protocol/1", "unknown specification")
    modules, resources = index["modules"], index["resources"]
    require(type(modules) is dict and modules and type(resources) is dict, "index shape")

    def checked(filename, binding):
        target = (root / filename).resolve()
        require(not Path(filename).is_absolute() and target.is_relative_to(root) and target.is_file(),
                f"missing or external resource {filename}")
        data = target.read_bytes()
        require(sha256(data).hexdigest() == binding["sha256"] and identifier(data) == binding["id"],
                f"resource mismatch {filename}")
        return data

    active, loaded, blobs = set(), {}, {}
    def visit(name):
        require(name in modules, f"missing module {name}")
        require(name not in active, f"module cycle {name}")
        if name in loaded:
            return
        active.add(name)
        entry = modules[name]
        for dependency in entry["requires"]:
            visit(dependency)
        for filename in entry["resources"]:
            require(filename in resources, f"missing resource {filename}")
            if filename not in blobs:
                blobs[filename] = checked(filename, resources[filename])
        loaded[name] = read(checked(entry["path"], entry))
        active.remove(name)

    for name in modules if module is None else [module]:
        visit(name)
    for fragment in loaded.values():
        merge_objects(index, fragment)
    check_references(index["schema"])
    return index, blobs, list(loaded)


class Protocol:
    def __init__(self, path, sha256_pin=None):
        self.spec, self.resources, self.loaded = resolve(path, sha256_pin=sha256_pin)
        gen = self.spec["generated"]
        self.kinds = {name: int(code) for code, name in gen["kinds"].items()}
        self.caps = gen["capabilities"]
        self.limits = self.caps["wire_limits"]
        self.profile = self.caps["profile"]
        self.public = self.caps["public"]
        self.grants = {identifier(t.encode()): t.encode() for t in self.spec["rules"]["archive"]["grants"]}
        require(self.public in self.grants and self.profile == identifier(self.resources["kits/research-profile.txt"]),
                "profile or public grant mismatch")

    def validate(self, kind, value):
        defs = self.spec["schema"]["$defs"]
        shape(value, defs[kind], defs)

    def write(self, doc, grant=None):
        self.validate("Document", doc)
        require(doc.get("profile") in (None, self.profile), "unsupported profile")
        links = [[1, ref(e["target"]), [e["role"], e.get("qualifier", "")]] for e in doc.get("inputs", [])]
        require(len(set(map(cbor, links))) == len(links), "duplicate edge")
        contents = [doc["subject"], doc["scope"], doc["fields"]]
        pending = [(contents, 0)]
        while pending:
            item, depth = pending.pop()
            if isinstance(item, (list, dict)):
                require(depth < self.limits["research_json_depth"], "research JSON depth")
                pending.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
        body = compact(contents)
        data = cbor([self.kinds[doc["kind"]], ref(self.profile), body, links, ref(grant or self.public), []])
        decode(data, self.limits)
        return data

    def document(self, data):
        kind, profile, body, edges, grant, critical = envelope(data, self.limits)
        require(not critical and profile == self.profile and type(body) is bytes, "opaque record")
        name = self.spec["generated"]["kinds"].get(str(kind))
        require(name is not None, "unknown kind")
        triple = read(body)
        require(type(triple) is list and len(triple) == 3, "research body")
        inputs = []
        for n, item, pair in edges:
            require(n == 1 and type(pair) is list and len(pair) == 2, "research edge")
            inputs.append(link(pair[0], address(item), pair[1]))
        doc = dict(kind=name, subject=triple[0], scope=triple[1], fields=triple[2], inputs=inputs)
        require(self.write(doc, grant) == data, "noncanonical record")
        return doc

    def signed(self, target, signer, scope, role, context="research-policy"):
        arguments = {"$target": target, "$signer": signer, "$scope": scope, "$role": role, "research-policy": context}
        return compact([arguments.get(t, t) for t in self.spec["rules"]["attestation"]["signed_array"]])

    def attest(self, key, target, scope, role):
        signer = key.public_key().public_bytes_raw().hex()
        sig = key.sign(self.signed(target, signer, scope, role))
        return dict(kind="attestation", subject=signer, scope=scope,
                    fields=dict(role=role, scheme="ML-DSA-44-v1", context="research-policy", signature=sig.hex()),
                    inputs=[link("signed-original", target)])

    def verify(self, doc, target, scope, role, keys, *, context="research-policy"):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey

        fields, signer = doc["fields"], doc["subject"]
        if not (doc["kind"] == "attestation" and signer in keys and doc["scope"] == scope
                and fields.get("role") == role and fields.get("scheme") == "ML-DSA-44-v1"
                and fields.get("context") == context and targets(doc, "signed-original") == [target]):
            return False
        try:
            key = MLDSA44PublicKey.from_public_bytes(from_hex(signer))
            key.verify(from_hex(fields["signature"]), self.signed(target, signer, scope, role, context))
            return True
        except (InvalidSignature, ValueError, TypeError, KeyError):
            return False


def payload(media, chunks):
    digest, size, links = sha256(), 0, []
    for chunk in chunks:
        require(chunk, "empty payload chunk")
        links.append(link("chunk", identifier(chunk), str(size)))
        size += len(chunk)
        digest.update(chunk)
    require(uint(size), "payload size")
    return dict(kind="descriptor", subject=media, scope="ordered-chunks",
                fields=dict(media=media, algorithm="SHA-256", length=size, sha256=digest.hexdigest()), inputs=links)


def valid_header(doc):
    fields = doc["fields"]
    digest = fields.get("sha256")
    return (doc["kind"] == "descriptor" and doc["scope"] == "ordered-chunks"
            and fields.get("media") == doc["subject"] and fields.get("algorithm") == "SHA-256"
            and uint(fields.get("length")) and isinstance(digest, str)
            and re.fullmatch(r"[a-f0-9]{64}", digest) is not None)


def recover_payload(doc, resolve, budget):
    require(valid_header(doc), "invalid payload header")
    fields = doc["fields"]
    limit(fields["length"] <= budget, "payload byte limit")
    raw = bytearray()
    for edge in doc["inputs"]:
        key = edge["target"]
        require(edge["role"] == "chunk" and edge["qualifier"] == str(len(raw))
                and key.startswith("1:1:"), "chunk offset or class")
        chunk = resolve(key)
        require(chunk and identifier(chunk) == key, "chunk identity")
        require(len(raw) + len(chunk) <= fields["length"], "payload length")
        raw.extend(chunk)
    require(fields["length"] == len(raw)
            and fields["sha256"] == sha256(raw).hexdigest(), "payload integrity")
    return bytes(raw)
