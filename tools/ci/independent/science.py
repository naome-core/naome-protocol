"""Exact scalar computations under recipient-admitted definitions."""

from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
from math import gcd
from unicodedata import category

from metrology import calibrated_cases
from portable import run
from wire import Number, compact, from_hex, only, require, targets, valid_header


class Problem(Exception):
    def __init__(self, code, target=None):
        self.code = code
        self.inputs = [] if target is None else [target]
        super().__init__(code)


def check(test, code="invalid_science_record", target=None):
    if not test:
        raise Problem(code, target)


def bounded(x):
    check(-(2**127) <= x.numerator < 2**127 and x.denominator < 2**127, "undefined_arithmetic")
    return x


def fraction(value):
    if type(value) is int:
        return bounded(Fraction(value))
    if type(value) is Number:
        x = Decimal(value.text)
        if not x:
            return Fraction(0)
        _, digits, exp = x.as_tuple()
        trimmed = len(digits)
        while digits[trimmed - 1] == 0:
            trimmed -= 1
        check(trimmed <= 165 and -126 <= exp + len(digits) - trimmed <= 38, "undefined_arithmetic")
        return bounded(Fraction(x))
    check(type(value) is list and len(value) == 2 and all(type(n) is int for n in value))
    n, d = value
    check(d > 0 and gcd(n, d) == 1, "undefined_arithmetic")
    return bounded(Fraction(n, d))


def bindings(doc):
    values = {(e["role"], e["qualifier"]): e["target"] for e in doc["inputs"]}
    check(len(values) == len(doc["inputs"]))
    return values


def selected(doc, role):
    return {e["qualifier"]: e["target"] for e in doc["inputs"] if e["role"] == role}


def projection_delta(values, projection):
    check(values and all(type(v) is int and -(2**63) <= v < 2**63 for v in values))

    def position(spec):
        if type(spec) is dict:
            check(spec["at"] < len(values))
            return values[spec["at"]]
        return {"first": values[0], "last": values[-1], "min": min(values), "max": max(values)}[spec]

    before, after = map(position, projection)
    return after - before


class Calculation:
    def __init__(self, evaluation):
        self.ev = evaluation
        self.h = evaluation.h
        self.cfg = self.h.p.caps["science"]
        self.limits = self.cfg["default_limits"] | evaluation.rules.get("science_limits", {})
        self.admitted = set(targets(evaluation.policy, self.cfg["admission_role"]))
        self.definitions, self.values, self.sources = {}, {}, set()
        self.originals = set()
        self.recorded = set()
        self.windows = {}
        self.coordinates = {}
        self.read_operands = set()
        self.operations = 0
        self.assumptions, self.read_premises, self.matched = {}, set(), set()
        self.permissions, self.modules = {}, {}
        for edge in evaluation.policy["inputs"]:
            if edge["role"] == "run-wasm":
                key = edge["target"]
                fuel, pages = map(int, edge["qualifier"].split(","))
                grant = dict(fuel=fuel, pages=pages)
                self.h.p.validate("WasmGrant", grant)
                check(key in self.admitted and key not in self.permissions and edge["qualifier"] == f"{fuel},{pages}")
                self.permissions[key] = grant

    def charge(self, n=1):
        self.operations += n
        check(self.operations <= self.ev.query["budget"], "science_budget_exhausted")

    def definition(self, key, depth=0, *, inspect_import=False):
        self.charge()
        check(depth <= self.limits["depth"], "science_depth_limit")
        if not inspect_import or self.ev.rules.get("require_all_imports", False):
            check(key in self.admitted, "unadmitted_definition", key)
        if key in self.definitions:
            return self.definitions[key]
        doc = self.h.docs.get(key)
        check(doc and doc["kind"] == "profile" and doc["scope"] == self.cfg["scope"],
              "invalid_science_definition", key)
        fields = doc["fields"]
        check(set(fields) == {"definition", "domain", "version"}, "invalid_science_definition", key)
        check(fields["domain"] in ("*", self.ev.claim["scope"]), "outside_science_scope")
        check(len(doc["inputs"]) <= self.cfg["max_links"], "science_limit")
        body = fields["definition"]
        try:
            self.h.p.validate("Definition", body)
            only(doc, "responsible")
            only(doc, "source-input")
        except ValueError as exc:
            raise Problem("invalid_science_definition", key) from exc
        bound = bindings(doc)
        kind = body["type"]
        imports = []
        if kind == "quantity":
            imports.append(("dimension", ""))
        elif kind == "unit":
            imports.append(("quantity", ""))
            check(fraction(body["factor"]) > 0, "invalid_science_definition", key)
        elif kind == "sequence":
            imports.append(("item-type", ""))
        elif kind == "point":
            imports.append(("difference", ""))
        elif kind == "dimension":
            imports.extend(("factor", str(i)) for i in range(len(body["powers"])))
        elif kind == "datatype":
            for name in sorted(body["constructors"]):
                for slot in body["constructors"][name]:
                    if slot != "self" and ("component-type", slot) not in imports:
                        imports.append(("component-type", slot))
        elif kind == "assumption":
            imports.append(("type", ""))
        elif kind == "evaluator":
            imports.extend(("parameter", name) for name in body["parameters"])
            if ("result-type", "") in bound:
                imports.append(("result-type", ""))
        elif kind == "wasm":
            check(body["abi"] == self.cfg["wasm"]["abi"], "invalid_wasm_module", key)
            imports.extend(("parameter", name) for name in body["parameters"])
        elif kind in ("rule", "method"):
            check(0 < len(body["steps"]) <= self.limits["program_steps"], "science_limit")
            check(len(body["parameters"]) <= self.limits["arity"], "science_limit")
            imports.extend(("parameter", name) for name in body["parameters"])
            if kind == "method":
                imports.append(("result-type", ""))
            indexed = []
            for i, step in enumerate(body["steps"]):
                if step["op"] == "ranges":
                    labels = [step["role"], step["field"]]
                    if "distinct" in step:
                        labels.append(step["distinct"])
                    check(kind == "rule" and body.get("predicate") and not body["parameters"]
                          and step["role"] not in ("claim", "science-rule", "input", "calibration")
                          and all(isinstance(label, str) and label.strip() and len(label.encode()) <= 256
                                  and all(category(c) != "Cc" for c in label) for label in labels)
                          and step["minimum"] > 0 and len(step["args"]) < self.limits["arity"]
                          and all(a < i for a in step["args"]), "invalid_science_definition", key)
                    imports.extend([("lower", ""), ("upper", ""), ("range-unit", "")])
                if step["op"] == "read" and step.get("convert"):
                    imports.extend(sorted(x for x in bound if x[0] == "source-unit"))
                if step["op"] in ("read", "ranges"):
                    indexed.append(("result-kind", str(i)))
                if step["op"] == "constant":
                    imports.append(("unit", str(i)))
                if step["op"] == "call":
                    imports.append(("function", str(i)))
            imports.extend(indexed)
        elif kind not in ("base_dimension", "vocabulary"):
            raise NotImplementedError(kind)
        named = {role for role in bound if kind == "evaluator" and role[0] in ("function", "assumption")}
        lineage = {role for role in bound if role[0] == "source-input"} | {("responsible", ""), ("previous-version", "")}
        check(set(bound) <= named | set(imports) | lineage, "invalid_science_definition", key)
        for link in imports:
            check(link in bound, "invalid_science_definition", key)
            self.definition(bound[link], depth + 1, inspect_import=(link[0] == "function"))
        if kind == "assumption":
            self.assumptions[key] = self.term(bound["type", ""], body["value"])
        if kind == "evaluator":
            self.bind_cases(key, body, bound, depth)
        if kind == "wasm":
            if not inspect_import or self.ev.rules.get("require_all_imports", False):
                check(key in self.permissions, "wasm_not_authorized", key)
            module = from_hex(body["module"])
            check(len(module) <= self.cfg["wasm"]["max_module_bytes"], "invalid_wasm_module", key)
            self.charge((len(module) + 31) // 32)
            self.modules[key] = module
        check(len(self.definitions) < self.cfg["max_items"], "science_limit")
        self.definitions[key] = (body, bound)
        return body, bound

    def scalar(self, unit, value):
        body, bound = self.definition(unit)
        check(body["type"] == "unit", "incompatible_science_types")
        quantity = bound["quantity", ""]
        form = self.definitions[quantity][0]["type"]
        offset = fraction(body.get("offset", [0, 1]))
        check(form == "point" or (form == "quantity" and not offset), "invalid_science_definition", unit)
        return quantity, bounded(fraction(value) * fraction(body["factor"]) + offset)

    def term(self, schema, value, depth=0):
        check(depth <= self.limits["depth"], "science_depth_limit")
        body, bound = self.definitions[schema]
        if body["type"] == "quantity":
            self.charge()
            n = fraction(value)
            return dict(type="number", quantity=schema, value=[n.numerator, n.denominator])
        check(body["type"] == "datatype" and type(value) is list and value)
        name = value[0]
        check(name in body["constructors"])
        slots = body["constructors"][name]
        check(len(slots) == len(value) - 1)
        args = []
        for slot, item in zip(slots, value[1:]):
            child = schema if slot == "self" else bound["component-type", slot]
            args.append(self.term(child, item, depth + 1))
        return self.construct(schema, name, args)

    def construct(self, schema, name, args):
        value = dict(type="term", schema=schema, constructor=name, args=args)
        n = self.nodes(value)
        check(n <= self.cfg["max_term_nodes"], "science_limit")
        self.charge(n)
        return value

    def nodes(self, value):
        return 1 + sum(self.nodes(x) for x in value.get("args", ()))

    def tokens(self, value):
        body = self.definitions[value["schema"]][0]
        prefix = from_hex(body["tokens"][value["constructor"]])
        self.charge(len(prefix) + 1)
        return prefix + b"".join(self.tokens(child) for child in value["args"])

    def token_match(self, key, source, fields, value):
        expansion = self.tokens(value)
        file = self.h.docs.get(source)
        check(not file or valid_header(file), "invalid_source_payload", source)
        total = file["fields"]["length"] if file else len(self.h.raw[source])
        lo, hi = fields.get("byte_range", [0, total])
        if "byte_range" in fields:
            check(0 <= lo < hi <= total, "invalid_source_range", key)
        if not file and "byte_range" not in fields:
            check(expansion == self.h.raw[source], "source_bytes_mismatch", key)
            check(total <= self.limits["source_bytes"], "science_limit")
            self.matched.add(key)
            return
        check(hi - lo <= self.limits["source_bytes"], "science_limit")
        window = dict(byte_range=[lo, hi], total_bytes=total)
        if file:
            blocks = file["inputs"]
            self.charge(len(blocks))
            window["payload_sha256_verified"] = hi - lo == total
        else:
            blocks = [dict(role="chunk", qualifier="0", target=source)]
        offset, selected = 0, bytearray()
        for edge in blocks:
            block = edge["target"]
            raw = self.h.raw[block]
            check(edge["role"] == "chunk" and edge["qualifier"] == str(offset)
                  and (not file or (block.startswith("1:1:") and raw)), "invalid_source_payload", source)
            access = self.h.entries[block]["access"]
            if access not in self.ev.payload_grants:
                self.ev.remaining -= len(self.h.raw[access])
                self.ev.payload_grants.add(access)
            if offset < hi and lo < offset + len(raw):
                self.ev.remaining -= len(raw)
                selected.extend(raw[max(0, lo - offset):hi - offset])
            check(self.ev.remaining >= 0, "source_byte_budget_exhausted", block)
            offset += len(raw)
        check(offset == total, "invalid_source_payload", source)
        if hi - lo == total:
            if file:
                check(sha256(selected).hexdigest() == file["fields"]["sha256"], "invalid_source_payload", source)
            self.matched.add(key)
        check(expansion == selected, "source_bytes_mismatch", key)
        self.windows[key] = window

    def bind_cases(self, key, body, bound, depth):
        """Check clause types and imports before selecting any clause."""
        used = set()
        def visit(node, expected, level, pattern=False):
            check(level <= self.limits["depth"], "science_depth_limit")
            self.charge()
            if type(node) is str:
                if pattern:
                    if node != "_":
                        check(variables.setdefault(node, expected) == expected, "incompatible_science_types")
                else:
                    check(variables.get(node) == expected, "incompatible_science_types")
            elif type(node) is bool:
                check(expected == "truth", "incompatible_science_types")
            elif type(node) is list:
                schema, links = self.definitions[expected]
                check(node and node[0] in schema["constructors"])
                slots = schema["constructors"][node[0]]
                check(len(slots) == len(node) - 1)
                for child, slot in zip(node[1:], slots):
                    kind = expected if slot == "self" else links["component-type", slot]
                    visit(child, kind, level + 1, pattern)
            elif "assume" in node:
                entry = ("assumption", node["assume"])
                used.add(entry)
                _, links = self.definition(bound[entry], level, inspect_import=True)
                check(links["type", ""] == expected, "incompatible_science_types")
            else:
                check("call" in node)
                if node["call"] == "self":
                    callee, links = body, bound
                else:
                    entry = ("function", node["call"])
                    used.add(entry)
                    callee, links = self.definition(bound[entry], level, inspect_import=True)
                check("parameters" in callee and not callee.get("predicate"), "incompatible_science_types")
                check(links.get(("result-type", ""), "truth") == expected, "incompatible_science_types")
                check(len(node["args"]) == len(callee["parameters"]))
                for arg, param in zip(node["args"], callee["parameters"]):
                    visit(arg, links["parameter", param], level + 1)
        for case in body["cases"]:
            variables = {}
            check(len(case["when"]) == len(body["parameters"]))
            for pattern, param in zip(case["when"], body["parameters"]):
                visit(pattern, bound["parameter", param], depth + 1, True)
            visit(case.get("guard", True), "truth", depth + 1)
            visit(case["then"], bound.get(("result-type", ""), "truth"), depth + 1)
        for entry in sorted(set(bound) - used):
            if entry[0] in ("assumption", "function"):
                imported, _ = self.definition(bound[entry], depth + 1, inspect_import=True)
                check(imported["type"] == "assumption" if entry[0] == "assumption" else
                      "parameters" in imported and not imported.get("predicate"), "incompatible_science_types")

    def evaluate_cases(self, key, args, depth=0):
        body, bound = self.definitions[key]

        def match(pattern, value, level):
            check(level <= self.limits["depth"], "science_depth_limit")
            self.charge()
            if type(pattern) is str:
                if pattern == "_":
                    return True
                if pattern in env:
                    if type(value) is dict:
                        self.charge(self.nodes(value))
                    return env[pattern] == value
                env[pattern] = value
                return True
            return pattern[0] == value["constructor"] and all(
                match(child, item, level + 1) for child, item in zip(pattern[1:], value["args"]))

        def expression(node, expected, level, tail=False):
            check(level <= self.limits["depth"], "science_depth_limit")
            self.charge()
            if type(node) is bool:
                return node
            if type(node) is str:
                return env[node]
            if type(node) is list:
                schema, links = self.definitions[expected]
                slots = schema["constructors"][node[0]]
                parts = [expression(child, expected if slot == "self" else links["component-type", slot], level + 1)
                         for child, slot in zip(node[1:], slots)]
                return self.construct(expected, node[0], parts)
            if "assume" in node:
                assumption = bound["assumption", node["assume"]]
                check(assumption in self.admitted, "unadmitted_definition", assumption)
                self.read_premises.add(assumption)
                return self.assumptions[assumption]
            callee = key if node["call"] == "self" else bound["function", node["call"]]
            function, links = self.definitions[callee]
            values = [expression(value, links["parameter", param], level + 1)
                      for value, param in zip(node["args"], function["parameters"])]
            if tail and node["call"] == "self":
                return values
            self.definition(callee, level + 1)
            return self.evaluate_cases(callee, values, level + 1)

        while True:
            for case in body["cases"]:
                env = {}
                if not all(match(pattern, v, depth) for pattern, v in zip(case["when"], args)):
                    continue
                if not expression(case.get("guard", True), "truth", depth):
                    continue
                answer = expression(case["then"], bound.get(("result-type", ""), "truth"), depth, True)
                if type(answer) is not list:
                    return answer
                args = answer
                break
            else:
                raise Problem("no_matching_case", key)

    def occurrence(self, key):
        self.charge()
        if key in self.values:
            return self.values[key]
        doc = self.h.docs[key]
        check(doc["kind"] == "occurrence" and doc["subject"] == self.ev.claim["subject"]
              and doc["scope"] == self.ev.claim["scope"], "outside_science_scope")
        check("value" in doc["fields"] and not {"values", "chunk_bytes"} & doc["fields"].keys())
        self.charge(len(doc["fields"].keys() - {"value", "byte_range"}))
        links = bindings(doc)
        check(set(links) in ({("source-input", ""), ("unit", "")}, {("source-input", ""), ("type", "")}))
        source = links["source-input", ""]
        check(source not in (self.ev.target, self.ev.policy_id))
        self.sources.add((key, source))
        if ("type", "") in links:
            schema = links["type", ""]
            body, _ = self.definition(schema)
            value = schema, self.term(schema, doc["fields"]["value"])
            if "tokens" in body:
                self.token_match(key, source, doc["fields"], value[1])
            else:
                check("byte_range" not in doc["fields"])
        else:
            check("byte_range" not in doc["fields"])
            value = self.scalar(links["unit", ""], doc["fields"]["value"])
        self.values[key] = value
        return value

    def require_originals(self, doc):
        roles = {"claim": {"context", "source-input", "calibration"},
                 "argument": {"context", "source-input"}}.get(doc["kind"])
        history = {"correction", "previous-result", "previous-version"}
        for edge in doc["inputs"]:
            key, role = edge["target"], edge["role"]
            if roles is None and role == "calibration":
                check(targets(self.argument, role) == [key], "unbound_scientific_evidence", key)
                continue
            if not key.startswith("1:0:") or role in history or (roles is not None and role not in roles):
                continue
            self.charge()
            origin = self.h.docs[key]
            annotation = (set(origin["fields"]) == {"note"} and type(origin["fields"]["note"]) is str
                          and all(e["role"] in history | {"question", "plan"} for e in origin["inputs"]))
            if (origin["kind"] in ("calibration", "guarantee", "mapping")
                    or (origin["kind"] in ("occurrence", "derivation") and not annotation)):
                self.originals.add(key)

        if doc["kind"] == "occurrence":
            self.check_quotes(doc)

    def check_quotes(self, record):
        pending, expanded = [record], set()
        while pending:
            current = pending.pop()
            for key in targets(current, "source-input"):
                if not key.startswith("1:0:"):
                    continue
                self.charge()
                original = self.h.docs[key]
                if original["kind"] != "occurrence":
                    continue
                check(current["scope"] == original["scope"] and current["subject"] == original["subject"]
                      and all(k in original["fields"] and compact(v) == compact(original["fields"][k])
                              for k, v in current["fields"].items()), "unbound_scientific_evidence", key)
                if key not in expanded:
                    expanded.add(key)
                    pending.append(original)

    def read_operand(self, role, kind):
        if role == "claim":
            check(kind == "claim")
            return self.ev.claim
        key = only(self.argument, role)
        self.read_operands.add((role, key))
        check(not targets(self.ev.claim, role) or targets(self.ev.claim, role) == [key])
        self.charge()
        doc = self.h.docs[key]
        check(doc["kind"] == kind and doc["scope"] == self.ev.claim["scope"])
        if kind != "calibration":
            check(doc["subject"] == self.ev.claim["subject"])
        self.sources.add((self.ev.current, key))
        return self.h.docs[self.correction] if kind == "calibration" and self.correction else doc

    def registration(self, step):
        if step.get("compare") is not None:
            compare = step["compare"]
            claim = self.ev.claim["fields"]
            check(compare == claim.get("compare"))
            mode, name = next(iter(compare.items()))
            value = claim[name]
            if mode == "within":
                check(type(value) is list and len(value) == 2 and value[0] <= value[1]
                      and all(type(n) is int and -(2**63) <= n < 2**63 for n in value))
            else:
                check(type(value) is int and (0 <= value < 2**64 if mode == "equal" else -(2**63) <= value < 2**63))
        plan = self.read_operand("plan", "plan")
        release = self.read_operand("release", "occurrence")
        self.check_quotes(release)
        plan_id = only(self.argument, "plan")
        fields = release["fields"]
        claim = self.ev.claim["fields"]
        require(all(name not in claim or claim[name] == plan["fields"].get(name) for name in step["matching"])
                and targets(release, "plan") == [plan_id] and 0 <= fields["sealed"] < fields["released"]
                and fields["concealed"] is True, "plan or controlled release mismatch")
        require(self.ev.rules.get("acquisition_basis") == "admitted-custody", "no acquisition trust basis")
        if self.first_run:
            self.ev.check("acquisition policy", "pass", "accepted local custody provenance under the pinned policy",
                          [only(self.argument, "release")])
        return True

    def read_field(self, step, bound, index):
        schema = bound["result-kind", str(index)]
        source = self.read_operand(step["role"], step["kind"])
        if step["kind"] not in ("claim", "calibration") and step["role"] not in self.recorded:
            self.require_originals(source)
        fields = source["fields"]
        for name in step.get("links", []):
            check(only(self.argument, name) == only(source, name))
        check(all(fields.get(name) == label for name, label in step.get("matching", {}).items()))
        value = fields[step["field"]] if step.get("field") else fields
        if step.get("index") is not None:
            value = value[step["index"]]
        body = self.definitions[schema][0]
        if step.get("convert"):
            unit = bound.get(("source-unit", fields["unit"]))
            check(unit, "unsupported_unit")
            quantity, reading = self.scalar(unit, value)
            check(quantity == schema, "incompatible_science_types")
            return quantity, reading
        if body["type"] == "unit":
            check(fields.get("unit") == body["symbol"], "unsupported_unit")
            return self.scalar(schema, value)
        if body["type"] == "quantity":
            return schema, fraction(value)
        raise NotImplementedError("read " + body["type"])

    def ranges(self, step, bound, index, args):
        schema = bound["result-kind", str(index)]
        sequence, members = self.definitions[schema]
        unit, links = self.definitions[bound["range-unit", ""]]
        check(sequence["type"] == "sequence" and unit["type"] == "unit", "incompatible_science_types")
        item = members["item-type", ""]
        form = self.definitions[item][0]["type"]
        factor, offset = fraction(unit["factor"]), fraction(unit.get("offset", [0, 1]))
        check(links["quantity", ""] == item and (form == "quantity" and not offset
              or form == "point" and not step.get("difference")), "incompatible_science_types")
        check(unit["symbol"] == self.ev.claim["fields"].get("unit"), "unsupported_unit")

        def normalized(reading):
            return item, bounded(fraction(reading) * factor + offset)

        role = step["role"]
        calibrations = targets(self.argument, "calibration")
        calibration = mode = event = None
        if calibrations:
            calibration = only(self.argument, "calibration")
            mode = self.h.docs[calibration]["fields"]["mode"]
            event = self.argument["fields"]["event"]
            check(mode and type(event) is int and -(2**63) <= event < 2**63)
        fixed = {(e["target"], e["qualifier"]) for e in self.ev.claim["inputs"] if e["role"] == role}
        check(not fixed or fixed == {(e["target"], e["qualifier"])
                                    for e in self.argument["inputs"] if e["role"] == role})
        ids = list(dict.fromkeys(targets(self.argument, role)))
        check(len(ids) >= step["minimum"], "unmet_prerequisite")
        labels, intervals = set(), []
        for key in ids:
            self.charge()
            doc = self.h.docs[key]
            self.read_operands.add((role, key))
            self.require_originals(doc)
            fields = doc["fields"]
            check(doc["kind"] == "occurrence" and doc["subject"] == self.ev.claim["subject"]
                  and doc["scope"] == self.ev.claim["scope"] and targets(doc, "calibration") == calibrations
                  and (not calibration or fields.get("mode") == mode and fields.get("event") == event)
                  and fields.get("unit") == unit["symbol"], "outside_science_scope")
            self.sources.add((self.ev.current, key))
            if step.get("distinct"):
                name = fields[step["distinct"]]
                check(type(name) is str and name.strip() and name not in labels)
                labels.add(name)
            raw = fields[step["field"]]
            if step.get("difference"):
                check(len(raw) == 2 and all(type(n) is int and -(2**63) <= n < 2**63 for n in raw))
                raw = raw[1] - raw[0]
            values = [normalized(raw), *args]
            interval = []
            for side in ("lower", "upper"):
                method, links = self.definition(bound[side, ""], 1)
                params = method["parameters"]
                check([links["parameter", x] for x in params] == [kind for kind, _ in values])
                kind, x = self.execute(method, links, dict(zip(params, values)))
                check(kind == item and x is not None)
                endpoint = bounded((x - offset) / factor)
                check(endpoint.denominator == 1)
                interval.append(endpoint.numerator)
            check(interval[0] <= interval[1])
            intervals.append(interval)
        self.ev.check("arithmetic replay", "pass", "evaluated both interval endpoints for each observation", ids)
        lows, highs = zip(*intervals)
        hull, joint = [min(lows), max(highs)], [max(lows), min(highs)]
        self.measurement = dict(intervals=intervals, hull=hull, joint=joint, calibration=calibration, mode=mode,
                                unit=self.ev.claim["fields"]["unit"], event=event, notice=self.correction)
        return schema, [normalized(v) for v in hull + joint]

    def predicate_runs(self, body, bound, args):
        calibrated = bool(targets(self.argument, "calibration"))
        cases = calibrated_cases(self.ev, self.argument) if calibrated else [None]
        outcomes, branches = set(), []
        for i, correction in enumerate(cases):
            self.first_run, self.correction = i == 0, correction
            self.measurement, self.score = None, None
            answer = self.execute(body, bound, args)
            for key in sorted(self.originals):
                check((self.ev.current, key) in self.sources, "unbound_scientific_evidence", key)
            if self.first_run:
                strict = calibrated or targets(self.ev.claim, "evidence-rule")
                for edge in self.argument["inputs"]:
                    role, key = edge["role"], edge["target"]
                    if role in ("claim", "science-rule"):
                        continue
                    if strict or role in self.recorded or role in ("reading", "outcome", "outcome-input"):
                        check((role, key) in self.read_operands and (not strict or not edge["qualifier"]),
                              "unbound_scientific_evidence", key)
            outcomes.add(answer)
            physical = {True: "supported", False: "refuted", None: "unresolved"}[answer]
            if self.ev.score_only:
                check(self.score is not None)
                self.ev.check("forecast score", self.score, "evaluated the registered criterion",
                              targets(self.argument, "plan"))
            if self.measurement:
                branches.append(dict(self.measurement, physical=physical, score=self.score or "not_applicable"))
            elif self.score:
                branches.append(dict(argument=self.ev.current, condition=correction, criterion=self.ev.predicate,
                                     result=None if self.ev.score_only else physical, score=self.score))
            elif correction:
                branches.append(dict(condition=correction, result=physical))
        if calibrated:
            operands = [e["target"] for e in self.argument["inputs"] if e["role"] not in ("claim", "science-rule")]
            for key in operands:
                check((self.ev.current, key) in self.sources, "unbound_scientific_evidence", key)
            self.ev.check("scope and exposure", "pass", "verified the original inputs at the declared event and mode",
                          operands)
        self.ev.receipt["branches"].extend(branches)
        return outcomes

    def embedding(self, step):
        profiles = [self.read_operand(step[role], "profile") for role in ("source", "target")]
        source, target = [doc["fields"] for doc in profiles]
        frame = source[step["frame"]]
        check(frame.strip() and frame == target[step["frame"]])
        projections = [fields[step["projection"]] for fields in (source, target)]
        m, n = [fields[step["limit"]] for fields in (source, target)]
        units = [only(doc, step["unit"]) for doc in profiles]
        a, b = [self.definition(key) for key in units]
        check(a[1]["quantity", ""] == b[1]["quantity", ""], "incompatible_science_types")
        scale = fraction(b[0]["factor"]) / fraction(a[0]["factor"])
        if step.get("ratio"):
            check(scale == fraction(step["ratio"]))
            factor = [scale.numerator, scale.denominator]

            def text(x):
                value = x / scale
                return f"{value.numerator}/{value.denominator}"
        else:
            power = next((p for p in range(19) if scale == 10**p), None)
            check(power is not None, "incompatible_science_types")
            factor = 10**power

            def text(x):
                whole, rest = divmod(abs(x), factor)
                sign = "-" if x < 0 else ""
                return str(x) if power == 0 else f"{sign}{whole}.{rest:0{power}d}"

        samples, witness = [], None
        for key in sorted(set(targets(self.argument, step["samples"]))):
            self.read_operands.add((step["samples"], key))
            doc = self.h.docs[key]
            check(doc["kind"] == "occurrence" and doc["scope"] == self.ev.claim["scope"]
                  and doc["subject"] == self.ev.claim["subject"], "outside_science_scope")
            trace = doc["fields"][step["field"]]
            self.charge()
            if step["samples"] not in self.recorded:
                self.check_quotes(doc)
            self.charge(len(trace))
            self.sources.add((self.ev.current, key))
            x, y = [projection_delta(trace, selection) for selection in projections]
            check(0 <= x <= m)
            samples.append(dict(source_ticks=x, target=text(y), within_target_grid=0 <= y <= n))
            if x != y or not 0 <= y <= n:
                witness = dict(source_ticks=x, target_ticks=y, trace=trace)
        diagnostics = self.ev.receipt["branches"]
        diagnostics.append(dict(reference_cases=samples, units=units))
        if projections[0] == projections[1]:
            if m <= n:
                diagnostics.append(dict(mapping="exact", domain_ticks=[0, m], ticks_per_target_unit=factor))
                return True
            diagnostics.append(dict(mapping="partial", domain_ticks=[0, n], first_excluded_tick=n + 1))
            return False
        if not witness and n < m:
            distance = n + 1
            high = min(distance, 2**63 - 1)
            trace = [high if boundary == "high" else high - distance for boundary in step["probe"]]
            try:
                x, y = [projection_delta(trace, selection) for selection in projections]
            except Problem:
                pass
            else:
                if x == distance:
                    witness = dict(source_ticks=x, target_ticks=y, trace=trace, basis="declared-domain")
        if witness:
            diagnostics.append(dict(mapping="counterexample", witness=witness))
            return False
        self.ev.task("definition-equivalence", "different projections")
        return None

    def difference(self, step, records):
        check(len(records) == 1)
        fields = next(iter(records.values()))
        claim = self.ev.claim["fields"]
        for name in [step["unit"], *step["matching"]]:
            check(fields[name] == claim[name], "outside_science_scope")
        values = fields[step["field"]]
        if step.get("projection"):
            self.charge(len(values))
        else:
            check(len(values) == 2)
        delta = projection_delta(values, step.get("projection") or ["first", "last"])
        self.ev.receipt["branches"].append(dict(difference=delta))
        return self.compare(step["compare"], delta, delta)

    def shared(self, step, roots):
        check(len(roots) >= 2)
        role, owner = step["parent"], {key: key for key in roots}
        shared, direct, complete = None, set(), True
        for root in roots:
            self.charge()
            doc = self.h.docs[root]
            check(doc["kind"] == "derivation" and doc["subject"] == self.ev.claim["subject"]
                  and doc["scope"] == self.ev.claim["scope"])
            self.sources.add((self.ev.current, root))
            pending = [root]
            for child in pending:
                parents = dict.fromkeys(targets(self.h.docs[child], role))
                if not parents and child == root:
                    self.ev.unknown(role, "missing parent", [child])
                    complete = False
                for parent in parents:
                    self.charge()
                    self.sources.add((child, parent))
                    doc = self.h.docs.get(parent)
                    if not doc or doc["kind"] not in ("derivation", "occurrence"):
                        self.ev.unknown(role, "invalid parent", [child, parent])
                        complete = False
                        continue
                    if child == root:
                        direct.add(parent)
                    if parent not in owner:
                        owner[parent] = root
                        pending.append(parent)
                    elif owner[parent] != root and shared is None:
                        shared = parent
        self.ev.receipt["branches"].append(dict(records=len(roots), parents=len(direct), shared=shared))
        return True if shared is not None else False if complete else None

    def compare(self, operation, low, high, closed=True):
        kind, field = next(iter(operation.items()))
        target = self.ev.claim["fields"][field]
        if kind == "above":
            return True if low > target else False if closed and high <= target else None
        a, b = target if kind == "within" else (target, target)
        if a <= low and high <= b:
            return True
        return False if low > b or (closed and high < a) else None

    def observe(self, step):
        test = step["test"]
        role = step.get("role")
        original, claim = self.argument, self.ev.claim
        multi = "roles" in step
        operands = {}
        ids = set()
        originals = set()
        for name in step.get("roles", [role] if role else []):
            check(name not in {"correction", "previous-result", "previous-version"})
            chosen = {(e["target"], e["qualifier"]) for e in original["inputs"] if e["role"] == name}
            fixed = {(e["target"], e["qualifier"]) for e in claim["inputs"] if e["role"] == name}
            check(not fixed or chosen == fixed)
            members = {v[0] for v in chosen}
            if test != "present":
                self.read_operands.update((name, key) for key in members)
            if name not in self.recorded:
                originals.update(members)
            if multi:
                check(len(members) == 1)
                operands[name] = next(iter(members))
                self.charge()
            ids.update(members)
        if test == "registration":
            return self.registration(step)
        if test == "embedding":
            return self.embedding(step)
        if test == "present":
            return bool(ids)
        if test == "shared":
            return self.shared(step, sorted(ids))
        check(ids)
        if test == "all" and step.get("count") is not None:
            check(len(ids) == step["count"])
        records = {}
        for key in sorted(ids):
            self.charge()
            doc = self.h.docs[key]
            check(doc["scope"] == claim["scope"] and doc["kind"] == "occurrence", "outside_science_scope")
            if test != "all":
                subject = doc["fields"].get(step["subject"]) if step.get("subject") else doc["subject"]
                check(subject == claim["subject"], "outside_science_scope")
            if key in originals and test in ("all", "difference"):
                self.require_originals(doc)
            elif key in originals and test == "distinct":
                self.check_quotes(doc)
            self.sources.add((self.ev.current, key))
            records[key] = doc["fields"]
        if test == "all":
            return all(step["field"] in row and compact(row[step["field"]]) == compact(step["value"])
                       for row in records.values())
        if test == "difference":
            return self.difference(step, records)
        if test != "distinct":
            raise NotImplementedError(test)
        name = step.get("key")
        identities, missing = set(), []
        for key, fields in records.items():
            value = fields.get(name) if name else key
            if type(value) is str and value.strip():
                identities.add(value)
            else:
                missing.append(key)
        k, u = len(identities), len(missing)
        branch = dict(records=len(records), distinct=k, missing=u)
        if multi:
            branch["operands"] = operands
            if name:
                branch["key"] = name
        self.ev.receipt["branches"].append(branch)
        if missing:
            self.ev.unknown(name, "missing identity", missing)
        if multi:
            return True if k == len(operands) else False if k + u < len(operands) else None
        if not step.get("compare"):
            return True
        return self.compare(step["compare"], k, k + u, bool(targets(claim, role)))

    def execute(self, body, bound, args):
        registers, used, inputs = [], set(), set()
        score_index = None
        def get(index):
            check(0 <= index < len(registers) and index != score_index)
            used.add(index)
            return registers[index]

        for index, step in enumerate(body["steps"]):
            self.charge()
            op = step["op"]
            if op == "read":
                value = self.read_field(step, bound, index)
            elif op == "ranges":
                value = self.ranges(step, bound, index, [get(i) for i in step["args"]])
            elif op == "at":
                schema, items = get(step["sequence"])
                check(self.definitions[schema][0]["type"] == "sequence" and step["index"] < len(items))
                value = items[step["index"]]
            elif op == "score":
                schema, item = get(step["input"])
                check(self.score is None and schema == "truth")
                self.score = {True: "pass", False: "fail", None: "unknown"}[item]
                score_index = index
                used.add(index)
                value = "truth", None
            elif op == "decide":
                guard, support, refute = [get(step[name]) for name in ("when", "support", "refute")]
                check(guard[0] == support[0] == refute[0] == "truth")
                inputs_truth = guard[1], support[1], refute[1]
                value = "truth", {(True, True, False): True, (True, False, True): False}.get(inputs_truth)
            elif op == "call":
                key = bound["function", str(index)]
                function, links = self.definition(key)
                items = [get(i) for i in step["args"]]
                check([k for k, _ in items] == [links["parameter", name] for name in function["parameters"]])
                value = links.get(("result-type", ""), "truth"), self.evaluate_cases(key, [x for _, x in items])
            elif op == "observe":
                value = "truth", self.observe(step)
            elif op == "input":
                inputs.add(step["name"])
                value = args[step["name"]]
            elif op == "constant":
                value = self.scalar(bound["unit", str(index)], step["value"])
            elif op in ("is_integer", "not"):
                schema, x = get(step["input"])
                check((schema == "truth") == (op == "not"), "incompatible_science_types")
                value = "truth", None if x is None else (not x if op == "not" else x.denominator == 1)
            elif op in ("greater", "equal", "add", "subtract", "and", "or"):
                kind, x = get(step["left"])
                right, y = get(step["right"])
                check(kind == right, "incompatible_science_types")
                if op in ("and", "or"):
                    check(kind == "truth", "incompatible_science_types")
                    value = "truth", None if None in (x, y) else (x and y if op == "and" else x or y)
                elif op in ("greater", "equal"):
                    check(op != "greater" or kind != "truth", "incompatible_science_types")
                    if op == "equal" and isinstance(x, dict) and x.get("type") == "term":
                        self.charge(self.nodes(x))
                    value = "truth", None if None in (x, y) else (x == y if op == "equal" else x > y)
                else:
                    check(kind != "truth" and self.definitions[kind][0]["type"] == "quantity",
                          "incompatible_science_types")
                    value = kind, None if None in (x, y) else bounded(x + y if op == "add" else x - y)
            elif op == "choose":
                schema, test = get(step["condition"])
                yes, no = get(step["yes"]), get(step["no"])
                check(schema == "truth" and yes[0] == no[0], "incompatible_science_types")
                value = (yes[0], None) if test is None else (yes if test else no)
            elif op == "open":
                schema, test = get(step["condition"])
                check(schema == "truth", "incompatible_science_types")
                label = None if test is None else step.get("yes" if test else "no")
                if label:
                    self.ev.task(label, label)
                value = "truth", None if label or test is None else True
            else:
                raise NotImplementedError(op)
            registers.append(value)
        used.add(len(registers) - 1)
        schema, outcome = registers[-1]
        check(schema == bound.get(("result-type", ""), "truth"), "incompatible_science_types")
        for prerequisite in body.get("requires", []):
            kind, passed = get(prerequisite)
            check(kind == "truth", "incompatible_science_types")
            check(passed is not False, "unmet_prerequisite")
            if passed is None:
                if score_index is not None:
                    self.score = "unknown"
                outcome = None
        check(inputs == args.keys() and len(used) == len(registers))
        return (schema, outcome) if body["type"] == "method" else outcome

    def bind(self, argument):
        self.argument = argument
        rule = only(argument, "science-rule")
        required = targets(self.ev.claim, "science-rule") + targets(self.ev.claim, "evidence-rule")
        if required:
            check(required == [rule])
        else:
            check(self.ev.current in targets(self.ev.policy, "admit-argument"), "unadmitted_argument", self.ev.current)
        body, bound = self.definition(rule)
        self.require_originals(self.ev.claim)
        if body.get("predicate"):
            self.require_originals(argument)
        check(body["type"] in ("rule", "wasm", "evaluator"))
        if not body["parameters"] and ("result-type", "") not in bound:
            check(body.get("predicate") == self.ev.predicate)
        names = body.get("recorded", [])
        signals = body.get("unmeasured", [])
        check(not signals or body.get("predicate") and len(signals) == len(set(signals)) <= self.limits["arity"],
              "invalid_science_definition", rule)
        check(not names or body.get("predicate") and len(names) == len(set(names)) <= self.limits["arity"],
              "invalid_science_definition", rule)
        if body.get("predicate"):
            reads, linked, occurrences, ranges = set(), set(), set(), set()
            for step in body["steps"]:
                op, test = step["op"], step.get("test")
                if op == "ranges":
                    ranges.add(step["role"])
                if op == "read" and step["kind"] == "occurrence":
                    occurrences.add(step["role"])
                if op == "read" and step["kind"] == "occurrence" and step.get("field") and not step.get("links"):
                    reads.add(step["role"])
                elif op in ("ranges", "read") or test == "shared":
                    linked.add(step["role"])
                elif test in ("all", "difference", "distinct") and "role" in step:
                    reads.add(step["role"])
                elif test == "embedding":
                    reads.add(step["samples"])
                    linked.update([step["source"], step["target"]])
                elif test == "related":
                    linked.update([step["from"], step["to"]])
                elif test == "registration":
                    linked.update(["plan", "release"])
            check(set(names) <= reads - linked, "invalid_science_definition", rule)
            auxiliary = (reads | occurrences) - ranges - {"reading", "outcome", "outcome-input", "plan", "release"}
            check(set(signals) <= auxiliary, "invalid_science_definition", rule)
            for role in names:
                def edges(doc):
                    return {(e["target"], e["qualifier"]) for e in doc["inputs"] if e["role"] == role}
                selected_edges, fixed = edges(argument), edges(self.ev.claim)
                check(selected_edges and (not fixed or fixed == selected_edges))
                for key, _ in selected_edges:
                    doc = self.h.docs.get(key)
                    check(doc and doc["kind"] == "occurrence" and doc["scope"] == self.ev.claim["scope"],
                          "outside_science_scope")
            self.recorded = set(names)
            calibration = targets(argument, "calibration")
            if calibration and not ranges:
                self.coordinates = dict(mode=self.h.docs[calibration[0]]["fields"].get("mode"),
                                        event=argument["fields"].get("event"))
            else:
                roles = ranges if calibration else ranges | occurrences | reads
                uses = [self.h.docs.get(key, {}) for role in roles for key in targets(argument, role)]
                inputs = [doc["fields"] if doc.get("kind") == "occurrence"
                          and (calibration or [e for e in doc["inputs"] if e["role"] == "measurement-profile"]
                               == [self.cfg["measurement_profile"]])
                          and all(doc[key] == argument[key] for key in ("subject", "scope")) else {}
                          for doc in uses]
                for field in ("mode", "event"):
                    values = [fields.get(field) for fields in inputs]
                    if values and all(value == values[0] for value in values):
                        self.coordinates[field] = values[0]
        goal_key = None
        if body["type"] == "evaluator":
            types = [e for e in self.ev.claim["inputs"] if e["role"] == "goal-type"]
            check(len(types) <= 1)
            fields = self.ev.claim["fields"]
            if types or self.ev.predicate == "derivable":
                goal_key = (types[0]["qualifier"] if types else "") or "goal"
                check(goal_key in fields)
                check(goal_key not in ("statement", "title", "proposition", "predicate", "score_only"))
                check(types or targets(self.ev.claim, "science-rule"))
                self.charge(len(fields) - 2)
            elif not targets(argument, "claim-input"):
                for key, value in fields.items():
                    if not isinstance(value, str) and not (key == "score_only" and value is False):
                        check(key == "annotations" and isinstance(value, dict))
                        self.charge()
            self.charge(len(argument["fields"].keys() - {"method", "origin"}))
        self.entry = rule, body, bound, goal_key

    def run(self, evidence):
        rule, body, bound, goal_key = self.entry
        argument = self.argument
        supplied = selected(argument, "input")
        check(set(body["parameters"]) == supplied.keys())
        args = {}
        for name in body["parameters"]:
            args[name] = self.occurrence(supplied[name])
            check(args[name][0] == bound["parameter", name], "incompatible_science_types")
        proof = outcomes = None
        if body["type"] == "evaluator":
            answer = self.evaluate_cases(rule, [v for _, v in args.values()])
            if goal_key is not None:
                schema = bound["result-type", ""]
                check(targets(self.ev.claim, "goal-type") in ([], [schema]), "incompatible_science_types")
                goal = self.term(schema, self.ev.claim["fields"][goal_key])
                self.charge(self.nodes(answer))
                check(answer == goal, "conclusion_mismatch")
                proof, outcome = answer, True
            else:
                check(type(answer) is bool, "incompatible_science_types")
                outcome = answer
        elif body["type"] == "wasm":
            check(len(args) == 1)
            x = next(iter(args.values()))[1]
            check(-(2**63) <= x.numerator < 2**63 and x.denominator < 2**63, "undefined_arithmetic")
            grant = self.permissions[rule]
            limits = self.cfg["wasm"]
            self.charge(4)  # Invocation, frame length, numerator and denominator.
            scale = limits["fuel_per_step"]
            cap = (self.ev.query["budget"] - self.operations) * scale
            outcome, fuel = run(self.modules[rule], x, limits)
            if fuel > min(cap, grant["fuel"]):
                if cap < grant["fuel"]:
                    raise Problem("science_budget_exhausted")
                raise Problem("wasm_fuel_exhausted", rule)
            self.charge((fuel + scale - 1) // scale + 3)  # One page, output block and decoded node.
        else:
            outcomes = self.predicate_runs(body, bound, args)
            outcome = next(iter(outcomes)) if len(outcomes) == 1 else None
        if not body.get("predicate"):
            for key in sorted(self.originals):
                check(key in self.values, "unbound_scientific_evidence", key)
        sides = {True: "supported", False: "refuted", None: "unresolved"}
        result = sides[outcome]
        if self.ev.score_only:
            result = None
        elif outcomes and {True, False} <= outcomes:
            result = "contested"
        elif outcomes and len(outcomes) > 1:
            evidence["conditional_result"] = sides[next(iter(outcomes - {None}))]
        value = dict(type="unknown") if outcome is None else dict(type="truth", value=outcome)
        sources = [[k, v] for k, v in sorted(self.sources)]
        calculation = dict(value=value, definitions=sorted(self.definitions), derivations={},
                           sources=sources, operations=self.operations)
        if proof:
            calculation["value"] = proof
        if withheld := self.definitions.keys() - self.admitted:
            calculation["unadmitted_imports"] = sorted(withheld)
        if self.read_premises:
            calculation["assumptions"] = sorted(self.read_premises)
        if self.matched:
            calculation["matched_source_bytes"] = sorted(self.matched)
        if self.windows:
            calculation["source_reads"] = self.windows
        if body["type"] == "wasm":
            calculation["wasm"] = {rule: dict(limit=grant, calls=1, fuel=fuel, peak_pages=1)}
        self.h.p.validate("Calculation", calculation)
        evidence["sources"] = [dict(record=k, source=v) for k, v in sources]
        self.ev.check("defined-rule", "unknown" if outcomes and None in outcomes else "pass",
                      "evaluated the admitted rule on reported inputs", [self.ev.current, rule])
        self.ev.receipt["branches"].append(dict(calculation=calculation))
        if evidence.get("conditional_result"):
            self.ev.unknown("argument alternatives", "the decisive branch requires a choice among admitted alternatives",
                            [self.ev.current])
        return result
