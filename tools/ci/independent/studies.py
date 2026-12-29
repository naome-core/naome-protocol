"""Deterministic synthetic studies, independent of any implementation's fixtures."""

from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from assessment import ByteBudget, Evaluation, Horizon, replay
from custody import Archive, canonical, manifest, entry
from wire import compact, link, payload, require
from study_rules import COUNT, WITNESSES


class Study:
    scope = "field-study"
    subject = "reservoir samples"
    predicate = "sample-accepted"

    def __init__(self, p, source):
        self.p = p
        self.archive = Archive(p, source)
        self.batch = []
        self.cases = []
        self.horizons = {}

    def add(self, raw, kind=1, grant=None):
        item = entry(raw, grant or self.p.public, kind)
        self.batch.append(item)
        return item["id"]

    def document(self, kind, fields, links=(), *, scope=None, subject=None, grant=None):
        doc = dict(kind=kind, fields=fields, inputs=list(links), scope=scope or self.scope,
                   subject=subject or self.subject)
        return self.add(self.p.write(doc, grant), 0, grant)

    def commit(self):
        head = self.archive.append(self.batch)
        self.batch = []
        self.horizon = Horizon(self.archive)
        self.horizons[head] = self.horizon
        self.cases = []

    def case(self, name, arguments, result, *, predecessor=None, policy=None, **options):
        query = dict(target=self.claim, policy=policy or self.policy, arguments=arguments, budget=1000) | options
        ev = Evaluation(self.horizon, query)
        item = ev.issue(predecessor)
        require(ev.receipt["result"] == result, f"unexpected standing in {name}")
        require(replay(self.horizons, self.p, item), f"failed replay of {name}")
        self.cases.append(dict(name=name, query=ev.query, receipt=ev.receipt, id=item["id"],
                               receipt_hex=item["data"].hex(), access=item["access"], reassessed_from=predecessor))
        return item

    def sign(self, key, target, role):
        self.add(self.p.write(self.p.attest(key, target, self.scope, role)), 0)


def fixture_key(label):
    """Public deterministic test material, with independent keys per role."""
    return Ed25519PrivateKey.from_private_bytes(sha256(("fixture/" + label).encode()).digest())


def signer(key):
    return key.public_key().public_bytes_raw().hex()


def budget(p, root, index, export):
    s = Study(p, "byte-accounting")
    s.claim = s.document("claim", dict(predicate=s.predicate))
    s.policy = s.document("policy", {}, scope="research-policy")
    s.commit()
    minimum = 2 * sum(len(s.horizon.raw[k]) for k in s.horizon.records) + len(p.grants[p.public])
    s.case("exact-byte-limit", [], "unresolved", budget=2, byte_limit=minimum)
    s.case("exact-step-shortfall", [], "unresolved", budget=1)
    query = dict(target=s.claim, policy=s.policy, arguments=[], budget=2, byte_limit=minimum - 1)
    try:
        Evaluation(s.horizon, query).issue()
    except ByteBudget:
        pass
    else:
        raise AssertionError("admitted a one-byte overrun")
    export(s.archive, "budget", [s.claim], s.cases, root, index)
    index["studies"][-1]["rejections"] = [dict(query=query, error="byte_budget_exhausted")]


def signed(p, root, index, export):
    s = Study(p, "reservoir-laboratory")
    assessor, editor = fixture_key("assessor"), fixture_key("editor")
    s.claim = s.document("claim", dict(predicate=s.predicate))
    original = s.add(b"reservoir A, 2025-03-12, assay value 8\n")
    independent = s.add(b"reservoir B, 2025-03-13, assay value 2\n")

    def test(rule, name, status, source=None, key=assessor):
        links = [link("claim", s.claim)]
        if source:
            links.append(link("source-input", source, "row 1"))
        item = s.document("assessment", dict(rule=rule, test=name, status=status), links)
        if key:
            s.sign(key, item, "assessor")
        return item

    def argument(rule, *tests):
        links = [link("claim", s.claim)] + [link("test", t) for t in tests]
        return s.document("argument", dict(method="signed-tests", rule=rule), links)

    def rule(polarity, required, exemptions):
        return dict(predicate=s.predicate, polarity=polarity, role="assessor",
                    required=required, scientific=["assay"], exemptions=exemptions)

    rules = dict(high=rule("pro", ["assay"], {}), low=rule("con", ["assay"], {}),
                 audited=rule("pro", ["assay", "audit"], dict(audit="waiver")))
    keys = dict(assessor=[signer(assessor)], notice=[signer(editor)])
    authority = {s.scope: {original: [signer(editor)]}}
    fields = dict(keys=keys, rules=rules, input_correction_keys=authority, source_required_for=[s.predicate],
                  required_sources=["north", "south"], max_age=60)
    s.policy = s.document("policy", fields, scope="research-policy")
    optional = s.document("policy", dict(keys=keys, rules=rules), scope="research-policy")
    positive_test = test("high", "assay", "pass", original)
    positive = argument("high", positive_test)
    negative = argument("low", test("low", "assay", "pass", independent))
    unknown = argument("high", test("high", "assay", "unknown"))
    failed = argument("high", test("high", "assay", "fail"))
    uncited = argument("high", test("high", "assay", "pass"))
    untrusted = argument("low", test("low", "assay", "pass", original, editor))
    audited = test("audited", "assay", "pass", original)
    excused = test("audited", "audit", "not_applicable")
    waiver = argument("audited", excused, audited, test("audited", "waiver", "pass"))
    pending = argument("audited", excused, audited)
    s.commit()
    first = s.case("supported", [positive], "supported")
    s.case("refuted", [negative], "refuted")
    s.case("contested", [negative, positive], "contested")
    s.case("contested-reverse", [positive, negative], "contested")
    s.case("failed-test", [failed], "unresolved")
    s.case("unknown-test", [unknown], "unresolved")
    s.case("missing-source", [uncited], "unresolved")
    source_free = s.case("source-optional", [uncited], "supported", policy=optional)
    s.case("untrusted-signer", [untrusted], "unresolved")
    s.case("justified-exemption", [waiver], "supported")
    s.case("unjustified-exemption", [pending], "unresolved")
    s.case("exhausted", [positive], "unresolved", budget=0)
    s.case("stale", [positive], "unresolved", current_at=1200)
    export(s.archive, "signed", [positive, negative], s.cases, root, index)

    prior = manifest(p, s.archive.tip)
    require(s.add(canonical(p, "Manifest", prior)) == s.archive.head, "historical manifest")
    s.batch.extend([first, source_free])

    def delegate(item):
        s.sign(assessor, item["id"], "assessor")
        return s.document("argument", dict(method="delegated"),
                          [link("claim", s.claim), link("receipt", item["id"])])

    cited, bare = delegate(first), delegate(source_free)
    s.commit()
    s.case("cited-receipt", [cited], "supported")
    s.case("missing-citations", [bare], "unresolved")
    s.case("permitted-source-free", [bare], "supported", policy=optional)
    export(s.archive, "delegated", [cited, bare], s.cases, root, index)
    challenge = s.document("notice", dict(action="challenge", reason="assay calibration contested"),
                           [link("target", positive_test)])
    s.sign(editor, challenge, "notice")
    s.commit()
    s.case("challenge", [positive], "unresolved")
    s.case("required-challenge", [positive], "unresolved", required_notices=[challenge])
    s.case("unrelated-challenge", [negative], "refuted")
    s.case("reassessment", [positive], "unresolved", predecessor=first["id"])
    s.case("optional-source", [negative], "refuted", policy=optional)
    require(replay(s.horizons, p, first), "old replay after challenge")
    export(s.archive, "challenge", [challenge], s.cases, root, index)

    evidence = s.add(b"reference material mislabeled")
    correction = s.document("notice", dict(action="correct-input", reason="wrong lot number"),
                            [link("source-version", original), link("evidence", evidence)])
    s.sign(editor, correction, "input-correction")
    s.commit()
    s.case("open-correction", [waiver], "unresolved")
    s.case("outside-correction", [negative], "refuted")
    s.case("required-unresolved", [waiver], "unresolved", required_notices=[correction])
    s.case("required-excluded", [negative], "refuted", required_notices=[correction])
    s.case("uncorrected-policy", [waiver], "supported", policy=optional)
    require(replay(s.horizons, p, first), "old replay after correction")
    export(s.archive, "correction", [correction], s.cases, root, index)


def computed(p, root, index, export):
    s = Study(p, "measurement-series")
    provenance = s.add(b"Measurement definitions for a dimensioned assay.")
    owner = s.add(b"Independent laboratory")

    def definition(name, body, *inputs):
        fields = dict(domain=s.scope, version="1", definition=body)
        links = [link("source-input", provenance), link("responsible", owner), *inputs]
        return s.document("profile", fields, links, subject=name, scope="science-definition/1")

    dimension = definition("length axis", dict(type="base_dimension"))
    quantity = definition("level", dict(type="quantity"), link("dimension", dimension))
    unit = definition("metre", dict(type="unit", symbol="m", factor=[1, 1]), link("quantity", quantity))
    cm = definition("centimetre", dict(type="unit", symbol="cm", factor=[1, 100]), link("quantity", quantity))
    body = dict(type="rule", parameters=["reading"], steps=[
        dict(op="input", name="reading"), dict(op="constant", value=[3, 1]),
        dict(op="greater", left=0, right=1)])
    imports = [link("parameter", quantity, "reading"), link("unit", unit, "1")]
    rule = definition("level above threshold", body, *imports)
    all_defs = [dimension, quantity, unit, cm, rule]
    grants = [link("admit-definition", v) for v in all_defs]
    s.policy = s.document("policy", dict(source_required_for=[s.predicate]), grants, scope="research-policy")
    restricted = s.document("policy", {}, grants[:-1], scope="research-policy")
    s.claim = s.document("claim", dict(predicate=s.predicate), [link("science-rule", rule)])

    def reading(value, scale, label):
        raw = s.add(label.encode())
        observed = s.document("occurrence", dict(value=value), [link("unit", scale), link("source-input", raw)])
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", s.claim), link("science-rule", rule), link("input", observed, "reading")])

    high = reading([7, 2], unit, "3.5 m")
    threshold = reading([300, 1], cm, "300 cm")
    low = reading([250, 1], cm, "250 cm")
    s.commit()
    s.case("direct", [high], "supported")
    require(s.cases[-1]["receipt"]["branches"][0]["calculation"]["operations"] == 11, "binding order")
    s.case("converted-equality", [threshold], "refuted")
    s.case("converted-less", [low], "refuted")
    s.case("two-computations", [high, low], "contested")
    s.case("unadmitted-program", [high], "unresolved", policy=restricted)
    export(s.archive, "computed", [high], s.cases, root, index)

    embedding = definition("unit projection", dict(type="rule", predicate="projection-equivalence",
                                                   parameters=[], steps=[p.spec["examples"]["embedding"]]))
    s.policy = s.document("policy", {}, grants + [link("admit-definition", embedding)], scope="research-policy")
    s.claim = s.document("claim", dict(predicate="projection-equivalence"), [link("science-rule", embedding)])

    def profile(scale, projection, maximum):
        values = dict(reference_frame="origin", projection=projection, max_ticks=maximum)
        return s.document("profile", values, [link("unit", scale)])

    source_profile = profile(cm, ["first", "last"], 40)

    def comparison(projection, maximum, trace):
        target_profile = profile(unit, projection, maximum)
        sample = s.document("occurrence", dict(positions=trace))
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", s.claim), link("science-rule", embedding), link("trace", sample),
                           link("source-profile", source_profile), link("target-profile", target_profile)])

    exact = comparison(["first", "last"], 50, [2, 17])
    partial = comparison(["first", "last"], 10, [2, 17])
    mismatch = comparison(["min", "max"], 50, [2, 17, 8])
    negative = comparison(["last", "first"], 50, [2, 17])
    open_case = comparison(["min", "max"], 50, [2, 17])
    probe = comparison(["min", "max"], 20, [2, 17])
    s.commit()
    s.case("covering", [exact], "supported")
    s.case("shorter-domain", [partial], "refuted")
    s.case("witness", [mismatch], "refuted")
    s.case("negative-target", [negative], "refuted")
    sample = s.cases[-1]["receipt"]["branches"][0]["reference_cases"][0]
    require(sample == dict(source_ticks=15, target="-0.15", within_target_grid=False), "signed tick conversion")
    s.case("ambiguous", [open_case], "unresolved")
    s.case("probe", [probe], "refuted")
    export(s.archive, "embedding", [source_profile, embedding], s.cases, root, index)

    # Both reads use the same symbol table. Compare the exact lengths on
    # opposite sides of a conversion, including a sub-centimetre difference.
    paired = definition("same length", dict(type="rule", predicate="same-length", parameters=[], steps=[
        dict(op="read", role="left", kind="occurrence", field="value", convert=True),
        dict(op="read", role="right", kind="occurrence", field="value", convert=True),
        dict(op="equal", left=0, right=1)]),
        link("source-unit", unit, "m"), link("source-unit", cm, "cm"),
        link("result-kind", quantity, "0"), link("result-kind", quantity, "1"))
    s.policy = s.document("policy", {}, grants + [link("admit-definition", paired)], scope="research-policy")
    s.claim = s.document("claim", dict(predicate="same-length"), [link("evidence-rule", paired)])
    left = s.document("occurrence", dict(value=[1, 3], unit="m"))

    def pair(amount):
        right = s.document("occurrence", dict(value=amount, unit="cm"))
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", s.claim), link("science-rule", paired),
                           link("left", left), link("right", right)])

    same, close = pair([100, 3]), pair([3333, 100])
    s.commit()
    s.case("equal-quantities", [same], "supported")
    s.case("nearby-quantities", [close], "refuted")
    s.case("different-readings", [same, close], "contested")
    export(s.archive, "paired-units", [paired, left], s.cases, root, index)

    # Read the first interval only after computing the second. Both registers
    # have the same type and must retain their own values.
    bounds = definition("intervals", dict(type="sequence"), link("item-type", quantity))
    identity = definition("exact endpoint", dict(type="method", parameters=["n"],
                          steps=[dict(op="input", name="n")]),
                          link("parameter", quantity, "n"), link("result-type", quantity))
    increase = definition("separated ranges", dict(type="rule", predicate="increase", parameters=[], steps=[
        dict(op="ranges", role="before", field="x", minimum=2, args=[]),
        dict(op="ranges", role="after", field="x", minimum=1, args=[]),
        dict(op="at", sequence=0, index=1), dict(op="at", sequence=1, index=0),
        dict(op="greater", left=3, right=2)]), link("range-unit", unit),
        link("lower", identity), link("upper", identity),
        link("result-kind", bounds, "0"), link("result-kind", bounds, "1"))
    s.policy = s.document("policy", {}, grants + [link("admit-definition", key)
                          for key in (bounds, identity, increase)], scope="research-policy")
    s.claim = s.document("claim", dict(predicate="increase", unit="m"), [link("evidence-rule", increase)])
    points = [s.document("occurrence", dict(x=x, unit="m")) for x in (-1, 0, 1)]

    def increase_case(before, after):
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", s.claim), link("science-rule", increase),
                           *(link("before", v) for v in before), link("after", after)])

    above = increase_case(points[:2], points[2])
    below = increase_case(points[1:], points[0])
    qualified = s.document("claim", dict(predicate="increase", unit="m"), [link("science-rule", increase)])

    def repeated(*values):
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", qualified), link("science-rule", increase),
                           *(link("before", v, str(i)) for i, v in enumerate(values)), link("after", points[2])])

    duplicate = repeated(points[0], points[0])
    distinct = repeated(points[1], points[0], points[1])
    s.commit()
    s.case("separated", [above], "supported")
    s.case("reversed", [below], "refuted")
    s.claim = qualified
    s.case("repeated-single-observation", [duplicate], "unresolved")
    s.case("repeated-member-of-series", [distinct], "supported")
    export(s.archive, "repeated-ranges", [increase], s.cases, root, index)

    tag = definition("tag", dict(type="datatype", constructors=dict(tag=[]), tokens=dict(tag="4142")))
    same = definition("comparison", dict(type="rule", parameters=["t"], steps=[
        dict(op="input", name="t"), dict(op="equal", left=0, right=0)]), link("parameter", tag, "t"))
    s.claim = s.document("claim", dict(predicate="consistent"), [link("science-rule", same)])
    chunks = [b"xA", b"By"]
    for part in chunks:
        s.add(part)
    descriptor = s.add(s.p.write(payload("application/octet-stream", chunks)), 0)
    queries = {}
    for label, src in [("blob", s.add(b"xABy")), ("file", descriptor), ("whole", s.add(b"AB"))]:
        fields = dict(value=["tag"])
        if label != "whole":
            fields["byte_range"] = [1, 3]
        item = s.document("occurrence", fields, [link("type", tag), link("source-input", src)])
        queries[label] = s.document("argument", dict(method="defined-rule"),
                                    [link("claim", s.claim), link("science-rule", same), link("input", item, "t")])
    policies = [s.document("policy", dict(science_limits=dict(source_bytes=n)),
                           [link("admit-definition", key) for key in (same, tag)], scope="research-policy")
                for n in (1, 2, 3)]
    s.commit()
    for n, s.policy in enumerate(policies, 1):
        for label, argument in queries.items():
            s.case(f"{label}-{n}", [argument], "unresolved" if n < 2 else "supported")
    export(s.archive, "token-windows", [tag, descriptor], s.cases, root, index)


def reviewed(p, root, index, export):
    s = Study(p, "reviewed-series")
    reviewer = fixture_key("reviewer")
    s.claim = s.document("claim", dict(predicate=s.predicate))
    conditions = {name: s.document("claim", dict(predicate=name)) for name in ("sealed", "open")}
    fields = dict(predicate=s.predicate, reviewer_role="referee",
                  criteria=dict(context="The report identifies the sampled material."))
    simple = s.document("profile", dict(fields, polarity="pro"), scope="reviewed-warrant")
    alternatives = s.document("profile", fields, [link("alternative", conditions["sealed"], "pro"),
                                                   link("alternative", conditions["open"], "con")],
                              scope="reviewed-alternatives")
    refs = [link("warrant-profile", key) for key in (simple, alternatives)]
    s.policy = s.document("policy", dict(keys=dict(referee=[signer(reviewer)])), refs, scope="research-policy")
    source = s.add(b"Report on the sample and its seal.")

    def review(profile, status, condition=None):
        edges = [link("claim", s.claim), link("warrant-profile", profile), link("source-input", source)]
        if condition:
            edges.append(link("condition", condition))
        values = dict(criterion="context", status=status, observation="A label is present.",
                      reason="The label names the sample.", assumptions=["The sample stayed sealed."],
                      limits="This review covers one sample.")
        item = s.document("assessment", values, edges)
        s.sign(reviewer, item, "referee")
        return item

    def argument(profile, *reviews):
        edges = [link("claim", s.claim), link("warrant-profile", profile), *[link("review", k) for k in reviews]]
        return s.document("argument", dict(method="reviewed-warrant"), edges)

    passing = argument(simple, review(simple, "pass"))
    unknown = argument(simple, review(simple, "unknown"))
    missing = argument(simple)
    left = review(alternatives, "pass", conditions["sealed"])
    right = review(alternatives, "pass", conditions["open"])
    both = argument(alternatives, left, right)
    partial = argument(alternatives, left)
    s.commit()
    s.case("pass", [passing], "supported")
    s.case("unknown", [unknown], "unresolved")
    s.case("missing", [missing], "unresolved")
    s.case("alternatives", [both], "contested")
    s.case("conditional", [partial], "unresolved")
    export(s.archive, "reviewed", [passing, both], s.cases, root, index)


def portable(p, root, index, export):
    from portable import predicate, run

    s = Study(p, "portable-series")
    source = s.add(b"Unary signed sensor reading.")
    owner = s.add(b"Field laboratory")
    limits = p.caps["science"]["wasm"]

    def define(name, body, *links):
        inputs = [link("source-input", source), link("responsible", owner), *links]
        return s.document("profile", dict(domain=s.scope, version="1", definition=body), inputs,
                          subject=name, scope="science-definition/1")

    dimension = define("instrument axis", dict(type="base_dimension"))
    quantity = define("signed reading", dict(type="quantity"), link("dimension", dimension))
    unit = define("sensor unit", dict(type="unit", symbol="u", factor=[1, 1]), link("quantity", quantity))
    # Read the numerator from the framed fraction, compare it to zero.
    module = predicate(bytes.fromhex("2000290004420055"))
    body = dict(type="wasm", abi=limits["abi"], module=module.hex(), parameters=["sample"])
    rule = define("positive numerator", body, link("parameter", quantity, "sample"))
    s.claim = s.document("claim", dict(predicate=s.predicate), [link("science-rule", rule)])
    grants = [link("admit-definition", v) for v in (dimension, quantity, unit, rule)]
    require(run(predicate(bytes.fromhex("4101")), 1, limits) == (True, 7), "portable meter")
    _, fuel = run(module, 1, limits)
    s.policy = s.document("policy", {}, grants + [link("run-wasm", rule, f"{fuel},1")], scope="research-policy")
    denied = s.document("policy", {}, grants, scope="research-policy")
    short = s.document("policy", {}, grants + [link("run-wasm", rule, f"{fuel - 1},1")], scope="research-policy")

    def argument(value):
        raw = s.add(compact(value))
        sample = s.document("occurrence", dict(value=value), [link("unit", unit), link("source-input", raw)])
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", s.claim), link("science-rule", rule), link("input", sample, "sample")])

    positive = argument([1, 3])
    negative = argument([-7, 2])
    s.commit()
    s.case("positive", [positive], "supported")
    s.case("negative", [negative], "refuted")
    s.case("missing-permission", [positive], "unresolved", policy=denied)
    s.case("fuel-shortfall", [negative], "unresolved", policy=short)
    export(s.archive, "portable", [rule], s.cases, root, index)


def survey(p, root, index, export):
    s = Study(p, "survey-evidence")
    reference = s.add(b"Distinct response protocol.")
    owner = s.add(b"Independent survey group")
    rule = COUNT
    definition = s.document("profile", dict(domain=s.scope, version="1", definition=rule),
                            [link("source-input", reference), link("responsible", owner)],
                            subject="respondent count", scope="science-definition/1")
    s.policy = s.document("policy", {}, [link("admit-definition", definition)], scope="research-policy")
    evidence = [s.document("occurrence", dict(respondent=v, row=i, population=s.subject), subject=f"row {i}")
                for i, v in enumerate(("A", "B", "A", ""))]
    s.commit()
    queries = []
    for name, count, n, fixed, result in [
            ("distinct", 2, 3, True, "supported"), ("duplicate", 3, 3, True, "refuted"),
            ("unknown", 3, 4, True, "unresolved"), ("open-collection", 2, 3, False, "supported"),
            ("open-shortfall", 3, 3, False, "unresolved")]:
        links = [link("response", key) for key in evidence[:n]]
        method = link("science-rule", definition)
        claim = s.document("claim", dict(predicate="sample-reports", count=count), [method, *(links if fixed else [])])
        argument = s.document("argument", dict(method="defined-rule"), [link("claim", claim), method, *links])
        queries.append((name, claim, argument, result))
    s.commit()
    for name, s.claim, argument, result in queries:
        s.case(name, [argument], result)
    export(s.archive, "survey", [definition], s.cases, root, index)


def proof_trees(p, root, index, export):
    s = Study(p, "proof-trees")
    source = s.add(b"Two premises and one rule of detachment.")
    owner = s.add(b"Logic group")
    definitions = []

    def define(name, body, *links):
        inputs = [link("source-input", source), link("responsible", owner), *links]
        item = s.document("profile", dict(domain=s.scope, version="1", definition=body), inputs,
                          subject=name, scope="science-definition/1")
        definitions.append(item)
        return item

    examples = p.spec["examples"]
    tree_body, p_body, implication = examples["proof_bindings"][2:5]
    tree = define("proof tree", tree_body)
    formula = define("formula", examples["datatype"])
    premise = define("premise", p_body, link("type", formula))
    conditional = define("implication", implication, link("type", formula))
    detach = define("detachment", examples["detach"], link("parameter", formula, "major"),
                    link("parameter", formula, "minor"), link("result-type", formula))
    checker = define("proof checker", examples["proof"], link("parameter", tree, "proof"),
                     link("result-type", formula), link("function", detach, "detach"),
                     link("assumption", premise, "p"), link("assumption", conditional, "pq"))
    s.policy = s.document("policy", {}, [link("admit-definition", key) for key in definitions],
                          scope="research-policy")
    restricted = s.document("policy", {}, [link("admit-definition", key) for key in definitions if key != premise],
                            scope="research-policy")
    def goal(rule):
        return s.document("claim", dict(predicate="derivable", goal=["Q"]), [link("science-rule", rule)])

    s.claim = goal(checker)

    def candidate(value, claim=s.claim, rule=checker, schema=tree):
        raw = s.add(compact(value))
        observation = s.document("occurrence", dict(value=value), [link("type", schema), link("source-input", raw)])
        return s.document("argument", dict(method="defined-rule"),
                          [link("claim", claim), link("science-rule", rule), link("input", observation, "proof")])

    accepted = candidate(["apply", ["pq"], ["p"]])
    reversed_order = candidate(["apply", ["p"], ["pq"]])
    wrong_goal = candidate(["p"])
    # Even an unselected clause must be able to call its imports without evidence.
    predicate = define("survey", COUNT)
    invalid = define("invalid checker", dict(type="evaluator", parameters=["proof"], cases=[
        {"when": [["p"]], "then": ["Q"]},
        {"when": ["_"], "guard": {"call": "survey", "args": []}, "then": ["P"]},
    ]), link("parameter", tree, "proof"), link("result-type", formula), link("function", predicate, "survey"))
    extended = s.document("policy", {}, [link("admit-definition", key) for key in definitions],
                          scope="research-policy")
    invalid_claim = goal(invalid)
    hidden = candidate(["p"], invalid_claim, invalid)
    local_goal = s.document("claim", dict(predicate="transport", conclusion=["P"], goal="Survey", statement="Commentary"),
                            [link("science-rule", checker), link("goal-type", formula, "conclusion")])
    short = candidate(["p"], local_goal)
    closed = define("closed proof", dict(type="evaluator", parameters=[], cases=[
        {"when": [], "then": {"assume": "p"}},
    ]), link("assumption", premise, "p"), link("result-type", formula))
    closed_claim = s.document("claim", dict(predicate="formal", goal=["P"]),
                              [link("science-rule", closed), link("goal-type", formula)])
    witness = s.document("argument", dict(method="defined-rule", explanation=["admitted"]),
                         [link("claim", closed_claim), link("science-rule", closed)])
    limited = [link("admit-definition", k) for k in definitions if k not in (conditional, detach)]
    selective = s.document("policy", {}, limited, scope="research-policy")
    strict = s.document("policy", dict(require_all_imports=True), limited, scope="research-policy")
    dimension = define("interval dimension", dict(type="base_dimension"))
    quantity = define("duration", dict(type="quantity"), link("dimension", dimension))
    sample = define("sample", dict(type="datatype", constructors={"lit": ["duration"], "missing": []}),
                    link("component-type", quantity, "duration"))
    observed = define("observed", dict(type="evaluator", parameters=["proof"], cases=[
        {"when": [["lit", "_"]], "then": True}, {"when": [["missing"]], "then": False},
    ]), link("parameter", sample, "proof"))
    ordinary = s.document("claim", dict(predicate="observed", goal="Measure duration", score_only=False),
                          [link("science-rule", observed)])
    exact = candidate(["lit", [3, 2]], ordinary, observed, sample)
    missing = candidate(["missing"], ordinary, observed, sample)
    local = s.document("policy", {}, [link("admit-definition", key) for key in
                                     (dimension, quantity, sample, observed)], scope="research-policy")
    s.commit()
    s.case("detachment", [accepted], "supported")
    s.case("reversed", [reversed_order], "unresolved")
    s.case("different-goal", [wrong_goal], "unresolved")
    s.case("unadmitted-premise", [accepted], "unresolved", policy=restricted)
    s.claim = local_goal
    s.case("named-goal-with-dormant-imports", [short], "supported", policy=selective)
    s.case("all-imports-required", [short], "unresolved", policy=strict)
    s.claim = closed_claim
    s.case("no-placeholder-input", [witness], "supported", policy=selective)
    s.claim = invalid_claim
    s.case("predicate-in-unselected-guard", [hidden], "unresolved", policy=extended)
    s.claim = ordinary
    s.case("closed-fraction", [exact], "supported", policy=local)
    s.case("explicit-non-score", [missing], "refuted", policy=local)
    export(s.archive, "proof-trees", [checker, accepted], s.cases, root, index)


def measurements(p, root, index, export):
    s = Study(p, "certified-projection")
    projector = fixture_key("projection")
    keys = dict(projection=[signer(projector)])
    s.policy = s.document("policy", dict(keys=keys), scope="research-policy")
    point = dict(unit="ticks", mode="steady", event=10, threshold=8)
    projection = s.document("projection", dict(point, hull=[9, 12]))
    s.sign(projector, projection, "projection")

    def candidate(predicate, **extra):
        claim = s.document("claim", dict(point, predicate=predicate, compare=dict(above="threshold"), **extra))
        argument = s.document("argument", dict(method="certified-hull"),
                              [link("claim", claim), link("projection", projection)])
        return claim, argument

    physical, limited = candidate("score-above", score_only=False)
    score, certified = candidate("registered-criterion", score_only=True)
    s.commit()
    s.claim = physical
    s.case("projection-only", [limited], "unresolved")
    s.claim = score
    s.case("certified-score", [certified], None)
    export(s.archive, "measurement", [limited, certified], s.cases, root, index)


def observations(p, root, index, export):
    s = Study(p, "record-observations")
    owner, source = s.add(b"Archive group"), s.add(b"Source of the study instructions.")
    grants, queries = [], []

    def rule(name, steps, **options):
        body = dict(type="rule", predicate=name, steps=steps, parameters=[])
        body.update(options)
        links = [link("source-input", source), link("responsible", owner)]
        item = s.document("profile", dict(domain=s.scope, version="1", definition=body), links,
                          subject=name, scope="science-definition/1")
        grants.append(link("admit-definition", item))
        return item

    def assess(name, claim, program, links, result):
        argument = s.document("argument", dict(method="defined-rule"),
                              [link("claim", claim), link("science-rule", program), *links])
        queries.append((name, claim, argument, result))

    delta = rule("rise", [dict(op="observe", test="difference", role="reading", field="positions", unit="unit",
                               matching=["mode"], compare=dict(above="threshold"))])
    rise = s.document("claim", dict(predicate="rise", unit="m", mode="steady", threshold=2),
                      [link("science-rule", delta)])
    reading = s.document("occurrence", dict(positions=[5, 8], unit="m", mode="steady"))
    assess("difference", rise, delta, [link("reading", reading)], "supported")
    bound = s.document("claim", dict(predicate="rise", unit="m", mode="steady", threshold=3),
                       [link("evidence-rule", delta), link("reading", reading)])
    assess("bound-difference", bound, delta, [link("reading", reading)], "refuted")
    audit = rule("audit", [dict(op="observe", test="all", count=1, field="complete", role="record", value=True),
                           dict(op="observe", test="present", role="comparison"),
                           dict(op="and", left=0, right=1)])
    complete = s.document("claim", dict(predicate="audit"), [link("science-rule", audit)])
    sample = s.document("occurrence", dict(complete=True))
    assess("complete", complete, audit, [link("record", sample), link("comparison", reading)], "supported")
    guarded = s.document("claim", dict(predicate="audit"), [link("evidence-rule", audit)])
    assess("presence-is-not-a-read", guarded, audit,
           [link("record", sample), link("comparison", sample)], "unresolved")
    assess("no-comparison", complete, audit, [link("record", sample)], "refuted")
    past = rule("past", [dict(op="observe", test="all", role="previous-result", field="complete", value=True)])
    historical = s.document("claim", dict(predicate="past"), [link("science-rule", past)])
    assess("historical-operand", historical, past, [link("previous-result", sample)], "unresolved")
    ancestry = rule("independent", WITNESSES)
    claim = s.document("claim", dict(predicate="independent"), [link("science-rule", ancestry)])
    texts = [s.document("derivation", dict(label=i), [link("manuscript", parent)])
             for i, parent in enumerate((reading, reading, sample))]
    assess("common-source", claim, ancestry, [link("transcription", key) for key in texts[:2]], "refuted")
    assess("different-sources", claim, ancestry, [link("transcription", key) for key in texts[1:]], "unresolved")
    scoring = rule("record-score", [dict(op="observe", test="all", count=1, field="complete",
                                         role="record", value=True), dict(op="score", input=0)])
    score_claim = s.document("claim", dict(predicate="record-score", score_only=True), [link("evidence-rule", scoring)])
    incomplete = s.document("occurrence", dict(complete=False))
    copy = s.document("occurrence", dict(complete=True), [link("source-input", incomplete)])
    pinned = s.document("claim", dict(predicate="audit"),
                        [link("science-rule", audit), link("context", incomplete)])
    assess("contradicted-copy", complete, audit, [link("record", copy), link("comparison", reading)], "unresolved")
    assess("unchecked-context", pinned, audit, [link("record", sample), link("comparison", reading)], "unresolved")
    quoting = rule("quote", [dict(op="observe", test="all", field="sealed", role="original", value=True),
                             dict(op="observe", test="all", field="complete", role="copy", value=True),
                             dict(op="and", left=0, right=1)])
    projection = s.document("claim", dict(predicate="quote"), [link("science-rule", quoting)])
    for name, value, result in [("matching", True, "supported"), ("altered", False, "unresolved")]:
        original = s.document("occurrence", dict(sealed=True, complete=value))
        quote = s.document("occurrence", dict(complete=True), [link("source-input", original)])
        assess(name + "-quote", projection, quoting, [link("original", original), link("copy", quote)], result)
    assess("score-pass", score_claim, scoring, [link("record", sample)], None)
    assess("score-fail", score_claim, scoring, [link("record", incomplete)], None)
    ordinary = s.document("claim", dict(predicate="record-score"), [link("evidence-rule", scoring)])
    assess("score-without-verdict", ordinary, scoring, [link("record", incomplete)], "unresolved")
    editor = fixture_key("calibration custodian")
    calibration = s.document("calibration", dict(mode="steady", unit="m", interval=[0, 5]))
    log = s.document("occurrence", dict(complete=True, positions=[10, 15], mode="steady", unit="m"),
                     [link("calibration", calibration)])
    for operand, name, test, fields in [
        ("trace", "reported-change", dict(test="difference", field="positions", unit="unit",
                                         matching=[], compare=dict(above="threshold")), dict(unit="m", threshold=4)),
        ("entry", "reported-flag", dict(test="all", field="complete", value=True), {}),
    ]:
        program = rule(name, [dict(op="observe", role=operand, **test)], recorded=[operand])
        claim = s.document("claim", dict(predicate=name, **fields),
                           [link("science-rule", program), link(operand, log)])
        assess(name, claim, program, [link(operand, log)], "supported")
        assess(name + "-with-premise", claim, program, [link(operand, log), link("basis", log)], "unresolved")
    withdraw = s.document("notice", dict(action="withdraw", reason="certificate was revoked"),
                          [link("target", calibration)])
    s.sign(editor, withdraw, "notice")
    objection = s.document("notice", dict(action="challenge", reason="disputed certificate"),
                           [link("target", calibration)])
    s.sign(editor, objection, "notice")
    s.commit()
    underlying = s.add(b"Original measurement log")
    measurement = link("measurement-profile", p.profile)
    control = s.document("occurrence", dict(event=1, valid=True), [measurement])
    samples = [s.document("occurrence", dict(event=event, valid=True), [measurement, link("source-input", underlying)])
               for event in (1, 2)]
    samples.append(s.document("occurrence", dict(event=1, mode="dorian", valid=True),
                              [link("source-input", underlying)]))
    for role in ("reading", "reference"):
        comparison = rule("paired", [
            dict(op="observe", test="all", field="valid", value=True, role=operand)
            for operand in ["sample", role]
        ] + [dict(op="and", left=0, right=1)])
        claim = s.document("claim", dict(predicate="paired"), [link("science-rule", comparison)])
        for event, (sample, result) in enumerate(zip(samples, ["supported", "unresolved", "unresolved"]), 1):
            assess(f"pair-{role}-{event}", claim, comparison,
                   [link("sample", sample), link(role, control)], result)
    descent = rule("shared", [dict(op="observe", test="shared", role="copy", parent="manuscript")])
    target = s.document("claim", dict(predicate="shared"), [link("science-rule", descent)])
    first = s.document("derivation", {}, [link("manuscript", reading)])
    for label, parents, expected in (("branched", [control, reading], "supported"),
                                     ("separate", [control], "refuted"), ("missing", [], "unresolved")):
        copy = s.document("derivation", {}, [link("manuscript", parent) for parent in parents])
        assess(label, target, descent, [link("copy", first), link("copy", copy)], expected)
    scoped = s.document("notice", dict(action="withdraw", reason="misread", interval=[2, 2]),
                        [link("target", underlying)])
    s.sign(editor, scoped, "notice")
    s.policy = s.document("policy", dict(keys=dict(notice=[signer(editor)])), grants, scope="research-policy")
    s.commit()
    for name, s.claim, argument, result in queries:
        s.case(name, [argument], result)
        if name == "reported-flag":
            s.case("documentary-withdrawal", [argument], "supported", required_notices=[withdraw])
            s.case("unanswered-challenge", [argument], "unresolved", required_notices=[objection])
    export(s.archive, "observations", [delta, ancestry], s.cases, root, index)


def disclosure(p, root, index, export):
    from archive import write

    s = Study(p, "classified-inventory")
    classifier = fixture_key("classification")
    grant = p.caps["notice_coverage"]
    keys = {grant["role"]: [signer(classifier)]}
    s.claim = s.document("claim", dict(predicate=s.predicate))
    s.policy = s.document("policy", dict(keys=keys), scope="research-policy")
    disabled = s.document("policy", dict(keys=keys, foreign_calibration_keys={}), scope="research-policy")
    omitted = s.document("occurrence", dict(observation="not a notice"))
    signature = p.attest(classifier, omitted, grant["scope"], grant["role"])
    s.add(p.write(signature), 0)
    s.commit()
    s.case("readable", [], "unresolved")
    export(s.archive, "classified", [s.claim], s.cases, root, index)
    filename = "classified/partial.nao"
    write(root / filename, s.archive, omit={omitted})
    horizon = Horizon.from_file(p, root / filename, s.archive.head)
    partial_cases = []
    for policy, complete in [(s.policy, True), (disabled, False)]:
        evaluation = Evaluation(horizon, dict(target=s.claim, policy=policy, arguments=[], budget=100))
        receipt = evaluation.evaluate()
        require(receipt["horizon_complete"] == complete and ("notice_search" in receipt) == complete,
                "classification coverage")
        partial_cases.append(dict(query=evaluation.query, receipt=receipt))
    index["studies"][-1]["partial"] = dict(path=filename, omitted=omitted, cases=partial_cases)


def calibrated(p, root, index, export):
    s = Study(p, "registered-instrument")
    laboratory = fixture_key("calibration")
    source = s.add(b"Interval arithmetic on the instrument scale.")
    owner = s.add(b"Instrument laboratory")
    grants = []

    def define(name, body, *links):
        inputs = [link("source-input", source), link("responsible", owner), *links]
        item = s.document("profile", dict(domain=s.scope, version="1", definition=body), inputs,
                          subject=name, scope="science-definition/1")
        grants.append(link("admit-definition", item))
        return item

    dimension = define("instrument length", dict(type="base_dimension"))
    quantity = define("displacement", dict(type="quantity"), link("dimension", dimension))
    unit = define("instrument tick", dict(type="unit", symbol="ticks", factor=[3, 2]), link("quantity", quantity))
    sequence = define("bounds", dict(type="sequence"), link("item-type", quantity))

    def endpoint(name, op):
        parameters = ["change", "bias", "radius"]
        steps = [dict(op="input", name=k) for k in parameters]
        steps += [dict(op="subtract", left=0, right=1), dict(op=op, left=3, right=2)]
        return define(name, dict(type="method", parameters=parameters, steps=steps),
                      *[link("parameter", quantity, name) for name in parameters], link("result-type", quantity))

    lower, upper = endpoint("lower endpoint", "subtract"), endpoint("upper endpoint", "add")
    steps = [
        dict(op="observe", test="registration", matching=["threshold", "unit"], compare=dict(above="threshold")),
        dict(op="read", role="calibration", kind="calibration", field="adjustment"),
        dict(op="read", role="guarantee", kind="guarantee", field="radius", links=["calibration"]),
        dict(op="read", role="claim", kind="claim", field="threshold"),
        dict(op="ranges", role="reading", field="positions", difference=True, distinct="gauge", minimum=2, args=[1, 2]),
        dict(op="at", sequence=4, index=0), dict(op="greater", left=5, right=3), dict(op="score", input=6),
        dict(op="at", sequence=4, index=2), dict(op="at", sequence=4, index=3),
        dict(op="greater", left=8, right=3), dict(op="greater", left=9, right=3), dict(op="not", input=11),
        dict(op="greater", left=8, right=9), dict(op="not", input=13),
        dict(op="decide", when=14, support=10, refute=12)]
    body = dict(type="rule", predicate="instrument-above", parameters=[], steps=steps, requires=[0])
    rule = define("registered comparison", body, *[link("result-kind", unit, str(i)) for i in (1, 2, 3)],
                  link("lower", lower), link("upper", upper), link("range-unit", unit),
                  link("result-kind", sequence, "4"))
    editor = fixture_key("report editor")
    keys = dict(calibration=[signer(laboratory)], notice=[signer(editor)])
    s.policy = s.document("policy", dict(acquisition_basis="admitted-custody", keys=keys), grants,
                          scope="research-policy")
    s.commit()
    registration = dict(unit="ticks", threshold=8)
    claim_fields = dict(registration, predicate=body["predicate"], event=10, mode="steady", compare=dict(above="threshold"))
    claim = s.document("claim", claim_fields, [link("evidence-rule", rule)])
    score = s.document("claim", dict(claim_fields, score_only=True), [link("evidence-rule", rule)])
    calibration = s.document("calibration", dict(unit="ticks", mode="steady", adjustment=1, interval=[0, 20]))
    plan = s.document("plan", registration)
    release = s.document("occurrence", dict(sealed=2, released=5, concealed=True), [link("plan", plan)])
    calibrated_links = [link("calibration", calibration)]
    guarantee = s.document("guarantee", dict(radius=1, unit="ticks"), calibrated_links)
    readings = [s.document("occurrence", dict(unit="ticks", mode="steady", event=10, gauge=name, positions=[0, value]),
                           calibrated_links) for name, value in (("G1", 11), ("G2", 12))]

    separate = s.document("occurrence", dict(unit="ticks", mode="steady", event=10, gauge="G3", positions=[0, 15]),
                          calibrated_links)

    def measure(target, observations):
        edges = [link("claim", target), link("science-rule", rule), link("calibration", calibration),
                 link("plan", plan), link("release", release), link("guarantee", guarantee),
                 *[link("reading", v) for v in observations]]
        return s.document("argument", dict(method="defined-rule", event=10), edges)

    gauge, scored = measure(claim, readings), measure(score, readings)
    disjoint = measure(claim, [readings[0], separate])
    s.commit()
    s.claim = claim
    s.case("joint", [gauge], "supported")
    s.case("disjoint", [disjoint], "unresolved")
    branch = s.cases[-1]["receipt"]["branches"][0]
    require(branch["joint"] == [13, 11] and branch["physical"] == "unresolved" and branch["score"] == "pass",
            "empty intersection must suppress the verdict while preserving the hull score")
    s.claim = score
    s.case("hull-score", [scored], None)
    export(s.archive, "registered", [gauge, scored], s.cases, root, index)

    def correction(bias, interval):
        fields = dict(mode="steady", adjustment=bias, unit="ticks", interval=interval)
        report = s.document("occurrence", fields, calibrated_links)
        notice = s.document("notice", fields, [*calibrated_links, link("evidence", report)])
        s.sign(laboratory, notice, "calibration")
        return notice, report

    admitted, first = correction(5, [10, 10])
    correction(12, [12, 14])
    s.commit()
    s.claim = claim
    s.case("corrected", [gauge], "refuted")
    s.case("required", [gauge], "refuted", required_notices=[admitted])
    export(s.archive, "calibration", [admitted], s.cases, root, index)
    other, second = correction(0, [0, 20])
    s.commit()
    s.case("rival-calibrations", [gauge], "contested")
    export(s.archive, "calibration-rivals", [admitted, other], s.cases, root, index)
    for report, name, expected in [(first, "one-report-left", "supported"),
                                   (second, "no-reports-left", "unresolved")]:
        withdrawal = s.document("notice", dict(action="withdraw", reason="withdraw laboratory evidence"),
                                [link("target", report)])
        s.sign(editor, withdrawal, "notice")
        s.commit()
        s.case(name, [gauge], expected)
        export(s.archive, name, [withdrawal], s.cases, root, index)


def selected_rows(p, root, index, export):
    s = Study(p, "survey-authority")
    editor, assessor, clock = [fixture_key(name) for name in ("editor", "assessor", "authority")]
    raw = s.add(b"row,value\n1,55\n2,76\n")
    reference = s.add(b"Select the named data row by its one-based integer index.")
    owner = s.add(b"Survey editor")
    lineage = [link("source-input", reference), link("responsible", owner)]

    def define(name, body, *links):
        return s.document("profile", dict(domain=s.scope, version="1", definition=body), [*lineage, *links],
                          subject=name, scope="science-definition/1")

    dimension = define("dimensionless", dict(type="dimension", powers=[]))
    quantity = define("row index", dict(type="quantity"), link("dimension", dimension))
    comparator = dict(type="rule", parameters=["corrected", "cited"], steps=[
        dict(op="input", name="corrected"), dict(op="input", name="cited"), dict(op="equal", left=0, right=1)])
    selector = define("same row", comparator, link("parameter", quantity, "corrected"),
                      link("parameter", quantity, "cited"))
    grants = [link("admit-definition", item) for item in (dimension, quantity, selector)]
    grant = link("compare-selector", selector)
    keys = dict(assessor=[signer(assessor)], horizon=[signer(clock)])
    rule = dict(predicate=s.predicate, polarity="pro", required=["assay"], scientific=["assay"],
                exemptions={}, role="assessor")
    policy = dict(keys=keys, rules=dict(row=rule), input_correction_keys={s.scope: {raw: [signer(editor)]}},
                  max_age=60, required_sources=[s.archive.source], source_required_for=[s.predicate])
    s.policy = s.document("policy", policy, grants + [grant], scope="research-policy")
    restricted = s.document("policy", policy, grants, scope="research-policy")
    s.claim = s.document("claim", dict(predicate=s.predicate))

    def region(row):
        return dict(profile=selector, selector=[row, 1])

    def argument(row):
        links = [link("claim", s.claim), link("selector-profile", selector),
                 link("source-input", raw, compact(region(row)).decode())]
        assessment = s.document("assessment", dict(rule="row", test="assay", status="pass"), links)
        s.sign(assessor, assessment, "assessor")
        return s.document("argument", dict(method="signed-tests", rule="row"),
                          [link("claim", s.claim), link("test", assessment)])

    left, right = argument(1), argument(2)
    s.commit()
    inventory = s.add(canonical(p, "Manifest", manifest(p, s.archive.tip)))
    require(inventory == s.archive.head, "authority horizon pin")
    witness = s.document("occurrence", dict(time=1000), [link("inventory", inventory)],
                         scope="notice-horizon", subject=s.archive.source)
    s.add(p.write(p.attest(clock, witness, "notice-horizon", "horizon")), 0)
    s.commit()
    s.case("fresh-at-limit", [left], "supported", current_at=1060)
    s.case("stale-one-second", [left], "unresolved", current_at=1061)
    export(s.archive, "freshness", [witness, left], s.cases, root, index)

    evidence = s.add(b"Row two had the wrong entry.")
    notice = s.document("notice", dict(action="correct-input", reason="wrong entry", coverage=region(2)),
                        [link("source-version", raw), link("evidence", evidence), link("selector-profile", selector)])
    s.sign(editor, notice, "input-correction")
    s.commit()
    s.case("disjoint-row", [left], "supported", required_notices=[notice])
    s.case("same-row", [right], "unresolved", required_notices=[notice])
    s.case("independent-uses", [right, left], "supported")
    s.case("selector-not-admitted", [left], "unresolved", policy=restricted)
    export(s.archive, "selectors", [notice, selector], s.cases, root, index)
