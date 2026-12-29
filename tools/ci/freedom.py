"""Cross-discipline experiments on external archives, without compiling a method into nao."""

from dataclasses import dataclass
from fractions import Fraction as F
from pathlib import Path
from tempfile import TemporaryDirectory

from archive import inspect, write
from freedom_reference import check_source
from studies import Study, fixture_key, signer
from wire import compact, link, require


# CC BY 4.0, https://creativecommons.org/licenses/by/4.0/. Versions identified by
# SHA-256 of the uncompressed UCI files. One-based rows, no headers. Only selected
# columns are retained. Reordering, rescaling and artificial controls are explicit.
IRIS = ("Fisher, R. (1936), Iris, UCI, https://doi.org/10.24432/C56C76, CC BY 4.0. "
        "iris.data 6f608b71a7317216319b4d27b4d9bc84e6abd734eda7872b71a458569e2656c0. "
        "Column 2, rows 1–3, sepal width in cm: 3.5, 3.0, 3.2.")
AIRFOIL = ("Brooks, T., Pope, D., & Marcolini, M. (1989), Airfoil Self-Noise, UCI, "
           "https://doi.org/10.24432/C5VW2C, CC BY 4.0. airfoil_self_noise.dat "
           "74c75fd71783f1e6b71f8a622b993dc592897a97cd689c5090a07147a1b097b3. "
           "Rows 1–5, columns 1 and 6, Hz and scaled dB. 800:126.201, 1000:125.201, "
           "1250:125.951, 1600:127.591, 2000:127.461.")
SYNTHETIC = "Synthetic control"
BUDGET = dict(budget=1000, byte_limit=1 << 20)


@dataclass(frozen=True)
class Experiment:
    question: str
    unit: str
    rows: tuple
    # Compare the computed statistic to this pre-specified decision boundary.
    test: str
    boundary: F | int
    sources: tuple = (SYNTHETIC,) * 3


EXPERIMENTS = {
    "photometry": Experiment("Does a light curve sampled every second repeat after two samples?",
                             "count", ((5, 9, 5, 9), (9, 5, 9, 5), (5, 9, 6, 9)), "equal", 0),
    "cartography": Experiment("Do the three projected points turn left?", "m",
                              ((1, 1, 4, 1, 1, 3), (1, 1, 3, 1, 1, 4), (1, 1, 1, 4, 3, 1)), "greater", 0),
    "aeroacoustics": Experiment("Is the central frequency band a strict local peak?", "dB",
                               (("125.951", "127.591", "127.461"), ("127.461", "127.591", "125.951"),
                                ("126.201", "125.201", "125.951")), "greater", 0,
                               tuple(AIRFOIL + " Rows " + sel for sel in ("3,4,5", "5,4,3", "1,2,3"))),
    "botany": Experiment("Is typical sepal width above 3.1 cm?", "cm",
                         (("3.5", "3.0", "3.2"), (32, 35, 30), (100, 3, 2)), "greater", F("3.1"),
                         (IRIS, IRIS + " Rows 3,1,2 converted to mm.", SYNTHETIC + " with outlier, cm")),
    "ecology": Experiment("Is there overlap in detections at two sites?", "ratio",
                          ((1, 0, 1, 1, 1, 0), (0, 1, 1, 1, 0, 1), (1, 0, 0, 0, 1, 1)), "greater", 0),
    "archaeology": Experiment("Can two closed date ranges overlap?", "year",
                              ((810, 830, 830, 840), (-10, 0, -30, -10), (810, 829, 830, 840)),
                              "nonnegative", 0),
    "economics": Experiment("Did the treated index gain more than the control?", "point",
                            ((20, 25, 30, 32), (120, 125, 10, 12), (20, 25, 30, 36)), "greater", 0),
    "spectroscopy": Experiment("Is the signal at 510 nm above the 500–520 nm linear baseline?", "count",
                               ((3, 8, 8), (13, 18, 18), (3, 5, 8)), "greater", 0),
    "networks": Experiment("Are there two length-two walks from s to t?", "walk",
                           ((1, 1, 1, 1), (1, 1, 1, 1), (1, 0, 1, 1)), "equal", 2),
    "linguistics": Experiment("Do both annotators assign the same tags to both tokens?", "match",
                              (("N", "V", "N", "V"), ("名", "動", "名", "動"), ("N", "V", "N", "N")), "equal", 2),
    "dynamics": Experiment("Does the second logistic iterate exceed the initial quarter?", "ratio",
                           (([1, 4], 2), ("0.25", 2), ([1, 4], 1)), "greater", F(1, 4)),
    "logic": Experiment("Does this assignment satisfy A implies B and falsify its converse?", "witness",
                        (("F", "T"), ("否", "是"), ("T", "T")), "equal", 1),
}


def method(name, parameters, unit, result_type, truth):
    """Emit the participant's register program. No expected output is supplied."""
    steps = [dict(op="input", name=p) for p in parameters]
    imports = []

    def step(op, **fields):
        i = len(steps)
        steps.append(dict(op=op, **fields))
        if op in ("multiply", "divide", "constant"):
            role, target = ("unit", unit) if op == "constant" else ("result-kind", result_type)
            imports.append(link(role, target, str(i)))
        return i

    def binary(op, a, b):
        return step(op, left=a, right=b)

    def add(a, b):
        return binary("add", a, b)

    def sub(a, b):
        return binary("subtract", a, b)

    def mul(a, b):
        return binary("multiply", a, b)

    def select(test, a, b):
        return step("choose", condition=test, yes=a, no=b)

    def low(a, b):
        return select(binary("greater", a, b), b, a)

    def high(a, b):
        return select(binary("greater", a, b), a, b)

    if name == "photometry":
        def distance(a, b):
            return sub(high(a, b), low(a, b))
        add(distance(0, 2), distance(1, 3))
    elif name == "cartography":
        sub(mul(sub(2, 0), sub(5, 1)), mul(sub(4, 0), sub(3, 1)))
    elif name == "aeroacoustics":
        sub(1, high(0, 2))
    elif name == "botany":
        high(low(0, 1), low(high(0, 1), 2))
    elif name == "ecology":
        def total(op):
            return add(add(op(0, 3), op(1, 4)), op(2, 5))
        binary("divide", total(low), total(high))
    elif name == "archaeology":
        sub(low(1, 3), high(0, 2))
    elif name == "economics":
        sub(sub(1, 0), sub(3, 2))
    elif name == "spectroscopy":
        sub(add(1, 1), add(0, 2))
    elif name == "networks":
        add(mul(0, 1), mul(2, 3))
    elif name == "dynamics":
        one = step("constant", value=1)
        x = 0
        for _ in range(2):
            x = mul(mul(1, x), sub(one, x))
    elif name in ("logic", "linguistics"):
        zero, one = step("constant", value=0), step("constant", value=1)
        if name == "linguistics":
            add(select(binary("equal", 0, 2), one, zero), select(binary("equal", 1, 3), one, zero))
        else:
            vocabulary, term = truth
            symbol = step("symbol", term=term)
            imports.append(link("vocabulary", vocabulary, str(symbol)))
            a, b = [binary("equal", i, symbol) for i in range(2)]
            forward = binary("or", step("not", input=a), b)
            converse = binary("or", step("not", input=b), a)
            select(binary("and", forward, step("not", input=converse)), one, zero)
    else:
        raise ValueError(name)
    return dict(type="method", parameters=parameters, steps=steps), imports


def ratio(value):
    n = F(value)
    return [n.numerator, n.denominator]


def author(p, name, variant, *, neutral=False):
    e = EXPERIMENTS[name]
    s = Study(p, "external-observer")
    s.subject, s.scope = name, "study"
    owner = s.add(b"External research group")
    raw_unit = {"logic": "symbol", "linguistics": "tag"}.get(name, e.unit)
    if name == "botany" and variant == 1:
        raw_unit = "mm"
    source = s.add(compact(dict(provenance=e.sources[variant], observations=e.rows[variant], unit=raw_unit)))
    # Declare the layout independently of argument-link order and register names.
    columns = {
        "photometry": "counts at 0,1,2,3 s",
        "cartography": "x1,y1,x2,y2,x3,y3 in the chosen frame",
        "aeroacoustics": "scaled level in frequency order listed in provenance",
        "botany": "three widths in source order",
        "ecology": "presence A1,A2,A3,B1,B2,B3 for the same three taxa",
        "archaeology": "closed endpoints low1,high1,low2,high2 on one time axis",
        "economics": "treated before/after, control before/after",
        "spectroscopy": "intensity at 500,510,520 nm",
        "networks": "binary directed edges s-a,a-t,s-b,b-t, no other edges",
        "linguistics": "two tags from annotator A then two from B, same token order",
        "dynamics": "initial population fraction, logistic growth parameter",
        "logic": "A,B in the declared alphabet, second symbol means true",
    }
    procedure = s.add(compact(dict(question=e.question, method=name, columns=columns[name])))
    question = s.document("question", dict(title=e.question))
    definitions = []

    def define(label, body, *links):
        record = s.document("profile", dict(domain=s.scope, version="1", definition=body),
                            [link("source-input", procedure), link("responsible", owner), *links],
                            subject=label, scope=p.caps["science"]["scope"])
        definitions.append(record)
        return record

    scalar = name in ("ecology", "networks", "dynamics", "logic", "linguistics")
    dim = define("axis", dict(type="dimension", powers=[]) if scalar else dict(type="base_dimension"))
    quantity = define("reference", dict(type="quantity"), link("dimension", dim))

    def scale(symbol, quantity, factor=1):
        return define(symbol, dict(type="unit", symbol=symbol, factor=ratio(factor)), link("quantity", quantity))

    unit = scale(e.unit, quantity)
    output, output_unit = quantity, unit
    if name == "cartography":
        square = define("area", dict(type="dimension", powers=[2]), link("factor", dim, "0"))
        output = define("signed area", dict(type="quantity"), link("dimension", square))
        output_unit = scale("m²", output)
    truth = None
    symbols = name in ("linguistics", "logic")
    if symbols:
        terms = (("否", "是") if variant == 1 else ("F", "T")) if name == "logic" else (
            ("名", "動") if variant == 1 else ("N", "V"))
        quantity = define("alphabet", dict(type="vocabulary", terms=list(terms)))
        truth = quantity, terms[1]
    if name == "botany" and variant == 1:
        unit = scale("mm", quantity, F(1, 10))
    sources, operands, params = [], [], []
    for i, value in enumerate(e.rows[variant]):
        key = ("変数" if variant == 1 else "x") + str(i)
        params.append(key)
        amount = value if symbols or isinstance(value, list) else ratio(value)
        if name == "dynamics" and variant == 1 and i == 1:
            amount = 2
        item = s.document("occurrence", dict(value=amount),
                          [link("type", quantity) if symbols else link("unit", unit),
                           link("source-input", source, str(i))])
        sources.append([item, source])
        operands.append(link("input", item, key))

    body, imports = method(name, params, output_unit, output, truth)
    program = define("procedure", body, link("result-type", output),
                     *(link("parameter", quantity, key) for key in params), *imports)
    if variant == 1:
        operands.reverse()
    derived = s.document("derivation", {}, [link("method", program), *operands])
    steps = [dict(op="input", name="statistic"), dict(op="constant", value=ratio(e.boundary))]
    if e.test == "nonnegative":
        steps.extend([dict(op="greater", left=1, right=0), dict(op="not", input=2)])
    else:
        steps.append(dict(op=e.test, left=0, right=1))
    rule = define("criterion", dict(type="rule", parameters=["statistic"], steps=steps),
                  link("parameter", output, "statistic"), link("unit", output_unit, "1"))
    predicate = "result"
    if variant == 1 and not neutral:
        predicate = {"cartography": "raw-change-above", "linguistics": "sample-reports"}.get(name, "判定")
    claim = s.document("claim", dict(predicate=predicate, statement=e.question), [link("question", question)])
    argument = s.document("argument", dict(method="defined-rule"),
                          [link("claim", claim), link("science-rule", rule), link("input", derived, "statistic")])
    editor = fixture_key("field-editor")
    grants = [link("admit-definition", d) for d in definitions] + [link("admit-argument", argument)]
    alternative = None
    if name == "botany" and variant == 2:
        # The same sample admits a different definition of typical. Test the
        # arithmetic mean without rounding by multiplying the bound by three.
        mean = define("mean above 3.1", dict(type="rule", parameters=params, steps=[
            *(dict(op="input", name=key) for key in params),
            dict(op="add", left=0, right=1), dict(op="add", left=3, right=2),
            dict(op="constant", value=[93, 10]), dict(op="greater", left=4, right=5)]),
            *(link("parameter", quantity, key) for key in params), link("unit", unit, "5"))
        alternative = s.document("argument", dict(method="defined-rule"),
                                 [link("claim", claim), link("science-rule", mean), *operands])
        grants.extend([link("admit-definition", mean), link("admit-argument", alternative)])
    authority = {s.scope: {source: [signer(editor)]}}
    policy = s.document("policy", dict(keys={"notice": [signer(editor)]}, input_correction_keys=authority),
                        grants, scope="research-policy")
    s.commit()
    query = dict(target=claim, arguments=[argument], policy=policy, **BUDGET)
    return s, query, question, derived, program, definitions, sorted(sources), alternative


def controls(s, call, query, program, definitions, sources, path, original):
    """Distinguish unavailable data, withheld admission and computational limits."""
    head, argument = s.archive.head, query["arguments"][0]
    source = sources[0][1]
    write(path / "partial.nao", s.archive, omit=[source])
    limited = call("partial.nao", "assess", head, "-", data=compact(query))["receipt"]
    require(limited["result"] == "unresolved" and source in limited["frontier"], "missing shared source")

    def admit(defs, **permissions):
        request = dict(receiver="reader", definitions=defs, permissions=permissions)
        return call("reader.nao", "science", "admit", "-", data=compact(request))

    local = admit(definitions, arguments=[argument])
    without = admit([d for d in definitions if d != program], arguments=[argument])
    strict = admit(definitions, arguments=[argument], require_source_bytes=True)
    unbound = admit(definitions)
    issued = call("reader.nao", "snapshot", "review", "--parent", head)

    def assess(policy, budget=BUDGET["budget"]):
        return call("reader.nao", "assess", issued, "-",
                    data=compact(dict(query, policy=policy, budget=budget)))["receipt"]

    for policy, reason, target in [(without, "unadmitted_definition", program),
                                   (strict, "source_bytes_unchecked", sources[0][0]),
                                   (unbound, "unadmitted_argument", argument)]:
        result = assess(policy)
        require(result["result"] == "unresolved" and any(
            t["key"]["code"] == reason and t["key"].get("argument") == argument
            and t["key"].get("inputs", []) == ([] if target == argument else [target])
            for t in result["open_tasks"]),
            f"{reason}: {result['open_tasks']}")
    refused = call("reader.nao", "assess", issued, "-", data=compact(dict(query, byte_limit=1)), reject=True)
    require(refused["code"] == "byte_budget_exhausted", "byte limit")
    exhausted = assess(local, 1)
    require(not exhausted["horizon_complete"] and exhausted["result"] == "unresolved", "step limit")
    require(assess(local)["branches"] == original["receipt"]["branches"], "local admission changed computation")

    # Local denial must survive a repeat merge. It must not revoke the other
    # archive's independent access to the same source.
    call("origin.nao", "withdraw", source)
    call("origin.nao", "merge", "--source", "copy.nao", head)
    hidden = call("origin.nao", "assess", head, "-", data=compact(query))["receipt"]
    require(hidden["result"] == "unresolved" and source in hidden["frontier"], "access was restored")
    call("origin.nao", "show", head, source, "--output", "hidden", reject=True)
    require(not (path / "hidden").exists(), "disclosed a withdrawn source")

    # The verifier retains the original result and the exact snapshot it used.
    editor = fixture_key("field-editor")
    if s.subject == "archaeology":
        evidence = s.add(b"Wrong date range for the second object")
        notice = s.document("notice", dict(action="correct-input", reason="recheck range"),
                            [link("source-version", source), link("evidence", evidence)])
        s.sign(editor, notice, "input-correction")
    else:
        notice = s.document("notice", dict(action="withdraw", reason="unreliable sample"),
                            [link("target", sources[0][0])])
        s.sign(editor, notice, "notice")
    s.commit()
    current = s.archive.head
    write(path / "revision.nao", s.archive)
    call("reader.nao", "merge", "--source", "revision.nao", current)
    amended = call("reader.nao", "assess", current, "-", data=compact(query))
    revised = amended["receipt"]
    require(revised["result"] == "unresolved" and revised["visible_notices"] == [notice], "missed revision")
    if s.subject == "archaeology":
        # A signature without a coverage selector cannot establish overlap or disjointness.
        require(not revised["applicable_notices"] and any(
            check["test"] == "input correction applicability" and check["status"] == "unknown"
            and check["inputs"][0] == notice and check["inputs"][-1] == argument
            for check in revised["checks"]), "unscoped correction must stay open")
    else:
        require(revised["applicable_notices"] == [notice], "withdrawal not applied")
    impact = call("reader.nao", "impact", current, notice, "--policy", query["policy"])
    group = "needs_reassessment" if s.subject == "archaeology" else "by_kind"
    require(impact[group]["argument"] == [argument] and not impact["frontier"]
            and impact["unscanned"] is None, "revision impact")
    for result in [original, amended]:
        replay = call("reader.nao", "replay", result["id"], "--require-match")
        require(replay["replayed"] == result["receipt"], "historical drift after revision")


def exercise(p, name, variant, path, call, reference, answer):
    s, query, question, derived, program, defs, sources, other = author(p, name, variant)
    head = s.archive.head
    write(path / "origin.nao", s.archive)
    merge = ["merge", "--source", "origin.nao", head]
    accepted, = call("reader.nao", *merge)
    require(accepted["complete"] and call("reader.nao", *merge) == [accepted], "incomplete transfer")
    call("reader.nao", "extract", head, "copy.nao")
    _, entries, _ = inspect(p, path / "copy.nao", head)
    require(entries == s.archive.entries, "changed observations, definitions or grants")
    check_source(p, entries, name, derived, reference)
    value = call("reader.nao", "science", "compute", head, query["policy"], derived,
                 "--budget", str(BUDGET["budget"]))
    require(value["value"]["value"] == ratio(reference) and value["sources"] == sources
            and program in value["definitions"], f"{name}: wrong value, provenance or program")
    reports = []
    for db in ("origin.nao", "reader.nao"):
        report = call(db, "assess", head, "-", data=compact(query))
        replay = call(db, "replay", report["id"], "--require-match")
        require(replay["replayed"] == report["receipt"] and replay["head"] == head, "replay")
        reports.append(report)
    require(reports[0] == reports[1], "different receipt or identity")
    result = reports[0]["receipt"]
    verdict = "supported" if answer else "refuted"
    require(result["result"] == verdict and result["horizon_complete"] and not result["open_tasks"],
            f"{name}/{variant}: {result['result']}, {result['open_tasks']}")
    proof, = result["argument_evidence"]
    branch, = result["branches"]
    calc = branch["calculation"]
    require(proof["basis"] == "computed" and proof["result"] == verdict
            and calc["derivations"][derived] == value["value"] and calc["sources"] == sources
            and calc["value"] == dict(type="truth", value=answer)
            and {derived, program, *calc["definitions"]} <= set(result["dependencies"]),
            f"{name}: incomplete computational witness")
    view = call("reader.nao", "question", question, "--head", head)
    shown, = [r for r in view["records"] if r["id"] == query["target"]]
    require(shown["text"] == EXPERIMENTS[name].question, f"{name}: {shown['text']}")
    if variant == 1 and name in {"cartography", "linguistics"}:
        # Change only the label, keeping even the operand and method IDs.
        twin, renamed, _, binding, *_ = author(p, name, variant, neutral=True)
        require(binding == derived and renamed["target"] != query["target"], "invalid label control")
        write(path / "renamed.nao", twin.archive)
        peer = call("renamed.nao", "assess", twin.archive.head, "-", data=compact(renamed))["receipt"]
        require(peer["result"] == verdict and peer["branches"] == result["branches"], "label changed warrant")
        display = call("renamed.nao", "question", question, "--head", twin.archive.head)
        item, = [r for r in display["records"] if r["id"] == renamed["target"]]
        require(item["text"] == shown["text"], "label changed meaning")
    if other:
        for arguments in ([*query["arguments"], other], [other, *query["arguments"]]):
            contested = call("reader.nao", "assess", head, "-", data=compact(dict(query, arguments=arguments)))
            receipt = contested["receipt"]
            require(receipt["result"] == "contested" and {
                a["argument"]: a["result"] for a in receipt["argument_evidence"]
            } == {other: "supported", query["arguments"][0]: "refuted"}, "method disagreement")
    if variant == 0:
        controls(s, call, query, program, defs, sources, path, reports[0])
    return head, reports[0]["id"]


def verify(p, invoke):
    from freedom_reference import HOLDOUT, REFERENCE

    require(EXPERIMENTS.keys() == REFERENCE.keys(), "changed case inventory")
    for held in (False, True):
        for name, (values, answers) in REFERENCE.items():
            if (name in HOLDOUT) != held:
                continue
            require(values[0] == values[1] != values[2] and answers[0] == answers[1] != answers[2], name)
            for i, (value, answer) in enumerate(zip(values, answers, strict=True)):
                with TemporaryDirectory() as work:
                    exercise(p, name, i, Path(work),
                             lambda *args, **kw: invoke(work, *args, **kw), value, answer)
            print(f"Verified {name}: equivalent representations, countercase, admission, limits and revisions")
