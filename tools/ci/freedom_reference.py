"""Fixed before comparing implementations. No reference result enters the archives.

Each row tests a different inference hazard. The first two inputs represent the
same result. The third changes a relevant fact or assumption. The final two
families are reserved for a separate run after the implementation is frozen.
"""

from fractions import Fraction as F

# Reference values in the declared reference unit and expected answers to the
# questions. Keep this table independent of the instruction builder.
REFERENCE = {
    # Two equal-cadence cycles. Total absolute residual at lag two, in counts.
    "photometry": ((0, 0, 1), (True, True, False)),
    # Signed double area in m². An axis swap and a winding reversal cancel.
    "cartography": ((6, 6, -6), (True, True, False)),
    # Height of the central band above its louder neighbour, in dB.
    "aeroacoustics": ((F("0.130"), F("0.130"), -1), (True, True, False)),
    # Median sepal width in cm. A single extreme value need not move the median.
    "botany": ((F("3.2"), F("3.2"), 3), (True, True, False)),
    # Intersection / union of detected species, excluding joint absences.
    "ecology": ((F(1, 3), F(1, 3), 0), (True, True, False)),
    # Closed date ranges. Zero means contact, negative means a gap in years.
    "archaeology": ((0, 0, -1), (True, True, False)),
    # Net change relative to a control in index points, not a causal estimate.
    "economics": ((3, 3, -1), (True, True, False)),
    # Twice the baseline-corrected central intensity on an equally spaced grid.
    "spectroscopy": ((5, 5, -1), (True, True, False)),
    # Number of two-edge walks between two specified vertices.
    "networks": ((2, 2, 1), (True, True, False)),
    # Two annotators and two tokens. Agreement count, not annotation quality.
    "linguistics": ((2, 2, 1), (True, True, False)),
    # Held out. Two logistic updates, x0=1/4, r=2 or 1.
    "dynamics": ((F(15, 32), F(15, 32), F(39, 256)), (True, True, False)),
    # Held out. A witness to the failure of the converse of implication.
    "logic": ((1, 1, 0), (True, True, False)),
}
HOLDOUT = {"dynamics", "logic"}


def recompute(name, unit, rows):
    """Use the source rows, not register instructions or a supplied derivation."""
    from statistics import median

    if name == "linguistics":
        return sum(a == b for a, b in zip(rows[:2], rows[2:], strict=True))
    if name == "logic":
        return int(tuple(rows) in {("F", "T"), ("否", "是")})
    x = [number(v) for v in rows]
    if name == "photometry":
        return sum(abs(a - b) for a, b in zip(x, x[2:]))
    if name == "cartography":
        # Shoelace formula in the ordered coordinate system.
        points = list(zip(x[::2], x[1::2], strict=True))
        return sum(a*d - b*c for (a, b), (c, d) in zip(points, points[1:] + points[:1]))
    if name == "aeroacoustics":
        return min(x[1] - x[0], x[1] - x[2])
    if name == "botany":
        return median(x) / {"cm": 1, "mm": 10}[unit]
    if name == "ecology":
        a, b = [{j for j, v in enumerate(site) if v} for site in (x[:3], x[3:])]
        return F(len(a & b), len(a | b))
    if name == "archaeology":
        return min(x[1::2]) - max(x[::2])
    if name == "economics":
        return (x[1] - x[3]) - (x[0] - x[2])
    if name == "spectroscopy":
        return 2 * (x[1] - (x[0] + x[2]) / 2)
    if name == "networks":
        edges = {e for e, v in zip(("sa", "at", "sb", "bt"), x, strict=True) if v}
        return sum("s" + v in edges and v + "t" in edges for v in "ab")
    if name == "dynamics":
        start, rate = x
        first = rate * (start - start**2)
        return rate * (first - first**2)
    raise ValueError(name)


def number(value):
    return F(*value) if isinstance(value, list) else F(value)


def check_source(p, entries, name, derived, reference):
    """Read the extracted evidence afresh and check each column binding independently."""
    import json
    from wire import only, require

    def doc(key):
        return p.document(entries[key]["data"])

    derivation = doc(derived)
    parameters = doc(only(derivation, "method"))["fields"]["definition"]["parameters"]
    bindings = {e["qualifier"]: doc(e["target"]) for e in derivation["inputs"] if e["role"] == "input"}
    source, = {only(item, "source-input") for item in bindings.values()}
    data = json.loads(entries[source]["data"])
    rows, unit = data["observations"], data["unit"]
    for i, (parameter, raw) in enumerate(zip(parameters, rows, strict=True)):
        item = bindings[parameter]
        locator, = [e["qualifier"] for e in item["inputs"] if e["role"] == "source-input"]
        value = item["fields"]["value"]
        if name in {"linguistics", "logic"}:
            match = value == raw
        else:
            scale = doc(only(item, "unit"))["fields"]["definition"]
            match = scale["symbol"] == unit and number(value) == number(raw)
        require(locator == str(i) and match, f"{name}: source column mismatch")
    require(recompute(name, unit, rows) == reference, f"{name}: unexpected independent calculation")
