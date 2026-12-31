"""Certified projection checks. A score alone cannot justify a physical claim."""

from wire import compact, only, require, targets


def score_for(fields, hull):
    if fields.get("compare") == {"above": "threshold"}:
        threshold = fields["threshold"]
        require(type(threshold) is int and -(2**63) <= threshold < 2**63, "invalid threshold")
        score = hull[0] > threshold
    elif fields.get("compare") == {"within": "band"}:
        a, b = fields["band"]
        require(type(a) is int and type(b) is int and -(2**63) <= a <= b < 2**63, "invalid band")
        score = a <= hull[0] and hull[1] <= b
    else:
        raise ValueError("unsupported disclosed criterion")
    return "pass" if score else "fail"


def cite(ev, argument, evidence):
    keys = {edge["target"] for edge in argument["inputs"] if edge["role"] != "claim"}
    evidence["sources"] = [dict(record=ev.current, source=key) for key in sorted(keys)]


def registered(claim, fields):
    require(fields["unit"] == claim["unit"] and fields["unit"].strip(), "invalid unit")
    if "band" in claim:
        require(claim["band"][0] <= claim["band"][1], "reversed forecast band")
    for name in ("threshold", "band"):
        require(name not in claim or claim[name] == fields.get(name), "claim and registered rule differ")


def certified(ev, argument, evidence):
    key = only(argument, "projection")
    projection = ev.h.docs[key]
    claim, fields = ev.claim["fields"], projection["fields"]
    signature = ev.signature(key, "projection", projection["scope"])
    require(signature, "no admissible projection signature")
    require(projection["kind"] == "projection" and projection["subject"] == ev.claim["subject"]
            and projection["scope"] == ev.claim["scope"], "projection context")
    registered(claim, fields)
    event, mode, hull = fields["event"], fields["mode"], fields["hull"]
    require(claim.get("event", event) == event and claim.get("mode", mode) == mode, "projection coordinates")
    require(len(hull) == 2 and hull[0] <= hull[1], "invalid hull")
    score = score_for(claim, hull)
    cite(ev, argument, evidence)
    ev.receipt["branches"].append(dict(mode=mode, event=event, hull=hull, score=score))
    if ev.score_only:
        ev.check("certified hull score", score, "verified scoped projection", [key, signature])
        return None
    ev.check("physical warrant", "unknown", "missing joint-bound warrant", [key, signature])
    ev.task("joint-bound-warrant", "missing joint-bound warrant", [key])
    return "unresolved"


def calibrated_cases(ev, argument):
    """Select the original event, then only corrections authorized at this horizon."""
    key = only(argument, "calibration")
    doc = ev.h.docs[key]
    original = doc["fields"]
    mode, event = original["mode"], argument["fields"]["event"]

    def matches(source):
        fields = source["fields"]
        return (source["scope"] == ev.claim["scope"] and fields.get("mode", mode) == mode
                and fields.get("event", event) == event)

    require(doc["kind"] == "calibration" and mode and original["interval"][0] <= event <= original["interval"][1]
            and all(matches(item) for item in (doc, argument, ev.claim)), "calibration out of scope")
    for e in argument["inputs"]:
        require(not e["qualifier"], "calibration out of scope")
        if e["role"] in ("claim", "science-rule", "calibration"):
            continue
        source = ev.h.docs[e["target"]]
        require(matches(source) and source["subject"] == ev.claim["subject"]
                and set(targets(source, "calibration")) <= {key}, "calibration out of scope")
    changes = corrections(ev, key, mode, event)
    require(all(ev.h.docs[n]["fields"]["unit"] == original["unit"] for n in changes),
            "correction and original units disagree")
    return changes or [None]


def corrections(ev, calibration, mode, event):
    result = []
    applicable = False
    for key in sorted(ev.visible):
        doc = ev.h.docs[key]
        if calibration not in targets(doc, "calibration"):
            continue
        fields = doc["fields"]
        start, end = fields["interval"]
        if doc["scope"] != ev.claim["scope"] or mode != fields["mode"] or not start <= event <= end:
            ev.check("notice applicability", "not_applicable", "outside effective scope, mode or event interval", [key])
            ev.excluded.add(key)
            continue
        signature = ev.signature(key, "calibration", doc["scope"])
        if not signature:
            reason = "no admissible calibration signature"
            if "keys" not in ev.rules:
                reason = "missing keys"
            elif "calibration" not in ev.rules["keys"]:
                reason = "no admitted authority for role"
            ev.check("notice authority", "fail", reason, [key])
            continue
        report_id = only(doc, "evidence")
        report = ev.h.docs.get(report_id)
        require(report, "missing, opaque or restricted record")
        values = report["fields"]
        replacements = fields.keys() - {"mode", "unit", "action", "reason", "interval"}
        require(report["scope"] == doc["scope"] and report["kind"] == "occurrence"
                and fields["unit"] == values["unit"] and fields["unit"].strip() and replacements
                and all(k in values and compact(fields[k]) == compact(values[k]) for k in replacements)
                and values.get("mode", mode) == mode, "invalid laboratory report")
        if "interval" in values:
            require(values["interval"][0] <= event <= values["interval"][1], "invalid report interval")
        require(not targets(report, "calibration") or calibration in targets(report, "calibration"),
                "unrelated calibration")
        ev.applicable.add(key)
        applicable = True
        ev.check("notice authority", "pass", "verified ML-DSA-44-v1 signature and matching laboratory evidence",
                 [key, signature, report_id])
        premises, missing = ev.walk([key, signature], ev.limits["max_steps"])
        if missing:
            ev.frontier.update(missing)
            ev.unknown("calibration correction", "correction has missing or restricted inputs", [key, report_id])
        elif not ev.notices(premises):
            result.append(key)
    require(not applicable or result, "no applicable calibration correction retains its warrant")
    return result
