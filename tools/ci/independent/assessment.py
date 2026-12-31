"""A reference evaluator for ordinary claims, signed warrants and native replay."""

from collections import defaultdict, deque
import re

from custody import manifest_id, entry, validate_entry
from archive import Paths, inspect
from metrology import certified
from science import Calculation, Problem, fraction
from wire import address, compact, envelope, identifier, link, only, read, require, targets


class ByteBudget(ValueError):
    pass


class Horizon:
    """An immutable selection from the reconstructed custody chain."""

    def __init__(self, archive):
        for key, item in archive.entries.items():
            require(archive.index["o/" + key] == item["access"], "custody access")
        ids = sorted(k[2:] for k in archive.index if k.startswith("o/"))
        self.load(archive.p, archive.head, ids, archive.entries.copy(), archive.pages.copy())

    @classmethod
    def from_file(cls, p, path, head):
        state = cls.__new__(cls)
        state.load(p, head, *inspect(p, path, head))
        return state

    def load(self, p, head, ids, entries, pages):
        self.pages = pages
        self.p, self.head, self.inventory, self.entries = p, head, ids, entries
        self.records = [k for k in self.inventory if k.startswith("1:0:")]
        self.raw, self.docs, self.grants = {}, {}, {}
        for key, item in self.entries.items():
            self.raw[key] = validate_entry(self.p, item)
        for key in {item["access"] for item in self.entries.values()}:
            if key not in self.raw or self.entries[key]["access"] != self.p.public:
                continue
            try:
                grant = read(self.raw[key])
                self.p.validate("Access", grant)
                self.grants[key] = grant
            except ValueError:
                continue
        if self.readable(self.p.profile):
            for key in self.records:
                if not self.readable(key):
                    continue
                try:
                    self.docs[key] = self.p.document(self.raw[key])
                except ValueError:
                    pass

    def covers(self, key, authority):
        if not self.readable(key) or len(self.raw[key]) > self.p.caps["archive"]["manifest_bytes"]:
            return False
        try:
            snapshot = read(self.raw[key])
            if manifest_id(self.p, snapshot) != key or snapshot["source"] != authority:
                return False
            earlier = Paths(self.p, self.pages).complete(snapshot)
            return set(earlier) <= set(self.inventory)
        except ValueError:
            return False

    def readable(self, key):
        return key in self.entries and "read" in self.grants.get(self.entries[key]["access"], {}).get("purposes", [])

    def children(self, key):
        if key.startswith("1:0:"):
            _, profile, _, edges, access, _ = envelope(self.raw[key], self.p.limits)
            yield profile
            yield access
            for _, target, _ in edges:
                yield address(target)


def task_order(key):
    dimensions = ("code", "argument", "condition", "criterion", "authority")
    return tuple((name in key, key.get(name)) for name in dimensions) + (tuple(key.get("inputs", [])),)


class Evaluation:
    def __init__(self, horizon, query):
        self.h = horizon
        self.p = horizon.p
        self.limits = self.p.caps["assessment_limits"]
        self.p.validate("AssessmentQuery", query)
        self.query = dict(previous_receipts=[], required_notices=[], current_at=None,
                          byte_limit=self.limits["default_bytes"]) | query
        self.target, self.policy_id = query["target"], query["policy"]
        self.claim, self.policy = self.h.docs[self.target], self.h.docs[self.policy_id]
        require(self.claim["kind"] == "claim" and self.policy["kind"] == "policy"
                and self.policy["scope"] == "research-policy", "assessment context")
        self.predicate = self.claim["fields"]["predicate"]
        self.score_only = self.claim["fields"].get("score_only", False)
        require(type(self.score_only) is bool, "invalid score request")
        if targets(self.policy, "judgment") or targets(self.policy, "synthesis"):
            raise NotImplementedError("policy-selected interpretations")
        self.rules = self.policy["fields"]
        authorities = [self.rules.get(name, {}) for name in ("keys", "foreign_calibration_keys")]
        corrections = self.rules.get("input_correction_keys", {})
        if isinstance(corrections, dict):
            authorities.extend(corrections.values())
        require(not any(isinstance(key, str) and re.fullmatch(r"[a-fA-F0-9]{64}", key)
                        for roles in authorities if isinstance(roles, dict)
                        for keys in roles.values() if isinstance(keys, list)
                        for key in keys), "unsupported query policy")
        self.remaining = self.query["byte_limit"]
        self.payload_grants = set()
        self.dependencies = {self.target, self.policy_id}
        self.visible, self.applicable, self.excluded, self.frontier = set(), set(), set(), set()
        self.uncertain = set()
        self.signatures = defaultdict(list)
        self.receipt = dict(checks=[], branches=[], argument_evidence=[], horizon_complete=False,
                            result=None if self.score_only else "unresolved")
        self.tasks = {}
        self.current = None

    def task(self, code, message, inputs=(), **dimensions):
        key = dict(code=code, **dimensions)
        if self.current:
            key["argument"] = self.current
        selected = sorted(set(inputs) - {self.current})
        if selected:
            key["inputs"] = selected
        self.tasks.setdefault(task_order(key), dict(key=key, message=message))

    def check(self, test, status, basis, inputs):
        self.dependencies.update(inputs)
        self.receipt["checks"].append(dict(test=test, status=status, basis=basis, inputs=inputs))

    def unknown(self, test, reason, inputs):
        self.check(test, "unknown", reason, inputs)
        self.task("check", reason, inputs, criterion=test)

    def scan(self):
        hidden = set()
        for index, key in enumerate(self.h.records):
            if index >= self.query["budget"] or self.remaining == 0:
                self.receipt["unscanned_records_from"] = key
                self.frontier.add(key)
                break
            size = len(self.h.raw.get(key, b""))
            if size > self.remaining:
                self.frontier.add(key)
                continue
            self.remaining -= size
            doc = self.h.docs.get(key)
            if not doc:
                if self.h.readable(key):
                    kind, profile, _, _, _, _ = envelope(self.h.raw[key], self.p.limits)
                    if profile == self.p.profile and kind != self.p.kinds["notice"]:
                        continue
                hidden.add(key)
            elif doc["kind"] == "notice":
                self.visible.add(key)
            elif doc["kind"] == "attestation":
                for original in targets(doc, "signed-original"):
                    self.signatures[original].append(key)
        coverage = self.p.caps["notice_coverage"]
        if self.rules.get("keys", {}).get(coverage["role"]) and "foreign_calibration_keys" not in self.rules:
            classified = {}
            if not self.frontier:
                for key in sorted(hidden):
                    sig = self.signature(key, coverage["role"], coverage["scope"])
                    if sig and not self.h.readable(key):
                        classified[key] = sig
                        self.dependencies.add(sig)
            hidden.difference_update(classified)
            unresolved = sorted(self.frontier | hidden)
            self.receipt["notice_search"] = dict(complete=not unresolved, classified_records=classified,
                                                 unresolved_records=unresolved)
        self.frontier.update(hidden)
        if hidden:
            return "notice horizon contains inaccessible or opaque records"
        if self.frontier:
            return "notice search budget exhausted"
        return None

    def signature(self, original, role, scope, keys=None):
        keys = self.rules.get("keys", {}).get(role, []) if keys is None else keys
        for key in self.signatures[original]:
            if self.p.verify(self.h.docs[key], original, scope, role, keys):
                return key
        return None

    def walk(self, starts, steps, stops=(), recorded=(), available=None):
        queue = deque((key, 0) for key in starts)
        visited, missing = set(), set()
        fields = set()
        while queue:
            key, depth = queue.popleft()
            if key in visited or key in missing:
                continue
            if steps == 0 or depth > self.limits["dependency_depth"]:
                missing.add(key)
                continue
            steps -= 1
            if (available is not None and key not in available) or not self.h.readable(key):
                missing.add(key)
                continue
            visited.add(key)
            for i, child in enumerate(self.h.children(key)):
                if key in stops and i >= 2:
                    break
                if (recorded and key in (self.current, self.target) and i >= 2
                        and self.h.docs[key]["inputs"][i - 2]["role"] in recorded):
                    # Preserve the occurrence and its envelope. A second,
                    # ordinary route still queues the complete record.
                    if child in available:
                        envelope = {child, *list(self.h.children(child))[:2]}
                        if envelope <= available:
                            fields.update(envelope)
                            continue
                queue.append((child, depth + 1))
        return visited | fields, missing

    def rights(self, links):
        roots = [e["target"] for e in links if e["role"] != "snapshot"]

        def resolve(stops=()):
            visited, missing = self.walk(roots, self.limits["max_steps"], stops)
            grants = {self.h.entries[k]["access"] for k in visited}
            self.remaining -= sum(len(self.h.raw[k]) for k in grants)
            self.remaining -= sum(len(self.h.raw[k]) for k in visited if k.startswith("1:0:"))
            if self.remaining < 0:
                raise ByteBudget("byte_budget_exhausted")
            require(all("read" in self.h.grants[k]["purposes"] for k in grants), "unreadable input")
            return read(self.p.grants[self.p.public]), missing

        grant, missing = resolve()
        if missing and all(k in self.h.records and k not in self.h.raw for k in missing):
            classes = self.receipt.get("notice_search", {}).get("classified_records", {})
            grant, missing = resolve({classes[k] for k in missing if k in classes})
        if missing:
            grant = dict(version=1, purposes=[])
        return identifier(compact(grant))

    def context(self, doc):
        return (doc["scope"] == self.claim["scope"] and doc["subject"] == self.claim["subject"]
                and targets(doc, "claim") == [self.target])

    def selector(self, notice, version, evidence):
        doc = self.h.docs[notice]
        coverage = doc["fields"].get("coverage")
        if type(coverage) is not dict:
            return
        profile = coverage.get("profile")
        if not profile or targets(doc, "selector-profile") != [profile]:
            return
        try:
            require(profile in targets(self.policy, "compare-selector") and not targets(doc, "calibration")
                    and self.h.readable(version) and self.h.readable(evidence), "unavailable comparison")
            engine = Calculation(self)
            body, links = engine.definition(profile)
            names = body["parameters"]
            require(body["type"] == "rule" and len(names) == 2, "not a binary selector")
            schema = links["parameter", names[0]]
            require(schema == links["parameter", names[1]] and engine.definitions[schema][0]["type"] == "quantity",
                    "different selector types")
            first = fraction(coverage["selector"])
            self.selectors[notice] = (engine, profile, schema, first)
        except (Problem, ValueError, KeyError):
            self.check("selector admission", "unknown", "comparison unavailable or not admitted", [notice, profile])
        else:
            self.check("selector admission", "pass", "admitted correction comparison", [notice, profile])

    def overlap(self, notice, doc, edge):
        if (notice not in self.selectors or edge["role"] != "source-input" or "byte_range" in doc["fields"]
                or targets(doc, "interpret")):
            return None
        engine, profile, schema, first = self.selectors[notice]
        if targets(doc, "selector-profile") != [profile]:
            return None
        try:
            use = read(edge["qualifier"])
            require(type(use) is dict and use["profile"] == profile, "selector mismatch")
            body, links = engine.definitions[profile]
            args = dict(zip(body["parameters"], [(schema, first), (schema, fraction(use["selector"]))]))
            return engine.execute(body, links, args)
        except (Problem, ValueError, KeyError):
            return None

    def corrections(self):
        self.admitted, self.selectors = {}, {}
        self.outside = defaultdict(int)
        for key in sorted(self.visible):
            doc = self.h.docs[key]
            if doc["fields"].get("action") != "correct-input":
                continue
            versions, evidence = targets(doc, "source-version"), targets(doc, "evidence")
            if len(versions) != 1 or len(evidence) != 1:
                continue
            version = versions[0]
            keys = self.rules.get("input_correction_keys", {}).get(doc["scope"], {}).get(version, [])
            signature = self.signature(key, "input-correction", doc["scope"], keys)
            if signature:
                self.check("input correction authority", "pass",
                           "verified signature for the exact source version and correction scope", [key, signature])
                self.selector(key, version, evidence[0])
                self.admitted[key] = (version, signature)

    def check_corrections(self):
        if not self.admitted:
            return False
        active, pending, uses = set(), [self.current], defaultdict(list)
        while pending:
            key = pending.pop()
            if key in active:
                continue
            active.add(key)
            doc = self.h.docs.get(key)
            if doc and doc["kind"] != "notice":
                ignored = {"correction", "previous-result", "previous-version"}
                if doc["kind"] == "assessment" and "original_transcript" in doc["fields"]:
                    ignored.update(("dependency", "visible-notice", "required-notice",
                                    "previous-receipt", "reassessed-from"))
                for edge in doc["inputs"]:
                    if edge["role"] not in ignored:
                        pending.append(edge["target"])
                        uses[edge["target"]].append((doc, edge))
        blocking = False
        for key, (version, signature) in self.admitted.items():
            decisions = {self.overlap(key, doc, edge) for doc, edge in uses[version]}
            if True in decisions:
                self.check("input correction applicability", "pass",
                           "admitted notice overlaps a declared source dependency", [key, signature, self.current])
                self.applicable.add(key)
                blocking = True
            elif None in decisions or version == self.current:
                self.unknown("input correction applicability",
                             "declared input coverage cannot exclude this correction",
                             [key, signature, self.current])
                blocking = True
            else:
                self.outside[key] += 1
        return blocking

    def freshness(self):
        if self.query["current_at"] is None:
            return None
        for field in ("max_age", "required_sources"):
            if field not in self.rules:
                return f"missing {field}"
        if not self.rules["required_sources"]:
            return "no current authority named"
        for authority in self.rules["required_sources"]:
            now = self.query["current_at"]
            for key, doc in self.h.docs.items():
                if doc["kind"] != "occurrence" or doc["scope"] != "notice-horizon" or doc["subject"] != authority:
                    continue
                stamp = doc["fields"].get("time")
                head = targets(doc, "inventory")
                if type(stamp) is not int or not now - self.rules["max_age"] <= stamp <= now:
                    continue
                if len(head) != 1 or not self.h.covers(head[0], authority):
                    continue
                signature = self.signature(key, "horizon", doc["scope"])
                if not signature:
                    continue
                inputs = [key, head[0], signature]
                if self.notices(set(inputs)):
                    continue
                self.check("notice freshness", "pass", "signed, available authority inventory within permitted age",
                           inputs)
                break
            else:
                reason = f"required notice authority unavailable or stale: {authority}"
                inputs = [self.target, self.policy_id]
                self.check("query completeness", "unknown", reason, inputs)
                self.task("notice-freshness", reason, inputs, authority=authority)
        return None

    def carried(self, predecessor):
        prior = self.h.docs[predecessor]
        require(prior["kind"] == "assessment" and targets(prior, "claim") == [self.target],
                "reassessment context")
        fields = prior["fields"]
        pending = {}
        old = fields.get("carried_open_tasks", []) + fields["original_transcript"]["open_tasks"]
        passed = {v["argument"] for v in self.receipt["argument_evidence"] if v["result"] != "unresolved"}
        for task in old:
            key = task["key"]
            rank = task_order(key)
            if rank in self.tasks:
                continue
            if key["code"] in ("review-criterion", "notice-freshness"):
                pending[rank] = task
            elif "argument" in key:
                if key["argument"] not in passed:
                    pending[rank] = task
            elif not self.receipt["horizon_complete"] or self.frontier:
                pending[rank] = task
        return [pending[k] for k in sorted(pending)]

    def notices(self, visited, calculation=None, documentary=()):
        affected = False
        for key in sorted(self.visible):
            doc = self.h.docs[key]
            matches = [v for v in targets(doc, "target") if v in visited]
            if doc["scope"] != self.claim["scope"]:
                continue
            action, reason = doc["fields"].get("action"), doc["fields"].get("reason")
            if action not in ("challenge", "replace", "withdraw") or not reason:
                continue
            if not matches:
                if (action == "withdraw" and any(v in documentary for v in targets(doc, "target"))
                        and self.signature(key, "notice", doc["scope"])):
                    self.excluded.add(key)
                continue
            signature = self.signature(key, "notice", doc["scope"])
            if not signature:
                self.check("notice authority", "fail", "no admitted challenge issuer", [key])
                continue
            if action == "withdraw":
                coordinates = calculation.coordinates if calculation else {}
                window = doc["fields"].get("interval")
                mode = doc["fields"].get("mode")
                event = coordinates.get("event")
                actual = coordinates.get("mode")
                if ((mode and actual is not None and actual != mode)
                        or (window and event is not None and not window[0] <= event <= window[1])):
                    self.excluded.add(key)
                    self.check("withdrawal applicability", "not_applicable",
                               "measurement outside the withdrawn mode or event interval", [key, signature, *matches])
                    continue
                if (mode and actual is None) or (window and event is None):
                    self.uncertain.add(key)
                    missing = "mode" if mode and actual is None else "event"
                    self.unknown("withdrawal applicability", "withdrawal needs a measurement " + missing,
                                 [key, signature, *matches])
                    affected = True
                    continue
            self.applicable.add(key)
            self.check("scoped notice", "pass", reason, [key, signature])
            self.task("notice-" + action, f"{action} requires a fresh warrant for the affected argument", [key])
            affected = True
        return affected

    def citations(self, doc):
        excluded = {self.current, self.policy_id}
        for role in ("claim", "policy", "snapshot", "warrant-profile", "condition"):
            excluded.update(targets(doc, role))
        for profile in targets(doc, "warrant-profile"):
            excluded.update(targets(self.h.docs[profile], "alternative"))
        return [v for v in targets(doc, "source-input") if v not in excluded]

    def selection(self):
        result = self.receipt["result"]
        selected, sides = set(), set()
        if self.receipt.get("judgment") is not None:
            return set()
        for row in self.receipt["argument_evidence"]:
            if not row["sources"] or row.get("uncited_required_tests"):
                continue
            if result is None:
                span = row["branches"]
                branches = self.receipt["branches"][span["start"]:span["end"]]
                if not any("score" in branch for branch in branches):
                    continue
                side = None
            elif result == "unresolved":
                side = row.get("conditional_result")
                if not side:
                    continue
            elif result == "contested":
                side = row.get("conditional_result", row["result"])
                if side in ("unresolved", None):
                    continue
            else:
                side = row["result"]
                if side not in (result, "contested"):
                    continue
            selected.update((v["record"], v["source"]) for v in row["sources"])
            sides.add(side)
        if result == "contested" and "contested" not in sides and len(sides) < 2:
            return set()
        if result == "unresolved" and len(sides) != 1:
            return set()
        return selected

    def delegated(self, argument, evidence):
        key = only(argument, "receipt")
        doc = self.h.docs[key]
        fields = doc["fields"]
        require(doc["kind"] == "assessment" and self.context(doc)
                and fields["predicate"] == self.predicate, "delegated receipt context")
        if self.score_only or fields.get("evaluator") != self.p.caps["receipt_evaluator"]:
            raise NotImplementedError("delegation outside ordinary native receipts")
        sig = self.signature(key, "assessor", doc["scope"])
        require(sig, "no admissible assessor signature")
        head = only(doc, "snapshot")
        snapshot = read(self.h.raw[head])
        require(self.h.covers(head, snapshot["source"]), "receipt horizon")
        ids = Paths(self.p, self.h.pages).complete(snapshot)
        earlier = Horizon.__new__(Horizon)
        earlier.load(self.p, head, ids, {k: self.h.entries[k] for k in ids}, self.h.pages)
        require(replay({head: earlier}, self.p, self.h.entries[key]), "receipt replay mismatch")
        pairs = sorted((e["target"], e["qualifier"]) for e in doc["inputs"] if e["role"] == "source-witness")
        evidence["sources"] = [dict(record=k, source=v) for k, v in pairs]
        self.check("delegated result", "pass", "accepted signed assessment under local role policy",
                   [self.current, key, sig])
        return fields["result"]

    def reviewed(self, argument, evidence):
        profile = only(argument, "warrant-profile")
        require(profile in targets(self.policy, "warrant-profile"), "unadmitted profile")
        doc = self.h.docs[profile]
        fields = doc["fields"]
        require(doc["kind"] == "profile" and fields["predicate"] == self.predicate, "profile context")
        alternatives = {e["target"]: e["qualifier"] for e in doc["inputs"] if e["role"] == "alternative"}
        if doc["scope"] == "reviewed-warrant":
            require(not alternatives, "unexpected alternative")
            cases = {None: fields["polarity"]}
        else:
            require(doc["scope"] == "reviewed-alternatives" and len(alternatives) >= 2, "alternatives")
            cases = dict(sorted(alternatives.items()))
        require(fields["criteria"] and len(cases) * len(fields["criteria"]) <= self.query["budget"], "criteria")
        submissions = {}
        for key in targets(argument, "review"):
            review = self.h.docs[key]
            require(review["kind"] == "assessment" and self.context(review)
                    and only(review, "warrant-profile") == profile, "review context")
            condition = only(review, "condition") if alternatives else None
            name = review["fields"]["criterion"]
            require(condition in cases and name in fields["criteria"] and (condition, name) not in submissions,
                    "review binding")
            submissions[condition, name] = key
        self.check("warrant profile", "pass",
                   "verified the policy's exact profile, claim predicate and review bindings",
                   [self.current, profile, *sorted(alternatives)])
        citations, results = set(), set()
        for condition, polarity in cases.items():
            passed = True
            context = dict(condition=condition) if condition else {}
            for name in sorted(fields["criteria"]):
                key = submissions.get((condition, name))
                label = f"warrant criterion {profile}/" + (f"{condition}/" if condition else "") + name
                status = "unknown"
                reason = f"review left criterion {name} open"
                if key is None:
                    reason = f"missing review for {name}"
                    self.check(label, "unknown", reason, [self.current, condition or profile])
                else:
                    review = self.h.docs[key]
                    try:
                        values = review["fields"]
                        require(values["status"] in ("pass", "fail", "unknown"),
                                "required warrant criterion cannot be exempted")
                        for field in ("observation", "reason", "limits"):
                            require(values.get(field, "").strip(), f"missing review {field}")
                        require(all(s.strip() for s in values["assumptions"]), "empty review assumption")
                        require(targets(review, "source-input"), "review requires a cited source version")
                        role = fields["reviewer_role"]
                        sig = self.signature(key, role, review["scope"])
                        require(sig, f"no admissible {role} signature")
                        self.check("review signature", "pass",
                                   "verified the review signature and role against the policy. "
                                   "The cited source versions are readable at this snapshot",
                                   [self.current, profile, key, sig])
                        sources = self.citations(review)
                        require(sources, "review requires a cited source distinct from its assumptions and context")
                        status = values["status"]
                        self.check(label, status, "reviewer's signed scientific judgement", [key])
                        citations.update((key, source) for source in sources)
                        evidence.setdefault("reviews", []).append(dict(
                            argument=self.current, profile=profile, criterion=name, review=key, signature=sig,
                            sources=sources, status=status, polarity=polarity, **context))
                    except ValueError as exc:
                        reason = str(exc)
                        self.check(label, "unknown", reason, [self.current, profile, key])
                if status == "unknown":
                    self.task("review-criterion", reason, [profile], criterion=name, **context)
                passed &= status == "pass"
            side = {"pro": "supported", "con": "refuted"}[polarity] if passed else "unresolved"
            results.add(side)
            if condition:
                self.receipt["branches"].append(dict(condition=condition, result=side))
        evidence["sources"] = [dict(record=k, source=v) for k, v in sorted(citations)]
        decisive = results - {"unresolved"}
        if len(decisive) == 2:
            return "contested"
        if len(results) == 1:
            return results.pop()
        evidence["conditional_result"] = decisive.pop()
        self.unknown("argument alternatives", "the decisive branch requires a choice among admitted alternatives",
                     [self.current])
        return "unresolved"

    def signed(self, argument, evidence):
        rule_name = argument["fields"].get("rule")
        require("rules" in self.rules, "missing rules")
        require(rule_name in self.rules["rules"], "unrecognised warrant")
        rule = self.rules["rules"][rule_name]
        require(rule["predicate"] == self.predicate and rule["polarity"] in ("pro", "con")
                and rule["scientific"], "inapplicable warrant policy")
        role = rule["role"]
        results, citations, uncited = {}, set(), set()
        for key in targets(argument, "test"):
            test = self.h.docs[key]
            fields = test["fields"]
            require(test["kind"] == "assessment" and self.context(test) and fields["rule"] == rule_name,
                    "delegated test scope mismatch")
            name, status = fields["test"], fields["status"]
            require(name not in results, "ambiguous test inputs")
            require("keys" in self.rules, "missing keys")
            require(role in self.rules["keys"], "no admitted authority for role")
            signature = self.signature(key, role, test["scope"])
            require(signature, f"no admissible {role} signature")
            results[name] = status
            self.check(name, status, "accepted signed check under pinned warrant policy", [key, signature])
            if name in rule["scientific"] and status == "pass":
                sources = self.citations(test)
                if not sources and name in rule["required"]:
                    uncited.add(name)
                citations.update((key, v) for v in sources)
                evidence["sources"] = [dict(record=k, source=v) for k, v in sorted(citations)]
                if uncited:
                    evidence["uncited_required_tests"] = sorted(uncited)
        valid = True
        for name in sorted(rule["required"]):
            if results.get(name) == "fail":
                return "unresolved"
            if results.get(name) == "pass":
                continue
            if results.get(name) == "not_applicable" and results.get(rule["exemptions"].get(name)) == "pass":
                continue
            self.unknown(name, "required check or exemption outstanding", [self.target])
            valid = False
        if not any(results.get(name) == "pass" for name in rule["scientific"]):
            self.unknown("scientific warrant", "no applicable scientific test passed", [self.target])
            valid = False
        if not valid:
            return "unresolved"
        return {"pro": "supported", "con": "refuted"}[rule["polarity"]]

    def argument(self, key):
        self.current = key
        argument = self.h.docs.get(key, {})
        method = argument.get("fields", {}).get("method")
        binding = self.p.caps["argument_bindings"].get(method, {})
        checks, branches = self.receipt["checks"], self.receipt["branches"]
        evidence = dict(argument=key, method=method, basis=binding.get("basis"),
                        result=None if self.score_only else "unresolved",
                        source_required=self.predicate in self.rules.get("source_required_for", []),
                        sources=[], checks=dict(start=len(checks)), branches=dict(start=len(branches)))
        self.receipt["argument_evidence"].append(evidence)
        visited, missing = self.walk([key], self.query["budget"])
        provenance = visited
        self.dependencies.update(visited)
        calculation = binding_error = None
        if method == "defined-rule":
            try:
                calculation = Calculation(self)
                calculation.bind(argument)
            except (Problem, ValueError) as error:
                binding_error = error
            else:
                if calculation.recorded:
                    visited, missing = self.walk([key], self.query["budget"], recorded=calculation.recorded,
                                                 available=provenance)
        self.frontier.update(missing)
        try:
            if missing:
                self.unknown("argument evidence", "argument has missing or restricted inputs", [key])
                return
            require(argument.get("kind") == "argument" and self.context(argument), "argument context")
            require(not self.check_corrections(), "admitted input correction requires reassessment")
            require(not self.notices(visited, calculation, provenance - visited), "argument under an admitted notice")
            for role in binding.get("operands", []):
                def operands(doc):
                    return {(e["target"], e["qualifier"]) for e in doc["inputs"] if e["role"] == role}
                require(not operands(self.claim) or operands(self.claim) == operands(argument), "operand mismatch")
            if method == "signed-tests":
                result = self.signed(argument, evidence)
            elif method == "delegated":
                result = self.delegated(argument, evidence)
            elif method == "certified-hull":
                result = certified(self, argument, evidence)
            elif method == "reviewed-warrant":
                result = self.reviewed(argument, evidence)
            elif method == "defined-rule":
                if binding_error:
                    raise binding_error
                result = calculation.run(evidence)
            else:
                raise NotImplementedError(method)
            require(not evidence["source_required"] or
                    (evidence["sources"] and not evidence.get("uncited_required_tests")),
                    "claim policy requires a source for this argument")
            evidence["result"] = result
        except Problem as exc:
            self.check("argument warrant", "unknown", exc.code, [key])
            self.task(exc.code, exc.code, exc.inputs)
        except ValueError as exc:
            self.unknown("argument warrant", str(exc), [key])
        finally:
            evidence["checks"]["end"], evidence["branches"]["end"] = len(checks), len(branches)
            self.current = None

    def evaluate(self):
        failure = self.scan()
        if failure is None:
            for key in self.query["previous_receipts"]:
                require(key in self.h.docs and self.h.docs[key]["kind"] == "assessment"
                        and targets(self.h.docs[key], "claim") == [self.target], "comparison context")
            self.corrections()
            for key in self.query["arguments"]:
                self.argument(key)
            for notice, (_, signature) in self.admitted.items():
                if self.outside[notice] == len(self.query["arguments"]) > 0:
                    self.excluded.add(notice)
                    self.check("input correction applicability", "not_applicable",
                               "all query arguments exclude the corrected scope", [notice, signature])
            failure = self.freshness()
            known = self.applicable | (self.excluded - self.uncertain if not self.frontier else set())
            if not set(self.query["required_notices"]) <= known:
                failure = "required notice applicability unknown"
        if failure:
            self.unknown("query completeness", failure, [self.target, self.policy_id])
        elif not any(t["key"]["code"] == "notice-freshness" for t in self.tasks.values()):
            self.receipt["horizon_complete"] = True
            results = {e["result"] for e in self.receipt["argument_evidence"]} - {"unresolved"}
            sides = results | {e["conditional_result"] for e in self.receipt["argument_evidence"]
                               if "conditional_result" in e}
            if self.score_only:
                self.receipt["result"] = None
            elif "contested" in sides or len(sides) > 1:
                self.receipt["result"] = "contested"
                self.task("adjudicate-conflict", "adjudicate competing admissible accounts")
            elif not results:
                self.task("establish-warrant", "no decisive admitted argument")
            else:
                self.receipt["result"] = results.pop()
        self.receipt.update(dependencies=sorted(self.dependencies), frontier=sorted(self.frontier),
                            applicable_notices=sorted(self.applicable), visible_notices=sorted(self.visible),
                            open_tasks=[self.tasks[k] for k in sorted(self.tasks)])
        self.p.validate("Receipt", self.receipt)
        return self.receipt

    def issue(self, predecessor=None):
        receipt = self.evaluate()
        fields = dict(predicate=self.predicate, result=receipt["result"],
                      evaluator=self.p.caps["receipt_evaluator"], original_query=self.query,
                      original_transcript=receipt)
        if self.score_only:
            fields["score_only"] = True
        edges = [link("claim", self.target), link("policy", self.policy_id), link("snapshot", self.h.head)]
        edges.extend(link("argument", v) for v in sorted(self.query["arguments"]))
        edges.extend(link("source-witness", k, v) for k, v in sorted(self.selection()))
        edges.extend(link("dependency", k) for k in receipt["dependencies"])
        edges.extend(link("visible-notice", k) for k in receipt["visible_notices"])
        edges.extend(link("previous-receipt", k) for k in self.query["previous_receipts"])
        if predecessor:
            edges.append(link("reassessed-from", predecessor))
            fields["carried_open_tasks"] = self.carried(predecessor)
        edges.extend(link("required-notice", k) for k in self.query["required_notices"])
        edges.extend(e for e in self.claim["inputs"] if e["role"] == "science-rule" and not e["qualifier"])
        doc = dict(kind="assessment", subject=self.claim["subject"], scope=self.claim["scope"],
                   fields=fields, inputs=edges)
        grant = self.rights(edges)
        return entry(self.p.write(doc, grant), grant, 0)


def replay(horizons, p, original):
    raw = validate_entry(p, original)
    doc = p.document(raw)
    require(doc["kind"] == "assessment" and doc["fields"]["evaluator"] == p.caps["receipt_evaluator"],
            "external assessment")
    horizon = horizons[only(doc, "snapshot")]
    predecessor = targets(doc, "reassessed-from")
    require(len(predecessor) <= 1, "ambiguous predecessor")
    rebuilt = Evaluation(horizon, doc["fields"]["original_query"]).issue(predecessor[0] if predecessor else None)
    return rebuilt == original
