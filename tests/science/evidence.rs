use super::*;
use naome_protocol::evaluation::ReceiptBranch;
use naome_protocol::science::Value as ScientificValue;

#[test]
fn a_rule_cannot_exempt_outcomes_or_unknown_roles_from_measurement_checks() -> Result<()> {
    let mut study = Study::new()?;
    let signal = study.diary("control", 0, 1)?;
    for (role, names) in [
        ("reading", vec!["reading"]),
        ("outcome", vec!["outcome"]),
        ("release", vec!["release"]),
        ("signal", vec!["other"]),
        ("signal", vec!["signal", "signal"]),
    ] {
        let rule = study.define(
            json!({"type":"rule","parameters":[],
                "predicate":"reports","unmeasured":names,
                "steps":[{"op":"observe","test":"all","role":role,"field":"unit","value":"days"}]
            }),
            vec![],
        )?;
        let report = study.reports(rule, vec![link(role, signal)], &[])?;
        assert_eq!(report.result, Some(Standing::Unresolved), "{names:?}");
        support::assert_task(&report, |task| {
            task.code == Problem::InvalidDefinition(rule).code() && task.inputs.contains(&rule)
        });
    }
    Ok(())
}

#[test]
fn shared_sources_follow_every_branch_and_preserve_missing_evidence_under_negation() -> Result<()> {
    use Standing::*;
    let mut study = Study::new()?;
    let step = json!({"op":"observe","test":"shared","role":"copy","parent":"folio"});
    let positive = study.observation_rule(json!([step]), &[], vec![])?;
    let negative = study.observation_rule(json!([step,{"op":"not","input":0}]), &[], vec![])?;
    let policy = study.policy(None)?;
    let a = study.diary("A", 0, 1)?;
    let b = study.diary("B", 0, 1)?;
    let derive = |name, parents: &[Id]| {
        study.put(
            Kind::Derivation,
            json!({"copy":name}),
            parents.iter().map(|&id| link("folio", id)).collect(),
        )
    };
    let root = derive("first", &[a])?;
    let left = derive("left", &[b])?;
    let right = derive("right", &[b])?;
    for (parents, yes, no) in [
        (vec![a, b], Supported, Refuted),
        (vec![b, a], Supported, Refuted),
        (vec![left, root], Supported, Refuted),
        (vec![left, right], Refuted, Supported),
        (vec![], Unresolved, Unresolved),
    ] {
        let other = derive("second", &parents)?;
        for (rule, want) in [(positive, yes), (negative, no)] {
            let q = study.bound_query(
                rule,
                json!({"predicate":"reports"}),
                vec![link("copy", root), link("copy", other)],
                policy,
            )?;
            let head = study.db.snapshot_id("copies", Default::default())?;
            let receipt = checked(&study.db, head, &q, want)?;
            for &source in &parents {
                assert!(
                    receipt.argument_evidence[0]
                        .sources
                        .iter()
                        .any(|s| s.record == other && s.source == source)
                );
            }
        }
    }
    Ok(())
}

impl Study {
    fn diary(&self, person: &str, copy: i64, end: i64) -> Result<Id> {
        self.put(
            Kind::Occurrence,
            json!({"days":[8,end],"unit":"days","person":person,"copy":copy}),
            vec![],
        )
    }

    fn observation_rule(
        &mut self,
        steps: Value,
        requires: &[usize],
        links: Vec<Link>,
    ) -> Result<Id> {
        self.define(
            json!({"type":"rule","predicate":"reports","parameters":[],"steps":steps,"requires":requires}),
            links,
        )
    }

    fn reports(&self, rule: Id, bindings: Vec<Link>, fixed: &[Link]) -> Result<Receipt> {
        let mut edges = vec![link("science-rule", rule)];
        edges.extend_from_slice(fixed);
        let claim = self.put(
            Kind::Claim,
            json!({"predicate":"reports","required":2,"unit":"days","threshold":2}),
            edges,
        )?;
        let mut links = vec![link("claim", claim), link("science-rule", rule)];
        links.extend(bindings);
        let arg = self.rule_argument(links)?;
        let query = assessment(claim, self.policy(None)?, &[arg])?;
        let head = self.db.snapshot_id("reports", Default::default())?;
        let (id, receipt) = self.db.assess_and_deposit(head, &query)?;
        assert!(self.db.replay_local_assessment(id)?.matches);
        assert!(receipt.horizon_complete);
        Ok(receipt)
    }
}

fn missing_identity(receipt: &Receipt, missing: Id) {
    assert_eq!(receipt.result, Some(Standing::Unresolved), "{receipt:?}");
    let tasks: Vec<_> = receipt
        .open_tasks
        .keys()
        .filter(|k| k.argument.is_some())
        .collect();
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    assert_eq!(tasks[0].code, "check");
    assert_eq!(tasks[0].criterion.as_deref(), Some("person"));
    assert_eq!(tasks[0].inputs, [missing].into());
    assert_eq!(
        tasks[0].argument,
        Some(receipt.argument_evidence[0].argument)
    );
    let Some(ReceiptBranch::Calculation { calculation }) = receipt.branches.last() else {
        panic!("missing calculation {receipt:?}")
    };
    assert_eq!(calculation.value, ScientificValue::Unknown);
    assert_eq!(calculation.sources.len(), 2);
    assert_eq!(receipt.argument_evidence[0].sources.len(), 2);
}

#[test]
fn direct_observations_count_distinct_records_and_separate_link_limits() -> Result<()> {
    let mut s = Study::new()?;
    let rule = s.observation_rule(
        json!([{"op":"observe","test":"all","role":"log","field":"unit","value":"days"}]),
        &[],
        vec![],
    )?;
    let mut entries = (0..1024)
        .map(|i| s.diary("p", i, 12).map(|id| link("log", id)))
        .collect::<Result<Vec<_>>>()?;
    let run = |entries: &[Link], expected| -> Result<()> {
        let mut query = s.bound_query(
            rule,
            json!({"predicate":"reports"}),
            entries.to_vec(),
            s.policy(None)?,
        )?;
        query.budget = 10000;
        let head = s.db.snapshot_id("bounded inputs", Default::default())?;
        if expected == Standing::Unresolved {
            unresolved(&s.db, head, &query, Problem::Limit)?;
        } else {
            checked(&s.db, head, &query, expected)?;
        }
        Ok(())
    };
    run(&entries, Standing::Supported)?;
    entries.push(named("log", "other page", entries[0].target));
    run(&entries, Standing::Supported)?;
    entries.push(named("log", "appendix", entries[0].target));
    run(&entries, Standing::Unresolved)?;
    entries.truncate(1024);
    entries.push(link("log", s.diary("p", 1024, 12)?));
    run(&entries, Standing::Unresolved)
}

#[test]
fn unknown_conditions_retain_the_original_obligation_and_choose_neither_arm() -> Result<()> {
    let mut study = Study::new()?;
    let known = study.put(Kind::Occurrence, json!({"person":"A"}), vec![])?;
    let missing = study.put(Kind::Occurrence, json!({}), vec![])?;
    let records = [link("report", known), link("report", missing)];
    let count = json!({"op":"observe","test":"distinct","role":"report","key":"person","compare":{"equal":"required"}});
    let seen = json!({"op":"observe","test":"present","role":"report"});
    let choose = json!({"op":"choose","condition":0,"yes":1,"no":2});
    let number = json!({"op":"constant","value":[3,1]});
    let qty = study.quantity()?;
    let unit = study.unit(qty, [1, 1])?;
    let above = study.above(qty, unit, 2)?;
    for (steps, requires, links) in [
        (json!([count, seen]), vec![0], vec![]),
        (
            json!([count,{"op":"open","condition":0,"yes":"one","no":"other"}]),
            vec![],
            vec![],
        ),
        (
            json!([count,seen,{"op":"not","input":1},choose]),
            vec![],
            vec![],
        ),
        (
            json!([count,number,{"op":"constant","value":[1,1]},choose,
            {"op":"greater","left":3,"right":2}]),
            vec![],
            vec![named("unit", "1", unit), named("unit", "2", unit)],
        ),
        (
            json!([count,number,{"op":"constant","value":[1,1]},choose,
            {"op":"add","left":3,"right":2},{"op":"call","args":[4]}]),
            vec![],
            vec![
                named("unit", "1", unit),
                named("unit", "2", unit),
                named("function", "5", above),
            ],
        ),
    ] {
        let rule = study.observation_rule(steps, &requires, links)?;
        missing_identity(&study.reports(rule, records.to_vec(), &records)?, missing);
    }
    for (steps, requires) in [
        (json!([count, number, seen]), vec![0, 1]),
        (json!([count, number, seen, choose]), vec![]),
        (
            json!([count,number,{"op":"and","left":0,"right":1}]),
            vec![],
        ),
        (
            json!([count,number,{"op":"equal","left":1,"right":0}]),
            vec![],
        ),
        (json!([count, number]), vec![0]),
    ] {
        let rule = study.observation_rule(steps, &requires, vec![named("unit", "1", unit)])?;
        let r = study.reports(rule, records.to_vec(), &records)?;
        assert_eq!(r.result, Some(Standing::Unresolved));
        support::assert_task(&r, |k| k.code == Problem::Incompatible.code());
    }
    Ok(())
}

fn change(role: &str) -> Value {
    json!({"op":"observe","test":"difference","role":role,"field":"days","unit":"unit",
        "matching":[],"projection":["last","first"],"compare":{"above":"threshold"}})
}

fn changes(test: Value) -> Value {
    json!([change("left"),change("right"),test,{"op":"and","left":0,"right":1}])
}

#[test]
fn changes_are_checked_operands_of_independently_admitted_programs() -> Result<()> {
    use Standing::*;
    let (mut s, length, metre) = Study::with_unit([1, 1])?;
    let half = s.define(
        json!({"type":"unit","symbol":"tick","factor":[1,2]}),
        vec![link("quantity", length)],
    )?;
    let above = s.above(length, metre, 3)?;
    let step = json!({"op":"observe","test":"difference","role":"sample",
        "field":"marks","unit":"scale","matching":["axis"]});
    let mut compact = step.clone();
    compact["compare"] = json!({"above":"threshold"});
    let fixed = s.observation_rule(json!([compact]), &[], vec![])?;
    let program = |step: Value| json!([step,{"op":"call","args":[0]}]);
    let imports = |unit| {
        vec![
            named("result-kind", "0", unit),
            named("function", "1", above),
        ]
    };
    let free = s.observation_rule(program(step.clone()), &[], imports(half))?;
    let mut range = step.clone();
    range["projection"] = json!(["min", "max"]);
    let projected = s.observation_rule(program(range), &[], imports(half))?;
    let wrong = s.observation_rule(program(step.clone()), &[], imports(metre))?;
    let point = s.define(json!({"type":"point"}), vec![link("difference", length)])?;
    let affine = s.define(
        json!({"type":"unit","symbol":"tick","factor":1,"offset":100}),
        vec![link("quantity", point)],
    )?;
    let misplaced = s.observation_rule(program(step.clone()), &[], imports(affine))?;
    let unbound = s.observation_rule(
        program(step.clone()),
        &[],
        vec![named("function", "1", above)],
    )?;
    let mut null = step;
    null["compare"] = Value::Null;
    let malformed = s.observation_rule(program(null), &[], imports(half))?;
    let policy = s.policy(None)?;
    let denied = s.policy(Some(above))?;
    let query = |rule, sample, policy| {
        s.bound_query(
            rule,
            json!({"predicate":"reports","threshold":6,"axis":"depth","scale":"tick"}),
            vec![link("sample", sample)],
            policy,
        )
    };
    for (marks, axis, scale, expected) in [
        (json!([2, 9]), "depth", "tick", Supported),
        (json!([2, 8]), "depth", "tick", Refuted),
        (json!([i64::MAX, i64::MIN]), "depth", "tick", Refuted),
        (json!([i64::MIN, i64::MAX]), "depth", "tick", Supported),
        (json!([2, 9]), "width", "tick", Unresolved),
        (json!([2, 9]), "depth", "m", Unresolved),
        (json!([2, 9, 3]), "depth", "tick", Unresolved),
        (json!([2, 9.5]), "depth", "tick", Unresolved),
        (json!([]), "depth", "tick", Unresolved),
    ] {
        let sample = s.put(
            Kind::Occurrence,
            json!({"marks":marks,"axis":axis,"scale":scale}),
            vec![],
        )?;
        let q = query(free, sample, policy)?;
        let reference = query(fixed, sample, policy)?;
        let head = s.db.snapshot_id("fieldwork", Default::default())?;
        let peer = Archive::memory()?;
        peer.merge_head(&s.db, head)?;
        let a = checked(&s.db, head, &reference, expected)?;
        let b = checked(&peer, head, &q, expected)?;
        assert_eq!(a.branches.first(), b.branches.first());
        if expected != Unresolved {
            for (r, q) in [(&a, &reference), (&b, &q)] {
                let Some(ReceiptBranch::Calculation { calculation }) = r.branches.last() else {
                    panic!()
                };
                assert_eq!(calculation.sources, [(q.arguments[0], sample)].into());
                assert_eq!(
                    calculation.value,
                    ScientificValue::Truth {
                        value: expected == Supported
                    }
                );
                assert_eq!(
                    calculation.definitions.contains(&above),
                    q.target != reference.target
                );
            }
        }
    }
    let sample = s.put(
        Kind::Occurrence,
        json!({"marks":[2,9,3],"axis":"depth","scale":"tick"}),
        vec![],
    )?;
    let q = query(projected, sample, policy)?;
    let head = s.db.snapshot_id("range", Default::default())?;
    let r = checked(&s.db, head, &q, Supported)?;
    assert_eq!(json!(r.branches[0]), json!({"difference":7}));
    let sample = s.put(
        Kind::Occurrence,
        json!({"marks":[2,9],"axis":"depth","scale":"tick"}),
        vec![],
    )?;
    for (rule, policy, problem) in [
        (wrong, policy, Problem::UnsupportedUnit),
        (misplaced, policy, Problem::Incompatible),
        (unbound, policy, Problem::InvalidDefinition(unbound)),
        (malformed, policy, Problem::InvalidDefinition(malformed)),
        (free, denied, Problem::Unadmitted(above)),
    ] {
        let q = query(rule, sample, policy)?;
        let head = s.db.snapshot_id("invalid change", Default::default())?;
        unresolved(&s.db, head, &q, problem)?;
    }
    Ok(())
}

#[test]
fn identity_guards_bind_direct_reads_and_changes_even_across_withdrawal() -> Result<()> {
    use crate::support::fixture::sign;
    use Standing::*;
    let (mut s, _, unit) = Study::with_unit([1, 1])?;
    let rule = s.observation_rule(
        json!([
            {"op":"observe","test":"distinct","roles":["length","limit"],"key":"station"},
            {"op":"observe","test":"difference","role":"length","field":"marks","unit":"unit","matching":[]},
            {"op":"read","kind":"occurrence","role":"limit","field":"ceiling","int64":true},
            {"op":"greater","left":1,"right":2}
        ]),
        &[0],
        vec![named("result-kind","1",unit),named("result-kind","2",unit)],
    )?;
    let policy = s.notice_policy(None)?;
    let length = s.put(
        Kind::Occurrence,
        json!({"station":"A","marks":[2,9],"unit":"m"}),
        vec![],
    )?;
    let query = |station: &str| {
        let limit = s.put(
            Kind::Occurrence,
            json!({"station":station,"ceiling":5,"unit":"m"}),
            vec![],
        )?;
        s.bound_query(
            rule,
            json!({"predicate":"reports","unit":"m"}),
            vec![link("length", length), link("limit", limit)],
            policy,
        )
    };
    let (q, duplicate, missing) = (query("B")?, query("A")?, query("")?);
    let first = s.db.snapshot_id("before", Default::default())?;
    unresolved(&s.db, first, &duplicate, Problem::Prerequisite)?;
    checked(&s.db, first, &missing, Unresolved)?;
    let (id, receipt) = s.db.assess_and_deposit(first, &q)?;
    assert_eq!(receipt.result, Some(Supported));
    let Some(ReceiptBranch::Calculation { calculation }) = receipt.branches.last() else {
        panic!()
    };
    assert_eq!(calculation.sources.len(), 2);
    // One rule, two indexed units and their quantity and dimension. Then
    // four steps, two identity slots, four reads and two normalizations.
    assert_eq!(calculation.operations, 5 + 4 + 2 + 4 + 2);
    let notice = s.withdraw(length, "recalibration")?;
    sign(&s.db, notice, SCOPE, "notice", 10)?;
    let after = s.db.snapshot_id("after", [first].into())?;
    let next = s.db.reassess(after, id, &[], None)?;
    assert_eq!(next.receipt.result, Some(Unresolved));
    assert!(next.receipt.applicable_notices.contains(&notice));
    let peer = Archive::memory()?;
    let latest = s.db.snapshot_id("archive", [after].into())?;
    peer.merge_head(&s.db, latest)?;
    let enclosing = peer.head(latest)?;
    for r in [id, next.id] {
        assert!(s.db.replay_local_assessment(r)?.matches);
        assert!(peer.replay_local_assessment(r).is_err());
        assert!(peer.replay_assessment(&enclosing, r)?.matches);
    }
    Ok(())
}

#[test]
fn over_budget_traces_still_distinguish_malformed_positions() -> Result<()> {
    let mut study = Study::new()?;
    let rule = study.observation_rule(json!([change("sample")]), &[], vec![])?;
    let policy = study.policy(None)?;
    for (last, problem) in [
        (json!(4), Problem::Budget.code()),
        (json!(1.5), "invalid days"),
    ] {
        let mut trace = vec![json!(5); 64];
        trace.push(last);
        let sample = study.put(
            Kind::Occurrence,
            json!({"days":trace,"unit":"days"}),
            vec![],
        )?;
        let mut q = study.bound_query(
            rule,
            json!({"predicate":"reports","threshold":2,"unit":"days"}),
            vec![link("sample", sample)],
            policy,
        )?;
        q.budget = 64;
        let head = study.db.snapshot_id("over budget", Default::default())?;
        let r = checked(&study.db, head, &q, Standing::Unresolved)?;
        support::assert_check(&r, |c| c.test == "argument warrant" && c.basis == problem);
    }
    Ok(())
}

#[test]
fn distinct_operand_lists_obey_the_recipient_arity() -> Result<()> {
    use naome_protocol::science::{Permissions, ScienceLimits};
    let mut study = Study::new()?;
    let names = ["a", "b", "c"];
    let all =
        |role: &str| json!({"op":"observe","test":"all","role":role,"field":"unit","value":"days"});
    let rule = study.observation_rule(
        json!([all("a"), all("b"), all("c"),
           {"op":"observe","test":"distinct","roles":names}]),
        &[0, 1, 2],
        vec![],
    )?;
    let inputs = names
        .iter()
        .map(|&name| Ok(link(name, study.diary(name, 0, 3)?)))
        .collect::<Result<Vec<_>>>()?;
    for arity in [3, 2] {
        let policy = study.grants(Permissions {
            limits: ScienceLimits {
                arity,
                ..Default::default()
            },
            ..Default::default()
        })?;
        let query =
            study.bound_query(rule, json!({"predicate":"reports"}), inputs.clone(), policy)?;
        let head = study
            .db
            .snapshot_id("distinct operands", Default::default())?;
        if arity == 3 {
            checked(&study.db, head, &query, Standing::Supported)?;
        } else {
            unresolved(&study.db, head, &query, Problem::InvalidDefinition(rule))?;
        }
    }
    Ok(())
}

#[test]
fn a_missing_identity_cannot_rescue_a_known_duplicate() -> Result<()> {
    let mut study = Study::new()?;
    let rule = study.observation_rule(
        json!([
            change("left"),change("right"),change("third"),
            {"op":"observe","test":"distinct","roles":["left","right","third"],"key":"person"},
            {"op":"and","left":0,"right":1},{"op":"and","left":4,"right":2}
        ]),
        &[3],
        vec![],
    )?;
    let a = study.diary("A", 1, 5)?;
    let missing = study.diary("", 1, 5)?;
    for (second, unmet) in [
        (study.diary("B", 1, 5)?, false),
        (study.diary("A", 2, 5)?, true),
        (missing, true),
    ] {
        let inputs = vec![
            link("left", a),
            link("right", second),
            link("third", missing),
        ];
        let r = study.reports(rule, inputs, &[])?;
        assert_eq!(r.result, Some(Standing::Unresolved));
        assert_eq!(json!(r.branches[3])["missing"], 1);
        support::assert_task(&r, |k| k.code == "check" && k.inputs.contains(&missing));
        assert_eq!(
            r.open_tasks
                .keys()
                .any(|k| k.code == Problem::Prerequisite.code()),
            unmet
        );
    }
    Ok(())
}

#[test]
fn a_distinctness_requirement_checks_the_actual_operands_even_with_a_different_roster() -> Result<()>
{
    let mut study = Study::new()?;
    let by_record = json!({"op":"observe","test":"distinct","roles":["left","right"]});
    let mut by_person = by_record.clone();
    by_person["key"] = json!("person");
    let people = study.observation_rule(changes(by_person), &[2], vec![])?;
    let records = study.observation_rule(changes(by_record), &[2], vec![])?;
    let a = study.diary("A", 1, 5)?;
    let copy = study.diary("A", 2, 5)?;
    let b = study.diary("B", 1, 5)?;
    let missing = study.diary(" ", 1, 5)?;
    let inputs = |right| {
        vec![
            link("left", a),
            link("right", right),
            link("roster", a),
            link("roster", b),
        ]
    };
    for (method, second, result, distinct) in [
        (people, b, Standing::Supported, 2),
        (people, study.diary("B", 1, 7)?, Standing::Refuted, 2),
        (people, a, Standing::Unresolved, 1),
        (people, copy, Standing::Unresolved, 1),
        (people, missing, Standing::Unresolved, 1),
        (records, a, Standing::Unresolved, 1),
        (records, copy, Standing::Supported, 2),
    ] {
        let r = study.reports(method, inputs(second), &[])?;
        assert_eq!(r.result, Some(result), "{r:?}");
        assert_eq!(json!(r.branches[2])["distinct"], distinct);
        assert_eq!(
            json!(r.branches[2])["operands"],
            json!({"left":a,"right":second})
        );
        assert_eq!(
            json!(r.branches[2])["key"],
            json!((method == people).then_some("person"))
        );
        if second == missing {
            missing_identity(&r, missing);
        } else if result == Standing::Unresolved {
            support::assert_task(&r, |k| k.code == Problem::Prerequisite.code());
        } else {
            let cited: std::collections::BTreeSet<_> = r.argument_evidence[0]
                .sources
                .iter()
                .map(|s| s.source)
                .collect();
            assert_eq!(cited, [a, second].into());
        }
    }
    for (bindings, fixed) in [
        (inputs(b), vec![named("right", "other", b)]),
        (inputs(b), vec![link("right", copy)]),
        (vec![link("left", a)], vec![]),
        (
            vec![link("left", a), link("right", b), link("right", copy)],
            vec![],
        ),
    ] {
        let r = study.reports(people, bindings, &fixed)?;
        assert_eq!(r.result, Some(Standing::Unresolved), "{r:?}");
        support::assert_task(&r, |k| k.code == Problem::Invalid.code());
    }
    Ok(())
}

#[test]
fn identity_guards_bind_single_occurrences_even_without_numeric_measurements() -> Result<()> {
    let mut study = Study::new()?;
    let a = study.diary("A", 1, 5)?;
    let b = study.diary("B", 2, 6)?;
    let copy = study.diary("A", 3, 5)?;
    let mut steps = json!([
        {"op":"observe","test":"distinct","roles":["log","entry"],"key":"person"},
        {"op":"observe","test":"all","role":"log","field":"unit","value":"days"},
        {"op":"observe","test":"distinct","role":"entry","key":"person"},
        {"op":"and","left":1,"right":2}
    ]);
    let rule = study.observation_rule(steps.clone(), &[0], vec![])?;
    for (items, expected) in [
        (vec![b], Standing::Supported),
        (vec![copy], Standing::Unresolved),
        (vec![a, b], Standing::Unresolved),
    ] {
        let mut inputs = vec![link("log", a)];
        inputs.extend(items.into_iter().map(|id| link("entry", id)));
        let receipt = study.reports(rule, inputs, &[])?;
        assert_eq!(receipt.result, Some(expected), "{receipt:?}");
    }
    steps[2] = json!({"op":"observe","test":"present","role":"entry"});
    let invalid = study.observation_rule(steps, &[0], vec![])?;
    let r = study.reports(invalid, vec![link("log", a), link("entry", b)], &[])?;
    support::assert_task(&r, |k| {
        k.code == Problem::InvalidDefinition(invalid).code() && k.inputs.contains(&invalid)
    });
    Ok(())
}

#[test]
fn identity_guards_reject_unrelated_ambiguous_or_malformed_selections() -> Result<()> {
    let mut study = Study::new()?;
    let a = study.put(
        Kind::Occurrence,
        json!({"days":[8,5],"unit":"days","person":"A"}),
        vec![],
    )?;
    let b = study.put(
        Kind::Occurrence,
        json!({"days":[8,5],"unit":"days","person":"B"}),
        vec![],
    )?;
    let bindings = vec![link("left", a), link("right", a), link("other", b)];
    for fields in [
        json!({"roles":[]}),
        json!({"roles":["left"]}),
        json!({"roles":["left","left"]}),
        json!({"roles":["left","other"]}),
        json!({"roles":["right","claim"]}),
        json!({"roles":["right","reading"]}),
        json!({"roles":["left","right"],"key":null}),
        json!({"roles":["left","right"],"key":" "}),
        json!({"roles":["left","right"],"role":"other","key":"person"}),
        json!({"roles":["left","right"],"compare":{"equal":"required"}}),
        json!({"role":"left"}),
    ] {
        let mut test = fields;
        test["op"] = json!("observe");
        test["test"] = json!("distinct");
        let rule = study.observation_rule(changes(test), &[2], vec![])?;
        let receipt = study.reports(rule, bindings.clone(), &[])?;
        support::assert_task(&receipt, |k| {
            k.code == Problem::InvalidDefinition(rule).code() && k.inputs.contains(&rule)
        });
    }
    Ok(())
}

#[test]
fn a_plan_only_reopens_the_argument_that_depends_on_it() -> Result<()> {
    use crate::support::fixture::sign;
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let add = s.binary("add", qty, qty, qty)?;
    let rule = s.above(qty, unit, 3)?;
    let question = s.put(
        Kind::Question,
        json!({"question":"Does the sum exceed three?"}),
        vec![],
    )?;
    let plan = s.put(
        Kind::Plan,
        json!({"design":"paired reports"}),
        vec![link("question", question)],
    )?;
    let note = s.put(
        Kind::Occurrence,
        json!({"note":"Count one report per visit."}),
        vec![],
    )?;
    let first = s.put(
        Kind::Occurrence,
        json!({"value":[2,1]}),
        vec![
            link("unit", unit),
            link("source-input", s.source),
            link("question", question),
            link("context", note),
        ],
    )?;
    let second = s.number(unit, 2)?;
    let sum = s.put(
        Kind::Derivation,
        json!({}),
        vec![
            link("method", add),
            named("input", "a", first),
            named("input", "b", second),
            link("question", question),
        ],
    )?;
    let policy = s.notice_policy(None)?;
    let mut q = s.bound_query(
        rule,
        json!({"predicate":"reports"}),
        vec![named("input", "x", sum), link("plan", plan)],
        policy,
    )?;
    let other = s.application(q.target, rule, second)?;
    q.arguments.push(other)?;
    let before = s.db.snapshot_id("prior", Default::default())?;
    let calculation = s.db.compute(before, policy, sum, None, 1000)?;
    assert_eq!(calculation.sources.len(), 2);
    let (id, receipt) = s.db.assess_and_deposit(before, &q)?;
    assert_eq!(receipt.result, Some(Standing::Contested), "{receipt:?}");
    assert!(
        receipt
            .dependencies
            .is_superset(&[question, plan, note].into())
    );
    assert_eq!(receipt.argument_evidence[0].sources.len(), 2);
    let notice = s.withdraw(plan, "Design revised.")?;
    sign(&s.db, notice, SCOPE, "notice", 10)?;
    let next = s.db.snapshot("after", [before].into())?;
    let view = s.db.question(&next, question, 1000, None)?;
    assert!(!view.limited_coverage);
    for target in [plan, note, q.target, q.arguments[0], other, first, sum] {
        assert!(view.records.iter().any(|r| r.id == target), "{target}");
    }
    let after = s.db.reassess(next.id()?, id, &[], None)?;
    assert!(after.receipt.applicable_notices.contains(&notice));
    assert_eq!(after.receipt.result, Some(Standing::Refuted));
    assert_eq!(
        after.receipt.argument_evidence[0].result,
        Some(Standing::Unresolved)
    );
    assert_eq!(
        after.receipt.argument_evidence[1].result,
        Some(Standing::Refuted)
    );
    assert!(s.db.replay_local_assessment(id)?.matches);
    assert!(s.db.replay_local_assessment(after.id)?.matches);
    Ok(())
}

#[test]
fn context_links_preserve_the_typed_grammar_and_scope() -> Result<()> {
    let (s, _, unit) = Study::with_unit([1, 1])?;
    let question = s.put(Kind::Question, json!({}), vec![])?;
    let plan = s.put(Kind::Plan, json!({}), vec![link("question", question)])?;
    let another = s.put(Kind::Plan, json!({"design":"alternative"}), vec![])?;
    let denied =
        s.db.blob(br#"{"purposes":[],"version":1}"#, Id::blob(PUBLIC))?
            .id;
    let hidden = s.db.document(
        &Document::new(
            Kind::Plan,
            "sample",
            SCOPE,
            json!({"design":"private"}),
            vec![],
        )?,
        denied,
    )?;
    let outside = s.db.document(
        &Document::new(Kind::Plan, "elsewhere", SCOPE, json!({}), vec![])?,
        Id::blob(PUBLIC),
    )?;
    let policy = s.policy(None)?;
    for (extra, problem) in [
        (vec![link("plan", plan), link("question", question)], None),
        (vec![link("question", plan)], Some(Problem::Invalid)),
        (vec![link("plan", question)], Some(Problem::Invalid)),
        (vec![link("plan", outside)], Some(Problem::OutsideScope)),
        (
            vec![link("plan", hidden)],
            Some(Problem::Unavailable(hidden)),
        ),
        (
            vec![link("plan", plan), link("plan", another)],
            Some(Problem::Invalid),
        ),
        (vec![link("context", outside)], Some(Problem::OutsideScope)),
        (
            vec![named("plan", "unexpected", plan)],
            Some(Problem::Invalid),
        ),
        (vec![link("extra", plan)], Some(Problem::Invalid)),
        (vec![link("context", s.source)], Some(Problem::Invalid)),
    ] {
        let mut links = vec![link("unit", unit), link("source-input", s.source)];
        links.extend(extra);
        let value = s.put(Kind::Occurrence, json!({"value":[2,1]}), links)?;
        let head = s.db.snapshot_id("study", Default::default())?;
        let calculation = s.db.compute(head, policy, value, None, 1000);
        if let Some(reason) = problem {
            rejects(calculation, reason)?;
        } else {
            assert_eq!(calculation?.sources, [(value, s.source)].into());
        }
    }
    Ok(())
}

#[test]
fn an_unchecked_summary_cannot_substitute_for_original_evidence() -> Result<()> {
    let (mut s, quantity, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(quantity, unit, 100)?;
    let calibration = s.put(
        Kind::Calibration,
        json!({"unit":"um","bias":0,"mode":"axis","interval":[1,4]}),
        vec![],
    )?;
    let stability = s.put(Kind::Occurrence, json!({"stable":false}), vec![])?;
    let context = s.put(
        Kind::Occurrence,
        json!({"purpose":"backing documents"}),
        vec![
            link("calibration", calibration),
            link("stability", stability),
        ],
    )?;
    let summary =
        s.db.blob(br#"{"stable":true,"displacement":129}"#, s.access)?
            .id;
    let mut queries = Vec::new();
    let policy = s.policy(None)?;
    for (original, mut inputs) in [
        (
            context,
            vec![link("source-input", summary), link("context", context)],
        ),
        (
            stability,
            vec![link("source-input", summary), link("context", stability)],
        ),
        (stability, vec![link("source-input", stability)]),
        (calibration, vec![link("source-input", calibration)]),
    ] {
        inputs.push(link("unit", unit));
        let reading = s.put(Kind::Occurrence, json!({"value":129}), inputs)?;
        queries.push((original, s.query(rule, reading, policy)?));
    }
    // Moving the original from a copy to the proposition itself must not
    // dispense with checking the original.
    let copy = s.number(unit, 129)?;
    for (role, original) in [
        ("context", stability),
        ("source-input", stability),
        ("calibration", calibration),
    ] {
        let target = s.put(
            Kind::Claim,
            json!({"predicate":"margin"}),
            vec![link("science-rule", rule), link(role, original)],
        )?;
        let argument = s.application(target, rule, copy)?;
        queries.push((original, budgeted_query(target, policy, &[argument], 512)?));
    }
    let head = s.db.snapshot("unbound original", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head.id()?)?;
    for db in [&s.db, &peer] {
        for (original, q) in &queries {
            let r = checked(db, head.id()?, q, Standing::Unresolved)?;
            assert!(r.branches.is_empty());
            support::assert_task(&r, |k| {
                k.code == "unbound_scientific_evidence" && k.inputs.contains(original)
            });
        }
    }
    Ok(())
}

#[test]
fn checking_a_device_id_cannot_validate_a_contradictory_copy() -> Result<()> {
    let mut study = Study::new()?;
    let rule = study.observation_rule(
        json!([
            {"op":"observe","test":"all","role":"original","field":"device","value":"a"},
            {"op":"observe","test":"all","role":"summary","field":"stable","value":true}
        ]),
        &[0],
        vec![],
    )?;
    for (fields, copied, expected) in [
        (
            json!({"device":"a","stable":true}),
            true,
            Standing::Supported,
        ),
        (
            json!({"device":"a","stable":false}),
            false,
            Standing::Refuted,
        ),
        (
            json!({"device":"a","stable":false}),
            true,
            Standing::Unresolved,
        ),
        (json!({"device":"a"}), true, Standing::Unresolved),
    ] {
        let original = study.put(Kind::Occurrence, fields, vec![])?;
        let summary = study.put(
            Kind::Occurrence,
            json!({"stable":copied}),
            vec![link("source-input", original)],
        )?;
        let r = study.reports(
            rule,
            vec![link("summary", summary), link("original", original)],
            &[],
        )?;
        assert_eq!(r.result, Some(expected));
        if expected == Standing::Unresolved {
            support::assert_task(&r, |k| {
                k.code == "unbound_scientific_evidence" && k.inputs.contains(&original)
            });
        }
    }
    Ok(())
}

#[test]
fn a_count_checks_the_identity_through_intermediate_copies() -> Result<()> {
    let mut study = Study::new()?;
    let count = study.observation_rule(
        json!([{"op":"observe","test":"distinct","role":"entry","key":"person","compare":{"equal":"required"}}]),
        &[], vec![],
    )?;
    let a = study.diary("A", 1, 5)?;
    let b = study.diary("B", 2, 5)?;
    let copy = |name, source| {
        study.put(
            Kind::Occurrence,
            json!({"person":name}),
            vec![link("source-input", source)],
        )
    };
    for (name, expected) in [
        ("A", Standing::Supported),
        ("B", Standing::Unresolved),
        ("C", Standing::Unresolved),
    ] {
        let quoted = copy(name, copy(name, a)?)?;
        let r = study.reports(count, vec![link("entry", quoted), link("entry", b)], &[])?;
        assert_eq!(r.result, Some(expected));
        if expected == Standing::Unresolved {
            support::assert_task(&r, |k| {
                k.code == "unbound_scientific_evidence" && k.inputs.contains(&a)
            });
        }
    }
    Ok(())
}

#[test]
fn named_differences_check_the_original_behind_each_record() -> Result<()> {
    let mut study = Study::new()?;
    let difference = study.observation_rule(json!([change("sample")]), &[], vec![])?;
    let control = study.put(Kind::Occurrence, json!({"stable":false}), vec![])?;
    let sample = study.put(
        Kind::Occurrence,
        json!({"days":[8,1],"unit":"days","stable":true}),
        vec![link("source-input", control)],
    )?;
    let report = study.reports(difference, vec![link("sample", sample)], &[])?;
    assert_eq!(report.result, Some(Standing::Unresolved));
    support::assert_task(&report, |k| {
        k.code == "unbound_scientific_evidence" && k.inputs.contains(&control)
    });
    Ok(())
}

/// This rule, field name, unit and study are not part of the trial.
#[test]
fn the_recipient_runs_a_rule_for_each_admitted_replacement() -> Result<()> {
    use crate::support::fixture::{public_key, sign};
    let (mut s, _, unit) = Study::with_unit([1, 1])?;
    let rule = s.define(
        json!({"type":"rule","predicate":"margin","parameters":[],
        "steps":[
            {"op":"observe","test":"all","role":"control","field":"usable","value":true},
            {"op":"read","kind":"occurrence","role":"record","field":"extent"},
            {"op":"read","kind":"calibration","role":"calibration","field":"drift"},
            {"op":"subtract","left":1,"right":2},
            {"op":"read","kind":"claim","role":"claim","field":"minimum"},
            {"op":"greater","left":3,"right":4}
        ],"requires":[0]}),
        ["1", "2", "4"]
            .map(|i| named("result-kind", i, unit))
            .into(),
    )?;
    let cal = s.put(
        Kind::Calibration,
        json!({"unit":"m","mode":"cold","interval":[5,8],"drift":0}),
        vec![],
    )?;
    let v = s.put(
        Kind::Occurrence,
        json!({"unit":"m","extent":129}),
        vec![link("calibration", cal)],
    )?;
    let claim = s.put(
        Kind::Claim,
        json!({"unit":"m","minimum":100,"predicate":"margin"}),
        vec![link("evidence-rule", rule)],
    )?;
    let unusable = s.put(Kind::Occurrence, json!({"usable":false}), vec![])?;
    let asserted = s.put(
        Kind::Occurrence,
        json!({"usable":true}),
        vec![link("source-input", unusable)],
    )?;
    let claim_with_original = s.put(
        Kind::Claim,
        json!({"unit":"m","minimum":100,"predicate":"margin"}),
        vec![link("evidence-rule", rule), link("original", unusable)],
    )?;
    let arg = |claim, control| {
        s.put(
            Kind::Argument,
            json!({"method":"defined-rule","event":5}),
            vec![
                link("claim", claim),
                link("control", control),
                link("calibration", cal),
                link("record", v),
                link("science-rule", rule),
            ],
        )
    };
    let policy = |name, corrections, omit| {
        let mut p =
            naome_protocol::science::Permissions::default().document(name, &s.selected(omit))?;
        p.fields.insert(
            "keys".into(),
            json!({"calibration":corrections,"notice":[public_key(6)],"assessor":[public_key(5)]}),
        );
        s.db.document(&p, s.access)
    };
    let query = |arg: Id, p| assessment(claim, p, &[arg]);
    let grants = json!([public_key(1), public_key(2)]);
    let local = policy("issuer", grants.clone(), None)?;
    let reader = policy("recipient", grants.clone(), None)?;
    let first_only = policy("single lab", json!([public_key(1)]), None)?;
    let denied = policy("no rule", grants, Some(rule))?;
    let usable = s.put(Kind::Occurrence, json!({"usable":true}), vec![])?;
    let good = arg(claim, usable)?;
    let bad = arg(claim, unusable)?;
    let misleading = arg(claim, asserted)?;
    let omitted = arg(claim_with_original, usable)?;
    let head = |parent: Id| s.db.snapshot_id("new evidence", [parent].into());
    let original = s.db.snapshot_id("original", Default::default())?;
    for policy in [local, reader] {
        s.db.assess_and_deposit(original, &query(good, policy)?)?;
    }
    let correction = |drift, lab| {
        let proof = s.put(
            Kind::Occurrence,
            json!({"unit":"m","drift":drift}),
            vec![link("calibration", cal)],
        )?;
        let n = s.put(
            Kind::Notice,
            json!({"unit":"m","mode":"cold","interval":[5,5],"drift":drift}),
            vec![link("calibration", cal), link("evidence", proof)],
        )?;
        sign(&s.db, n, SCOPE, "calibration", lab)?;
        Ok::<_, anyhow::Error>((n, proof))
    };
    correction(200, 7)?;
    let untrusted = head(original)?;
    let (plus, proof) = correction(40, 1)?;
    let corrected = head(untrusted)?;
    let (minus, _) = correction(-1, 2)?;
    let conflict = head(corrected)?;
    let old = s.db.assess_and_deposit(conflict, &query(good, local)?)?.0;
    sign(&s.db, old, SCOPE, "assessor", 5)?;
    let forward = s.put(
        Kind::Argument,
        json!({"method":"delegated"}),
        vec![link("claim", claim), link("receipt", old)],
    )?;
    let signed = head(conflict)?;
    let withdrawal = s.withdraw(proof, "lost control")?;
    sign(&s.db, withdrawal, SCOPE, "notice", 6)?;
    let current = head(signed)?;
    let peer = Archive::memory()?;
    for pinned in [original, untrusted, corrected, conflict, signed, current] {
        peer.merge_head(&s.db, pinned)?;
    }
    use Standing::*;
    for (db, policy) in [(&s.db, local), (&peer, reader)] {
        let q = query(good, policy)?;
        let (rid, initial) = db.assess_and_deposit(original, &q)?;
        assert_eq!(initial.result, Some(Supported));
        checked(db, untrusted, &q, Supported)?;
        unresolved(
            db,
            corrected,
            &query(good, denied)?,
            Problem::Unadmitted(rule),
        )?;
        unresolved(db, original, &query(bad, policy)?, Problem::Prerequisite)?;
        for q in [
            query(misleading, policy)?,
            crate::support::fixture::query(claim_with_original, policy, &[omitted])?,
        ] {
            unresolved(db, original, &q, Problem::UnboundEvidence(unusable))?;
        }
        let corrected_result = db.reassess(corrected, rid, &[], None)?;
        assert_eq!(corrected_result.receipt.result, Some(Refuted));
        assert!(corrected_result.receipt.dependencies.contains(&proof));
        for q in [&q, &query(forward, policy)?] {
            let competing = checked(db, signed, q, Contested)?;
            assert_eq!(competing.claim_standing(Some(plus))?, Refuted);
            assert_eq!(competing.claim_standing(Some(minus))?, Supported);
        }
        checked(db, conflict, &query(good, first_only)?, Refuted)?;
        checked(db, current, &query(good, first_only)?, Unresolved)?;
        checked(db, current, &q, Supported)?;
        checked(db, current, &query(forward, policy)?, Unresolved)?;
        assert!(db.replay_local_assessment(rid)?.matches);
    }
    Ok(())
}

#[test]
fn integer_constraints_apply_to_the_indexed_value_before_conversion() -> Result<()> {
    let (mut study, quantity, unit) = Study::with_unit([1, 2])?;
    let mut reader = |int64| {
        study.observation_rule(
            json!([{"op":"read","kind":"occurrence","role":"a","field":"x","index":1,
                      "convert":true,"int64":int64},{"op":"equal","left":0,"right":0}]),
            &[],
            vec![
                named("source-unit", "m", unit),
                named("result-kind", "0", quantity),
            ],
        )
    };
    let strict = reader(true)?;
    let unrestricted = reader(false)?;
    let policy = study.policy(None)?;
    for (n, integer) in [
        (json!(i64::MIN), true),
        (json!(i64::MAX), true),
        (json!(1), true),
        (json!(1.0), false),
        (json!([1, 1]), false),
        (json!(i64::MAX as u64 + 1), false),
        (json!(i128::from(i64::MIN) - 1), false),
    ] {
        let input = study.put(Kind::Occurrence, json!({"x":[null,n],"unit":"m"}), vec![])?;
        let query = |rule| {
            study.bound_query(
                rule,
                json!({"predicate":"reports"}),
                vec![link("a", input)],
                policy,
            )
        };
        let constrained = query(strict)?;
        let any = query(unrestricted)?;
        let head = study.db.snapshot_id("read width", Default::default())?;
        checked(&study.db, head, &any, Standing::Supported)?;
        if integer {
            checked(&study.db, head, &constrained, Standing::Supported)?;
        } else {
            unresolved(&study.db, head, &constrained, Problem::Invalid)?;
        }
    }
    Ok(())
}

#[test]
fn repeated_conversions_keep_exact_offsets_quantities_and_costs() -> Result<()> {
    let mut study = Study::new()?;
    let delta = study.quantity()?;
    let point = study.define(json!({"type":"point"}), vec![link("difference", delta)])?;
    let anchor = study.unit(point, [1, 1])?;
    let local = study.define(
        json!({"type":"unit","symbol":"local","factor":[2,3],"offset":[-1,3]}),
        vec![link("quantity", point)],
    )?;
    let step = study.define(
        json!({"type":"unit","symbol":"step","factor":1}),
        vec![link("quantity", delta)],
    )?;
    let rule = study.observation_rule(
        json!([
            {"op":"read","kind":"occurrence","role":"a","field":"x","convert":true},
            {"op":"read","kind":"occurrence","role":"b","field":"x","convert":true},
            {"op":"equal","left":0,"right":1}
        ]),
        &[],
        vec![
            named("source-unit", "local", local),
            named("source-unit", "m", anchor),
            named("source-unit", "step", step),
            named("result-kind", "0", point),
            named("result-kind", "1", point),
        ],
    )?;
    let policy = study.policy(None)?;
    let denied = study.policy(Some(local))?;
    let sample = |unit, x: Value| study.put(Kind::Occurrence, json!({"x":x,"unit":unit}), vec![]);
    let left = sample("m", json!([1, 3]))?;
    let query = |unit, x| {
        study.bound_query(
            rule,
            json!({"predicate":"reports"}),
            vec![link("a", left), link("b", sample(unit, x)?)],
            policy,
        )
    };
    let same = query("local", json!(1))?;
    let near = query("local", json!([i128::MAX - 1, i128::MAX]))?;
    let wrong = query("step", json!([1, 3]))?;
    let missing = query("other", json!([1, 3]))?;
    let head = study
        .db
        .snapshot_id("exact coordinates", Default::default())?;
    let receipt = checked(&study.db, head, &same, Standing::Supported)?;
    let [ReceiptBranch::Calculation { calculation }] = &receipt.branches[..] else {
        panic!()
    };
    assert_eq!(calculation.sources.len(), 2);
    let mut limited = same.clone();
    limited.budget = calculation.operations;
    checked(&study.db, head, &limited, Standing::Supported)?;
    limited.budget -= 1;
    unresolved(&study.db, head, &limited, Problem::Budget)?;
    unresolved(
        &study.db,
        head,
        &Query {
            policy: denied,
            ..same
        },
        Problem::Unadmitted(local),
    )?;
    unresolved(&study.db, head, &wrong, Problem::Incompatible)?;
    unresolved(&study.db, head, &missing, Problem::UnsupportedUnit)?;
    unresolved(&study.db, head, &near, Problem::Arithmetic)?;
    let repeated = |extra| {
        study.bound_query(
            rule,
            json!({"predicate":"reports"}),
            vec![
                link("a", left),
                named("a", "page", extra),
                link("b", sample("local", json!(1))?),
            ],
            policy,
        )
    };
    let qualified = repeated(left)?;
    let ambiguous = repeated(sample("m", json!(1))?)?;
    let head = study
        .db
        .snapshot_id("distinct read targets", [head].into())?;
    let again = checked(&study.db, head, &qualified, Standing::Supported)?;
    let [
        ReceiptBranch::Calculation {
            calculation: second,
        },
    ] = &again.branches[..]
    else {
        panic!()
    };
    assert_eq!(second.operations, calculation.operations);
    assert_eq!(
        second.sources,
        calculation
            .sources
            .iter()
            .map(|&(_, source)| (qualified.arguments[0], source))
            .collect()
    );
    unresolved(&study.db, head, &ambiguous, Problem::Invalid)?;
    Ok(())
}

#[test]
fn asymmetric_ranges_and_a_forecast_are_independent_of_calibration() -> Result<()> {
    use naome_protocol::evaluation::Status;
    let (mut s, quantity, unit) = Study::with_unit([1, 100])?;
    let series = s.sequence(quantity)?;
    let mut endpoint = |shift: i64| {
        s.program(
            &[("x", quantity)],
            json!({"type":"method","steps":[
                {"op":"input","name":"x"},{"op":"constant","value":shift},
                {"op":"add","left":0,"right":1}
            ]}),
            vec![named("unit", "1", unit), link("result-type", quantity)],
        )
    };
    let low = endpoint(-2)?;
    let high = endpoint(4)?;
    let mut definition = json!({"type":"rule","predicate":"margin","parameters":[],"steps":[
        {"op":"ranges","role":"sample","field":"maximum","minimum":2,"args":[]},
        {"op":"at","sequence":0,"index":0},
        {"op":"at","sequence":0,"index":2},
        {"op":"constant","value":100},
        {"op":"greater","left":1,"right":3},
        {"op":"score","input":4},
        {"op":"greater","left":2,"right":3}
    ]});
    let links = vec![
        named("result-kind", "0", series),
        link("range-unit", unit),
        link("lower", low),
        link("upper", high),
        named("unit", "3", unit),
    ];
    let rule = s.define(definition.clone(), links.clone())?;
    definition["steps"][0]["distinct"] = Value::Null;
    let null_guard = s.define(definition, links)?;
    let observation = |maximum: Value, u| {
        s.put(
            Kind::Occurrence,
            json!({"maximum":maximum,"unit":u}),
            vec![],
        )
    };
    let a = observation(json!(102), "m")?;
    let b = observation(json!(106), "m")?;
    let off_grid = observation(json!([213, 2]), "m")?;
    let wrong = observation(json!(106), "cm")?;
    let policy = s.policy(None)?;
    let denied = s.policy(Some(low))?;
    let query = |other, score_only| {
        let target = s.put(
            Kind::Claim,
            json!({"predicate":"margin","score_only":score_only,"unit":"m"}),
            vec![link("evidence-rule", rule)],
        )?;
        let argument = s.rule_argument(vec![
            link("claim", target),
            link("science-rule", rule),
            link("sample", a),
            link("sample", other),
        ])?;
        budgeted_query(target, policy, &[argument], 512)
    };
    let ordinary = query(b, false)?;
    let score = query(b, true)?;
    let fractional = query(off_grid, false)?;
    let mismatch = query(wrong, false)?;
    let qualified = |rule, ids: &[Id]| {
        s.bound_query(
            rule,
            json!({"predicate":"margin","unit":"m"}),
            ids.iter()
                .enumerate()
                .map(|(i, &id)| named("sample", i.to_string(), id))
                .collect(),
            policy,
        )
    };
    let one_reading = qualified(rule, &[b, b])?;
    let two_readings = qualified(rule, &[b, a, b])?;
    let weakened = qualified(null_guard, &[a, b])?;
    let view =
        s.db.snapshot("two independent limits", Default::default())?;
    let peer = Archive::memory()?;
    let head = peer.merge_head(&s.db, view.id()?)?;
    for db in [&s.db, &peer] {
        let r = checked(db, head, &ordinary, Standing::Supported)?;
        unresolved(db, head, &weakened, Problem::InvalidDefinition(null_guard))?;
        unresolved(db, head, &one_reading, Problem::Prerequisite)?;
        let aliases = checked(db, head, &two_readings, Standing::Supported)?;
        assert_eq!(
            json!(aliases.branches[0])["intervals"],
            json!([[104, 110], [100, 106]])
        );
        assert_eq!(aliases.argument_evidence[0].sources.len(), 2);
        let branch = json!(r.branches[0]);
        assert_eq!(branch["joint"], json!([104, 106]));
        assert_eq!(branch["hull"], json!([100, 110]));
        assert_eq!(branch["calibration"], Value::Null);
        assert_eq!(r.branches[0].score(), Some(Status::Fail));
        let (id, forecast) = db.assess_and_deposit(head, &score)?;
        assert_eq!(forecast.result, None);
        assert_eq!(forecast.argument_evidence[0].result, None);
        assert_eq!(forecast.branches[0].score(), Some(Status::Fail));
        assert!(db.replay_local_assessment(id)?.matches);
        unresolved(db, head, &fractional, Problem::Incompatible)?;
        unresolved(db, head, &mismatch, Problem::OutsideScope)?;
        unresolved(
            db,
            head,
            &Query {
                policy: denied,
                ..ordinary.clone()
            },
            Problem::Unadmitted(low),
        )?;
    }
    Ok(())
}

#[test]
fn an_extra_binding_never_removes_the_source_of_a_checked_operand() -> Result<()> {
    let (mut s, _, unit) = Study::with_unit([1, 1])?;
    let rule = s.define(
        json!({"type":"rule","predicate":"margin","parameters":[],"steps":[
            {"op":"read","kind":"occurrence","role":"sample","field":"extent"},
            {"op":"constant","value":100},{"op":"greater","left":0,"right":1}
        ]}),
        vec![named("result-kind", "0", unit), named("unit", "1", unit)],
    )?;
    let policy = s.notice_policy(None)?;
    let bytes = b"measured extent";
    let source = Id::blob(bytes);
    let sample = s.put(
        Kind::Occurrence,
        json!({"extent":129,"unit":"m"}),
        vec![link("source-input", source)],
    )?;
    let query = |extra| {
        let mut inputs = vec![link("sample", sample)];
        if let Some(role) = extra {
            inputs.push(link(role, sample));
        }
        s.bound_query(rule, json!({"predicate":"margin"}), inputs, policy)
    };
    let queries = [query(None)?, query(Some("reading"))?, query(Some("other"))?];
    let missing = s.db.snapshot("missing source", Default::default())?;
    s.db.blob(bytes, s.access)?;
    let complete = s.db.snapshot("source recovered", [missing.id()?].into())?;
    checked(&s.db, complete.id()?, &queries[0], Standing::Supported)?;
    let withdrawal = s.withdraw(source, "source was mistranscribed")?;
    crate::support::fixture::sign(&s.db, withdrawal, SCOPE, "notice", 10)?;
    let revoked =
        s.db.snapshot("signed withdrawal", [complete.id()?].into())?;
    let impact = s.db.impact(&revoked, withdrawal, 1000, Some(policy))?;
    for q in &queries {
        let current = naome_protocol::evaluation::assess(&s.db, &revoked, q)?;
        assert_eq!(current.result, Some(Standing::Unresolved));
        assert_eq!(current.applicable_notices, [withdrawal].into());
        assert!(current.frontier.is_empty() && current.dependencies.contains(&source));
        assert!(impact.by_kind["argument"].contains(&q.arguments[0]));
    }
    checked(&s.db, complete.id()?, &queries[0], Standing::Supported)?;
    s.db.withdraw(source)?;
    for head in [&missing, &complete] {
        for q in &queries {
            let (r, coverage) = naome_protocol::evaluation::assess_with_coverage(&s.db, head, q)?;
            assert_eq!(r.result, Some(Standing::Unresolved), "{q:?}");
            assert_eq!(r.frontier, [source].into());
            assert_eq!(coverage.unavailable_input, r.frontier);
        }
    }
    Ok(())
}

#[test]
fn scoped_impact_recovers_operands_above_the_default_arity() -> Result<()> {
    let mut study = Study::new()?;
    let names = (0..33).map(|i| format!("role{i}")).collect::<Vec<_>>();
    let steps = names
        .iter()
        .map(|name| json!({"op":"observe","test":"all","role":name,"field":"valid","value":true}))
        .collect::<Vec<_>>();
    let rule = study.define(
        json!({"type":"rule","predicate":"consistent","parameters":[],
        "recorded": names, "requires": (0..32).collect::<Vec<_>>(), "steps":steps}),
        vec![],
    )?;
    let mut policy = naome_protocol::science::Permissions {
        limits: naome_protocol::science::ScienceLimits {
            arity: 33,
            ..Default::default()
        },
        ..Default::default()
    }
    .document("reader", &study.definitions)?;
    policy.fields.insert(
        "keys".into(),
        json!({"notice":[crate::support::fixture::public_key(10)]}),
    );
    let policy = study.db.document(&policy, study.access)?;
    let case = |event| {
        let value = study.put(
            Kind::Occurrence,
            json!({"valid":true,"event":event}),
            vec![naome_protocol::profile::measurement_profile()],
        )?;
        study.bound_query(
            rule,
            json!({"predicate":"consistent"}),
            names.iter().map(|name| link(name, value)).collect(),
            policy,
        )
    };
    let current = case(1)?;
    let affected = case(2)?;
    let notice = study.put(
        Kind::Notice,
        json!({"action":"withdraw","interval":[2,2],"reason":"misread"}),
        vec![link("target", rule)],
    )?;
    crate::support::fixture::sign(&study.db, notice, SCOPE, "notice", 10)?;
    let head = study.db.snapshot_id("wide rule", Default::default())?;
    checked(&study.db, head, &current, Standing::Supported)?;
    checked(&study.db, head, &affected, Standing::Unresolved)?;
    let impact = study.db.impact(head, notice, 1000, Some(policy))?;
    assert!(impact.by_kind["argument"].contains(&affected.arguments[0]));
    assert!(!impact.by_kind["argument"].contains(&current.arguments[0]));
    Ok(())
}

#[test]
fn scoped_withdrawals_follow_all_observations_regardless_of_operand_name() -> Result<()> {
    for role in ["reading", "reference", "outcome"] {
        let mut s = Study::new()?;
        let rule = s.define(
            json!({"type":"rule","predicate":"consistent","parameters":[],"steps":[
                {"op":"observe","test":"all","role":"sample","field":"valid","value":true},
                {"op":"observe","test":"all","role":role,"field":"valid","value":true},
                {"op":"and","left":0,"right":1}
            ]}),
            vec![],
        )?;
        let policy = s.notice_policy(None)?;
        let source = s.db.blob(b"original", s.access)?.id;
        let make = |event, mut inputs: Vec<_>| {
            inputs.push(naome_protocol::profile::measurement_profile());
            s.put(
                Kind::Occurrence,
                json!({"valid":true,"mode":"axis","event":event}),
                inputs,
            )
        };
        let control = make(1, vec![])?;
        let query = |event| {
            let sample = make(event, vec![link("source-input", source)])?;
            s.bound_query(
                rule,
                json!({"predicate":"consistent"}),
                vec![link("sample", sample), link(role, control)],
                policy,
            )
        };
        let mixed = query(2)?;
        let disjoint = query(1)?;
        let before = s.db.snapshot_id("observations", Default::default())?;
        let (receipt, original) = s.db.assess_and_deposit(before, &mixed)?;
        assert_eq!(original.result, Some(Standing::Supported));
        let notice = s.put(
            Kind::Notice,
            json!({"action":"withdraw","interval":[2,2],"reason":"misread"}),
            vec![link("target", source)],
        )?;
        crate::support::fixture::sign(&s.db, notice, SCOPE, "notice", 10)?;
        let after = s.db.snapshot_id("scoped withdrawal", [before].into())?;
        let impact = s.db.impact(after, notice, 1000, Some(policy))?;
        assert!(impact.by_kind["argument"].contains(&mixed.arguments[0]));
        assert!(!impact.by_kind["argument"].contains(&disjoint.arguments[0]));
        checked(&s.db, after, &mixed, Standing::Unresolved)?;
        checked(&s.db, after, &disjoint, Standing::Supported)?;
        assert!(s.db.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}

#[test]
fn a_rule_can_compare_documented_fields_without_weakening_another_use() -> Result<()> {
    let (mut s, _, unit) = Study::with_unit([1, 1])?;
    let mut rule = |recorded: Value| {
        s.define(
            json!({"type":"rule","predicate":"increased","parameters":[],
                "recorded":recorded,"steps":[
                    {"op":"read","kind":"occurrence","role":"start","field":"ticks","index":0},
                    {"op":"read","kind":"occurrence","role":"end","field":"ticks","index":1},
                    {"op":"greater","left":1,"right":0}]}),
            vec![
                named("result-kind", "0", unit),
                named("result-kind", "1", unit),
            ],
        )
    };
    let both = rule(json!(["start", "end"]))?;
    let mixed = rule(json!(["start"]))?;
    let unused = rule(json!(["absent"]))?;
    let duplicate = rule(json!(["start", "start"]))?;
    let policy = s.policy(None)?;
    let refused = s.policy(Some(both))?;
    let source = Id::blob(b"report not yet available");
    let measurement = |ticks| {
        s.put(
            Kind::Occurrence,
            json!({"ticks":ticks,"unit":"m"}),
            vec![link("source-input", source)],
        )
    };
    let increasing = measurement([10, 15])?;
    let decreasing = measurement([15, 10])?;
    let extra = s.put(Kind::Plan, json!({}), vec![link("input", increasing)])?;
    let query = |rule, id, assumption: Option<Id>| {
        let mut inputs = vec![link("start", id), link("end", id)];
        if let Some(record) = assumption {
            inputs.push(link("assumption", record));
        }
        s.bound_query(rule, json!({"predicate":"increased"}), inputs, policy)
    };
    let positive = query(both, increasing, None)?;
    let negative = query(both, decreasing, None)?;
    let required = [
        query(mixed, increasing, None)?,
        query(both, increasing, Some(increasing))?,
        query(both, increasing, Some(extra))?,
        query(unused, increasing, None)?,
        query(duplicate, increasing, None)?,
        Query {
            policy: refused,
            ..positive.clone()
        },
    ];
    let head = s.db.snapshot("documented fields", Default::default())?;
    for (q, expected) in [
        (&positive, Standing::Supported),
        (&negative, Standing::Refuted),
    ] {
        let r = naome_protocol::evaluation::assess(&s.db, &head, q)?;
        assert_eq!(r.result, Some(expected));
        assert!(r.frontier.is_empty());
    }
    for q in &required {
        let r = naome_protocol::evaluation::assess(&s.db, &head, q)?;
        assert_eq!(r.result, Some(Standing::Unresolved));
        assert_eq!(r.frontier, [source].into());
    }
    s.db.blob(b"report not yet available", s.access)?;
    let covered = s.db.snapshot_id("report recovered", [head.id()?].into())?;
    for q in &required[..3] {
        checked(&s.db, covered, q, Standing::Supported)?;
    }
    for (q, id) in required[3..5].iter().zip([unused, duplicate]) {
        unresolved(&s.db, covered, q, Problem::InvalidDefinition(id))?;
    }
    unresolved(&s.db, covered, &required[5], Problem::Unadmitted(both))?;
    Ok(())
}

#[test]
fn presence_and_an_alias_cannot_substitute_for_a_checked_read() -> Result<()> {
    let mut study = Study::new()?;
    let reading = study.diary("Ada", 1, 13)?;
    let define = |s: &mut Study, recorded: Value| {
        s.define(
            json!({"type":"rule","predicate":"reports","parameters":[],
            "recorded":recorded,"requires":[1],"steps":[
                {"op":"observe","test":"all","role":"sample","field":"copy","value":1},
                {"op":"observe","test":"present","role":"reading"},
                {"op":"and","left":0,"right":1}
            ]}),
            vec![],
        )
    };
    let checked = define(&mut study, json!(["sample"]))?;
    let unchecked = define(&mut study, json!(["reading"]))?;
    let obsolete = study.observation_rule(
        json!([{
            "op":"observe","test":"difference","field":"days","unit":"unit",
            "matching":[],"compare":{"above":"threshold"}
        }]),
        &[],
        vec![],
    )?;
    let policy = study.policy(None)?;
    for (rule, error) in [
        (checked, Problem::UnboundEvidence(reading)),
        (unchecked, Problem::InvalidDefinition(unchecked)),
        (obsolete, Problem::InvalidDefinition(obsolete)),
    ] {
        let query = study.bound_query(
            rule,
            json!({"predicate":"reports","unit":"days","threshold":2}),
            vec![link("sample", reading), link("reading", reading)],
            policy,
        )?;
        let head = study.db.snapshot_id("binding only", Default::default())?;
        unresolved(&study.db, head, &query, error)?;
    }
    Ok(())
}

#[test]
fn an_operand_cannot_hide_a_calibration_or_supply_an_unread_alias() -> Result<()> {
    let (mut s, _, unit) = Study::with_unit([1, 1])?;
    let rule = s.define(
        json!({"type":"rule","predicate":"margin","parameters":[],"steps":[
            {"op":"read","kind":"occurrence","role":"sample","field":"extent"},
            {"op":"constant","value":100},{"op":"greater","left":0,"right":1}
        ]}),
        vec![named("result-kind", "0", unit), named("unit", "1", unit)],
    )?;
    let cal = s.put(
        Kind::Calibration,
        json!({"mode":"axis","interval":[1,2],"unit":"m","shift":40}),
        vec![],
    )?;
    let target = s.put(
        Kind::Claim,
        json!({"predicate":"margin"}),
        vec![link("evidence-rule", rule)],
    )?;
    let policy = s.policy(None)?;
    for (has_calibration, extra_role) in [(true, false), (false, true), (false, false)] {
        let sample = s.put(
            Kind::Occurrence,
            json!({"extent":129,"unit":"m"}),
            if has_calibration {
                vec![link("calibration", cal)]
            } else {
                vec![]
            },
        )?;
        let mut edges = vec![
            link("claim", target),
            link("science-rule", rule),
            link("sample", sample),
        ];
        if extra_role {
            edges.push(link("control", sample));
        }
        let arg = s.rule_argument(edges)?;
        let q = budgeted_query(target, policy, &[arg], 512)?;
        let head = s.db.snapshot_id("binding", Default::default())?;
        if has_calibration || extra_role {
            unresolved(
                &s.db,
                head,
                &q,
                Problem::UnboundEvidence(if has_calibration { cal } else { sample }),
            )?;
        } else {
            checked(&s.db, head, &q, Standing::Supported)?;
        }
    }
    Ok(())
}

#[test]
fn copies_must_match_their_typed_original_after_unit_conversion() -> Result<()> {
    let (mut s, length, unit) = Study::with_unit([1, 1])?;
    let scale = s.unit(length, [1000, 1])?;
    let rule = s.above(length, unit, 100)?;
    let policy = s.policy(None)?;
    let original = s.number(unit, 89)?;
    let copy = |value| {
        s.put(
            Kind::Occurrence,
            json!({"value":[value,1000]}),
            vec![
                link("unit", scale),
                link("source-input", original),
                link("context", original),
            ],
        )
    };
    let good = copy(89)?;
    let bad = copy(129)?;
    let question = s.query(rule, good, policy)?;
    let incorrect = s.query(rule, bad, policy)?;
    let denied = s.query(rule, good, s.policy(Some(unit))?)?;
    let head = s.db.snapshot("two scales", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head.id()?)?;
    for db in [&s.db, &peer] {
        let r = checked(db, head.id()?, &question, Standing::Refuted)?;
        assert_eq!(r.argument_evidence[0].sources.len(), 2);
        unresolved(db, head.id()?, &incorrect, Problem::SourceMismatch(bad))?;
        unresolved(db, head.id()?, &denied, Problem::Unadmitted(unit))?;
    }
    Ok(())
}

#[test]
fn a_registered_score_is_data_for_named_interpretations_and_never_a_vote() -> Result<()> {
    use naome_protocol::science::Permissions;
    let mut study = Study::new()?;
    let labels = study.define(
        json!({"type":"vocabulary","terms":["pass","fail","unknown","not_applicable"]}),
        vec![],
    )?;
    let method = study.program(
        &[("rating", labels)],
        json!({"type":"method","steps":[{"op":"input","name":"rating"}]}),
        vec![link("result-type", labels)],
    )?;
    let observed = json!({"op":"observe","test":"distinct","role":"sample","key":"station","compare":{"equal":"required"}});
    let rated = study.observation_rule(json!([observed,{"op":"score","input":0}]), &[], vec![])?;
    let plain = study.observation_rule(json!([observed]), &[], vec![])?;
    for (station, required, rule, only, expected) in [
        ("A", 1, rated, true, Some("pass")),
        ("A", 0, rated, true, Some("fail")),
        ("", 1, rated, true, Some("unknown")),
        ("A", 1, plain, false, Some("not_applicable")),
        ("A", 1, plain, true, None),
    ] {
        let sample = study.put(Kind::Occurrence, json!({"station":station}), vec![])?;
        let mut query = study.bound_query(
            rule,
            json!({"predicate":"reports","required":required,"score_only":only}),
            vec![link("sample", sample)],
            study.policy(None)?,
        )?;
        let interpretation = study.put(
            Kind::Derivation,
            json!({"facts":{"rating":["score","field"]}}),
            vec![
                link("method", method),
                named("argument", "field", query.arguments[0]),
            ],
        )?;
        query.policy = study.grants(Permissions {
            interpretations: vec![("replication".into(), interpretation)],
            ..Default::default()
        })?;
        let primary = study.grants(Permissions {
            judgment: Some(interpretation),
            ..Default::default()
        })?;
        let head = study.db.snapshot_id("scores as data", Default::default())?;
        let (id, receipt) = study.db.assess_and_deposit(head, &query)?;
        assert_eq!(receipt.result, (!only).then_some(Standing::Supported));
        assert_eq!(receipt.argument_evidence[0].result, receipt.result);
        let reading = receipt.interpretations["replication"].issued();
        assert_eq!(
            reading.map(|s| s.facts["rating"].as_str()),
            expected,
            "{receipt:?}"
        );
        if let Some(s) = reading {
            assert_eq!(json!(s.calculation.value)["term"], expected.unwrap());
        } else {
            support::assert_task(&receipt, |k| {
                k.criterion.as_deref()
                    == Some(Problem::UncheckedArgument(query.arguments[0]).code())
            });
        }
        assert!(study.db.replay_local_assessment(id)?.matches);
        if only {
            query.policy = primary;
            let (id, invalid) = study.db.assess_and_deposit(head, &query)?;
            assert!(
                !invalid.horizon_complete && invalid.judgment.as_ref().unwrap().issued().is_none()
            );
            assert!(study.db.replay_local_assessment(id)?.matches);
        }
    }
    Ok(())
}

#[test]
fn disputed_measurements_leave_a_projected_score_open_with_both_sources() -> Result<()> {
    use crate::support::fixture::{bar, notice, seed};
    use naome_protocol::evaluation::Status;
    let mut study = Study::new()?;
    let f = seed(&study.db)?;
    let mut q = f.queries[0].clone();
    let labels = study.define_for("*", json!({"type":"text","allow_empty":false}), vec![])?;
    let method = study.define_for(
        "*",
        json!({"type":"method","parameters":["status"],"steps":[{"op":"input","name":"status"}]}),
        vec![
            named("parameter", "status", labels),
            link("result-type", labels),
        ],
    )?;
    let derived = bar(
        &study.db,
        Kind::Derivation,
        json!({"facts":{"status":["score","field"]}}),
        vec![
            named("argument", "field", q.arguments[0]),
            link("method", method),
        ],
    )?;
    let mut policy = study.db.read(f.s0, f.policy, "read")?;
    policy.inputs.extend([
        link("synthesis", derived),
        link("admit-definition", labels),
        link("admit-definition", method),
    ]);
    q.policy = study.db.document(&policy, study.access)?;
    let mut previous = f.published;
    let mut ids = vec![];
    for (correction, expected) in [
        (None, "pass"),
        (Some((80, 1)), "fail"),
        (Some((0, 2)), "unknown"),
    ] {
        if let Some((bias, issuer)) = correction {
            notice(&study.db, f.calibration, bias, issuer)?;
        }
        let head = study.db.snapshot_id("fieldwork", [previous].into())?;
        let (id, r) = study.db.assess_and_deposit(head, &q)?;
        assert!(r.result.is_none() && r.horizon_complete);
        assert_eq!(
            r.synthesis.as_ref().expect("checked score").facts["status"],
            expected
        );
        if expected == "unknown" {
            let mut rows = r
                .branches
                .iter()
                .filter_map(|b| b.score())
                .collect::<Vec<_>>();
            rows.sort_by_key(|s| s.as_str());
            assert_eq!(rows, [Status::Fail, Status::Pass]);
            assert_eq!(r.applicable_notices.len(), 2);
        }
        previous = head;
        ids.push(id);
    }
    let peer = Archive::memory()?;
    let bundle = study.db.snapshot_id("review", [previous].into())?;
    peer.merge_head(&study.db, bundle)?;
    for id in ids {
        assert!(peer.replay_assessment(&peer.head(bundle)?, id)?.matches);
    }
    Ok(())
}

#[test]
fn recording_a_score_never_asserts_a_fact_or_fulfils_a_missing_condition() -> Result<()> {
    use naome_protocol::evaluation::Status;
    let mut study = Study::new()?;
    let item = study.put(Kind::Occurrence, json!({"complete":false}), vec![])?;
    let records = vec![link("record", item)];
    let observed =
        json!({"op":"observe","test":"all","role":"record","field":"complete","value":true});
    let score = json!({"op":"score","input":0});
    let only = study.observation_rule(json!([observed, score]), &[], vec![])?;
    let report = study.reports(only, records.clone(), &[])?;
    assert_eq!(report.result, Some(Standing::Unresolved));
    assert_eq!(report.branches[0].score(), Some(Status::Fail));
    assert_eq!(report.branches[0].standing(), Some(Standing::Unresolved));
    let missing = json!({"op":"observe","test":"distinct","role":"record","key":"person","compare":{"equal":"required"}});
    let criterion = study.observation_rule(
        json!([observed,score,missing,{"op":"not","input":0}]),
        &[2],
        vec![],
    )?;
    let report = study.reports(criterion, records.clone(), &[])?;
    assert_eq!(report.result, Some(Standing::Unresolved));
    assert!(
        report
            .branches
            .iter()
            .filter_map(ReceiptBranch::score)
            .eq([Status::Unknown])
    );
    for (steps, requires) in [
        (json!([observed,score,{"op":"not","input":1}]), vec![]),
        (json!([observed,score,{"op":"not","input":0}]), vec![1]),
        (json!([observed, score, score]), vec![]),
    ] {
        let invalid = study.observation_rule(steps, &requires, vec![])?;
        let report = study.reports(invalid, records.clone(), &[])?;
        assert_eq!(report.result, Some(Standing::Unresolved));
        support::assert_task(&report, |k| {
            k.code == Problem::InvalidDefinition(invalid).code()
        });
    }
    Ok(())
}

#[test]
fn interval_endpoints_are_integers_in_both_standalone_and_nested_values() -> Result<()> {
    use naome_protocol::evaluation::MeasurementInterval;
    let pair = json!([i128::MIN, i128::MAX]);
    let nested = |hull| json!({"mode":"axis","event":0,"hull":hull,"score":"pass"});
    let branch = nested(pair);
    let read = serde_json::from_slice::<ReceiptBranch>(&serde_json::to_vec(&branch)?)?;
    assert_eq!(json!(read), branch);
    for value in [
        json!({"$serde_json::private::Number":"42"}),
        json!("42"),
        json!(42.0),
        json!(i128::MAX as u128 + 1),
    ] {
        let v = json!([1, value]);
        assert!(serde_json::from_slice::<MeasurementInterval>(&serde_json::to_vec(&v)?).is_err());
        assert!(serde_json::from_slice::<ReceiptBranch>(&serde_json::to_vec(&nested(v))?).is_err());
    }
    Ok(())
}

#[test]
#[cfg(feature = "cli")]
fn grading_forecast_scores_keeps_the_open_alternatives() -> Result<()> {
    use naome_protocol::conformance::{Case, CaseReceipt, Cases, Submissions, SuiteKey, grade};
    use naome_protocol::evaluation::Status::{Fail, Pass, Unknown};
    let mut study = Study::new()?;
    let rule = study.observation_rule(
        json!([
            {"op":"observe","test":"all","role":"sample","field":"seen","value":true},
            {"op":"observe","test":"all","role":"sample","field":"positive","value":true},
            {"op":"not","input":1},
            {"op":"decide","when":0,"support":1,"refute":2},
            {"op":"score","input":3}
        ]),
        &[],
        vec![],
    )?;
    let policy = study.policy(None)?;
    let sample = |seen, positive| {
        let record = study.put(
            Kind::Occurrence,
            json!({"seen":seen,"positive":positive}),
            vec![],
        )?;
        study.bound_query(
            rule,
            json!({"predicate":"reports","score_only":true}),
            vec![link("sample", record)],
            policy,
        )
    };
    let examples = [
        sample(true, true)?,
        sample(false, true)?,
        sample(true, false)?,
    ];
    let head = study.db.snapshot_id("scores", Default::default())?;
    for (indices, verdict) in [
        (&[0][..], "pass"),
        (&[1][..], "unknown"),
        (&[2][..], "fail"),
        (&[2, 0][..], "fail+pass"),
        (&[0, 1][..], "pass+unknown"),
        (&[1, 2][..], "fail+unknown"),
        (&[0, 1, 2][..], "fail+pass+unknown"),
    ] {
        let args = indices
            .iter()
            .map(|&i: &usize| examples[i].arguments[0])
            .collect::<Vec<_>>();
        let query = assessment(examples[0].target, policy, &args)?;
        let (id, receipt) = study.db.assess_and_deposit(head, &query)?;
        assert!(study.db.replay_local_assessment(id)?.matches);
        assert!(receipt.horizon_complete && receipt.result.is_none());
        let scores = indices
            .iter()
            .map(|&i| [Pass, Unknown, Fail][i])
            .collect::<Vec<_>>();
        assert_eq!(
            receipt
                .branches
                .iter()
                .filter_map(ReceiptBranch::score)
                .collect::<Vec<_>>(),
            scores
        );
        let mut arguments = Vec::new();
        let mut checks = Vec::new();
        for (i, p) in receipt.argument_evidence.iter().enumerate() {
            arguments.push(
                json!({"id":args[i],"method":"defined-rule","basis":"computed","result":null,
                "source_required":false,"sources":p.sources,"uncited_required_tests":[],
                "applicable_notices":[],"reviews":[]}),
            );
            checks.push(
                json!({"argument":args[i],"test":"forecast score","status":scores[i],"inputs":[],
                    "branches":receipt.branches[p.branches.clone()]}),
            );
        }
        let mut expected = json!({"sample":{"head":head,"verdict":verdict,"tasks":[],"checks":checks,"arguments":arguments,"visible_notices":[],"notice_classifications":{}}});
        let cases = Cases::try_from([(
            "sample".into(),
            Case {
                archive: "study.nao".into(),
                family: "forecast".into(),
                head,
                query: query.clone(),
            },
        )])?;
        let reports = Submissions::try_from([(
            "sample".into(),
            CaseReceipt {
                head,
                query,
                receipt,
            },
        )])?;
        let key = |v: &Value| serde_json::from_slice::<SuiteKey>(&serde_json::to_vec(v)?);
        let good = grade(&cases, &key(&expected)?, &reports)?;
        assert_eq!(good.correct, 1, "{verdict} {:?}", good.evidence_failures);
        if scores.len() > 1 {
            expected["sample"]["verdict"] = json!("unknown");
            let wrong = grade(&cases, &key(&expected)?, &reports)?;
            assert!(wrong.other_disagreements.contains("sample"));
            assert_eq!(wrong.differences["sample"].1, verdict);
        }
        expected["sample"]["verdict"] = json!("unknown+pass");
        assert!(grade(&cases, &key(&expected)?, &reports).is_err());
    }
    Ok(())
}

#[test]
fn nonlinear_ranges_use_the_local_context_and_each_admitted_calibration() -> Result<()> {
    use support::fixture::sign;

    let mut s = Study::new()?;
    let length = s.quantity()?;
    let cm = s.define(
        json!({"type":"unit","symbol":"cm","factor":[1,100]}),
        vec![link("quantity", length)],
    )?;
    let square = s.define(
        json!({"type":"dimension","powers":[2]}),
        vec![named("factor", "0", s.definitions[0])],
    )?;
    let area = s.define(json!({"type":"quantity"}), vec![link("dimension", square)])?;
    let sequence = s.sequence(length)?;
    // The sensor returns a length. Model a quadratic response with a zero
    // adjustment and uncertainty for each channel, sharing one calibrated span.
    let mut endpoint = |op| {
        s.program(
            &[
                ("raw", length),
                ("zero", length),
                ("radius", length),
                ("span", length),
            ],
            json!({"type":"method","steps":[
            {"op":"input","name":"raw"},{"op":"input","name":"zero"},
            {"op":"add","left":0,"right":1},{"op":"multiply","left":2,"right":2},
            {"op":"input","name":"span"},{"op":"divide","left":3,"right":4},
            {"op":"input","name":"radius"},{"op":op,"left":5,"right":6}]}),
            vec![
                link("result-type", length),
                named("result-kind", "3", area),
                named("result-kind", "5", length),
            ],
        )
    };
    let low = endpoint("subtract")?;
    let high = endpoint("add")?;
    let mut model = |context| {
        s.define(
        json!({"type":"rule","predicate":"focus","parameters":[],"steps":[
            {"op":"read","kind":"calibration","role":"calibration","field":"span"},
            {"op":"ranges","role":"channel","field":"raw","context":context,"distinct":"name","minimum":2,"args":[0]},
            {"op":"at","sequence":1,"index":0},{"op":"constant","value":150},
            {"op":"greater","left":2,"right":3}]}),
        vec![named("result-kind","0",cm),named("result-kind","1",sequence),
            named("unit","3",cm),link("lower",low),link("upper",high),link("range-unit",cm)]
    )
    };
    let rule = model(json!(["zero", "radius"]))?;
    let swapped = model(json!(["radius", "zero"]))?;
    let profile = s.signed_policy(None, "calibration", 4)?;
    let denied = s.signed_policy(Some(high), "calibration", 4)?;
    let cal = s.put(
        Kind::Calibration,
        json!({"unit":"cm","span":200,"mode":"fine","interval":[2,6]}),
        vec![],
    )?;
    let channel = |name, raw, zero, radius, event, unit| {
        s.put(Kind::Occurrence,
        json!({"name":name,"raw":raw,"zero":zero,"radius":radius,"unit":unit,"mode":"fine","event":event}),
        vec![link("calibration",cal)])
    };
    let a = channel("A", 200, json!(0), json!([3, 100]), 6, "cm")?;
    let b = channel("B", 220, json!([-1, 5]), json!([1, 20]), 6, "cm")?;
    let query = |rule, other, event, policy| {
        let target = s.put(
            Kind::Claim,
            json!({"predicate":"focus","unit":"cm","event":event,"mode":"fine"}),
            vec![link("evidence-rule", rule)],
        )?;
        let arg = s.put(
            Kind::Argument,
            json!({"method":"defined-rule","event":event}),
            vec![
                link("claim", target),
                link("science-rule", rule),
                link("calibration", cal),
                link("channel", a),
                link("channel", other),
            ],
        )?;
        assessment(target, policy, &[arg])
    };
    let q = query(rule, b, 6, profile)?;
    let invalid = [
        query(swapped, b, 6, profile)?,
        query(rule, b, 7, profile)?,
        query(rule, b, 6, denied)?,
        query(
            rule,
            channel("B", 220, json!(null), json!([1, 20]), 6, "cm")?,
            6,
            profile,
        )?,
        query(
            rule,
            channel("B", 220, json!([-1, 5]), json!([-1, 20]), 6, "cm")?,
            6,
            profile,
        )?,
        query(
            rule,
            channel("B", 220, json!([-1, 5]), json!([1, 1000]), 6, "cm")?,
            6,
            profile,
        )?,
        query(
            rule,
            channel("B", 220, json!([-1, 5]), json!([1, 20]), 5, "cm")?,
            6,
            profile,
        )?,
        query(
            rule,
            channel("B", 220, json!([-1, 5]), json!([1, 20]), 6, "m")?,
            6,
            profile,
        )?,
    ];
    let initial =
        s.db.snapshot_id("end of calibration window", Default::default())?;
    for case in invalid {
        checked(&s.db, initial, &case, Standing::Unresolved)?;
    }
    let (id, original) = s.db.assess_and_deposit(initial, &q)?;
    assert_eq!(
        original.result,
        Some(Standing::Supported),
        "{:?}",
        original.open_tasks
    );
    // Independent integer calculation in cm, including instrument-specific offsets.
    let expected = |span| {
        [[200, 0, 3], [220, -20, 5]].map(|[raw, zero, error]| {
            let center = (raw + zero) * (raw + zero) / span;
            [center - error, center + error]
        })
    };
    let row = json!(original.branches[0]);
    assert_eq!(row["intervals"], json!(expected(200)));
    assert_eq!(row["hull"], json!([195, 205]));
    assert_eq!(row["joint"], json!([197, 203]));
    let correct = |span| {
        let fields = json!({"unit":"cm","mode":"fine","interval":[6,6],"span":span});
        let lab = s.put(
            Kind::Occurrence,
            fields.clone(),
            vec![link("calibration", cal)],
        )?;
        let notice = s.put(
            Kind::Notice,
            fields,
            vec![link("calibration", cal), link("evidence", lab)],
        )?;
        sign(&s.db, notice, SCOPE, "calibration", 4)?;
        Ok::<_, anyhow::Error>(notice)
    };
    let change = correct(400)?;
    let new = s.db.snapshot_id("recalibrated", [initial].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, new)?;
    let updated = peer.reassess(new, id, &[], None)?;
    assert_eq!(updated.receipt.result, Some(Standing::Refuted));
    let revised = json!(updated.receipt.branches[0]);
    assert_eq!(revised["notice"], json!(change));
    assert_eq!(revised["intervals"], json!(expected(400)));
    assert_eq!(revised["hull"], json!([95, 105]));
    assert_eq!(revised["joint"], json!([97, 103]));
    assert!(peer.replay_assessment(&peer.head(new)?, id)?.matches);
    assert!(peer.replay_local_assessment(updated.id)?.matches);
    correct(0)?;
    let broken = s.db.snapshot_id("unusable span", [new].into())?;
    unresolved(&s.db, broken, &q, Problem::Arithmetic)?;
    Ok(())
}
