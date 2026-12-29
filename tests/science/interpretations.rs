//! Each selected method sees the same evidence, including conflicting and open contributions.
use super::*;
use crate::support::fixture::{fixture_key, sign};
use naome_protocol::science::{Judgment, Permissions};

#[test]
fn a_primary_judgment_and_independent_readings_survive_transfer_and_separate_challenges()
-> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let question = s.put(
        Kind::Question,
        json!({"title":"Does the sample qualify?"}),
        vec![],
    )?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"qualifies"}),
        vec![link("question", question)],
    )?;
    let sample = s.number(unit, 4)?;
    let weak = s.above(qty, unit, 3)?;
    let strong = s.above(qty, unit, 5)?;
    let a = s.application(claim, weak, sample)?;
    let b = s.application(claim, strong, sample)?;
    let kind = s.datatype(
        json!({"supported":[],"refuted":[],"unresolved":[],"defer":[],"yes":[],"no":[]}),
    )?;
    let mut method = |value: Value| {
        s.define(json!({"type":"evaluator","parameters":["a","b"],"cases":[{"when":["left","right"],"then":value}]}),
            vec![named("parameter","a",kind),named("parameter","b",kind),link("result-type",kind)])
    };
    let first = method(json!("left"))?;
    let second = method(json!("right"))?;
    let undecided = method(json!(["defer"]))?;
    let interpret = |method, fact| {
        s.put(
            Kind::Derivation,
            json!({"facts":{"a":[fact,"first"],"b":[fact,"second"]},"explanation":{"mode":fact}}),
            vec![
                link("method", method),
                named("argument", "first", a),
                named("argument", "second", b),
            ],
        )
    };
    let positive = interpret(first, "standing")?;
    let negative = interpret(second, "standing")?;
    let pending = interpret(undecided, "standing")?;
    let diagnostic = interpret(second, "checked")?;
    let policy = |primary, secondary, interpretations, omitted, arguments| {
        let mut policy = Permissions {
            judgment: primary,
            synthesis: secondary,
            interpretations,
            arguments,
            ..Default::default()
        }
        .document("reader", &s.selected(omitted))?;
        let key = hex::encode(fixture_key(8).verifying_key().to_bytes());
        policy.fields.insert("keys".into(), json!({"notice":[key]}));
        s.db.document(&policy, s.access)
    };
    let extras = vec![
        ("cautious".to_owned(), pending),
        ("availability".to_owned(), diagnostic),
    ];
    let combined = |omit| {
        policy(
            Some(positive),
            Some(negative),
            extras.clone(),
            omit,
            vec![a, b],
        )
    };
    let all = combined(None)?;
    assert_eq!(
        all,
        policy(
            Some(positive),
            Some(negative),
            extras.iter().cloned().rev().collect(),
            None,
            vec![a, b]
        )?
    );
    let primary_withheld = combined(Some(first))?;
    let secondary_withheld = combined(Some(second))?;
    let named_withheld = combined(Some(undecided))?;
    let unchecked = policy(Some(positive), Some(diagnostic), vec![], None, vec![a])?;
    let ordinary = policy(None, Some(positive), extras, None, vec![a, b])?;
    let before = s.db.snapshot("combined", Default::default())?;
    let head = before.id()?;
    let q = |policy| assessment(claim, policy, &[a, b]);
    let (id, report) = s.db.assess_and_deposit(head, &q(all)?)?;
    assert_eq!(report.result, None);
    assert!(report.claim_standing(None).is_err());
    let tag =
        |v: &naome_protocol::science::Synthesis| json!(v.calculation.value)["constructor"].clone();
    assert_eq!(
        tag(report.judgment.as_ref().unwrap().issued().unwrap()),
        "supported"
    );
    assert_eq!(tag(report.synthesis.as_ref().unwrap()), "refuted");
    assert_eq!(
        tag(report.interpretations["cautious"].issued().unwrap()),
        "defer"
    );
    assert_eq!(
        tag(report.interpretations["availability"].issued().unwrap()),
        "yes"
    );
    assert!(
        report
            .open_tasks
            .keys()
            .any(|task| task.code == "adjudicate-conflict")
    );
    assert!(
        report
            .open_tasks
            .keys()
            .any(|task| task.code == "compare-interpretations"
                && task.inputs == [positive, negative, pending, diagnostic].into())
    );
    assert_eq!(
        report.argument_evidence[0].result,
        Some(Standing::Supported)
    );
    assert_eq!(report.argument_evidence[1].result, Some(Standing::Refuted));
    #[cfg(feature = "cli")]
    check_suite_limits(&s.db, head, &q(all)?, &report)?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    assert_eq!(peer.assess_and_deposit(head, &q(all)?)?, (id, report));
    assert!(peer.replay_local_assessment(id)?.matches);
    let reassess = |policy| -> Result<_> {
        let (id, r) = peer.assess_and_deposit(head, &q(policy)?)?;
        assert!(peer.replay_local_assessment(id)?.matches);
        assert!(r.result.is_none());
        Ok(r)
    };
    let r = reassess(primary_withheld)?;
    assert!(matches!(r.judgment, Some(Judgment::Open { .. })));
    assert_eq!(tag(r.synthesis.as_ref().unwrap()), "refuted");
    assert!(r.interpretations.values().all(|v| v.issued().is_some()));
    let r = reassess(secondary_withheld)?;
    assert!(r.judgment.unwrap().issued().is_some());
    assert!(r.synthesis.is_none());
    assert!(r.interpretations["availability"].issued().is_none());
    assert!(r.interpretations["cautious"].issued().is_some());
    let r = reassess(named_withheld)?;
    assert_eq!(r.interpretations["cautious"].derivation(), pending);
    assert!(matches!(
        r.interpretations["cautious"],
        Judgment::Open { .. }
    ));
    assert!(r.synthesis.is_some() && r.judgment.unwrap().issued().is_some());
    let r = reassess(unchecked)?;
    assert!(matches!(r.judgment, Some(Judgment::Open { .. })));
    assert_eq!(tag(r.synthesis.as_ref().unwrap()), "no");
    let r = checked(&peer, head, &q(ordinary)?, Standing::Contested)?;
    assert!(r.judgment.is_none() && r.interpretations.len() == 2);
    let notice = s.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"Revise the cautious method."}),
        vec![link("target", undecided)],
    )?;
    sign(&s.db, notice, SCOPE, "notice", 8)?;
    let after = s.db.snapshot("withdrawal", [head].into())?;
    let mut required = q(all)?;
    required.required_notices.push(notice);
    let known = naome_protocol::evaluation::assess(&s.db, &after, &required)?;
    assert!(known.horizon_complete && known.judgment.unwrap().issued().is_some());
    required
        .required_notices
        .push(Id::record(b"unavailable notice"));
    let incomplete = naome_protocol::evaluation::assess(&s.db, &after, &required)?;
    assert!(!incomplete.horizon_complete && incomplete.synthesis.is_none());
    assert!(incomplete.judgment.unwrap().issued().is_none());
    assert!(
        incomplete
            .interpretations
            .values()
            .all(|v| v.issued().is_none())
    );
    let successor = s.db.reassess(after.id()?, id, &[], None)?;
    let r = successor.receipt;
    assert!(r.horizon_complete && r.applicable_notices.contains(&notice));
    assert_eq!(tag(r.judgment.unwrap().issued().unwrap()), "supported");
    assert_eq!(tag(r.synthesis.as_ref().unwrap()), "refuted");
    assert!(r.interpretations["cautious"].issued().is_none());
    assert!(r.interpretations["availability"].issued().is_some());
    assert!(s.db.replay_local_assessment(id)?.matches);
    assert!(s.db.replay_local_assessment(successor.id)?.matches);
    let visible = s.db.snapshot("both", [after.id()?].into())?;
    let view = s.db.question_view(&visible, question, 1000)?;
    let record = view.records.iter().find(|r| r.id == successor.id).unwrap();
    assert_eq!(record.interpretations, r.interpretations);
    assert!(record.judgment.as_ref().unwrap().issued().is_some());
    assert_eq!(record.synthesis, r.synthesis);

    let missing = Id::record(b"unavailable extra");
    let additional = policy(
        Some(positive),
        Some(negative),
        vec![("missing".into(), missing)],
        None,
        vec![a, b],
    )?;
    let missing_primary = policy(Some(missing), Some(negative), vec![], None, vec![a, b])?;
    let horizon = s.db.snapshot("one missing input", [visible.id()?].into())?;
    let r = naome_protocol::evaluation::assess(&s.db, &horizon, &q(additional)?)?;
    assert!(r.horizon_complete && r.judgment.as_ref().unwrap().issued().is_some());
    assert_eq!(r.frontier, [missing].into());
    assert_eq!(r.synthesis_frontier[&missing], [missing].into());
    assert_eq!(tag(r.synthesis.as_ref().unwrap()), "refuted");
    assert!(r.interpretations["missing"].issued().is_none());
    let r = naome_protocol::evaluation::assess(&s.db, &horizon, &q(missing_primary)?)?;
    assert!(r.horizon_complete && r.judgment.unwrap().issued().is_none());
    assert_eq!(tag(r.synthesis.as_ref().unwrap()), "refuted");
    Ok(())
}

#[test]
fn duplicate_names_and_excess_selections_cannot_hide_a_choice() -> Result<()> {
    let id = Id::record(b"method");
    let valid = |entries| {
        Permissions {
            interpretations: entries,
            ..Default::default()
        }
        .document("reader", &[])
    };
    for invalid in [
        vec![("".into(), id)],
        vec![(" ".into(), id)],
        vec![("x".into(), Id::blob(b"input"))],
        vec![("x".into(), id), ("x".into(), Id::record(b"other"))],
    ] {
        assert!(valid(invalid).is_err());
    }
    let mut maximum = (0..naome_protocol::science::MAX_ITEMS)
        .map(|i| (i.to_string(), id))
        .collect::<Vec<_>>();
    valid(maximum.clone())?;
    maximum.push(("too many".into(), id));
    assert!(valid(maximum).is_err());
    Ok(())
}

#[test]
fn an_intermediate_measure_can_fill_two_slots_and_each_reference_is_checked() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let add = s.binary("add", qty, qty, qty)?;
    let left = s.number(unit, 2)?;
    let measure = s.derive(add, &[("a", left), ("b", left)])?;
    let rule = s.above(qty, unit, 0)?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"positive"}),
        vec![link("science-rule", rule)],
    )?;
    let a = s.application(claim, rule, measure)?;
    let b = s.application(claim, rule, left)?;
    let select = |target, second| {
        s.put(
            Kind::Derivation,
            json!({"all_arguments":true,"facts":{
                "a":["derived",a,"sum"],"b":["derived",second,"sum"]
            }}),
            vec![link("method", add), named("measure", "sum", target)],
        )
    };
    let ok = select(measure, a)?;
    let absent = select(measure, b)?;
    let wrong = select(left, a)?;
    let policy = |id| {
        s.grants(Permissions {
            synthesis: Some(id),
            ..Default::default()
        })
    };
    let valid = policy(ok)?;
    let changed = policy(absent)?;
    let replaced = policy(wrong)?;
    let head = s.db.snapshot_id("references", Default::default())?;
    let inspect = |ids: &[Id], policy| {
        checked(
            &s.db,
            head,
            &assessment(claim, policy, ids)?,
            Standing::Supported,
        )
    };
    let r = inspect(&[a], valid)?.synthesis.unwrap();
    assert_eq!(json!(r.calculation.value)["value"], json!([8, 1]));
    assert_eq!(r.facts["a"], r.facts["b"]);
    for (ids, policy) in [
        (&[a, b][..], changed),
        (&[a][..], replaced),
        (&[a, b][..], valid),
    ] {
        let r = inspect(ids, policy)?;
        assert!(r.synthesis.is_none());
        assert!(r.open_tasks.keys().any(|k| k.code == "synthesis"));
    }
    Ok(())
}

#[test]
fn series_can_use_a_vocabulary_and_a_named_method_can_report_absence_of_standing() -> Result<()> {
    let mut s = Study::new()?;
    let words = s.define(
        json!({"type":"vocabulary","terms":["no_standing","supported"]}),
        vec![],
    )?;
    let sequence = s.define(json!({"type":"sequence"}), vec![link("item-type", words)])?;
    let first = s.define(
        json!({"type":"method","parameters":["status"],"steps":[
            {"op":"input","name":"status"},{"op":"at","sequence":0,"index":0}
        ]}),
        vec![
            named("parameter", "status", sequence),
            link("result-type", words),
        ],
    )?;
    let item = s.put(
        Kind::Derivation,
        json!({"fact":"standing","explanation":["ordered by argument ID"]}),
        vec![],
    )?;
    let report = s.put(
        Kind::Derivation,
        json!({"all_arguments":true}),
        vec![link("method", first), named("series", "status", item)],
    )?;
    let amount = s.count()?;
    let unit = s.unit(amount, [1, 1])?;
    let copy = s.define(
        json!({"type":"method","parameters":["x"],"steps":[{"op":"input","name":"x"}]}),
        vec![named("parameter", "x", amount), link("result-type", amount)],
    )?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"size"}),
        vec![link("science-rule", copy)],
    )?;
    let a = s.application(claim, copy, s.number(unit, 2)?)?;
    let primary = s.put(
        Kind::Derivation,
        json!({"facts":{"x":["value","reading"]}}),
        vec![link("method", copy), named("argument", "reading", a)],
    )?;
    let policy = s.grants(Permissions {
        judgment: Some(primary),
        interpretations: vec![("status".into(), report)],
        ..Default::default()
    })?;
    let head = s.db.snapshot_id("typed", Default::default())?;
    let (id, r) =
        s.db.assess_and_deposit(head, &assessment(claim, policy, &[a])?)?;
    assert_eq!(r.result, None);
    assert_eq!(r.argument_evidence[0].result, None);
    assert!(r.open_tasks.is_empty(), "{:?}", r.open_tasks);
    assert_eq!(
        json!(r.judgment.unwrap().issued().unwrap().calculation.value)["value"],
        json!([2, 1])
    );
    assert_eq!(
        json!(
            r.interpretations["status"]
                .issued()
                .unwrap()
                .calculation
                .value
        )["term"],
        "no_standing"
    );
    assert!(s.db.replay_local_assessment(id)?.matches);
    Ok(())
}

#[test]
fn an_extra_interpretation_cannot_multiply_the_retained_term_budget() -> Result<()> {
    use naome_protocol::science::{MAX_ITEMS, MAX_RESULT_NODES, ScienceLimits};
    let mut s = Study::new()?;
    let t = s.datatype(json!({"branch":vec!["self";MAX_ITEMS-1],"leaf":[]}))?;
    let copy = s.define(
        json!({"type":"evaluator","parameters":["x"],"cases":[{"when":["x"],"then":"x"}]}),
        vec![named("parameter", "x", t), link("result-type", t)],
    )?;
    let mut term = vec![json!("branch")];
    term.extend(vec![json!(["leaf"]); MAX_ITEMS - 1]);
    let input = s.put(
        Kind::Occurrence,
        json!({"value":term}),
        vec![link("type", t), link("source-input", s.source)],
    )?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"shape"}),
        vec![link("science-rule", copy)],
    )?;
    let arg = s.application(claim, copy, input)?;
    let selected = s.put(
        Kind::Derivation,
        json!({"facts":{"x":["value","tree"]}}),
        vec![link("method", copy), named("argument", "tree", arg)],
    )?;
    let capacity = MAX_RESULT_NODES / MAX_ITEMS;
    let policy = s.grants(Permissions {
        limits: ScienceLimits {
            arity: MAX_ITEMS,
            ..Default::default()
        },
        judgment: Some(selected),
        interpretations: (1..=capacity)
            .map(|i| (format!("method-{i:04}"), selected))
            .collect(),
        ..Default::default()
    })?;
    let head = s.db.snapshot_id("expanded", Default::default())?;
    let (id, r) =
        s.db.assess_and_deposit(head, &budgeted_query(claim, policy, &[arg], 10_000)?)?;
    assert!(r.judgment.unwrap().issued().is_some());
    assert_eq!(
        r.interpretations
            .values()
            .filter(|v| v.issued().is_some())
            .count(),
        capacity - 1
    );
    assert!(
        r.interpretations
            .last_key_value()
            .unwrap()
            .1
            .issued()
            .is_none()
    );
    assert!(r.open_tasks.keys().any(|k| k.code=="synthesis" && k.criterion.as_deref()==Some(Problem::Limit.code())));
    assert!(s.db.replay_local_assessment(id)?.matches);
    Ok(())
}

#[cfg(feature = "cli")]
fn check_suite_limits(archive: &Archive, head: Id, q: &Query, receipt: &Receipt) -> Result<()> {
    let dir = tempfile::tempdir()?;
    archive.extract(
        head,
        dir.path().join("evidence.nao"),
        &Default::default(),
        Default::default(),
    )?;
    std::fs::write(
        dir.path().join("cases.json"),
        serde_json::to_vec(&json!({
            "trial":{"family":"proofs","archive":"evidence.nao","head":head,"query":q}
        }))?,
    )?;
    let run = |budget: usize| {
        std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
            .arg("suite")
            .arg(dir.path())
            .args(["--max-total-steps", &budget.to_string()])
            .output()
    };
    let steps = q.budget * (1 + q.arguments.len() + 4);
    let denied = run(steps - 1)?;
    let issue = support::cli::failure(&denied)?;
    assert_eq!(issue["code"], "suite_limit");
    assert_eq!(issue["limit"], "total_steps");
    assert!(
        issue["error"]
            .as_str()
            .unwrap()
            .contains("--max-total-steps")
    );
    let results = support::cli::data(&run(steps)?)?;
    assert_eq!(results["trial"]["receipt"], json!(receipt));
    Ok(())
}
