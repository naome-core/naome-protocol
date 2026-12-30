//! Exercise a choice of questions under an agent's own rule. The observable
//! outcome and the report of the cost are different records.
use super::{adaptation::WORK, *};
use naome_protocol::investigation::{ResearchResult, ResearchState, ResearchStep};
use support::fixture::{public_key, sign};

fn decide(strategy: Id, x: Id, previous: Option<Id>) -> ResearchStep {
    ResearchStep::Strategize {
        strategy,
        inputs: [("x".into(), x)].into(),
        previous,
    }
}

fn report(s: &Study, decision: Id, value: Id, spent: Value) -> Result<ResearchStep> {
    let observation = s.put(
        Kind::Occurrence,
        json!({"spent":spent}),
        vec![link("decision", decision), link("source-input", value)],
    )?;
    Ok(ResearchStep::Observe {
        decision,
        observation,
    })
}

#[test]
fn a_strategy_selects_new_questions_without_replenishing_its_budget() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let cautious = s.above(qty, unit, 10)?;
    let sensitive = s.above(qty, unit, 2)?;
    let mission = s.put(
        Kind::Question,
        json!({"objective":"locate and investigate divergence"}),
        vec![],
    )?;
    let propose = |objective: &str, action: &str, reads: u64| -> Result<_> {
        let q = s.put(Kind::Question, json!({"objective":objective}), vec![])?;
        let p = s.put(
            Kind::Plan,
            json!({"objective":objective,"action":action,"limits":{"reads":reads,"samples":1}}),
            vec![link("question", q)],
        )?;
        Ok((q, p))
    };
    let (a, probe) = propose(
        "does drift occur at the boundary?",
        "seek counterexample",
        1,
    )?;
    let (b, retry) = propose(
        "does the second instrument agree?",
        "request replication",
        2,
    )?;
    let strategy =
        |revision: Option<(Id, Id)>, frozen: bool, reads: u64, stop: bool| -> Result<_> {
            let mut fields =
                json!({"version":"first","frozen":frozen,"limits":{"reads":reads,"samples":2}});
            let mut links = vec![
                link("question", mission),
                named("alternative", "false", probe),
            ];
            let rule = if let Some((prior, evidence)) = revision {
                fields["version"] = json!("second");
                fields["revision_reason"] =
                    json!("a discrepancy smaller than ten warrants a second instrument");
                links.extend([
                    link("previous-version", prior),
                    link("revision-evidence", evidence),
                ]);
                sensitive
            } else {
                cautious
            };
            links.push(link("method", rule));
            if stop {
                fields["stop"] = json!("true")
            } else {
                links.push(named("alternative", "true", retry))
            }
            s.put(Kind::Plan, fields, links)
        };
    let first = strategy(None, false, 3, false)?;
    let fixed = strategy(None, true, 3, false)?;
    let policy = s.receive(Default::default(), json!({"notice":[public_key(9)]}))?;
    let peer =
        s.db.science_policy("second laboratory", &s.definitions, s.access)?;
    let restricted = s.policy(Some(sensitive))?;
    let x = s.number(unit, 1)?;
    let pin = s.db.snapshot_id("prior", Default::default())?;
    let run = |head, step: &ResearchStep| s.db.investigate(head, policy, step, WORK);
    let initial = decide(first, x, None);
    let (_, choice) = rounds::transfer(&s.db, pin, policy, &initial, WORK)?;
    let frozen = run(pin, &decide(fixed, x, None))?.events[0].id;
    let first_id = choice.events[0].id;
    assert!(
        matches!(choice.events[0].finding,ResearchResult::Assigned {question,plan,exploratory:false,..} if (question,plan)==(a,probe))
    );
    let missing = run(pin, &decide(first, Id::blob(b"missing"), None))?;
    assert_eq!(missing.state, ResearchState::NeedEvidence);
    assert!(missing.events.is_empty());
    rounds::blocked(
        &s.db,
        pin,
        policy,
        &decide(first, Id::blob(b"missing"), None),
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(&s.db, pin, policy, &initial, 1, None)?;
    let signal = s.number(unit, 4)?;
    let valid = report(&s, first_id, signal, json!({"reads":1,"samples":1}))?;
    let frozen_report = report(&s, frozen, signal, json!({"reads":1,"samples":1}))?;
    let wrong = report(&s, first_id, signal, json!({"reads":2,"samples":1}))?;
    let omitted = report(&s, first_id, signal, json!({"reads":1}))?;
    let head = s.db.snapshot_id("costs", [pin].into())?;
    assert!(run(head, &wrong).is_err());
    assert!(run(head, &omitted).is_err());
    let prior = run(head, &valid)?.events[1].id;
    let control = run(head, &frozen_report)?.events[1].id;
    let changed = strategy(Some((first, prior)), false, 3, false)?;
    let terminate = strategy(Some((first, prior)), true, 3, true)?;
    let reset = strategy(Some((first, prior)), false, 4, false)?;
    let unlinked = strategy(Some((first, control)), false, 3, false)?;
    let breach = strategy(Some((fixed, control)), false, 3, false)?;
    let head = s.db.snapshot_id("revised", [head].into())?;
    for (plan, input, parent) in [
        (changed, signal, None),
        (changed, x, Some(prior)),
        (changed, signal, Some(first_id)),
        (breach, signal, Some(control)),
        (reset, signal, Some(prior)),
        (unlinked, signal, Some(prior)),
    ] {
        assert!(run(head, &decide(plan, input, parent)).is_err())
    }
    let end = run(head, &decide(terminate, signal, Some(prior)))?;
    assert_eq!(end.state, ResearchState::Stopped);
    assert!(
        matches!(&end.events[2].finding,ResearchResult::Halted{remaining,exploratory:true,..} if remaining["reads"]==2)
    );
    let same = run(head, &decide(fixed, signal, Some(control)))?;
    assert!(
        matches!(same.events[2].finding,ResearchResult::Assigned{plan,exploratory:false,..} if plan == probe)
    );
    let revised = decide(changed, signal, Some(prior));
    assert!(s.db.investigate(head, restricted, &revised, WORK).is_err());
    let (after, selected) = rounds::transfer(&s.db, head, policy, &revised, WORK)?;
    assert!(
        matches!(&selected.events[2].finding,ResearchResult::Assigned{question,plan,available,exploratory:true,..}
        if *question==b && *plan==retry && available["reads"]==2)
    );
    let decision = selected.events[2].id;
    let result = s.number(unit, 2)?;
    let last = report(&s, decision, result, json!({"reads":2,"samples":1}))?;
    let sent = s.db.snapshot_id("replication", [after].into())?;
    let (complete, history) = rounds::transfer(&s.db, sent, policy, &last, WORK)?;
    assert_eq!(history.state, ResearchState::Stopped);
    assert_eq!(history.events.len(), 4);
    assert_eq!(history, s.db.revisit(complete, peer, decision, WORK)?);
    let id = history.events[3].id;
    assert!(run(complete, &decide(changed, result, Some(id))).is_err());
    assert!(s.db.revisit(complete, peer, id, 2).is_err());
    let notice = s.withdraw(signal, "incorrect scale")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let corrected = s.db.snapshot_id("correction", [complete].into())?;
    let reopened = s.db.revisit(corrected, policy, id, WORK)?;
    assert_eq!(reopened.state, ResearchState::Reassess);
    assert_eq!(reopened.notices, [notice].into());
    assert_eq!(s.db.revisit(complete, policy, id, WORK)?, history);
    let receiver = Archive::memory()?;
    receiver.merge_head(&s.db, complete)?;
    assert_eq!(receiver.revisit(complete, peer, id, WORK)?, history);
    receiver.withdraw(Id::blob(b"4"))?;
    let open = receiver.revisit(complete, peer, id, WORK)?;
    assert_eq!(open.state, ResearchState::NeedEvidence);
    assert!(open.events.is_empty() && open.notices.is_empty());
    Ok(())
}

#[test]
fn the_strategy_context_reserves_a_document_but_not_an_unrelated_quantity() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let schema = s.define(json!({"type":"json"}), vec![])?;
    let rule = |name| {
        json!({"type":"rule","steps":[
        {"op":"input","name":name},{"op":"equal","left":0,"right":0} ]})
    };
    let numeric = s.program(&[("context", qty)], rule("context"), vec![])?;
    let document = s.program(&[("context", schema)], rule("context"), vec![])?;
    let value = s.number(unit, 4)?;
    let substitute = s.typed_reading(
        schema,
        s.source,
        json!({"value":{"available":{"hours":80}}}),
    )?;
    let question = s.put(
        Kind::Question,
        json!({"objective":"count contexts by layer"}),
        vec![],
    )?;
    let plan = s.put(
        Kind::Plan,
        json!({"objective":"count contexts by layer","limits":{"hours":1}}),
        vec![link("question", question)],
    )?;
    let contract = |method| {
        s.put(
            Kind::Plan,
            json!({"limits":{"hours":2},"version":"a","frozen":false}),
            vec![
                link("method", method),
                link("question", question),
                named("alternative", "true", plan),
            ],
        )
    };
    let policy = s.policy(None)?;
    let independent = s.policy(Some(numeric))?;
    let number = contract(numeric)?;
    let built_in = contract(document)?;
    let head = s.db.snapshot_id("fieldwork", Default::default())?;
    let step = |strategy, input: Option<Id>| ResearchStep::Strategize {
        strategy,
        previous: None,
        inputs: input.map(|id| ("context".into(), id)).into_iter().collect(),
    };
    for choice in [step(built_in, None), step(number, Some(value))] {
        let (_, trial) = rounds::transfer(&s.db, head, policy, &choice, WORK)?;
        assert!(
            matches!(&trial.events[0].finding,ResearchResult::Assigned{available,limits,..} if available["hours"]==2 && limits["hours"]==1)
        );
    }
    rounds::blocked(
        &s.db,
        head,
        policy,
        &step(number, None),
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(
        &s.db,
        head,
        independent,
        &step(number, Some(value)),
        WORK,
        None,
    )?;
    rounds::blocked(
        &s.db,
        head,
        policy,
        &step(built_in, Some(substitute)),
        WORK,
        None,
    )
}
