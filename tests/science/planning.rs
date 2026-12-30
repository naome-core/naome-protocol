use super::*;

#[test]
fn generate_experiments_from_observations_across_archives() -> Result<()> {
    use naome_protocol::investigation::ProposalRequest;
    let mut study = Study::new()?;
    let raw = study.bytes()?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let observed = study.number(unit, 4)?;
    let other_reading = study.number(unit, 7)?;
    let objective = "reduce uncertainty";
    let question = study.put(
        Kind::Question,
        json!({"objective":objective,"region":"left"}),
        vec![],
    )?;
    let args = [("question", raw), ("observation", count)];
    let template = br#"[
        {"action_type":"scan","costs":{"samples":2},"position":[0,1]},
        {"action_type":"repeat","costs":{"samples":1},"position":[1,1]}
    ]"#;
    let digit = template.iter().position(|&b| b == b'0').unwrap();
    // Read the numerator of the last parameter. The question frame has variable length.
    let generator = study.returning(
        &args,
        Some(raw),
        template,
        &format!(
            "
        i32.const {digit}
        local.get $ptr local.get $len i32.add i32.const 16 i32.sub i32.load8_u
        i32.const 48 i32.add i32.store8"
        ),
    )?;
    let grants = study.permit(&[generator])?;
    let rejected = study.policy(None)?;
    let request = |observation| ProposalRequest {
        question,
        generator,
        inputs: [("observation".into(), observation)].into(),
        limit: 2,
        budget: 1000,
    };
    let snapshot = study.db.snapshot("generation", Default::default())?;
    let head = snapshot.id()?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, snapshot.id()?)?;
    let mut ids = Vec::new();
    for db in [&study.db, &peer] {
        assert_eq!(
            db.propose(head, rejected, &request(observed))
                .unwrap_err()
                .downcast::<Problem>()?,
            Problem::UnapprovedModule(generator)
        );
        let mut too_many = request(observed);
        too_many.limit = 1;
        assert_eq!(
            db.propose(head, grants, &too_many)
                .unwrap_err()
                .downcast::<Problem>()?,
            Problem::Limit
        );
        let generated = db.propose(head, grants, &request(observed))?;
        assert_eq!(generated, db.propose(head, grants, &request(observed))?);
        let alternative = db.propose(head, grants, &request(other_reading))?;
        assert_eq!(generated.proposals.len(), 2);
        let plans = db.snapshot("new plans", [head].into())?;
        let read = |id| db.read(&plans, id, "read");
        let trace = read(generated.generation)?;
        assert_eq!(trace.one("input")?, observed);
        assert_eq!(trace.one("generator")?, generator);
        assert_eq!(trace.one("snapshot")?, head);
        assert_eq!(trace.one("policy")?, grants);
        let plan = read(generated.proposals[0])?;
        assert_eq!(plan.fields["position"], json!([4, 1]));
        assert_eq!(
            read(alternative.proposals[0])?.fields["position"],
            json!([7, 1])
        );
        assert_eq!(plan.one("question")?, question);
        assert_eq!(plan.one("generated-by")?, generated.generation);
        assert!(db.read(&plans, generated.proposals[0], "audit").is_err());
        // A reauthor cannot turn a read-only generation into a grant for another purpose
        // by granting a new envelope broader rights than its cited inputs.
        let mut widened = plan.clone();
        widened.fields.insert("priority".into(), json!(5));
        let audit = support::audit_grant(db)?;
        let mut edited = trace.clone();
        edited.fields.remove("method");
        let reissued = db.document(&edited, audit)?;
        let id = db.document(&widened, audit)?;
        let original = db.document(&read(question)?, audit)?;
        let revised = db.snapshot("derived plans", [plans.id()?].into())?;
        assert_eq!(db.read(&revised, original, "audit")?, read(question)?);
        assert_eq!(db.read(&revised, id, "read")?, widened);
        assert!(db.read(&revised, id, "audit").is_err());
        let recipient = Archive::memory()?;
        let imported = recipient.merge_head(db, revised.id()?)?;
        assert_eq!(
            recipient.read(imported, original, "audit")?,
            read(question)?
        );
        assert_eq!(recipient.read(imported, id, "read")?, widened);
        assert!(recipient.read(imported, id, "audit").is_err());
        assert!(recipient.read(imported, reissued, "audit").is_err());
        ids.push((generated, trace.fields));
    }
    assert_eq!(ids[0], ids[1]);
    Ok(())
}

#[test]
fn generated_plans_are_untrusted_and_deposit_is_atomic() -> Result<()> {
    use naome_protocol::investigation::ProposalRequest;
    let mut s = Study::new()?;
    let raw = s.bytes()?;
    let programs = [
        r#"[{"action_type":"a","action_type":"b","costs":{}}]"#,
        r#"[{"action_type":"a","costs":{"x":-1}}]"#,
        r#"[{"action_type":"a","costs":{},"objective":"different"}]"#,
        r#"[{"action_type":"a","costs":{}},{"action_type":"a","costs":{}}]"#,
        r#"[{"action_type":"a","costs":{}}] false"#,
        "[{}]",
        r#"[{"nested":{"p":1,"p":2}}]"#,
        r#"[{"action_type":1}]"#,
        "[]",
    ]
    .map(|text| s.returning(&[("question", raw)], Some(raw), text.as_bytes(), ""))
    .into_iter()
    .collect::<Result<Vec<_>>>()?;
    let question = s.put(
        Kind::Question,
        json!({"objective":"seek"}),
        vec![naome_protocol::profile::integer_estimates()],
    )?;
    let objective = json!([{"maximize":"coverage"},{"minimize":["delay","effort"]}]);
    let flexible = s.put(Kind::Question, json!({"objective":objective}), vec![])?;
    let fields = json!({"action_type":{"method":"sample"},"costs":{"time":[1.25,2.5],"credit":-1}});
    let generator = s.returning(
        &[("question", raw)],
        Some(raw),
        &serde_json::to_vec(&json!([fields]))?,
        "",
    )?;
    let fixed = s.put(
        Kind::Question,
        json!({"objective":"seek"}),
        vec![link("generator", programs[0])],
    )?;
    let policy = s.permit(&[programs.as_slice(), &[generator]].concat())?;
    let head = s.db.snapshot_id("before", Default::default())?;
    let propose = |question, generator| {
        s.db.propose(
            head,
            policy,
            &ProposalRequest {
                question,
                generator,
                inputs: Default::default(),
                limit: 10,
                budget: 1000,
            },
        )
    };
    let (&empty, invalid) = programs.split_last().unwrap();
    for &id in invalid {
        assert_eq!(
            propose(question, id).unwrap_err().downcast::<Problem>()?,
            Problem::InvalidProposals(id)
        );
        assert_eq!(s.db.snapshot_id("before", Default::default())?, head);
    }
    assert_eq!(
        propose(fixed, empty).unwrap_err().downcast::<Problem>()?,
        Problem::InvalidProposals(empty)
    );
    assert!(propose(question, empty)?.proposals.is_empty());
    assert!(propose(question, generator).is_err());
    assert!(propose(flexible, programs[2]).is_err());
    let generated = propose(flexible, generator)?;
    let after = s.db.snapshot("plans", [head].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    peer.merge_head(&s.db, after.id()?)?;
    let plan = peer.read(&after, generated.proposals[0], "read")?;
    assert_eq!(plan.fields["objective"], objective);
    for (name, value) in fields.as_object().unwrap() {
        assert_eq!(&plan.fields[name], value);
    }
    assert_eq!(
        peer.propose(
            head,
            policy,
            &ProposalRequest {
                question: flexible,
                generator,
                inputs: Default::default(),
                limit: 10,
                budget: 1000
            }
        )?,
        generated
    );
    Ok(())
}

use naome_protocol::investigation::{ResearchResult, ResearchState, ResearchStep};
const WORK: usize = 10000;

fn plan(s: &Study, question: Id, action: &str, objective: &str) -> Result<Id> {
    s.put(
        Kind::Plan,
        json!({"action":action,"objective":objective}),
        vec![link("question", question)],
    )
}

fn decision(question: Id, rule: Id, x: Id, plans: [Id; 2], previous: Option<Id>) -> ResearchStep {
    ResearchStep::Choose {
        question,
        rule,
        inputs: [("x".into(), x)].into(),
        alternatives: [("false".into(), plans[0]), ("true".into(), plans[1])].into(),
        previous,
        reason: "Use a second instrument above the registered tolerance".into(),
    }
}

#[test]
fn a_manual_decision_can_cite_a_snapshot_without_becoming_a_workflow_result() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(qty, unit, 5)?;
    let policy = s.policy(None)?;
    let q = s.put(
        Kind::Question,
        json!({"objective":"read the margin"}),
        vec![],
    )?;
    let plans = [
        plan(&s, q, "transcribe", "read the margin")?,
        plan(&s, q, "ask another reader", "read the margin")?,
    ];
    let step = decision(q, rule, s.number(unit, 4)?, plans, None);
    let grant =
        s.db.blob(br#"{"purposes":["analyze","read"],"version":1}"#, s.access)?
            .id;
    let first = s.db.snapshot_id("prior", Default::default())?;
    let (cut, trace) = rounds::transfer(&s.db, first, policy, &step, WORK)?;
    let issued = trace.events[0].id;
    let original = s.db.read(cut, issued, "read")?;
    let mut free = vec![];
    for links in [
        vec![],
        vec![link("snapshot", first)],
        vec![
            link("snapshot", first),
            link("policy", policy),
            link("decision", issued),
        ],
    ] {
        let manual = Document::new(
            Kind::Decision,
            "folio",
            "annotation",
            json!({"method":"editorial reading","finding":"uncertain","request":{"step":"choose"},"budget":2}),
            links,
        )?;
        free.push((s.db.document(&manual, grant)?, manual));
    }
    // Describing a proposed experiment does not assert an issued finding.
    let mut proposal = free.last().unwrap().1.clone();
    proposal
        .fields
        .insert("method".into(), json!("investigation/1"));
    proposal.fields.insert("request".into(), json!(step));
    free.push((s.db.document(&proposal, grant)?, proposal));
    let mut guarded = vec![issued, s.db.document(&original, grant)?];
    for method in [None, Some("editorial reading")] {
        let mut copy = original.clone();
        copy.fields.remove("method");
        if let Some(name) = method {
            copy.fields.insert("method".into(), json!(name));
        }
        guarded.push(s.db.document(&copy, grant)?);
    }
    let mut unpinned = original.clone();
    unpinned.inputs.retain(|e| e.role != "snapshot");
    guarded.push(s.db.document(&unpinned, grant)?);
    let end = s.db.snapshot_id("edition", [cut].into())?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("second.nao");
    let peer = Archive::open(&path)?;
    peer.merge_head(&s.db, end)?;
    for db in [&s.db, &peer] {
        for (id, doc) in &free {
            for purpose in ["read", "analyze"] {
                assert_eq!(db.read(end, *id, purpose)?, *doc);
                assert_eq!(db.resolve(end, *id, purpose)?, doc.encode(grant)?.encode());
            }
            assert!(db.resolve(end, *id, "review-only").is_err());
            assert!(db.revisit(end, policy, *id, WORK).is_err());
        }
        assert_eq!(db.revisit(end, policy, issued, WORK)?, trace);
        for &id in &guarded {
            db.read(end, id, "read")?;
            assert!(db.read(end, id, "analyze").is_err());
            assert!(
                db.resolve_record_ref(end, &id.to_string()[4..16].parse()?, "analyze")
                    .is_err()
            );
            if id != issued {
                assert!(db.revisit(end, policy, id, WORK).is_err());
            }
        }
    }
    #[cfg(feature = "cli")]
    {
        let cli = support::cli::Cli(&path, dir.path());
        for (id, doc) in &free {
            let args = [
                "show",
                &end.to_string(),
                &id.to_string(),
                "--purpose",
                "analyze",
            ];
            assert_eq!(cli.run(&args)?, json!(doc));
            cli.reject(
                &["show", "@", &id.to_string(), "--purpose", "review-only"],
                "unavailable_input",
            )?;
            assert_eq!(
                support::cli::data(&cli.stdin(
                    &["put", "-", "--access", &grant.to_string()],
                    &serde_json::to_vec(doc)?
                )?)?,
                json!(id)
            );
        }
        for id in guarded {
            cli.reject(
                &["show", "@", &id.to_string(), "--purpose", "analyze"],
                "unavailable_input",
            )?;
        }
        assert_eq!(
            cli.run(&[
                "science",
                "revisit",
                "@",
                &policy.to_string(),
                &issued.to_string(),
                "--budget",
                &WORK.to_string()
            ])?,
            json!(trace)
        );
    }
    peer.withdraw(grant)?;
    for (id, _) in free {
        assert!(peer.read(end, id, "analyze").is_err());
        assert!(peer.read(end, id, "read").is_err());
        s.db.read(end, id, "analyze")?;
    }
    Ok(())
}

#[test]
fn two_workflows_for_one_question_resume_after_the_report_and_replay_both_pins() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let question = s.put(Kind::Question, json!({"objective":"bound drift"}), vec![])?;
    let plans = [
        plan(&s, question, "repeat", "bound drift")?,
        plan(&s, question, "cross-check", "bound drift")?,
    ];
    let rules = [s.above(qty, unit, 5)?, s.above(qty, unit, 2)?];
    let reading = s.number(unit, 4)?;
    let policy = s.policy(None)?;
    let unapproved = s.policy(Some(rules[0]))?;
    let receiver =
        s.db.science_policy("second lab", &s.definitions, s.access)?;
    let first = s.db.snapshot_id("prior", Default::default())?;
    let start = decision(question, rules[0], reading, plans, None);
    let absent = decision(question, rules[0], Id::blob(b"no observation"), plans, None);
    let open = s.db.investigate(first, policy, &absent, WORK)?;
    assert_eq!(open.state, ResearchState::NeedEvidence);
    assert!(open.events.is_empty());
    rounds::blocked(
        &s.db,
        first,
        policy,
        &absent,
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(&s.db, first, unapproved, &start, WORK, None)?;
    assert!(s.db.investigate(first, policy, &start, 1).is_err());
    assert_eq!(s.db.snapshot_id("prior", Default::default())?, first);
    let selected = s.db.investigate(first, policy, &start, WORK)?;
    assert_eq!(selected, s.db.investigate(first, policy, &start, WORK)?);
    let id = selected.events[0].id;
    let other = s.db.investigate(
        first,
        policy,
        &decision(question, rules[1], reading, plans, None),
        WORK,
    )?;
    for (trace, expected) in [(&selected, plans[0]), (&other, plans[1])] {
        assert_eq!(trace.state, ResearchState::AwaitReport);
        assert!(
            matches!(trace.events[0].finding,ResearchResult::Selected{plan,..} if plan == expected)
        );
    }
    let paused = s.db.snapshot_id("paused", [first].into())?;
    assert_eq!(s.db.revisit(paused, receiver, id, WORK)?, selected);
    assert!(s.db.revisit(paused, unapproved, id, WORK).is_err());
    let observe = |observation| ResearchStep::Observe {
        decision: id,
        observation,
    };
    assert!(
        s.db.investigate(paused, policy, &observe(reading), WORK)
            .is_err()
    );
    let next = s.number(unit, 8)?;
    let fresh = s.db.snapshot_id("fresh", [paused].into())?;
    let done = s.db.investigate(fresh, policy, &observe(next), WORK)?;
    assert_eq!(done.state, ResearchState::Continue);
    assert_eq!(done.events.len(), 2);
    let recorded = s.db.snapshot_id("recorded", [fresh].into())?;
    assert_eq!(s.db.revisit(recorded, receiver, id, WORK)?, done);
    assert_eq!(
        s.db.investigate(recorded, policy, &observe(next), WORK)?,
        done
    );
    let prior = Some(done.events[1].id);
    assert!(
        s.db.investigate(
            recorded,
            policy,
            &decision(question, rules[0], reading, plans, prior),
            WORK
        )
        .is_err()
    );
    let follow = s.db.investigate(
        recorded,
        policy,
        &decision(question, rules[0], next, plans, prior),
        WORK,
    )?;
    assert_eq!(follow.events.len(), 3);
    assert!(
        matches!(follow.events[2].finding, ResearchResult::Selected{plan,..} if plan==plans[1])
    );
    let mut fake = s.db.read(recorded, id, "read")?;
    fake.fields.get_mut("finding").unwrap()["plan"] = json!(plans[1]);
    let altered = s.db.document(&fake, s.access)?;
    let end = s.db.snapshot_id("branches", [recorded].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, end)?;
    for db in [&peer, &s.db] {
        assert_eq!(
            db.revisit(end, receiver, follow.events[2].id, WORK)?,
            follow
        );
        assert_eq!(db.revisit(end, receiver, other.events[0].id, WORK)?, other);
        assert_eq!(db.revisit(end, receiver, id, WORK)?, done);
        assert!(db.revisit(end, receiver, altered, WORK).is_err());
    }
    peer.withdraw(Id::blob(b"4"))?;
    assert_eq!(
        peer.revisit(end, receiver, id, WORK)?.state,
        ResearchState::NeedEvidence
    );
    assert_eq!(s.db.revisit(end, receiver, id, WORK)?, done);
    Ok(())
}

#[test]
fn an_explicitly_linked_observation_can_guide_the_next_choice_on_both_peers() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let question = s.put(Kind::Question, json!({"objective":"bound drift"}), vec![])?;
    let choices = [
        plan(&s, question, "repeat", "bound drift")?,
        plan(&s, question, "cross-check", "bound drift")?,
    ];
    let rule = s.above(qty, unit, 5)?;
    let policy = s.policy(None)?;
    let first = decision(question, rule, s.number(unit, 4)?, choices, None);
    let at = s.db.snapshot_id("data", Default::default())?;
    let selected = s.db.investigate(at, policy, &first, WORK)?.events[0].id;
    let raw = s.db.blob(b"8", s.access)?.id;
    let read = |action| {
        s.put(
            Kind::Occurrence,
            json!({"value":[8,1]}),
            vec![
                link("unit", unit),
                link("source-input", raw),
                link("decision", action),
            ],
        )
    };
    let observation = read(selected)?;
    let unrelated = read(question)?;
    let outcome = s.db.snapshot_id("outcome", [at].into())?;
    let observe = |observation| ResearchStep::Observe {
        decision: selected,
        observation,
    };
    rounds::blocked(&s.db, outcome, policy, &observe(unrelated), WORK, None)?;
    let (cut, report) = rounds::transfer(&s.db, outcome, policy, &observe(observation), WORK)?;
    // The bare link has no authority in a fresh branch or an ordinary calculation.
    let detached = decision(question, rule, observation, choices, None);
    rounds::blocked(&s.db, cut, policy, &detached, WORK, None)?;
    assert!(s.db.compute(cut, policy, observation, None, WORK).is_err());
    let follow = decision(
        question,
        rule,
        observation,
        choices,
        Some(report.events[1].id),
    );
    let (after, verified) = rounds::transfer(&s.db, cut, policy, &follow, WORK)?;
    assert_eq!(verified.events[..2], report.events);
    assert!(
        matches!(&verified.events[2].finding, ResearchResult::Selected{plan,calculation}
        if *plan==choices[1] && calculation.sources.contains(&(observation,raw)))
    );
    assert_eq!(s.db.revisit(after, policy, selected, WORK)?, report);
    Ok(())
}

#[test]
fn decisions_require_usable_evidence_even_after_a_successful_replay() -> Result<()> {
    use support::fixture::{public_key, sign};
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let q = s.put(Kind::Question, json!({"objective":"count"}), vec![])?;
    let unused = s.above(qty, unit, 7)?;
    let rule = s.above(qty, unit, 5)?;
    let x = s.number(unit, 4)?;
    let options = [
        plan(&s, q, "repeat", "count")?,
        plan(&s, q, "flag", "count")?,
    ];
    let choice = decision(q, rule, x, options, None);
    let policy = s.receive(Default::default(), json!({"notice":[public_key(9)]}))?;
    let first = s.db.snapshot_id("input", Default::default())?;
    let (second, original) = rounds::transfer(&s.db, first, policy, &choice, WORK)?;
    let id = original.events[0].id;
    let unrelated = s.withdraw(unused, "the unused threshold was wrong")?;
    sign(&s.db, unrelated, SCOPE, "notice", 9)?;
    let independent = s.db.snapshot_id("other rule", [second].into())?;
    assert_eq!(s.db.revisit(independent, policy, id, WORK)?, original);
    let notice = s.withdraw(x, "the reading was transposed")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let later = s.db.snapshot_id("challenge", [second].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, later)?;
    for db in [&peer, &s.db] {
        let revised = db.revisit(later, policy, id, WORK)?;
        assert_eq!(revised.events, original.events);
        assert_eq!(revised.state, ResearchState::Reassess);
        assert_eq!(revised.notices, [notice].into());
        let withheld = db.investigate(later, policy, &choice, WORK)?;
        assert_eq!(withheld.state, ResearchState::Reassess);
        assert!(withheld.events.is_empty());
    }
    assert_eq!(s.db.revisit(second, policy, id, WORK)?, original);
    let retired = s.withdraw(policy, "admission rescinded")?;
    sign(&s.db, retired, SCOPE, "notice", 9)?;
    let revoked = s.db.snapshot_id("new permissions", [later].into())?;
    assert_eq!(
        s.db.revisit(revoked, policy, id, WORK)?.notices,
        [notice, retired].into()
    );
    Ok(())
}

#[test]
fn revising_a_premise_requires_a_reason_and_preserves_both_objectives() -> Result<()> {
    use support::fixture::{public_key, sign};
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let old = s.put(
        Kind::Question,
        json!({"objective":"estimate drift","constant_temperature":true}),
        vec![],
    )?;
    let rule = s.above(qty, unit, 5)?;
    let prior = s.number(unit, 4)?;
    let goals = |q, objective| -> Result<[Id; 2]> {
        Ok([
            plan(&s, q, "repeat", objective)?,
            plan(&s, q, "collect series", objective)?,
        ])
    };
    let original = decision(old, rule, prior, goals(old, "estimate drift")?, None);
    let policy = s.receive(Default::default(), json!({"notice":[public_key(9)]}))?;
    let start = s.db.snapshot_id("initial assumption", Default::default())?;
    let first = s.db.investigate(start, policy, &original, WORK)?;
    let previous = first.events[0].id;
    let revised = "separate thermal response";
    let thermal = s.number(unit, 9)?;
    let new_question = |source, why| {
        s.put(
            Kind::Question,
            json!({"objective":revised,"revision_reason":why}),
            vec![link("revised-from", old), link("revision-evidence", source)],
        )
    };
    let new = new_question(thermal, "reference temperature changed")?;
    let invalid = [new_question(prior, "")?, new_question(thermal, "  ")?];
    let absent = new_question(Id::blob(b"not available"), "await calibration")?;
    let options = goals(new, revised)?;
    let changed = goals(old, revised)?;
    let next = s.db.snapshot_id("contrary evidence", [start].into())?;
    let revise = |question| ResearchStep::Revise { previous, question };
    for wrong in invalid {
        assert!(
            s.db.investigate(next, policy, &revise(wrong), WORK)
                .is_err()
        );
    }
    rounds::blocked(
        &s.db,
        next,
        policy,
        &revise(absent),
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(&s.db, next, policy, &revise(invalid[0]), WORK, None)?;
    for silent in [
        decision(old, rule, thermal, changed, None),
        decision(new, rule, thermal, options, None),
    ] {
        assert!(s.db.investigate(next, policy, &silent, WORK).is_err());
    }
    let (cut, rev) = rounds::transfer(&s.db, next, policy, &revise(new), WORK)?;
    assert_eq!(rev.events[0], first.events[0]);
    assert!(
        matches!(&rev.events[1].finding,ResearchResult::Revised{original,question,evidence,at_basis,reason}
        if *original==old && *question==new && evidence==&[thermal].into() && at_basis.is_empty() && reason=="reference temperature changed")
    );
    let branch = decision(new, rule, thermal, options, Some(rev.events[1].id));
    let (published, decision) = rounds::transfer(&s.db, cut, policy, &branch, WORK)?;
    assert_eq!(decision.events[2].request, branch);
    assert!(
        matches!(&decision.events[2].finding,ResearchResult::Selected{plan,calculation}
        if *plan==options[1] && calculation.sources.contains(&(thermal,Id::blob(b"9"))) && !calculation.sources.iter().any(|(id,_)| *id==prior))
    );
    let last = decision.events[2].id;
    let notice = s.withdraw(thermal, "wrong thermometer")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let now = s.db.snapshot_id("corrected", [published].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, now)?;
    assert_eq!(peer.revisit(now, policy, previous, WORK)?, first);
    assert_eq!(
        peer.revisit(now, policy, last, WORK)?.state,
        ResearchState::Reassess
    );
    assert_eq!(s.db.revisit(published, policy, last, WORK)?, decision);
    peer.withdraw(Id::blob(b"9"))?;
    assert_eq!(
        peer.revisit(now, policy, last, WORK)?.state,
        ResearchState::NeedEvidence
    );
    assert_eq!(peer.revisit(now, policy, previous, WORK)?, first);
    Ok(())
}

#[test]
fn a_new_interpretation_can_reuse_an_old_measurement_or_mix_it_with_later_evidence() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let [old, revised] = [s.above(qty, unit, 5)?, s.above(qty, unit, 2)?];
    let [sample, control] = [s.number(unit, 4)?, s.number(unit, 7)?];
    let q = s.put(
        Kind::Question,
        json!({"objective":"explain the residual","reading":"drift"}),
        vec![link("test", old)],
    )?;
    let alternatives = |question| -> Result<_> {
        Ok([
            plan(&s, question, "repeat", "explain the residual")?,
            plan(&s, question, "check units", "explain the residual")?,
        ])
    };
    let policy = s.policy(None)?;
    let receiver =
        s.db.science_policy("second reader", &s.definitions, s.access)?;
    let declined = s.policy(Some(old))?;
    let choose = decision(q, old, sample, alternatives(q)?, None);
    let prior = s.db.snapshot_id("data", Default::default())?;
    let original = s.db.investigate(prior, policy, &choose, WORK)?;
    let entry = original.events[0].id;
    let branch = |ids: &[Id], why: Value| {
        let links = [link("test", revised), link("revised-from", q)]
            .into_iter()
            .chain(ids.iter().map(|&id| link("revision-evidence", id)))
            .collect();
        s.put(
            Kind::Question,
            json!({"objective":"explain the residual",
            "reading":"scale error","revision_reason":why}),
            links,
        )
    };
    let why = "The same residual exceeds the tolerance in the reference unit";
    let reconsidered = branch(&[sample, control], json!(why))?;
    let options = alternatives(reconsidered)?;
    let no_new_data = s.db.snapshot_id("rereading", [prior].into())?;
    let revise = |previous, question| ResearchStep::Revise { previous, question };
    let (cut, reread) = rounds::transfer(
        &s.db,
        no_new_data,
        policy,
        &revise(entry, reconsidered),
        WORK,
    )?;
    let result = &reread.events[1];
    assert_eq!(reread.events[0], original.events[0]);
    assert_eq!(reread.events[0].snapshot, prior);
    assert_eq!(result.snapshot, no_new_data);
    assert!(
        matches!(&result.finding, ResearchResult::Revised {original, question, evidence, at_basis, reason}
        if *original==q && *question==reconsidered && reason==why && evidence==at_basis && at_basis==&[sample,control].into())
    );
    assert!(s.db.revisit(cut, declined, result.id, WORK).is_err());
    let revised_step = decision(reconsidered, revised, sample, options, Some(result.id));
    let (continuation, changed) = rounds::transfer(&s.db, cut, policy, &revised_step, WORK)?;
    assert!(
        matches!(changed.events[2].finding, ResearchResult::Selected{plan,..} if plan == options[1])
    );
    assert_eq!(
        s.db.read(continuation, q, "read")?.fields["reading"],
        "drift"
    );
    assert_eq!(
        s.db.read(continuation, reconsidered, "read")?.one("test")?,
        revised
    );
    let later = s.number(unit, 8)?;
    let mixed = branch(
        &[later, sample],
        json!("An additional reading supports the new scale"),
    )?;
    let at = s.db.snapshot_id("repeat", [continuation].into())?;
    let (observed, report) = rounds::transfer(
        &s.db,
        at,
        policy,
        &ResearchStep::Observe {
            decision: entry,
            observation: later,
        },
        WORK,
    )?;
    let report_id = report.events[1].id;
    let (sealed, combined) =
        rounds::transfer(&s.db, observed, policy, &revise(report_id, mixed), WORK)?;
    let last = &combined.events[2];
    assert!(
        matches!(&last.finding,ResearchResult::Revised {evidence,at_basis,..}
        if evidence==&[sample,later].into() && at_basis==&[sample].into())
    );
    // A report remains in the history even when it did not motivate the revision.
    let (both, alternate) = rounds::transfer(
        &s.db,
        observed,
        policy,
        &revise(report_id, reconsidered),
        WORK,
    )?;
    assert_eq!(alternate.events[..2], report.events);
    assert_eq!(alternate.events[2].finding, result.finding);
    let mut changed_basis = s.db.read(sealed, last.id, "read")?;
    changed_basis.fields.get_mut("finding").unwrap()["at_basis"] = json!([later]);
    let forged = s.db.document(&changed_basis, s.access)?;
    let final_cut = s.db.snapshot_id("both branches", [sealed, both].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, final_cut)?;
    assert_eq!(peer.revisit(final_cut, receiver, last.id, WORK)?, combined);
    assert_eq!(peer.revisit(final_cut, receiver, result.id, WORK)?, reread);
    assert!(peer.revisit(final_cut, receiver, forged, WORK).is_err());
    peer.withdraw(Id::blob(b"7"))?;
    let blocked = peer.revisit(final_cut, receiver, result.id, WORK)?;
    assert_eq!(blocked.state, ResearchState::NeedEvidence);
    assert!(blocked.events.is_empty());
    assert_eq!(peer.revisit(final_cut, receiver, last.id, WORK)?, combined);
    assert_eq!(s.db.revisit(cut, receiver, result.id, WORK)?, reread);
    Ok(())
}

#[test]
fn a_revision_needs_clear_links_a_reason_and_readable_evidence() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(qty, unit, 1)?;
    let question = s.put(Kind::Question, json!({"objective":"date the text"}), vec![])?;
    let old = s.number(unit, 2)?;
    let plans = [
        plan(&s, question, "compare", "date the text")?,
        plan(&s, question, "sample", "date the text")?,
    ];
    let policy = s.policy(None)?;
    let restricted =
        s.db.blob(br#"{"purposes":["analyze"],"version":1}"#, s.access)?
            .id;
    let hidden = s.db.blob(b"undisclosed", restricted)?.id;
    let pin = s.db.snapshot_id("reference", Default::default())?;
    let first = s.db.investigate(
        pin,
        policy,
        &decision(question, rule, old, plans, None),
        WORK,
    )?;
    let from = link("revised-from", question);
    let source = link("revision-evidence", old);
    let why = json!({"revision_reason":"The two witnesses reflect a common exemplar"});
    let request = |fields, links| -> Result<_> {
        Ok(ResearchStep::Revise {
            previous: first.events[0].id,
            question: s.put(Kind::Question, fields, links)?,
        })
    };
    let invalid = [
        request(why.clone(), vec![from.clone()])?,
        request(why.clone(), vec![source.clone()])?,
        request(
            why.clone(),
            vec![from.clone(), named("revision-evidence", "ambiguous", old)],
        )?,
        request(
            why.clone(),
            vec![from.clone(), link("revised-from", plans[0]), source.clone()],
        )?,
        request(json!({}), vec![from.clone(), source.clone()])?,
        request(
            json!({"revision_reason":["either","or"]}),
            vec![from.clone(), source.clone()],
        )?,
        request(
            json!({"revision_reason":" \t\n\u{0000}"}),
            vec![from.clone(), source.clone()],
        )?,
    ];
    let private = request(why, vec![from, source, link("revision-evidence", hidden)])?;
    let head = s.db.snapshot_id("questions", [pin].into())?;
    for step in invalid {
        rounds::blocked(&s.db, head, policy, &step, WORK, None)?;
    }
    rounds::blocked(
        &s.db,
        head,
        policy,
        &private,
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    assert_eq!(s.db.snapshot_id("questions", [pin].into())?, head);
    Ok(())
}

#[test]
fn executable_conditions_preserve_the_boundary_and_the_triggering_evidence() -> Result<()> {
    use support::fixture::{public_key, sign};
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let method = s.program(
        &[("x", qty)],
        json!({"type":"method","steps":[{"op":"input","name":"x"}]}),
        vec![link("result-type", qty)],
    )?;
    let lower = s.above(qty, unit, 0)?;
    let recheck = s.above(qty, unit, 5)?;
    let label = "recalibrate";
    let plan = |rule| {
        s.put(
            Kind::Plan,
            json!({"use_range":"above zero","recalibrate":"above five ticks"}),
            vec![
                link("method", method),
                named("trigger", "use_range", lower),
                named("trigger", label, rule),
            ],
        )
    };
    let registration = plan(recheck)?;
    let non_boolean = plan(method)?;
    let policy = s.receive(Default::default(), json!({"notice":[public_key(9)]}))?;
    let withheld = s.policy(Some(recheck))?;
    let values = [s.number(unit, 4)?, s.number(unit, 5)?, s.number(unit, 6)?];
    let head = s.db.snapshot_id("operating range", Default::default())?;
    let step = |plan, x: Option<Id>| ResearchStep::Check {
        plan,
        trigger: label.into(),
        inputs: x.map(|id| ("x".into(), id)).into_iter().collect(),
    };
    let run = |plan, policy, x| s.db.investigate(head, policy, &step(plan, x), WORK);
    for absent in [None, Some(Id::blob(b"missing"))] {
        assert_eq!(
            run(registration, policy, absent)?.state,
            ResearchState::NeedEvidence
        );
    }
    rounds::blocked(
        &s.db,
        head,
        policy,
        &step(registration, None),
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(
        &s.db,
        head,
        policy,
        &step(non_boolean, Some(values[0])),
        WORK,
        None,
    )?;
    assert!(run(registration, withheld, Some(values[0])).is_err());
    assert_eq!(
        s.db.snapshot_id("operating range", Default::default())?,
        head
    );
    let mut last = None;
    for (i, &id) in values.iter().enumerate() {
        let request = step(registration, Some(id));
        let (sealed, result) = rounds::transfer(&s.db, head, policy, &request, WORK)?;
        let event = &result.events[0];
        let ResearchResult::Checked {
            rule,
            ref explanation,
            ref calculation,
        } = event.finding
        else {
            panic!()
        };
        assert_eq!(rule, recheck);
        assert_eq!(event.request, request);
        assert_eq!(explanation, "above five ticks");
        assert_eq!(
            calculation.value,
            naome_protocol::science::Value::Truth { value: i == 2 }
        );
        assert!(calculation.definitions.contains(&method));
        assert_eq!(s.db.read(sealed, event.id, "read")?.one("input")?, id);
        last = Some((sealed, event.id, result));
    }
    let (sealed, id, result) = last.unwrap();
    let notice = s.withdraw(values[2], "unstable reference")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let observation = s.number(unit, 7)?;
    let after = s.db.snapshot_id("new evidence", [sealed].into())?;
    assert_eq!(s.db.revisit(sealed, policy, id, WORK)?, result);
    assert_eq!(
        s.db.revisit(after, policy, id, WORK)?.state,
        ResearchState::Reassess
    );
    assert!(
        s.db.investigate(
            after,
            policy,
            &ResearchStep::Observe {
                decision: id,
                observation
            },
            WORK
        )
        .is_err()
    );
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, sealed)?;
    peer.withdraw(Id::blob(b"6"))?;
    assert_eq!(
        peer.revisit(sealed, policy, id, WORK)?.state,
        ResearchState::NeedEvidence
    );
    Ok(())
}
