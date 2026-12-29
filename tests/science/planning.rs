use super::*;

#[test]
fn generate_experiments_from_observations_across_archives() -> Result<()> {
    use naome_protocol::investigation::ProposalRequest;
    let mut study = Study::new()?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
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
            recipient.read_head(imported, original, "audit")?,
            read(question)?
        );
        assert_eq!(recipient.read_head(imported, id, "read")?, widened);
        assert!(recipient.read_head(imported, id, "audit").is_err());
        assert!(recipient.read_head(imported, reissued, "audit").is_err());
        ids.push((generated, trace.fields));
    }
    assert_eq!(ids[0], ids[1]);
    Ok(())
}

#[test]
fn generated_plans_are_untrusted_and_deposit_is_atomic() -> Result<()> {
    use naome_protocol::investigation::ProposalRequest;
    let mut s = Study::new()?;
    let raw = s.define(json!({"type":"bytes"}), vec![])?;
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
