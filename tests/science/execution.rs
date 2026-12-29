use super::*;
use ed25519_dalek::SigningKey;
use naome_protocol::{
    execution::Failure,
    profile::{PUBLIC, PublicKey, attest},
    science::Permissions,
};
use std::collections::BTreeMap;

fn key(seed: u8) -> PublicKey {
    SigningKey::from_bytes(&[seed; 32]).verifying_key().into()
}

fn signed(db: &Archive, id: Id, role: &str, seed: u8) -> Result<Id> {
    db.document(
        &attest(
            id,
            SCOPE,
            role,
            "research-policy",
            &SigningKey::from_bytes(&[seed; 32]),
        )?,
        Id::blob(PUBLIC),
    )
}

fn costs(value: u64) -> BTreeMap<String, u64> {
    [("cycles".into(), value)].into()
}

fn procedure(s: &Study, question: Id, environment: Id, worker: u8) -> Result<(Id, Id, Id)> {
    let program = s.db.blob(b"count above threshold", Id::blob(PUBLIC))?.id;
    let data = s.db.blob(&[9, 0, 9, 0, 8, 7], Id::blob(PUBLIC))?.id;
    let plan = s.put(
        Kind::Plan,
        json!({"parameters":{"threshold":6,"metadata":{"$serde_json::private::Number":"42"}},"worker":key(worker),
        "valid":[10,20],"limits":costs(5)}),
        vec![
            link("question", question),
            link("program", program),
            link("environment", environment),
            named("input", "samples", data),
        ],
    )?;
    Ok((plan, signed(&s.db, plan, "procedure", 1)?, data))
}

fn report(
    plan: Id,
    signature: Id,
    time: u64,
    cost: u64,
    output: Option<Id>,
    trace: Option<Id>,
) -> Result<Document> {
    let mut links = vec![link("plan", plan), link("procedure-signature", signature)];
    links.extend(output.map(|id| link("outcome", id)));
    links.extend(trace.map(|id| link("trace", id)));
    Document::new(
        Kind::Occurrence,
        "sample",
        SCOPE,
        json!({"execution":if output.is_some() {"observed"} else {"not-executed"},
            "time":time,"spent":costs(cost)}),
        links,
    )
}

#[test]
fn two_independent_workers_one_question_and_replayable_typed_results() -> Result<()> {
    let mut s = Study::new()?;
    let qty = s.count()?;
    let unit = s.unit(qty, [1, 1])?;
    let digit = s.digit(qty, unit)?;
    let rule = s.above(qty, unit, 3)?;
    let question = s.put(Kind::Question, json!({"title":"How many peaks?"}), vec![])?;
    let mut results = Vec::new();
    for (name, worker) in [("count", 2), ("histogram", 3)] {
        let env = s.db.blob(name.as_bytes(), Id::blob(PUBLIC))?.id;
        let (plan, procedure_sig, data) = procedure(&s, question, env, worker)?;
        let h = s.db.snapshot("registered", Default::default())?;
        let raw = s.db.resolve(&h, data, "read")?;
        let threshold = s.db.read(&h, plan, "read")?.fields["parameters"]["threshold"]
            .as_u64()
            .unwrap() as u8;
        let total = if worker == 2 {
            raw.iter().filter(|&&b| b > threshold).count()
        } else {
            let mut histogram = [0usize; 256];
            for b in raw {
                histogram[usize::from(b)] += 1;
            }
            histogram[usize::from(threshold) + 1..].iter().sum()
        };
        assert_eq!(total, 4);
        let output =
            s.db.blob(total.to_string().as_bytes(), Id::blob(PUBLIC))?
                .id;
        let trace =
            s.db.blob(format!("{name}: {total}").as_bytes(), Id::blob(PUBLIC))?
                .id;
        let report = report(plan, procedure_sig, 12, 4, Some(output), Some(trace))?;
        let occurrence = s.db.document(&report, Id::blob(PUBLIC))?;
        let signature = signed(&s.db, occurrence, "readback", worker)?;
        let wrong = signed(&s.db, occurrence, "readback", 4)?;
        let mut altered = report.clone();
        altered.inputs[1].target = signed(&s.db, plan, "procedure", 4)?;
        let other = s.db.document(&altered, s.access)?;
        let untrusted = signed(&s.db, other, "readback", worker)?;
        let mut excess = report.clone();
        excess.fields.insert("spent".into(), json!(costs(6)));
        let over = s.db.document(&excess, Id::blob(PUBLIC))?;
        let bad = signed(&s.db, over, "readback", worker)?;
        let observation = |source, proof: Option<Id>| {
            let mut links = vec![link("interpret", digit), link("source-input", source)];
            links.extend(proof.map(|id| link("execution-proof", id)));
            s.put(Kind::Occurrence, json!({}), links)
        };
        let observed = observation(output, Some(signature))?;
        let forged = observation(s.db.blob(b"7", Id::blob(PUBLIC))?.id, Some(signature))?;
        let unchecked = observation(output, None)?;
        let trust = |procedure| {
            s.grants(Permissions {
                require_execution: true,
                require_source_bytes: true,
                procedures: vec![procedure],
                procedure_keys: vec![key(1)],
                readback_keys: vec![key(2), key(3), key(4)],
                ..Default::default()
            })
        };
        let policy = trust(plan)?;
        let wrong_policy = trust(question)?;
        let q = s.query(rule, observed, policy)?;
        let rejected = s.query(rule, forged, policy)?;
        let missing = s.query(rule, unchecked, policy)?;
        let after = s.db.snapshot("signed reports", [h.id()?].into())?;
        let peer = Archive::memory()?;
        let head = peer.merge_head(&s.db, after.id()?)?;
        for db in [&peer, &s.db] {
            let proof = db.verify_execution(head, policy, plan, signature)?;
            assert_eq!(
                proof.parameters,
                db.read(&after, plan, "read")?.fields["parameters"]
            );
            assert_eq!(
                (proof.environment, proof.output, proof.trace),
                (env, Some(output), Some(trace))
            );
            assert_eq!(proof.spent, costs(4));
            assert_eq!(proof.inputs["samples"], data);
            assert!(db.verify_execution(head, policy, plan, untrusted).is_err());
            assert!(db.verify_execution(head, policy, plan, wrong).is_err());
            assert!(
                db.verify_execution(head, wrong_policy, plan, signature)
                    .is_err()
            );
            assert!(
                db.verify_execution(head, policy, question, signature)
                    .is_err()
            );
            assert!(matches!(
                db.verify_execution(head, policy, plan, bad)
                    .unwrap_err()
                    .downcast::<Failure>()?,
                Failure::ExecutionCostMismatch
            ));
            assert_eq!(
                db.compute(head, policy, observed, None, 1000)?.executions[&observed],
                signature
            );
            checked(db, head, &q, Standing::Supported)?;
            unresolved(db, head, &rejected, Problem::InvalidExecution(signature))?;
            unresolved(db, head, &missing, Problem::UnverifiedExecution(unchecked))?;
        }
        peer.withdraw(trace)?;
        assert!(
            peer.verify_execution(head, policy, plan, signature)
                .is_err()
        );
        results.push((output, env, signature));
    }
    assert_eq!(results[0].0, results[1].0);
    assert_ne!(results[0].1, results[1].1);
    assert_ne!(results[0].2, results[1].2);
    Ok(())
}

#[test]
fn signed_attempts_keep_costs_and_traces_separate_from_observed_outputs() -> Result<()> {
    let mut s = Study::new()?;
    let quantity = s.count()?;
    let unit = s.unit(quantity, [1, 1])?;
    let q = s.put(Kind::Question, json!({}), vec![])?;
    let (plan, sig, _) = procedure(&s, q, s.source, 2)?;
    let policy = s.grants(Permissions {
        procedures: vec![plan],
        procedure_keys: vec![key(1)],
        readback_keys: vec![key(2)],
        ..Default::default()
    })?;
    let bytes = s.db.blob(b"partial run", Id::blob(PUBLIC))?.id;
    let trace = Some(bytes);
    let audit = support::audit_grant(&s.db)?;
    for (status, time, cost, output, log, valid) in [
        ("not-executed", 21, 0, None, None, false),
        ("not-executed", 15, 1, None, None, false),
        ("not-executed", 15, 0, None, trace, false),
        ("not-executed", 15, 0, None, None, true),
        ("observed", 15, 1, None, trace, false),
        ("failed", 10, 5, None, trace, true),
        ("aborted", 15, 3, None, trace, true),
        ("interrupted", 20, 2, None, trace, true),
        ("partial", 15, 4, None, trace, true),
        ("partial", 15, 2, trace, trace, false),
        ("failed", 15, 2, None, None, false),
        ("interrupted", 15, 6, None, trace, false),
        ("unrecognized", 15, 1, None, trace, false),
    ] {
        let mut attempt = report(plan, sig, time, cost, output, log)?;
        attempt.fields.insert("execution".into(), json!(status));
        let occurrence = s.db.document(&attempt, audit)?;
        let proof = signed(&s.db, occurrence, "readback", 2)?;
        let citation = s.put(
            Kind::Occurrence,
            json!({"value":9}),
            vec![
                link("unit", unit),
                link("source-input", bytes),
                link("execution-proof", proof),
            ],
        )?;
        let head = s.db.snapshot_id("after", Default::default())?;
        let peer = Archive::memory()?;
        peer.merge_head(&s.db, head)?;
        for db in [&s.db, &peer] {
            assert!(db.resolve_head(head, occurrence, "audit").is_err());
            let result = db.verify_execution(head, policy, plan, proof);
            assert_eq!(result.is_ok(), valid, "{status}");
            if valid {
                let run = result?;
                assert_eq!(run.execution, status);
                assert_eq!((run.output, run.trace, run.spent), (None, log, costs(cost)));
                assert_eq!(
                    db.compute(head, policy, citation, None, 1000)
                        .unwrap_err()
                        .downcast::<Problem>()?,
                    Problem::InvalidExecution(proof)
                );
            }
        }
    }
    Ok(())
}

#[test]
fn an_empty_execution_input_list_still_has_a_checked_element_and_fold_signature() -> Result<()> {
    let mut s = Study::new()?;
    let count = s.count()?;
    let unit = s.unit(count, [1, 1])?;
    let raw = s.define(json!({"type":"bytes"}), vec![])?;
    let bytes = s.define(json!({"type":"sequence"}), vec![link("item-type", raw)])?;
    let numbers = s.define(json!({"type":"sequence"}), vec![link("item-type", count)])?;
    let keep = s.define(
        json!({"type":"evaluator","parameters":["total","blob"],
            "cases":[{"when":["x","_"],"then":"x"}]}),
        vec![
            named("parameter", "total", count),
            named("parameter", "blob", raw),
            link("result-type", count),
        ],
    )?;
    let sum = s.plus(count)?;
    let wrong_result = s.define(
        json!({"type":"evaluator","parameters":["total","blob"],
            "cases":[{"when":["_","x"],"then":"x"}]}),
        vec![
            named("parameter", "total", count),
            named("parameter", "blob", raw),
            link("result-type", raw),
        ],
    )?;
    let question = s.put(Kind::Question, json!({}), vec![])?;
    let plan = s.put(
        Kind::Plan,
        json!({"parameters":{},"worker":key(2),"valid":[10,20],"limits":costs(5)}),
        vec![
            link("question", question),
            link("program", s.source),
            link("environment", s.author),
        ],
    )?;
    let output = s.db.blob(b"4", s.access)?.id;
    let run = report(
        plan,
        signed(&s.db, plan, "procedure", 1)?,
        12,
        4,
        Some(output),
        None,
    )?;
    let proof = signed(&s.db, s.db.document(&run, s.access)?, "readback", 2)?;
    let reading = s.put(
        Kind::Occurrence,
        json!({"value":4}),
        vec![
            link("unit", unit),
            link("execution-proof", proof),
            link("source-input", output),
        ],
    )?;
    let rule = s.above(count, unit, 3)?;
    for (series, step, valid) in [
        (bytes, keep, true),
        (bytes, sum, false),
        (bytes, wrong_result, false),
        (numbers, sum, false),
    ] {
        let auditor = s.define(
            json!({"type":"rule","parameters":["source","value","proof","inputs"],
            "steps":[{"op":"input","name":"source"},{"op":"input","name":"proof"},
                {"op":"equal","left":0,"right":1},{"op":"not","input":2},
                {"op":"input","name":"inputs"},{"op":"input","name":"value"},
                {"op":"fold","sequence":4,"initial":5},{"op":"equal","left":5,"right":6}],
            "requires":[3]}),
            vec![
                named("parameter", "source", raw),
                named("parameter", "value", count),
                named("parameter", "proof", raw),
                named("parameter", "inputs", series),
                named("function", "6", step),
            ],
        )?;
        let policy = s.grants(Permissions {
            require_execution: true,
            require_audit: true,
            auditors: vec![auditor],
            procedures: vec![plan],
            procedure_keys: vec![key(1)],
            readback_keys: vec![key(2)],
            ..Default::default()
        })?;
        let checked_value = s.put(
            Kind::Derivation,
            json!({}),
            vec![link("observation", reading), link("audit-source", auditor)],
        )?;
        let q = s.query(rule, checked_value, policy)?;
        let head = s.db.snapshot_id("empty inputs", Default::default())?;
        let result = s.db.compute(head, policy, checked_value, None, 1000);
        if valid {
            assert_eq!(result?.audits[&reading], [auditor].into());
            checked(&s.db, head, &q, Standing::Supported)?;
        } else {
            rejects(result, Problem::Incompatible)?;
            unresolved(&s.db, head, &q, Problem::Incompatible)?;
        }
    }
    Ok(())
}

#[test]
fn an_admitted_signature_cannot_substitute_for_a_required_recomputation() -> Result<()> {
    use naome_protocol::science::WasmGrant;
    let mut s = Study::new()?;
    let count = s.count()?;
    let unit = s.unit(count, [1, 1])?;
    let digit = s.digit(count, unit)?;
    let rule = s.above(count, unit, 3)?;
    let raw = s.define(json!({"type":"bytes"}), vec![])?;
    let series = s.define(json!({"type":"sequence"}), vec![link("item-type", raw)])?;
    // The last frame contains one six-byte input. Recount all values above 6.
    let verify=s.wasm(&[("source",raw),("value",count),("proof",raw),("inputs",series)],None,"
        (local $i i32) (local $sum i32)
        local.get $ptr local.get $len i32.add i32.const 6 i32.sub local.set $i
        (loop $count
            local.get $sum local.get $i i32.load8_u i32.const 6 i32.gt_u i32.add local.set $sum
            local.get $i i32.const 1 i32.add local.tee $i local.get $len local.get $ptr i32.add i32.lt_u br_if $count)
        i32.const 0 local.get $sum local.get $ptr i32.load offset=9 i32.eq i32.store8 i64.const 1")?;
    let env = s.source;
    let q = s.put(Kind::Question, json!({}), vec![])?;
    let (plan, sig, _) = procedure(&s, q, env, 2)?;
    let before = s.db.snapshot("procedure", Default::default())?;
    let policy = s.grants(Permissions {
        require_execution: true,
        require_audit: true,
        auditors: vec![verify],
        procedures: vec![plan],
        procedure_keys: vec![key(1)],
        readback_keys: vec![key(2)],
        wasm: vec![(
            verify,
            WasmGrant {
                pages: 2,
                fuel: 10000,
            },
        )],
        ..Default::default()
    })?;
    let report = |text: &[u8]| -> Result<_> {
        let output = s.db.blob(text, s.access)?.id;
        let occurrence =
            s.db.document(&report(plan, sig, 12, 4, Some(output), None)?, s.access)?;
        let signature = signed(&s.db, occurrence, "readback", 2)?;
        let reading = s.put(
            Kind::Occurrence,
            json!({}),
            vec![
                link("interpret", digit),
                link("execution-proof", signature),
                link("source-input", output),
            ],
        )?;
        let verified = s.put(
            Kind::Derivation,
            json!({}),
            vec![link("observation", reading), link("audit-source", verify)],
        )?;
        Ok((
            signature,
            reading,
            verified,
            s.query(rule, verified, policy)?,
        ))
    };
    let correct = report(b"4")?;
    let incorrect = report(b"7")?;
    let unchecked = s.query(rule, correct.1, policy)?;
    let snapshot = s.db.snapshot("results", [before.id()?].into())?;
    let head = snapshot.id()?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, snapshot.id()?)?;
    for db in [&s.db, &peer] {
        for signature in [correct.0, incorrect.0] {
            db.verify_execution(head, policy, plan, signature)?;
        }
        let c = db.compute(head, policy, correct.2, None, 1000)?;
        assert_eq!(c.audits[&correct.1], [verify].into());
        checked(db, head, &correct.3, Standing::Supported)?;
        unresolved(db, head, &incorrect.3, Problem::AuditFailed(incorrect.1))?;
        unresolved(db, head, &unchecked, Problem::AuditRequired(correct.1))?;
    }
    Ok(())
}
