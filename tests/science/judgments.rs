use super::*;
use ed25519_dalek::SigningKey;
use naome_protocol::{
    profile::{PUBLIC, PublicKey, attest},
    review::{RejectionCode, ReviewRequest, ReviewStanding},
    science::{Judgment, Permissions, WasmGrant},
};

const GRANT: WasmGrant = WasmGrant {
    pages: 2,
    fuel: 10000,
};

#[test]
fn primary_evidence_is_framed_per_argument_independently_of_query_order() -> Result<()> {
    let (mut study, count, unit) = Study::with_unit([1, 1])?;
    let test = study.above(count, unit, 4)?;
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"above-four"}),
        vec![link("science-rule", test)],
    )?;
    let a = study.application(claim, test, study.number(unit, 3)?)?;
    let b = study.application(claim, test, study.number(unit, 5)?)?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let series = study.define(json!({"type":"sequence"}), vec![link("item-type", raw)])?;
    let projection = study.put(Kind::Derivation, json!({"fact":"evidence"}), vec![])?;
    // Return the sequence payload unchanged to inspect the actual program inputs.
    let echo = study.wasm(
        &[("items", series)],
        Some(raw),
        "local.get $ptr i32.const 4 i32.add i64.extend_i32_u i64.const 32 i64.shl
         local.get $ptr i64.load32_u i64.or",
    )?;
    let aggregate = study.put(
        Kind::Derivation,
        json!({"facts":{},"all_arguments":true}),
        vec![link("method", echo), named("series", "items", projection)],
    )?;
    let policy = study.grants(Permissions {
        judgment: Some(aggregate),
        wasm: vec![(echo, GRANT)],
        ..Default::default()
    })?;
    let head = study.db.snapshot_id("evidence", Default::default())?;
    let mut previous = None;
    for pair in [[a, b], [b, a]] {
        let query = budgeted_query(claim, policy, &pair, 2_000)?;
        let (id, receipt) = study.db.assess_and_deposit(head, &query)?;
        assert!(study.db.replay_local_assessment(id)?.matches);
        assert!(receipt.claim_standing(None).is_err());
        let result = receipt
            .judgment
            .as_ref()
            .and_then(Judgment::issued)
            .unwrap();
        let naome_protocol::science::Value::Bytes { data, .. } = &result.calculation.value else {
            panic!("expected the original framed sequence")
        };
        let mut bytes = &data[..];
        for expected in [a.min(b), a.max(b)] {
            let size = u32::from_le_bytes(bytes[..4].try_into()?) as usize;
            let evidence: Value = serde_json::from_slice(&bytes[4..4 + size])?;
            bytes = &bytes[4 + size..];
            assert_eq!(evidence["claim"]["predicate"], "above-four");
            assert_eq!(evidence["checked"], true);
            let proof = &evidence["argument"];
            assert_eq!(proof["argument"], json!(expected));
            assert_eq!(
                proof["result"],
                if expected == a {
                    "refuted"
                } else {
                    "supported"
                }
            );
            for part in ["branches", "checks"] {
                let n = evidence[part].as_array().unwrap().len();
                assert!(n > 0);
                assert_eq!(proof[part], json!({"start":0,"end":n}));
            }
        }
        assert!(bytes.is_empty());
        #[cfg(feature = "cli")]
        if previous.is_none() {
            grade_primary(&study.db, head, &query, &receipt, test)?;
        }
        if let Some(first) = previous {
            assert_eq!(receipt.judgment, first);
        }
        previous = Some(receipt.judgment);
    }
    Ok(())
}

// Compare a fresh suite run against the independently inspected assessment above.
// A matching label alone cannot establish that the submitted judgment is the same.
#[cfg(feature = "cli")]
fn grade_primary(db: &Archive, head: Id, q: &Query, checked: &Receipt, rule: Id) -> Result<()> {
    use naome_protocol::conformance::{Case, Cases, SuiteKey, grade, run};
    let dir = tempfile::tempdir()?;
    let file = "primary.nao";
    db.extract(
        head,
        dir.path().join(file),
        &Default::default(),
        Default::default(),
    )?;
    let cases = Cases::try_from([(
        "primary".into(),
        Case {
            family: "typed".into(),
            archive: file.into(),
            head,
            query: q.clone(),
        },
    )])?;
    let mut reports = run(dir.path(), &cases)?;
    let argument = |i: usize, result: Standing| {
        json!({
            "id": q.arguments[i], "method":"defined-rule", "basis":"computed", "result":result,
            "source_required":false, "sources":checked.argument_evidence[i].sources,
            "uncited_required_tests":[], "applicable_notices":[], "reviews":[]
        })
    };
    let check = |i: usize| {
        json!({
            "argument":q.arguments[i], "test":"defined-rule", "status":"pass",
            "inputs":[q.arguments[i],rule], "branches":[checked.branches[i]]
        })
    };
    let mut key = json!({"primary":{
        "verdict":"judgment", "head":head, "judgment":checked.judgment,
        "checks":[check(0),check(1)], "tasks":[], "visible_notices":[], "notice_classifications":{},
        "arguments":[argument(1,Standing::Supported),argument(0,Standing::Refuted)]
    }});
    let parse = |value: &Value| serde_json::from_slice::<SuiteKey>(&serde_json::to_vec(value)?);
    let issued = parse(&key)?;
    assert_eq!(grade(&cases, &issued, &reports)?.correct, 1);
    let original = checked.judgment.as_ref().unwrap().derivation();
    key["primary"]["judgment"]["derivation"] = json!(rule);
    let wrong = grade(&cases, &parse(&key)?, &reports)?;
    assert_eq!(wrong.correct, 0);
    assert!(wrong.differences.is_empty());
    assert!(wrong.evidence_failures.contains_key("primary"));
    key["primary"]["judgment"] = json!({"status":"open", "derivation":original});
    key["primary"]["verdict"] = json!("unknown");
    let open = parse(&key)?;
    assert!(
        grade(&cases, &open, &reports)?
            .other_disagreements
            .contains("primary")
    );
    reports.get_mut("primary").unwrap().receipt.judgment = Some(Judgment::Open {
        derivation: original,
    });
    assert_eq!(grade(&cases, &issued, &reports)?.incorrect_abstention, 1);
    assert_eq!(grade(&cases, &open, &reports)?.correct, 1);
    key["primary"]["verdict"] = json!("invented");
    assert_eq!(
        grade(&cases, &parse(&key)?, &reports)
            .err()
            .unwrap()
            .to_string(),
        "unknown outcome"
    );
    Ok(())
}

#[test]
fn rejected_calculations_can_be_diagnosed_but_cannot_supply_a_checked_result() -> Result<()> {
    let mut study = Study::new()?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let term = study.datatype(json!({"answer":[]}))?;
    let rule = study.define(
        json!({"type":"evaluator","parameters":["text"],
            "cases":[{"when":["x"],"then":["answer"]}]}),
        vec![named("parameter", "text", raw), link("result-type", term)],
    )?;
    let identity = |schema| {
        (
            json!({"type":"method","parameters":["x"],"steps":[{"op":"input","name":"x"}]}),
            vec![named("parameter", "x", schema), link("result-type", schema)],
        )
    };
    let (body, links) = identity(term);
    let copy = study.define(body, links)?;
    let (body, links) = identity(raw);
    let diagnose = study.define(body, links)?;
    let claim = study.put(
        Kind::Claim,
        json!({"predicate":"derivable","goal":["answer"]}),
        vec![link("science-rule", rule)],
    )?;
    let arg = study.put(
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("claim", claim),
            link("science-rule", rule),
            named("claim-input", "text", claim),
        ],
    )?;
    let policy = |op, program, require| -> Result<_> {
        let interpretation = study.put(
            Kind::Derivation,
            json!({"facts":{"x":[op,"a"]}}),
            vec![named("argument", "a", arg), link("method", program)],
        )?;
        let mut policy = Permissions {
            synthesis: Some(interpretation),
            ..Default::default()
        }
        .document("reader", &study.definitions)?;
        if require {
            policy
                .fields
                .insert("source_required_for".into(), json!(["derivable"]));
        }
        study.db.document(&policy, study.access)
    };
    let permitted = policy("value", copy, false)?;
    let blocked = policy("value", copy, true)?;
    let diagnostics = policy("evidence", diagnose, true)?;
    let head = study
        .db
        .snapshot_id("required source", Default::default())?;
    let assess = |policy, standing| {
        checked(
            &study.db,
            head,
            &budgeted_query(claim, policy, &[arg], 2_000)?,
            standing,
        )
    };
    assert!(assess(permitted, Standing::Supported)?.synthesis.is_some());
    let denied = assess(blocked, Standing::Unresolved)?;
    assert!(denied.synthesis.is_none());
    assert!(denied.open_tasks.keys().any(|key| key.inputs.contains(&arg)
        && key.criterion.as_deref() == Some(Problem::UncheckedArgument(arg).code())));
    let evidence = assess(diagnostics, Standing::Unresolved)?
        .synthesis
        .unwrap();
    let naome_protocol::science::Value::Bytes { data, .. } = evidence.calculation.value else {
        panic!("missing diagnostic evidence")
    };
    let fields: Value = serde_json::from_slice(&data)?;
    assert_eq!(fields["checked"], false);
    assert_eq!(fields["argument"]["source_required"], true);
    assert_eq!(fields["branches"].as_array().unwrap().len(), 1);
    Ok(())
}

#[test]
fn the_primary_judgment_can_use_claim_fields_and_non_boolean_contributions() -> Result<()> {
    let access = Id::blob(PUBLIC);
    let mut study = Study::with_access(access)?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let category = study.define(
        json!({"type":"vocabulary","terms":["a","b","c","d","e"]}),
        vec![],
    )?;
    let sequence = study.define(
        json!({"type":"sequence"}),
        vec![link("item-type", category)],
    )?;
    // The test proposition has a single decimal digit as its final field. Classify
    // the distance from that anchor without first collapsing it to true or false.
    let rule = study.wasm(
        &[("text", raw), ("x", count)],
        Some(category),
        "
        i32.const 0 i32.const 97
        local.get $ptr local.get $len i32.add i32.const 16 i32.sub i32.load8_u i32.add
        local.get $ptr local.get $ptr i32.load i32.add i32.load8_u offset=2
        i32.const 48 i32.sub i32.sub i32.store8 i64.const 1",
    )?;
    // Preserve all interpretations as a named result of this procedure.
    let judgment = study.wasm(
        &[("readings", sequence)],
        Some(raw),
        "
        local.get $ptr i32.const 4 i32.add i64.extend_i32_u i64.const 32 i64.shl
        local.get $ptr i64.load32_u i64.or",
    )?;
    let feature = study.put(
        Kind::Question,
        json!({"task":"compare perspectives"}),
        vec![],
    )?;
    let cutoff = study
        .db
        .deposit_manifest(&study.db.snapshot("features", Default::default())?)?;
    let claim = |n| {
        study.put(
            Kind::Claim,
            json!({"predicate":"interpret","threshold":n}),
            vec![link("science-rule", rule), link("question", feature)],
        )
    };
    let target = claim(2)?;
    let changed = claim(3)?;
    let key = SigningKey::from_bytes(&[17; 32]);
    let sign = |id, role| {
        study
            .db
            .document(&attest(id, SCOPE, role, "research-policy", &key)?, access)
    };
    let argument = |target, fields, number| -> Result<_> {
        let id = study.put(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            vec![
                link("claim", target),
                link("science-rule", rule),
                named("claim-input", "text", fields),
                named("input", "x", study.number(unit, number)?),
            ],
        )?;
        sign(id, "data-origin")?;
        Ok(id)
    };
    let a = argument(target, target, 2)?;
    let b = argument(target, target, 6)?;
    let moved = argument(changed, changed, 6)?;
    let forged = argument(target, changed, 6)?;
    let series = study.put(Kind::Derivation, json!({"fact":"value"}), vec![])?;
    let aggregate = study.put(
        Kind::Derivation,
        json!({"facts":{},"all_arguments":true}),
        vec![
            link("method", judgment),
            named("series", "readings", series),
        ],
    )?;
    let extra = study.put(
        Kind::Derivation,
        json!({"all_arguments":true,"description":"Repeat the calculation."}),
        vec![
            link("method", judgment),
            named("series", "readings", series),
        ],
    )?;
    let trusted = PublicKey::from(key.verifying_key());
    let register = |programs: Vec<Id>, combined: bool| -> Result<Id> {
        let mut policy = Permissions {
            judgment: Some(aggregate),
            synthesis: combined.then_some(aggregate),
            interpretations: if combined {
                vec![("replicate".into(), extra)]
            } else {
                vec![]
            },
            wasm: programs.into_iter().map(|id| (id, GRANT)).collect(),
            ..Default::default()
        }
        .document("reader", &study.definitions)?;
        policy.fields.insert(
            "keys".into(),
            json!({"data-origin":[trusted],"notice":[trusted]}),
        );
        study.db.document(&policy, access)
    };
    let grant = register(vec![rule, judgment], false)?;
    let denied = register(vec![rule], false)?;
    let ordinary = study.permit(&[rule, judgment])?;
    let mixed = register(vec![rule, judgment], true)?;
    let query = |target, arguments: &[Id], policy| budgeted_query(target, policy, arguments, 5_000);
    let base = study.db.snapshot("interpretations", [cutoff].into())?;
    let head = base.id()?;
    let q = query(target, &[a, b], grant)?;
    let absent = naome_protocol::evaluation::assess(
        &study.db,
        &base,
        &query(Id::blob(b"absent target"), &[a], grant)?,
    )?;
    assert_eq!(absent.result, None);
    assert!(matches!(absent.judgment, Some(Judgment::Open { .. })));
    assert!(!absent.horizon_complete);
    let (id, receipt) = study.db.assess_and_deposit(head, &q)?;
    assert_eq!(receipt.result, None);
    assert_eq!(
        receipt
            .claim_standing(None)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::TypedJudgment
    );
    assert!(receipt.open_tasks.is_empty(), "{receipt:?}");
    assert!(
        receipt
            .argument_evidence
            .iter()
            .all(|proof| proof.result.is_none())
    );
    let value = |r: &Receipt| {
        let conclusion = &r.judgment.as_ref().unwrap().issued().unwrap().calculation;
        assert_eq!(conclusion.wasm.len(), 1);
        assert_eq!(conclusion.wasm[&judgment].calls, 1);
        for branch in &r.branches {
            let naome_protocol::evaluation::ReceiptBranch::Calculation { calculation } = branch
            else {
                panic!("missing interpretation")
            };
            assert_eq!(calculation.wasm.len(), 1);
            assert_eq!(calculation.wasm[&rule].calls, 1);
        }
        json!(conclusion.value)["hex"].clone()
    };
    assert_eq!(
        value(&receipt),
        if a < b {
            "01000000610100000065"
        } else {
            "01000000650100000061"
        }
    );
    let (both, combined) = study
        .db
        .assess_and_deposit(head, &query(target, &[a, b], mixed)?)?;
    assert_eq!(combined.judgment, receipt.judgment);
    assert_eq!(
        combined.synthesis.as_ref(),
        combined.judgment.as_ref().unwrap().issued()
    );
    assert_eq!(combined.result, None);
    assert!(combined.claim_standing(None).is_err());
    assert!(combined.open_tasks.is_empty());
    assert!(study.db.replay_local_assessment(both)?.matches);
    let (_, one) = study
        .db
        .assess_and_deposit(head, &query(target, &[b], grant)?)?;
    assert_eq!(value(&one), "0100000065");
    let (_, other) = study
        .db
        .assess_and_deposit(head, &query(changed, &[moved], grant)?)?;
    assert_eq!(value(&other), "0100000064");
    let (_, reverse) = study
        .db
        .assess_and_deposit(head, &query(target, &[b, a], grant)?)?;
    assert_eq!(receipt.judgment, reverse.judgment);
    assert!(study.db.replay_local_assessment(id)?.matches);
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, base.id()?)?;
    assert_eq!(peer.assess_and_deposit(head, &q)?.0, id);
    for invalid in [
        query(target, &[a, forged], grant)?,
        query(target, &[a, b], denied)?,
    ] {
        let (open, report) = study.db.assess_and_deposit(head, &invalid)?;
        assert_eq!(report.result, None);
        assert!(report.claim_standing(None).is_err());
        assert!(matches!(report.judgment, Some(Judgment::Open { .. })));
        assert!(report.open_tasks.keys().any(|key| key.code == "judgment"));
        assert!(study.db.replay_local_assessment(open)?.matches);
        assert!(report.judgment.as_ref().unwrap().issued().is_none());
    }
    unresolved(
        &study.db,
        head,
        &query(target, &[a, b], ordinary)?,
        Problem::Incompatible,
    )?;
    let issued = study.db.snapshot("issued", [head].into())?;
    study.db.verify_origin(&issued, id, "synthetic")?;
    let mixed_request = support::review_request(
        cutoff,
        issued.id()?,
        mixed,
        vec![support::review_case(feature, both, "first")],
    );
    let original = study.db.review_evidence(&mixed_request)?;
    assert!(original.rows[0].rejection.is_none(), "{:?}", original.rows);
    let secondary = study.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"Recheck the extra interpretation."}),
        vec![link("target", extra)],
    )?;
    sign(secondary, "notice")?;
    let changed = study
        .db
        .snapshot_id("new interpretation evidence", [issued.id()?].into())?;
    let revision = study.db.reassess(changed, both, &[], None)?;
    assert_eq!(revision.receipt.judgment, combined.judgment);
    assert_eq!(revision.receipt.synthesis, combined.synthesis);
    assert!(
        revision.receipt.interpretations["replicate"]
            .issued()
            .is_none()
    );
    assert!(study.db.replay_local_assessment(both)?.matches);
    assert!(study.db.replay_local_assessment(revision.id)?.matches);
    let latest = study.db.review_evidence(&ReviewRequest {
        horizon: changed,
        ..mixed_request.clone()
    })?;
    assert_eq!(
        latest.rows[0].rejection.as_ref().unwrap().code,
        RejectionCode::ReassessmentRequired
    );
    let historical = study.db.review_evidence(&ReviewRequest {
        horizon: changed,
        standing: ReviewStanding::Historical,
        ..mixed_request
    })?;
    assert!(historical.rows[0].rejection.is_none());
    let mut altered = study.db.read(&issued, id, "read")?;
    altered.fields.get_mut("original_transcript").unwrap()["judgment"] = json!(null);
    let forged_id = study.db.document(&altered, access)?;
    let notice = study.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"judge no longer valid"}),
        vec![link("target", judgment)],
    )?;
    sign(notice, "notice")?;
    let after = study.db.snapshot("new evidence", [issued.id()?].into())?;
    let (_, current) = study.db.assess_and_deposit(after.id()?, &q)?;
    assert!(matches!(current.judgment, Some(Judgment::Open { .. })));
    let mut required = q.clone();
    required.required_notices.push(notice);
    let (reviewed, challenged) = study.db.assess_and_deposit(after.id()?, &required)?;
    assert!(challenged.horizon_complete);
    assert_eq!(challenged.applicable_notices, [notice].into());
    assert_eq!(challenged, current);
    assert!(study.db.replay_local_assessment(reviewed)?.matches);
    let row = |receipt| support::review_case(feature, receipt, "first");
    let request = ReviewRequest {
        standing: ReviewStanding::Historical,
        ..support::review_request(cutoff, after.id()?, grant, vec![row(id), row(forged_id)])
    };
    let recipient = Archive::memory()?;
    recipient.merge_head(&study.db, after.id()?)?;
    for db in [&study.db, &recipient] {
        assert!(db.replay_assessment(&db.head(after.id()?)?, id)?.matches);
        let past = db.review_evidence(&request)?;
        assert_eq!(
            past.rows
                .iter()
                .filter(|row| row.rejection.is_none())
                .map(|row| row.receipt)
                .collect::<Vec<_>>(),
            [id],
            "{:?}",
            past.rows
        );
        assert_eq!(
            past.rows[1].rejection.as_ref().unwrap().code,
            RejectionCode::ReplayMismatch
        );
        let now = db.review_evidence(&ReviewRequest {
            standing: ReviewStanding::Current,
            ..request.clone()
        })?;
        assert_eq!(
            now.rows[0].rejection.as_ref().unwrap().code,
            RejectionCode::ReassessmentRequired
        );
    }
    Ok(())
}
