use super::{ArgumentEvidence, Receipt, ReceiptBranch, Status};
use crate::prelude::*;

#[test]
fn an_outcome_cited_as_a_source_keeps_both_coordinate_scopes() -> Result<()> {
    use super::{Notice, usage::EvidenceUse};
    use crate::profile::{link, measurement_profile};
    let doc = |kind, fields, links| Document::new(kind, "gauge", "survey", fields, links);
    let [claim, first, second, input, receipt] =
        ["claim", "first", "second", "argument", "receipt"].map(|s| Id::record(s.as_bytes()));
    let reading = |event| {
        doc(
            Kind::Occurrence,
            json!({"event":event}),
            vec![measurement_profile()],
        )
    };
    let reported = vec![
        link("claim", claim),
        link("outcome", first),
        link("outcome", second),
    ];
    let docs = Documents::from([
        (
            claim,
            doc(
                Kind::Claim,
                json!({"event": 1}),
                vec![
                    measurement_profile(),
                    link("report-rule", Id::record(b"method")),
                    link("source-input", first),
                ],
            )?,
        ),
        (first, reading(1)?),
        (second, reading(2)?),
        (
            input,
            doc(Kind::Argument, json!({"method":"defined-rule"}), reported)?,
        ),
        (
            receipt,
            doc(
                Kind::Assessment,
                json!({}),
                vec![link("claim", claim), link("argument", input)],
            )?,
        ),
    ]);
    let forwarded = doc(
        Kind::Argument,
        json!({"method":"delegated"}),
        vec![link("claim", claim), link("receipt", receipt)],
    )?;
    let withdrawal = doc(
        Kind::Notice,
        json!({"action":"withdraw","interval":[3,4]}),
        vec![],
    )?;
    for argument in [&docs[&input], &forwarded] {
        let usage = EvidenceUse::resolve(Some(argument), |id| docs.get(&id));
        let events = |id| usage.measurements(id).map(|m| m.event).collect::<Vec<_>>();
        assert_eq!(events(first), [Some(1), None]);
        assert_eq!(events(second), [Some(2)]);
        assert_eq!(events(input), [None]);
        let disjoint = usage.disjoint_outcomes(Notice(&withdrawal)).unwrap();
        assert!(!disjoint(first));
        assert!(disjoint(second));
    }
    Ok(())
}

#[test]
fn joining_receipt_slices_preserves_global_checks_and_argument_order() -> Result<()> {
    let mut receipt = Receipt::default();
    let ids = [b"a", b"b", b"c", b"d"].map(|name| Id::record(name));
    for (i, range) in [1..3, 3..3, 4..4, 4..5].into_iter().enumerate() {
        let mut proof = ArgumentEvidence::new(ids[i], None, false, &receipt);
        proof.checks = range;
        // Check ownership is ordered. The branch ranges only need to partition the list.
        proof.branches = 3 - i..4 - i;
        receipt.argument_evidence.push(proof);
        receipt
            .branches
            .push(ReceiptBranch::Diagnostic(json!({"index": i})));
    }
    for i in 0..6 {
        receipt.check("ordered", Status::Pass, &i.to_string(), &[]);
    }
    receipt.validate_argument_ranges()?;
    let bytes = serde_json::to_vec(&receipt)?;
    let actual: Vec<_> = receipt
        .attributed_checks()
        .map(|(owner, check)| (owner.map(|a| a.argument), check.basis.as_str()))
        .collect();
    assert_eq!(
        actual,
        [
            (None, "0"),
            (Some(ids[0]), "1"),
            (Some(ids[0]), "2"),
            (None, "3"),
            (Some(ids[3]), "4"),
            (None, "5")
        ]
    );
    for (i, view) in receipt.arguments().enumerate() {
        let view = view?;
        assert_eq!(view.proof.argument, ids[i]);
        assert_eq!(view.checks.len(), [2, 0, 0, 1][i]);
        assert_eq!(view.branches, &receipt.branches[3 - i..4 - i]);
    }
    assert_eq!(serde_json::to_vec(&receipt)?, bytes);
    for range in [2..4, 5..6, 3..7] {
        receipt.argument_evidence[1].checks = range;
        assert!(receipt.validate_argument_ranges().is_err());
    }
    receipt.argument_evidence[1].checks = 3..3;
    for range in [1..2, 2..2, 2..5] {
        receipt.argument_evidence[1].branches = range;
        assert!(receipt.validate_argument_ranges().is_err());
    }
    Ok(())
}

#[test]
fn forwarded_scores_keep_their_slots_without_casting_case_votes() -> Result<()> {
    use super::{Standing, WarrantBasis};
    let argument = Id::record(b"source");
    let [first, second] = [b"a", b"b"].map(|v| Id::record(v));
    let build = |scores: [Status; 3]| {
        let mut receipt = Receipt {
            horizon_complete: true,
            ..Receipt::default()
        };
        let mut proof = ArgumentEvidence::new(Id::record(b"delegate"), None, false, &receipt);
        proof.method = Some("delegated".into());
        proof.basis = Some(WarrantBasis::Delegated);
        for (condition, score) in [first, first, second].into_iter().zip(scores) {
            receipt.branches.push(ReceiptBranch::Score {
                argument,
                criterion: "stability".into(),
                condition: Some(condition),
                result: None,
                score,
            });
        }
        proof.branches.end = receipt.branches.len();
        receipt.argument_evidence.push(proof);
        receipt
    };
    let a = build([Status::Pass, Status::NotApplicable, Status::Fail]);
    let b = build([Status::NotApplicable, Status::Pass, Status::Fail]);
    a.validate_argument_ranges()?;
    assert_eq!(
        a.branch_scores(None).collect::<Vec<_>>(),
        [Some(Status::Pass), None, Some(Status::Fail)]
    );
    assert!(!a.same_observations(&b, None)?);
    assert!(!a.same_observations(&b, Some(first))?);
    assert!(a.same_observations(&b, Some(second))?);
    let view = a.arguments().next().unwrap()?;
    assert_eq!(view.score(), Status::Unknown);
    assert!(view.conditions().next().is_none());
    assert_eq!(a.claim_standing(None)?, Standing::Unresolved);
    assert!(a.claim_standing(Some(first)).is_err());
    Ok(())
}
