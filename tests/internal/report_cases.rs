//! Compare projected observations with a direct union over the original arguments.
use super::*;
use crate::evaluation::Status;

#[test]
fn forwarding_preserves_each_arguments_inheritance_emptiness_and_unknowns() -> Result<()> {
    let condition = Id::record(b"alternative");
    let observation = |tag: u8| Report {
        occurrence: Id::record(&[tag]),
        values: BTreeMap::new(),
        sources: BTreeMap::new(),
    };
    let initial = [None, Some(BTreeSet::new()), Some([observation(1)].into())];
    let changes = [
        None,
        Some(None),
        Some(Some(BTreeSet::new())),
        Some(Some([observation(2)].into())),
    ];
    let choices = initial.len() * changes.len();
    // Two arguments may supply the same observation. Replacing just one
    // must not remove the other, even around a neutral or unknown argument.
    for mut combination in 0..choices.pow(3) {
        let mut receipt = Receipt {
            horizon_complete: true,
            ..Receipt::default()
        };
        let mut expected = [Some(BTreeSet::new()), Some(BTreeSet::new())];
        for i in 0..3 {
            let code = combination % choices;
            combination /= choices;
            let base = &initial[code / changes.len()];
            let change = &changes[code % changes.len()];
            for (known, values) in expected
                .iter_mut()
                .zip([base, change.as_ref().unwrap_or(base)])
            {
                if let Some(values) = values {
                    if let Some(set) = known {
                        set.extend(values.iter().cloned());
                    }
                } else {
                    *known = None;
                }
            }
            let argument = Id::record(&[b'a', i]);
            let mut proof = ArgumentEvidence::new(argument, None, false, &receipt);
            proof.method = Some("delegated".into());
            proof.basis = Some(WarrantBasis::Delegated);
            proof.result = Some(Standing::Contested);
            proof.qualitative_only = base.as_ref().is_some_and(BTreeSet::is_empty);
            proof.report_cases_checked = true;
            receipt
                .branches
                .extend(base.iter().flatten().map(|report| ReceiptBranch::Report {
                    condition: None,
                    report: report.clone(),
                }));
            receipt.branches.push(ReceiptBranch::Score {
                argument,
                condition: Some(condition),
                criterion: "precision".into(),
                result: None,
                score: Status::Fail,
            });
            receipt.branches.push(ReceiptBranch::Delegated {
                condition,
                conditional_result: None,
                result: Standing::Supported,
                reports: change.clone(),
            });
            proof.branches.end = receipt.branches.len();
            receipt.argument_evidence.push(proof);
        }
        receipt.validate_argument_ranges()?;
        let mut overrides = BTreeMap::new();
        let base = receipt.report_projection(None, Some(&mut overrides))?;
        let selected = overrides.remove(&condition).unwrap_or_else(|| base.clone());
        assert_eq!([owned(base), owned(selected)], expected);
        assert_eq!(receipt.outcomes(None)?, expected[0]);
        assert_eq!(receipt.outcomes(Some(condition))?, expected[1]);
        assert_eq!(
            receipt.claim_standing(Some(condition))?,
            Standing::Supported
        );
    }
    Ok(())
}
