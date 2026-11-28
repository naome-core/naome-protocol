use super::{EVALUATOR_ID, Standing, assess_for_evaluator};
use crate::{
    fixture,
    profile::{Kind, PUBLIC, link},
    store::Archive,
    wire::{Format, Id},
};
use anyhow::Result;
use serde_json::json;

#[test]
fn archived_and_current_rules_apply_their_own_manifest_encoding() -> Result<()> {
    for canonical in [false, true] {
        let archive = Archive::memory()?;
        let case = fixture::seed(&archive, Format::A)?;
        let west = archive.snapshot("West", Default::default())?;
        let bytes = if canonical {
            west.manifest()?.bytes()?
        } else {
            serde_json::to_vec_pretty(west.manifest()?)?
        };
        let id = archive.blob(&bytes, Id::blob(PUBLIC))?;
        let witness = fixture::put(
            &archive,
            Format::A,
            Kind::Occurrence,
            "West",
            "notice-horizon",
            json!({"time": 99}),
            vec![link("inventory", id)],
        )?;
        fixture::sign(&archive, Format::A, witness, "notice-horizon", "horizon", 5)?;
        let head = archive.snapshot("authority review", Default::default())?;
        let mut query = case.queries[2].clone();
        query.current_at = Some(100);
        let old = assess_for_evaluator(&archive, &head, &query, "rep-rust-rules-5")?;
        assert!(old.horizon_complete);
        assert_eq!(old.result, Some(Standing::Supported));
        let new = assess_for_evaluator(&archive, &head, &query, EVALUATOR_ID)?;
        assert_eq!(new.horizon_complete, canonical);
        if canonical {
            let mut current = serde_json::to_value(&new)?;
            assert!(
                current
                    .as_object_mut()
                    .unwrap()
                    .remove("argument_evidence")
                    .is_some()
            );
            assert_eq!(current, serde_json::to_value(&old)?);
        } else {
            assert_eq!(new.result, Some(Standing::Unresolved));
            assert!(
                new.obligations
                    .contains("required notice authority unavailable or stale: West")
            );
        }
    }
    Ok(())
}

#[test]
fn record_budget_suffix_keeps_the_previous_receipt_replayable() -> Result<()> {
    let a = Archive::memory()?;
    let case = fixture::seed(&a, Format::A)?;
    let s = a.head(case.s0)?;
    let mut q = case.queries[0].clone();
    q.budget = 2;
    let old = "rep-rust-rules-6";
    let transcript = assess_for_evaluator(&a, &s, &q, old)?;
    let id = super::deposit_receipt_for_evaluator(&a, &s, &q, &transcript, Format::A, old, None)?;
    // Exact receipt returned by the preceding packaged executable, commit 3aabddd.
    assert_eq!(
        id.to_string(),
        "1:0:afe0fa7e184a35af4c475283aa77d38076b6d9df6e05c4edf8d46475261bb17b"
    );
    let new = assess_for_evaluator(&a, &s, &q, EVALUATOR_ID)?;
    assert_eq!(new.result, transcript.result);
    assert!(!new.horizon_complete);
    let from = new.unscanned_records_from.unwrap();
    assert_eq!(new.frontier, [from].into());
    assert_eq!(
        s.records()
            .filter(|id| *id >= from)
            .collect::<std::collections::BTreeSet<_>>(),
        transcript.frontier
    );
    Ok(())
}

#[test]
fn descending_grid_trace_replays_with_its_recorded_evaluator() -> Result<()> {
    let archive = Archive::memory()?;
    let put = |kind, scope: &str, fields, links| {
        fixture::put(&archive, Format::A, kind, "grid", scope, fields, links)
    };
    let policy = put(
        Kind::Policy,
        "research-policy-1",
        json!({"keys": {}, "acquisition_basis": "admitted-custody"}),
        vec![],
    )?;
    let claim = put(
        Kind::Claim,
        "audit",
        json!({"predicate": "exact-translation"}),
        vec![],
    )?;
    let profile = |unit, functional| {
        put(
            Kind::Profile,
            "audit",
            json!({"unit": unit, "functional": functional, "max_um": 1000, "step_um": 1}),
            vec![],
        )
    };
    let source = profile("um", "peak-to-peak")?;
    let target = profile("mm", "endpoint-change")?;
    let trace = put(
        Kind::Occurrence,
        "audit",
        json!({"positions_um": [125, 0]}),
        vec![],
    )?;
    let argument = put(
        Kind::Argument,
        "audit",
        json!({"method": "unit-grid-map"}),
        vec![
            link("claim", claim),
            link("source-profile", source),
            link("target-profile", target),
            link("trace", trace),
        ],
    )?;
    let head = archive.snapshot("grid", Default::default())?;
    let query = serde_json::from_value(json!({
        "arguments": [argument], "target": claim, "policy": policy, "budget": 1000
    }))?;
    for (evaluator, expected_mm) in [
        ("rep-rust-rules-9", "0.125"),
        ("rep-rust-rules-10", "-0.125"),
        (EVALUATOR_ID, "-0.125"),
    ] {
        let transcript = assess_for_evaluator(&archive, &head, &query, evaluator)?;
        assert_eq!(transcript.result, Some(Standing::Refuted));
        assert_eq!(
            transcript.branches[0]["reference_cases"][0]["target_mm"],
            expected_mm
        );
        assert_eq!(transcript.branches[1]["witness"]["target_um"], -125);
        let id = super::deposit_receipt_for_evaluator(
            &archive,
            &head,
            &query,
            &transcript,
            Format::A,
            evaluator,
            None,
        )?;
        if evaluator == "rep-rust-rules-9" {
            // Exact receipt emitted by the v0.1.9 executable for this input.
            assert_eq!(
                id.to_string(),
                "1:0:93933f7b9a30974e3856d33a41604e4ea4e3e332130ef5dc10011c242ad0ea2a"
            );
        }
        if evaluator == "rep-rust-rules-10" {
            // Receipt issued by the release-branch binary before reviewed warrants.
            assert_eq!(
                id.to_string(),
                "1:0:d65c81ea19ef0eac4b039a4f5b46eda5cb1f882f7d6660bff85c07d24930c0d4"
            );
        }
        assert!(archive.replay_local_assessment(id)?.matches);
    }
    Ok(())
}
