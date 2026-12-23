#![cfg(feature = "cli")]

use anyhow::Result;
use naome_protocol::learning::LabelSelector;
use naome_protocol::{
    evaluation::{self, Query, Standing},
    fixture::{self, put},
    learning::{Example, RejectionCode, TrainingRequest},
    profile::{Document, Kind, PUBLIC, READ_ONLY, link},
    store::Archive,
    wire::{Id, Record},
};
use serde_json::json;
use std::collections::BTreeSet;

// Derivations identify the sorted grant, independent of the test process's map order.
fn training_grant(project: &str, start: u64, expires: u64) -> Result<Vec<u8>> {
    let mut grant = json!({
        "version":1,"purposes":["read","train"],
        "training":{"project":project,"not_before":start,"expires":expires}
    });
    grant.sort_all_objects();
    Ok(serde_json::to_vec(&grant)?)
}

#[test]
fn learning_cutoff_permissions_independence_and_false_labels() -> Result<()> {
    let a = Archive::memory()?;
    let i = fixture::seed(&a)?;
    let s = a.head(i.published)?;
    let plan = a.read(&s, i.queries[0].arguments[0], "read")?.one("plan")?;
    let req = TrainingRequest {
        feature_cutoff: i.feature_cutoff,
        forecast_plan: Some(plan),
        label_head: i.published,
        policy: i.policy,
        standing: Default::default(),
        project: None,
        examples: vec![
            Example {
                features: vec![plan],
                label: i.labels[0],
                partition: "train".into(),
            },
            Example {
                features: vec![plan],
                label: i.labels[1],
                partition: "test".into(),
            },
            Example {
                features: vec![i.control],
                label: i.labels[2],
                partition: "train".into(),
            },
        ],
        independent_roles: ["calibration".into()].into(),
        binary: true,
    };
    let m = a.training_manifest(&req)?;
    assert!(m.included().next().is_none());
    assert_eq!(
        m.rows.iter().filter(|row| row.rejection.is_some()).count(),
        3
    );
    for row in &m.rows[..2] {
        assert_eq!(
            row.rejection.as_ref().map(|r| r.code),
            Some(RejectionCode::PartitionConflict)
        );
    }
    let mut d = a.read(&s, i.labels[0], "read")?;
    d.fields.insert("value".into(), json!("fail"));
    let wrong = a.document(&d, Id::blob(PUBLIC))?;
    let sealed = a.document(&a.read(&s, plan, "read")?, Id::blob(READ_ONLY))?;
    let head = a.snapshot("later", [s.id()?].into())?.id()?;
    let req = TrainingRequest {
        feature_cutoff: head,
        label_head: head,
        examples: vec![
            Example {
                features: vec![plan],
                label: wrong,
                partition: "train".into(),
            },
            Example {
                features: vec![sealed],
                label: i.labels[3],
                partition: "train".into(),
            },
        ],
        ..req
    };
    assert!(a.training_manifest(&req)?.included().next().is_none());
    assert!(a.export(&a.head(head)?, "train")?.omitted.contains(&sealed));
    Ok(())
}

#[test]
fn cross_partition_exclusions_are_symmetric_and_ignore_ineligible_rows() -> Result<()> {
    let db = Archive::memory()?;
    let case = fixture::seed(&db)?;
    let feature = |group| {
        put(
            &db,
            Kind::Occurrence,
            "study",
            "cohort assignment",
            json!({}),
            vec![link("cohort", group)],
        )
    };
    let shared = feature(case.calibration)?;
    let independent = feature(case.control)?;
    let head = db
        .snapshot("recorded cohort assignments", [case.published].into())?
        .id()?;
    let row = |index: usize, feature, partition: &str| Example {
        features: vec![feature],
        label: case.labels[index],
        partition: partition.into(),
    };
    for (left, right) in [("train", "test"), ("test", "train"), ("B", "A")] {
        let candidates = [
            row(0, shared, left),
            row(1, shared, right),
            row(2, independent, right),
            Example {
                features: vec![independent],
                label: case.control,
                partition: left.into(),
            },
        ];
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2]] {
            let request = TrainingRequest {
                examples: order.map(|i| candidates[i].clone()).into(),
                label_head: head,
                feature_cutoff: head,
                policy: case.policy,
                forecast_plan: None,
                project: None,
                standing: Default::default(),
                independent_roles: ["cohort".into()].into(),
                binary: true,
            };
            let split = db.training_manifest(&request)?;
            assert_eq!(split.included().collect::<Vec<_>>(), [case.labels[2]]);
            assert_eq!(split.rows.len(), order.len());
            for (row, index) in split.rows.iter().zip(order) {
                assert_eq!(row.label, candidates[index].label);
                assert_eq!(
                    row.rejection.as_ref().map(|r| r.code),
                    match index {
                        0 | 1 => Some(RejectionCode::PartitionConflict),
                        2 => None,
                        _ => Some(RejectionCode::InvalidExample),
                    }
                );
            }
            let snapshot = db.snapshot("extracted", [head].into())?;
            let manifest = db.read(&snapshot, split.manifest, "read")?;
            assert_eq!(
                manifest.roles("label").collect::<Vec<_>>(),
                [case.labels[2]]
            );
            assert_eq!(manifest.field::<usize>("withheld_count")?, 3);
        }
    }
    Ok(())
}

#[test]
fn issuing_a_label_replays_the_original_evidence_on_each_peer() -> Result<()> {
    let sender = Archive::memory()?;
    let trial = fixture::seed(&sender)?;
    let original = sender.head(trial.s0)?;
    let mut query = trial.queries[2].clone();
    let source = sender
        .blob(b"archived measurement log", Id::blob(PUBLIC))?
        .id;
    let mut argument = sender.read(&original, query.arguments[0], "read")?;
    argument.inputs.push(link("evidence", source));
    let id = sender.document(&argument, Id::blob(PUBLIC))?;
    fixture::sign(&sender, id, &argument.scope, "data-origin", 7)?;
    query.arguments = id.into();
    let measured = sender.snapshot_id("measured", [trial.s0].into())?;
    let (receipt, _) = sender.assess_and_deposit(measured, &query)?;
    let publication = sender.snapshot("issued", [measured].into())?;
    let mut receiver = Archive::memory()?;
    let head = receiver.import_trusted_bundle(&sender.export(&publication, "read")?)?;
    let mut labels = BTreeSet::new();
    for peer in [&sender, &receiver] {
        let view = peer.head(head)?;
        assert!(peer.replay_assessment(&view, receipt)?.matches);
        labels.insert(peer.label(&view, receipt, "synthetic", LabelSelector::Claim)?);
        peer.withdraw(source)?;
        assert!(!peer.replay_assessment(&view, receipt)?.matches);
        let before = peer.snapshot_id("after withdrawal", [head].into())?;
        let error = peer
            .label(&view, receipt, "synthetic", LabelSelector::Claim)
            .unwrap_err();
        assert!(error.to_string().contains("do not replay"));
        assert_eq!(peer.snapshot_id("after withdrawal", [head].into())?, before);
    }
    assert_eq!(labels.len(), 1);
    Ok(())
}

#[test]
fn issuing_a_label_bounds_origin_discovery_on_local_and_imported_heads() -> Result<()> {
    let source = Archive::memory()?;
    let trial = fixture::seed(&source)?;
    let mut query = trial.queries[2].clone();
    let mut policy = source.read(&source.head(trial.s0)?, query.policy, "read")?;
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([hex::encode(
        fixture::fixture_key(9).verifying_key().to_bytes()
    )]);
    query.policy = source.document(&policy, Id::blob(PUBLIC))?;
    let old = source.snapshot_id("bounded policy", [trial.s0].into())?;
    // Include replay, origin lookup and the label's own grant check in the small archive.
    query.byte_limit = 128 * 1024;
    let (receipt, _) = source.assess_and_deposit(old, &query)?;
    let small = source.snapshot("assessed", [trial.published].into())?;
    let mut unindexed = Archive::memory()?;
    unindexed.import_trusted_bundle(&source.export(&small, "read")?)?;
    let expected = unindexed.label(
        &unindexed.head(small.id()?)?,
        receipt,
        "synthetic",
        LabelSelector::Claim,
    )?;

    for sequence in 0..48 {
        put(
            &source,
            Kind::Occurrence,
            "independent study",
            "other equipment",
            json!({"sequence":sequence,"notes":"x".repeat(8192)}),
            vec![],
        )?;
    }
    let large = source.snapshot("other observations", [small.id()?].into())?;
    let head = large.id()?;
    assert!(!large.objects.contains(&expected));
    assert_eq!(
        source.label(&large, receipt, "synthetic", LabelSelector::Claim)?,
        expected
    );

    let mut receiver = Archive::memory()?;
    receiver.import_trusted_bundle(&source.export(&large, "read")?)?;
    let received = receiver.head(head)?;
    let before = receiver.snapshot_id("origin lookup", [head].into())?;
    let error = receiver
        .label(&received, receipt, "synthetic", LabelSelector::Claim)
        .unwrap_err();
    assert!(error.to_string().contains("budget exhausted"), "{error}");
    assert_eq!(
        receiver.snapshot_id("origin lookup", [head].into())?,
        before
    );

    let page = source.export_exchange_page(head, None, 1024)?;
    assert!(receiver.import_pinned_exchange_page(head, &page)?.complete);
    assert_eq!(
        receiver.label(&received, receipt, "synthetic", LabelSelector::Claim)?,
        expected
    );
    Ok(())
}

#[test]
fn origin_discovery_stops_within_budget_in_an_unindexed_bundle_without_notice_keys() -> Result<()> {
    let source = Archive::memory()?;
    let trial = fixture::seed(&source)?;
    let original = source.head(trial.s0)?;
    let mut query = trial.queries[2].clone();
    query.budget = original.objects.len() + 16;
    let argument = query.arguments[0];
    let scope = source.read(&original, argument, "read")?.scope;
    let witness = fixture::sign(&source, argument, &scope, "data-origin", 7)?;
    let (receipt, _) = source.assess_and_deposit(trial.s0, &query)?;
    let small = source.snapshot("issued receipt", [trial.s0].into())?;
    let mut observations = 0;
    for sequence in 0..1024 {
        let record = Document::new(
            Kind::Occurrence,
            "Later observations",
            "field survey",
            json!({"sequence":sequence}),
            vec![],
        )?
        .encode(Id::blob(PUBLIC))?;
        if Id::record(&record.encode()) > witness {
            source.record(&record)?;
            observations += 1;
            if observations > query.budget {
                break;
            }
        }
    }
    assert!(observations > query.budget);
    let mut peer = Archive::memory()?;
    let large = source.snapshot("expanded archive", [small.id()?].into())?;
    let head = peer.import_trusted_bundle(&source.export(&large, "read")?)?;
    let label = source.label(&small, receipt, "synthetic", LabelSelector::Claim)?;
    let view = peer.head(head)?;
    assert_eq!(
        peer.label(&view, receipt, "synthetic", LabelSelector::Claim)?,
        label
    );
    Ok(())
}

#[test]
fn current_training_follows_the_selected_origin_and_its_scoped_withdrawal() -> Result<()> {
    let archive = Archive::memory()?;
    let trial = fixture::seed(&archive)?;
    let mut query = trial.queries[2].clone();
    let base = archive.head(trial.s0)?;
    let arg = query.arguments[0];
    let argument = archive.read(&base, arg, "read")?;
    let scope = &argument.scope;
    let plan = argument.one("plan")?;
    let key = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let mut policy = archive.read(&base, query.policy, "read")?;
    let keys = policy.fields.get_mut("keys").unwrap();
    keys["data-origin"] = json!([key(7), key(8)]);
    keys["notice"] = json!([key(9)]);
    query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    let mut origins = [
        fixture::sign(&archive, arg, scope, "data-origin", 7)?,
        fixture::sign(&archive, arg, scope, "data-origin", 8)?,
    ];
    origins.sort();
    let withdraw = |target, interval: Option<[i64; 2]>| -> Result<()> {
        let mut fields = json!({"action":"withdraw","reason":"Origin audit"});
        if let Some(interval) = interval {
            fields["interval"] = json!(interval);
        }
        let notice = put(
            &archive,
            Kind::Notice,
            &argument.subject,
            scope,
            fields,
            vec![link("target", target)],
        )?;
        fixture::sign(&archive, notice, scope, "notice", 9)?;
        Ok(())
    };
    withdraw(trial.control, None)?;
    withdraw(origins[0], Some([3, 5]))?;
    let assessed_at =
        archive.snapshot_id("unrelated and later-event withdrawals", Default::default())?;
    let (receipt, result) = archive.assess_and_deposit(assessed_at, &query)?;
    assert!(result.applicable_notices.is_empty());
    let mut labels = Vec::new();
    for selected in origins {
        let head = archive.snapshot("issue at this notice horizon", Default::default())?;
        let label = archive.label(&head, receipt, "synthetic", LabelSelector::Claim)?;
        let issued = archive.snapshot("extract current label", Default::default())?;
        assert_eq!(
            archive
                .read(&issued, label, "read")?
                .one("origin-attestation")?,
            selected
        );
        labels.push(label);
        let request = TrainingRequest {
            feature_cutoff: trial.feature_cutoff,
            label_head: issued.id()?,
            policy: query.policy,
            standing: Default::default(),
            forecast_plan: Some(plan),
            project: None,
            examples: labels
                .iter()
                .map(|&id| Example {
                    features: vec![plan],
                    label: id,
                    partition: "train".into(),
                })
                .collect(),
            independent_roles: Default::default(),
            binary: true,
        };
        let extraction = archive.training_manifest(&request)?;
        assert_eq!(extraction.included().collect::<Vec<_>>(), [label]);
        if labels.len() == 2 {
            assert_eq!(
                extraction.rows[0].rejection.as_ref().map(|r| r.code),
                Some(RejectionCode::ReassessmentRequired)
            );
        }
        withdraw(selected, None)?;
    }
    let head = archive.snapshot("both origin attestations withdrawn", Default::default())?;
    assert!(
        archive
            .label(&head, receipt, "synthetic", LabelSelector::Claim)
            .is_err()
    );
    Ok(())
}

#[test]
fn origin_budget_counts_only_candidates_examined_before_the_witness() -> Result<()> {
    let source = Archive::memory()?;
    let trial = fixture::seed(&source)?;
    let original = source.head(trial.s0)?;
    let mut query = trial.queries[2].clone();
    query.budget = original.objects.len();
    let argument = query.arguments[0];
    let scope = source.read(&original, argument, "read")?.scope;
    let witness = fixture::sign(&source, argument, &scope, "data-origin", 7)?;
    let (receipt, _) = source.assess_and_deposit(trial.s0, &query)?;

    let mut earlier = Vec::new();
    let mut later = 0;
    for sequence in 0.. {
        let record = Document::new(
            Kind::Occurrence,
            "follow-up",
            &scope,
            json!({"sequence":sequence}),
            vec![link("argument", argument)],
        )?
        .encode(Id::blob(PUBLIC))?;
        if Id::record(&record.encode()) < witness {
            if earlier.len() < query.budget {
                earlier.push(record);
            }
        } else if later < query.budget {
            source.record(&record)?;
            later += 1;
        }
        if earlier.len() == query.budget && later == query.budget {
            break;
        }
    }
    for exhausted in [false, true] {
        if exhausted {
            for record in &earlier {
                source.record(record)?;
            }
        }
        let head = source.snapshot("origin references", [trial.s0].into())?;
        let mut receiver = Archive::memory()?;
        let page = source.export_exchange_page(head.id()?, None, 1024)?;
        assert!(
            receiver
                .import_pinned_exchange_page(head.id()?, &page)?
                .complete
        );
        for peer in [&source, &receiver] {
            let view = peer.head(head.id()?)?;
            let result = peer.label(&view, receipt, "synthetic", LabelSelector::Claim);
            if exhausted {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "origin candidate budget exhausted"
                );
            } else {
                let id = result?;
                let labeled = peer.snapshot("label issued", [head.id()?].into())?;
                assert_eq!(
                    peer.read(&labeled, id, "read")?.one("origin-attestation")?,
                    witness
                );
            }
        }
    }
    Ok(())
}

#[test]
fn only_the_current_evaluator_can_replay_reassess_or_label_receipts() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let original = archive.read_head(case.published, case.receipts[2], "read")?;
    let mut old = original.clone();
    old.fields
        .insert("evaluator".into(), json!("rep-rust-rules-13"));
    let id = archive.document(&old, Id::blob(PUBLIC))?;
    let head = archive.snapshot("received", [case.published].into())?;
    assert!(archive.replay_local_assessment(id).is_err());
    assert!(archive.reassess(head.id()?, id, &[], None).is_err());
    assert!(
        archive
            .label(&head, id, "synthetic", LabelSelector::Claim)
            .is_err()
    );
    assert!(archive.replay_local_assessment(case.receipts[2])?.matches);
    Ok(())
}

#[test]
fn training_reuses_inventories_without_widening_query_budgets() -> Result<()> {
    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let evidence = archive.head(case.published)?;
    let query = &case.queries[2];
    let plan = archive
        .read(&evidence, query.arguments[0], "read")?
        .one("plan")?;
    let mut records = evidence.objects.iter().filter(|id| id.is_record());
    let record_count = records.clone().count();
    let record_bytes = records.try_fold(0, |total, &id| -> Result<usize> {
        Ok(total + archive.resolve(&evidence, id, "read")?.len())
    })?;
    let byte_limit = 4 * record_bytes;
    let queries = [
        query.clone(),
        Query {
            budget: record_count,
            ..query.clone()
        },
        Query {
            byte_limit,
            ..query.clone()
        },
    ];
    // Alternate between two immutable horizons, returning to the first for the byte-budget replay.
    let second = archive.seal_members(
        "same evidence",
        [evidence.id()?].into(),
        evidence.objects.clone(),
    )?;
    let receipts = queries
        .iter()
        .enumerate()
        .map(|(index, query)| -> Result<Id> {
            let horizon = if index == 1 { &second } else { &evidence };
            let receipt = evaluation::assess(&archive, horizon, query)?;
            assert!(receipt.horizon_complete);
            assert_eq!(receipt.result, Some(Standing::Supported));
            evaluation::deposit_receipt(&archive, horizon, query, &receipt)
        })
        .collect::<Result<Vec<_>>>()?;
    let assessed = archive.snapshot("assessed", [case.published].into())?;
    let labels = receipts
        .into_iter()
        .map(|id| archive.label(&assessed, id, "synthetic", LabelSelector::Claim))
        .collect::<Result<Vec<_>>>()?;
    // The original cut has room for both the scan and grant reads. The later
    // review must still pay for the new evidence even with a warm replay cache.
    put(
        &archive,
        Kind::Occurrence,
        "later evidence",
        "test",
        json!({"text": "x".repeat(byte_limit + 1)}),
        vec![],
    )?;
    let labeled = archive.snapshot("labeled", [assessed.id()?].into())?;
    let mut request = TrainingRequest {
        feature_cutoff: case.feature_cutoff,
        forecast_plan: None,
        label_head: labeled.id()?,
        policy: case.policy,
        standing: Default::default(),
        project: None,
        examples: labels
            .iter()
            .map(|&label| Example {
                features: vec![plan],
                label,
                partition: "train".into(),
            })
            .collect(),
        independent_roles: BTreeSet::new(),
        binary: true,
    };
    let current = archive.training_manifest(&request)?;
    assert_eq!(current.included().collect::<Vec<_>>(), labels[..1]);
    for row in &current.rows[1..] {
        assert_eq!(
            row.rejection.as_ref().map(|r| r.code),
            Some(RejectionCode::ReassessmentRequired)
        );
    }
    request.standing = naome_protocol::learning::LabelStanding::Historical;
    assert_eq!(
        archive
            .training_manifest(&request)?
            .included()
            .collect::<Vec<_>>(),
        labels
    );
    Ok(())
}

#[test]
fn adoption_compares_frozen_arms_and_rejects_exposure() -> Result<()> {
    use naome_protocol::adoption::Adoption;
    let a = Archive::memory()?;
    let put = |k, body, edges| fixture::put(&a, k, "successor", "held-out trial", body, edges);
    let sample = put(Kind::Occurrence, json!({"sample":"held-out"}), vec![])?;
    let task = put(
        Kind::Question,
        json!({"question":"finite task"}),
        vec![link("sample", sample)],
    )?;
    let protected = put(
        Kind::Manifest,
        json!({"distribution":"one task"}),
        vec![link("task", task)],
    )?;
    let training = put(Kind::Manifest, json!({"distribution":"other data"}), vec![])?;
    let parent = put(
        Kind::Model,
        json!({"controller":"parent owner"}),
        vec![link("training", training)],
    )?;
    let candidate = put(
        Kind::Model,
        json!({"controller":hex::encode_upper(fixture::fixture_key(22).verifying_key().to_bytes())}),
        vec![link("parent", parent), link("training", training)],
    )?;
    let make_plan = |use_range, reassess_when| {
        put(
            Kind::Plan,
            json!({"rule":"paired-count","independent_roles":["sample"],"per_arm_budget":{"steps":100},"minimum_gain":1,"use_range":use_range,"reassess_when":reassess_when}),
            vec![
                link("parent", parent),
                link("candidate", candidate),
                link("protected", protected),
            ],
        )
    };
    let plan = make_plan("held-out family", "correction or regression")?;
    let no_scope = make_plan(" ", "correction or regression")?;
    let no_trigger = make_plan("held-out family", "")?;
    let sealed = a.snapshot("precommit", BTreeSet::new())?;
    let sealed_head = a.deposit_manifest(&sealed)?;
    let scoped = training_grant("trial-methods", 0, 4_102_444_800)?;
    a.blob(&scoped, Id::blob(PUBLIC))?;
    for (plan, exposures, grant, empty_field) in [
        (plan, 0, PUBLIC, None),
        (plan, 0, READ_ONLY, None),
        (plan, 0, scoped.as_slice(), None),
        (plan, 1, PUBLIC, None),
        (no_scope, 0, PUBLIC, Some("use_range")),
        (no_trigger, 0, PUBLIC, Some("reassess_when")),
    ] {
        let observation = a.document(&Document::new(
            Kind::Occurrence,
            "successor", "held-out trial",
            json!({"concealed_until_test":true,"previous_exposures":exposures,"candidate_budget":{"steps":100},"parent_budget":{"steps":100},"completed_per_arm":1}),
            vec![
                link("parent", parent),
                link("candidate", candidate),
                link("protected", protected),
                link("plan", plan),
                link("sealed-head", sealed_head),
                link("candidate-success", task),
            ],
        )?, Id::blob(grant))?;
        let sig = fixture::sign(&a, observation, "held-out trial", "trial-controller", 21)?;
        let head = a.snapshot("trial", [sealed_head].into())?;
        let request = Adoption {
            plan,
            sealed_head,
            observation,
            signature: sig,
        };
        let candidate_key = fixture::fixture_key(22);
        let same_controller =
            fixture::sign(&a, observation, "held-out trial", "trial-controller", 22)?;
        let same_controller_head = a.snapshot("same controller", [head.id()?].into())?;
        let same_controller_request = Adoption {
            signature: same_controller,
            ..request
        };
        assert_eq!(
            a.adoption(
                &same_controller_head,
                &same_controller_request,
                &[candidate_key.verifying_key().into()].into()
            )
            .unwrap_err()
            .to_string(),
            "independent trial control not established"
        );
        let result = a.adoption(
            &head,
            &request,
            &[naome_protocol::profile::PublicKey::from(
                fixture::fixture_key(21).verifying_key(),
            )]
            .into(),
        );
        if let Some(field) = empty_field {
            let report = naome_protocol::cli::error_report(&result.unwrap_err());
            assert_eq!(report["code"], "invalid_adoption_plan");
            assert_eq!(report["field"], field);
        } else if exposures == 0 {
            let id = result?;
            let issued = a.snapshot("decision", [head.id()?].into())?;
            let mut outcome = a.read(&issued, id, "read")?;
            assert!(outcome.field::<bool>("adopted")?);
            assert_eq!(outcome.one("rollback")?, parent);
            let public_decision = a.document(&outcome, Id::blob(PUBLIC))?;
            outcome.fields.remove("rule");
            let missing_rule = a.document(&outcome, Id::blob(PUBLIC))?;
            outcome.fields.insert("rule".into(), json!("unknown"));
            let unknown_rule = a.document(&outcome, Id::blob(PUBLIC))?;
            let published = a.snapshot("trial decisions", [issued.id()?].into())?;
            let mut receiver = Archive::memory()?;
            receiver.import_trusted_bundle(&a.export(&published, "read")?)?;
            let admitted = [naome_protocol::profile::PublicKey::from(
                fixture::fixture_key(21).verifying_key(),
            )]
            .into();
            for peer in [&a, &receiver] {
                let view = peer.head(published.id()?)?;
                assert_eq!(peer.adoption(&view, &request, &admitted)?, id);
                assert_eq!(
                    Record::decode(&peer.resolve(&view, id, "read")?)?.access,
                    Id::blob(grant)
                );
                for decision in [id, public_decision] {
                    assert_eq!(
                        peer.resolve_head(view.id()?, decision, "train").is_ok(),
                        grant == PUBLIC
                    );
                }
                for decision in [missing_rule, unknown_rule] {
                    assert!(peer.resolve_head(view.id()?, decision, "read").is_ok());
                    let err = peer
                        .resolve_head(view.id()?, decision, "train")
                        .unwrap_err();
                    assert_eq!(err.to_string(), "unsupported adoption rule");
                }
            }
        } else {
            assert!(result.is_err());
        }
    }
    Ok(())
}

#[test]
fn training_rejects_duplicate_targets_false_origins_and_superseded_labels() -> Result<()> {
    use naome_protocol::learning::LabelStanding;
    let a = Archive::memory()?;
    let i = fixture::seed(&a)?;
    let original = a.head(i.published)?;
    let plan = a
        .read(&original, i.queries[2].arguments[0], "read")?
        .one("plan")?;
    assert!(
        a.label(&original, i.receipts[2], "observed", LabelSelector::Claim)
            .is_err()
    );

    let mut req = TrainingRequest {
        feature_cutoff: i.feature_cutoff,
        label_head: i.published,
        policy: i.policy,
        standing: LabelStanding::Current,
        forecast_plan: Some(plan),
        project: None,
        examples: ["train", "test"]
            .iter()
            .map(|part| Example {
                features: vec![plan],
                label: i.labels[2],
                partition: (*part).into(),
            })
            .collect(),
        independent_roles: BTreeSet::new(),
        binary: true,
    };
    let split = a.training_manifest(&req)?;
    assert!(split.included().next().is_none());
    assert_eq!(
        split.rows[0].rejection.as_ref().map(|r| r.code),
        Some(RejectionCode::PartitionConflict)
    );
    req.examples[1].partition = "train".into();
    let repeated = a.training_manifest(&req)?;
    assert_eq!(repeated.included().collect::<Vec<_>>(), [i.labels[2]]);
    assert_eq!(
        repeated.rows[1].rejection.as_ref().map(|r| r.code),
        Some(RejectionCode::DuplicateExample)
    );

    req.examples.push(Example {
        label: i.labels[2],
        features: vec![],
        partition: "train".into(),
    });
    let mut invalid_pair = req.clone();
    invalid_pair.examples = vec![req.examples[2].clone(); 2];
    let invalid_rows = a.training_manifest(&invalid_pair)?.rows;
    assert_eq!(invalid_rows.len(), 2);
    assert!(
        invalid_rows.iter().all(
            |row| row.rejection.as_ref().map(|r| r.code) == Some(RejectionCode::InvalidExample)
        )
    );

    let review = a.review_releases(&req)?;
    let issued = a.snapshot("review audit", [review.review_horizon].into())?;
    let audit = a.read(&issued, review.review_receipt, "read")?;
    let rows = &audit.fields["rows"];
    assert_eq!(*rows, serde_json::to_value(&review.extraction.rows)?);
    assert_eq!(rows[0], json!({"label":i.labels[2]}));
    assert_eq!(rows[1]["rejection"]["code"], "duplicate_example");
    assert_eq!(rows[2]["rejection"]["code"], "invalid_example");
    let rejected: Vec<_> = audit
        .inputs
        .iter()
        .filter(|e| e.role == "withheld-label")
        .map(|edge| (edge.target, edge.qualifier.as_str()))
        .collect();
    assert_eq!(rejected, [(i.labels[2], "1"), (i.labels[2], "2")]);

    let mut incorrect = a.read(&original, i.labels[2], "read")?;
    incorrect.fields.insert("origin".into(), json!("observed"));
    let incorrect_id = a.document(&incorrect, Id::blob(PUBLIC))?;
    req.label_head = a.snapshot("incorrect origin", [i.published].into())?.id()?;
    req.examples = vec![Example {
        features: vec![plan],
        label: incorrect_id,
        partition: "train".into(),
    }];
    assert_eq!(
        a.training_manifest(&req)?.rows[0]
            .rejection
            .as_ref()
            .map(|r| r.code),
        Some(RejectionCode::OriginUnverified)
    );

    let notice = fixture::notice(&a, i.calibration, 80, 1)?;
    let corrected = a.snapshot("corrected", [i.published].into())?;
    req.label_head = corrected.id()?;
    req.examples[0].label = i.labels[2];
    assert_eq!(
        a.training_manifest(&req)?.rows[0]
            .rejection
            .as_ref()
            .map(|r| r.code),
        Some(RejectionCode::ReassessmentRequired)
    );
    req.standing = LabelStanding::Historical;
    assert_eq!(
        a.training_manifest(&req)?.included().collect::<Vec<_>>(),
        vec![i.labels[2]]
    );
    let rec = evaluation::assess(&a, &corrected, &i.queries[2])?;
    assert!(rec.applicable_notices.contains(&notice));
    assert_eq!(rec.result, Some(Standing::Refuted));
    let received = evaluation::deposit_receipt(&a, &corrected, &i.queries[2], &rec)?;
    let assessed = a.snapshot("corrected receipt", [corrected.id()?].into())?;
    let label = a.label(&assessed, received, "synthetic", LabelSelector::Claim)?;
    req.label_head = a
        .snapshot("corrected label", [assessed.id()?].into())?
        .id()?;
    req.standing = LabelStanding::Current;
    req.examples[0].label = label;
    assert_eq!(
        a.training_manifest(&req)?.included().collect::<Vec<_>>(),
        vec![label]
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum RawJson {
    Compact(&'static [u8]),
    Indented,
    ChangedText,
}

#[derive(Clone, Copy)]
enum OutcomeStorage {
    Raw {
        earlier: RawJson,
        later: RawJson,
    },
    JsonChunks {
        media: &'static str,
        raw: RawJson,
        chunk_prefix: &'static [u8],
        chunks_at_cutoff: bool,
    },
    CsvChunks,
}

impl OutcomeStorage {
    fn raw_format(self) -> RawJson {
        match self {
            Self::Raw { earlier, .. } => earlier,
            Self::JsonChunks { raw, .. } => raw,
            Self::CsvChunks => RawJson::Compact(b""),
        }
    }
}

fn outcome_request(
    archive: &Archive,
    early: bool,
    use_outcome_feature: bool,
    storage: OutcomeStorage,
) -> Result<(TrainingRequest, Id)> {
    let data = fixture::seed(archive)?;
    let old = archive.head(data.s0)?;
    let mut q = data.queries[2].clone();
    let mut argument = archive.read(&old, q.arguments[0], "read")?;
    let plan = argument.one("plan")?;
    let existing_outcome = argument.roles("reading").next().unwrap();
    let mut outcome = archive.read(&old, existing_outcome, "read")?;
    let raw = serde_json::to_vec(&outcome.fields)?;
    let deposit_raw = |format| -> Result<Id> {
        let bytes = match format {
            RawJson::Compact(suffix) => [raw.as_slice(), suffix].concat(),
            RawJson::Indented => serde_json::to_vec_pretty(&outcome.fields)?,
            RawJson::ChangedText => {
                let mut other = outcome.fields.clone();
                other.insert(
                    "source".into(),
                    json!(format!("{} ", outcome.field::<String>("source")?)),
                );
                serde_json::to_vec_pretty(&other)?
            }
        };
        Ok(archive.blob(&bytes, Id::blob(PUBLIC))?.id)
    };
    let raw_id = deposit_raw(storage.raw_format())?;
    let baseline = archive
        .blob(b"shared pre-outcome baseline", Id::blob(PUBLIC))?
        .id;
    let before = archive.head(data.feature_cutoff)?;
    let mut members = before.objects.clone();
    members.insert(baseline);
    let (exposed, recorded_payload) = match storage {
        OutcomeStorage::Raw { later, .. } => (raw_id, deposit_raw(later)?),
        OutcomeStorage::JsonChunks {
            media,
            chunk_prefix,
            chunks_at_cutoff,
            ..
        } => {
            if !early {
                members.insert(
                    archive
                        .blob(b"{\"unrelated\":true}\r\n", Id::blob(PUBLIC))?
                        .id,
                );
            }
            let bytes = [chunk_prefix, raw.as_slice()].concat();
            let captured =
                archive.capture(bytes.as_slice(), media, raw.len() / 2, Id::blob(PUBLIC))?;
            if chunks_at_cutoff {
                (captured, raw_id)
            } else {
                (raw_id, captured)
            }
        }
        OutcomeStorage::CsvChunks => {
            let header = b"id,velocity\n";
            let later = [header.as_slice(), b"598,-70\n"].concat();
            let earlier = if early {
                later.clone()
            } else {
                [header.as_slice(), b"224,-220\n"].concat()
            };
            // Rechunk a complete early result; otherwise only the header block is shared.
            let chunk_size = if early { 4 } else { header.len() };
            let captured =
                archive.capture(earlier.as_slice(), "text/csv", chunk_size, Id::blob(PUBLIC))?;
            let snapshot = archive.snapshot("earlier file", Default::default())?;
            members.extend(
                archive
                    .explain(&snapshot, &[captured], "read", 64, 8)
                    .visited,
            );
            (
                raw_id,
                archive.capture(later.as_slice(), "text/csv", header.len(), Id::blob(PUBLIC))?,
            )
        }
    };
    if early && !matches!(storage, OutcomeStorage::CsvChunks) {
        let snapshot = archive.snapshot("earlier observation", Default::default())?;
        members.extend(
            archive
                .explain(&snapshot, &[exposed], "read", 64, 8)
                .visited,
        );
    }
    let before = archive.seal_members(
        "synthetic prospective cutoff",
        before.parents.clone(),
        members,
    )?;
    let cutoff = archive.deposit_manifest(&before)?;
    outcome.inputs.push(link("outcome-input", recorded_payload));
    outcome.inputs.push(link("baseline", baseline));
    let outcome_id = archive.document(&outcome, Id::blob(PUBLIC))?;
    let mut release = archive.read(&old, argument.one("release")?, "read")?;
    release.inputs.retain(|e| e.role != "feature-cutoff");
    release.inputs.push(link("feature-cutoff", cutoff));
    release
        .fields
        .insert("source".into(), json!("synthetic prospective review"));
    let witness = archive.document(&release, Id::blob(PUBLIC))?;
    fixture::sign(archive, witness, &release.scope, "release", 6)?;
    for edge in &mut argument.inputs {
        if edge.role == "release" {
            edge.target = witness;
        }
        if edge.role == "reading" && edge.target == existing_outcome {
            edge.target = outcome_id;
        }
    }
    let revised = archive.document(&argument, Id::blob(PUBLIC))?;
    fixture::sign(archive, revised, &release.scope, "data-origin", 7)?;
    q.arguments = revised.into();
    let horizon = archive.snapshot("assessment", [data.s0].into())?;
    let receipt = evaluation::assess(archive, &horizon, &q)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    let receipt_id = evaluation::deposit_receipt(archive, &horizon, &q, &receipt)?;
    let receipts = archive.snapshot("receipts", [horizon.id()?].into())?;
    let label = archive.label(&receipts, receipt_id, "synthetic", LabelSelector::Claim)?;
    let labeled = archive.snapshot("labeled", [receipts.id()?].into())?;
    let request = TrainingRequest {
        feature_cutoff: cutoff,
        label_head: labeled.id()?,
        policy: data.policy,
        standing: Default::default(),
        forecast_plan: Some(plan),
        project: None,
        independent_roles: Default::default(),
        binary: true,
        examples: vec![Example {
            features: vec![if use_outcome_feature {
                exposed
            } else {
                baseline
            }],
            label,
            partition: "test".into(),
        }],
    };
    Ok((request, exposed))
}

fn train_cli(path: &std::path::Path, request: &TrainingRequest) -> Result<serde_json::Value> {
    let file = path.with_extension("json");
    std::fs::write(&file, serde_json::to_vec(request)?)?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
        .arg("--db")
        .arg(path)
        .arg("train")
        .arg(file)
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn check_outcome_cutoff(
    early: bool,
    use_outcome_feature: bool,
    storage: OutcomeStorage,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("archive.sqlite");
    let archive = if matches!(storage, OutcomeStorage::Raw { .. }) {
        Archive::open(&path)?
    } else {
        Archive::memory()?
    };
    let (request, _) = outcome_request(&archive, early, use_outcome_feature, storage)?;
    let result = archive.training_manifest(&request)?;
    if matches!(storage, OutcomeStorage::Raw { .. }) {
        assert_eq!(train_cli(&path, &request)?, serde_json::to_value(&result)?);
    }
    let outcome_visible = early && !matches!(storage.raw_format(), RawJson::ChangedText);
    if outcome_visible || (use_outcome_feature && !early) {
        assert!(result.included().next().is_none());
        assert_eq!(
            result.rows[0].rejection.as_ref().unwrap().code,
            if early {
                RejectionCode::OutcomeExposed
            } else {
                RejectionCode::InputUnavailable
            }
        );
    } else {
        assert_eq!(
            result.included().collect::<Vec<_>>(),
            [request.examples[0].label]
        );
    }
    Ok(())
}

#[test]
fn forecasts_check_declared_outcome_lineage_and_accept_shared_baselines() -> Result<()> {
    for storage in [
        OutcomeStorage::Raw {
            earlier: RawJson::Compact(b""),
            later: RawJson::Compact(b""),
        },
        OutcomeStorage::JsonChunks {
            media: "application/json",
            raw: RawJson::Compact(b""),
            chunk_prefix: b"\n",
            chunks_at_cutoff: false,
        },
        OutcomeStorage::CsvChunks,
    ] {
        check_outcome_cutoff(false, false, storage)?;
        check_outcome_cutoff(false, true, storage)?;
        check_outcome_cutoff(true, true, storage)?;
        check_outcome_cutoff(true, false, storage)?;
    }
    for chunks_at_cutoff in [false, true] {
        for (raw_suffix, chunk_prefix) in [(b"\r\n".as_slice(), b"".as_slice()), (b"\t ", b"\n")] {
            check_outcome_cutoff(
                true,
                true,
                OutcomeStorage::JsonChunks {
                    media: "application/json",
                    raw: RawJson::Compact(raw_suffix),
                    chunk_prefix,
                    chunks_at_cutoff,
                },
            )?;
        }
    }
    Ok(())
}

#[test]
fn forecast_checks_raw_json_in_both_directions_without_a_descriptor() -> Result<()> {
    use RawJson::{ChangedText, Compact, Indented};
    for (earlier, later) in [
        (Compact(b""), Indented),
        (Indented, Compact(b"")),
        (Indented, Compact(b"\r\n")),
        (ChangedText, Compact(b"")),
    ] {
        check_outcome_cutoff(true, true, OutcomeStorage::Raw { earlier, later })?;
    }
    let storage = OutcomeStorage::Raw {
        earlier: Indented,
        later: Compact(b""),
    };
    check_outcome_cutoff(false, false, storage)?;
    check_outcome_cutoff(true, false, storage)
}

#[test]
fn withdrawing_a_cutoff_copy_cannot_make_a_json_outcome_prospective() -> Result<()> {
    use RawJson::{Compact, Indented};
    use RejectionCode::{InputUnavailable, OutcomeExposed};
    use naome_protocol::learning::LabelStanding::{Current, Historical};

    let captured = |chunks_at_cutoff| OutcomeStorage::JsonChunks {
        media: "application/example+json",
        raw: Indented,
        chunk_prefix: b"",
        chunks_at_cutoff,
    };
    for (storage, expected) in [
        (
            OutcomeStorage::Raw {
                earlier: Indented,
                later: Compact(b""),
            },
            InputUnavailable,
        ),
        (captured(false), InputUnavailable),
        (captured(true), InputUnavailable),
        // The compact blob ID remains in the sealed inventory after withdrawal.
        (
            OutcomeStorage::Raw {
                earlier: Compact(b""),
                later: Indented,
            },
            OutcomeExposed,
        ),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive.sqlite");
        let archive = Archive::open(&path)?;
        // The example uses only a separate baseline. Missing feature bytes
        // must not be the reason this example stays out of the manifest.
        let (mut request, earlier) = outcome_request(&archive, true, false, storage)?;
        let cutoff = archive.head(request.feature_cutoff)?;
        let withdrawn = if earlier.is_record() {
            archive
                .read(&cutoff, earlier, "read")?
                .roles("chunk")
                .next()
                .unwrap()
        } else {
            earlier
        };
        for standing in [Current, Historical] {
            request.standing = standing;
            let result = archive.training_manifest(&request)?;
            assert_eq!(
                result.rows[0].rejection.as_ref().map(|r| r.code),
                Some(OutcomeExposed)
            );
        }
        archive.withdraw(withdrawn)?;
        drop(archive);
        let archive = Archive::open(&path)?;
        assert!(archive.resolve(&cutoff, withdrawn, "read").is_err());
        for standing in [Current, Historical] {
            request.standing = standing;
            let result = archive.training_manifest(&request)?;
            assert_eq!(
                result.rows[0].rejection.as_ref().map(|r| r.code),
                Some(expected)
            );
            assert_eq!(train_cli(&path, &request)?, serde_json::to_value(&result)?);
            let head = archive.snapshot("review", Default::default())?;
            let manifest = archive.read(&head, result.manifest, "read")?;
            assert_eq!(
                manifest.field::<String>("exposure")?,
                "no eligible examples"
            );
            assert!(manifest.roles("label").next().is_none());
            assert!(manifest.roles("release-attestation").next().is_none());
        }
    }
    Ok(())
}

#[test]
fn a_gap_at_the_cutoff_only_blocks_inconclusive_json_comparisons() -> Result<()> {
    let distinct = OutcomeStorage::Raw {
        earlier: RawJson::ChangedText,
        later: RawJson::Compact(b""),
    };
    let matching_file = OutcomeStorage::JsonChunks {
        media: "application/json",
        raw: RawJson::Indented,
        chunk_prefix: b"",
        chunks_at_cutoff: true,
    };
    for (storage, early, expected) in [
        (distinct, true, Some(RejectionCode::InputUnavailable)),
        (matching_file, true, Some(RejectionCode::OutcomeExposed)),
        (OutcomeStorage::CsvChunks, false, None),
    ] {
        let archive = Archive::memory()?;
        let unrelated = archive.blob(b"earlier notes", Id::blob(PUBLIC))?.id;
        let (request, _) = outcome_request(&archive, early, false, storage)?;
        assert!(
            archive
                .head(request.feature_cutoff)?
                .objects
                .contains(&unrelated)
        );
        archive.withdraw(unrelated)?;
        // First extraction after withdrawal, with no cached comparison.
        let result = archive.training_manifest(&request)?;
        assert_eq!(result.rows[0].rejection.as_ref().map(|r| r.code), expected);
    }
    Ok(())
}

#[test]
fn cutoff_file_comparisons_distinguish_missing_bytes_from_invalid_descriptors() -> Result<()> {
    for missing in [true, false] {
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let id = archive.capture(
            br#"{ "earlier": true }"#.as_slice(),
            "application/json",
            8,
            public,
        )?;
        let snapshot = archive.snapshot("file", Default::default())?;
        let mut file = archive.read(&snapshot, id, "read")?;
        let first = file.roles("chunk").next().unwrap();
        if missing {
            // Only the descriptor and remaining chunks will be in the cutoff.
            archive.withdraw(first)?;
        } else {
            file.fields.insert("algorithm".into(), json!("unsupported"));
            archive.document(&file, public)?;
        }
        let storage = OutcomeStorage::Raw {
            earlier: RawJson::ChangedText,
            later: RawJson::Compact(b""),
        };
        let (request, _) = outcome_request(&archive, true, false, storage)?;
        let cutoff = archive.head(request.feature_cutoff)?;
        assert!(cutoff.objects.contains(&id));
        assert_eq!(cutoff.objects.contains(&first), !missing);
        let result = archive.training_manifest(&request)?;
        assert_eq!(
            result.rows[0].rejection.as_ref().map(|r| r.code),
            missing.then_some(RejectionCode::InputUnavailable)
        );
    }
    Ok(())
}

#[test]
fn withdrawing_json_outside_the_cutoff_does_not_block_a_distinct_outcome() -> Result<()> {
    let archive = Archive::memory()?;
    let storage = OutcomeStorage::Raw {
        earlier: RawJson::ChangedText,
        later: RawJson::Compact(b""),
    };
    let (request, _) = outcome_request(&archive, true, false, storage)?;
    let unrelated = archive
        .blob(br#"{ "unrelated": true }"#, Id::blob(PUBLIC))?
        .id;
    archive.withdraw(unrelated)?;
    let result = archive.training_manifest(&request)?;
    assert_eq!(
        result.included().collect::<Vec<_>>(),
        [request.examples[0].label]
    );
    Ok(())
}

#[test]
fn forecast_json_exposure_uses_the_declared_media_type_in_both_directions() -> Result<()> {
    for media in [
        "Application/JSON",
        "application/json; charset=utf-8",
        "application/example+json",
    ] {
        for chunks_at_cutoff in [true, false] {
            let storage = OutcomeStorage::JsonChunks {
                media,
                raw: RawJson::Compact(b"\n"),
                chunk_prefix: b"",
                chunks_at_cutoff,
            };
            check_outcome_cutoff(false, false, storage)?;
            check_outcome_cutoff(true, true, storage)?;
        }
    }
    Ok(())
}

#[test]
fn forecast_json_exposure_ignores_formatting_but_preserves_source_text() -> Result<()> {
    for chunks_at_cutoff in [true, false] {
        for raw in [RawJson::Indented, RawJson::ChangedText] {
            check_outcome_cutoff(
                true,
                true,
                OutcomeStorage::JsonChunks {
                    media: "application/json",
                    raw,
                    chunk_prefix: b"",
                    chunks_at_cutoff,
                },
            )?;
        }
    }
    Ok(())
}

#[test]
fn prospective_training_requires_an_admitted_witness_and_concealed_outcomes() -> Result<()> {
    for signed in [false, true] {
        let a = Archive::memory()?;
        let i = fixture::seed(&a)?;
        let old = a.head(i.s0)?;
        let mut q = i.queries[2].clone();
        let mut arg = a.read(&old, q.arguments[0], "read")?;
        let plan = arg.one("plan")?;
        let outcome = arg.roles("reading").next().unwrap();
        let mut release = a.read(&old, arg.one("release")?, "read")?;
        let cutoff = if signed {
            a.deposit_manifest(&old)?
        } else {
            i.feature_cutoff
        };
        release.inputs.retain(|e| e.role != "feature-cutoff");
        release.inputs.push(link("feature-cutoff", cutoff));
        release
            .fields
            .insert("source".into(), json!("replacement release declaration"));
        let witness = a.document(&release, Id::blob(PUBLIC))?;
        if signed {
            fixture::sign(&a, witness, &release.scope, "release", 6)?;
        }
        arg.inputs.retain(|e| e.role != "release");
        arg.inputs.push(link("release", witness));
        let revised = a.document(&arg, Id::blob(PUBLIC))?;
        fixture::sign(&a, revised, &release.scope, "data-origin", 7)?;
        q.arguments = revised.into();
        let horizon = a.snapshot("assessment", [i.s0].into())?;
        let receipt = evaluation::assess(&a, &horizon, &q)?;
        assert_eq!(receipt.result, Some(Standing::Supported));
        let receipt_id = evaluation::deposit_receipt(&a, &horizon, &q, &receipt)?;
        let receipts = a.snapshot("receipts", [horizon.id()?].into())?;
        let label = a.label(&receipts, receipt_id, "synthetic", LabelSelector::Claim)?;
        let labeled = a.snapshot("labeled", [receipts.id()?].into())?;
        let req = TrainingRequest {
            feature_cutoff: cutoff,
            label_head: labeled.id()?,
            policy: i.policy,
            standing: Default::default(),
            forecast_plan: Some(plan),
            project: None,
            independent_roles: BTreeSet::new(),
            binary: true,
            examples: vec![Example {
                features: vec![if signed { outcome } else { plan }],
                label,
                partition: "train".into(),
            }],
        };
        let result = a.training_manifest(&req)?;
        assert!(result.included().next().is_none());
        assert_eq!(
            result.rows[0].rejection.as_ref().unwrap().code,
            if signed {
                RejectionCode::OutcomeExposed
            } else {
                RejectionCode::ReleaseUnverified
            }
        );
        let manifest = a.read(
            &a.snapshot("manifest", [labeled.id()?].into())?,
            result.manifest,
            "read",
        )?;
        assert_eq!(
            manifest.field::<String>("exposure")?,
            "no eligible examples"
        );
    }
    Ok(())
}

fn forward_outcome(db: &Archive, subject: &str, claim: Id, receipt: Id) -> Result<Id> {
    fixture::sign(db, receipt, "case", "assessor", 4)?;
    let arg = put(
        db,
        Kind::Argument,
        subject,
        "case",
        json!({"method":"delegated","origin":"synthetic"}),
        vec![link("claim", claim), link("receipt", receipt)],
    )?;
    fixture::sign(db, arg, "case", "data-origin", 7)?;
    Ok(arg)
}

#[test]
fn derived_measurement_grants_survive_delegation_and_exchange() -> Result<()> {
    let common = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let read_only = Id::blob(READ_ONLY);
    let grant = |project: &str, start: u64, end: u64| {
        common
            .blob(&training_grant(project, start, end)?, public)
            .map(|deposit| deposit.id)
    };
    let optics = grant("optics", 1, u64::MAX)?;
    let second_interval = grant("optics", 2, u64::MAX - 1)?;
    let first_interval = grant("optics", 1, u64::MAX - 2)?;
    let overlap = grant("optics", 2, u64::MAX - 2)?;
    let keys = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let policy = put(
        &common,
        Kind::Policy,
        "lab",
        "research-policy",
        json!({"keys":{"data-origin":[keys(7)],"outcome":[keys(8)],"assessor":[keys(4)]}}),
        vec![],
    )?;
    let profile = put(
        &common,
        Kind::Profile,
        "reading",
        "training-target",
        json!({"target_type":"quantity","unit":"1"}),
        vec![],
    )?;
    let claim = put(
        &common,
        Kind::Claim,
        "reading",
        "case",
        json!({"predicate":"training-target"}),
        vec![link("target-profile", profile)],
    )?;
    let value = json!({"kind":"quantity","ticks":483,"scale":1,"unit":"1"});
    let cases = [
        ("open", public, public, public),
        ("read only", read_only, public, read_only),
        ("project", public, optics, optics),
        ("overlap", first_interval, second_interval, overlap),
        (
            "other project",
            optics,
            grant("control", 1, u64::MAX)?,
            read_only,
        ),
        (
            "adjacent intervals",
            grant("optics", 0, 1)?,
            optics,
            read_only,
        ),
    ];
    let setup = common.snapshot("common inputs", Default::default())?;
    let shared = common.export(&setup, "read")?;
    for (name, source_grant, observation_grant, expected) in cases {
        let mut sender = Archive::memory()?;
        sender.import_trusted_bundle(&shared)?;
        let source = sender.blob(name.as_bytes(), source_grant)?.id;
        let outcome = sender.document(
            &Document::new(
                Kind::Occurrence,
                "reading",
                "case",
                json!({"target":value}),
                vec![
                    link("target-profile", profile),
                    link("source-input", source),
                ],
            )?,
            observation_grant,
        )?;
        fixture::sign(&sender, outcome, "case", "outcome", 8)?;
        let arg = put(
            &sender,
            Kind::Argument,
            "reading",
            "case",
            json!({"method":"typed-outcome","origin":"synthetic"}),
            vec![link("claim", claim), link("outcome", outcome)],
        )?;
        fixture::sign(&sender, arg, "case", "data-origin", 7)?;
        let query: Query = serde_json::from_value(
            json!({"target":claim,"policy":policy,"arguments":[arg],"budget":1000}),
        )?;
        let (direct, _) =
            sender.assess_and_deposit(sender.snapshot_id(name, Default::default())?, &query)?;
        let forward = forward_outcome(&sender, "reading", claim, direct)?;
        let (forwarded, _) = sender.assess_and_deposit(
            sender.snapshot_id("signed", Default::default())?,
            &Query {
                arguments: forward.into(),
                ..query
            },
        )?;
        let assessed = sender.snapshot("assessments", Default::default())?;
        let mut records = Vec::new();
        for receipt in [direct, forwarded] {
            let label = sender.label(&assessed, receipt, "synthetic", LabelSelector::Claim)?;
            records.push((receipt, label));
        }
        let published = sender.snapshot("publication", Default::default())?;
        let mut receiver = Archive::memory()?;
        let head = receiver.import_trusted_bundle(&sender.export(&published, "read")?)?;
        for peer in [&sender, &receiver] {
            let snapshot = peer.head(head)?;
            for &(receipt, label) in &records {
                assert_eq!(peer.read(&snapshot, label, "read")?.fields["value"], value);
                assert!(peer.replay_assessment(&snapshot, receipt)?.matches);
                for id in [receipt, label] {
                    assert_eq!(
                        Record::decode(&peer.resolve(&snapshot, id, "read")?)?.access,
                        expected
                    );
                    assert_eq!(
                        peer.resolve_head(head, id, "train").is_ok(),
                        expected == public
                    );
                    assert_eq!(
                        peer.resolve(&snapshot, id, "train").is_ok(),
                        expected == public
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn signed_disciplinary_targets_survive_exchange_and_enforce_use_scope() -> Result<()> {
    let a = Archive::memory()?;
    let unrestricted = Id::blob(PUBLIC);
    let grant = |expires| {
        a.blob(&training_grant("methods-study", 0, expires)?, unrestricted)
            .map(|deposit| deposit.id)
    };
    let restricted = a
        .blob(b"synthetic baseline, one participant", grant(u64::MAX)?)?
        .id;
    let expired = a.blob(b"expired baseline", grant(1)?)?.id;
    let keys = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let policy = put(
        &a,
        Kind::Policy,
        "fixture policy",
        "research-policy",
        json!({"keys":{"data-origin":[keys(7)],"outcome":[keys(8)],"assessor":[keys(4)]}}),
        vec![],
    )?;
    let ready = a.snapshot("features", BTreeSet::new())?;
    let before = a.blob(&ready.manifest().bytes()?, unrestricted)?.id;
    let cases = [
        (
            "clinical",
            "time_to_event",
            json!({"target_type":"time_to_event","unit":"day"}),
            json!({"kind":"time_to_event","time":30,"unit":"day","status":"right_censored"}),
        ),
        (
            "laboratory",
            "interval",
            json!({"target_type":"interval","unit":"mm","interval_meaning":"absolute_bound"}),
            json!({"kind":"interval","lower":150,"upper":200,"scale":3,"unit":"mm","interpretation":{"kind":"absolute_bound"}}),
        ),
        (
            "textual",
            "readings",
            json!({"target_type":"readings"}),
            json!({"kind":"readings","variants":[{"id":"A","text":"1480","selector":"#A-line-7"},{"id":"B","text":"1481","selector":"#B-line-7"}]}),
        ),
        (
            "missing",
            "time_to_event",
            json!({"target_type":"time_to_event","unit":"day"}),
            json!({"kind":"missing","reason":"not_sampled"}),
        ),
    ];
    let mut queries = vec![];
    for (subject, _, profile_fields, target) in &cases {
        let profile = put(
            &a,
            Kind::Profile,
            subject,
            "training-target",
            profile_fields.clone(),
            vec![],
        )?;
        let claim = put(
            &a,
            Kind::Claim,
            subject,
            "case",
            json!({"predicate":"training-target"}),
            vec![link("target-profile", profile)],
        )?;
        let mut sources = vec![link("target-profile", profile)];
        if *subject == "textual" {
            for (witness, bytes) in [("A", b"transcript A"), ("B", b"transcript B")] {
                let mut source = link("variant-source", a.blob(bytes, unrestricted)?.id);
                source.qualifier = witness.into();
                sources.push(source);
            }
        }
        let outcome = put(
            &a,
            Kind::Occurrence,
            subject,
            "case",
            json!({"target":target}),
            sources,
        )?;
        fixture::sign(&a, outcome, "case", "outcome", 8)?;
        let argument = put(
            &a,
            Kind::Argument,
            subject,
            "case",
            json!({"method":"typed-outcome","origin":"synthetic"}),
            vec![link("claim", claim), link("outcome", outcome)],
        )?;
        fixture::sign(&a, argument, "case", "data-origin", 7)?;
        queries.push(Query {
            target: claim,
            policy,
            arguments: argument.into(),
            budget: 1000,
            byte_limit: 1_048_576,
            previous_receipts: vec![],
            required_notices: vec![],
            current_at: None,
        });
    }
    let source = a.snapshot("typed source", [before].into())?;
    let mut b = Archive::memory()?;
    b.import_trusted_bundle(&a.export(&source, "read")?)?;
    let imported = b.head(source.id()?)?;
    let mut examples = vec![];
    for ((subject, _, _, original_value), q) in cases.iter().zip(&queries) {
        let mut expected = original_value.clone();
        if *subject == "textual" {
            expected["reading_sources"] =
                json!({"A":[Id::blob(b"transcript A")],"B":[Id::blob(b"transcript B")]});
        }
        let query = q.clone();
        let receipt = evaluation::assess(&b, &imported, &query)?;
        assert_eq!(json!(receipt.branches[0])["training_target"], expected);
        assert_eq!(receipt.result, Some(Standing::Supported));
        let id = evaluation::deposit_receipt(&b, &imported, &query, &receipt)?;
        let head = b.snapshot("typed receipts", [source.id()?].into())?;
        let label = b.label(&head, id, "synthetic", LabelSelector::Claim)?;
        let labeled = b.snapshot("typed labels", [head.id()?].into())?;
        assert_eq!(b.read(&labeled, label, "read")?.fields["value"], expected);
        let forward = forward_outcome(&b, subject, query.target, id)?;
        let signed = b.snapshot("signed typed outcome", [labeled.id()?].into())?;
        let forwarded_query = Query {
            arguments: forward.into(),
            ..query
        };
        let (receipt_id, _) = b.assess_and_deposit(signed.id()?, &forwarded_query)?;
        let observed = b.snapshot("forwarded typed outcome", [signed.id()?].into())?;
        let label = b.label(&observed, receipt_id, "synthetic", LabelSelector::Claim)?;
        let labels = b.snapshot("forwarded label", [observed.id()?].into())?;
        assert_eq!(b.read(&labels, label, "read")?.fields["value"], expected);
        examples.push(Example {
            features: vec![restricted],
            label,
            partition: "train".into(),
        });
    }
    let head = b.snapshot("ready", [source.id()?].into())?;
    let mut req = TrainingRequest {
        feature_cutoff: before,
        label_head: head.id()?,
        policy,
        standing: Default::default(),
        forecast_plan: None,
        project: Some("methods-study".into()),
        examples,
        independent_roles: BTreeSet::new(),
        binary: false,
    };
    assert_eq!(b.training_manifest(&req)?.included().count(), 4);
    req.binary = true;
    assert!(b.training_manifest(&req)?.included().next().is_none());
    req.binary = false;
    req.project = Some("different-study".into());
    assert!(b.training_manifest(&req)?.included().next().is_none());
    req.project = Some("methods-study".into());
    req.examples[0].features = vec![expired];
    assert_eq!(b.training_manifest(&req)?.included().count(), 3);
    assert!(b.export(&head, "train")?.omitted.contains(&restricted));
    let query = &queries[1];
    let original_argument = a.read(&source, query.arguments[0], "read")?;
    // Keep the signed interval fixed while changing the numerical proposition.
    for (upper, expected) in [(20, Standing::Supported), (21, Standing::Unresolved)] {
        let mut claim = a.read(&source, query.target, "read")?;
        claim.fields.insert(
            "target".into(),
            json!({"kind":"interval","lower":15,"upper":upper,
            "scale":2,"unit":"mm","interpretation":{"kind":"absolute_bound"}}),
        );
        let target = a.document(&claim, unrestricted)?;
        let mut argument = original_argument.clone();
        argument.inputs.retain(|edge| edge.role != "claim");
        argument.inputs.push(link("claim", target));
        let arg = a.document(&argument, unrestricted)?;
        let head = a.snapshot("value-specific interval", [source.id()?].into())?;
        let assessed = evaluation::assess(
            &a,
            &head,
            &Query {
                target,
                arguments: arg.into(),
                ..query.clone()
            },
        )?;
        assert_eq!(assessed.result, Some(expected));
    }
    let mut invalid_outcome = a.read(&source, original_argument.one("outcome")?, "read")?;
    invalid_outcome.fields.get_mut("target").unwrap()["interpretation"] =
        json!({"kind":"confidence","level_ppm":950000});
    let outcome = a.document(&invalid_outcome, unrestricted)?;
    fixture::sign(&a, outcome, "case", "outcome", 8)?;
    let mismatch = put(
        &a,
        Kind::Argument,
        "laboratory",
        "case",
        json!({"method":"typed-outcome","origin":"synthetic"}),
        vec![link("claim", query.target), link("outcome", outcome)],
    )?;
    let invalid = evaluation::assess(
        &a,
        &a.snapshot("mismatched semantics", [source.id()?].into())?,
        &Query {
            arguments: mismatch.into(),
            ..query.clone()
        },
    )?;
    assert_eq!(invalid.result, Some(Standing::Unresolved));
    assert!(
        invalid
            .obligations()
            .contains("interval interpretation differs from profile")
    );

    Ok(())
}

#[test]
fn typed_labels_compare_exact_values_across_representations() -> Result<()> {
    let db = Archive::memory()?;
    let key = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        "issuer",
        "research-policy",
        json!({"keys":{"data-origin":[key(7)],"outcome":[key(8)],"assessor":[key(4)]}}),
        vec![],
    )?;
    for kind in ["quantity", "interval", "readings"] {
        let mut fields = json!({"target_type":kind,"unit":"proportion"});
        if kind == "interval" {
            fields["interval_meaning"] = json!("confidence");
            fields["level_ppm"] = json!(990000);
        }
        let profile = put(&db, Kind::Profile, kind, "training-target", fields, vec![])?;
        let claim = put(
            &db,
            Kind::Claim,
            kind,
            "case",
            json!({"predicate":"training-target"}),
            vec![link("target-profile", profile)],
        )?;
        let target = |ticks, scale| {
            if kind == "readings" {
                let a = json!({"id":"A","text":if ticks == 9940 || ticks == 993 { "other" } else { "same" }, "selector":"#A"});
                let b = json!({"id":"B","text":"", "selector":"#B"});
                let variants = if scale == 3 { [a, b] } else { [b, a] };
                json!({"kind":kind,"variants":variants})
            } else if kind == "quantity" {
                json!({"kind":kind,"unit":"proportion","ticks":ticks,"scale":scale})
            } else {
                json!({"kind":kind,"unit":"proportion","lower":0,"upper":ticks,"scale":scale,
                "interpretation":{"kind":"confidence","level_ppm":990000}})
            }
        };
        let report = |value, swap_sources| -> Result<Id> {
            let mut inputs = vec![link("target-profile", profile)];
            if kind == "readings" {
                for witness in ["A", "B"] {
                    let mut source = link(
                        "variant-source",
                        db.blob(
                            match (swap_sources, witness) {
                                (true, "A") => b"B",
                                (true, "B") => b"A",
                                _ => witness.as_bytes(),
                            },
                            Id::blob(PUBLIC),
                        )?
                        .id,
                    );
                    source.qualifier = witness.into();
                    inputs.push(source);
                }
            }
            let outcome = put(
                &db,
                Kind::Occurrence,
                kind,
                "case",
                json!({"target":value}),
                inputs,
            )?;
            fixture::sign(&db, outcome, "case", "outcome", 8)?;
            let arg = put(
                &db,
                Kind::Argument,
                kind,
                "case",
                json!({"method":"typed-outcome","origin":"synthetic"}),
                vec![link("claim", claim), link("outcome", outcome)],
            )?;
            fixture::sign(&db, arg, "case", "data-origin", 7)?;
            Ok(arg)
        };
        let bound = |mut value: serde_json::Value| {
            if value.get("kind") == Some(&json!("readings")) {
                value["reading_sources"] = json!({"A":[Id::blob(b"A")],"B":[Id::blob(b"B")]});
            }
            value
        };
        let first = report(target(995, 3), false)?;
        let equal = report(target(9950, 4), false)?;
        let different = report(target(9940, 4), false)?;
        let forward = |args: &[Id]| -> Result<Id> {
            let head = db.snapshot_id("typed evidence", Default::default())?;
            let q = serde_json::from_value(
                json!({"target":claim,"policy":policy,"arguments":args,"budget":1000}),
            )?;
            let (receipt, _) = db.assess_and_deposit(head, &q)?;
            forward_outcome(&db, kind, claim, receipt)
        };
        let single = forward(&[first])?;
        let conflict = forward(&[first, different])?;
        let repeated = forward(&[conflict])?;
        let mut cases = vec![
            (vec![first, equal], target(995, 3)),
            (vec![equal, first], target(995, 3)),
            (vec![first, different], json!("contested")),
            (vec![single, equal], target(995, 3)),
            (vec![different, single], json!("contested")),
            (vec![repeated], json!("contested")),
        ];
        if kind == "readings" {
            let swapped = report(target(995, 3), true)?;
            cases.push((vec![first, swapped], json!("contested")));
            cases.push((vec![first, forward(&[swapped])?], json!("contested")));
        }
        for (arguments, expected) in cases {
            let head = db.snapshot("reports", Default::default())?;
            let q: Query = serde_json::from_value(
                json!({"target":claim,"policy":policy,"arguments":arguments,"budget":1000}),
            )?;
            let (id, receipt) = db.assess_and_deposit(head.id()?, &q)?;
            assert_eq!(receipt.result, Some(Standing::Supported));
            let observed = db.snapshot("assessed", [head.id()?].into())?;
            let label = db.label(&observed, id, "synthetic", LabelSelector::Claim)?;
            let labeled = db.snapshot("label", [observed.id()?].into())?;
            assert_eq!(
                db.read(&labeled, label, "read")?.fields["value"],
                bound(expected)
            );
        }
        // A separate argument can dispute the claim itself while the attested measurement
        // remains available in the signed transcript after successive forwards.
        let note = db.blob(b"instrument challenge", Id::blob(PUBLIC))?.id;
        let horizon = db.snapshot("independent assessment", Default::default())?;
        let attestation = put(
            &db,
            Kind::Assessment,
            kind,
            "case",
            json!({"predicate":"training-target","result":"refuted"}),
            vec![
                link("claim", claim),
                link("source-input", note),
                link("snapshot", db.deposit_manifest(&horizon)?),
            ],
        )?;
        let opposition = forward_outcome(&db, kind, claim, attestation)?;
        let disputed = forward(&[first, opposition])?;
        let again = forward(&[disputed])?;
        let head = db.snapshot_id("forwarded dispute", Default::default())?;
        let q = serde_json::from_value(
            json!({"target":claim,"policy":policy,"arguments":[again],"budget":1000}),
        )?;
        let (_, receipt) = db.assess_and_deposit(head, &q)?;
        assert_eq!(receipt.result, Some(Standing::Contested));
        assert_eq!(
            json!(receipt.branches[0])["training_target"],
            bound(target(995, 3))
        );

        // A signed assertion of another value cannot substitute for its cited occurrence.
        let head = db.snapshot("source value", Default::default())?;
        let q: Query = serde_json::from_value(
            json!({"target":claim,"policy":policy,"arguments":[first],"budget":1000}),
        )?;
        let mut changed = evaluation::assess(&db, &head, &q)?;
        changed.branches[0] = serde_json::from_value(json!({"training_target":target(993, 3)}))?;
        assert!(evaluation::deposit_receipt(&db, &head, &q, &changed).is_err());
        // A received assessment may still contain a value issued by an older writer.
        let (valid_id, _) = db.assess_and_deposit(head.id()?, &q)?;
        let issued = db.snapshot("issued measurement", [head.id()?].into())?;
        let mut old = db.read(&issued, valid_id, "read")?;
        old.fields
            .insert("original_transcript".into(), json!(changed));
        let id = db.document(&old, Id::blob(PUBLIC))?;
        let tampered = forward_outcome(&db, kind, claim, id)?;
        let signed = db.snapshot("different signed value", [head.id()?].into())?;
        let result = evaluation::assess(
            &db,
            &signed,
            &Query {
                arguments: tampered.into(),
                ..q
            },
        )?;
        assert_eq!(result.result, Some(Standing::Unresolved));
        assert!(
            result
                .obligations()
                .contains("delegated training target lacks its profiled outcome")
        );
    }
    Ok(())
}

#[test]
fn replica_review_admits_only_members_authorized_by_a_selected_source() -> Result<()> {
    let mut archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = fixture::policy(&archive)?;
    let bytes = b"independent bytes with a conflicting access grant";
    let labels = archive.snapshot_id("local labels", Default::default())?;
    let source = Archive::memory()?;
    let member = source.blob(bytes, Id::blob(READ_ONLY))?.id;
    let remote = source.snapshot_id("peer custody", Default::default())?;
    let full = source.export_exchange_page(remote, None, 64)?;
    source.withdraw(member)?;
    let omitted = source.export_exchange_page(remote, None, 64)?;
    assert_eq!(archive.blob(bytes, public)?.id, member);
    assert!(
        archive
            .import_pinned_exchange_page(remote, &omitted)?
            .complete
    );
    assert!(archive.release(remote).is_err());
    assert!(archive.import_pinned_exchange_page(remote, &full)?.complete);
    assert!(archive.releases()?.is_empty());

    let mut request = TrainingRequest {
        policy,
        feature_cutoff: labels,
        label_head: labels,
        forecast_plan: None,
        standing: Default::default(),
        project: None,
        examples: vec![],
        independent_roles: Default::default(),
        binary: false,
    };
    let withheld = archive.review_releases(&request)?.review_horizon;
    assert_eq!(archive.review_releases(&request)?.review_horizon, withheld);
    let view = archive.head(withheld)?;
    assert_eq!(view.parents, [labels].into());
    assert!(!archive.has_observed_release(remote)?);
    assert!(!view.objects.contains(&member));
    assert!(archive.resolve_head(withheld, member, "read").is_err());

    request.label_head = archive.snapshot_id("independent custody", Default::default())?;
    let admitted = archive.review_releases(&request)?.review_horizon;
    assert_ne!(admitted, withheld);
    assert_eq!(archive.resolve_head(admitted, member, "train")?, bytes);
    assert_eq!(archive.custody_resolve(admitted, member, "train")?, bytes);
    assert!(archive.resolve_head(withheld, member, "train").is_err());
    Ok(())
}

#[test]
fn replica_review_preserves_all_origins_beyond_one_manifest() -> Result<()> {
    use naome_protocol::store::sharing::MAX_MANIFEST_PARENTS;
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = fixture::policy(&a)?;
    let labels = a.snapshot("labels", Default::default())?;
    let mut origins = BTreeSet::from([labels.id()?]);
    let mut members = labels.objects.clone();
    for n in 0..MAX_MANIFEST_PARENTS {
        let member = a.blob(&n.to_be_bytes(), public)?.id;
        let release = a.selected_snapshot("peer", Default::default(), [member].into())?;
        a.release(release.id()?)?;
        origins.insert(release.id()?);
        members.insert(member);
        if n == 0 {
            a.withdraw(member)?;
        }
    }
    let request = TrainingRequest {
        policy,
        feature_cutoff: labels.id()?,
        label_head: labels.id()?,
        forecast_plan: None,
        standing: Default::default(),
        project: None,
        examples: vec![],
        independent_roles: Default::default(),
        binary: false,
    };
    let horizon = a.review_releases(&request)?.review_horizon;
    assert_eq!(a.review_releases(&request)?.review_horizon, horizon);
    let view = a.head(horizon)?;
    assert_eq!(view.objects, members);
    let mut leaves = BTreeSet::new();
    let mut pending = vec![horizon];
    while let Some(head) = pending.pop() {
        if origins.contains(&head) {
            leaves.insert(head);
        } else {
            let node = a.head(head)?;
            assert!((1..=MAX_MANIFEST_PARENTS).contains(&node.parents.len()));
            pending.extend(&node.parents);
        }
    }
    assert_eq!(leaves, origins);
    Ok(())
}

#[test]
fn adoption_checks_each_protected_tasks_declared_roles_at_precommitment() -> Result<()> {
    use naome_protocol::adoption::Adoption;
    let db = Archive::memory()?;
    let put = |kind, fields, links| fixture::put(&db, kind, "study", "paired trial", fields, links);
    let specimen = put(Kind::Occurrence, json!({"sample":"A"}), vec![])?;
    let other = put(Kind::Occurrence, json!({"sample":"B"}), vec![])?;
    let method = put(Kind::Profile, json!({"method":"common procedure"}), vec![])?;
    let observed = put(
        Kind::Occurrence,
        json!({}),
        vec![link("sample", specimen), link("procedure", method)],
    )?;
    let task = put(
        Kind::Question,
        json!({"question":"reading"}),
        vec![link("observation", observed)],
    )?;
    let empty = put(Kind::Manifest, json!({}), vec![])?;
    let model = |links| put(Kind::Model, json!({"controller":"parent"}), links);
    let parent = model(vec![link("training", empty)])?;
    let undocumented = model(vec![])?;
    let missing_ancestor = model(vec![link("training", empty), link("parent", undocumented)])?;
    let clean_ancestor = model(vec![link("training", empty), link("parent", parent)])?;
    let protected = put(Kind::Manifest, json!({}), vec![link("task", task)])?;
    let keys = [naome_protocol::profile::PublicKey::from(
        fixture::fixture_key(21).verifying_key(),
    )]
    .into();
    let ancestral_training = put(Kind::Manifest, json!({}), vec![link("example", observed)])?;
    let ancestor = put(
        Kind::Model,
        json!({"controller":"first lab"}),
        vec![link("training", ancestral_training)],
    )?;
    let inherited = put(
        Kind::Model,
        json!({"controller":"second lab"}),
        vec![link("parent", ancestor), link("training", empty)],
    )?;
    for (parent, role, used, rejection) in [
        (
            undocumented,
            "sample",
            other,
            Some("missing training manifest in model ancestry"),
        ),
        (
            missing_ancestor,
            "sample",
            other,
            Some("missing training manifest in model ancestry"),
        ),
        (clean_ancestor, "sample", other, None),
        (
            inherited,
            "sample",
            other,
            Some("shared training and protected sample"),
        ),
        (
            parent,
            "sample",
            specimen,
            Some("shared training and protected sample"),
        ),
        (parent, "sample", other, None),
        (
            parent,
            "sample",
            task,
            Some("protected task in training lineage"),
        ),
        (
            parent,
            "procedure",
            other,
            Some("shared training and protected procedure"),
        ),
        (
            parent,
            "site",
            other,
            Some("lacks a declared independence role"),
        ),
        (
            parent,
            "sample",
            Id::blob(b"missing"),
            Some("unknown training lineage"),
        ),
    ] {
        let training = put(
            Kind::Manifest,
            json!({}),
            vec![link("example", used), link("procedure", method)],
        )?;
        let candidate = put(
            Kind::Model,
            json!({"controller":"candidate"}),
            vec![
                link("training", empty),
                link("training", training),
                link("parent", parent),
            ],
        )?;
        let plan = put(
            Kind::Plan,
            json!({"rule":"paired-count","independent_roles":[role],
            "per_arm_budget":{"steps":1},"minimum_gain":1,"use_range":"named task","reassess_when":"new evidence"}),
            vec![
                link("candidate", candidate),
                link("parent", parent),
                link("protected", protected),
            ],
        )?;
        let sealed = db.snapshot("precommit", Default::default())?.id()?;
        let obs = put(
            Kind::Occurrence,
            json!({"concealed_until_test":true,"previous_exposures":0,
            "candidate_budget":{"steps":1},"parent_budget":{"steps":1},"completed_per_arm":1}),
            vec![
                link("candidate", candidate),
                link("parent", parent),
                link("protected", protected),
                link("plan", plan),
                link("sealed-head", sealed),
                link("candidate-success", task),
            ],
        )?;
        let sig = fixture::sign(&db, obs, "paired trial", "trial-controller", 21)?;
        let head = db.snapshot("observed", [sealed].into())?;
        let decision = db.adoption(
            &head,
            &Adoption {
                plan,
                sealed_head: sealed,
                observation: obs,
                signature: sig,
            },
            &keys,
        );
        if let Some(reason) = rejection {
            let error = decision.expect_err("expected the plan to reject this evidence");
            assert!(error.to_string().contains(reason), "{role} {used}: {error}");
        } else {
            let doc = db.read(
                &db.snapshot("decision", Default::default())?,
                decision?,
                "read",
            )?;
            assert!(doc.field::<bool>("adopted")?);
            assert_eq!(
                doc.roles("training")
                    .collect::<std::collections::BTreeSet<_>>(),
                [empty, training].into()
            );
            assert_eq!(doc.fields["independent_roles"], json!([role]));
        }
    }
    Ok(())
}

#[test]
fn a_profiled_outcome_only_supports_the_proposition_shown_for_the_claim() -> Result<()> {
    use evaluation::Standing::{Supported, Unresolved};
    let db = Archive::memory()?;
    let subject = "Ceramic coupon C2";
    let scope = "case";
    let record = |kind, fields, inputs| put(&db, kind, subject, scope, fields, inputs);
    let key = |n| hex::encode(fixture::fixture_key(n).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        subject,
        "research-policy",
        json!({"keys":{"outcome":[key(8)],"data-origin":[key(7)],"assessor":[key(4)]}}),
        vec![],
    )?;
    let profile = put(
        &db,
        Kind::Profile,
        subject,
        "training-target",
        json!({"target_type":"time_to_event","unit":"day"}),
        vec![],
    )?;
    let question = record(
        Kind::Question,
        json!({"title":"Did coupon C2 fracture on day 30?"}),
        vec![],
    )?;
    let event = json!({"kind":"time_to_event","time":30,"unit":"day","status":"event"});
    let mut censored = event.clone();
    censored["status"] = json!("right_censored");
    let generic = "A source reports an outcome under the declared target profile.";
    let observed = "Event observed (time = 30, unit = day).";
    let stopped = "Observation ended without an observed event (time = 30, unit = day).";
    for (claim_fields, outcome_value, standing, claim_text, observed_text) in [
        (
            json!({"statement":"Coupon C2 fractured on day 30."}),
            &censored,
            Unresolved,
            generic,
            stopped,
        ),
        (
            json!({"target":event}),
            &censored,
            Unresolved,
            observed,
            stopped,
        ),
        (
            json!({"target":event,"statement":observed}),
            &event,
            Supported,
            observed,
            observed,
        ),
        (
            json!({"target":event,"mode":"loading","event":4}),
            &event,
            Supported,
            observed,
            observed,
        ),
        (
            json!({"target":event,"mode":"unloaded","event":4}),
            &event,
            Unresolved,
            observed,
            observed,
        ),
        (json!({"event":5}), &event, Unresolved, generic, observed),
        (json!({}), &event, Supported, generic, observed),
        (json!({}), &censored, Supported, generic, stopped),
        (
            json!({"target":censored}),
            &censored,
            Supported,
            stopped,
            stopped,
        ),
    ] {
        let mut fields = claim_fields;
        fields["predicate"] = json!("training-target");
        let claim = record(
            Kind::Claim,
            fields,
            vec![link("target-profile", profile), link("question", question)],
        )?;
        let outcome = record(
            Kind::Occurrence,
            json!({"target":outcome_value,"mode":"loading","event":4}),
            vec![link("target-profile", profile)],
        )?;
        fixture::sign(&db, outcome, scope, "outcome", 8)?;
        let arg = record(
            Kind::Argument,
            json!({"method":"typed-outcome","origin":"synthetic"}),
            vec![link("claim", claim), link("outcome", outcome)],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 7)?;
        let q: Query = serde_json::from_value(
            json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}),
        )?;
        let cut = db.snapshot("fatigue study", Default::default())?;
        let (receipt, r) = db.assess_and_deposit(cut.id()?, &q)?;
        assert!(r.horizon_complete);
        assert_eq!(r.result, Some(standing));
        let logged = db.snapshot("assessment", [cut.id()?].into())?;
        let label = db.label(&logged, receipt, "synthetic", LabelSelector::Claim)?;
        let published = db.snapshot("outcome release", [logged.id()?].into())?;
        let mut peer = Archive::memory()?;
        peer.import_trusted_bundle(&db.export(&published, "read")?)?;
        assert!(peer.replay_assessment(&published, receipt)?.matches);
        let expected_label = if standing == Supported {
            outcome_value.clone()
        } else {
            json!("unresolved")
        };
        assert_eq!(
            peer.read(&published, label, "read")?.fields["value"],
            expected_label
        );
        let view = peer.question_view(&published, question, 1000)?;
        let entry = |id| view.records.iter().find(|r| r.id == id).unwrap();
        assert_eq!(entry(claim).text.as_deref(), Some(claim_text));
        assert_eq!(entry(outcome).text.as_deref(), Some(observed_text));
        assert_eq!(entry(receipt).reported_standing, Some(standing));
        if standing == Unresolved {
            let mut old = db.read(&logged, receipt, "read")?;
            let mut historical = json!(r);
            historical["result"] = json!("supported");
            historical["branches"] = json!([{"training_target":outcome_value}]);
            historical["argument_evidence"][0]["result"] = json!("supported");
            historical["argument_evidence"][0]["branches"] = json!({"start":0,"end":1});
            historical["argument_evidence"][0]["sources"] =
                json!([{"record":arg,"source":outcome}]);
            old.fields.insert("result".into(), json!("supported"));
            old.fields.insert("original_transcript".into(), historical);
            old.inputs.push(naome_protocol::profile::Link {
                qualifier: outcome.to_string(),
                ..link("source-witness", arg)
            });
            let historical = db.document(&old, Id::blob(PUBLIC))?;
            let delegated = forward_outcome(&db, subject, claim, historical)?;
            let later = db.snapshot("historical outcome", [published.id()?].into())?;
            peer.import_trusted_bundle(&db.export(&later, "read")?)?;
            assert!(!peer.replay_assessment(&later, historical)?.matches);
            let forwarded = evaluation::assess(
                &peer,
                &later,
                &Query {
                    arguments: delegated.into(),
                    ..q
                },
            )?;
            assert_eq!(forwarded.result, Some(Unresolved));
            assert!(forwarded.obligations().iter().any(
                |s| s.contains("typed outcome proposition")
                    || s.contains("claimed target")
                    || s.contains("typed outcome differs in event or mode")
            ));
        }
    }
    Ok(())
}

#[test]
fn comparison_receipts_and_unrelated_visible_notices_do_not_supply_training_inputs() -> Result<()> {
    use naome_protocol::learning::LabelStanding;

    let db = Archive::memory()?;
    let scope = "measurement series";
    let key = hex::encode(fixture::fixture_key(9).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        "study",
        "research-policy",
        json!({"keys":{"notice":[key],"data-origin":[key]}}),
        vec![],
    )?;
    let record = |kind, subject, fields, links| put(&db, kind, subject, scope, fields, links);
    let feature = record(Kind::Occurrence, "baseline", json!({}), vec![])?;
    let cutoff = db.snapshot_id("features", Default::default())?;
    let measure = |subject, specimen_name, final_position| -> Result<_> {
        let specimen = record(Kind::Occurrence, specimen_name, json!({}), vec![])?;
        let reading = record(
            Kind::Occurrence,
            subject,
            json!({"unit":"um","positions":[0,final_position]}),
            vec![link("specimen", specimen)],
        )?;
        let claim = record(
            Kind::Claim,
            subject,
            json!({"predicate":"raw-change-above","unit":"um","threshold":0}),
            vec![],
        )?;
        let arg = record(
            Kind::Argument,
            subject,
            json!({"method":"recorded-difference","origin":"observed"}),
            vec![link("claim", claim), link("reading", reading)],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 9)?;
        let query: Query = serde_json::from_value(
            json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}),
        )?;
        Ok((query, reading))
    };
    let (old, superseded) = measure("beam A", "discarded specimen", 2)?;
    let (mut current, _) = measure("beam A", "replacement specimen", 3)?;
    let (other, _) = measure("beam B", "separate specimen", 4)?;
    let before = db.snapshot_id("before correction", Default::default())?;
    let (prior, _) = db.assess_and_deposit(before, &old)?;
    current.previous_receipts = vec![prior];
    let notice = record(
        Kind::Notice,
        "beam A",
        json!({"action":"withdraw","reason":"Prior reading was excluded"}),
        vec![link("target", superseded)],
    )?;
    fixture::sign(&db, notice, scope, "notice", 9)?;
    let after = db.snapshot_id("after correction", [before].into())?;
    let mut ids = Vec::new();
    for query in [current, other] {
        let (receipt, result) = db.assess_and_deposit(after, &query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        assert!(result.visible_notices.contains(&notice));
        assert!(result.applicable_notices.is_empty());
        ids.push(receipt);
    }
    let evidence = db.snapshot("receipts", [after].into())?;
    let examples = ids
        .into_iter()
        .zip(["train", "test"])
        .map(|(receipt, partition)| {
            Ok(Example {
                features: vec![feature],
                label: db.label(&evidence, receipt, "observed", LabelSelector::Claim)?,
                partition: partition.into(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let label_head = db.snapshot("labels", [evidence.id()?].into())?;
    let mut peer = Archive::memory()?;
    for snapshot in [&db.head(cutoff)?, &db.head(after)?, &label_head] {
        peer.import_trusted_bundle(&db.export(snapshot, "read")?)?;
    }
    let expected: Vec<_> = examples.iter().map(|ex| ex.label).collect();
    let request = TrainingRequest {
        feature_cutoff: cutoff,
        label_head: label_head.id()?,
        policy,
        forecast_plan: None,
        project: None,
        independent_roles: ["specimen".into()].into(),
        binary: true,
        standing: LabelStanding::Current,
        examples,
    };
    assert_eq!(
        peer.training_manifest(&request)?
            .included()
            .collect::<Vec<_>>(),
        expected
    );
    Ok(())
}

#[test]
fn current_training_rechecks_time_bound_notices_at_extraction() -> Result<()> {
    use naome_protocol::learning::LabelStanding;
    use std::time::{SystemTime, UNIX_EPOCH};

    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let mut query = case.queries[2].clone();
    query.current_at = Some(100);
    let attest_inventory = |time| -> Result<()> {
        let west = archive.snapshot("West", Default::default())?;
        let witness = put(
            &archive,
            Kind::Occurrence,
            "West",
            "notice-horizon",
            json!({"time":time}),
            vec![link("inventory", archive.deposit_manifest(&west)?)],
        )?;
        fixture::sign(&archive, witness, "notice-horizon", "horizon", 5)?;
        Ok(())
    };
    attest_inventory(99)?;
    let head = archive.snapshot_id("historical", Default::default())?;
    let (receipt, result) = archive.assess_and_deposit(head, &query)?;
    assert!(result.horizon_complete);
    let issued = archive.snapshot("issued", [head].into())?;
    let label = archive.label(&issued, receipt, "synthetic", LabelSelector::Claim)?;
    let labeled = archive.snapshot_id("labels", [issued.id()?].into())?;
    let mut request = TrainingRequest {
        feature_cutoff: case.feature_cutoff,
        label_head: labeled,
        policy: case.policy,
        forecast_plan: None,
        project: None,
        independent_roles: BTreeSet::new(),
        binary: true,
        standing: LabelStanding::Current,
        examples: vec![Example {
            features: vec![
                archive
                    .read(&issued, query.arguments[0], "read")?
                    .one("plan")?,
            ],
            label,
            partition: "train".into(),
        }],
    };
    let stale = archive.training_manifest(&request)?;
    assert_eq!(
        stale.rows[0].rejection.as_ref().unwrap().code,
        RejectionCode::ReassessmentRequired
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let manifest = archive.snapshot("extraction", [labeled].into())?;
    let checked = archive
        .read(&manifest, stale.manifest, "read")?
        .field::<u64>("freshness_checked_at")?;
    assert!(checked > 100 && checked <= now);
    request.standing = LabelStanding::Historical;
    assert_eq!(
        archive
            .training_manifest(&request)?
            .included()
            .collect::<Vec<_>>(),
        [label]
    );
    attest_inventory(now)?;
    request.label_head = archive.snapshot_id("fresh notices", [labeled].into())?;
    request.standing = LabelStanding::Current;
    assert_eq!(
        archive
            .training_manifest(&request)?
            .included()
            .collect::<Vec<_>>(),
        [label]
    );
    assert!(archive.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn a_timed_release_must_cover_every_reading_in_the_training_row() -> Result<()> {
    let db = Archive::memory()?;
    let case = fixture::seed(&db)?;
    let base = db.head(case.s0)?;
    let mut query = case.queries[2].clone();
    let argument = db.read(&base, query.arguments[0], "read")?;
    let plan = argument.one("plan")?;
    let mut release = db.read(&base, argument.one("release")?, "read")?;
    release.fields.insert("event".into(), json!(1));
    let timing = db.document(&release, Id::blob(PUBLIC))?;
    fixture::sign(&db, timing, &release.scope, "release", 6)?;
    for changed in std::iter::once(None).chain(argument.roles("reading").map(Some)) {
        let mut current = argument.clone();
        for edge in &mut current.inputs {
            if edge.role == "release" {
                edge.target = timing;
            } else if Some(edge.target) == changed {
                let mut reading = db.read(&base, edge.target, "read")?;
                reading.fields.insert("event".into(), json!(2));
                edge.target = db.document(&reading, Id::blob(PUBLIC))?;
            }
        }
        let arg = db.document(&current, Id::blob(PUBLIC))?;
        fixture::sign(&db, arg, &current.scope, "data-origin", 7)?;
        query.arguments = arg.into();
        let head = db.snapshot_id("paired readings", Default::default())?;
        let (receipt, _) = db.assess_and_deposit(head, &query)?;
        let label = db.label(
            &db.snapshot("assessment", Default::default())?,
            receipt,
            "synthetic",
            LabelSelector::Claim,
        )?;
        let request = TrainingRequest {
            feature_cutoff: case.feature_cutoff,
            label_head: db.snapshot_id("label", Default::default())?,
            forecast_plan: Some(plan),
            policy: query.policy,
            project: None,
            standing: Default::default(),
            independent_roles: Default::default(),
            binary: false,
            examples: vec![Example {
                features: vec![plan],
                label,
                partition: "train".into(),
            }],
        };
        let extraction = db.training_manifest(&request)?;
        assert_eq!(
            extraction.rows[0].rejection.as_ref().map(|r| r.code),
            changed.map(|_| RejectionCode::ReleaseUnverified)
        );
    }
    Ok(())
}

#[test]
fn current_prospective_training_binds_the_named_plan_and_live_timing_witness() -> Result<()> {
    use naome_protocol::learning::LabelStanding;
    let db = Archive::memory()?;
    let scope = "optical study";
    let key = |i| hex::encode(fixture::fixture_key(i).verifying_key().to_bytes());
    let policy = put(
        &db,
        Kind::Policy,
        "prism",
        "research-policy",
        json!({"keys":{"data-origin":[key(1)],"release":[key(2)],"notice":[key(3)]}}),
        vec![],
    )?;
    let record = |k, f, edges| put(&db, k, "prism", scope, f, edges);
    let plan = record(Kind::Plan, json!({"time":"noon"}), vec![])?;
    let other = record(Kind::Plan, json!({"time":"night"}), vec![])?;
    let feature = record(
        Kind::Occurrence,
        json!({"baseline":0,"mode":"axial","event":2}),
        vec![],
    )?;
    let cutoff = db.deposit_manifest(&db.snapshot("before measurement", Default::default())?)?;
    let release = record(
        Kind::Occurrence,
        json!({"sealed":1,"released":2,"concealed":true}),
        vec![link("plan", plan), link("feature-cutoff", cutoff)],
    )?;
    let signature = fixture::sign(&db, release, scope, "release", 2)?;
    let reading = record(
        Kind::Occurrence,
        json!({"positions":[0,3],"unit":"um","mode":"axial","event":2}),
        vec![],
    )?;
    let claim = record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":0}),
        vec![],
    )?;
    let make_label = |p, timing| -> Result<_> {
        let arg = record(
            Kind::Argument,
            json!({"method":"recorded-difference","origin":"synthetic"}),
            vec![
                link("plan", p),
                link("reading", reading),
                link("release", timing),
                link("claim", claim),
            ],
        )?;
        fixture::sign(&db, arg, scope, "data-origin", 1)?;
        let head = db.snapshot_id("assessment inputs", Default::default())?;
        let query = serde_json::from_value(
            json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}),
        )?;
        let (receipt, _) = db.assess_and_deposit(head, &query)?;
        db.label(
            &db.snapshot("receipt", [head].into())?,
            receipt,
            "synthetic",
            LabelSelector::Claim,
        )
    };
    let valid = make_label(plan, release)?;
    let invalid = make_label(other, release)?;
    let timed_release = |mode: &str, event: i64| -> Result<_> {
        let timing = record(
            Kind::Occurrence,
            json!({"sealed":1,"released":2,"concealed":true,"mode":mode,"event":event}),
            vec![link("plan", plan), link("feature-cutoff", cutoff)],
        )?;
        fixture::sign(&db, timing, scope, "release", 2)?;
        make_label(plan, timing)
    };
    let matching = timed_release("axial", 2)?;
    let wrong_mode = timed_release("radial", 2)?;
    let wrong_event = timed_release("axial", 3)?;
    let mut req = TrainingRequest {
        feature_cutoff: cutoff,
        label_head: db.snapshot_id("labels", Default::default())?,
        policy,
        forecast_plan: Some(plan),
        project: None,
        standing: LabelStanding::Current,
        independent_roles: Default::default(),
        binary: true,
        examples: [valid, invalid, matching, wrong_mode, wrong_event]
            .map(|label| Example {
                features: vec![feature],
                label,
                partition: "train".into(),
            })
            .into(),
    };
    let run = |request: &TrainingRequest| -> Result<_> {
        Ok(db
            .training_manifest(request)?
            .rows
            .into_iter()
            .map(|r| r.rejection.map(|r| r.code))
            .collect::<Vec<_>>())
    };
    let bad_release = Some(RejectionCode::ReleaseUnverified);
    let eligible = [None, bad_release, None, bad_release, bad_release];
    assert_eq!(run(&req)?, eligible);
    for (target, notice_scope, fields, expected) in [
        (
            feature,
            "unrelated study",
            json!({"action":"withdraw","reason":"foreign study"}),
            eligible,
        ),
        (
            feature,
            scope,
            json!({"action":"withdraw","reason":"different mode","mode":"radial"}),
            eligible,
        ),
        (
            feature,
            scope,
            json!({"action":"withdraw","reason":"later event","interval":[3,4]}),
            eligible,
        ),
        (
            signature,
            scope,
            json!({"action":"challenge","reason":"release timing disputed"}),
            [
                Some(RejectionCode::ReassessmentRequired),
                bad_release,
                None,
                bad_release,
                bad_release,
            ],
        ),
    ] {
        let notice = put(
            &db,
            Kind::Notice,
            "prism",
            notice_scope,
            fields,
            vec![link("target", target)],
        )?;
        fixture::sign(&db, notice, notice_scope, "notice", 3)?;
        req.label_head = db.snapshot_id("updated notices", Default::default())?;
        assert_eq!(run(&req)?, expected);
    }
    req.standing = LabelStanding::Historical;
    assert_eq!(run(&req)?, eligible);
    Ok(())
}
