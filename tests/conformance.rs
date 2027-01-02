#![cfg(feature = "cli")]

#[path = "conformance/corpus/mod.rs"]
mod corpus;
pub mod support;

use support::{
    assert_standing,
    cli::{data as response_data, failure, report},
    replace_input, scoped, with_argument,
};

use crate::support::fixture::{self, put, research_policy};
use anyhow::Result;
use naome_protocol::{
    conformance::{Cases, EvidenceFailure, Submissions, SuiteKey, grade, run},
    evaluation::{self, Query, Standing, Status},
    profile::{self, Document, Kind, PUBLIC, link},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use tempfile::tempdir;

#[path = "conformance/manuscript.rs"]
mod manuscript;
#[path = "conformance/scientific_exchange.rs"]
mod scientific_exchange;
#[path = "conformance/signed_evidence.rs"]
mod signed_evidence;

#[test]
#[ignore = "CI supplies an empty directory for independent consumers"]
fn export_studies() -> Result<()> {
    let dir =
        std::path::PathBuf::from(std::env::var_os("NAO_TEST_STUDIES").expect("NAO_TEST_STUDIES"));
    let study = corpus::generate(&dir)?;
    let mut report = std::fs::File::create_new(dir.join("study.json"))?;
    serde_json::to_writer(&mut report, &study)?;
    Ok(())
}

#[test]
fn help_uses_nao_with_an_exe_filename() -> Result<()> {
    let directory = tempdir()?;
    let executable = directory.path().join("nao.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_nao"), &executable)?;
    for (args, usage) in [
        (&["--help"][..], "Usage: nao "),
        (&["search", "--help"][..], "Usage: nao search "),
    ] {
        let output = std::process::Command::new(&executable)
            .args(args)
            .output()?;
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout)?;
        assert!(help.lines().any(|line| line.starts_with(usage)), "{help}");
    }
    Ok(())
}

#[test]
fn standalone_commands_leave_the_default_archive_absent() -> Result<()> {
    let directory = tempdir()?;
    let root = directory.path();
    std::fs::write(root.join("kit.json"), include_bytes!("../spec/kits/A.json"))?;
    let run = |args: &[&str]| -> Result<Vec<u8>> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(root)
            .args(args)
            .output()?;
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!root.join("evidence.nao").exists(), "{args:?}");
        Ok(output.stdout)
    };
    run(&["describe", "--capabilities"])?;
    run(&["kit", "kit.json", &naome_protocol::kit::pin()])?;
    run(&["keygen", "seed"])?;
    corpus::generate(&root.join("trial"))?;
    let submission = run(&["suite", "--raw", "trial/conformance"])?;
    std::fs::write(root.join("submission.json"), submission)?;
    run(&["grade", "trial/conformance", "submission.json"])?;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
        .current_dir(root)
        .arg("init")
        .output()?;
    assert!(output.status.success());
    assert!(root.join("evidence.nao").is_file());
    Ok(())
}

#[test]
fn capabilities_identify_the_writer_used_for_each_correction_policy() -> Result<()> {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
        .args(["describe", "--capabilities"])
        .output()?;
    let capabilities = response_data(&output)?;
    assert!(capabilities.get("compiled_search_modes").is_none());
    assert!(capabilities.get("argument_methods").is_none());
    assert!(capabilities["argument_bindings"]["reviewed-warrant"].is_object());
    let (archive, case) = support::seeded()?;
    let receipt = archive.read(&archive.head(case.published)?, case.receipts[2], "read")?;
    assert_eq!(receipt.fields["evaluator"], "rep-rust-rules");
    assert_eq!(
        capabilities["kits"],
        json!({"A":naome_protocol::kit::pin()})
    );
    for field in [
        None,
        Some("foreign_calibration_keys"),
        Some("input_correction_keys"),
    ] {
        let mut query = case.queries[2].clone();
        let seed = archive.head(case.published)?;
        let mut policy = archive.read(&seed, query.policy, "read")?;
        if let Some(field) = field {
            policy.fields.insert(field.into(), json!({}));
        }
        query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
        let head = archive.snapshot("correction policy", [case.published].into())?;
        let result = evaluation::assess(&archive, &head, &query)?;
        let id = evaluation::deposit_receipt(&archive, &head, &query, &result)?;
        let after = archive.snapshot("correction receipt", [head.id()?].into())?;
        let stored = archive.read(&after, id, "read")?;
        assert_eq!(
            capabilities["receipt_evaluator"],
            stored.fields["evaluator"]
        );
        assert!(archive.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn historical_policy_cannot_restore_a_claim_by_dropping_corrections() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let mut query = case.queries[2].clone();
    let policy = archive.read(case.published, query.policy, "read")?;
    let old = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
    for (field, map) in [
        ("keys", json!({"calibration":[old,fixture::public_key(1)]})),
        ("foreign_calibration_keys", json!({"scope":[old]})),
        (
            "input_correction_keys",
            json!({"scope":{(query.target.to_string()):[old]}}),
        ),
    ] {
        let mut historical = policy.clone();
        historical.fields.insert(field.into(), map);
        query.policy = archive.document(&historical, Id::blob(PUBLIC))?;
        let head = archive.snapshot("historical authorities", [case.published].into())?;
        let (receipt, coverage) = evaluation::assess_with_coverage(&archive, &head, &query)?;
        assert_eq!(coverage.unsupported_policy, [query.policy].into());
        assert!(coverage.unavailable_input.is_empty());
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert!(!receipt.horizon_complete);
        support::assert_check(&receipt, |c| c.basis == "unsupported query policy");
    }
    Ok(())
}

#[test]
fn assessment_repair_observations_do_not_change_receipts() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = &case.queries[2];
    let original = archive.head(case.published)?;
    let argument = archive.read(&original, query.arguments[0], "read")?;
    let mut unknown = argument.clone();
    unknown
        .fields
        .insert("method".into(), json!("local-rubric"));
    unknown.inputs.retain(|edge| edge.role != "checker");
    let unknown = archive.document(&unknown, Id::blob(PUBLIC))?;
    let mut wrong = argument;
    let other_claim = case.queries[0].target;
    assert_ne!(other_claim, query.target);
    wrong.inputs.retain(|edge| edge.role != "claim");
    wrong.inputs.push(link("claim", other_claim));
    let wrong = archive.document(&wrong, Id::blob(PUBLIC))?;
    let head = archive.snapshot("repair diagnostics", [case.published].into())?;
    for (argument, missing_checker) in [(unknown, true), (wrong, false)] {
        let q = Query {
            arguments: argument.into(),
            ..query.clone()
        };
        let report = archive.assess_and_deposit_report(head.id()?, &q)?;
        assert_eq!(report.receipt.result, Some(Standing::Unresolved));
        assert!(report.coverage_reasons.unavailable_input.is_empty());
        if missing_checker {
            assert_eq!(
                report.coverage_reasons.missing_method_binding,
                [argument].into()
            );
            assert!(report.coverage_reasons.argument_claim_mismatch.is_empty());
        } else {
            assert_eq!(
                report.coverage_reasons.argument_claim_mismatch,
                [argument].into()
            );
            assert!(report.coverage_reasons.missing_method_binding.is_empty());
        }
        let replay = archive.replay_local_assessment(report.id)?;
        assert!(replay.matches);
        assert_eq!(replay.replayed, report.receipt);
    }
    Ok(())
}

#[test]
fn projection_output_conflicts_leave_the_archive_and_destination_intact() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("archive");
    let archive = Archive::open(&path)?;
    let case = fixture::seed(&archive)?;
    drop(archive);
    let before = std::fs::read(&path)?;
    let key = dir.path().join("seed");
    std::fs::write(&key, [b"ML-DSA-44-v1\0".as_slice(), &[3; 32]].concat())?;
    let target = dir.path().join("projection.nao");
    let project = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
            .arg("--db")
            .arg(&path)
            .arg("project")
            .arg(case.published.to_string())
            .arg(case.receipts[0].to_string())
            .arg(&key)
            .arg(&target)
            .output()
    };
    std::fs::write(&target, b"existing output")?;
    assert!(!project()?.status.success());
    assert_eq!(std::fs::read(&target)?, b"existing output");
    assert!(std::fs::read(&path)? == before);
    std::fs::remove_file(&target)?;
    let output = project()?;
    let report = response_data(&output)?;
    let head = serde_json::from_value(report["head"].clone())?;
    let (recipient, checked) = Archive::open_verified(&target, head, Default::default())?;
    assert!(checked.complete);
    assert_eq!(recipient.head(head)?.id()?, head);
    let mapping = report["private_mapping"].as_str().unwrap();
    assert!(
        !std::fs::read(target)?
            .windows(mapping.len())
            .any(|w| w == mapping.as_bytes())
    );
    Ok(())
}

#[test]
fn projection_uses_only_the_selected_receipt_horizon() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let full = archive.head(case.published)?;
    let receipt = case.receipts[0];
    let original = archive.read(&full, receipt, "read")?;
    let snapshot_id = original.one("snapshot")?;
    let historical = archive.head(snapshot_id)?;
    let project = |view: &naome_protocol::store::Snapshot| {
        archive.project(
            view,
            receipt,
            &fixture::fixture_key(3),
            Id::blob(PUBLIC),
            None,
        )
    };
    project(&full)?;
    let mut members = full.objects.clone();
    members.remove(&snapshot_id);
    let without_manifest = archive.seal_members(&full.source, full.parents.clone(), members)?;
    assert!(project(&without_manifest).is_err());
    let mut members = full.objects.clone();
    assert!(historical.objects.contains(&case.policy));
    members.remove(&case.policy);
    let without_policy = archive.seal_members(&full.source, full.parents.clone(), members)?;
    assert!(project(&without_policy).is_err());
    Ok(())
}

#[test]
fn projection_permissions_are_bound_to_the_attested_record_on_both_peers() -> Result<()> {
    use naome_protocol::wire::Record;
    let (sender, trial) = support::seeded()?;
    let public = Id::blob(PUBLIC);
    let readonly = sender
        .blob(br#"{"version":1,"purposes":["read"]}"#, public)?
        .id;
    let alternate = sender
        .blob(br#"{ "version":1, "purposes":["read"] }"#, public)?
        .id;
    let broader = support::audit_grant(&sender)?;
    let obsolete = sender.blob(br#"{"purposes":["read","train"],"training":{"project":"optics","not_before":0,"expires":4102444800},"version":1}"#, public)?.id;
    let key = fixture::fixture_key(3);
    let signers = [key.verifying_key()].into();
    let mut restricted_query = trial.queries[0].clone();
    let original = sender.head(trial.s0)?;
    let argument = sender.read(&original, restricted_query.arguments[0], "read")?;
    let restricted_arg = sender.document(&argument, readonly)?;
    fixture::sign(&sender, restricted_arg, &argument.scope, "data-origin", 7)?;
    restricted_query.arguments = restricted_arg.into();
    let evidence = sender.snapshot_id("read-only argument", [trial.s0].into())?;
    let restricted_receipt = sender.assess_and_deposit(evidence, &restricted_query)?.0;
    let source = sender.snapshot("projection source", [trial.published].into())?;
    let receiver = Archive::memory()?;
    receiver.merge_head(&sender, source.id()?)?;
    for peer in [&sender, &receiver] {
        let view = peer.head(source.id()?)?;
        peer.project(&view, restricted_receipt, &key, Id::blob(PUBLIC), None)?;
        assert!(
            peer.project(&view, restricted_receipt, &key, obsolete, None)
                .is_err()
        );
        assert!(
            peer.project(&view, restricted_receipt, &key, broader, None)
                .err()
                .expect("broader grant must be rejected")
                .to_string()
                .contains("exceeds source permissions")
        );
    }
    let mut signatures = Vec::new();
    let mut projections = Vec::new();
    for grant in [readonly, public, alternate] {
        let mut expected = None;
        for peer in [&sender, &receiver] {
            let source = peer.head(source.id()?)?;
            let disclosure = peer.project(&source, trial.receipts[0], &key, grant, None)?;
            let isolated = Archive::memory()?;
            let head = isolated.merge_head(&disclosure.archive, disclosure.head)?;
            let view = isolated.head(head)?;
            let q = &disclosure.queries[0];
            let argument = isolated.read(&view, q.arguments[0], "read")?;
            let projection = argument.one("projection")?;
            let sig = isolated
                .search_records(
                    &view,
                    &naome_protocol::store::search::Filter::Kind(Kind::Attestation),
                    "read",
                    100,
                    None,
                )?
                .ids[0];
            let signed = isolated.read(&view, sig, "read")?;
            profile::verify_attestation(
                &signed,
                projection,
                &signed.scope,
                "projection",
                "research-policy",
                &signers,
            )?;
            for record in [projection, q.target, q.arguments[0], sig] {
                assert_eq!(
                    Record::decode(&isolated.resolve(&view, record, "read")?)?.access,
                    grant
                );
                assert!(isolated.resolve(head, record, "audit").is_err());
                assert!(isolated.resolve(head, record, "train").is_err());
            }
            assert!(evaluation::assess(&isolated, &view, q)?.horizon_complete);
            if let Some(pair) = expected {
                assert_eq!(pair, (projection, sig));
            } else {
                expected = Some((projection, sig));
                projections.push(projection);
                signatures.push(signed);
            }
        }
    }
    assert_eq!(projections.iter().collect::<BTreeSet<_>>().len(), 3);
    for (index, signed) in signatures.iter().enumerate() {
        for (other, &projection) in projections.iter().enumerate() {
            assert_eq!(
                profile::verify_attestation(
                    signed,
                    projection,
                    &signed.scope,
                    "projection",
                    "research-policy",
                    &signers
                )
                .is_ok(),
                index == other
            );
        }
    }
    Ok(())
}

#[test]
fn simultaneous_bounds_respect_declared_plan_and_argument_coordinates() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let original = archive.head(case.s0)?;
    let query = &case.queries[2];
    let argument = archive.read(&original, query.arguments[0], "read")?;
    let plan = archive.read(&original, argument.one("plan")?, "read")?;
    let release = archive.read(&original, argument.one("release")?, "read")?;
    let public = Id::blob(PUBLIC);
    for (mode, event, argument_mode, release_limits, expected) in [
        ("axial", 1, "axial", json!({}), Standing::Supported),
        ("radial", 1, "axial", json!({}), Standing::Unresolved),
        ("axial", 2, "axial", json!({}), Standing::Unresolved),
        ("axial", 1, "radial", json!({}), Standing::Unresolved),
        (
            "axial",
            1,
            "axial",
            json!({"mode":"axial","event":1}),
            Standing::Supported,
        ),
        (
            "axial",
            1,
            "axial",
            json!({"mode":"radial"}),
            Standing::Unresolved,
        ),
        (
            "axial",
            1,
            "axial",
            json!({"event":2}),
            Standing::Unresolved,
        ),
    ] {
        let mut plan = plan.clone();
        plan.fields.insert("mode".into(), json!(mode));
        plan.fields.insert("event".into(), json!(event));
        let plan_id = archive.document(&plan, public)?;
        let mut release = release.clone();
        release
            .fields
            .extend(release_limits.as_object().unwrap().clone());
        replace_input(&mut release, "plan", plan_id);
        let release_id = archive.document(&release, public)?;
        let mut measured = argument.clone();
        measured.fields.insert("mode".into(), json!(argument_mode));
        for link in &mut measured.inputs {
            match link.role.as_str() {
                "plan" => link.target = plan_id,
                "release" => link.target = release_id,
                _ => {}
            }
        }
        let query = with_argument(query, archive.document(&measured, public)?);
        let snapshot = archive.snapshot("registered context", [case.s0].into())?;
        let receipt = evaluation::assess(&archive, &snapshot, &query)?;
        assert_eq!(receipt.result, Some(expected));
        assert_eq!(
            receipt.branches.is_empty(),
            expected == Standing::Unresolved
        );
    }
    Ok(())
}

#[test]
fn wide_measurement_intervals_round_trip_through_exchange_and_replay() -> Result<()> {
    let (db, case) = support::seeded()?;
    let original = db.head(case.s0)?;
    let query = &case.queries[2];
    let mut argument = db.read(&original, query.arguments[0], "read")?;
    let mut guarantee = db.read(&original, argument.one("guarantee")?, "read")?;
    let radius_mm = 1_i64 << 62;
    guarantee.fields.insert("radius".into(), json!(radius_mm));
    guarantee.fields.insert("unit".into(), json!("mm"));
    let guarantee = db.document(&guarantee, Id::blob(PUBLIC))?;
    replace_input(&mut argument, "guarantee", guarantee);
    let query = with_argument(query, db.document(&argument, Id::blob(PUBLIC))?);
    let evidence = db.snapshot_id("large error guarantee", [case.s0].into())?;
    let (id, receipt) = db.assess_and_deposit(evidence, &query)?;
    let radius = i128::from(radius_mm) * 1000;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert_eq!(
        json!(receipt.branches[0])["joint"],
        json!([260 - radius, 250 + radius])
    );
    let issued = db.snapshot("wide interval receipt", [evidence].into())?;
    let receiver = Archive::memory()?;
    let head = receiver.merge_head(&db, issued.id()?)?;
    assert!(
        receiver
            .replay_assessment(&receiver.head(head)?, id)?
            .matches
    );
    Ok(())
}

#[test]
fn measurement_question_renders_the_evaluated_predicate() -> Result<()> {
    let db = Archive::memory()?;
    let deposit = scoped(&db, "displacement", "study");
    let question = deposit(Kind::Question, json!({}), vec![])?;
    let cases = [
        ("above", "The measured value exceeds 200 um"),
        (
            "within",
            "The measured value lies within [210, 300] um, inclusive",
        ),
        ("score-above", "The scoring hull lies entirely above 200 um"),
        (
            "score-within",
            "The scoring hull lies within [210, 300] um, inclusive",
        ),
    ];
    let mut expected = Vec::new();
    for (predicate, wording) in cases {
        let comparison = if predicate.ends_with("above") {
            json!({"above":"threshold"})
        } else {
            json!({"within":"band"})
        };
        let fields = json!({"unit":"um","predicate":predicate,"score_only":predicate.starts_with("score-"),
                            "compare":comparison,"threshold":200,"band":[210,300],
                            "mode":"axial","event":7,"statement":"The displacement is zero."});
        let id = deposit(
            Kind::Claim,
            fields,
            vec![link("question", question), profile::measurement_profile()],
        )?;
        expected.push((id, format!("{wording} in axial mode at event 7.")));
    }
    let ordinary = json!({"predicate":"reports","compare":{"above":"threshold"},"threshold":7});
    let mut fields = ordinary.clone();
    fields["proposition"] = json!("The folio bears a seal.");
    let claim = deposit(Kind::Claim, fields, vec![link("question", question)])?;
    let item = deposit(
        Kind::Occurrence,
        json!({"detail":"Inventory","values":{"entry":7},"execution":"observed"}),
        vec![link("question", question), link("type", question)],
    )?;
    let view = db.question(
        &db.snapshot("measurement claims", Default::default())?,
        question,
        1000,
        None,
    )?;
    for (id, wording) in expected {
        let record = view.records.iter().find(|record| record.id == id).unwrap();
        assert_eq!(record.text.as_deref(), Some(wording.as_str()));
        assert_eq!(
            record.authored_text.as_deref(),
            Some("The displacement is zero.")
        );
    }
    let record = view.records.iter().find(|r| r.id == claim).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(record.text.as_deref().unwrap())?,
        ordinary
    );
    assert_eq!(
        record.authored_text.as_deref(),
        Some("The folio bears a seal.")
    );
    let row = view.records.iter().find(|r| r.id == item).unwrap();
    assert_eq!(row.text.as_deref(), Some("Inventory"));
    assert_eq!(row.execution_status, None);
    Ok(())
}

#[test]
fn measurement_claims_bind_only_the_rules_they_name() -> Result<()> {
    let (db, study) = support::seeded()?;
    let source = db.head(study.s0)?;
    for (index, unused) in [(2, "band"), (3, "threshold")] {
        let query = &study.queries[index];
        let mut claim = db.read(&source, query.target, "read")?;
        claim.fields.remove(unused);
        let target = db.document(&claim, Id::blob(PUBLIC))?;
        let mut argument = db.read(&source, query.arguments[0], "read")?;
        replace_input(&mut argument, "claim", target);
        let arg = db.document(&argument, Id::blob(PUBLIC))?;
        let head = db.snapshot("single rule", [study.s0].into())?;
        let assessment = evaluation::assess(
            &db,
            &head,
            &Query {
                target,
                arguments: arg.into(),
                ..query.clone()
            },
        )?;
        assert_eq!(assessment.result, Some(Standing::Supported));
    }
    Ok(())
}

#[test]
fn stability_and_error_guarantees_match_the_measured_event_and_mode() -> Result<()> {
    let (db, case) = support::seeded()?;
    let source = db.head(case.s0)?;
    let query = &case.queries[2];
    let argument = db.read(&source, query.arguments[0], "read")?;
    for (role, fields, warranted) in [
        ("stability", json!({"stable":true}), true),
        (
            "stability",
            json!({"stable":true,"event":1,"mode":"axial"}),
            true,
        ),
        (
            "stability",
            json!({"stable":true,"event":1,"mode":"radial"}),
            false,
        ),
        (
            "stability",
            json!({"stable":true,"event":2,"mode":"axial"}),
            false,
        ),
        ("stability", json!({"stable":true,"event":"1"}), false),
        ("stability", json!({"stable":true,"mode":null}), false),
        (
            "stability",
            json!({"stable":false,"event":1,"mode":"axial"}),
            false,
        ),
        ("guarantee", json!({"event":1,"mode":"axial"}), true),
        ("guarantee", json!({"event":7}), false),
        ("guarantee", json!({"mode":"radial"}), false),
    ] {
        let mut premise = db.read(&source, argument.one(role)?, "read")?;
        premise.fields.extend(serde_json::from_value::<
            std::collections::BTreeMap<String, serde_json::Value>,
        >(fields.clone())?);
        let record = db.document(&premise, Id::blob(PUBLIC))?;
        let mut measured = argument.clone();
        replace_input(&mut measured, role, record);
        let q = with_argument(query, db.document(&measured, Id::blob(PUBLIC))?);
        let head = db.snapshot("scoped measurement premise", [case.s0].into())?;
        let (id, r) = db.assess_and_deposit(head.id()?, &q)?;
        let issued = db.snapshot("assessed observation", [head.id()?].into())?;
        let peer = Archive::memory()?;
        peer.merge_head(&db, issued.id()?)?;
        assert!(
            peer.replay_assessment(&peer.head(issued.id()?)?, id)?
                .matches
        );
        let expected = if warranted {
            Standing::Supported
        } else {
            Standing::Unresolved
        };
        assert_eq!(r.result, Some(expected), "{fields}");
        if warranted {
            assert_eq!(json!(r.branches[0])["joint"], json!([230, 280]));
        } else {
            assert!(r.branches.is_empty(), "{fields}");
        }
    }
    Ok(())
}

#[test]
fn selecting_the_registered_fields_does_not_transfer_the_registration() -> Result<()> {
    use naome_protocol::projection::{DisclosureSelection, SELECTED_FIELDS};
    let (source, trial) = support::seeded()?;
    let key = fixture::fixture_key(3);
    let public = Id::blob(PUBLIC);
    let cut = source.head(trial.published)?;
    let receipt = trial.receipts[0];
    let certified = source.project(&cut, receipt, &key, public, None)?;
    let receiver = Archive::memory()?;
    let head = receiver.merge_head(&certified.archive, certified.head)?;
    let statement = receiver.read(head, certified.projection, "read")?;
    let mut fields = serde_json::Map::new();
    for name in ["unit", "threshold", "band"] {
        fields.insert(name.into(), json!({"source":"claim","path":[name]}));
    }
    for name in ["event", "mode", "hull"] {
        fields.insert(
            name.into(),
            json!({"source":"receipt","path":["original_transcript","branches",0,name]}),
        );
    }
    let request: DisclosureSelection = serde_json::from_value(
        json!({"subject":statement.subject,"scope":statement.scope,"fields":fields}),
    )?;
    let excerpt = source.project(&cut, receipt, &key, public, Some(&request))?;
    assert!(excerpt.queries.is_empty());
    let selected = receiver.merge_head(&excerpt.archive, excerpt.head)?;
    let values = receiver.read(selected, excerpt.projection, "read")?.fields["values"].clone();
    let mut expected = statement.fields.clone();
    expected.remove("omissions");
    assert_eq!(values, json!(expected));
    assert_ne!(excerpt.private_mapping, certified.private_mapping);
    // Even the original signer, signing a flat copy under the selection role,
    // cannot bind that copy to the independent registered-score policy.
    let flat = fixture::put(
        &receiver,
        Kind::Projection,
        &statement.subject,
        &statement.scope,
        values,
        vec![],
    )?;
    fixture::sign(&receiver, flat, &statement.scope, SELECTED_FIELDS, 3)?;
    for q in &certified.queries {
        for target in [excerpt.projection, flat] {
            let mut argument = receiver.read(head, q.arguments[0], "read")?;
            replace_input(&mut argument, "projection", target);
            let id = receiver.document(&argument, public)?;
            let cut = receiver.snapshot_id("field selection", [head, selected].into())?;
            let query = Query {
                arguments: id.into(),
                ..q.clone()
            };
            let (id, result) = receiver.assess_and_deposit(cut, &query)?;
            assert!(result.branches.is_empty());
            assert!(result.argument_evidence[0].sources.is_empty());
            support::assert_obligation(
                &result,
                if target == flat {
                    "projection signature"
                } else {
                    "measurement mode"
                },
            );
            assert!(receiver.replay_local_assessment(id)?.matches);
            let issued = receiver.snapshot("review", [cut].into())?;
            assert!(receiver.project(&issued, id, &key, public, None).is_err());
        }
    }
    Ok(())
}

#[test]
fn signed_hulls_preserve_the_measurement_context_through_reprojection() -> Result<()> {
    let (source, trial) = support::seeded()?;
    let key = fixture::fixture_key(3);
    let mut release = source.project(
        &source.head(trial.published)?,
        trial.receipts[0],
        &key,
        Id::blob(PUBLIC),
        None,
    )?;
    for _ in 0..2 {
        let receiver = Archive::memory()?;
        let head = receiver.merge_head(&release.archive, release.head)?;
        let view = receiver.head(head)?;
        let q = &release.queries[0];
        let claim = receiver.read(&view, q.target, "read")?;
        let argument = receiver.read(&view, q.arguments[0], "read")?;
        let hull = receiver.read(&view, argument.one("projection")?, "read")?;
        for doc in [&claim, &hull] {
            assert_eq!(doc.field::<i64>("event")?, 1);
            assert_eq!(doc.field::<String>("mode")?, "axial");
        }
        let (id, scored) = receiver.assess_and_deposit(head, q)?;
        assert_eq!(json!(scored.branches[0])["score"], "pass");
        let issued = receiver.snapshot("scored disclosure", [head].into())?;
        assert!(receiver.replay_assessment(&issued, id)?.matches);
        for (field, other) in [("event", json!(2)), ("mode", json!("radial"))] {
            let mut different = claim.clone();
            different.fields.insert(field.into(), other);
            let target = receiver.document(&different, Id::blob(PUBLIC))?;
            let mut binding = argument.clone();
            replace_input(&mut binding, "claim", target);
            let arg = receiver.document(&binding, Id::blob(PUBLIC))?;
            let checked = receiver.snapshot("requested context", [head].into())?;
            let result = evaluation::assess(
                &receiver,
                &checked,
                &Query {
                    target,
                    arguments: arg.into(),
                    ..q.clone()
                },
            )?;
            assert!(result.branches.is_empty());
            support::assert_obligation(&result, "event or mode");
        }
        release = receiver.project(&issued, id, &key, Id::blob(PUBLIC), None)?;
    }
    Ok(())
}

#[test]
fn certified_hulls_require_matching_coordinates_and_disclosed_rules() -> Result<()> {
    let archive = Archive::memory()?;
    let make = scoped(&archive, "gauge", "run");
    let policy = fixture::policy(&archive)?;
    let coordinates = json!({"event":1,"mode":"axial"});
    let add_coordinates = |mut fields: Value, coordinates: &Value| {
        fields
            .as_object_mut()
            .unwrap()
            .extend(coordinates.as_object().unwrap().clone());
        fields
    };
    for (disclosed, requested, diagnostic) in [
        (json!({}), json!({}), "measurement mode"),
        (json!({"event":1}), coordinates.clone(), "measurement mode"),
        (
            json!({"mode":"axial"}),
            coordinates.clone(),
            "measurement event",
        ),
        (coordinates.clone(), json!({"event":1}), "measurement mode"),
        (
            coordinates.clone(),
            json!({"mode":"axial"}),
            "measurement event",
        ),
        (
            json!({"event":"1","mode":"axial"}),
            coordinates.clone(),
            "measurement event",
        ),
        (
            coordinates.clone(),
            json!({"event":1,"mode":1}),
            "measurement mode",
        ),
        (
            coordinates,
            json!({"event":1,"mode":"axial","band":[0,1]}),
            "scoring rule mismatch",
        ),
    ] {
        let hull = make(
            Kind::Projection,
            add_coordinates(
                json!({"unit":"um","hull":[220,290],"threshold":200,"band":[210,300]}),
                &disclosed,
            ),
            vec![],
        )?;
        fixture::sign(&archive, hull, "run", "projection", 3)?;
        let target = make(
            Kind::Claim,
            add_coordinates(
                json!({"predicate":"score-above","score_only":true,"compare":{"above":"threshold"},"unit":"um","threshold":200,"band":[210,300]}),
                &requested,
            ),
            vec![],
        )?;
        let arg = make(
            Kind::Argument,
            json!({"method":"certified-hull"}),
            vec![link("claim", target), link("projection", hull)],
        )?;
        let head = archive.snapshot_id("submitted disclosure", Default::default())?;
        let query = fixture::query(target, policy, &[arg])?;
        let (id, receipt) = archive.assess_and_deposit(head, &query)?;
        assert!(receipt.horizon_complete);
        assert!(receipt.branches.is_empty());
        support::assert_obligation(&receipt, diagnostic);
        let issued = archive.snapshot("recorded receipt", [head].into())?;
        assert!(archive.replay_assessment(&issued, id)?.matches);
        assert!(
            archive
                .project(
                    &issued,
                    id,
                    &fixture::fixture_key(3),
                    Id::blob(PUBLIC),
                    None
                )
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn full_exchange_is_reproducible_from_reopened_databases() -> Result<()> {
    let dir = tempdir()?;
    let results = crate::corpus::generate(dir.path())?;
    let west = Archive::open(dir.path().join("west.nao"))?;
    let s1 = west.head(serde_json::from_value(results["S1"].clone())?)?;
    let qs: Vec<Query> = serde_json::from_value(results["native_queries"].clone())?;
    let r = evaluation::assess(&west, &s1, &qs[2])?;
    assert_eq!(r.result, Some(Standing::Refuted));
    assert_eq!(json!(r.branches[0])["joint"], json!([150, 200]));
    let old = west.head(serde_json::from_value(results["fixture"]["s0"].clone())?)?;
    let original: Vec<Query> = serde_json::from_value(results["fixture"]["queries"].clone())?;
    assert_standing(&west, &old, &original[2], Standing::Supported)?;
    let id: Id = serde_json::from_value(results["fixture"]["receipts"][2].clone())?;
    let sig = west
        .search_records(
            &s1,
            &naome_protocol::store::search::Filter::Kind(Kind::Attestation),
            "read",
            10000,
            None,
        )?
        .ids
        .into_iter()
        .filter_map(|i| west.read(&s1, i, "read").ok())
        .find(|d| d.one("signed-original").ok() == Some(id))
        .expect("original signature");
    let key = fixture::fixture_key(4).verifying_key();
    let public = key.to_string();
    let message = format!(
        r#"["REP-attestation","{id}","{public}","transition-1","assessor","ML-DSA-44-v1","research-policy"]"#
    );
    let signature = hex::decode(sig.field::<String>("signature")?)?;
    use libcrux_ml_dsa::ml_dsa_44 as dsa;
    let mut raw = dsa::MLDSA44VerificationKey::zero();
    hex::decode_to_slice(&public, raw.as_mut_slice())?;
    let mut bytes = dsa::MLDSA44Signature::zero();
    bytes.as_mut_slice().copy_from_slice(&signature);
    dsa::verify(&raw, message.as_bytes(), &[], &bytes).unwrap();
    let trusted = [public.parse()?].into();
    profile::verify_attestation(
        &sig,
        id,
        "transition-1",
        "assessor",
        "research-policy",
        &trusted,
    )?;
    assert!(
        profile::verify_attestation(
            &sig,
            qs[2].target,
            "transition-1",
            "assessor",
            "research-policy",
            &trusted
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn measurement_uses_the_declared_guarantee_unit() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let case = fixture::seed(&archive)?;
    let original = archive.head(case.s0)?;
    let mut query = case.queries[2].clone();
    let mut argument = archive.read(&original, query.arguments[0], "read")?;
    let mut guarantee = archive.read(&original, argument.one("guarantee")?, "read")?;
    for (unit, joint, standing) in [
        ("um", Some([230, 280]), Standing::Supported),
        ("mm", Some([-29740, 30250]), Standing::Unresolved),
        ("unrecognised", None, Standing::Unresolved),
    ] {
        guarantee.fields.insert("unit".into(), json!(unit));
        let id = archive.document(&guarantee, public)?;
        replace_input(&mut argument, "guarantee", id);
        query.arguments = archive.document(&argument, public)?.into();
        let inventory = archive.snapshot("measurement", [case.s0].into())?;
        let receipt = evaluation::assess(&archive, &inventory, &query)?;
        assert_eq!(receipt.result, Some(standing), "{unit}");
        if let Some(bounds) = joint {
            assert_eq!(json!(receipt.branches[0])["joint"], json!(bounds));
        } else {
            assert!(receipt.branches.is_empty());
            support::assert_obligation(&receipt, "unit");
        }
    }
    Ok(())
}

#[test]
fn calibrated_bounds_require_the_event_named_by_the_claim() -> Result<()> {
    let (db, case) = support::seeded()?;
    let original = db.head(case.s0)?;
    let mut q = case.queries[2].clone();
    let mut claim = db.read(&original, q.target, "read")?;
    let mut argument = db.read(&original, q.arguments[0], "read")?;
    let event: i64 = argument.field("event")?;
    for (requested, expected) in [
        (event, Standing::Supported),
        (event + 1, Standing::Unresolved),
    ] {
        claim.fields.insert("event".into(), json!(requested));
        q.target = db.document(&claim, Id::blob(PUBLIC))?;
        replace_input(&mut argument, "claim", q.target);
        q.arguments = db.document(&argument, Id::blob(PUBLIC))?.into();
        let snapshot = db.snapshot("event-bound claim", [case.s0].into())?;
        assert_standing(&db, &snapshot, &q, expected)?;
    }
    Ok(())
}

#[test]
fn partition_rivals_scope_unknown_and_budget() -> Result<()> {
    let (a, i) = support::seeded()?;
    let initial = a.head(i.s0)?;
    let mut q = i.queries[2].clone();
    q.current_at = Some(100);
    assert_standing(&a, &initial, &q, Standing::Unresolved)?;
    q.current_at = None;
    q.budget = 1;
    assert!(!evaluation::assess(&a, &initial, &q)?.frontier.is_empty());
    q.budget = 10000;
    fixture::notice(&a, i.calibration, 10, 2)?;
    let only_m = a.snapshot("east", [i.s0].into())?;
    assert_eq!(
        json!(evaluation::assess(&a, &only_m, &q)?.branches[0])["joint"],
        json!([220, 270])
    );
    let n = fixture::notice(&a, i.calibration, 80, 1)?;
    let both = a.snapshot("east", [only_m.id()?].into())?;
    let r = evaluation::assess(&a, &both, &q)?;
    assert_eq!(r.result, Some(Standing::Contested));
    assert_eq!(r.applicable_notices.len(), 2);
    assert!(!r.obligations().is_empty());
    let impact = a.impact(&both, n, both.objects.len(), None)?;
    assert!(
        i.receipts
            .iter()
            .all(|id| impact.by_kind["assessment"].contains(id))
    );
    assert!(!impact.by_kind.values().any(|v| v.contains(&i.control)));
    Ok(())
}

#[test]
fn exclusive_calibrations_keep_conditional_verdicts_scoped_after_exchange() -> Result<()> {
    use Standing::{Contested, Refuted, Supported, Unresolved};
    for (bias_a, bias_b, side_a, side_b, expected) in [
        (10, 20, Supported, Supported, Supported),
        (80, 90, Refuted, Refuted, Refuted),
        (40, 50, Unresolved, Unresolved, Unresolved),
        (10, 80, Supported, Refuted, Contested),
        (10, 40, Supported, Unresolved, Unresolved),
        (40, 80, Unresolved, Refuted, Unresolved),
    ] {
        let (sender, case) = support::seeded()?;
        let first = fixture::notice(&sender, case.calibration, bias_a, 1)?;
        let second = fixture::notice(&sender, case.calibration, bias_b, 2)?;
        let snapshot = sender.snapshot("rival calibrations", [case.published].into())?;
        let recipient = Archive::memory()?;
        recipient.merge_head(&sender, snapshot.id()?)?;
        let q = &case.queries[2];
        let receipt = evaluation::assess(&recipient, &snapshot, q)?;
        assert_eq!(receipt.result, Some(expected));
        assert_eq!(receipt.argument_evidence[0].result, Some(expected));
        let id = evaluation::deposit_receipt(&recipient, &snapshot, q, &receipt)?;
        let head = recipient.snapshot("assessed", [snapshot.id()?].into())?;
        assert!(recipient.replay_local_assessment(id)?.matches);
        fixture::sign(&recipient, id, "transition-1", "assessor", 4)?;
        let forward = put(
            &recipient,
            Kind::Argument,
            "bar-7",
            "transition-1",
            json!({"method":"delegated","origin":"synthetic"}),
            vec![link("claim", q.target), link("receipt", id)],
        )?;
        fixture::sign(&recipient, forward, "transition-1", "data-origin", 7)?;
        let signed = recipient.snapshot("signed judgement", [head.id()?].into())?;
        for args in [vec![forward], vec![q.arguments[0], forward]] {
            let query = Query {
                arguments: args.try_into()?,
                ..q.clone()
            };
            let (delegated_id, delegated) = recipient.assess_and_deposit(signed.id()?, &query)?;
            assert_eq!(delegated.result, Some(expected));
            assert!(recipient.replay_local_assessment(delegated_id)?.matches);
            let assessed = recipient.snapshot("forwarded judgement", [signed.id()?].into())?;
            for (condition, side) in [(first, side_a), (second, side_b)] {
                recipient.verify_origin(&assessed, delegated_id, "synthetic")?;
                assert_eq!(delegated.claim_standing(Some(condition))?, side);
            }
        }
        for (condition, side) in [
            (None, expected),
            (Some(first), side_a),
            (Some(second), side_b),
        ] {
            recipient.verify_origin(&head, id, "synthetic")?;
            assert_eq!(receipt.claim_standing(condition)?, side);
        }
    }
    Ok(())
}

#[test]
fn a_separate_warrant_can_settle_an_open_branch_or_supply_a_counterargument() -> Result<()> {
    use Standing::{Contested, Refuted, Supported, Unresolved};
    let (archive, case) = support::seeded()?;
    let mut q = case.queries[2].clone();
    let mut policy = archive.read(case.published, q.policy, "read")?;
    policy
        .fields
        .insert("source_required_for".into(), json!(["above"]));
    q.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    let decisive = fixture::notice(&archive, case.calibration, 10, 1)?;
    let open = fixture::notice(&archive, case.calibration, 40, 2)?;
    let claim = archive.read(case.published, q.target, "read")?;
    let independent_source = archive
        .blob(b"separate optical measurement", Id::blob(PUBLIC))?
        .id;
    let observation = archive.snapshot("optical observation", [case.published].into())?;
    let source_head = archive.deposit_manifest(&observation)?;
    let mixed = evaluation::assess(&archive, &observation, &q)?;
    let saved = evaluation::deposit_receipt(&archive, &observation, &q, &mixed)?;
    fixture::sign(&archive, saved, &claim.scope, "assessor", 4)?;
    let deposit = scoped(&archive, &claim.subject, &claim.scope);
    let forwarded = deposit(
        Kind::Argument,
        json!({"method":"delegated","origin":"synthetic"}),
        vec![link("claim", q.target), link("receipt", saved)],
    )?;
    fixture::sign(&archive, forwarded, &claim.scope, "data-origin", 7)?;
    for (side, expected) in [(Supported, Supported), (Refuted, Contested)] {
        let attestation = deposit(
            Kind::Assessment,
            json!({"predicate":"above","result":side}),
            vec![
                link("claim", q.target),
                link("snapshot", source_head),
                link("source-input", independent_source),
            ],
        )?;
        fixture::sign(&archive, attestation, &claim.scope, "assessor", 4)?;
        let second = deposit(
            Kind::Argument,
            json!({"method":"delegated","origin":"synthetic"}),
            vec![link("claim", q.target), link("receipt", attestation)],
        )?;
        fixture::sign(&archive, second, &claim.scope, "data-origin", 7)?;
        let snapshot = archive.snapshot("independent evidence", [case.published].into())?;
        for arguments in [
            vec![q.arguments[0], second],
            vec![second, q.arguments[0]],
            vec![forwarded, second],
        ] {
            let query = Query {
                arguments: arguments.try_into()?,
                ..q.clone()
            };
            let receipt = evaluation::assess(&archive, &snapshot, &query)?;
            let measurement = receipt
                .argument_evidence
                .iter()
                .find(|a| a.argument != second)
                .unwrap();
            assert_eq!(measurement.conditional_result, Some(Supported));
            assert_eq!(measurement.result, Some(Unresolved));
            assert_eq!(
                receipt.result,
                Some(expected),
                "{:?}",
                receipt.obligations()
            );
            let id = evaluation::deposit_receipt(&archive, &snapshot, &query, &receipt)?;
            let assessed = archive.snapshot("witnesses", [snapshot.id()?].into())?;
            for (condition, standing) in [(decisive, expected), (open, side)] {
                archive.verify_origin(&assessed, id, "synthetic")?;
                assert_eq!(receipt.claim_standing(Some(condition))?, standing);
            }
            let witnesses = archive.read(&assessed, id, "read")?;
            let sources: BTreeSet<_> = witnesses.roles("source-witness").collect();
            assert!(sources.contains(&attestation));
            assert_eq!(sources.contains(&q.arguments[0]), expected == Contested);
        }
    }
    Ok(())
}

#[test]
fn a_saved_one_sided_verdict_with_an_open_alternative_requires_reassessment() -> Result<()> {
    let (archive, case) = support::seeded()?;
    let query = &case.queries[2];
    fixture::notice(&archive, case.calibration, 10, 1)?;
    fixture::notice(&archive, case.calibration, 40, 2)?;
    let initial = archive.snapshot("two admissible calibrations", [case.published].into())?;
    let mut recorded = evaluation::assess(&archive, &initial, query)?;
    // Recreate the decisive contribution previously stored for these same two branches.
    recorded.result = Some(Standing::Supported);
    recorded.argument_evidence[0].result = recorded.result;
    recorded.argument_evidence[0].conditional_result = None;
    let before = archive.snapshot_id("before rejected receipt", Default::default())?;
    assert!(
        evaluation::deposit_receipt(&archive, &initial, query, &recorded)
            .unwrap_err()
            .to_string()
            .contains("differs from the evaluated evidence")
    );
    assert_eq!(
        archive.snapshot_id("before rejected receipt", Default::default())?,
        before
    );

    // Preserve the historical-reader case independently of the current issuing API.
    let (valid_id, _) = archive.assess_and_deposit(initial.id()?, query)?;
    let valid = archive.snapshot("verified assessment", [initial.id()?].into())?;
    let mut old = archive.read(&valid, valid_id, "read")?;
    old.fields
        .insert("original_transcript".into(), json!(recorded));
    old.fields.insert("result".into(), json!(recorded.result));
    support::bind_witnesses(&mut old)?;
    let previous = archive.document(&old, Id::blob(PUBLIC))?;
    fixture::sign(&archive, previous, "transition-1", "assessor", 4)?;
    let delegated = put(
        &archive,
        Kind::Argument,
        "bar-7",
        "transition-1",
        json!({"method":"delegated"}),
        vec![link("claim", query.target), link("receipt", previous)],
    )?;
    let published = archive.snapshot("received judgement", [initial.id()?].into())?;
    let replay = archive.replay_assessment(&published, previous)?;
    assert!(!replay.matches);
    assert_eq!(replay.recorded_standing, Some(Standing::Supported));
    assert_eq!(replay.replayed.result, Some(Standing::Unresolved));
    assert!(
        archive
            .verify_origin(&published, previous, "synthetic")
            .unwrap_err()
            .to_string()
            .contains("reassess")
    );
    let forwarded = evaluation::assess(&archive, &published, &with_argument(query, delegated))?;
    assert_eq!(forwarded.result, Some(Standing::Unresolved));
    support::assert_obligation(&forwarded, "reassess");
    let current = archive.reassess(published.id()?, previous, &[], None)?;
    assert_eq!(current.previous, previous);
    assert_eq!(current.receipt.result, Some(Standing::Unresolved));
    Ok(())
}

fn independent_policy(db: &Archive, policy: Id, argument: Id) -> Result<Id> {
    let cut = db.snapshot("candidate", Default::default())?;
    let mut policy = db.read(&cut, policy, "read")?;
    policy.inputs.push(link("admit-argument", argument));
    let rule = db.read(&cut, argument, "read")?.one("science-rule")?;
    if !policy.roles("admit-definition").any(|id| id == rule) {
        policy.inputs.push(link("admit-definition", rule));
    }
    db.document(&policy, Id::blob(PUBLIC))
}

fn argument_case(
    rule: impl FnOnce(&Archive) -> Result<Id>,
    claim: Value,
    inputs: impl FnOnce(&Archive) -> Result<Vec<profile::Link>>,
) -> Result<evaluation::Receipt> {
    let a = Archive::memory()?;
    let rule = rule(&a)?;
    let policy = a.science_policy("recipient", &[rule], Id::blob(PUBLIC))?;
    let record = scoped(&a, "subject", "scope");
    let c = record(Kind::Claim, claim, vec![link("science-rule", rule)])?;
    let mut links = inputs(&a)?;
    links.extend([link("claim", c), link("science-rule", rule)]);
    let arg = record(Kind::Argument, json!({"method":"defined-rule"}), links)?;
    evaluation::assess(
        &a,
        &a.snapshot("case", BTreeSet::new())?,
        &fixture::query(c, policy, &[arg])?,
    )
}

#[test]
fn restricted_proof_does_not_promote_the_theorem() -> Result<()> {
    use Standing::{Refuted, Unresolved};
    let db = Archive::memory()?;
    let [theorem, mut extension] = crate::support::proof::seed(&db)?;
    let head = db.snapshot("example", Default::default())?;
    let read = |id| db.read(&head, id, "read");
    let mut argument = read(extension.arguments[0])?;
    let mut witness = read(argument.one("input")?)?;
    assert_eq!(read(extension.target)?.one("restricted")?, theorem.target);
    assert_eq!(witness.fields["value"], json!(["singleton-1", ["1"]]));
    let one = json!(["singleton-1", ["empty"]]);
    let zero = json!(["singleton-0"]);
    for (value, expected) in [
        (one.clone(), Refuted),
        (json!(["union", one, one]), Refuted),
        (json!(["union", zero, one]), Unresolved),
        (json!(["union", one, zero]), Unresolved),
        (json!(["empty"]), Unresolved),
        (json!(["union", one]), Unresolved),
    ] {
        witness.fields.insert("value".into(), value.clone());
        let source = db.blob(&serde_json::to_vec(&value)?, Id::blob(PUBLIC))?.id;
        replace_input(&mut witness, "source-input", source);
        let id = db.document(&witness, Id::blob(PUBLIC))?;
        replace_input(&mut argument, "input", id);
        extension.arguments = db.document(&argument, Id::blob(PUBLIC))?.into();
        let cut = db.snapshot_id("new witness", Default::default())?;
        let (receipt, result) = db.assess_and_deposit(cut, &extension)?;
        assert_eq!(result.result, Some(expected));
        if expected == Refuted {
            assert_eq!(
                json!(result.branches[0])["calculation"]["sources"],
                json!([[id, source]])
            );
        } else {
            assert!(result.branches.is_empty());
        }
        assert!(db.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}

#[test]
fn finite_set_proofs_bind_the_displayed_claim_and_the_kernel_conclusion() -> Result<()> {
    let db = Archive::memory()?;
    let [mut q, _] = crate::support::proof::seed(&db)?;
    let head = db.snapshot("example", Default::default())?;
    let read = |id| db.read(&head, id, "read");
    let claim = read(q.target)?;
    let argument = read(q.arguments[0])?;
    let proof = read(argument.one("input")?)?;
    let question = put(
        &db,
        Kind::Question,
        &claim.subject,
        &claim.scope,
        json!({"title":"Which number is least?"}),
        vec![],
    )?;
    let zero = json!(["least", ["zero"], ["containing-zero"]]);
    let one = json!(["least", ["one"], ["containing-zero"]]);
    let valid = proof.fields["value"].clone();
    let wrong = json!(["least-intro", ["member-zero"], ["lower-bound", ["one"]]]);
    for (goal, step, statement, error) in [
        (zero.clone(), valid.clone(), None, None),
        // The author's gloss cannot replace, prove or invalidate the formal target.
        (zero.clone(), valid.clone(), Some("One is least."), None),
        (
            one.clone(),
            valid.clone(),
            Some("Zero is least."),
            Some("conclusion_mismatch"),
        ),
        (one, wrong.clone(), None, Some("no_matching_case")),
        (zero.clone(), wrong, None, Some("no_matching_case")),
        (
            json!(["least", ["zero"]]),
            valid.clone(),
            None,
            Some("incompatible_science_types"),
        ),
        (
            json!(["least", ["containing-zero"]]),
            valid,
            None,
            Some("incompatible_science_types"),
        ),
        (zero, Value::Null, None, Some("invalid_science_record")),
    ] {
        let mut c = claim.clone();
        c.fields.insert("goal".into(), goal.clone());
        if let Some(text) = statement {
            c.fields.insert("statement".into(), json!(text));
        }
        c.inputs.push(link("question", question));
        q.target = db.document(&c, Id::blob(PUBLIC))?;
        let mut a = argument.clone();
        let mut p = proof.clone();
        p.fields.insert("value".into(), step);
        replace_input(&mut a, "input", db.document(&p, Id::blob(PUBLIC))?);
        replace_input(&mut a, "claim", q.target);
        q.arguments = db.document(&a, Id::blob(PUBLIC))?.into();
        let cut = db.snapshot("test proof", Default::default())?;
        let result = evaluation::assess(&db, &cut, &q)?;
        assert!(result.horizon_complete);
        if let Some(code) = error {
            assert_eq!(result.result, Some(Standing::Unresolved));
            assert!(result.branches.is_empty());
            support::assert_task(&result, |k| k.code == code);
        } else {
            assert_eq!(result.result, Some(Standing::Supported));
            assert_eq!(
                json!(result.branches[0])["calculation"]["value"]["constructor"],
                "least"
            );
        }
        let view = db.question(&cut, question, 1000, None)?;
        let record = view.records.iter().find(|r| r.id == q.target).unwrap();
        assert_eq!(record.text.as_ref(), Some(&goal.to_string()));
        assert_eq!(record.authored_text.as_deref(), statement);
    }
    Ok(())
}

#[test]
fn a_survey_count_depends_on_the_possible_identities() -> Result<()> {
    let db = Archive::memory()?;
    let rule = fixture::count(&db)?;
    let deposit = scoped(&db, "roster", "ballot");
    let question = deposit(
        Kind::Question,
        json!({"title":"How many respondents are identified?"}),
        vec![],
    )?;
    let mut forms = Vec::new();
    for (sheet, respondent) in ["A", "A", "B", ""].into_iter().enumerate() {
        forms.push(link(
            "response",
            deposit(
                Kind::Occurrence,
                json!({"population":"roster","respondent":respondent,"sheet":sheet}),
                vec![],
            )?,
        ));
    }
    for (n, count, bound, expected) in [
        (3, 2, true, Standing::Supported),
        (3, 1, true, Standing::Refuted),
        (4, 3, true, Standing::Unresolved),
        (4, 1, true, Standing::Refuted),
        (4, 4, true, Standing::Refuted),
        (4, 1, false, Standing::Refuted),
        (4, 4, false, Standing::Unresolved),
    ] {
        let mut inputs = forms[..n].to_vec();
        let target = deposit(
            Kind::Claim,
            json!({"predicate":"sample-reports","count":count,"proposition":"Forty people responded."}),
            [link("question", question)]
                .into_iter()
                .chain(bound.then_some(inputs.clone()).into_iter().flatten())
                .collect(),
        )?;
        inputs.extend([link("claim", target), link("science-rule", rule)]);
        let arg = deposit(Kind::Argument, json!({"method":"defined-rule"}), inputs)?;
        let policy = independent_policy(&db, fixture::policy(&db)?, arg)?;
        let head = db.snapshot("forms", Default::default())?;
        let q = fixture::query(target, policy, &[arg])?;
        assert_standing(&db, &head, &q, expected)?;
        let view = db.question(&head, question, 1000, None)?;
        let reviewed = view.records.iter().find(|r| r.id == target).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(reviewed.text.as_deref().unwrap())?,
            json!({"predicate":"sample-reports","count":count})
        );
        assert_eq!(
            reviewed.authored_text.as_deref(),
            Some("Forty people responded.")
        );
    }
    Ok(())
}

#[test]
fn anonymous_forms_remain_observations_without_an_exact_unit_count() -> Result<()> {
    for (identities, known, missing) in [
        ([json!(""), json!("")], 0, 2),
        ([json!("A"), json!(" \t")], 1, 1),
        ([Value::Null, Value::Null], 0, 2),
    ] {
        let receipt = argument_case(
            fixture::count,
            json!({"predicate":"sample-reports","count":1}),
            |db| {
                identities
                    .into_iter()
                    .enumerate()
                    .map(|(sheet, identity)| {
                        let mut fields = json!({"sheet":sheet,"population":"subject"});
                        if !identity.is_null() {
                            fields["respondent"] = identity;
                        }
                        Ok(link(
                            "response",
                            put(db, Kind::Occurrence, "subject", "scope", fields, vec![])?,
                        ))
                    })
                    .collect()
            },
        )?;
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert_eq!(
            json!(receipt.branches[0]),
            json!({"records":2,"distinct":known,"missing":missing})
        );
        let check = receipt
            .checks
            .iter()
            .find(|c| c.test == "respondent")
            .unwrap();
        assert_eq!(check.status, Status::Unknown);
        assert_eq!(check.inputs.len(), missing);
    }
    Ok(())
}

#[test]
fn transcription_locators_do_not_multiply_witnesses() -> Result<()> {
    for locators in [vec!["folio 1"], vec!["folio 1", "folio 2"]] {
        let receipt = argument_case(
            fixture::independence,
            json!({"predicate":"independent-witnesses"}),
            |archive| {
                let deposit = scoped(archive, "subject", "scope");
                let manuscript = deposit(Kind::Occurrence, json!({}), vec![])?;
                let copy = deposit(
                    Kind::Derivation,
                    json!({}),
                    vec![link("manuscript", manuscript)],
                )?;
                Ok(locators
                    .into_iter()
                    .map(|qualifier| profile::qualified_link("transcription", qualifier, copy))
                    .collect())
            },
        )?;
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert!(receipt.obligations().contains("need more witnesses"));
    }
    Ok(())
}

#[test]
fn witness_independence_follows_recorded_manuscript_descent() -> Result<()> {
    let author = Archive::memory()?;
    let rule = fixture::independence(&author)?;
    let policy = author.science_policy("reader", &[rule], Id::blob(PUBLIC))?;
    let deposit = scoped(&author, "Parzival", "textual descent");
    let record = |kind, name, inputs| deposit(kind, json!({"name":name}), inputs);
    let claim = deposit(
        Kind::Claim,
        json!({"predicate":"independent-witnesses"}),
        vec![link("science-rule", rule)],
    )?;
    let original = record(Kind::Occurrence, "p9", vec![])?;
    let other = record(Kind::Occurrence, "p8", vec![])?;
    let copy = |name, parent| record(Kind::Derivation, name, vec![link("manuscript", parent)]);
    let p7 = copy("p7", original)?;
    let p3 = copy("p3", p7)?;
    let p14 = copy("p14", other)?;
    let p6 = copy("p6", other)?;
    // Both branches of a mixed exemplar carry their recorded descent.
    let open = record(Kind::Question, "Which exemplar was used?", vec![])?;
    let open_a = copy("unknown source A", open)?;
    let open_b = copy("unknown source B", open)?;
    let derived_a = copy("later edition A", open_a)?;
    let derived_b = copy("later edition B", open_b)?;
    let cousin_parent = copy("another copy of p9", original)?;
    let cousin = copy("a later copy", cousin_parent)?;
    let occurrence = record(
        Kind::Occurrence,
        "a catalogued physical manuscript",
        vec![link("manuscript", original)],
    )?;
    let through_occurrence = copy("transcription of the physical manuscript", occurrence)?;
    let annotated = record(
        Kind::Derivation,
        "annotated copy of p9",
        ["folio 4", "folio 7"]
            .map(|folio| profile::qualified_link("manuscript", folio, original))
            .into(),
    )?;
    let annotated_copy = copy("edition of the annotated copy", annotated)?;
    let ambiguous = record(
        Kind::Derivation,
        "mixed copy",
        vec![link("manuscript", p14), link("manuscript", p7)],
    )?;
    let uncertain = copy("copy with an ambiguous earlier exemplar", ambiguous)?;
    let missing = record(Kind::Derivation, "no earlier exemplar recorded", vec![])?;
    let from_missing = copy("identified copy of that manuscript", missing)?;
    // Bibliographic citations do not establish textual descent.
    let cites = record(
        Kind::Derivation,
        "citation",
        vec![link("manuscript", other), link("source-input", p7)],
    )?;
    let argument = |copies: &[Id]| {
        let mut inputs = vec![link("science-rule", rule), link("claim", claim)];
        inputs.extend(copies.iter().map(|&id| link("transcription", id)));
        deposit(Kind::Argument, json!({"method":"defined-rule"}), inputs)
    };
    let mut cases = Vec::new();
    for (a, b, expected) in [
        (p7, p3, Standing::Refuted),
        (p3, p7, Standing::Refuted),
        (p14, p6, Standing::Refuted),
        (p3, cousin, Standing::Refuted),
        (p3, through_occurrence, Standing::Refuted),
        (p14, through_occurrence, Standing::Unresolved),
        (p7, annotated, Standing::Refuted),
        (p7, annotated_copy, Standing::Refuted),
        (p3, uncertain, Standing::Refuted),
        (ambiguous, uncertain, Standing::Refuted),
        (missing, from_missing, Standing::Refuted),
        (missing, p14, Standing::Unresolved),
        (p3, p14, Standing::Unresolved),
        (open_a, open_b, Standing::Unresolved),
        (derived_a, derived_b, Standing::Unresolved),
        (p3, cites, Standing::Unresolved),
    ] {
        cases.push((argument(&[a, b])?, expected));
    }
    let mixed = argument(&[p3, cousin, open_a])?;
    cases.push((mixed, Standing::Refuted));
    let head = author.snapshot("witnesses", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&author, head.id()?)?;
    for (arg, expected) in cases {
        let q: Query = fixture::query(claim, policy, &[arg])?;
        let receipt = evaluation::assess(&peer, &head, &q)?;
        assert!(receipt.horizon_complete && receipt.frontier.is_empty());
        assert_eq!(receipt.result, Some(expected));
        if arg == mixed {
            assert_eq!(json!(receipt.branches[0])["shared"], json!(original));
            support::assert_check(&receipt, |c| {
                c.test == "manuscript" && c.inputs.contains(&open)
            });
        }
        let id = evaluation::deposit_receipt(&peer, &head, &q, &receipt)?;
        assert!(peer.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn manuscript_and_survey_evidence_observes_shared_origins() -> Result<()> {
    let r = argument_case(
        fixture::independence,
        json!({"predicate":"independent-witnesses"}),
        |a| {
            let deposit = scoped(a, "subject", "scope");
            let m = deposit(Kind::Occurrence, json!({"edition":"first"}), vec![])?;
            (0..2)
                .map(|n| {
                    Ok(link(
                        "transcription",
                        deposit(
                            Kind::Derivation,
                            json!({"edition":n}),
                            vec![link("manuscript", m)],
                        )?,
                    ))
                })
                .collect()
        },
    )?;
    assert_eq!(r.result, Some(Standing::Refuted));
    for (frame, coverage, gap) in [
        ("roster", None, None),
        (
            "route-riders",
            Some(("route-riders", "non-rider-coverage")),
            Some("non-rider-coverage"),
        ),
        (
            "staff",
            Some(("staff", "visitor-coverage")),
            Some("visitor-coverage"),
        ),
        (
            "mixed",
            Some(("staff", "visitor-coverage")),
            Some("population-coverage"),
        ),
    ] {
        let rule = |db: &Archive| match coverage {
            None => fixture::count(db),
            Some((restricted, code)) => fixture::evidence_rule(
                db,
                "population-effect",
                json!([
                    {"op":"observe","test":"distinct","role":"response","subject":"population","key":"respondent"},
                    {"op":"observe","test":"all","role":"response","field":"sampling_frame","value":restricted},
                    {"op":"open","condition":1,"yes":code,"no":"population-coverage"},
                    {"op":"observe","test":"present","role":"comparison"},
                    {"op":"open","condition":3,"yes":"causal-identification","no":"causal-comparison"},
                    {"op":"and","left":0,"right":2},
                    {"op":"and","left":5,"right":4}
                ]),
            ),
        };
        let pred = if gap.is_some() {
            "population-effect"
        } else {
            "sample-reports"
        };
        let want = if gap.is_some() {
            Standing::Unresolved
        } else {
            Standing::Supported
        };
        let r = argument_case(rule, json!({"predicate":pred,"count":2}), |a| {
            ["alice", "bob", "bob"]
                    .into_iter()
                    .enumerate()
                    .map(|(copy, unit)| {
                        Ok(link(
                            "response",
                            put(
                                a, Kind::Occurrence,
                                "subject",
                                "scope",
                                json!({"population":"subject","respondent":unit,"copy":copy,"sampling_frame":frame}),
                                vec![],
                            )?,
                        ))
                    })
                    .collect()
        })?;
        assert_eq!(r.result, Some(want));
        if let Some(code) = gap {
            for reason in [code, "causal-comparison"] {
                support::assert_task(&r, |key| key.code == reason);
            }
        }
        assert_eq!(json!(r.branches[0])["distinct"], 2);
    }
    Ok(())
}

#[test]
fn controlled_test_exemptions_require_witness_and_a_scientific_pass() -> Result<()> {
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let key = fixture::public_key(22);
    let policy = research_policy(
        &a,
        "board",
        json!({"keys":{"reviewer":[key]},"rules":{"attribution":{"predicate":"attributed","polarity":"pro","required":["attribution","read-content"],"scientific":["attribution"],"exemptions":{"read-content":"sealed-custody"},"role":"reviewer"}}}),
        vec![],
    )?;
    let positional = research_policy(
        &a,
        "board",
        json!({"keys":{"reviewer":[key]},"rules":{"attribution":["attributed","pro",["attribution","read-content"],["attribution"],{"read-content":"sealed-custody"},"reviewer"]}}),
        vec![],
    )?;
    let deposit = scoped(&a, "testimony", "edition");
    let claim = deposit(Kind::Claim, json!({"predicate":"attributed"}), vec![])?;
    let mk = |name: &str, status: Status| -> Result<Id> {
        let id = deposit(
            Kind::Assessment,
            json!({"rule":"attribution","test":name,"status":status}),
            vec![link("claim", claim)],
        )?;
        fixture::sign(&a, id, "edition", "reviewer", 22)?;
        Ok(id)
    };
    let attribution = mk("attribution", Status::Pass)?;
    let sealed = mk("read-content", Status::NotApplicable)?;
    let evidence = mk("sealed-custody", Status::Pass)?;
    let mut links = vec![
        link("claim", claim),
        link("test", attribution),
        link("test", sealed),
    ];
    let partial = deposit(
        Kind::Argument,
        json!({"rule":"attribution","method":"signed-tests"}),
        links.clone(),
    )?;
    links.push(link("test", evidence));
    let complete = deposit(
        Kind::Argument,
        json!({"rule":"attribution","method":"signed-tests"}),
        links,
    )?;
    let denied = a.blob(br#"{"purposes":[],"version":1}"#, public)?.id;
    let secret = a.blob(b"confidential testimony", denied)?.id;
    let d = Document::new(
        Kind::Derivation,
        "testimony",
        "edition",
        json!({"method":"sealed transcription"}),
        vec![link("source", secret)],
    )?;
    let transcript = a.document(&d, public)?;
    let s = a.snapshot("custodian", BTreeSet::new())?;
    let mut q = fixture::query(claim, policy, &[partial])?;
    q.byte_limit = 1_000_000;
    assert_standing(&a, &s, &q, Standing::Unresolved)?;
    q.arguments.push(complete)?;
    assert_standing(&a, &s, &q, Standing::Supported)?;
    assert_standing(
        &a,
        &s,
        &Query {
            policy: positional,
            ..q.clone()
        },
        Standing::Unresolved,
    )?;
    assert!(
        a.selected_snapshot("dependent", Default::default(), [transcript].into())
            .is_err()
    );
    q.byte_limit = 8;
    assert!(!evaluation::assess(&a, &s, &q)?.frontier.is_empty());
    Ok(())
}

#[test]
fn retired_trial_is_rejected_without_writing_anything() -> Result<()> {
    let root = tempdir()?;
    for args in [["trial", "output"], ["trial", "--help"], ["help", "trial"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(root.path())
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr)?["code"],
            "invalid_arguments"
        );
        assert!(output.stdout.is_empty());
    }
    assert!(root.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn generator_rejects_an_existing_conformance_directory_before_creating_archives() -> Result<()> {
    let directory = tempdir()?;
    let cases = directory.path().join("conformance");
    std::fs::create_dir(&cases)?;
    let marker = cases.join("existing.json");
    std::fs::write(&marker, b"existing result")?;

    let error = corpus::generate(directory.path()).unwrap_err().to_string();
    assert!(error.contains("fresh conformance directory"), "{error}");
    assert_eq!(std::fs::read(&marker)?, b"existing result");
    let remaining = std::fs::read_dir(directory.path())?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(remaining.len(), 1);
    Ok(())
}

#[test]
fn suite_charges_each_previous_receipt_to_its_step_and_read_budgets() -> Result<()> {
    use std::process::Command;
    let dir = tempdir()?;
    let (archive, seed) = support::seeded()?;
    let original = archive.head(seed.published)?;
    let alternate = Query {
        budget: seed.queries[2].budget + 1,
        ..seed.queries[2].clone()
    };
    let other = evaluation::deposit_receipt(
        &archive,
        &original,
        &alternate,
        &evaluation::assess(&archive, &original, &alternate)?,
    )?;
    let head = archive.snapshot("two comparison receipts", [seed.published].into())?;
    let prior = seed.receipts[2];
    let mut query = seed.queries[2].clone();
    query.previous_receipts = vec![prior, other];
    let scan_bytes = head
        .objects
        .iter()
        .filter(|id| id.is_record())
        .try_fold(0, |sum, &id| -> Result<usize> {
            Ok(sum + archive.resolve(&head, id, "read")?.len())
        })?;
    let prior_bytes = archive.resolve(&head, prior, "read")?.len();
    let full_bytes = scan_bytes
        + PUBLIC.len()
        + profile::PROFILE.len()
        + prior_bytes
        + archive.resolve(&head, other, "read")?.len();
    let steps = query.budget * (1 + query.arguments.len()) + query.previous_receipts.len();
    archive.extract(
        head.id()?,
        dir.path().join("trial.nao"),
        &Default::default(),
        Default::default(),
    )?;
    let run = |query: &Query, steps: usize, bytes| -> Result<_> {
        let query = Query {
            byte_limit: bytes,
            ..query.clone()
        };
        std::fs::write(
            dir.path().join("cases.json"),
            serde_json::to_vec(&json!({
                "sample": {"family":"metrology", "archive":"trial.nao","head":head.id()?, "query":query}
            }))?,
        )?;
        Ok(Command::new(env!("CARGO_BIN_EXE_nao"))
            .arg("suite")
            .arg(dir.path())
            .args(["--max-total-steps", &steps.to_string()])
            .output()?)
    };
    let rejected = run(&query, steps - 1, full_bytes)?;
    assert_refused(&rejected, "suite_limit", "--max-total-steps");
    for (bytes, complete) in [(full_bytes, true), (full_bytes - 1, false)] {
        let output = run(&query, steps, bytes)?;
        let results = response_data(&output)?;
        let receipt = &results["sample"]["receipt"];
        assert_eq!(receipt["horizon_complete"], complete);
        if !complete {
            assert!(
                receipt["open_tasks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|task| task["message"]
                        .as_str()
                        .unwrap()
                        .contains("read budget exhausted"))
            );
        }
    }
    query.required_notices.push(prior);
    for (limit, admitted) in [(steps, false), (steps + 1, true)] {
        let output = run(&query, limit, full_bytes - 1)?;
        assert_eq!(output.status.success(), admitted);
    }
    Ok(())
}

fn run_cases(names: &[&str]) -> Result<(Cases, SuiteKey, Submissions)> {
    let dir = tempdir()?;
    crate::corpus::generate(dir.path())?;
    let suite = dir.path().join("conformance");
    let mut cases: Cases = serde_json::from_slice(&std::fs::read(suite.join("cases.json"))?)?;
    let mut key: SuiteKey = serde_json::from_slice(&std::fs::read(suite.join("evidence.json"))?)?;
    cases.retain(|name, _| names.contains(&name.as_str()));
    key.retain(|id, _| cases.contains_key(id));
    assert_eq!(cases.len(), names.len(), "requested cases {names:?}");
    let reports = run(&suite, &cases)?;
    Ok((cases, key, reports))
}

#[test]
fn cases_for_one_archive_must_agree_on_its_head() -> Result<()> {
    let (mut cases, key, reports) = run_cases(&["source/above", "rivals/above"])?;
    assert_eq!(grade(&cases, &key, &reports)?.correct, 2);
    assert_ne!(cases["source/above"].head, cases["rivals/above"].head);
    let shared = cases["source/above"].archive.clone();
    for invalid in [shared.as_str(), "trial.sqlite", "invalid name.nao"] {
        cases.get_mut("rivals/above").unwrap().archive = invalid.into();
        assert!(grade(&cases, &key, &reports).is_err());
    }
    Ok(())
}

#[test]
fn grade_requires_the_catalogue_pin_and_a_valid_query_even_when_the_submission_agrees() -> Result<()>
{
    let name = "source/above";
    let (mut cases, key, mut reports) = run_cases(&[name])?;
    let case = cases.get_mut(name).unwrap();
    let original = case.head;
    case.head = Id::blob(b"other catalogue pin");
    assert_eq!(grade(&cases, &key, &reports)?.correct, 0);
    cases.get_mut(name).unwrap().head = original;
    let original = reports[name].query.clone();
    for field in [
        "previous_receipts",
        "required_notices",
        "budget",
        "byte_limit",
    ] {
        let mut query = original.clone();
        match field {
            "previous_receipts" => query.previous_receipts = vec![original.target; 2],
            "required_notices" => query.required_notices = vec![original.target; 2],
            "budget" => query.budget = usize::MAX,
            _ => query.byte_limit = usize::MAX,
        }
        cases.get_mut(name).unwrap().query = query.clone();
        reports.get_mut(name).unwrap().query = query;
        assert!(grade(&cases, &key, &reports).is_err(), "{field}");
    }
    Ok(())
}

#[test]
fn verdict_classes_count_disagreements_without_equating_scores_and_standings() -> Result<()> {
    use Standing::*;
    use Status::{Fail, Pass, Unknown};
    use evaluation::ReceiptBranch;

    let id = "source/above";
    let (cases, key, mut reports) = run_cases(&[id])?;
    let mut adjudicated = json!(key);
    for invalid in ["pass+fail", "not_applicable", "supported ", "pass+pass"] {
        adjudicated[id]["verdict"] = json!(invalid);
        let key = serde_json::from_value(adjudicated.clone())?;
        assert!(grade(&cases, &key, &reports).is_err(), "{invalid}");
    }
    let acceptance = [1, 0, 0, 0];
    let rejection = [0, 1, 0, 0];
    let abstention = [0, 0, 1, 0];
    let other = [0, 0, 0, 1];
    let mixed = vec![Pass, Fail, Unknown, Pass];
    for (standing, scores, expected, actual, counts) in [
        (Some(Supported), vec![], "pass", "supported", acceptance),
        (Some(Refuted), vec![], "fail", "refuted", rejection),
        (
            Some(Unresolved),
            vec![],
            "unknown",
            "unresolved",
            abstention,
        ),
        (Some(Contested), vec![], "judgment", "contested", other),
        (None, vec![Pass], "supported", "pass", acceptance),
        (None, vec![Fail], "refuted", "fail", rejection),
        (None, vec![Unknown], "unresolved", "unknown", abstention),
        (None, vec![Pass, Fail], "contested", "fail+pass", other),
        (None, vec![Unknown, Pass], "pass", "pass+unknown", other),
        (None, vec![Fail, Unknown], "fail", "fail+unknown", other),
        (None, mixed, "unknown", "fail+pass+unknown", other),
    ] {
        adjudicated[id]["verdict"] = json!(expected);
        let key = serde_json::from_value(adjudicated.clone())?;
        let receipt = &mut reports.get_mut(id).unwrap().receipt;
        receipt.result = standing;
        // The verdict counter must work even when supplied branches fail
        // the independent check against the actual evidence key.
        receipt.branches = scores
            .into_iter()
            .map(|score| ReceiptBranch::CertifiedHull {
                event: 0,
                hull: evaluation::MeasurementInterval([1, 1]),
                mode: "trial".into(),
                score,
            })
            .collect();
        let result = grade(&cases, &key, &reports)?;
        assert_eq!(result.differences[id], (expected.into(), actual.into()));
        assert_eq!(
            [
                result.incorrect_acceptance,
                result.incorrect_rejection,
                result.incorrect_abstention,
                result.other_disagreements.len()
            ],
            counts
        );
        assert_eq!(result.correct, 0);
    }
    Ok(())
}

#[test]
fn library_grades_current_receipts_with_the_adjudicated_key() -> Result<()> {
    let case = "source/above";
    let (cases, key, mut reports) = run_cases(&[case])?;
    let good = grade(&cases, &key, &reports)?;
    assert_eq!((good.total, good.correct), (1, 1));
    // The adjudicator and the submitter use the same branch grammar.
    let mut adjudicated = serde_json::to_value(&key)?;
    let branches = &mut adjudicated[case]["checks"][0]["branches"];
    *branches = json!([{"metadata":{"$serde_json::private::Number":"42"}}]);
    let received: SuiteKey = serde_json::from_slice(&serde_json::to_vec(&adjudicated)?)?;
    assert_eq!(json!(received), adjudicated);
    adjudicated[case]["checks"][0]["branches"] = json!([{"calculation":{"value":true}}]);
    assert!(serde_json::from_slice::<SuiteKey>(&serde_json::to_vec(&adjudicated)?).is_err());
    let original = reports[case].query.clone();
    for field in [
        "budget",
        "byte_limit",
        "previous_receipts",
        "required_notices",
        "current_at",
    ] {
        let query = &mut reports.get_mut(case).unwrap().query;
        match field {
            "budget" => query.budget += 1,
            "byte_limit" => query.byte_limit -= 1,
            "previous_receipts" => query.previous_receipts.push(Id::blob(b"previous")),
            "required_notices" => query.required_notices.push(Id::blob(b"notice")),
            _ => query.current_at = Some(42),
        }
        let mismatched = grade(&cases, &key, &reports)?;
        assert_eq!(mismatched.correct, 0, "{field}");
        assert_eq!(
            mismatched.evidence_failures[case],
            EvidenceFailure::QueryMismatch,
            "{field}"
        );
        reports.get_mut(case).unwrap().query = original.clone();
    }
    let mut stale = serde_json::to_value(&reports)?;
    stale[case].as_object_mut().unwrap().remove("query");
    stale[case]["target"] = json!(original.target);
    stale[case]["policy"] = json!(original.policy);
    assert!(serde_json::from_value::<Submissions>(stale).is_err());
    let saved_range = reports[case].receipt.argument_evidence[0].checks.clone();
    let end = reports[case].receipt.checks.len();
    reports.get_mut(case).unwrap().receipt.argument_evidence[0].checks = end..end + 1;
    assert_eq!(
        grade(&cases, &key, &reports)?.evidence_failures[case],
        EvidenceFailure::InvalidArgumentRanges
    );
    reports.get_mut(case).unwrap().receipt.argument_evidence[0].checks = saved_range;
    for (complete, unresolved) in [(false, BTreeSet::new()), (true, [original.target].into())] {
        reports.get_mut(case).unwrap().receipt.notice_search = Some(evaluation::NoticeSearch {
            complete,
            unresolved_records: unresolved,
            classified_records: None,
        });
        assert_eq!(grade(&cases, &key, &reports)?.correct, 0);
    }
    reports.get_mut(case).unwrap().receipt.notice_search = None;
    reports.get_mut(case).unwrap().head = Id::blob(b"another snapshot");
    let bad = grade(&cases, &key, &reports)?;
    assert_eq!(bad.correct, 0);
    assert!(bad.evidence_failures.contains_key(case));
    Ok(())
}

#[test]
fn suite_library_exposes_the_receipt_and_its_query_context() -> Result<()> {
    use naome_protocol::conformance::{Case, run};
    let dir = tempdir()?;
    let (archive, seed) = support::seeded()?;
    let head = archive.head(seed.s0)?;
    let query = &seed.queries[2];
    archive.extract(
        head.id()?,
        dir.path().join("sample.nao"),
        &Default::default(),
        Default::default(),
    )?;
    let cases = [(
        "sample".into(),
        Case {
            family: "metrology".into(),
            archive: "sample.nao".into(),
            head: head.id()?,
            query: query.clone(),
        },
    )]
    .try_into()?;
    let mut excessive = query.clone();
    excessive.budget = evaluation::MAX_EVALUATION_STEPS + 1;
    assert!(evaluation::assess(&archive, &head, &excessive).is_err());
    excessive = query.clone();
    excessive.byte_limit = evaluation::MAX_EVALUATION_BYTE_LIMIT + 1;
    assert!(evaluation::assess(&archive, &head, &excessive).is_err());
    let results = run(dir.path(), &cases)?;
    let sample = &results["sample"];
    assert_eq!((sample.head, &sample.query), (seed.s0, query));
    assert_eq!(sample.receipt.result, Some(Standing::Supported));
    assert_eq!(
        sample.receipt.argument_evidence[0].argument,
        query.arguments[0]
    );
    Ok(())
}

#[track_caller]
fn assert_success(output: &std::process::Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[track_caller]
fn assert_refused(output: &std::process::Output, code: &str, display: &str) -> Value {
    let issue = failure(output).expect("structured rejection");
    assert_eq!(issue["code"], code, "{issue}");
    assert!(
        issue["error"].as_str().unwrap().contains(display),
        "{issue}"
    );
    issue
}

fn suite_command(cases: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_nao"));
    cmd.args(["suite", "--raw"]).arg(cases);
    cmd
}

fn grade_command(cases: &std::path::Path, submission: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_nao"));
    cmd.arg("grade").arg(cases).arg(submission);
    cmd
}

fn trial_submission(
    root: &std::path::Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf, Vec<u8>)> {
    crate::corpus::generate(root)?;
    let cases = root.join("conformance");
    let submission = root.join("submission.json");
    let run = suite_command(&cases).output()?;
    assert_success(&run);
    std::fs::write(&submission, &run.stdout)?;
    Ok((cases, submission, run.stdout))
}

fn disagreement(output: &std::process::Output) -> Result<Value> {
    let mut failure = failure(output)?;
    assert_eq!(failure["code"], "conformance_disagreement");
    Ok(failure["data"].take())
}

fn assert_source_failures(score: &Value, cases: &[&str]) {
    assert_eq!(score["differences"], json!({}));
    let failures = score["evidence_failures"].as_object().unwrap();
    assert_eq!(failures.len(), cases.len());
    for &case in cases {
        assert_eq!(failures[case]["code"], "source_mismatch", "{case}");
        assert!(failures[case]["argument"].is_string());
    }
}

#[test]
fn receiver_binds_the_suite_files_and_caps_aggregate_work_before_evaluation() -> Result<()> {
    let dir = tempdir()?;
    let (cases, submission, _) = trial_submission(dir.path())?;
    let grade = grade_command(&cases, &submission).output()?;
    let score = response_data(&grade)?;
    use naome_protocol::conformance::{Cases, Submissions, SuiteKey};
    fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<()> {
        serde_json::from_slice::<T>(bytes).map(drop)
    }
    for (path, decode) in [
        (cases.join("cases.json"), decode::<Cases> as fn(&[u8]) -> _),
        (cases.join("evidence.json"), decode::<SuiteKey>),
        (submission.clone(), decode::<Submissions>),
    ] {
        let bytes = std::fs::read(&path)?;
        decode(&bytes)?;
        let entries: serde_json::Map<String, Value> = serde_json::from_slice(&bytes)?;
        let (name, value) = entries.iter().next().unwrap();
        let duplicate = format!(
            "{{{}:{},{}",
            serde_json::to_string(name)?,
            value,
            std::str::from_utf8(&bytes)?
                .trim_start()
                .strip_prefix('{')
                .unwrap()
        );
        assert!(
            decode(duplicate.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("duplicate key")
        );
        std::fs::write(&path, duplicate)?;
        let result = grade_command(&cases, &submission).output()?;
        assert_refused(&result, "invalid_json", "duplicate key");
        std::fs::write(path, bytes)?;
    }
    let suite_id = score["suite_id"].as_str().unwrap();
    // Independent builds must export the same adjudicated key and archive bytes.
    assert_eq!(
        suite_id,
        "1:1:9f5f5b9ab0372ab31cdc30fc34692894735f6c080a1ef3873d342f639ab1ef15"
    );
    let pinned_grade = || {
        grade_command(&cases, &submission)
            .args(["--expected-suite", suite_id])
            .output()
    };
    assert!(pinned_grade()?.status.success());
    let all_cases: Value = serde_json::from_slice(&std::fs::read(cases.join("cases.json"))?)?;
    let case = &all_cases["source/above"];
    let archive = case["archive"].as_str().unwrap();
    let original_cases = std::fs::read(cases.join("cases.json"))?;
    let mut invalid = all_cases.clone();
    for (field, value, code, action) in [
        (
            "archive",
            archive,
            "conflicting_suite_pins",
            "verify_source_pin",
        ),
        ("family", "   ", "empty_case_family", "check_suite"),
        (
            "archive",
            "invalid.txt",
            "invalid_suite_archive_name",
            "check_suite",
        ),
    ] {
        invalid["rivals/above"][field] = json!(value);
        std::fs::write(cases.join("cases.json"), serde_json::to_vec(&invalid)?)?;
        for output in [
            suite_command(&cases).output()?,
            grade_command(&cases, &submission).output()?,
        ] {
            let failure = failure(&output)?;
            assert_eq!(failure["code"], code);
            assert_eq!(failure["next_action"], action);
            assert_eq!(failure["effect"], "none");
            if field == "family" {
                assert_eq!(failure["case"], "rivals/above");
            } else {
                assert_eq!(failure["archive"], value);
            }
        }
        invalid["rivals/above"] = all_cases["rivals/above"].clone();
    }
    std::fs::write(cases.join("cases.json"), original_cases)?;
    for name in ["cases.json", "evidence.json", archive] {
        let file = cases.join(name);
        let original = std::fs::read(&file)?;
        let mut changed = original.clone();
        changed.push(b' ');
        std::fs::write(&file, changed)?;
        let issue = assert_refused(&pinned_grade()?, "suite_pin_mismatch", "--expected-suite");
        assert_eq!(issue["expected_suite"], suite_id);
        assert_ne!(issue["actual_suite"], suite_id);
        std::fs::write(&file, original)?;

        #[cfg(any(unix, windows))]
        {
            // Even a link to identical, valid bytes inside the suite is not a regular entry.
            let backing = cases.join("regular-input.json");
            std::fs::rename(&file, &backing)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink("regular-input.json", &file)?;
            #[cfg(windows)]
            if let Err(error) = std::os::windows::fs::symlink_file("regular-input.json", &file) {
                use windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD;
                if error.raw_os_error() != Some(ERROR_PRIVILEGE_NOT_HELD as i32) {
                    return Err(error.into());
                }
                // Windows may require a privilege to create symlinks. Exercise the
                // regular-file requirement with a directory on those installations.
                std::fs::create_dir(&file)?;
            }
            let check = |output: std::process::Output| {
                let issue = failure(&output).expect("structured refusal of a non-regular input");
                assert!(
                    matches!(
                        issue["code"].as_str(),
                        Some("io_error" | "command_failed" | "permission_denied")
                    ),
                    "{issue}"
                );
                let error = issue["error"].as_str().unwrap();
                assert!(
                    error.contains(&format!("opening suite file {name}"))
                        || error.contains("expected a regular suite file")
                        || error.contains("unexpected reparse point"),
                    "{error}"
                );
            };
            check(pinned_grade()?);
            if name != "evidence.json" {
                check(suite_command(&cases).output()?);
            }
            if file.is_dir() {
                std::fs::remove_dir(&file)?;
            } else {
                std::fs::remove_file(&file)?;
            }
            std::fs::rename(backing, file)?;
        }
    }
    let files: BTreeSet<_> = all_cases
        .as_object()
        .unwrap()
        .values()
        .map(|c| c["archive"].as_str().unwrap())
        .collect();
    let archive_bytes: u64 = files
        .iter()
        .map(|name| std::fs::metadata(cases.join(name)).unwrap().len())
        .sum();
    for (budget, expected) in [(archive_bytes, true), (archive_bytes - 1, false)] {
        let output = grade_command(&cases, &submission)
            .arg("--max-archive-bytes")
            .arg(budget.to_string())
            .output()?;
        assert_eq!(output.status.success(), expected);
        if !expected {
            assert!(output.stdout.is_empty());
        }
    }
    // Two cases share one archive. Each requests a scan and one argument, ten steps each.
    let mut sample = case.clone();
    assert_eq!(sample["query"]["arguments"].as_array().unwrap().len(), 1);
    sample["query"]["budget"] = json!(10);
    sample["query"]["byte_limit"] = json!(1024);
    std::fs::write(
        cases.join("cases.json"),
        serde_json::to_vec(&json!({"a":sample, "b":sample}))?,
    )?;
    let steps = 40;
    let bytes = 2048;
    let budgeted = |steps: u64, bytes: u64| {
        suite_command(&cases)
            .arg("--max-total-steps")
            .arg(steps.to_string())
            .arg("--max-evaluation-bytes")
            .arg(bytes.to_string())
            .output()
    };
    let admitted = budgeted(steps, bytes)?;
    assert_success(&admitted);
    assert_eq!(
        serde_json::from_slice::<Value>(&admitted.stdout)?
            .as_object()
            .unwrap()
            .len(),
        2
    );
    for (s, b, why, limit) in [
        (steps - 1, bytes, "--max-total-steps", "total_steps"),
        (
            steps,
            bytes - 1,
            "--max-evaluation-bytes",
            "evaluation_bytes",
        ),
    ] {
        let rejected = budgeted(s, b)?;
        let failure = assert_refused(&rejected, "suite_limit", why);
        assert_eq!(failure["limit"], limit);
        assert_eq!(failure["next_action"], "check_limits");
    }
    let excessive = dir.path().join("excessive");
    std::fs::create_dir(&excessive)?;
    let mut case = case.clone();
    case["query"]["budget"] = json!(100_001);
    std::fs::write(
        excessive.join("cases.json"),
        serde_json::to_vec(&json!({"sample":case}))?,
    )?;
    let refused = suite_command(&excessive).output()?;
    assert_refused(
        &refused,
        "assessment_limit_exceeded",
        "receipt evaluation budget",
    );
    Ok(())
}

#[test]
fn grade_accepts_omitted_optional_sources_and_rejects_wrong_source_pairs() -> Result<()> {
    let dir = tempdir()?;
    let (cases, submission, run) = trial_submission(dir.path())?;
    let mut reports: Value = serde_json::from_slice(&run)?;
    let theorem = "finite-set-proof/restricted-theorem";
    let extension = "finite-set-proof/domain-extension";
    let revised = "finite-set-proof-revised/domain-extension";
    let wrong = reports[extension]["receipt"]["argument_evidence"][0]["sources"][0].clone();
    reports[extension]["receipt"]["argument_evidence"][0]["sources"] = json!([]);
    let cited = &mut reports[theorem]["receipt"]["argument_evidence"][0]["sources"][0];
    cited["record"] = wrong["record"].clone();
    let unrelated_proof = cited["source"].clone();
    reports[revised]["receipt"]["argument_evidence"][0]["sources"][0]["source"] = unrelated_proof;
    std::fs::write(&submission, serde_json::to_vec(&reports)?)?;
    let grade = grade_command(&cases, &submission).output()?;
    let score = disagreement(&grade)?;
    assert_source_failures(&score, &[theorem, revised]);
    Ok(())
}

#[test]
fn grade_requires_the_adjudicated_sources_of_each_argument() -> Result<()> {
    let dir = tempdir()?;
    let (cases, submission, run) = trial_submission(dir.path())?;
    let mut reports: Value = serde_json::from_slice(&run)?;
    let missing = "manuscript-s0/reading";
    let misattributed = "manuscript-s0/reversed-reviews";
    let waived = "household-survey/majority-completed-ballots";
    reports[missing]["receipt"]["argument_evidence"][0]["sources"] = json!([]);
    let args = &mut reports[misattributed]["receipt"]["argument_evidence"];
    args[0]["sources"] = args[1]["sources"].clone();
    reports[waived]["receipt"]["argument_evidence"][0]["source_required"] = json!(false);
    std::fs::write(&submission, serde_json::to_vec(&reports)?)?;
    let grade = || grade_command(&cases, &submission).output();
    let rejected = grade()?;
    let score = disagreement(&rejected)?;
    assert_source_failures(&score, &[missing, misattributed, waived]);
    let key_path = cases.join("evidence.json");
    let mut old_key: Value = serde_json::from_slice(&std::fs::read(&key_path)?)?;
    let argument = old_key[missing]["arguments"][0].as_object_mut().unwrap();
    argument.remove("source_required");
    let sources = argument.remove("sources").unwrap();
    argument.insert("required_sources".into(), sources);
    std::fs::write(key_path, serde_json::to_vec(&old_key)?)?;
    let refused = grade()?;
    assert_refused(&refused, "invalid_json", "required_sources");
    Ok(())
}

#[test]
fn an_open_method_can_be_graded_without_inventing_a_warrant() -> Result<()> {
    let db = Archive::memory()?;
    let claim = fixture::bar(&db, Kind::Claim, json!({"predicate":"dating"}), vec![])?;
    let policy = research_policy(&db, "curator", json!({"keys":{}}), vec![])?;
    for method in [None, Some("unclassified-reading")] {
        let fields = method.map_or_else(|| json!({}), |m| json!({"method":m}));
        let arg = fixture::bar(&db, Kind::Argument, fields, vec![link("claim", claim)])?;
        let head = db.snapshot("catalogue", Default::default())?;
        let query = fixture::query(claim, policy, &[arg])?;
        let receipt = evaluation::assess(&db, &head, &query)?;
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert_eq!(receipt.argument_evidence[0].basis, None);
        let cases: Cases = serde_json::from_value(json!({"entry":{
            "family":"reading","archive":"entry.nao","head":head.id()?,"query":query
        }}))?;
        let mut key = json!({"entry":{
            "verdict":"unresolved","head":head.id()?,"visible_notices":[],"notice_classifications":{},
            "checks":[{"argument":arg,"test":"argument warrant","status":"unknown","inputs":[arg],"branches":[]}],
            "tasks":[{"code":"check","argument":arg,"criterion":"argument warrant"},{"code":"establish-warrant"}],
            "arguments":[{"id":arg,"method":method,"basis":null,"result":"unresolved",
                "source_required":false,"sources":[],"uncited_required_tests":[],"applicable_notices":[],"reviews":[]}]
        }});
        let entries: Submissions = serde_json::from_value(json!({"entry":{
            "head":head.id()?,"query":query,"receipt":receipt
        }}))?;
        let expected: SuiteKey = serde_json::from_value(key.clone())?;
        let report = grade(&cases, &expected, &entries)?;
        assert_eq!(report.correct, 1, "{}", json!(report));
        for field in ["method", "basis"] {
            let mut missing = key.clone();
            missing["entry"]["arguments"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(serde_json::from_value::<SuiteKey>(missing).is_err());
        }
        key["entry"]["arguments"][0]["basis"] = json!("computed");
        assert_eq!(
            grade(&cases, &serde_json::from_value(key)?, &entries)?.correct,
            0
        );
    }
    Ok(())
}

#[test]
fn the_grade_preserves_missing_case_attribution_on_a_delegated_conflict() -> Result<()> {
    let db = Archive::memory()?;
    let claim = fixture::bar(&db, Kind::Claim, json!({"predicate":"above"}), vec![])?;
    let policy = research_policy(
        &db,
        "reviewer",
        json!({"keys":{"assessor":[fixture::public_key(4)]}}),
        vec![],
    )?;
    let original = db.deposit_manifest(&db.snapshot("unattributed", Default::default())?)?;
    let report = fixture::bar(
        &db,
        Kind::Assessment,
        json!({"predicate":"above","result":"contested"}),
        vec![link("claim", claim), link("snapshot", original)],
    )?;
    let signature = fixture::sign(&db, report, "transition-1", "assessor", 4)?;
    let arg = fixture::bar(
        &db,
        Kind::Argument,
        json!({"method":"delegated"}),
        vec![link("claim", claim), link("receipt", report)],
    )?;
    let head = db.snapshot("received", [original].into())?;
    let q = fixture::query(claim, policy, &[arg])?;
    let receipt = evaluation::assess(&db, &head, &q)?;
    assert_eq!(
        receipt.result,
        Some(Standing::Contested),
        "{:?}",
        receipt.checks
    );
    assert!(receipt.argument_evidence[0].case_attribution_missing);
    let cases: Cases = serde_json::from_value(json!({"conflict":{
        "family":"delegation","archive":"case.nao","head":head.id()?,"query":q
    }}))?;
    let key: SuiteKey = serde_json::from_value(json!({"conflict":{
        "verdict":"contested","head":head.id()?,"visible_notices":[],"notice_classifications":{},
        "checks":[{"argument":arg,"test":"delegated result","status":"pass","inputs":[arg,report,signature],"branches":[]}],
        "tasks":[{"code":"adjudicate-conflict"}],
        "arguments":[{"id":arg,"method":"delegated","basis":"delegated","result":"contested",
            "case_attribution_missing":true,"source_required":false,"sources":[],
            "uncited_required_tests":[],"applicable_notices":[],"reviews":[]}]
    }}))?;
    let mut submissions: Submissions = serde_json::from_value(json!({"conflict":{
        "head":head.id()?,"query":q,"receipt":receipt
    }}))?;
    assert_eq!(grade(&cases, &key, &submissions)?.correct, 1);
    submissions
        .get_mut("conflict")
        .unwrap()
        .receipt
        .argument_evidence[0]
        .case_attribution_missing = false;
    assert_eq!(grade(&cases, &key, &submissions)?.correct, 0);
    Ok(())
}

#[test]
fn grader_accepts_the_evaluators_partially_cited_unresolved_argument() -> Result<()> {
    use naome_protocol::conformance::{Case, CaseReceipt, Cases, Submissions, SuiteKey, grade};

    for local_name in ["date", "notice authority", "review signature"] {
        let archive = Archive::memory()?;
        let policy = research_policy(
            &archive,
            "recipient",
            json!({
                "acquisition_basis":"admitted-custody",
                "source_required_for":["dated-entry"],
                "keys":{"reviewer":[fixture::public_key(10)]},
                "rules":{"dating":{"predicate":"dated-entry","polarity":"pro","role":"reviewer",
                                   "scientific":[local_name,"origin"],"required":[local_name,"origin"],"exemptions":{}}}
            }),
            vec![],
        )?;
        let deposit = scoped(&archive, "register", "opening");
        let claim = deposit(Kind::Claim, json!({"predicate":"dated-entry"}), vec![])?;
        let source = archive.blob(b"Dated entry", Id::blob(PUBLIC))?.id;
        let signed_test = |name, mut inputs: Vec<_>| -> Result<_> {
            inputs.push(link("claim", claim));
            let id = deposit(
                Kind::Assessment,
                json!({"rule":"dating","test":name,"status":"pass"}),
                inputs,
            )?;
            Ok((id, fixture::sign(&archive, id, "opening", "reviewer", 10)?))
        };
        let (date, signature) = signed_test(local_name, vec![link("source-input", source)])?;
        let (origin, _) = signed_test("origin", vec![])?;
        let arg = deposit(
            Kind::Argument,
            json!({"method":"signed-tests","rule":"dating"}),
            vec![
                link("claim", claim),
                link("test", date),
                link("test", origin),
            ],
        )?;
        let query: Query = serde_json::from_value(json!({
            "target":claim,"policy":policy,"arguments":[arg],"budget":64
        }))?;
        let head = archive.snapshot("reading", Default::default())?;
        let receipt = evaluation::assess(&archive, &head, &query)?;
        assert_eq!(receipt.result, Some(Standing::Unresolved));
        assert_eq!(
            receipt.argument_evidence[0].uncited_required_tests,
            ["origin".to_owned()].into()
        );

        let name = "reading/dating";
        let cases: Cases = [(
            name.into(),
            Case {
                family: "reading".into(),
                archive: "reading.nao".into(),
                head: head.id()?,
                query,
            },
        )]
        .try_into()?;
        let key: SuiteKey = serde_json::from_value(json!({
            (name): {
                "verdict":"unresolved","head":head.id()?,"visible_notices":[],"notice_classifications":{},
                "checks":[{"argument":arg,"test":local_name,"status":"pass","inputs":[date,signature],"branches":[]}],
                "tasks":[
                    {"code":"check","argument":arg,"criterion":"argument warrant"},
                    {"code":"establish-warrant"}
                ],
                "arguments":[{
                    "id":arg,"method":"signed-tests","basis":"attested","result":"unresolved",
                    "source_required":true,"sources":[{"record":date,"source":source}],
                    "uncited_required_tests":["origin"],"applicable_notices":[],"reviews":[]
                }]
            }
        }))?;
        let mut submissions: Submissions = [(
            name.into(),
            CaseReceipt {
                head: head.id()?,
                query: cases[name].query.clone(),
                receipt,
            },
        )]
        .try_into()?;
        let correct = grade(&cases, &key, &submissions)?;
        assert_eq!(
            (correct.total, correct.correct),
            (1, 1),
            "{:?}",
            correct.evidence_failures
        );
        if local_name != "date" {
            // Adjudicating one local test never makes its name a blanket
            // exemption, even inside the same argument's checked range.
            let receipt = &mut submissions.get_mut(name).unwrap().receipt;
            let index = receipt.argument_evidence[0].checks.end;
            receipt.checks.insert(
                index,
                evaluation::Check {
                    test: local_name.into(),
                    status: Status::Pass,
                    inputs: vec![claim],
                    basis: "not adjudicated".into(),
                },
            );
            receipt.argument_evidence[0].checks.end += 1;
            assert_eq!(
                grade(&cases, &key, &submissions)?.evidence_failures[name],
                EvidenceFailure::UnexpectedWitnessCheck
            );
            let receipt = &mut submissions.get_mut(name).unwrap().receipt;
            receipt.checks.remove(index);
            receipt.argument_evidence[0].checks.end -= 1;

            // A visible notice remains a protocol witness even if its ID
            // appears in the adjudicator's otherwise matching local check.
            let mut visible = json!(key);
            visible[name]["visible_notices"] = json!([date]);
            let visible: SuiteKey = serde_json::from_value(visible)?;
            receipt.visible_notices.insert(date);
            assert_eq!(
                grade(&cases, &visible, &submissions)?.evidence_failures[name],
                EvidenceFailure::UnexpectedWitnessCheck
            );
            submissions
                .get_mut(name)
                .unwrap()
                .receipt
                .visible_notices
                .clear();
        }
        submissions.get_mut(name).unwrap().receipt.argument_evidence[0]
            .uncited_required_tests
            .clear();
        let incorrect = grade(&cases, &key, &submissions)?;
        assert_eq!(incorrect.correct, 0);
        assert!(
            matches!(incorrect.evidence_failures[name], EvidenceFailure::SourceMismatch { argument } if argument == arg)
        );
    }
    Ok(())
}

#[test]
fn public_interchange_runs_through_cli_and_grades_external_output() -> Result<()> {
    use std::process::Command;
    let dir = tempdir()?;
    let nao = env!("CARGO_BIN_EXE_nao");
    let (cases, submission, raw) = trial_submission(dir.path())?;
    let receipts: Value = serde_json::from_slice(&raw)?;
    let grade = |key: &std::path::Path| grade_command(key, &submission).output();
    let rejected_score = |reports: &Value| -> Result<Value> {
        std::fs::write(&submission, serde_json::to_vec(reports)?)?;
        let result = grade(&cases)?;
        disagreement(&result)
    };
    let mut renamed = receipts.clone();
    let records = renamed.as_object_mut().unwrap();
    let first = records.keys().next().unwrap().clone();
    let value = records.remove(&first).unwrap();
    records.insert("extra".into(), value);
    std::fs::write(&submission, serde_json::to_vec(&renamed)?)?;
    let mismatch = failure(&grade(&cases)?)?;
    assert_eq!(mismatch["code"], "suite_inventory_mismatch");
    assert_eq!(mismatch["document"], "submissions");
    assert_eq!(mismatch["missing_case"], first);
    assert_eq!(mismatch["unexpected_case"], "extra");
    std::fs::write(&submission, &raw)?;
    let good = grade(&cases)?;
    let score = response_data(&good)?;
    assert_eq!(score["correct"], 37);
    assert_eq!(score["incorrect_acceptance"], 0);
    assert!(score.get("mode").is_none());
    let repeated = grade(&cases)?;
    assert!(repeated.status.success());
    assert_eq!(repeated.stdout, good.stdout);
    for direct in [true, false] {
        let capped = |budget: usize| {
            let mut cmd = Command::new(nao);
            cmd.arg("suite")
                .arg(&cases)
                .arg("--max-bytes")
                .arg(budget.to_string());
            if direct {
                cmd.arg("--raw");
            }
            cmd.output()
        };
        let exact = capped(raw.len())?;
        if direct {
            assert_success(&exact);
            assert_eq!(exact.stdout, raw);
        } else {
            let message = report(&exact)?;
            assert_eq!(message["status"], "complete");
            assert_eq!(message["data"], receipts);
        }
        let short = capped(raw.len() - 1)?;
        assert_refused(&short, "suite_limit", "--max-bytes");
    }
    let mut padded = raw.clone();
    padded.resize(naome_protocol::wire::MAX_BYTES + 1, b' ');
    std::fs::write(&submission, &padded)?;
    assert!(grade(&cases)?.status.success());
    let rejected = grade_command(&cases, &submission)
        .arg("--max-bytes")
        .arg((padded.len() - 1).to_string())
        .output()?;
    assert!(!rejected.status.success() && rejected.stdout.is_empty());
    let malformed = |submission_body: &Value| -> Result<()> {
        let bytes = serde_json::to_vec(submission_body)?;
        assert!(serde_json::from_slice::<Submissions>(&bytes).is_err());
        std::fs::write(&submission, bytes)?;
        assert_eq!(failure(&grade(&cases)?)?["code"], "invalid_json");
        Ok(())
    };
    let item = &receipts["corrected/above"];
    let mut positional = receipts.clone();
    positional["corrected/above"] = json!([item["head"], item["query"], item["receipt"]]);
    malformed(&positional)?;
    let source = &item["receipt"]["argument_evidence"][0]["sources"][0];
    let mut positional = receipts.clone();
    positional["corrected/above"]["receipt"]["argument_evidence"][0]["sources"][0] =
        json!([source["record"], source["source"]]);
    malformed(&positional)?;
    for name in ["checks", "branches"] {
        let span = &item["receipt"]["argument_evidence"][0][name];
        let mut positional = receipts.clone();
        positional["corrected/above"]["receipt"]["argument_evidence"][0][name] =
            json!([span["start"], span["end"]]);
        malformed(&positional)?;
        let mut extra = receipts.clone();
        extra["corrected/above"]["receipt"]["argument_evidence"][0][name]["other"] = json!(0);
        malformed(&extra)?;
    }
    let catalogue: Value = serde_json::from_slice(&std::fs::read(cases.join("cases.json"))?)?;
    let record = &catalogue["corrected/above"];
    assert!(
        serde_json::from_value::<Cases>(
            json!({"sample":[record["family"],record["archive"],record["head"],record["query"]]})
        )
        .is_err()
    );
    for flag in [
        "unconditional_delegated_conflict",
        "case_attribution_missing",
        "qualitative_only",
        "report_cases_checked",
    ] {
        let mut incorrect = receipts.clone();
        incorrect["corrected/above"]["receipt"]["argument_evidence"][0][flag] = json!(true);
        assert_eq!(rejected_score(&incorrect)?["correct"], 36, "{flag}");
    }
    for path in [
        "/dependencies",
        "/argument_evidence/0/sources",
        "/branches/1/calculation/definitions",
        "/branches/1/calculation/sources",
    ] {
        let mut duplicate = receipts.clone();
        let members = duplicate["corrected/above"]["receipt"]
            .pointer_mut(path)
            .unwrap()
            .as_array_mut()
            .unwrap();
        members.push(members[0].clone());
        malformed(&duplicate)?;
    }
    for path in ["", "/argument_evidence/0"] {
        let mut missing = receipts.clone();
        let item = missing["corrected/score-above"]["receipt"]
            .pointer_mut(path)
            .unwrap();
        assert_eq!(
            item.as_object_mut().unwrap().remove("result"),
            Some(Value::Null)
        );
        malformed(&missing)?;
    }
    for path in ["/checks/0", "/argument_evidence/0/sources/0"] {
        let mut extended = receipts.clone();
        extended["corrected/above"]["receipt"]
            .pointer_mut(path)
            .unwrap()["extra"] = json!(true);
        malformed(&extended)?;
    }
    let reading = "manuscript-s0/reading";
    let reversed = "manuscript-s0/reversed-reviews";
    let mut swapped = receipts.clone();
    swapped[reading] = receipts[reversed].clone();
    swapped[reversed] = receipts[reading].clone();
    let score = rejected_score(&swapped)?;
    assert_eq!(score["correct"], 35);
    for case in [reading, reversed] {
        assert_eq!(
            score["evidence_failures"][case]["code"],
            "examined_arguments_mismatch"
        );
    }
    // Keep every verdict and scientific check, changing only the handoff of open work.
    let open = "restricted/above";
    let settled = "source/above";
    assert!(
        receipts
            .as_object()
            .unwrap()
            .values()
            .all(|case| case["receipt"].get("obligations").is_none())
    );
    let mut obsolete = receipts.clone();
    obsolete[open]["receipt"]["obligations"] = json!(["previous display format"]);
    malformed(&obsolete)?;

    let mut altered = receipts.clone();
    let tasks = altered[open]["receipt"]["open_tasks"].take();
    altered[open]["receipt"]["open_tasks"] = json!([]);
    altered[settled]["receipt"]["open_tasks"] = tasks;
    let score = rejected_score(&altered)?;
    assert_eq!(score["correct"], 35);
    assert_eq!(score["differences"], json!({}));
    for case in [open, settled] {
        let detail = &score["evidence_failures"][case];
        assert_eq!(detail["code"], "open_tasks_mismatch");
        for (field, empty) in [("missing", case == settled), ("unexpected", case == open)] {
            let keys = detail[field].as_array().unwrap();
            assert_eq!(keys.is_empty(), empty);
            assert!(
                keys.iter()
                    .all(|key| key["code"].is_string() && key.get("message").is_none())
            );
        }
    }
    let mut reordered = receipts.clone();
    reordered[open]["receipt"]["open_tasks"]
        .as_array_mut()
        .unwrap()
        .reverse();
    std::fs::write(&submission, serde_json::to_vec(&reordered)?)?;
    assert!(grade(&cases)?.status.success());

    let mut translated = receipts.clone();
    let receipt = &mut translated[open]["receipt"];
    for (index, task) in receipt["open_tasks"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        let message = format!("Offene Aufgabe {index}");
        task["message"] = json!(&message);
    }
    std::fs::write(&submission, serde_json::to_vec(&translated)?)?;
    assert!(grade(&cases)?.status.success());
    for message in [None, Some("a second description")] {
        let mut duplicate = translated.clone();
        let tasks = duplicate[open]["receipt"]["open_tasks"]
            .as_array_mut()
            .unwrap();
        let mut repeated = tasks[0].clone();
        if let Some(message) = message {
            repeated["message"] = json!(message);
        }
        tasks.push(repeated);
        std::fs::write(&submission, serde_json::to_vec(&duplicate)?)?;
        assert_refused(&grade(&cases)?, "invalid_json", "duplicate open task key");
    }
    translated[open]["receipt"]["open_tasks"][0]["key"]["code"] = json!("unrelated-task");
    std::fs::write(&submission, serde_json::to_vec(&translated)?)?;
    assert!(!grade(&cases)?.status.success());

    let mut misattributed = receipts.clone();
    let arguments = misattributed["manuscript-s0/reading"]["receipt"]["argument_evidence"]
        .as_array_mut()
        .unwrap();
    let first = arguments[0]["result"].clone();
    arguments[0]["result"] = arguments[1]["result"].clone();
    arguments[1]["result"] = first;
    misattributed[settled]["receipt"]["argument_evidence"][0]["basis"] = json!("reviewed");
    let score = rejected_score(&misattributed)?;
    assert_eq!(score["correct"], 35);
    assert_eq!(score["differences"], json!({}));
    for case in ["manuscript-s0/reading", settled] {
        assert_eq!(
            score["evidence_failures"][case]["code"],
            "argument_mismatch"
        );
        assert!(score["evidence_failures"][case]["argument"].is_string());
    }
    std::fs::write(&submission, &raw)?;
    let evidence_path = cases.join("evidence.json");
    let evidence_bytes = std::fs::read(&evidence_path)?;
    let mut older_key: Value = serde_json::from_slice(&evidence_bytes)?;
    older_key[open].as_object_mut().unwrap().remove("tasks");
    std::fs::write(&evidence_path, serde_json::to_vec(&older_key)?)?;
    assert_refused(&grade(&cases)?, "invalid_json", "tasks");
    std::fs::write(&evidence_path, evidence_bytes)?;

    let flat = Command::new(nao)
        .args(["suite", "--verdicts-only"])
        .arg(&cases)
        .output()?;
    let issue = assert_refused(&flat, "invalid_arguments", "--verdicts-only");
    assert_eq!(issue["arguments"], json!(["--verdicts-only"]));
    let verdicts: serde_json::Map<_, _> = receipts
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, case)| (id.clone(), case["receipt"]["result"].clone()))
        .collect();
    let flat_key = dir.path().join("answers.json");
    std::fs::write(&flat_key, serde_json::to_vec(&verdicts)?)?;
    assert!(!grade(&flat_key)?.status.success());
    std::fs::write(&submission, serde_json::to_vec(&verdicts)?)?;
    assert!(!grade(&cases)?.status.success());
    for (case, expected) in [
        ("finite-set-proof/restricted-theorem", "supported"),
        ("finite-set-proof/domain-extension", "refuted"),
        ("finite-set-proof-revised/restricted-theorem", "unresolved"),
        ("finite-set-proof-revised/domain-extension", "refuted"),
        ("household-survey/distinct-households", "supported"),
        ("household-survey/majority-completed-ballots", "supported"),
        ("household-survey/majority-all-eligible", "unresolved"),
        ("manuscript-s0/reading", "contested"),
        ("manuscript-s1/reading", "supported"),
        ("manuscript-second-transcription-s0/reading", "contested"),
        ("manuscript-second-transcription-s1/reading", "supported"),
        ("manuscript-objection-only-s0/reading", "refuted"),
        ("manuscript-objection-only-s1/reading", "unresolved"),
        ("manuscript-s0/reversed-reviews", "contested"),
        ("manuscript-s1/reversed-reviews", "supported"),
        (
            "manuscript-second-transcription-s0/independent-witnesses",
            "refuted",
        ),
        (
            "manuscript-second-transcription-s1/independent-witnesses",
            "refuted",
        ),
    ] {
        assert_eq!(verdicts[case], expected, "{case}");
    }
    let mut wrong = receipts.clone();
    let case = "household-survey/majority-all-eligible";
    wrong[case]["receipt"]["result"] = json!("supported");
    wrong[case]["receipt"]["checks"] = json!([]);
    let score = rejected_score(&wrong)?;
    assert_eq!(score["incorrect_acceptance"], 1);
    assert_eq!(score["correct"], 36);
    assert!(score["differences"][case].is_array());
    assert_eq!(
        score["evidence_failures"][case]["code"],
        "invalid_argument_ranges"
    );
    assert_eq!(
        score["by_family"],
        json!({
            "metrology":{"correct":20,"total":20}, "textual-scholarship":{"correct":10,"total":10},
            "mathematics":{"correct":4,"total":4}, "survey-research":{"correct":2,"total":3}
        })
    );

    // A truncated calculation fails decoding before grading.
    let domain = "finite-set-proof/domain-extension";
    let mut truncated = receipts.clone();
    truncated[domain]["receipt"]["branches"][0]["calculation"] = json!({"value":true});
    malformed(&truncated)?;

    // Alter the scientific observation alone, keeping its verdict, checks and source IDs.
    let mut calculation = receipts[domain]["receipt"]["branches"][0]["calculation"].clone();
    assert_eq!(calculation["value"]["value"], false);
    let mut extra = receipts.clone();
    extra[domain]["receipt"]["synthesis"] = json!({
        "derivation": receipts[domain]["query"]["target"],
        "facts":{"first":"refuted"}, "calculation":calculation
    });
    let score = rejected_score(&extra)?;
    assert_eq!(
        score["evidence_failures"][domain]["code"],
        "interpretation_mismatch"
    );
    calculation["value"]["value"] = json!(true);
    for (id, field, replacement) in [
        (domain, "calculation", calculation),
        (
            "household-survey/distinct-households",
            "distinct",
            json!(16),
        ),
        (
            "manuscript-second-transcription-s0/independent-witnesses",
            "parents",
            json!(2),
        ),
        ("corrected/above", "hull", json!([220, 290])),
    ] {
        let mut altered = receipts.clone();
        altered[id]["receipt"]["branches"][0][field] = replacement;
        let score = rejected_score(&altered)?;
        assert_eq!(score["correct"], 36);
        assert_eq!(score["differences"], json!({}));
        assert_eq!(score["evidence_failures"][id]["code"], "branch_mismatch");
        assert!(score["evidence_failures"][id]["argument"].is_string());
    }
    let rival = "rivals/above";
    let mut reordered = receipts.clone();
    reordered[rival]["receipt"]["branches"]
        .as_array_mut()
        .unwrap()
        .reverse();
    std::fs::write(&submission, serde_json::to_vec(&reordered)?)?;
    assert!(grade(&cases)?.status.success());
    reordered[rival]["receipt"]["branches"][0] = reordered[rival]["receipt"]["branches"][1].clone();
    std::fs::write(&submission, serde_json::to_vec(&reordered)?)?;
    assert!(!grade(&cases)?.status.success());

    let cases_path = cases.join("cases.json");
    let original: Value = serde_json::from_slice(&std::fs::read(&cases_path)?)?;
    let open_cases = [
        "finite-set-proof-revised/restricted-theorem",
        "manuscript-objection-only-s1/reading",
        "household-survey/majority-all-eligible",
    ];
    let mut limited = original.clone();
    let mut missing_grounds = receipts.clone();
    for id in open_cases {
        limited[id]["query"]["budget"] = json!(1);
        let checks = missing_grounds[id]["receipt"]["checks"]
            .as_array_mut()
            .unwrap();
        for check in checks {
            if check["test"] == "scoped notice"
                || check["test"]
                    .as_str()
                    .unwrap()
                    .starts_with("warrant criterion ")
            {
                // Preserve the verdict, check name and status, but remove the scoped evidence.
                check["inputs"] = json!([]);
            }
        }
    }
    let score = rejected_score(&missing_grounds)?;
    assert_eq!(score["correct"], 34);
    assert_eq!(score["differences"], json!({}));
    let key: Value = serde_json::from_slice(&std::fs::read(&evidence_path)?)?;
    for id in open_cases {
        let failure = &score["evidence_failures"][id];
        assert_eq!(failure["code"], "missing_check");
        assert!(failure["argument"].is_string() && failure["test"].is_string());
        assert!(
            key[id]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|required| ["argument", "test", "status"]
                    .iter()
                    .all(|field| required[field] == failure[field])
                    && !required["inputs"].as_array().unwrap().is_empty())
        );
    }

    std::fs::write(&cases_path, serde_json::to_vec(&limited)?)?;
    let run = suite_command(&cases).output()?;
    assert!(run.status.success());
    std::fs::write(&submission, &run.stdout)?;
    let score = disagreement(&grade(&cases)?)?;
    assert_eq!(score["correct"], 34);
    assert_eq!(disagreement(&grade(&cases)?)?, score);
    for id in open_cases {
        assert_eq!(score["differences"][id], json!(["unresolved", "unknown"]));
    }
    let full = &original["corrected/score-above"];
    let mut record_limited = full.clone();
    record_limited["query"]["budget"] = json!(1);
    let mut byte_limited = full.clone();
    byte_limited["query"]["byte_limit"] = json!(1);
    let mixed = json!({
        "a-record-limit": record_limited,
        "b-full": full,
        "c-byte-limit": byte_limited,
    });
    std::fs::write(cases_path, serde_json::to_vec(&mixed)?)?;
    let run = suite_command(&cases).output()?;
    assert_success(&run);
    let observed: Value = serde_json::from_slice(&run.stdout)?;
    assert_eq!(
        observed["a-record-limit"]["receipt"]["horizon_complete"],
        false
    );
    assert_eq!(
        observed["b-full"]["receipt"]["branches"][0]["score"],
        "fail"
    );
    assert_eq!(
        observed["c-byte-limit"]["receipt"]["horizon_complete"],
        false
    );
    Ok(())
}

#[test]
fn delegation_rejects_missing_or_inconsistent_native_evidence() -> Result<()> {
    let archive = Archive::memory()?;
    let policy = fixture::policy(&archive)?;
    let record = scoped(&archive, "subject", "scope");
    let claim = record(
        Kind::Claim,
        json!({"predicate":"raw-change-above","unit":"um","threshold":10}),
        vec![],
    )?;
    let reading = record(
        Kind::Occurrence,
        json!({"positions":[0,20],"unit":"um"}),
        vec![],
    )?;
    let direct = record(
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("science-rule", fixture::difference(&archive)?),
            link("claim", claim),
            link("reading", reading),
        ],
    )?;
    let policy = independent_policy(&archive, policy, direct)?;
    let query: Query = fixture::query(claim, policy, &[direct])?;
    let original = archive.snapshot_id("recorded evidence", Default::default())?;
    let (issued, receipt) = archive.assess_and_deposit(original, &query)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    let issued_head = archive.snapshot("issued receipt", [original].into())?;
    let native = archive.read(&issued_head, issued, "read")?;
    for (field, invalid_value, reason) in [
        ("", None, None),
        ("evaluator", None, Some("missing evaluator")),
        ("original_query", None, Some("missing original_query")),
        (
            "original_transcript",
            None,
            Some("missing original_transcript"),
        ),
        (
            "original_query",
            Some(json!({"target":claim,"policy":policy,"arguments":[],"budget":1000})),
            Some("native receipt query differs from its envelope"),
        ),
        (
            "original_transcript",
            Some({
                let mut inconsistent = serde_json::to_value(&receipt)?;
                inconsistent["result"] = json!("refuted");
                inconsistent
            }),
            Some("native receipt verdict differs from its argument evidence"),
        ),
    ] {
        let mut document = native.clone();
        if let Some(value) = invalid_value {
            if field == "original_transcript" {
                document.fields.insert("result".into(), json!("refuted"));
            }
            document.fields.insert(field.into(), value);
        } else if reason.is_some() {
            assert!(document.fields.remove(field).is_some());
        }
        let signed = archive.document(&document, Id::blob(PUBLIC))?;
        fixture::sign(&archive, signed, "scope", "assessor", 4)?;
        let argument = record(
            Kind::Argument,
            json!({"method":"delegated"}),
            vec![link("receipt", signed), link("claim", claim)],
        )?;
        let head = archive.snapshot("delegated receipt", [issued_head.id()?].into())?;
        let replay = archive.replay_assessment(&head, signed);
        let forwarded = evaluation::assess(&archive, &head, &with_argument(&query, argument))?;
        assert!(forwarded.horizon_complete);
        if let Some(reason) = reason {
            match replay {
                Ok(replayed) => assert!(!replayed.matches, "{reason}"),
                Err(error) => {
                    assert!(error.to_string().contains(reason));
                    if !document.fields.contains_key(field) {
                        let failure = error.downcast_ref::<evaluation::InvalidReceipt>().unwrap();
                        assert_eq!(failure.field, field);
                        let report = naome_protocol::cli::error_report(&error);
                        assert_eq!(report["code"], "invalid_receipt");
                        assert_eq!(report["field"], field);
                    }
                }
            }
            assert_eq!(forwarded.result, Some(Standing::Unresolved));
            support::assert_obligation(&forwarded, reason);
        } else {
            assert!(replay?.matches);
            assert_eq!(forwarded.result, Some(Standing::Supported));

            let (intermediate, _) =
                archive.assess_and_deposit(head.id()?, &with_argument(&query, argument))?;
            let issued = archive.snapshot("first delegation", [head.id()?].into())?;
            let mut inconsistent = archive.read(&issued, intermediate, "read")?;
            inconsistent
                .fields
                .insert("result".into(), json!("refuted"));
            let transcript = inconsistent.fields.get_mut("original_transcript").unwrap();
            transcript["result"] = json!("refuted");
            transcript["argument_evidence"][0]["result"] = json!("refuted");
            let altered = archive.document(&inconsistent, Id::blob(PUBLIC))?;
            for id in [intermediate, altered] {
                fixture::sign(&archive, id, "scope", "assessor", 4)?;
                let argument = record(
                    Kind::Argument,
                    json!({"method":"delegated"}),
                    vec![link("receipt", id), link("claim", claim)],
                )?;
                let head = archive.snapshot("second delegation", [issued.id()?].into())?;
                let forwarded =
                    evaluation::assess(&archive, &head, &with_argument(&query, argument))?;
                let accepted = id == intermediate;
                assert_eq!(archive.replay_assessment(&head, id)?.matches, accepted);
                assert!(forwarded.horizon_complete);
                if accepted {
                    assert_eq!(forwarded.result, Some(Standing::Supported));
                    assert!(forwarded.obligations().is_empty());
                } else {
                    assert_eq!(forwarded.result, Some(Standing::Unresolved));
                    support::assert_obligation(&forwarded, "recorded warrant differs");
                }
            }
        }
    }
    Ok(())
}

#[test]
fn signed_native_scientific_receipts_recheck_the_original_inputs() -> Result<()> {
    let db = Archive::memory()?;
    let policy = fixture::policy(&db)?;
    let record = scoped(&db, "subject", "scope");
    let question = record(Kind::Question, json!({"title":"Which exemplar?"}), vec![])?;
    let copy = |name| {
        record(
            Kind::Derivation,
            json!({"edition":name}),
            vec![link("manuscript", question)],
        )
    };
    let reading = record(
        Kind::Occurrence,
        json!({"positions":[0,1],"unit":"m"}),
        vec![],
    )?;
    let proof = record(
        Kind::Derivation,
        json!({"kernel":"nat-order-zero",
        "steps":["member-zero","zero-le-every-nat","least-intro"],
        "conclusion":{"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0}}),
        vec![],
    )?;
    let form = record(
        Kind::Occurrence,
        json!({"population":"subject","respondent":" "}),
        vec![],
    )?;
    for (method, fields, mut inputs, historical, current) in [
        (
            "source-independence",
            json!({"predicate":"independent-witnesses"}),
            vec![
                link("transcription", copy("A")?),
                link("transcription", copy("B")?),
            ],
            Standing::Refuted,
            Standing::Unresolved,
        ),
        (
            "least-zero",
            json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":1}),
            vec![link("proof", proof)],
            Standing::Supported,
            Standing::Unresolved,
        ),
        (
            "sample-description",
            json!({"predicate":"sample-reports","count":1}),
            vec![link("response", form)],
            Standing::Supported,
            Standing::Unresolved,
        ),
        (
            "least-zero",
            json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0}),
            vec![],
            Standing::Supported,
            Standing::Unresolved,
        ),
        (
            "least-zero",
            json!({"predicate":"least-element","domain":"finite-nat-sets-containing-zero","witness":0}),
            vec![link("proof", proof)],
            Standing::Supported,
            Standing::Unresolved,
        ),
        (
            "domain-inclusion",
            json!({"predicate":"covers-domain"}),
            vec![],
            Standing::Refuted,
            Standing::Unresolved,
        ),
        (
            "unit-grid-map",
            json!({"predicate":"exact-translation"}),
            vec![],
            Standing::Supported,
            Standing::Unresolved,
        ),
        (
            "survey-identification",
            json!({"predicate":"population-effect"}),
            vec![link("response", form)],
            Standing::Supported,
            Standing::Unresolved,
        ),
        (
            "recorded-difference",
            json!({"predicate":"raw-change-above","threshold":0,"unit":"m"}),
            vec![link("reading", reading)],
            Standing::Supported,
            Standing::Supported,
        ),
    ] {
        let claim = record(Kind::Claim, fields, vec![])?;
        inputs.push(link("claim", claim));
        // A signature does not reinstate an obsolete method. Check the
        // corresponding admitted rules independently on the same evidence.
        let rule = match method {
            "recorded-difference" => Some(fixture::difference(&db)?),
            "source-independence" => Some(fixture::independence(&db)?),
            "sample-description" => Some(fixture::count(&db)?),
            _ => None,
        };
        for definition in [None].into_iter().chain(rule.map(Some)) {
            let (arg, policy, current) = if let Some(id) = definition {
                let mut links = inputs.clone();
                links.push(link("science-rule", id));
                let arg = record(Kind::Argument, json!({"method":"defined-rule"}), links)?;
                (arg, independent_policy(&db, policy, arg)?, current)
            } else {
                let arg = record(Kind::Argument, json!({"method":method}), inputs.clone())?;
                (arg, policy, Standing::Unresolved)
            };
            let head = db.snapshot_id("submitted evidence", Default::default())?;
            let q: Query = fixture::query(claim, policy, &[arg])?;
            let (issued, mut transcript) = db.assess_and_deposit(head, &q)?;
            assert_eq!(transcript.result, Some(current));
            // Model a native assessment signed before the source and proposition checks existed.
            let saved = db.snapshot("current assessment", [head].into())?;
            let mut old = db.read(&saved, issued, "read")?;
            transcript.result = Some(historical);
            transcript.argument_evidence[0].result = Some(historical);
            old.fields.insert("result".into(), json!(historical));
            old.fields
                .insert("original_transcript".into(), json!(transcript));
            let prior = db.document(&old, Id::blob(PUBLIC))?;
            fixture::sign(&db, prior, "scope", "assessor", 4)?;
            let forwarded = record(
                Kind::Argument,
                json!({"method":"delegated"}),
                vec![link("receipt", prior), link("claim", claim)],
            )?;
            let latest = db.snapshot("signed historical assessment", [saved.id()?].into())?;
            let peer = Archive::memory()?;
            peer.merge_head(&db, latest.id()?)?;
            assert_eq!(
                peer.replay_assessment(&latest, prior)?.matches,
                current == historical
            );
            let receipt = evaluation::assess(
                &peer,
                &latest,
                &Query {
                    arguments: forwarded.into(),
                    ..q
                },
            )?;
            assert!(receipt.horizon_complete);
            assert_eq!(receipt.result, Some(current));
            assert_eq!(
                receipt
                    .obligations()
                    .iter()
                    .any(|reason| reason.contains("reassess")),
                current != historical,
                "{method}: {:?}",
                receipt.obligations()
            );
        }
    }
    Ok(())
}

#[test]
fn withdrawals_leave_historic_proofs_and_unaffected_arguments_available() -> Result<()> {
    let a = Archive::memory()?;
    let [mut query, _] = crate::support::proof::seed(&a)?;
    let original = a.snapshot("first edition", Default::default())?;
    let mut second = a.read(&original, query.arguments[0], "read")?;
    let mut proof = a.read(&original, second.one("input")?, "read")?;
    let source = a.blob(b"Second edition", Id::blob(PUBLIC))?.id;
    replace_input(&mut proof, "source-input", source);
    replace_input(&mut second, "input", a.document(&proof, Id::blob(PUBLIC))?);
    let alternative = a.document(&second, Id::blob(PUBLIC))?;
    let initial = a.snapshot("before", BTreeSet::new())?;
    let n = put(
        &a,
        Kind::Notice,
        &proof.subject,
        &proof.scope,
        json!({"reason":"editor withdrew this edition","action":"withdraw"}),
        vec![link("target", query.arguments[0])],
    )?;
    fixture::sign(&a, n, &proof.scope, "notice", 9)?;
    let current = a.snapshot("after", [initial.id()?].into())?;
    assert_standing(&a, &initial, &query, Standing::Supported)?;
    assert_standing(&a, &current, &query, Standing::Unresolved)?;
    let mirror = support::without(&a, &current, &[n])?;
    let imported = mirror.head(current.id()?)?;
    let partial = evaluation::assess(&mirror, &imported, &query)?;
    assert!(!partial.horizon_complete);
    assert_eq!(partial.frontier, [n].into());
    assert_eq!(partial.result, Some(Standing::Unresolved));
    mirror.merge_head(&a, current.id()?)?;
    let complete = evaluation::assess(&mirror, &imported, &query)?;
    assert!(complete.horizon_complete && complete.frontier.is_empty());
    assert_eq!(complete.result, Some(Standing::Unresolved));
    assert!(complete.applicable_notices.contains(&n));

    query.arguments.push(alternative)?;
    assert_standing(&a, &current, &query, Standing::Supported)?;
    Ok(())
}

#[test]
fn coverage_attestations_bind_the_canonical_public_key_spelling() -> Result<()> {
    use libcrux_ml_dsa::ml_dsa_44 as dsa;
    let signer = fixture::fixture_key(24);
    let key = signer.verifying_key().to_string();
    let uppercase = key.to_uppercase();
    assert_ne!(key, uppercase);
    let trusted = [uppercase.parse()?].into();
    let target = Id::record(b"mathematical proof");
    let scope = "notice-coverage";
    let role = "notice-search-exclusion";
    let context = "research-policy";
    let mut statement = profile::attest(target, scope, role, context, &signer)?;
    profile::verify_attestation(&statement, target, scope, role, context, &trusted)?;
    statement.subject = uppercase;
    let message = serde_json::to_vec(&json!([
        "REP-attestation",
        target,
        statement.subject,
        scope,
        role,
        "ML-DSA-44-v1",
        context
    ]))?;
    let pair = dsa::generate_key_pair([24; 32]);
    let signature = dsa::sign(&pair.signing_key, &message, &[], [0; 32]).unwrap();
    dsa::verify(&pair.verification_key, &message, &[], &signature).unwrap();
    statement
        .fields
        .insert("signature".into(), json!(hex::encode(signature.as_slice())));
    assert!(
        profile::verify_attestation(&statement, target, scope, role, context, &trusted).is_err()
    );
    Ok(())
}

#[test]
fn partial_notice_coverage_works_for_formal_and_documentary_evidence() -> Result<()> {
    let author = Archive::memory()?;
    let signer = fixture::fixture_key(24);
    let key = signer.verifying_key().to_string();
    let [formal, _] = crate::support::proof::seed(&author)?;
    let example = author.snapshot("original proof", Default::default())?;
    let proof = author
        .read(&example, formal.arguments[0], "read")?
        .one("input")?;
    let mut policy = author.read(&example, formal.policy, "read")?;
    policy.fields.insert(
        "keys".into(),
        json!({"notice-search-exclusion":[key],"notice":[key]}),
    );
    let rule = fixture::independence(&author)?;
    policy.inputs.push(link("admit-definition", rule));
    let policy = author.document(&policy, Id::blob(PUBLIC))?;

    let text_record = scoped(&author, "witnesses", "documentary");
    let independence = text_record(
        Kind::Claim,
        json!({"predicate":"independent-witnesses"}),
        vec![link("science-rule", rule)],
    )?;
    let original = text_record(Kind::Occurrence, json!({"text":"local manuscript"}), vec![])?;
    let [first, second] = [1, 2].map(|edition| {
        text_record(
            Kind::Derivation,
            json!({"edition":edition}),
            vec![link("manuscript", original)],
        )
    });
    let first = first?;
    let second = second?;
    let textual = text_record(
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("science-rule", rule),
            link("claim", independence),
            link("transcription", first),
            link("transcription", second),
        ],
    )?;
    let other_scope_notice = put(
        &author,
        Kind::Notice,
        "edition review",
        "other scope",
        json!({"action":"withdraw","reason":"review opened"}),
        vec![link("target", proof)],
    )?;
    let correction_attestation =
        fixture::sign(&author, other_scope_notice, "other scope", "notice", 24)?;
    let before = author.snapshot("complete evidence", BTreeSet::new())?;
    let proof_class = author.certify_notice_search_exclusion(&before, proof, &signer)?;
    let text_class = author.certify_notice_search_exclusion(&before, second, &signer)?;
    assert!(
        author
            .certify_notice_search_exclusion(&before, other_scope_notice, &signer)
            .is_err()
    );
    assert!(
        author
            .certify_notice_search_exclusion(&before, correction_attestation, &signer)
            .is_err()
    );

    let head = author.snapshot("classified evidence", [before.id()?].into())?;
    let mut formal = fixture::query(formal.target, policy, &[formal.arguments[0]])?;
    let mut documentary = fixture::query(independence, policy, &[textual])?;
    formal.byte_limit = 1_000_000;
    documentary.byte_limit = 1_000_000;
    for (missing, sig, affected, complete, standing) in [
        (proof, proof_class, &formal, &documentary, Standing::Refuted),
        (
            second,
            text_class,
            &documentary,
            &formal,
            Standing::Supported,
        ),
    ] {
        let receiver = support::without(&author, &head, &[missing])?;
        let received = receiver.head(head.id()?)?.id()?;
        assert_eq!(received, head.id()?);
        let pinned = receiver.head(received)?;
        receiver.verify_notice_search_exclusion(&pinned, missing, sig, &[key.parse()?].into())?;

        let other = evaluation::assess(&receiver, &pinned, complete)?;
        assert_eq!(other.result, Some(standing));
        assert!(other.horizon_complete && other.frontier.is_empty());
        assert_eq!(
            other.notice_search.unwrap().classified_records,
            Some([(missing, sig)].into())
        );

        let dependent = evaluation::assess(&receiver, &pinned, affected)?;
        assert_eq!(dependent.result, Some(Standing::Unresolved));
        assert!(dependent.horizon_complete);
        assert_eq!(dependent.frontier, [missing].into());

        let no_notice = support::without(&author, &head, &[missing, other_scope_notice])?;
        let unknown = evaluation::assess(&no_notice, &no_notice.head(received)?, complete)?;
        assert_eq!(unknown.result, Some(Standing::Unresolved));
        assert!(!unknown.horizon_complete);
        assert!(
            unknown
                .notice_search
                .unwrap()
                .unresolved_records
                .contains(&other_scope_notice)
        );
    }
    Ok(())
}

#[test]
fn raw_comparisons_respect_claim_operands_and_instrument_identity() -> Result<()> {
    use Standing::{Refuted, Supported, Unresolved};
    let db = Archive::memory()?;
    let policy = fixture::policy(&db)?;
    let deposit = scoped(&db, "person", "study");
    let reading = |gauge, pair: [i64; 2]| {
        deposit(
            Kind::Occurrence,
            json!({"gauge":gauge,"positions":pair,"unit":"L/min"}),
            vec![],
        )
    };
    let first = reading("A", [494, 490])?;
    let second = reading("B", [512, 525])?;
    let alternate = support::named("reading", "other axis", first);
    let rule = fixture::difference(&db)?;
    for (mut pinned, gauge, observed, expected) in [
        (vec![link("reading", first)], None, first, Refuted),
        (vec![link("reading", first)], None, second, Unresolved),
        (vec![], Some("A"), second, Unresolved),
        (vec![], Some("B"), second, Supported),
        (vec![], None, first, Refuted),
        (
            vec![link("reading", first), alternate.clone()],
            None,
            first,
            Unresolved,
        ),
        (vec![alternate], None, first, Unresolved),
    ] {
        let mut fields = json!({"predicate":"raw-change-above","unit":"L/min","threshold":0});
        if let Some(name) = gauge {
            fields["gauge"] = json!(name);
        }
        pinned.push(link("science-rule", rule));
        let claim = deposit(Kind::Claim, fields, pinned)?;
        let arg = deposit(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("science-rule", rule),
                link("reading", observed),
                link("claim", claim),
            ],
        )?;
        let q = serde_json::from_value(
            json!({"target":claim,"policy":policy,"arguments":[arg],"budget":200}),
        )?;
        let head = db.snapshot("readings", Default::default())?;
        assert_standing(&db, &head, &q, expected)?;
    }
    Ok(())
}

#[test]
fn single_rule_hulls_preserve_only_the_registered_score_at_the_recipient() -> Result<()> {
    for (field, rule, value) in [
        ("threshold", "above", json!(2)),
        ("band", "within", json!([3, 4])),
    ] {
        let archive = Archive::memory()?;
        let policy = fixture::policy(&archive)?;
        let instrument = scoped(&archive, "instrument", "run");
        let score = format!("score-{rule}");
        let mut context = json!({"unit":"um","mode":"radial","event":7,field:value});
        context["hull"] = json!([3, 4]);
        let hull = instrument(Kind::Projection, context.clone(), vec![])?;
        fixture::sign(&archive, hull, "run", "projection", 3)?;
        context.as_object_mut().unwrap().remove("hull");
        context["predicate"] = json!(score);
        context["score_only"] = json!(true);
        context["compare"] = json!({rule:field});
        let claim = instrument(Kind::Claim, context, vec![])?;
        let arg = instrument(
            Kind::Argument,
            json!({"method":"certified-hull"}),
            vec![link("claim", claim), link("projection", hull)],
        )?;
        let head = archive.snapshot_id("source", Default::default())?;
        let query = fixture::query(claim, policy, &[arg])?;
        let (receipt, _) = archive.assess_and_deposit(head, &query)?;
        let issued = archive.snapshot("assessed", [head].into())?;
        let disclosure = archive.project(
            &issued,
            receipt,
            &fixture::fixture_key(3),
            Id::blob(PUBLIC),
            None,
        )?;
        let custody = archive.snapshot("mapped", [issued.id()?].into())?;
        let mapping = archive.resolve(&custody, disclosure.private_mapping, "custody")?;
        let mapping = Document::decode(&naome_protocol::wire::Record::decode(&mapping)?)?;
        assert_eq!(mapping.fields["preserves"], json!([score]));
        assert_eq!(
            archive.read(&custody, disclosure.private_mapping, "custody")?,
            mapping
        );
        assert_eq!(
            archive.read(custody.id()?, disclosure.private_mapping, "custody")?,
            mapping
        );
        assert!(
            archive
                .read(&custody, disclosure.private_mapping, "read")
                .is_err()
        );
        archive.withdraw(Id::blob(br#"{"purposes":["custody"],"version":1}"#))?;
        let denied = archive
            .project(
                &issued,
                receipt,
                &fixture::fixture_key(3),
                Id::blob(PUBLIC),
                None,
            )
            .err()
            .expect("withdrawn mapping access must reject a projection");
        assert_eq!(
            denied.downcast_ref(),
            Some(&naome_protocol::store::ArchiveError::ProjectionMappingAccessWithdrawn)
        );
        let recipient = Archive::memory()?;
        let received = recipient.merge_head(&disclosure.archive, disclosure.head)?;
        let view = recipient.head(received)?;
        let [scoring, physical] = disclosure.queries.as_slice() else {
            panic!("expected two queries")
        };
        for (q, predicate) in [(scoring, score.as_str()), (physical, rule)] {
            let claim = recipient.read(&view, q.target, "read")?;
            let mut expected = json!({
                "predicate":predicate,"unit":"um","event":7,"mode":"radial",field:value,
                "compare":{rule:field}
            });
            if predicate != rule {
                expected["score_only"] = json!(true);
            }
            assert_eq!(claim.fields, serde_json::from_value(expected)?);
            let (id, result) = recipient.assess_and_deposit(received, q)?;
            assert!(result.horizon_complete && recipient.replay_local_assessment(id)?.matches);
            assert_eq!(json!(result.branches[0])["score"], "pass");
            assert_eq!(
                result.result,
                (predicate == rule).then_some(Standing::Unresolved)
            );
        }
    }
    Ok(())
}
