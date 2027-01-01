use crate::corpus::manuscript::{self, Reviews};
use anyhow::Result;
use naome_protocol::{
    evaluation::{Receipt, Standing, Status, assess},
    profile::Kind,
    store::{Archive, Snapshot},
    wire::Id,
};
use serde_json::json;
use std::collections::BTreeSet;

const PASSAGE: &str = "fol. 12r, De itinere, line 7";

/// Recover the manuscript witness and the transcriptions actually cited by admitted reviews.
fn witnesses(db: &Archive, head: &Snapshot, receipt: &Receipt) -> Result<(Id, BTreeSet<Id>)> {
    let mut folios = BTreeSet::new();
    let mut copies = BTreeSet::new();
    for review in receipt
        .argument_evidence
        .iter()
        .flat_map(|proof| &proof.reviews)
    {
        let record = db.read(head, review.review, "read")?;
        let cited: BTreeSet<_> = record.roles("source-input").collect();
        assert_eq!(cited, review.sources.iter().copied().collect());
        for edge in record
            .inputs
            .iter()
            .filter(|edge| edge.role == "source-input" && edge.target.is_record())
        {
            assert_eq!(edge.qualifier, PASSAGE);
            let source = db.read(head, edge.target, "read")?;
            match source.kind {
                Kind::Occurrence => {
                    folios.insert(edge.target);
                }
                Kind::Derivation => {
                    copies.insert(edge.target);
                    folios.insert(source.one("manuscript")?);
                }
                kind => panic!("unexpected manuscript source {kind:?}"),
            }
        }
    }
    assert_eq!(folios.len(), 1);
    let folio = folios.pop_first().unwrap();
    assert_eq!(db.read(head, folio, "read")?.fields["margin"], "non ^");
    Ok((folio, copies))
}

#[test]
fn selected_fields_disclose_only_the_signed_reading_at_its_original_horizon() -> Result<()> {
    use crate::support::{
        cli::{Cli, data, failure},
        fixture,
    };
    use naome_protocol::projection::DisclosureSelection;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let path = root.join("source.nao");
    let db = Archive::open(&path)?;
    let edition = manuscript::seed(&db, Reviews::Both)?;
    let (receipt, result) = db.assess_and_deposit(edition.original.id()?, &edition.query)?;
    let (folio, _) = witnesses(&db, &edition.original, &result)?;
    let (later, updated) = db.assess_and_deposit(edition.corrected.id()?, &edition.query)?;
    assert_eq!(updated.result, Some(Standing::Supported));
    let head = db.snapshot_id("both editions", [edition.corrected.id()?].into())?;
    let request = json!({
        "subject":"passage A", "scope":"public edition",
        "fields":{
            "predicate":{"source":"claim","path":["predicate"]},
            "state":{"source":"receipt","path":["result"]},
            "term":{"source":{"dependency":folio},"path":["margin"]},
            "first":{"source":"receipt","path":["original_transcript","checks",0,"status"]}
        }
    });
    let key = fixture::fixture_key(3);
    std::fs::write(
        root.join("key"),
        [b"ML-DSA-44-v1\0".as_slice(), &[3; 32]].concat(),
    )?;
    let cli = Cli(&path, root);
    let out = root.join("excerpt.nao");
    let publish = |query: &serde_json::Value| -> Result<_> {
        cli.stdin(
            &[
                "project",
                &head.to_string(),
                &receipt.to_string(),
                "key",
                "excerpt.nao",
                "--select",
                "-",
            ],
            &serde_json::to_vec(query)?,
        )
    };
    let before = std::fs::read(&path)?;
    for (pointer, value) in [
        ("/fields/term/source", json!({"dependency":later})),
        ("/fields/term/path", json!(["absent"])),
        (
            "/fields/first/path",
            json!(["original_transcript", "checks", "0", "status"]),
        ),
        ("/fields", json!({})),
    ] {
        let mut bad = request.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            failure(&publish(&bad)?)?["code"],
            "invalid_disclosure_selection"
        );
        assert!(!out.exists());
        assert_eq!(std::fs::read(&path)?, before);
    }
    let report = data(&publish(&request)?)?;
    assert_eq!(report["queries"], json!([]));
    let published = std::fs::read(&out)?;
    assert_eq!(data(&publish(&request)?)?, report);
    assert_eq!(std::fs::read(&out)?, published);
    let id = |name: &str| serde_json::from_value::<Id>(report[name].clone());
    let target = id("head")?;
    let projection = id("projection")?;
    let attestation = id("attestation")?;
    let mapping = id("private_mapping")?;
    let (peer, checked) = Archive::open_verified(&out, target, Default::default())?;
    assert!(checked.complete);
    let inventory = peer.head(target)?;
    assert_eq!(
        inventory
            .objects
            .iter()
            .copied()
            .filter(|id| id.is_record())
            .collect::<BTreeSet<_>>(),
        [projection, attestation].into()
    );
    let excerpt = peer.read(&inventory, projection, "read")?;
    assert_eq!(excerpt.kind, Kind::Projection);
    assert_eq!(
        (&*excerpt.subject, &*excerpt.scope),
        ("passage A", "public edition")
    );
    assert!(excerpt.inputs.is_empty());
    assert_eq!(
        serde_json::to_value(excerpt.fields)?,
        json!({
            "method":"selected-fields",
            "values":{"term":"non ^","state":"contested","predicate":"belongs-to-main-text","first":result.checks[0].status}
        })
    );
    let recipient = Cli(&out, root);
    let verify = |role: &str, signer| {
        recipient.invoke(&[
            "verify",
            &target.to_string(),
            &attestation.to_string(),
            &projection.to_string(),
            role,
            "public edition",
            &fixture::public_key(signer),
        ])
    };
    data(&verify("selected-fields", 3)?)?;
    for (role, signer) in [("projection", 3), ("selected-fields", 4)] {
        failure(&verify(role, signer)?)?;
    }
    let source = db.snapshot("custody", [head].into())?;
    assert!(db.read(&source, mapping, "read").is_err());
    let private = db.read(&source, mapping, "custody")?;
    assert_eq!(private.fields["selection"], request);
    assert_eq!(private.one("source")?, receipt);
    assert_eq!(private.one("source-inventory")?, head);
    assert_eq!(private.one("target-inventory")?, target);
    assert_eq!(private.one("target")?, projection);
    let select: DisclosureSelection = private.field("selection")?;
    let reproduced = db.project(
        &db.head(head)?,
        receipt,
        &key,
        Id::blob(naome_protocol::profile::PUBLIC),
        Some(&select),
    )?;
    assert_eq!(reproduced.head, target);
    assert_eq!(reproduced.private_mapping, mapping);
    Ok(())
}

#[test]
fn competing_manuscript_readings_survive_correction_exchange_and_replay() -> Result<()> {
    let author = Archive::memory()?;
    let edition = manuscript::seed(&author, Reviews::Both)?;
    let reader = Archive::memory()?;
    let mut receipts = Vec::new();
    for (head, want) in [
        (&edition.original, Standing::Contested),
        (&edition.corrected, Standing::Supported),
    ] {
        let imported = reader.merge_head(&author, head.id()?)?;
        let (sender_id, sender) = author.assess_and_deposit(head.id()?, &edition.query)?;
        assert!(!reader.head(imported)?.objects.contains(&sender_id));

        let (reader_id, receipt) = reader.assess_and_deposit(imported, &edition.query)?;
        assert_eq!(reader_id, sender_id);
        assert_eq!(receipt, sender);
        assert!(receipt.horizon_complete && receipt.frontier.is_empty());
        assert_eq!(receipt.result, Some(want));
        receipts.push((reader_id, receipt));
    }

    let (original_id, original) = &receipts[0];
    let (_, corrected) = &receipts[1];
    assert!(original.applicable_notices.is_empty());
    let replay = reader.replay_local_assessment(*original_id)?;
    assert!(replay.matches);
    assert_eq!(replay.head, edition.original.id()?);
    assert_eq!(&replay.replayed, original);
    let historical = reader.head(replay.head)?;
    let current = reader.head(edition.corrected.id()?)?;
    let (folio, transcriptions) = witnesses(&reader, &historical, &replay.replayed)?;
    assert_eq!(transcriptions.len(), 1);
    assert_eq!(
        witnesses(&reader, &current, corrected)?,
        (folio, transcriptions)
    );

    assert_eq!(corrected.applicable_notices.len(), 1);
    let erratum = *corrected.applicable_notices.first().unwrap();
    let notice = reader.read(&current, erratum, "read")?;
    let note = notice.one("target")?;
    let reason: String = notice.field("reason")?;
    assert!(reason.contains("belongs to fol. 13r"));
    assert_eq!(
        reader.resolve(&historical, note, "read")?,
        b"Apparatus, fol. 12r, line 7: marginal non is in a later hand."
    );

    assert_eq!(original.argument_evidence.len(), 2);
    let mut readings = BTreeSet::new();
    for proof in &replay.replayed.argument_evidence {
        let [review] = proof.reviews.as_slice() else {
            panic!("expected one review per argument")
        };
        assert_eq!(review.status, Status::Pass);
        assert!(review.sources.contains(&folio));
        let signed = reader.read(&historical, review.signature, "read")?;
        assert_eq!(signed.one("signed-original")?, review.review);
        let source = reader.read(&historical, review.review, "read")?;
        let reading: String = source.field("reading")?;
        let after = corrected
            .argument_evidence
            .iter()
            .find(|p| p.argument == proof.argument)
            .unwrap();
        let checks = &corrected.checks[after.checks.clone()];
        match review.polarity.as_str() {
            "pro" => {
                assert_eq!(reading, "iter non patet");
                assert!(
                    source
                        .field::<String>("observation")?
                        .contains("caret between iter and patet")
                );
                assert!(source.field::<String>("reason")?.contains("paired signs"));
                assert!(!review.sources.contains(&note));
                assert_eq!(proof.result, Some(Standing::Supported));
                assert_eq!(after.result, proof.result);
                assert_eq!(after.reviews, proof.reviews);
                assert!(checks.iter().all(|check| !check.inputs.contains(&erratum)));
            }
            "con" => {
                assert_eq!(reading, "iter patet");
                assert!(
                    source
                        .field::<String>("reason")?
                        .contains("excluded from the main text")
                );
                assert!(review.sources.contains(&note));
                assert!(
                    source.inputs.iter().any(|edge| edge.target == note
                        && edge.qualifier == "Apparatus to fol. 12r, line 7")
                );
                assert_eq!(proof.result, Some(Standing::Refuted));
                assert_eq!(after.result, Some(Standing::Unresolved));
                let check = checks
                    .iter()
                    .find(|c| c.test == "scoped notice" && c.inputs.contains(&erratum))
                    .unwrap();
                assert_eq!(check.status, Status::Pass);
                assert_eq!(check.basis, reason);
                let signature = reader.read(&current, check.inputs[1], "read")?;
                assert_eq!(signature.one("signed-original")?, erratum);
            }
            polarity => panic!("unexpected editorial position {polarity}"),
        }
        readings.insert(reading);
    }
    assert_eq!(readings.len(), 2);
    Ok(())
}

#[test]
fn review_order_and_another_transcription_preserve_the_reading_and_its_single_witness() -> Result<()>
{
    let mut reference_folio = None;
    for (variant, count) in [(Reviews::Both, 1), (Reviews::SecondTranscription, 2)] {
        let author = Archive::memory()?;
        let edition = manuscript::seed(&author, variant)?;
        let reader = Archive::memory()?;
        let mut reversed = edition.query.clone();
        reversed.arguments.reverse();
        for (head, want) in [
            (&edition.original, Standing::Contested),
            (&edition.corrected, Standing::Supported),
        ] {
            let imported = reader.merge_head(&author, head.id()?)?;
            let local = reader.head(imported)?;
            let original_order = assess(&reader, &local, &edition.query)?;
            let reverse_order = assess(&reader, &local, &reversed)?;
            assert_eq!(original_order.result, Some(want));
            assert_eq!(reverse_order.result, Some(want));
            let (folio, copies) = witnesses(&reader, &local, &original_order)?;
            assert_eq!(
                witnesses(&reader, &local, &reverse_order)?,
                (folio, copies.clone())
            );
            assert_eq!(*reference_folio.get_or_insert(folio), folio);
            assert_eq!(copies.len(), count);
            if let Some(check) = &edition.transcription_independence {
                let argument = reader.read(&local, check.arguments[0], "read")?;
                assert_eq!(copies, argument.roles("transcription").collect());
                let result = assess(&reader, &local, check)?;
                assert_eq!(result.result, Some(Standing::Refuted));
                assert_eq!(
                    json!(result.branches[0]),
                    json!({"records":2,"parents":1,"shared":folio})
                );
            }
        }
    }
    Ok(())
}

#[test]
fn the_erratum_alone_cannot_establish_the_positive_reading() -> Result<()> {
    let author = Archive::memory()?;
    let edition = manuscript::seed(&author, Reviews::ObjectionOnly)?;
    let reader = Archive::memory()?;
    for (head, want) in [
        (&edition.original, Standing::Refuted),
        (&edition.corrected, Standing::Unresolved),
    ] {
        let imported = reader.merge_head(&author, head.id()?)?;
        let receipt = reader.assess_and_deposit(imported, &edition.query)?.1;
        assert!(receipt.horizon_complete && receipt.frontier.is_empty());
        let reviews = reader.search_records(
            head,
            &naome_protocol::store::search::Filter::Kind(Kind::Assessment),
            "read",
            head.objects.len(),
            None,
        )?;
        assert_eq!(reviews.ids.len(), 1);
        let objection = reader.read(head, reviews.ids[0], "read")?;
        assert_eq!(objection.fields["reading"], "iter patet");
        assert_eq!(receipt.argument_evidence.len(), 1);
        assert_eq!(receipt.result, Some(want));
        assert_eq!(receipt.argument_evidence[0].result, Some(want));
    }
    Ok(())
}
