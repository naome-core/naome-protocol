use anyhow::Result;
use naome_protocol::{
    evaluation::{Receipt, Standing, Status, assess},
    fixture::manuscript::{self, Reviews},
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
fn competing_manuscript_readings_survive_correction_exchange_and_replay() -> Result<()> {
    let author = Archive::memory()?;
    let edition = manuscript::seed(&author, Reviews::Both)?;
    let mut reader = Archive::memory()?;
    let mut receipts = Vec::new();
    for (head, want) in [
        (&edition.original, Standing::Contested),
        (&edition.corrected, Standing::Supported),
    ] {
        let packet = author.export(head, "read")?;
        let (sender_id, sender) = author.assess_and_deposit(head.id()?, &edition.query)?;
        assert!(!packet.snapshot.objects.contains(&sender_id));
        let imported = reader.import_trusted_bundle(&packet)?;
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
        let mut reader = Archive::memory()?;
        let mut reversed = edition.query.clone();
        reversed.arguments.reverse();
        for (head, want) in [
            (&edition.original, Standing::Contested),
            (&edition.corrected, Standing::Supported),
        ] {
            let imported = reader.import_trusted_bundle(&author.export(head, "read")?)?;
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
                    json!(result.branches),
                    json!([{"documents": 2, "distinct_source_records": 1}])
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
    let mut reader = Archive::memory()?;
    for (head, want) in [
        (&edition.original, Standing::Refuted),
        (&edition.corrected, Standing::Unresolved),
    ] {
        let imported = reader.import_trusted_bundle(&author.export(head, "read")?)?;
        let receipt = reader.assess_and_deposit(imported, &edition.query)?.1;
        assert!(receipt.horizon_complete && receipt.frontier.is_empty());
        let reviews = reader.discover(
            head,
            Some(Kind::Assessment),
            None,
            None,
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
