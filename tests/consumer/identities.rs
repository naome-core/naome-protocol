//! Use the library as a downstream package which selects its own JSON features.
use anyhow::Result;
use naome_protocol::{
    evaluation::ReceiptBranch,
    profile::{Document, Kind, PUBLIC},
    store::{
        Archive,
        custody::{Federation, Item},
    },
    wire::{Id, Record, Term},
};
use serde_json::{Value, json};

fn raw(fields: &str) -> String {
    format!(r#"{{"kind":"occurrence","subject":"s","scope":"p","fields":{fields}}}"#)
}

#[test]
fn typed_and_constructed_documents_share_the_reference_bytes() -> Result<()> {
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    for (fields, expected) in [
        (r#"{"n":1e-5}"#, r#"["s","p",{"n":0.00001}]"#),
        (
            r#"{"z":[-0,1.00,6.0200e23,18446744073709551616],"a":{"y":1e-6,"x":18446744073709551615}}"#,
            r#"["s","p",{"a":{"x":18446744073709551615,"y":1e-6},"z":[-0.0,1.0,6.02e+23,1.8446744073709552e+19]}]"#,
        ),
    ] {
        let typed: Document = serde_json::from_str(&raw(fields))?;
        let from_values = Document::new(
            Kind::Occurrence,
            "s",
            "p",
            serde_json::from_str(fields)?,
            vec![],
        )?;
        for doc in [typed, from_values] {
            let id = a.document(&doc, public)?;
            let cut = a.selected_snapshot("numbers", Default::default(), [id].into())?;
            let record = Record::decode(&a.resolve(&cut, id, "read")?)?;
            assert_eq!(record.body, Term::Bytes(expected.as_bytes().to_vec()));
            assert_eq!(a.read(&cut, id, "read")?.encode(public)?, record);
            if doc.fields.contains_key("n") {
                assert_eq!(
                    id.to_string(),
                    "1:0:1df9505b55f279bee5913b5b5ed0080e2f562b5f0c0c55388292365c7f55dc53"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn nested_receipt_fields_have_fixed_bytes() -> Result<()> {
    for (input, expected) in [
        (
            r#"{"training_target":{"ticks":1,"unit":"mm","scale":0,"kind":"quantity"}}"#,
            r#"{"training_target":{"kind":"quantity","scale":0,"ticks":1,"unit":"mm"}}"#,
        ),
        (
            r#"{"z":[{"y":0,"a":1}],"a":"report"}"#,
            r#"{"a":"report","z":[{"a":1,"y":0}]}"#,
        ),
    ] {
        let branch: ReceiptBranch = serde_json::from_str(input)?;
        assert_eq!(serde_json::to_string(&branch)?, expected);
    }
    Ok(())
}

#[test]
fn literal_keys_are_never_number_tokens() -> Result<()> {
    let input = raw(r#"{"n":{"$serde_json::private::Number":"1.0"}}"#);
    let doc: Document = serde_json::from_str(&input)?;
    assert_eq!(doc.fields["n"]["$serde_json::private::Number"], "1.0");
    let record = doc.encode(Id::blob(PUBLIC))?;
    assert_eq!(Document::decode(&record)?, doc);
    assert!(serde_json::from_str::<Document>(&raw(r#"{"x":[{"a":1,"\u0061":2}]}"#)).is_err());
    Ok(())
}

#[test]
fn reserved_first_keys_are_literal_in_writes_reads_and_streams() -> Result<()> {
    let public = Id::blob(PUBLIC);
    for key in [
        "$serde_json::private::RawValue",
        "$serde_json::private::Number",
    ] {
        let fields = json!({ (key): "1.25", "nested": [{ (key): false, "x": 1e-5 }] });
        let doc = Document::new(Kind::Occurrence, "s", "p", fields.clone(), vec![])?;
        let record = doc.encode(public)?;
        let input = raw(&serde_json::to_string(&fields)?);
        assert_eq!(Document::decode(&record)?, doc);
        assert_eq!(serde_json::from_str::<Document>(&input)?, doc);
        assert_eq!(
            serde_json::from_reader::<_, Document>(input.as_bytes())?,
            doc
        );
        assert_eq!(
            serde_json::from_value::<Document>(serde_json::to_value(&doc)?)?,
            doc
        );
        assert_eq!(doc.fields[key], "1.25");
        assert_eq!(doc.fields["nested"][0][key], false);
        let duplicate = format!(r#"{{"outer":{{"{key}":1,"{key}":2}}}}"#);
        assert!(serde_json::from_str::<Document>(&raw(&duplicate)).is_err());
    }
    Ok(())
}

#[test]
fn overflow_is_rejected_even_for_mutable_fields() -> Result<()> {
    let input = raw(r#"{"n":[1e400]}"#);
    assert!(serde_json::from_str::<Document>(&input).is_err());
    if let Ok(overflow) = serde_json::from_str::<Value>("1e400") {
        let mut doc: Document = serde_json::from_str(&raw("{}"))?;
        doc.fields.insert("x".into(), overflow);
        let a = Archive::memory()?;
        assert!(a.document(&doc, Id::blob(PUBLIC)).is_err());
    }
    Ok(())
}

#[test]
fn public_grant_and_receipt_replay_match_the_reference() -> Result<()> {
    let a = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy = a.document(
        &Document::new(
            Kind::Policy,
            "policy",
            "research-policy",
            json!({"keys":{}}),
            vec![],
        )?,
        public,
    )?;
    let claim = a.document(
        &Document::new(
            Kind::Claim,
            "sample",
            "study",
            json!({"predicate":"above","unit":"um","threshold":1}),
            vec![],
        )?,
        public,
    )?;
    let head = a.snapshot_id("sample", Default::default())?;
    let query = serde_json::from_value(
        json!({"target":claim,"policy":policy,"arguments":[],"budget":100,"byte_limit":67108864}),
    )?;
    let (receipt, _) = a.assess_and_deposit(head, &query)?;
    let cut = a.snapshot("now", [head].into())?;
    assert_eq!(
        Record::decode(&a.resolve(&cut, receipt, "read")?)?.access,
        public
    );
    assert_eq!(
        receipt.to_string(),
        "1:0:246138941e3a7f1822c50af70942c42281c96317e19703bbab5d8106bfdbaa0d"
    );
    assert!(a.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn custody_review_matches_the_reference() -> Result<()> {
    let a = Archive::memory()?;
    let item = Item::blob(b"report".to_vec(), Id::blob(PUBLIC));
    let target = item.member.id;
    let head = a.custody_append("lab", None, &[item])?.head;
    let review = Federation::new([head].into())?.review(&[(&a, head)], target, 100)?;
    let id = a.custody_save_receipt(&review)?;
    assert_eq!(
        id.to_string(),
        "1:1:65079fe237d25ca760691ab91772f37cebad1b84ab6a6f6814bed6aac0c1ff1d"
    );
    Ok(())
}
