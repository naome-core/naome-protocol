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
            r#"["s","p",{"a":{"x":18446744073709551615,"y":1e-6},"z":[-0.0,1.0,6.02e+23,18446744073709551616]}]"#,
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
            // A writer may accept other key orders and decimal spellings.
            // The same JSON is not a canonical record body until normalized.
            let mut alternate = record.clone();
            alternate.body = Term::Bytes(format!(r#"["s","p",{fields}]"#).into_bytes());
            assert_ne!(alternate, record);
            assert!(Document::decode(&alternate).is_err());
            if doc.fields.contains_key("n") {
                assert_eq!(
                    id.to_string(),
                    "1:0:f35fef6b638a53f9bad80ef9a008ae72853d5cec6472d5a8a727b9977f95f475"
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
            r#"{"calculation":{"value":{"value":true,"type":"truth"},"operations":3,"sources":[],"definitions":[],"derivations":{}}}"#,
            r#"{"calculation":{"definitions":[],"derivations":{},"operations":3,"sources":[],"value":{"type":"truth","value":true}}}"#,
        ),
        (
            r#"{"report":{"values":{"x":{"value":[1,1],"type":"number","quantity":"1:0:2222222222222222222222222222222222222222222222222222222222222222"}},"occurrence":"1:0:1111111111111111111111111111111111111111111111111111111111111111"}}"#,
            r#"{"report":{"occurrence":"1:0:1111111111111111111111111111111111111111111111111111111111111111","values":{"x":{"quantity":"1:0:2222222222222222222222222222222222222222222222222222222222222222","type":"number","value":[1,1]}}}}"#,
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
        let json = json!({"type":"json", "schema":public, "value":fields});
        let nested =
            json!({"type":"term","schema":public,"constructor":"annotation","args":[json]});
        for expected in [json, nested] {
            type Data = naome_protocol::science::Value;
            let bytes = serde_json::to_vec(&expected)?;
            let typed: Data = serde_json::from_slice(&bytes)?;
            assert_eq!(serde_json::to_value(&typed)?, expected);
            assert_eq!(serde_json::from_reader::<_, Data>(&bytes[..])?, typed);
            let mut fields = serde_json::to_value(naome_protocol::evaluation::Receipt::default())?;
            fields["branches"] = json!([
                {"calculation":{"value":expected,"definitions":[],"derivations":{},"sources":[],"operations":1}},
                {"hull":[i128::MIN,i128::MAX],"event":1,"mode":"m","score":"pass"}
            ]);
            let receipt = Document::new(
                Kind::Assessment,
                "s",
                "p",
                json!({"original_transcript":fields}),
                vec![],
            )?;
            let key = "original_transcript";
            let direct: naome_protocol::evaluation::Receipt = receipt.field(key)?;
            assert_eq!(direct, receipt.structured_field(key)?);
            assert_eq!(serde_json::from_value::<Data>(expected)?, typed);
        }
        let duplicate = format!(r#"{{"outer":{{"{key}":1,"{key}":2}}}}"#);
        assert!(serde_json::from_str::<Document>(&raw(&duplicate)).is_err());
    }
    Ok(())
}

#[test]
fn overflow_is_rejected_even_for_mutable_fields() -> Result<()> {
    let input = raw(r#"{"n":[1e2147483648]}"#);
    assert!(serde_json::from_str::<Document>(&input).is_err());
    if let Ok(overflow) = serde_json::from_str::<Value>("1e2147483648") {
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
        "1:0:7a27feee7a37763b4eede6625694ea8edf42c77a2104f9e575cf726b00c38848"
    );
    assert!(a.replay_local_assessment(receipt)?.matches);
    Ok(())
}

#[test]
fn checker_grants_and_typed_selections_match_the_independent_policy_identity() -> Result<()> {
    use naome_protocol::science::Permissions;

    // Test the carrier. Evaluation separately checks what the four linked records mean.
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let item = |kind, subject: &str| {
        db.document(
            &Document::new(kind, subject, "identity", json!({}), vec![])?,
            public,
        )
    };
    let checker = item(Kind::Profile, "checker")?;
    let method = item(Kind::Profile, "method")?;
    let primary = item(Kind::Derivation, "primary")?;
    let second = item(Kind::Derivation, "second")?;
    let mut policy: Permissions = serde_json::from_value(json!({
        "limits":{"depth":21,"arity":9,"source_bytes":8192,"program_steps":401},
        "interpretations":[["surplus",primary],["deficit",second]],
        "judgment":primary, "checkers":[checker]
    }))?;
    // Canonical record ID from the independent Python writer in tools/ci/independent/wire.py.
    for declarations in [[method, checker], [checker, method]] {
        let record = policy.document("receiver", &declarations)?;
        assert_eq!(
            db.document(&record, public)?.to_string(),
            "1:0:8bd73b488e26ae189a3dc1dcd8e33257081c01a3224d7a90641ddba38ddb970c"
        );
        policy.interpretations.reverse();
    }
    assert!(policy.document("receiver", &[method]).is_err());
    policy.interpretations.push(("surplus".into(), second));
    assert!(policy.document("receiver", &[checker, method]).is_err());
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
        "1:1:aa948d9e1dc5d1c5641f4c3a5f365a52715c250a7c9eef2a586e1fce6183bc02"
    );
    Ok(())
}

#[test]
fn exact_numbers_keep_distinct_records_in_archives_and_values() -> Result<()> {
    let a = Archive::memory()?;
    let p = Id::blob(PUBLIC);
    let mut ids = std::collections::BTreeSet::new();
    for token in [
        "18446744073709551616",
        "18446744073709551617",
        "-9223372036854775809",
        "-9223372036854775810",
        "0.10000000000000000000000000000000001",
        "0.10000000000000000000000000000000002",
        "1e-400",
        "0.0",
        "1e+400",
        "340282366920938463463374607431768211456",
    ] {
        let input = raw(&format!(r#"{{"x":[{token}]}}"#));
        let doc: Document = serde_json::from_reader(input.as_bytes())?;
        let from_value: Document = serde_json::from_value(serde_json::from_str(&input)?)?;
        assert_eq!(doc, from_value);
        let id = a.document(&doc, p)?;
        assert!(ids.insert(id));
        let record = doc.encode(p)?;
        let expected = format!(r#"["s","p",{{"x":[{token}]}}]"#);
        assert_eq!(record.body, Term::Bytes(expected.into_bytes()));
        assert_eq!(Document::decode(&record)?, doc);
    }
    let head = a.snapshot("precision", Default::default())?;
    let peer = Archive::memory()?;
    let received = peer.merge_head(&a, head.id()?)?;
    for id in ids {
        assert_eq!(peer.document(&peer.read(received, id, "read")?, p)?, id);
    }
    Ok(())
}

#[test]
fn structural_search_uses_the_same_exact_numbers_with_consumer_features() -> Result<()> {
    use naome_protocol::store::search::SearchQuery;
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let doc: Document = serde_json::from_str(&raw(
        r#"{"meta":{"a":[18446744073709551617],"z":"naïve trial"}}"#,
    ))?;
    let id = db.document(&doc, public)?;
    let pin = db.snapshot_id("consumer", Default::default())?;
    let q: SearchQuery = serde_json::from_str(
        r#"{"filter":{"all":[
        {"field":{"path":["meta","a",0],"test":{"range":{"min":18446744073709551616,"min_exclusive":true}}}},
        {"field":{"path":["meta"],"test":{"eq":{"z":"naïve trial","a":[18446744073709551617]}}}},
        {"text":{"phrase":"NAÏVE TRIAL"}}
    ]}}"#,
    )?;
    let first = db.search(pin, &q, None)?;
    assert_eq!(first.hits[0].id, id);
    db.index_search(pin, false)?;
    let mut decoded: SearchQuery = serde_json::from_slice(&serde_json::to_vec(&q)?)?;
    let again = db.search(pin, &decoded, None)?;
    let snapshot = db.head(pin)?;
    let records = db.search_records(&snapshot, &decoded.filter, "read", 1, None)?;
    assert_eq!(
        (records.ids, records.limited, records.after),
        (vec![id], false, None)
    );
    decoded.scan = true;
    let direct = db.search(pin, &decoded, None)?;
    assert_eq!(direct.query, again.query);
    assert_eq!(direct.hits, again.hits);
    assert_eq!(first.query, again.query);
    assert_eq!(first.hits, again.hits);
    Ok(())
}

#[test]
fn decision_operands_are_named_and_never_resolved_by_map_order() -> Result<()> {
    use naome_protocol::investigation::ResearchStep;
    let id = Id::blob(b"pinned");
    let step = json!({"step":"choose","question":id,"rule":id,"inputs":{"sample":id},
        "alternatives":{"repeat":id},"reason":"replicate"});
    let parsed: ResearchStep = serde_json::from_value(step.clone())?;
    assert_eq!(json!(parsed), step);
    let repeated = step
        .to_string()
        .replace("\"sample\":", &format!("\"sample\":\"{id}\",\"sample\":"));
    assert!(serde_json::from_str::<ResearchStep>(&repeated).is_err());
    Ok(())
}

#[test]
fn revision_membership_round_trips_as_a_set_of_full_identifiers() -> Result<()> {
    use naome_protocol::investigation::ResearchResult;
    let [a, b] = [Id::blob(b"existing"), Id::blob(b"additional")];
    let evidence = [a, b]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    let mut revision = json!({"result":"revised","original":Id::record(b"before"),
        "question":Id::record(b"after"),"reason":"New reading of the same inscription",
        "evidence":evidence});
    for basis in [vec![], vec![a]] {
        if !basis.is_empty() {
            revision["at_basis"] = json!(basis);
        }
        let value: ResearchResult = serde_json::from_slice(&serde_json::to_vec(&revision)?)?;
        assert_eq!(json!(value), revision);
        assert!(
            matches!(value, ResearchResult::Revised{at_basis,..} if at_basis.iter().eq(&basis))
        );
    }
    revision["at_basis"] = json!([a, a]);
    assert!(serde_json::from_value::<ResearchResult>(revision).is_err());
    Ok(())
}
