use naome_protocol::{
    kit,
    profile::{Document, verify_attestation},
    specification,
    wire::{Id, Term},
};
use serde_json::Value;

fn references(schema: &Value, node: &Value) {
    assert!(!node.is_null(), "unexpected null in generated schema");
    if let Some(path) = node["$ref"].as_str() {
        assert!(
            schema.pointer(path.strip_prefix('#').unwrap()).is_some(),
            "missing {path}"
        );
    }
    match node {
        Value::Array(values) => values.iter().for_each(|v| references(schema, v)),
        Value::Object(props) => props.values().for_each(|v| references(schema, v)),
        _ => (),
    }
}

#[test]
fn offline_modules_resolve_their_own_references() {
    let spec = specification::resolve(None).unwrap();
    for name in spec["modules"].as_object().unwrap().keys() {
        let section = specification::resolve(Some(name)).unwrap();
        references(&section["schema"], &section["schema"]);
    }
    let exchange = specification::resolve(Some("exchange")).unwrap();
    assert_eq!(exchange["rules"]["exchange"], spec["rules"]["exchange"]);
    assert!(exchange["rules"].get("receipt").is_none());
    assert!(exchange["schema"]["$defs"].get("Definition").is_none());
    assert!(specification::resolve(Some("absent")).is_err());
}

#[test]
fn public_contract_vectors() -> anyhow::Result<()> {
    let spec = specification::resolve(None)?;
    assert_eq!(spec["format"], "naome-protocol/1");
    assert_eq!(spec["version"], env!("CARGO_PKG_VERSION"));
    let kit_pin = spec["resources"]["kits/A.json"]["sha256"].as_str().unwrap();
    let cases = kit::test(kit::bytes(), kit_pin)?;
    assert!(!cases.is_empty() && cases.iter().all(|c| c.matches));
    let vectors = spec["vectors"]["research"].as_array().unwrap();
    assert!(vectors.len() >= 3);
    for case in vectors {
        let doc: Document = serde_json::from_str(case["input"].as_str().unwrap())?;
        let record = doc.encode(Id::blob(case["access"].as_str().unwrap().as_bytes()))?;
        assert_eq!(
            record.body,
            Term::Bytes(hex::decode(case["body_hex"].as_str().unwrap())?)
        );
        assert_eq!(case["id"], Id::record(&record.encode()).to_string());
        assert_eq!(doc, Document::decode(&record)?);
    }
    Ok(())
}

#[test]
fn published_signature_binds_the_original_and_its_role() -> anyhow::Result<()> {
    let spec = specification::resolve(None)?;
    let case = &spec["vectors"]["attestation"];
    let doc: Document = serde_json::from_value(case["document"].clone())?;
    let record = doc.encode(serde_json::from_value(case["access"].clone())?)?;
    assert_eq!(case["id"], Id::record(&record.encode()).to_string());
    let target = doc.one("signed-original")?;
    let trusted = [doc.subject.parse()?].into();
    let check =
        |role| verify_attestation(&doc, target, &doc.scope, role, "research-policy", &trusted);
    check("assessor")?;
    assert!(check("notice").is_err());
    // Reconstruct the signed bytes from the published template without the protocol signer.
    let mut message = spec["rules"]["attestation"]["signed_array"].clone();
    for item in message.as_array_mut().unwrap() {
        *item = match item.as_str().unwrap() {
            "$target" => target.to_string().into(),
            "$signer" => doc.subject.clone().into(),
            "$scope" => doc.scope.clone().into(),
            "$role" => doc.fields["role"].clone(),
            _ => continue,
        };
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&hex::FromHex::from_hex(doc.subject)?)?;
    let signature = hex::decode(doc.fields["signature"].as_str().unwrap())?;
    key.verify_strict(
        &serde_json::to_vec(&message)?,
        &ed25519_dalek::Signature::from_slice(&signature)?,
    )?;
    Ok(())
}

#[cfg(feature = "cli")]
#[path = "specification/schema.rs"]
mod schema;

#[cfg(feature = "cli")]
#[path = "specification/transcript.rs"]
mod transcript;

#[cfg(feature = "cli")]
mod publication {
    use super::*;
    use clap::ValueEnum;
    use naome_protocol::{
        SPECIFICATION, SPECIFICATION_PATH, profile::Kind, science::ScienceLimits,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        process::Command,
    };

    fn run(command: &str) -> Vec<u8> {
        let output = Command::new(env!("CARGO_BIN_EXE_nao"))
            .arg(command)
            .env_remove("NAO_ARCHIVE")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn render() -> BTreeMap<String, (&'static [u8], Vec<u8>)> {
        let mut spec: Value = serde_json::from_slice(SPECIFICATION).unwrap();
        let mut caps: Value = serde_json::from_slice(&run("capabilities")).unwrap();
        assert_eq!(caps["specification"]["path"], SPECIFICATION_PATH);
        assert_eq!(
            caps["specification"]["id"],
            Id::blob(SPECIFICATION).to_string()
        );
        assert_eq!(caps["science"]["specification"], SPECIFICATION_PATH);
        // Exclude the circular self reference and CLI-only locations.
        caps.as_object_mut().unwrap().remove("specification");
        caps["science"]
            .as_object_mut()
            .unwrap()
            .remove("specification");
        spec["version"] = caps.as_object_mut().unwrap().remove("version").unwrap();
        let kinds = Kind::value_variants()
            .iter()
            .map(|&kind| (kind as u64, kind))
            .collect::<BTreeMap<_, _>>();
        let (schema, order) = schema::generate(&kinds, &caps);
        references(&schema, &schema);
        let mut modules = BTreeMap::<String, Value>::new();
        for name in spec["modules"].as_object().unwrap().keys() {
            let raw = specification::module(name).unwrap();
            let mut section: Value = serde_json::from_slice(raw).unwrap();
            for key in ["schema", "generated"] {
                section.as_object_mut().unwrap().remove(key);
            }
            modules.insert(name.clone(), section);
        }
        macro_rules! module {
            ($name:expr) => {
                modules.get_mut($name).unwrap()
            };
        }
        module!("encoding")["schema"]["$schema"] = schema["$schema"].clone();
        module!("encoding")["generated"]["kinds"] = json!(kinds);
        module!("exchange")["generated"]["field_order"] = order;
        module!("science")["generated"]["science_ceilings"] = json!(ScienceLimits::CEILINGS);
        let errors = transcript::catalogue(&module!("assessment")["rules"]["receipt"]);
        module!("assessment")["generated"]["assessment_errors"] = errors;
        for (key, value) in caps.as_object().unwrap() {
            let owner = match key.as_str() {
                "public" | "kits" | "wire_limits" | "profile" => "encoding",
                "exchange" => "exchange",
                "science" | "science_problems" => "science",
                "assessment_limits" | "notice_coverage" | "argument_bindings"
                | "argument_methods" => "evidence",
                _ => "assessment",
            };
            module!(owner)["generated"]["capabilities"][key] = value.clone();
        }
        for (key, value) in schema["$defs"].as_object().unwrap() {
            let owner = match key.as_str() {
                "Access" | "Document" | "Link" | "Kind" | "TrainingGrant" | "Id" | "Hex"
                | "PublicKey" | "u8" | "u32" | "u64" | "usize" | "i8" | "i64" | "i128" => {
                    "encoding"
                }
                "Page"
                | "Pages"
                | "Entry"
                | "Member"
                | "Head"
                | "StreamPosition"
                | "Manifest"
                | "Packet"
                | "WireBundle"
                | "ExchangePage"
                | "ExchangeProgress"
                | "ExchangeCursorMismatch"
                | "ExchangeImportStatus"
                | "MemberProof"
                | "Header"
                | "Witness"
                | "StreamRow"
                | "ArchiveError"
                | "Closure" => "exchange",
                "Status" | "Standing" | "AssessmentQuery" | "SavedQuery" | "AssessmentCoverage"
                | "Check" | "NoticeSearch" | "NoticeScanWork" | "SourceUse" | "WarrantBasis"
                | "RecordCursor" | "UnscannedRecords" | "WarrantReview" | "OpenTasks"
                | "TaskEntry" | "OpenTaskKey" => "evidence",
                "Cases" | "SuiteKey" | "SuiteCase" | "Submissions" | "CaseReceipt"
                | "ExpectedArgument" | "ExpectedEvidence" | "ExpectedNotice" | "ExpectedReview"
                | "RequiredCheck" | "FamilyScore" | "Grade" | "GradeReport" => "conformance",
                "Impact" | "SelectorScope" => "corrections",
                "Receipt"
                | "ReceiptBranch"
                | "ReceiptReplay"
                | "Reassessment"
                | "AssessmentReport"
                | "AssessmentScope"
                | "Policy"
                | "PolicyFields"
                | "SignedTestRule"
                | "SignedTestClaim"
                | "SignedTestArgument"
                | "SignedTestPolicy"
                | "SignedTestAssessment"
                | "MeasurementInterval"
                | "Diagnostic"
                | "ProjectionError"
                | "QuestionCoverageReason"
                | "QuestionView"
                | "AssessmentStatus"
                | "QuestionRecord"
                | "ReadStatus" => "assessment",
                _ => "science",
            };
            module!(owner)["schema"]["$defs"][key] = value.clone();
        }
        let mut files = BTreeMap::new();
        for (name, section) in modules {
            let data = encode(section);
            let pin = &mut spec["modules"][&name];
            let path = format!("modules/{name}.json");
            assert_eq!(pin["path"], path);
            pin["id"] = json!(Id::blob(&data));
            pin["sha256"] = json!(hex::encode(Sha256::digest(&data)));
            files.insert(
                format!("spec/{path}"),
                (specification::module(&name).unwrap(), data),
            );
        }
        for (path, pin) in spec["resources"].as_object_mut().unwrap() {
            let bytes = specification::resource(path).unwrap();
            assert!(fs::read(format!("spec/{path}")).unwrap() == bytes);
            *pin = json!({"sha256":hex::encode(Sha256::digest(bytes)), "id":Id::blob(bytes)});
        }
        files.insert(SPECIFICATION_PATH.to_owned(), (SPECIFICATION, encode(spec)));
        files
    }

    fn encode(mut value: Value) -> Vec<u8> {
        value.sort_all_objects();
        let mut data = serde_json::to_vec_pretty(&value).unwrap();
        data.push(b'\n');
        data
    }

    #[test]
    #[ignore = "explicitly refresh module schemas and index pins"]
    fn regenerate() {
        let files = render();
        for (path, (original, _)) in &files {
            assert!(
                fs::read(path).unwrap() == *original,
                "concurrent edit in {path}"
            );
        }
        for (path, (original, data)) in files {
            if original != data {
                assert!(
                    fs::read(&path).unwrap() == original,
                    "concurrent edit in {path}"
                );
                fs::write(path, data).unwrap();
            }
        }
    }

    #[test]
    fn published_bytes_match_implementation() {
        for (path, (original, data)) in render() {
            assert!(
                data == original,
                "stale {path}: cargo test --locked --test specification publication::regenerate -- --ignored --exact"
            );
        }
        assert!(run("specification") == SPECIFICATION);
        let spec = specification::resolve(None).unwrap();
        let caps = &spec["generated"]["capabilities"];
        assert_eq!(
            spec["resources"]["kits/A.json"]["sha256"],
            caps["kits"]["A"]
        );
        assert_eq!(
            spec["resources"]["kits/research-profile.txt"]["id"],
            caps["profile"]
        );
        let keys = |obj: &Value| {
            obj.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        let methods: BTreeSet<String> =
            serde_json::from_value(caps["argument_methods"].clone()).unwrap();
        assert_eq!(methods, keys(&caps["argument_bindings"]));
        assert_eq!(methods, keys(&spec["rules"]["methods"]));
        let science = &caps["science"];
        let rules = &spec["rules"];
        for (advertised, meanings) in [
            (&science["definition_types"], &rules["definitions"]),
            (&science["observation_tests"], &rules["observations"]),
            (
                &science["machine_operations"],
                &rules["machines"]["operations"],
            ),
            (&science["wasm"]["exports"], &rules["portable"]["exports"]),
        ] {
            let names: BTreeSet<String> = serde_json::from_value(advertised.clone()).unwrap();
            assert_eq!(names.len(), advertised.as_array().unwrap().len());
            assert_eq!(names, keys(meanings));
        }
        assert_eq!(
            keys(&spec["rules"]["coverage_reasons"]),
            keys(&spec["schema"]["$defs"]["AssessmentCoverage"]["properties"])
        );
        for (ty, tag, section) in [
            ("Definition", "type", "definitions"),
            ("Op", "op", "instructions"),
            ("Test", "test", "observations"),
        ] {
            let names = spec["schema"]["$defs"][ty]["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .map(|case| case["properties"][tag]["const"].as_str().unwrap())
                .collect::<BTreeSet<_>>();
            let rules = spec["rules"][section].as_object().unwrap();
            assert_eq!(
                names,
                rules.keys().map(String::as_str).collect::<BTreeSet<_>>()
            );
            assert!(
                rules
                    .values()
                    .all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
            );
        }
    }
}
