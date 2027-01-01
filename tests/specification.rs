use naome_protocol::{
    kit,
    profile::Document,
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
        Value::Object(props) => {
            for (key, value) in props {
                if key != "const" {
                    references(schema, value);
                }
            }
        }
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
    let archive = specification::resolve(Some("archive")).unwrap();
    assert_eq!(archive["rules"]["archive"], spec["rules"]["archive"]);
    assert!(archive["rules"].get("receipt").is_none());
    assert!(archive["schema"]["$defs"].get("Definition").is_none());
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
    use naome_protocol::profile::{SignatureKind, SigningKey, attest, verify_attestation};
    let spec = specification::resolve(None)?;
    // OpenSSL 3.6 pkeyutl -sign -rawin -pkeyopt deterministic:1, synthetic seed.
    let case = &spec["vectors"]["attestation"];
    let key = SigningKey::from_seed(hex::FromHex::from_hex(case["seed"].as_str().unwrap())?);
    let doc: Document = serde_json::from_value(case["document"].clone())?;
    let target = doc.one("signed-original")?;
    let access = serde_json::from_value(case["access"].clone())?;
    let generated = attest(target, &doc.scope, "assessor", "research-policy", &key)?;
    assert_eq!(
        generated.encode(access)?.encode(),
        doc.encode(access)?.encode()
    );
    assert_eq!(
        Id::record(&doc.encode(access)?.encode()).to_string(),
        case["id"]
    );
    assert_eq!(doc.verify_archived_signature()?, SignatureKind::MlDsa44V1);
    let trusted = [key.verifying_key()].into();
    let check = |d: &Document, role| {
        verify_attestation(d, target, &doc.scope, role, "research-policy", &trusted)
    };
    check(&doc, "assessor")?;
    assert!(check(&doc, "notice").is_err());
    for (field, value) in [
        ("scheme", "Ed25519"),
        ("scheme", "ML-DSA-44-v2"),
        ("signature", "00"),
    ] {
        let mut wrong = doc.clone();
        wrong.fields.insert(field.into(), value.into());
        assert!(check(&wrong, "assessor").is_err());
        assert!(wrong.verify_archived_signature().is_err());
    }
    let mut altered = doc.clone();
    let mut sig = hex::decode(doc.field::<&str>("signature")?)?;
    sig[0] ^= 1;
    altered
        .fields
        .insert("signature".into(), hex::encode(sig).into());
    assert!(check(&altered, "assessor").is_err());
    Ok(())
}

#[test]
fn historical_signature_still_binds_the_original_and_its_role() -> anyhow::Result<()> {
    let spec = specification::resolve(None)?;
    let case = &spec["vectors"]["historical_attestation"];
    let doc: Document = serde_json::from_value(case["document"].clone())?;
    let record = doc.encode(serde_json::from_value(case["access"].clone())?)?;
    assert_eq!(case["id"], Id::record(&record.encode()).to_string());
    let target = doc.one("signed-original")?;
    assert_eq!(
        doc.verify_archived_signature()?,
        naome_protocol::profile::SignatureKind::HistoricalEd25519
    );
    let mut wrong = doc.clone();
    wrong.fields.insert("role".into(), "notice".into());
    assert!(wrong.verify_archived_signature().is_err());
    // Reconstruct the signed bytes from the published template without the protocol signer.
    let mut message = spec["rules"]["attestation"]["historical_signed_array"].clone();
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

    pub(super) fn run(args: &[&str]) -> Vec<u8> {
        let output = Command::new(env!("CARGO_BIN_EXE_nao"))
            .args(args)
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
        let mut caps = serde_json::from_slice::<Value>(&run(&["describe", "--capabilities"]))
            .unwrap()["data"]
            .take();
        assert_eq!(caps["specification"]["path"], SPECIFICATION_PATH);
        assert_eq!(
            caps["specification"]["id"],
            Id::blob(SPECIFICATION).to_string()
        );
        assert!(caps["science"].get("specification").is_none());
        // Exclude the circular self reference.
        caps.as_object_mut().unwrap().remove("specification");
        spec["version"] = caps.as_object_mut().unwrap().remove("version").unwrap();
        let kinds = Kind::value_variants()
            .iter()
            .map(|&kind| (kind as u64, kind))
            .collect::<BTreeMap<_, _>>();
        let mut modules = BTreeMap::<String, Value>::new();
        for name in spec["modules"].as_object().unwrap().keys() {
            let raw = specification::module(name).unwrap();
            let mut section: Value = serde_json::from_slice(raw).unwrap();
            for key in ["schema", "generated"] {
                section.as_object_mut().unwrap().remove(key);
            }
            modules.insert(name.clone(), section);
        }
        let (schema, order) = schema::generate(&kinds, &caps, &mut modules);
        references(&schema, &schema);
        macro_rules! module {
            ($name:expr) => {
                modules.get_mut($name).unwrap()
            };
        }
        module!("encoding")["schema"]["$schema"] = schema["$schema"].clone();
        module!("encoding")["generated"]["kinds"] = json!(kinds);
        module!("archive")["generated"]["field_order"] = order;
        module!("archive")["generated"]["archive_schema"] =
            json!(include_str!("../src/store/schema.sql"));
        module!("science")["generated"]["science_ceilings"] = json!(ScienceLimits::CEILINGS);
        let errors = transcript::catalogue(&module!("assessment")["rules"]["receipt"]);
        module!("assessment")["generated"]["assessment_errors"] = errors;
        for (key, value) in caps.as_object().unwrap() {
            let owner = match key.as_str() {
                "public" | "kits" | "wire_limits" | "profile" => "encoding",
                "archive" => "archive",
                "search" => "search",
                "cli" => "cli",
                "science" | "science_problems" => "science",
                "assessment_limits" | "notice_coverage" | "argument_bindings" => "evidence",
                _ => "assessment",
            };
            module!(owner)["generated"]["capabilities"][key] = value.clone();
        }
        let mut files = BTreeMap::new();
        // Keep the independent CBOR examples fixed. Refresh only the two
        // resources bound to the current edition and the resulting kit pin.
        let original = naome_protocol::kit::bytes();
        let mut kit: Value = serde_json::from_slice(original).unwrap();
        for resource in kit[6].as_array_mut().unwrap() {
            let bytes = match resource[0].as_str().unwrap() {
                "profile" => naome_protocol::profile::PROFILE,
                "public" => naome_protocol::profile::PUBLIC,
                _ => continue,
            };
            resource[1] = json!(hex::encode(bytes));
        }
        let kit = serde_json::to_vec(&kit).unwrap();
        module!("encoding")["generated"]["capabilities"]["kits"]["A"] =
            json!(hex::encode(Sha256::digest(&kit)));
        module!("archive")["rules"]["archive"]["grants"] =
            json!([std::str::from_utf8(naome_protocol::profile::PUBLIC).unwrap()]);
        files.insert("spec/kits/A.json".to_string(), (original, kit));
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
            let bytes = files
                .get(&format!("spec/{path}"))
                .map_or(bytes, |(_, data)| data.as_slice());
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
        assert!(run(&["specification", "--raw"]) == SPECIFICATION);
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
        assert_eq!(
            keys(&caps["argument_bindings"]),
            keys(&spec["rules"]["methods"])
        );
        let science = &caps["science"];
        let rules = &spec["rules"];
        let facts = &science["synthesis_facts"];
        let mut labels = keys(&rules["interpretation"]["facts"]);
        labels.extend(["value".to_owned(), "evidence".to_owned()]);
        for arity in ["unary", "binary"] {
            for fact in facts[arity].as_array().unwrap() {
                assert!(
                    labels.remove(fact.as_str().unwrap()),
                    "unexpected {arity} fact {fact}"
                );
            }
        }
        assert!(labels.is_empty(), "undiscoverable facts {labels:?}");
        for (advertised, meanings) in [
            (&science["definition_types"], &rules["definitions"]),
            (&science["instructions"], &rules["instructions"]),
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
                .flat_map(|case| schema::labels(&case["properties"][tag]))
                .map(|name| name.as_str().unwrap())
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
