//! Compose the CLI's selection and framing rules around the declarations shared with Rust.
use super::{BTreeMap, Value, json, reference};
use std::collections::BTreeSet;

pub(super) fn messages(
    defs: &mut Value,
    owners: &mut BTreeMap<&'static str, &'static str>,
    caps: &Value,
) {
    let mut add = |name, schema| {
        assert!(owners.insert(name, "cli").is_none());
        assert!(defs.get(name).is_none());
        defs[name] = schema;
    };
    for (name, item) in [
        ("VectorResults", "VectorResult"),
        ("ArchiveReports", "ArchiveReport"),
        ("CustodySources", "CustodySource"),
        ("CustodyManifest", "CustodyInput"),
    ] {
        add(name, json!({"type":"array","items":reference(item)}));
    }
    add("Empty", json!({"type":"null"}));
    add("Resource", json!({"type":"string"}));
    add(
        "Specification",
        json!({"type":"object","anyOf":[{"required":["contract","format","modules","resources","version"]},{"required":["schema"]}]}),
    );
    // JSON object iteration depends on the consumer's preserve_order feature.
    // Normalize sets before turning them into identity-bearing arrays.
    let keys = caps
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .chain(["version", "specification"])
        .collect::<BTreeSet<_>>();
    add(
        "Capabilities",
        json!({"type":"object","required":keys,"properties":{
            "specification":{"type":"object","required":["path","id"],"properties":{"id":reference("Id"),"path":{"type":"string"}}},
            "version":{"type":"string"}, "profile":reference("Id"),"public":reference("Id")
        }}),
    );
    add(
        "SavedCustodyReview",
        json!({"type":"object","additionalProperties":false,
        "properties":{"receipt":reference("Id"),"report":reference("CustodyReview")},"required":["report","receipt"]}),
    );
    add(
        "ResultReport",
        json!({"type":"object","additionalProperties":false,
            "required":["status","next_action","effect","data"],
            "properties":{
                "status":reference("Completion"),
                "next_action":{"anyOf":[reference("NextAction"),{"$ref":"#/$defs/ArchiveReport/properties/next_action"}]},
                "effect":reference("Effect"),
                "resume":{"type":"object","additionalProperties":false,"required":["argument","value"],
                    "properties":{"argument":{"const":"--after"},"value":{"anyOf":[
                        reference("Id"),reference("RecordCursor"),reference("SearchCursor"),reference("MemberCursor"),
                        {"type":"string","pattern":format!("^[0-9a-f]{{{}}}$", caps["cli"]["references"]["navigation_digits"])}
                    ]}}},
                "data":true
            },
            "if":{"properties":{"next_action":{"const":"continue_scan"}}},
            "then":{"required":["resume"],"properties":{"status":{"const":"partial"}}},
            "else":{"not":{"required":["resume"]}}
        }),
    );
    let description: Value =
        serde_json::from_slice(&crate::publication::run(&["describe"])).unwrap();
    let tree = &description["data"];
    defs["CommandTree"]["properties"]["metadata_defaults"] =
        json!({"const":tree["metadata_defaults"]});
    let shared = tree["shared"]
        .as_object()
        .unwrap()
        .keys()
        .collect::<BTreeSet<_>>();
    defs["Argument"]["oneOf"][0] = json!({"enum":shared});
    defs["CommandTree"]["properties"]["shared"]["required"] = json!(shared);
    defs["CommandTree"]["properties"]["shared"]["propertyNames"] = json!({"enum":shared});
    let admission = &mut defs["ScienceAdmission"]["properties"];
    admission["definitions"]["uniqueItems"] = json!(true);
    admission["receiver"]["minLength"] = json!(1);
    let permissions = &mut defs["Permissions"]["properties"];
    for (field, default) in json!(naome_protocol::science::Permissions::default())
        .as_object()
        .unwrap()
    {
        let rule = &mut permissions[field];
        if default.is_array() && !field.ends_with("_keys") {
            rule["uniqueItems"] = json!(true);
        }
        // A missing selection grants nothing. ScienceLimits owns its field defaults.
        if default.is_array() || default.is_boolean() {
            rule["default"] = default.clone();
        }
    }
    permissions["machines"]["items"]["prefixItems"][1]["maximum"] =
        caps["science"]["max_machine_transitions"].clone();
    permissions["interpretations"]["items"]["prefixItems"][0]["minLength"] = json!(1);
    permissions["interpretations"]["maxItems"] =
        caps["science"]["interpretations"]["max_selections"].clone();
    for name in ["CustodySources", "CustodyManifest"] {
        defs[name]["minItems"] = json!(1);
        defs[name]["maxItems"] = if name == "CustodySources" {
            caps["cli"]["max_federation_heads"].clone()
        } else {
            caps["archive"]["custody"]["members"].clone()
        };
    }
    defs["StreamCapture"]["properties"]["sha256"] =
        json!({"type":"string","pattern":"^[0-9a-f]{64}$"});
    // ImportFrame flattens one externally tagged disposition into its header.
    let outcome = defs
        .as_object_mut()
        .unwrap()
        .remove("ImportOutcome")
        .unwrap();
    owners.remove("ImportOutcome").unwrap();
    let frame = &mut defs["ImportFrame"];
    frame["properties"]
        .as_object_mut()
        .unwrap()
        .remove("outcome")
        .unwrap();
    frame["required"]
        .as_array_mut()
        .unwrap()
        .retain(|v| v != "outcome");
    let mut cases = Vec::new();
    for case in outcome["oneOf"].as_array().unwrap() {
        frame["properties"]
            .as_object_mut()
            .unwrap()
            .extend(case["properties"].as_object().unwrap().clone());
        cases.push(json!({"required":case["required"]}));
    }
    frame["oneOf"] = json!(cases);
    let mut warrants = defs["AssessmentReport"].clone();
    warrants["properties"]["warrant_records"] = json!({"type":"object","propertyNames":reference("Id"),
        "additionalProperties":{"anyOf":[reference("Document"),{"type":"null"}]}});
    warrants["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("warrant_records"));
    defs["WarrantReport"] = warrants;
    owners.insert("WarrantReport", "cli");
    custody(defs);
    owners.insert("CustodyReceipt", "cli");
    failures(defs, caps);
    owners.insert("FailureReport", "cli");
}

fn custody(defs: &mut Value) {
    // The Rust response flattens ReviewOutcome. The private receipt retains
    // only the pinned routing context, result count and digest.
    let mut review = defs["CustodyReview"].take();
    review["properties"]
        .as_object_mut()
        .unwrap()
        .remove("outcome");
    review["required"]
        .as_array_mut()
        .unwrap()
        .retain(|v| v != "outcome");
    let mut receipt = review.clone();
    for field in ["notices", "dependents", "io"] {
        receipt["properties"].as_object_mut().unwrap().remove(field);
        receipt["required"]
            .as_array_mut()
            .unwrap()
            .retain(|v| v != field);
    }
    receipt["properties"]["result_digest"] = reference("Id");
    receipt["properties"]["result_count"] = reference("usize");
    receipt["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("result_digest"), json!("result_count")]);
    review["properties"]["source_errors"] = json!({"type":"object","propertyNames":reference("Id"),
        "additionalProperties":{"anyOf":[reference("ArchiveError"),reference("ArchiveFailure"),{"const":"archive_open_failed"}]}});
    for (name, mut object) in [("CustodyReview", review), ("CustodyReceipt", receipt)] {
        let mut cases = Vec::new();
        for outcome in defs["ReviewOutcome"]["oneOf"].as_array().unwrap() {
            let mut props = outcome["properties"].as_object().unwrap().clone();
            if name == "CustodyReceipt" {
                props.entry("reason").or_insert(json!({"type":"null"}));
            }
            let mut case =
                json!({"properties":props,"required":props.keys().collect::<BTreeSet<_>>() });
            if !props.contains_key("reason") {
                case["not"] = json!({"required":["reason"]});
            }
            cases.push(case);
        }
        object["properties"]["standing"] = json!({"type":"string"});
        object["properties"]["reason"] =
            json!({"anyOf":[reference("ReviewOpenReason"),{"type":"null"}]});
        object["oneOf"] = json!(cases);
        defs[name] = object;
    }
}

fn failures(defs: &mut Value, caps: &Value) {
    // Command diagnostics flatten a typed cause alongside the transport fields.
    // Reuse each declaration's required fields without its standalone ban on siblings.
    let mut simple = Vec::new();
    let mut cases = Vec::new();
    for ty in [
        "CommandFailure",
        "RequestFailure",
        "TrialRejection",
        "CaptureFailure",
        "SuiteFailure",
    ] {
        for case in defs[ty]["oneOf"].as_array().unwrap() {
            let properties = &case["properties"];
            if properties.as_object().unwrap().len() == 1 {
                simple.extend_from_slice(super::labels(&properties["code"]));
            } else {
                cases.push(json!({"properties":properties,"required":case["required"]}));
            }
        }
    }
    cases.push(json!({"properties":{"code":{"anyOf":[
        reference("ArchiveError"),reference("ArchiveFailure"),reference("SearchError"),reference("ProjectionError"),{"enum":simple}
    ]}}}));
    let execution = defs["ExecutionFailure"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|case| {
            assert_eq!(case["required"], json!(["code"]));
            super::labels(&case["properties"]["code"])
        })
        .cloned()
        .collect::<Vec<_>>();
    let science = caps["science_problems"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|list| list.as_array().unwrap().iter().map(|v| v.as_str().unwrap()))
        .collect::<BTreeSet<_>>();
    defs["ProblemCode"] = json!({"enum":science});
    let strings = json!({"type":"array","items":{"type":"string"}});
    let strict = [
        ("conformance_disagreement", "GradeReport"),
        ("replay_mismatch", "ReceiptReplay"),
        ("vector_mismatch", "VectorResults"),
    ];
    let checked =
        strict.map(|(code, ty)| json!({"properties":{"code":{"const":code},"data":reference(ty)}}));
    defs["FailureReport"] = json!({
        "type":"object","required":["code","status","next_action","effect","error"],
        "properties":{
            "status":{"const":"failed"},"error":{"type":"string"},"code":{"type":"string"},
            "next_action":reference("NextAction"),"effect":reference("Effect"),
            "terminal":{"const":true},"session":reference("SessionProgress"),
            "import_progress":reference("ImportProgress"),
            "stream_progress":reference("StreamProgress"),"retry":reference("Retry"),
            "source_index":reference("usize"),"expected_head":reference("Id"),
            "arguments":strings,"prior_arguments":strings,"suggestions":strings,"allowed_values":strings,
            "budget_bytes":reference("u64"),"required_bytes":reference("u64")
        },
        "oneOf":[
            {"not":{"required":["domain"]},"oneOf":cases},
            {"required":["domain"],"properties":{"domain":{"const":"execution"},"code":{"enum":execution}}},
            {"required":["domain","input"],"properties":{"domain":{"const":"science"},"code":reference("ProblemCode"),
                "input":{"anyOf":[reference("Id"),{"type":"null"}]}}}
        ],
        "dependentRequired":{
            "source_index":["expected_head"],"session":["terminal"],"import_progress":["terminal"],
            "budget_bytes":["required_bytes"],"required_bytes":["budget_bytes"]
        },
        "allOf":[{
            "if":{"properties":{"code":{"enum":strict.map(|(code, _)| code)}}},
            "then":{"required":["data"],"oneOf":checked},
            "else":{"not":{"required":["data"]}}
        },{
            "if":{"required":["terminal"]},
            "then":{"oneOf":[{"required":["session"]},{"required":["import_progress"]}]}
        },{
            "if":{"properties":{"effect":{"const":"stream_prefix_saved"}}},
            "then":{"required":["stream_progress","retry"],"not":{"required":["import_progress"]}},
            "else":{"not":{"required":["stream_progress"]},"dependentRequired":{"retry":["import_progress"]}}
        },{
            "if":{"required":["import_progress"]},
            "then":{
                "if":{"properties":{"code":{"const":"stale_import_parent"}}},
                "then":{"not":{"required":["retry"]},"properties":{"next_action":{"const":"reconcile_import_checkpoint"}}},
                "else":{"required":["retry"]}
            }
        },{
            "properties":{"retry":{"const":"use_original_parent"}}
        }]
    });
}
