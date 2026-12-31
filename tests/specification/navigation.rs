//! Compile only the addressable slots of the same declarations used by the
//! canonical schemas. The renderer never infers an ID from a string's spelling.
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn generate(defs: &Value) -> Value {
    // All other roots (including exchange, signatures, independent admission
    // and saved evidence) have no local input or display interpretation.
    let mut pending = BTreeSet::from([
        "Document",
        "WorkingArchive",
        "HistoryPage",
        "Head",
        "Manifest",
        "Admission",
        "ImportBatchReport",
        "StreamCapture",
        "StreamProgress",
        "RequestFailure",
        "TrialRejection",
        "CaptureFailure",
        "BlobDeposit",
        "LinkedCapture",
        "SearchQuery",
        "Filter",
        "SearchPage",
        "SearchIndexReport",
        "RecordPage",
        "QuestionView",
        "ArgumentGraph",
        "Impact",
        "AssessmentQuery",
        "SessionRequest",
        "AssessmentReport",
        "WarrantReport",
        "Reassessment",
        "ReceiptReplay",
        "ComparisonRequest",
        "ReviewRequest",
        "Review",
        "ExecutionEvidence",
        "ResearchStep",
        "ResearchTrace",
        "ProposalRequest",
        "GeneratedPlans",
        "Calculation",
    ]);
    let mut nodes = BTreeMap::new();
    while let Some(name) = pending.pop_first() {
        let rule = &defs[name];
        assert!(!rule.is_null(), "missing declaration {name}");
        let mut edges = BTreeSet::new();
        shape(name, rule, &mut |id| {
            edges.insert(id);
            None
        });
        nodes.insert(name, rule);
        pending.extend(edges.into_iter().filter(|n| !nodes.contains_key(n)));
    }
    // A recursive type is needed only if a finite path through it reaches an ID.
    let mut slots = json!({});
    loop {
        let before = slots.clone();
        for (&name, rule) in &nodes {
            if let Some(fields) = shape(name, rule, &mut |id| before.get(id).map(|_| json!(id))) {
                slots[name] = fields;
            }
        }
        if slots == before {
            break;
        }
    }
    let mut diagnostic = json!({"stream_progress":"StreamProgress"});
    for kind in ["RequestFailure", "TrialRejection", "CaptureFailure"] {
        for (field, role) in slots[kind].as_object().unwrap() {
            if field != "expected" {
                diagnostic[field] = role.clone();
            }
        }
    }
    slots["LocalFailure"] = diagnostic;
    slots["heads"] = json!(["head"]);
    slots["SavedCustodyReview"] = json!({"receipt":"custody"});
    slots["UnscopedHistory"] = slots["HistoryPage"].clone();
    slots["UnscopedHistory"]
        .as_object_mut()
        .unwrap()
        .remove("record");
    slots["LocalReplay"] = slots["ReceiptReplay"].clone();
    slots["LocalReplay"]["id"] = json!("local");
    slots
}

fn shape<'a>(
    owner: &str,
    rule: &'a Value,
    lookup: &mut impl FnMut(&'a str) -> Option<Value>,
) -> Option<Value> {
    if let Some(path) = rule["$ref"].as_str() {
        return match path.strip_prefix("#/$defs/").unwrap() {
            "Id" | "NullableId" => Some(json!("member")),
            "IdList" | "IdSet" => Some(json!(["member"])),
            name => lookup(name),
        };
    }
    if let Some(tuple) = rule["prefixItems"].as_array() {
        let items: Vec<_> = tuple
            .iter()
            .map(|item| shape(owner, item, lookup))
            .collect();
        if items.iter().any(Option::is_some) {
            assert!(
                items.windows(2).all(|pair| pair[0] == pair[1]),
                "mixed ID tuple in {owner}"
            );
            return Some(json!([items[0]]));
        }
    }
    if let Some(items) = rule.get("items") {
        return shape(owner, items, lookup).map(|item| json!([item]));
    }
    if let Some(options) = rule["anyOf"].as_array() {
        let mut variants = options.iter().filter_map(|s| shape(owner, s, lookup));
        let only = variants.next();
        assert!(
            variants.next().is_none(),
            "{owner} has distinct local alternatives"
        );
        return only;
    }
    let mut object = BTreeMap::new();
    for variant in rule["oneOf"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if let Some(Value::Object(fields)) = shape(owner, variant, lookup) {
            for (key, value) in fields {
                if let Some(previous) = object.insert(key, value.clone()) {
                    assert_eq!(previous, value, "{owner} has conflicting ID roles");
                }
            }
        }
    }
    for (field, child) in rule["properties"].as_object().into_iter().flatten() {
        let Some(mut slot) = shape(owner, child, lookup) else {
            continue;
        };
        match (owner, field.as_str()) {
            (_, "policy" | "access" | "expected")
            | ("Commitment", _)
            | ("Document", "profile")
            | ("ReviewRequest", "commitment")
            | ("ComparisonRequest", "sealed_head")
            | ("ResearchStep", "proposed_at")
            | ("SearchPage", "query")
            | ("ImportBatchReport", "batch")
            | ("Head", "inventory" | "tree")
            | ("Manifest", "inventory" | "custody") => continue,
            ("Head" | "StreamProgress", "parent")
            | ("WorkingSnapshot", "id")
            | ("SearchIndexReport", "base")
            | ("HistoryPage", "after")
            | (_, "head" | "previous_head" | "evidence_head" | "snapshot" | "since" | "horizon") => {
                slot = json!("head")
            }
            ("HistoryEntry" | "Manifest", "parents") | ("Head", "origins" | "ancestors") => {
                slot = json!(["head"])
            }
            ("AssessmentReport" | "WarrantReport" | "Reassessment", "id") => slot = json!("local"),
            _ => {}
        }
        object.insert(field.clone(), slot);
    }
    for (key, keyword) in [
        ("$keys", "propertyNames"),
        ("$values", "additionalProperties"),
    ] {
        if let Some(slot) = rule
            .get(keyword)
            .and_then(|rule| shape(owner, rule, lookup))
        {
            object.insert(key.to_owned(), slot);
        }
    }
    (!object.is_empty()).then(|| json!(object))
}
