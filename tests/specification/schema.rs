//! Generate structural JSON Schema for the wire declarations, not the engine's
//! internal types. Admission, canonical bytes and dependent types live in rules.
use naome_protocol::{evaluation, profile::Kind, science};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use syn::{
    Attribute, Expr, Fields, GenericArgument, Ident, Item, Lit, LitStr, Meta, PathArguments, Token,
    Type, Variant, parse::ParseStream, punctuated::Punctuated,
};

fn options(attrs: &[Attribute]) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let items = attr
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .unwrap();
        for item in items {
            let name = item.path().get_ident().unwrap().to_string();
            let value = match item {
                Meta::Path(_) => String::new(),
                Meta::NameValue(pair) => {
                    let Expr::Lit(expr) = pair.value else {
                        panic!("expected literal")
                    };
                    let Lit::Str(s) = expr.lit else {
                        panic!("expected string")
                    };
                    s.value()
                }
                _ => panic!("unsupported serde option {name}"),
            };
            assert!(
                matches!(
                    name.as_str(),
                    "tag"
                        | "rename_all"
                        | "untagged"
                        | "deny_unknown_fields"
                        | "default"
                        | "skip"
                        | "rename"
                        | "skip_serializing_if"
                        | "deserialize_with"
                        | "serialize_with"
                        | "with"
                        | "try_from"
                        | "flatten"
                ),
                "{name}"
            );
            assert!(result.insert(name, value).is_none());
        }
    }
    result
}

fn reference(name: &str) -> Value {
    json!({"$ref":format!("#/$defs/{name}")})
}

fn shape(file: &str, ty: &Type) -> Value {
    let path = match ty {
        Type::Reference(r) => return shape(file, &r.elem),
        Type::Slice(s) => return json!({"type":"array","items":shape(file, &s.elem)}),
        Type::Array(a) => {
            let Expr::Lit(l) = &a.len else {
                panic!("expected literal length")
            };
            let Lit::Int(n) = &l.lit else {
                panic!("expected array length")
            };
            let n = n.base10_parse::<usize>().unwrap();
            return json!({"type":"array","minItems":n,"maxItems":n,"items":shape(file, &a.elem)});
        }
        Type::Tuple(t) => {
            let items = t.elems.iter().map(|t| shape(file, t)).collect::<Vec<_>>();
            return json!({"type":"array","prefixItems":items,"minItems":items.len(),"items":false});
        }
        Type::Path(p) => &p.path,
        _ => panic!("unsupported wire type"),
    };
    let segment = path.segments.last().unwrap();
    let name = segment.ident.to_string();
    let elem = || {
        let PathArguments::AngleBracketed(args) = &segment.arguments else {
            panic!("{name}")
        };
        let GenericArgument::Type(inner) = args.args.last().unwrap() else {
            panic!("{name}")
        };
        shape(file, inner)
    };
    match name.as_str() {
        "bool" => json!({"type":"boolean"}),
        "String" | "str" | "M" => json!({"type":"string"}),
        // Concrete parameters of TaskEntry, the stream rows and suite submissions.
        "Query" => reference("AssessmentQuery"),
        "P" => reference("Page"),
        "S" => reference("Manifest"),
        "Json" | "IgnoredAny" => json!(true),
        "Value" if path.segments.first().unwrap().ident == "serde_json" => json!(true),
        "Value" if file.starts_with("science") => reference("ScientificValue"),
        "Value" => json!(true),
        "Position" if file == "store/custody" => reference("StreamPosition"),
        "Resources" if file == "comparison" => reference("Costs"),
        "K" => reference("OpenTaskKey"),
        "A" | "SelectedArguments" => {
            json!({"type":"array","uniqueItems":true,"items":reference("Id")})
        }
        "Option" => json!({"anyOf":[elem(),{"type":"null"}]}),
        "Arc" | "Box" => elem(),
        "Vec" => json!({"type":"array","items":elem()}),
        "BTreeSet" => json!({"type":"array","items":elem(),"uniqueItems":true}),
        "BTreeMap" => {
            let PathArguments::AngleBracketed(args) = &segment.arguments else {
                unreachable!()
            };
            let GenericArgument::Type(key) = &args.args[0] else {
                unreachable!()
            };
            let mut map = json!({"type":"object","additionalProperties":elem()});
            let key = shape(file, key);
            if key != json!({"type":"string"}) {
                map["propertyNames"] = key;
            }
            map
        }
        "Range" => {
            json!({"type":"object","properties":{"start":elem(),"end":elem()},"required":["start","end"]})
        }
        _ => reference(&name),
    }
}

fn object(file: &str, fields: &Fields, defaults: bool) -> Value {
    let mut props = json!({});
    let mut required = vec![];
    for field in fields {
        let attrs = options(&field.attrs);
        if attrs.contains_key("skip") {
            continue;
        }
        let mut name = field.ident.as_ref().unwrap().to_string();
        if let Some(alias) = attrs.get("rename") {
            name.clone_from(alias)
        }
        let mut ty = shape(file, &field.ty);
        let optional = ty.get("anyOf").is_some();
        let decode = attrs.get("deserialize_with").map(String::as_str);
        match decode {
            Some("identity_field" | "decode_training_grant") => ty = ty["anyOf"][0].take(),
            Some("tokens") => {
                ty = json!({"type":"object","minProperties":1,"additionalProperties":reference("Hex")})
            }
            Some("unique_json::fields") => ty = json!({"type":"object"}),
            Some(
                "Option::deserialize"
                | "endpoints"
                | "Fraction::buffered"
                | "Fraction::optional"
                | "present_reports"
                | "crate::profile::unique_json::buffered"
                | "crate::profile::unique_json::named"
                | "crate::profile::unique_json::value",
            )
            | None => (),
            _ => panic!("unhandled decoder {decode:?}"),
        }
        if let Some(codec) = attrs.get("with") {
            ty = match codec.as_str() {
                "portable::octets" => reference("Hex"),
                "portable::json_data" => json!(true),
                other => panic!("unhandled codec {other}"),
            };
        }
        if !defaults
            && !attrs.contains_key("default")
            && !attrs.contains_key("skip_serializing_if")
            && (!optional || decode.is_some())
        {
            required.push(name.clone());
        }
        if let Some(default) = attrs.get("default") {
            match default.as_str() {
                "zero" => ty["default"] = json!(science::Fraction::ZERO),
                "always" => ty = json!({"default":true}),
                "default_byte_limit" => ty["default"] = json!(evaluation::default_byte_limit()),
                "" => (),
                _ => panic!("unknown default {default}"),
            }
        }
        props[name] = ty;
    }
    json!({"type":"object","properties":props,"required":required,"additionalProperties":false})
}

// The two vocabulary! declarations supply their exact wire tags before each variant.
type Vocabulary = (String, String, Vec<(String, Variant)>);
fn vocabulary(input: ParseStream<'_>) -> syn::Result<Vocabulary> {
    input.parse::<syn::Visibility>()?;
    input.parse::<Token![enum]>()?;
    let name = input.parse::<Ident>()?;
    input.parse::<Token![,]>()?;
    let tag = input.parse::<LitStr>()?;
    input.parse::<Token![,]>()?;
    input.parse::<Ident>()?;
    input.parse::<Token![;]>()?;
    let mut variants = vec![];
    while !input.is_empty() {
        let key = input.parse::<LitStr>()?;
        input.parse::<Token![=>]>()?;
        variants.push((key.value(), input.parse()?));
        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }
    Ok((name.to_string(), tag.value(), variants))
}

fn snake(s: &str) -> String {
    let mut name = String::new();
    for c in s.chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

fn variants(
    file: &str,
    defs: &Value,
    variants: Vec<(String, Variant)>,
    tag: Option<&str>,
    untagged: bool,
) -> Value {
    let mut cases = vec![];
    for (name, variant) in variants {
        let mut attrs = options(&variant.attrs);
        let name = attrs.remove("rename").unwrap_or(name);
        assert!(attrs.is_empty());
        let mut body = match &variant.fields {
            Fields::Unit if untagged => json!({"type":"null"}),
            Fields::Unnamed(f) => {
                assert_eq!(f.unnamed.len(), 1);
                if name == "Diagnostic" {
                    reference("Diagnostic")
                } else if matches!(&f.unnamed[0].ty, Type::Tuple(t) if t.elems.is_empty()) {
                    json!({"type":"null"})
                } else {
                    shape(file, &f.unnamed[0].ty)
                }
            }
            fields => object(file, fields, false),
        };
        if let Some(key) = tag {
            // Internally tagged newtype variants share the nested object's fields.
            if let Some(path) = body["$ref"].as_str().map(str::to_owned) {
                body = defs[path.strip_prefix("#/$defs/").unwrap()].clone();
                assert!(!body.is_null(), "missing inner object {path}");
            }
            let mut add = |item: &mut Value| {
                item["properties"][key] = json!({"const":name});
                item["required"].as_array_mut().unwrap().push(json!(key));
                cases.push(item.take());
            };
            if let Some(inner) = body.get_mut("oneOf").and_then(Value::as_array_mut) {
                inner.iter_mut().for_each(add);
            } else {
                add(&mut body)
            }
        } else if untagged {
            cases.push(body);
        } else if matches!(variant.fields, Fields::Unit) {
            cases.push(json!({"const":name}));
        } else {
            cases.push(json!({"type":"object","properties":{(name.clone()):body},
                "required":[name],"additionalProperties":false}));
        }
    }
    json!({"oneOf":cases})
}

fn policies(defs: &mut Value) {
    // The evaluator decodes rules inside signed_tests. Extract that exact
    // declaration without promoting a local decoding type to a public API.
    let file = syn::parse_file(&std::fs::read_to_string("src/evaluation.rs").unwrap()).unwrap();
    let rule = file
        .items
        .iter()
        .find_map(|item| {
            let Item::Impl(block) = item else { return None };
            block.items.iter().find_map(|item| {
                let syn::ImplItem::Fn(method) = item else {
                    return None;
                };
                if method.sig.ident != "signed_tests" {
                    return None;
                }
                method.block.stmts.iter().find_map(|stmt| match stmt {
                    syn::Stmt::Item(Item::Struct(s)) if s.ident == "Rule" => Some(s),
                    _ => None,
                })
            })
        })
        .unwrap();
    assert!(options(&rule.attrs).contains_key("deny_unknown_fields"));
    let mut body = object("evaluation", &rule.fields, false);
    body["properties"]["polarity"]["enum"] = json!(["pro", "con"]);
    body["properties"]["scientific"]["minItems"] = json!(1);
    defs["SignedTestRule"] = body;

    // Policy fields are read lazily by different evaluators. A writer may
    // include extensions, but only the selected interfaces grant authority.
    let keys = shape(
        "evaluation",
        &syn::parse_quote!(BTreeMap<String, BTreeSet<PublicKey>>),
    );
    defs["PolicyFields"] = json!({"type":"object","properties":{
        "keys":keys, "foreign_calibration_keys":keys,
        "input_correction_keys":shape("evaluation",&syn::parse_quote!(BTreeMap<String,BTreeMap<Id,BTreeSet<PublicKey>>>)),
        "rules":{"type":"object","additionalProperties":reference("SignedTestRule")},
        "source_required_for":{"type":"array","uniqueItems":true,"items":{"type":"string","pattern":"\\S"}},
        "science_limits":reference("ScienceLimits"),
        "require_source_bytes":{"type":"boolean","default":false},
        "require_audit":{"type":"boolean","default":false},
        "require_execution":{"type":"boolean","default":false},
        "max_age":reference("u64"),
        "required_sources":{"type":"array","minItems":1,"items":{"type":"string"}},
        "acquisition_basis":{"const":"admitted-custody"}
    }});
    defs["Policy"] = json!({"allOf":[reference("Document"),{"properties":{
        "kind":{"const":Kind::Policy},"scope":{"const":"research-policy"},"fields":reference("PolicyFields")
    }}]});
    defs["SignedTestPolicy"] = json!({"allOf":[reference("Policy"),{"properties":{
        "fields":{"required":["rules","keys"],"properties":{"rules":{"minProperties":1}}}
    }}]});
    for (name, kind, props) in [
        (
            "SignedTestClaim",
            Kind::Claim,
            json!({"predicate":{"type":"string"}}),
        ),
        (
            "SignedTestArgument",
            Kind::Argument,
            json!({"method":{"const":"signed-tests"},"rule":{"type":"string"}}),
        ),
        (
            "SignedTestAssessment",
            Kind::Assessment,
            json!({"test":{"type":"string"},"rule":{"type":"string"},"status":reference("Status")}),
        ),
    ] {
        let mut required = props.as_object().unwrap().keys().collect::<Vec<_>>();
        required.sort_unstable();
        defs[name] = json!({"allOf":[reference("Document"),{"properties":{
            "kind":{"const":kind},"fields":{"properties":props,"required":required}
        }}]});
    }
}

pub fn generate(kinds: &BTreeMap<u64, Kind>, caps: &Value) -> (Value, Value) {
    let mut defs = json!({
        "Id":{"type":"string","pattern":"^1:[01]:[0-9a-f]{64}$"},
        "PublicKey":{"type":"string","pattern":"^[0-9a-f]{64}$"},
        "Hex":{"type":"string","pattern":"^([0-9a-f]{2})*$"},
        "Kind":{"enum":kinds.values().collect::<Vec<_>>()},
        "Fraction":{"oneOf":[{"type":"number"},{"type":"array","minItems":2,"items":false,"prefixItems":[reference("i128"),{"$ref":"#/$defs/i128","minimum":1}]}]},
        "Pages":{"type":"object","propertyNames":reference("Id"),"additionalProperties":reference("Page")},
        "Entry":{"type":"array","prefixItems":[{"type":"string"},reference("Id")],"minItems":2,"items":false},
        "OpenTasks":{"type":"array","items":reference("TaskEntry")},
        "Costs":{"type":"object","additionalProperties":reference("u64")},
        "RecordCursor":{"type":"string","pattern":"^1:1:[0-9a-f]{64}/1:0:[0-9a-f]{64}$"},
        "Diagnostic":{"type":"object","propertyNames":{"not":{"enum":["score","hull","physical","notice","condition","result","conditional_result","report","reports","training_target","training_targets","calculation"]}}},
    });
    macro_rules! integers {
        ($($ty:ty),*) => { $(defs[stringify!($ty)] = json!({"type":"integer","minimum":<$ty>::MIN,"maximum":<$ty>::MAX});)* };
    }
    integers!(u8, u32, u64, usize, i8, i64, i128);
    let mut order = json!({});
    for (file, selected) in [
        ("profile", "Link Document TrainingGrant Access"),
        ("store", "Closure ArchiveError UnscannedRecords"),
        ("cli/projection", "ProjectionError"),
        ("store/custody/tree", "Page"),
        ("store/custody", "Member Head Position"),
        ("store/inventory", "Manifest"),
        ("store/exchange", "Packet WireBundle"),
        (
            "store/exchange/page",
            "ExchangePage ExchangeProgress ExchangeImportStatus ExchangeCursorMismatch",
        ),
        ("store/exchange/member", "MemberProof"),
        ("store/exchange/stream", "Header Witness StreamRow"),
        ("evaluation/query", "AssessmentQuery"),
        (
            "evaluation",
            "Status Standing Check Receipt NoticeSearch AssessmentCoverage AssessmentReport",
        ),
        ("evaluation/coverage_session", "NoticeScanWork"),
        ("evaluation/open_tasks", "TaskEntry OpenTaskKey"),
        (
            "evaluation/argument_evidence",
            "WarrantBasis SourceUse ArgumentEvidence",
        ),
        (
            "evaluation/replay",
            "AssessmentScope ReceiptReplay Reassessment",
        ),
        (
            "evaluation/question",
            "QuestionCoverageReason QuestionView AssessmentStatus QuestionRecord ReadStatus",
        ),
        ("evaluation/impact", "Impact"),
        ("evaluation/reviewed_warrant", "WarrantReview"),
        ("science/report", "Report"),
        ("evaluation/branch", "MeasurementInterval ReceiptBranch"),
        (
            "science/policy",
            "WasmGrant MachineUse WasmUse ScienceLimits",
        ),
        ("science", "Value Calculation"),
        ("science/source", "SourceRead"),
        ("science/selector", "Scope"),
        ("science/synthesis", "Synthesis Judgment"),
        ("science/term", "Constructors"),
        ("science/evaluator", "Equation Equations"),
        ("science/relation", "Relation Operand RelationMatch"),
        (
            "science/evidence",
            "EmbeddingTest Identities Comparison Boundary Position Projection Test RecordInput Ranges",
        ),
        ("science/program", "Body Binary Op"),
        ("science/definition", "Definition"),
        ("execution", "ExecutionEvidence ReadbackAttestation Failure"),
        ("investigation", "ProposalRequest GeneratedPlans"),
        ("comparison", "Comparison Study Observation TrialRejection"),
        ("conformance/witnesses", "ExpectedNotice ExpectedReview"),
        (
            "conformance",
            "Case RequiredCheck ExpectedArgument ExpectedEvidence CaseReceipt FamilyScore Grade",
        ),
        (
            "review",
            "ReviewRequest Case Purpose ReviewStanding Review ReviewRow Rejection RejectionCode",
        ),
    ] {
        let src = std::fs::read_to_string(format!("src/{file}.rs")).unwrap();
        let mut items = syn::parse_file(&src).unwrap().items;
        for item in &mut items {
            if let Item::Macro(m) = item
                && m.mac.path.segments.last().unwrap().ident == "exact_enum"
            {
                *item = syn::parse2(m.mac.tokens.clone()).unwrap();
            }
        }
        for ident in selected.split_whitespace() {
            let name = match (file, ident) {
                ("store/custody", "Position") => "StreamPosition",
                ("conformance", "Case") => "SuiteCase",
                ("comparison", "Comparison") => "ComparisonRequest",
                ("execution", "Failure") => "ExecutionFailure",
                ("science", "Value") => "ScientificValue",
                ("science/selector", "Scope") => "SelectorScope",
                _ => ident,
            };
            let mut body = items
                .iter()
                .find_map(|item| match item {
                    Item::Struct(s) if s.ident == ident => {
                        let attrs = options(&s.attrs);
                        if let Fields::Unnamed(f) = &s.fields {
                            return Some(shape(file, &f.unnamed[0].ty));
                        }
                        if matches!(ident, "Head" | "Manifest" | "Member" | "Position") {
                            order[name] = json!(
                                s.fields
                                    .iter()
                                    .map(|f| f.ident.as_ref().unwrap().to_string())
                                    .collect::<Vec<_>>()
                            );
                        }
                        let mut obj = object(file, &s.fields, attrs.contains_key("default"));
                        // Canonical output retains null Options unless explicitly skipped.
                        // An input query may omit defaults, a saved query never does.
                        if matches!(
                            name,
                            "Receipt"
                                | "ArgumentEvidence"
                                | "Calculation"
                                | "NoticeSearch"
                                | "AssessmentQuery"
                        ) {
                            let mandatory = s
                                .fields
                                .iter()
                                .filter(|f| {
                                    let attrs = options(&f.attrs);
                                    !attrs.contains_key("skip_serializing_if")
                                        && !attrs.contains_key("skip")
                                })
                                .map(|f| f.ident.as_ref().unwrap().to_string())
                                .collect::<Vec<_>>();
                            if name == "AssessmentQuery" {
                                defs["SavedQuery"] =
                                    json!({"$ref":"#/$defs/AssessmentQuery","required":mandatory});
                            } else {
                                obj["required"] = json!(mandatory);
                            }
                        }
                        Some(obj)
                    }
                    Item::Enum(e) if e.ident == ident => {
                        let attrs = options(&e.attrs);
                        let cases = e
                            .variants
                            .iter()
                            .map(|v| {
                                let mut tag = v.ident.to_string();
                                if let Some(case) = attrs.get("rename_all") {
                                    assert_eq!(case, "snake_case");
                                    tag = snake(&tag);
                                }
                                (tag, v.clone())
                            })
                            .collect();
                        Some(variants(
                            file,
                            &defs,
                            cases,
                            attrs.get("tag").map(String::as_str),
                            attrs.contains_key("untagged"),
                        ))
                    }
                    Item::Macro(m) if m.mac.path.is_ident("vocabulary") => {
                        let (key, tag, cases) = m.mac.parse_body_with(vocabulary).unwrap();
                        (key == ident).then(|| variants(file, &defs, cases, Some(&tag), false))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {file}::{ident}"));
            if name == "AssessmentQuery" {
                for key in ["previous_receipts", "required_notices"] {
                    body["properties"][key]["uniqueItems"] = json!(true);
                }
                body["properties"]["budget"]["maximum"] = json!(evaluation::MAX_EVALUATION_STEPS);
                body["properties"]["byte_limit"]["maximum"] =
                    json!(evaluation::MAX_EVALUATION_BYTE_LIMIT);
            }
            assert!(defs.get(name).is_none());
            defs[name] = body;
        }
    }
    for (name, entry) in [
        ("Cases", "SuiteCase"),
        ("SuiteKey", "ExpectedEvidence"),
        ("Submissions", "CaseReceipt"),
    ] {
        defs[name] =
            json!({"type":"object","minProperties":1,"additionalProperties":reference(entry)});
    }
    // The CLI adds the checked suite identity to the public library grade.
    let mut report = defs["Grade"].clone();
    report["properties"]["suite_id"] = reference("Id");
    report["properties"]["mode"] = json!({"const":"receipts"});
    report["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("suite_id"), json!("mode")]);
    defs["GradeReport"] = report;
    let exchange = &caps["exchange"];
    defs["Header"]["properties"]["format"] = json!({"const":exchange["stream"]["format"]});
    defs["ExchangePage"]["properties"]["format"] = json!({"const":exchange["page"]["format"]});
    defs["ExchangePage"]["properties"]["examined"]["maximum"] = exchange["page"]["members"].clone();
    defs["MemberProof"]["properties"]["version"] = json!({"const":exchange["member"]["version"]});
    let members = &mut defs["MemberProof"]["properties"]["members"];
    members["minItems"] = json!(1);
    members["maxItems"] = exchange["custody"]["members"].clone();
    members["uniqueItems"] = json!(true);
    defs["Manifest"]["properties"]["parents"]["maxItems"] = exchange["parents"].clone();
    defs["Packet"]["properties"]["hex"] = reference("Hex");
    defs["Access"]["properties"]["version"] = json!({"const":1});
    for (object, key) in [
        ("Document", "subject"),
        ("Document", "scope"),
        ("Link", "role"),
        ("Manifest", "source"),
    ] {
        defs[object]["properties"][key]["minLength"] = json!(1);
    }
    defs["Document"]["properties"]["inputs"]["uniqueItems"] = json!(true);
    defs["Study"]["properties"]["observations"]["items"] = reference("Observation");
    defs["ProposalRequest"]["properties"]["limit"]["minimum"] = json!(1);
    defs["ProposalRequest"]["properties"]["limit"]["maximum"] = json!(science::MAX_ITEMS);
    policies(&mut defs);
    let ceilings = json!(science::ScienceLimits::CEILINGS);
    for (key, ty) in defs["ScienceLimits"]["properties"].as_object_mut().unwrap() {
        ty["default"] = caps["science"]["default_limits"][key].clone();
        ty["maximum"] = ceilings[key].clone();
    }
    for key in ["fuel", "pages"] {
        defs["WasmGrant"]["properties"][key]["maximum"] =
            caps["science"]["wasm"]["max_grant"][key].clone();
    }
    defs["WasmGrant"]["properties"]["pages"]["minimum"] = json!(1);
    (
        json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":defs}),
        order,
    )
}
