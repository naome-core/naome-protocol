//! Generate structural JSON Schema for the wire declarations, not the engine's
//! internal types. Admission, canonical bytes and dependent types live in rules.
#[path = "cli.rs"]
mod cli;
#[path = "navigation.rs"]
mod navigation;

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
                        | "expecting"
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
        "Decimal" if file == "store/search/query" => json!({"type":"number"}),
        "String" | "str" | "M" | "PathBuf" => json!({"type":"string"}),
        // Concrete parameters of TaskEntry and suite submissions.
        "Query" | "QueryInput" => reference("AssessmentQuery"),
        "Value"
            if file.starts_with("science")
                && path.segments.first().unwrap().ident != "serde_json" =>
        {
            reference("ScientificValue")
        }
        "Json" | "IgnoredAny" | "Value" => json!(true),
        "Position" if matches!(file, "store/custody" | "cli/custody") => {
            reference("StreamPosition")
        }
        "K" => reference("OpenTaskKey"),
        "A" | "SelectedArguments" | "IdSet" => {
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
            json!({"type":"object","additionalProperties":false,
                "properties":{"start":elem(),"end":elem()},"required":["start","end"]})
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
            Some("present_field") => ty = ty["anyOf"][0].take(),
            Some("tokens") => {
                ty = json!({"type":"object","minProperties":1,"additionalProperties":reference("Hex")})
            }
            Some("unique_json::fields") => ty = json!({"type":"object"}),
            Some(
                "Option::deserialize"
                | "index_range"
                | "endpoints"
                | "Fraction::buffered"
                | "Fraction::optional"
                | "classifications"
                | "present_reports"
                | "unique_json::buffered"
                | "unique_json::named"
                | "unique_json::set"
                | "unique_json::sets"
                | "unique_json::value",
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
                "default_budget" | "default_byte_limit" | "default_limit"
                    if file == "store/search/query" =>
                {
                    // Fill these properties from search capabilities below.
                }
                "default_byte_limit" => ty["default"] = json!(evaluation::default_byte_limit()),
                "" => (),
                _ => panic!("unknown default {default}"),
            }
        }
        props[name] = ty;
    }
    json!({"type":"object","properties":props,"required":required,"additionalProperties":false})
}

// The vocabulary! declarations supply their exact wire tags before each variant.
type Vocabulary = (String, Option<String>, Vec<(String, Variant)>);
fn vocabulary(input: ParseStream<'_>) -> syn::Result<Vocabulary> {
    input.parse::<syn::Visibility>()?;
    input.parse::<Token![enum]>()?;
    let name = input.parse::<Ident>()?;
    input.parse::<Token![,]>()?;
    let tag = if input.peek(LitStr) {
        let field = input.parse::<LitStr>()?;
        input.parse::<Token![,]>()?;
        Some(field.value())
    } else {
        input.parse::<syn::Visibility>()?;
        None
    };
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
    Ok((name.to_string(), tag, variants))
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

/// Read a generated discriminator with one or several accepted names.
pub fn labels(tag: &Value) -> &[Value] {
    match tag.get("enum") {
        Some(names) => names.as_array().unwrap(),
        None => std::slice::from_ref(tag.get("const").unwrap()),
    }
}

fn variants(
    file: &str,
    defs: &Value,
    variants: Vec<(String, Variant)>,
    tag: Option<&str>,
    untagged: bool,
) -> Value {
    let mut cases = vec![];
    let mut tagged: Vec<(Value, Vec<String>)> = vec![];
    for (name, variant) in variants {
        let mut attrs = options(&variant.attrs);
        if attrs.contains_key("skip") {
            continue;
        }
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
            // Share only identical payloads. Different field constraints, including
            // the inner discriminator of a nested union, keep separate branches.
            let mut add = |item: &mut Value| {
                assert!(item["properties"].get(key).is_none());
                if let Some((_, names)) = tagged.iter_mut().find(|(body, _)| body == item) {
                    assert!(!names.contains(&name));
                    names.push(name.clone());
                } else {
                    tagged.push((item.take(), vec![name.clone()]));
                }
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
    if let Some(key) = tag {
        for (mut item, names) in tagged {
            item["properties"][key] = match names.as_slice() {
                [name] => json!({"const":name}),
                _ => json!({"enum":names}),
            };
            item["required"].as_array_mut().unwrap().push(json!(key));
            cases.push(item);
        }
    }
    // Unit variants form an enumeration. Keep mixed alternatives explicit.
    if cases.iter().all(|case| case["const"].is_string()) {
        let names = cases.iter().map(|case| &case["const"]).collect::<Vec<_>>();
        assert!(
            names
                .iter()
                .enumerate()
                .all(|(i, name)| !names[..i].contains(name))
        );
        json!({"enum":names})
    } else {
        json!({"oneOf":cases})
    }
}

/// Share wire shapes only after applying field-specific limits and defaults.
fn share_shapes(defs: &mut Value, owners: &mut BTreeMap<&'static str, &'static str>) {
    let common = [
        ("encoding", "IdList", syn::parse_quote!(Vec<Id>)),
        ("encoding", "IdSet", syn::parse_quote!(IdSet)),
        ("encoding", "StringList", syn::parse_quote!(Vec<String>)),
        ("encoding", "StringSet", syn::parse_quote!(BTreeSet<String>)),
        ("encoding", "IndexList", syn::parse_quote!(Vec<usize>)),
        ("encoding", "NullableId", syn::parse_quote!(Option<Id>)),
        (
            "encoding",
            "NullableString",
            syn::parse_quote!(Option<String>),
        ),
        ("encoding", "NullableSize", syn::parse_quote!(Option<usize>)),
        (
            "evidence",
            "NullableStanding",
            syn::parse_quote!(Option<Standing>),
        ),
        (
            "science",
            "NullableComparison",
            syn::parse_quote!(Option<Comparison>),
        ),
    ]
    .map(|(owner, name, ty)| {
        assert!(owners.insert(name, owner).is_none());
        (name, shape("", &ty))
    });
    fn replace(node: &mut Value, common: &[(&str, Value)]) {
        if let Some((name, _)) = common.iter().find(|(_, rule)| node == rule) {
            *node = reference(name);
        } else if let Some(map) = node.as_object_mut() {
            for (key, child) in map {
                if !matches!(key.as_str(), "default" | "const" | "enum") {
                    replace(child, common);
                }
            }
        } else if let Some(items) = node.as_array_mut() {
            items.iter_mut().for_each(|item| replace(item, common));
        }
    }
    replace(defs, &common);
    for (name, rule) in common {
        assert!(defs.get(name).is_none());
        defs[name] = rule;
    }
}

fn policies(defs: &mut Value) {
    defs["SignedTestRule"]["properties"]["polarity"]["enum"] = json!(["pro", "con"]);
    defs["SignedTestRule"]["properties"]["scientific"]["minItems"] = json!(1);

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
        "require_all_imports":{"type":"boolean","default":false},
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

pub fn generate(
    kinds: &BTreeMap<u64, Kind>,
    caps: &Value,
    modules: &mut BTreeMap<String, Value>,
) -> (Value, Value) {
    let mut owners = BTreeMap::new();
    let mut defs = json!({
        "Id":{"type":"string","pattern":"^1:[01]:[0-9a-f]{64}$"},
        "PublicKey":{"type":"string","pattern":format!("^[0-9a-f]{{{}}}$", 2 * naome_protocol::profile::PublicKey::BYTE_LEN)},
        "Hex":{"type":"string","pattern":"^([0-9a-f]{2})*$"},
        "Kind":{"enum":kinds.values().collect::<Vec<_>>()},
        "Fraction":{"oneOf":[{"type":"number"},{"type":"array","minItems":2,"items":false,"prefixItems":[reference("i128"),{"$ref":"#/$defs/i128","minimum":1}]}]},
        "Entry":{"type":"array","prefixItems":[{"type":"string"},reference("Id")],"minItems":2,"items":false},
        "OpenTasks":{"type":"array","items":reference("TaskEntry")},
        "Costs":{"type":"object","additionalProperties":reference("u64")},
        "RecordCursor":{"type":"string","pattern":"^r[A-Za-z0-9_-]{88}$"},
        "Diagnostic":{"type":"object","propertyNames":{"not":{"enum":evaluation::ReceiptBranch::RESERVED_FIELDS}}},
    });
    macro_rules! integers {
        ($($ty:ty),*) => { $(defs[stringify!($ty)] = json!({"type":"integer","minimum":<$ty>::MIN,"maximum":<$ty>::MAX});)* };
    }
    integers!(u8, u32, u64, usize, i8, i64, i128);
    let mut order = json!({});
    // Each exported declaration has one source file and one public module.
    for (owner, file, selected) in [
        ("encoding", "profile", "Link Document Access FieldPart"),
        (
            "archive",
            "store",
            "Closure DependencyGap ArchiveError InvalidScanBudget BlobDeposit ObjectAvailability ArchiveStatus WorkingSnapshot",
        ),
        ("cli", "store", "Page"),
        ("archive", "store/references", "HistoryEntry HistoryPage"),
        (
            "search",
            "store/search/query",
            "SearchQuery Filter LinkFilter Direction TextTest FieldFilter FieldTest JsonType NumberRange",
        ),
        ("search", "store/search/index", "SearchIndexReport"),
        (
            "search",
            "store/search",
            "SearchError SearchIndex SearchCandidates SearchStop SearchHit SearchPage LinkWitness",
        ),
        (
            "cli",
            "evaluation/query",
            "AssessmentLimitExceeded DuplicateQueryReference",
        ),
        ("cli", "cli", "Bootstrap WorkingArchive"),
        ("cli", "projection", "Projection"),
        (
            "cli",
            "cli/contract",
            "ArchiveAccess Effect Retry Operation FileRole ArchiveSelection CommandTree CommandInfo ConditionalOperation Argument ArgumentInfo ArgumentType",
        ),
        ("cli", "cli/session", "SessionRequest Progress"),
        ("cli", "cli/science", "ScienceAdmission"),
        ("cli", "science/policy", "Permissions"),
        (
            "cli",
            "cli/custody",
            "Input Locator StreamCapture StreamProgress VerificationRequest",
        ),
        (
            "cli",
            "cli/custody/import",
            "ImportProgress ImportFrame ImportOutcome QuarantineReason",
        ),
        ("cli", "cli/report", "Completion"),
        ("cli", "kit", "VectorResult Kit"),
        ("encoding", "wire", "DecodeLimit"),
        ("cli", "payload", "LinkedCapture CaptureFailure"),
        ("cli", "evaluation/inventory", "ArgumentGraph"),
        (
            "cli",
            "store/custody/review",
            "ReviewOpenReason ReviewOutcome Review",
        ),
        ("cli", "store/custody", "Admission"),
        ("cli", "store/custody/tree", "PageIo"),
        ("evidence", "store", "UnscannedRecords"),
        ("assessment", "cli/projection", "ProjectionError"),
        (
            "assessment",
            "projection",
            "DisclosureSelection DisclosureField DisclosureSource Preservation",
        ),
        (
            "cli",
            "cli/error",
            "CommandFailure NextAction ArgumentIssue JsonIssue RecoveryRequest RequestFailure",
        ),
        (
            "conformance",
            "conformance",
            "SuiteLimit SuiteDocument SuiteFailure",
        ),
        ("archive", "store/custody/tree", "Page"),
        (
            "archive",
            "store/custody",
            "Member Head Position ImportBatchReport",
        ),
        ("archive", "store/inventory", "Manifest MemberPage"),
        (
            "archive",
            "store/custody/verify",
            "VerificationPage VerificationPosition VerifiedMember",
        ),
        (
            "archive",
            "store/portable",
            "ArchiveFailure ArchiveInput ArchiveLimits ArchiveReport",
        ),
        ("evidence", "evaluation/query", "AssessmentQuery"),
        (
            "assessment",
            "evaluation",
            "SignedTestRule Receipt AssessmentReport",
        ),
        (
            "evidence",
            "evaluation",
            "Status Standing Check NoticeSearch AssessmentCoverage",
        ),
        ("evidence", "evaluation/coverage_session", "NoticeScanWork"),
        ("evidence", "evaluation/open_tasks", "TaskEntry OpenTaskKey"),
        (
            "evidence",
            "evaluation/argument_evidence",
            "WarrantBasis SourceUse",
        ),
        (
            "science",
            "evaluation/argument_evidence",
            "ArgumentEvidence",
        ),
        (
            "assessment",
            "evaluation/replay",
            "AssessmentScope ReceiptReplay Reassessment",
        ),
        (
            "assessment",
            "evaluation/question",
            "QuestionCoverageReason QuestionView AssessmentStatus QuestionRecord ReadStatus",
        ),
        ("corrections", "evaluation/impact", "Impact"),
        ("evidence", "evaluation/reviewed_warrant", "WarrantReview"),
        ("science", "science/report", "Report"),
        (
            "assessment",
            "evaluation/branch",
            "MeasurementInterval ReceiptBranch",
        ),
        (
            "science",
            "science/policy",
            "WasmGrant MachineUse WasmUse ScienceLimits",
        ),
        ("science", "science", "Value Calculation"),
        ("science", "science/source", "SourceRead"),
        ("corrections", "science/selector", "Scope"),
        ("science", "science/synthesis", "Synthesis Judgment"),
        ("science", "science/term", "Constructors"),
        ("science", "science/evaluator", "Equation Equations"),
        (
            "science",
            "science/relation",
            "Relation Operand RelationEndpoint RelationPath RelationMatch",
        ),
        (
            "science",
            "science/evidence",
            "EmbeddingTest Identities Comparison Boundary Position Projection Test RecordInput Ranges",
        ),
        ("science", "science/program", "Body Binary FoldArgs Op"),
        ("science", "science/definition", "Checker Definition"),
        (
            "science",
            "execution",
            "ExecutionEvidence ReadbackAttestation Failure",
        ),
        ("science", "investigation", "ProposalRequest GeneratedPlans"),
        (
            "science",
            "investigation/workflow",
            "Adoption Allocation ResearchEvent ResearchResult ResearchState ResearchStep ResearchTrace",
        ),
        (
            "science",
            "comparison",
            "Comparison Study Observation TrialRejection",
        ),
        (
            "conformance",
            "conformance/witnesses",
            "ExpectedNotice ExpectedReview",
        ),
        (
            "conformance",
            "conformance",
            "Case RequiredCheck ExpectedArgument ExpectedEvidence CaseReceipt FamilyScore Grade Verdict EvidenceFailure",
        ),
        (
            "science",
            "review",
            "ReviewRequest Commitment Case OriginExpectation ReviewStanding Review ReviewRow PartitionWitness Rejection RejectionCode",
        ),
    ] {
        let src = std::fs::read_to_string(format!("src/{file}.rs")).unwrap();
        let mut items = syn::parse_file(&src).unwrap().items;
        for item in &mut items {
            if let Item::Macro(m) = item
                && ["exact_enum", "json_object", "failures"]
                    .iter()
                    .any(|name| m.mac.path.segments.last().unwrap().ident == *name)
            {
                *item = syn::parse2(m.mac.tokens.clone()).unwrap();
            }
        }
        for ident in selected.split_whitespace() {
            let name = match (file, ident) {
                ("store", "Page") => "RecordPage",
                ("projection", "Projection") => "DisclosureReport",
                ("cli/custody", "Input") => "CustodyInput",
                ("cli/custody", "Locator") => "CustodySource",
                ("cli/session", "Progress") => "SessionProgress",
                ("store/custody/review", "Review") => "CustodyReview",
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
                    Item::Type(t) if t.ident == ident => Some(shape(file, &t.ty)),
                    Item::Struct(s) if s.ident == ident => {
                        let attrs = options(&s.attrs);
                        if let Fields::Unnamed(f) = &s.fields {
                            return Some(shape(file, &f.unnamed[0].ty));
                        }
                        if ident == "Impact" {
                            let mut fields = s.fields.clone();
                            let Fields::Named(ref mut output) = fields else {
                                unreachable!()
                            };
                            let report = items
                                .iter()
                                .find_map(|item| match item {
                                    Item::Struct(t) if t.ident == "ImpactReport" => Some(&t.fields),
                                    _ => None,
                                })
                                .unwrap();
                            let mut extra = report.iter();
                            let trace = extra.next().unwrap();
                            assert!(options(&trace.attrs).contains_key("flatten"));
                            output.named.extend(extra.cloned());
                            return Some(object(file, &fields, false));
                        }
                        let names = || {
                            s.fields
                                .iter()
                                .map(|f| f.ident.as_ref().unwrap().to_string())
                                .collect::<Vec<_>>()
                        };
                        match (file, ident) {
                            ("evaluation/query", "AssessmentQuery") => {
                                // A stored query includes every default in declaration order.
                                defs["SavedQuery"] =
                                    json!({"$ref":"#/$defs/AssessmentQuery","required":names()});
                            }
                            (
                                "store/custody" | "store/inventory",
                                "Head" | "Manifest" | "Member" | "Position",
                            ) => order[name] = json!(names()),
                            _ => {}
                        }
                        Some(object(file, &s.fields, attrs.contains_key("default")))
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
                        (key == ident).then(|| variants(file, &defs, cases, tag.as_deref(), false))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {file}::{ident}"));
            if name == "Access" {
                body["properties"]["version"] = json!({"const":1});
                body["properties"]["purposes"]["items"]["not"] = json!({"const":"train"});
            }
            if name == "AssessmentQuery" {
                for key in ["previous_receipts", "required_notices"] {
                    body["properties"][key]["uniqueItems"] = json!(true);
                }
                body["properties"]["budget"]["maximum"] = json!(evaluation::MAX_EVALUATION_STEPS);
                body["properties"]["byte_limit"]["maximum"] =
                    json!(evaluation::MAX_EVALUATION_BYTE_LIMIT);
            }
            owners.insert(name, owner);
            assert!(defs.get(name).is_none());
            defs[name] = body;
        }
    }
    // RecoveryRequest is inlined in each tagged failure, never sent on its own.
    defs.as_object_mut()
        .unwrap()
        .remove("RecoveryRequest")
        .unwrap();
    owners.remove("RecoveryRequest").unwrap();
    cli::messages(&mut defs, &mut owners, caps);
    // Grading validates verdict labels after checking the suite inventory.
    defs["ExpectedEvidence"]["properties"]["verdict"] = reference("Verdict");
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
    report["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("suite_id"));
    defs["GradeReport"] = report;
    owners.insert("SearchCursor", "search");
    defs["SearchCursor"] = json!({"type":"string","pattern":"^s[A-Za-z0-9_-]{88}$"});
    owners.insert("MemberCursor", "archive");
    defs["MemberCursor"] = json!({"type":"string","pattern":"^m[A-Za-z0-9_-]{88}$"});
    let limits = &caps["search"];
    for (name, maximum) in [
        ("budget", "max_steps"),
        ("byte_limit", "max_read_bytes"),
        ("limit", "max_hits"),
    ] {
        defs["SearchQuery"]["properties"][name] = json!({
            "type":"integer","minimum":1,"maximum":limits[maximum],
            "default":limits[format!("default_{name}")]
        });
    }
    for kind in ["FieldFilter", "DisclosureField"] {
        let path = &mut defs[kind]["properties"]["path"];
        path["prefixItems"] = json!([{"type":"string"}]);
        path["minItems"] = json!(1);
        path["maxItems"] = caps["wire_limits"]["research_json_depth"].clone();
    }
    let fields = &mut defs["DisclosureSelection"]["properties"]["fields"];
    fields["minProperties"] = json!(1);
    fields["maxProperties"] = json!(science::MAX_ITEMS);
    defs["LinkFilter"]["properties"]["role"]["minLength"] = json!(1);
    defs["NumberRange"]["anyOf"] = json!([
        {"required":["min"],"properties":{"min":{"type":"number"}}},
        {"required":["max"],"properties":{"max":{"type":"number"}}}
    ]);
    defs["SearchPage"]["properties"]["hits"]["maxItems"] = limits["max_hits"].clone();
    let archive = &caps["archive"];
    let custody = &archive["custody"];
    let members = &mut defs["VerificationRequest"]["properties"]["members"];
    members["minItems"] = json!(1);
    members["maxItems"] = custody["verify_request"].clone();
    defs["MemberPage"]["properties"]["ids"]["maxItems"] = custody["inventory_page"].clone();
    for key in ["verified", "unavailable"] {
        defs["VerificationPage"]["properties"][key]["maxItems"] = custody["verify_page"].clone();
    }
    for (name, key) in [("Manifest", "parents"), ("Head", "origins")] {
        defs[name]["properties"][key]["maxItems"] = archive["parents"].clone();
    }
    for key in ["delta", "unresolved"] {
        defs["Head"]["properties"][key]["maxItems"] = archive["custody"]["members"].clone();
    }
    let runs = &caps["science"]["execution_evidence"];
    let statuses = [&runs["with_output"], &runs["without_execution"]]
        .into_iter()
        .chain(runs["trace_only"].as_array().unwrap())
        .collect::<Vec<_>>();
    defs["ExecutionEvidence"]["properties"]["execution"] = json!({"enum":statuses});
    defs["ArchiveReport"]["properties"]["next_action"] = json!({"enum":archive["next_actions"]});
    defs["ArchiveReport"]["properties"]["gaps"]["additionalProperties"] =
        json!({"enum":archive["gap_reasons"]});
    defs["ArchiveReport"]["properties"]["gaps"]["maxProperties"] =
        archive["custody"]["members"].clone();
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
    share_shapes(&mut defs, &mut owners);
    modules.get_mut("cli").unwrap()["generated"]["navigation"] = navigation::generate(&defs);
    for (name, value) in defs.as_object().unwrap() {
        let owner = match name.as_str() {
            "Id" | "Hex" | "Kind" | "PublicKey" | "u8" | "u32" | "u64" | "usize" | "i8" | "i64"
            | "i128" => "encoding",
            "OpenTasks" | "RecordCursor" | "SavedQuery" => "evidence",
            "Entry" => "archive",
            "Policy"
            | "PolicyFields"
            | "Diagnostic"
            | "SignedTestPolicy"
            | "SignedTestClaim"
            | "SignedTestArgument"
            | "SignedTestAssessment" => "assessment",
            "Costs" | "Fraction" | "ProblemCode" => "science",
            "Cases" | "SuiteKey" | "Submissions" | "GradeReport" => "conformance",
            name => owners[name],
        };
        modules.get_mut(owner).unwrap()["schema"]["$defs"][name] = value.clone();
    }
    (
        json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":defs}),
        order,
    )
}
