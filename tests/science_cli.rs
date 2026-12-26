#![cfg(feature = "cli")]

use anyhow::Result;
use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

struct Client<'a> {
    root: &'a Path,
    db: &'a str,
}

impl Client<'_> {
    fn run(&self, args: &[&str], data: Value, success: bool) -> Result<Value> {
        let mut job = Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(self.root)
            .args(["--db", self.db])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if !data.is_null() {
            job.stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&data)?)?;
        }
        let result = job.wait_with_output()?;
        assert_eq!(result.status.success(), success, "{args:?}: {result:?}");
        Ok(serde_json::from_slice(if success {
            &result.stdout
        } else {
            &result.stderr
        })?)
    }
    fn call(&self, args: &[&str]) -> Result<Value> {
        self.run(args, Value::Null, true)
    }
    fn send(&self, reader: &Self, issued: &str, claim: &str) -> Result<()> {
        let mut after = None::<String>;
        loop {
            let path = format!(
                "{}-page-{}",
                self.db,
                after.as_deref().unwrap_or("first").replace(':', "-")
            );
            let mut args = vec!["export", issued, &path, "--limit", "8"];
            if let Some(cursor) = &after {
                args.extend(["--after", cursor]);
            }
            let page = self.call(&args)?;
            let import = ["import", &path, "--expected-head", issued];
            let first = reader.call(&import)?;
            assert_eq!(reader.call(&import)?["checkpoint"], first["checkpoint"]);
            if after.is_none() {
                assert_eq!(first["complete"], false);
                reader.run(&["show", issued, claim], Value::Null, false)?;
            }
            if page["complete"] == true {
                assert_eq!(first["complete"], true);
                break;
            }
            after = Some(page["continuation"].as_str().unwrap().to_owned());
        }
        Ok(())
    }

    fn blob(&self, file: &str, contents: &str) -> Result<String> {
        std::fs::write(self.root.join(file), contents)?;
        Ok(serde_json::from_value(
            self.call(&["blob", file])?["id"].clone(),
        )?)
    }

    fn put(
        &self,
        kind: &str,
        subject: &str,
        scope: &str,
        fields: Value,
        inputs: Vec<Value>,
    ) -> Result<String> {
        Ok(serde_json::from_value(self.run(
            &["put", "-"],
            json!({
                "kind":kind,"subject":subject,"scope":scope,"fields":fields,"inputs":inputs
            }),
            true,
        )?)?)
    }
}

fn edge(role: &str, target: &str, key: &str) -> Value {
    json!({"role":role,"target":target,"qualifier":key})
}

#[test]
fn post_build_units_and_median_travel_by_verified_pages_and_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let sender = Client {
        root,
        db: "sender.sqlite",
    };
    let reader = Client {
        root,
        db: "reader.sqlite",
    };
    let capabilities = sender.call(&["capabilities"])?;
    let scope = capabilities["science"]["scope"].as_str().unwrap();
    let role = capabilities["science"]["rule_role"].as_str().unwrap();
    let name = format!("Δ{}", root.file_name().unwrap().to_string_lossy());
    let owner = sender.blob("sender", "Instrument group")?;
    let protocol = sender.blob("protocol","One scale unit equals 7/3 reference units. The median of three readings must exceed 3 scale units.")?;
    let raw = sender.blob("readings", "2,9,6")?;
    let mut defs = Vec::new();
    let mut define = |body: Value, mut links: Vec<Value>| -> Result<String> {
        links.extend([
            edge("source-input", &protocol, ""),
            edge("responsible", &owner, ""),
        ]);
        let id = sender.put(
            "profile",
            &name,
            scope,
            json!({"version":"1","domain":"study","definition":body}),
            links,
        )?;
        defs.push(id.clone());
        Ok(id)
    };
    let dim = define(json!({"type":"base_dimension"}), vec![])?;
    let kind = define(
        json!({"type":"quantity"}),
        vec![edge("dimension", &dim, "")],
    )?;
    let unit = define(
        json!({"type":"unit","symbol":name,"factor":[7,3]}),
        vec![edge("quantity", &kind, "")],
    )?;
    // A three-input sorting network, with no built-in statistical operator.
    let method = define(
        json!({
        "type":"method","parameters":["x","y","z"],"steps":[
            {"op":"input","name":"x"},{"op":"input","name":"y"},{"op":"input","name":"z"},
            {"op":"greater","left":0,"right":1},
            {"op":"choose","condition":3,"yes":1,"no":0},
            {"op":"choose","condition":3,"yes":0,"no":1},
            {"op":"greater","left":5,"right":2},
            {"op":"choose","condition":6,"yes":2,"no":5},
            {"op":"greater","left":4,"right":7},
            {"op":"choose","condition":8,"yes":4,"no":7}
        ]}),
        vec![
            edge("parameter", &kind, "x"),
            edge("parameter", &kind, "y"),
            edge("parameter", &kind, "z"),
            edge("result-type", &kind, ""),
        ],
    )?;
    let threshold = |n| {
        json!({"type":"rule","parameters":["median"],"steps":[
            {"op":"input","name":"median"},{"op":"constant","value":[n,1]},
            {"op":"greater","left":0,"right":1}
        ]})
    };
    let parameters = vec![edge("parameter", &kind, "median"), edge("unit", &unit, "1")];
    let rule = define(threshold(3), parameters.clone())?;
    let mut inputs = vec![edge("method", &method, "")];
    for (param, n) in [("x", 2), ("y", 9), ("z", 6)] {
        let id = sender.put(
            "occurrence",
            &name,
            "study",
            json!({"value":[n,1]}),
            vec![edge("unit", &unit, ""), edge("source-input", &raw, param)],
        )?;
        inputs.push(edge("input", &id, param));
    }
    let median = sender.put("derivation", &name, "study", json!({}), inputs)?;
    let proposition = |client: &Client, rule: &str, text: &str, policy: &Value| -> Result<Value> {
        let mut links = vec![edge(role, rule, ""), edge("input", &median, "median")];
        let claim = client.put(
            "claim",
            &name,
            "study",
            json!({"predicate":"least-element","statement":text}),
            links.clone(),
        )?;
        links.push(edge("claim", &claim, ""));
        let arg = client.put(
            "argument",
            &name,
            "study",
            json!({"method":"defined-rule"}),
            links,
        )?;
        Ok(json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}))
    };
    let admit = ["science", "admit", "sender", "-"];
    let issuer = sender.run(&admit, json!(defs), true)?;
    let mut query = proposition(&sender, &rule, "中央値は3を超える", &issuer)?;
    let head = sender.call(&["snapshot", "study"])?;
    let head = head.as_str().unwrap();
    let report = sender.run(&["assess", head, "-"], query.clone(), true)?;
    assert_eq!(report["receipt"]["result"], "supported");
    let issued = sender.call(&["snapshot", "study", "--continue"])?;
    let issued = issued.as_str().unwrap();
    sender.send(&reader, issued, query["target"].as_str().unwrap())?;
    let replay = reader.call(&[
        "replay",
        report["id"].as_str().unwrap(),
        "--head",
        issued,
        "--require-match",
    ])?;
    assert_eq!(replay["replayed"], report["receipt"]);
    let select = ["science", "admit", "reader", "-"];
    let receiver = reader.run(&select, json!(defs), true)?;
    assert_ne!(receiver, issuer);
    let policy = receiver.as_str().unwrap();
    let remaining: Vec<_> = defs.iter().filter(|d| *d != &method).collect();
    let limited = reader.run(&select, json!(remaining), true)?;
    let local = reader.call(&["snapshot", "receiver", "--parent", issued])?;
    let local = local.as_str().unwrap();
    let calc = reader.call(&["science", "compute", local, policy, &median])?;
    assert_eq!(calc["value"]["value"], json!([14, 1]));
    let converted = reader.call(&[
        "science", "compute", local, policy, &median, "--unit", &unit,
    ])?;
    assert_eq!(converted["value"]["value"], json!([6, 1]));
    let failure = reader.run(
        &[
            "science",
            "compute",
            local,
            limited.as_str().unwrap(),
            &median,
        ],
        Value::Null,
        false,
    )?;
    assert_eq!(failure["code"], "unadmitted_definition");
    assert_eq!(failure["input"], method);
    query["policy"] = receiver;
    let rerun = reader.run(&["assess", local, "-"], query.clone(), true)?;
    assert_eq!(rerun["receipt"]["branches"], report["receipt"]["branches"]);
    query["policy"] = limited;
    let open = reader.run(&["assess", local, "-"], query, true)?;
    assert_eq!(open["receipt"]["result"], "unresolved");
    assert_eq!(
        open["receipt"]["open_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["key"]["code"] == "unadmitted_definition")
            .count(),
        1
    );

    // The receiver returns a stricter criterion on exactly the original data.
    let reviewer = reader.blob("reader", "Independent review group")?;
    let revision = reader.blob("revision", "The revised threshold is six scale units.")?;
    let mut links = parameters;
    links.extend([
        edge("previous-version", &rule, ""),
        edge("source-input", &revision, ""),
        edge("responsible", &reviewer, ""),
    ]);
    let revised = reader.put(
        "profile",
        &name,
        scope,
        json!({"version":"2","domain":"study","definition":threshold(6)}),
        links,
    )?;
    defs.retain(|d| d != &rule);
    defs.push(revised.clone());
    let selected = reader.run(&select, json!(defs), true)?;
    let mut proposal = proposition(
        &reader,
        &revised,
        "The median exceeds six units.",
        &selected,
    )?;
    let second = reader.call(&["snapshot", "receiver", "--continue"])?;
    let decision = reader.run(
        &["assess", second.as_str().unwrap(), "-"],
        proposal.clone(),
        true,
    )?;
    assert_eq!(decision["receipt"]["result"], "refuted");
    let returned = reader.call(&["snapshot", "receiver", "--continue"])?;
    let returned = returned.as_str().unwrap();
    reader.send(&sender, returned, proposal["target"].as_str().unwrap())?;
    proposal["policy"] = issuer;
    let pending = sender.run(&["assess", returned, "-"], proposal.clone(), true)?;
    assert_eq!(pending["receipt"]["result"], "unresolved");
    assert!(
        pending["receipt"]["open_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["key"]["code"] == "unadmitted_definition"
                && t["key"]["inputs"] == json!([revised]))
    );
    proposal["policy"] = sender.run(&admit, json!(defs), true)?;
    let accepted = sender.call(&["snapshot", "review", "--parent", returned])?;
    let checked = sender.run(&["assess", accepted.as_str().unwrap(), "-"], proposal, true)?;
    assert_eq!(checked["receipt"]["result"], "refuted");
    assert_eq!(
        checked["receipt"]["branches"],
        decision["receipt"]["branches"]
    );
    for prior in [&report, &decision] {
        let replay = sender.call(&[
            "replay",
            prior["id"].as_str().unwrap(),
            "--head",
            returned,
            "--require-match",
        ])?;
        assert_eq!(replay["replayed"], prior["receipt"]);
    }
    Ok(())
}

#[test]
fn an_imported_relation_and_checker_need_independent_admission_even_after_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let sender = Client {
        root,
        db: "author.sqlite",
    };
    let reader = Client {
        root,
        db: "recipient.sqlite",
    };
    let capabilities = sender.call(&["capabilities"])?;
    let science = &capabilities["science"];
    for name in ["datatype", "assumption", "evaluator"] {
        assert!(
            science["definition_types"]
                .as_array()
                .unwrap()
                .contains(&json!(name))
        );
    }
    let scope = science["scope"].as_str().unwrap();
    let relation = format!("precedes-{}", root.file_name().unwrap().to_string_lossy());
    let source = sender.blob("order", "The relation is transitive. A precedes B.")?;
    let witness = sender.blob("observation", "B precedes C.")?;
    let owner = sender.blob("author", "Cataloguer")?;
    let read_only = sender.blob("access", r#"{"purposes":["read"],"version":1}"#)?;
    let define = |body: Value, mut links: Vec<Value>| -> Result<String> {
        links.extend([
            edge("source-input", &source, ""),
            edge("responsible", &owner, ""),
        ]);
        Ok(serde_json::from_value(sender.run(
            &["put", "-", "--access", &read_only],
            json!({"kind":"profile","subject":"order","scope":scope,"inputs":links,
                "fields":{"domain":"*","version":"1","definition":body}}),
            true,
        )?)?)
    };
    let object = define(
        json!({"type":"datatype","constructors":{"A":[],"B":[],"C":[]}}),
        vec![],
    )?;
    let pair = define(
        json!({"type":"datatype","constructors":{(relation.clone()):["object","object"]}}),
        vec![edge("component-type", &object, "object")],
    )?;
    let axiom = define(
        json!({"type":"assumption","value":[relation,["A"],["B"]]}),
        vec![edge("type", &pair, "")],
    )?;
    let transitive = define(
        json!({"type":"evaluator","parameters":["left","right"],"cases":[
            {"when":[[relation,"a","b"],[relation,"b","c"]],"then":[relation,"a","c"]}
        ]}),
        vec![
            edge("parameter", &pair, "left"),
            edge("parameter", &pair, "right"),
            edge("result-type", &pair, ""),
        ],
    )?;
    let checker = define(
        json!({"type":"evaluator","parameters":["observed"],"cases":[
            {"when":["x"],"then":{"call":"compose","args":[{"assume":"first"},"x"]}}
        ]}),
        vec![
            edge("parameter", &pair, "observed"),
            edge("result-type", &pair, ""),
            edge("assumption", &axiom, "first"),
            edge("function", &transitive, "compose"),
        ],
    )?;
    let future = json!({"type":"evaluator","parameters":["observed"],"cases":[
        {"when":["x"],"then":{"foreign-calculus":"x"}}
    ]});
    let opaque = define(
        future.clone(),
        vec![
            edge("parameter", &pair, "observed"),
            edge("result-type", &pair, ""),
        ],
    )?;
    let input = sender.put(
        "occurrence",
        "catalogue",
        "order",
        json!({"value":[relation,["B"],["C"]]}),
        vec![edge("type", &pair, ""), edge("source-input", &witness, "")],
    )?;
    let goal = json!([relation, ["A"], ["C"]]);
    let query = |rule: &str| -> Result<Value> {
        let claim = sender.put(
            "claim",
            "catalogue",
            "order",
            json!({"predicate":science["goal_predicate"],"goal":goal}),
            vec![edge("science-rule", rule, "")],
        )?;
        let argument = sender.put(
            "argument",
            "catalogue",
            "order",
            json!({"method":"defined-rule"}),
            vec![
                edge("claim", &claim, ""),
                edge("science-rule", rule, ""),
                edge("input", &input, "observed"),
            ],
        )?;
        Ok(json!({"target":claim,"arguments":[argument],"budget":1000}))
    };
    let mut known = query(&checker)?;
    let mut unknown = query(&opaque)?;
    let admit = ["science", "admit", "author", "-"];
    let defs = json!([object, pair, axiom, transitive, checker]);
    known["policy"] = sender.run(&admit, defs.clone(), true)?;
    let initial = sender.call(&["snapshot", "order"])?;
    let report = sender.run(
        &["assess", initial.as_str().unwrap(), "-"],
        known.clone(),
        true,
    )?;
    assert_eq!(report["receipt"]["result"], "supported");
    let issued = sender.call(&["snapshot", "order", "--continue"])?;
    let issued = issued.as_str().unwrap();
    sender.send(&reader, issued, &opaque)?;
    assert_eq!(
        reader.call(&["show", issued, &opaque])?["fields"]["definition"],
        future
    );
    reader.call(&["show", issued, &input, "--purpose", "train"])?;
    reader.run(
        &["show", issued, &checker, "--purpose", "train"],
        Value::Null,
        false,
    )?;
    let replay = reader.call(&[
        "replay",
        report["id"].as_str().unwrap(),
        "--head",
        issued,
        "--require-match",
    ])?;
    assert_eq!(replay["replayed"], report["receipt"]);

    let choose = ["science", "admit", "reviewer", "-"];
    known["policy"] = reader.run(&choose, json!([object, pair, transitive, checker]), true)?;
    unknown["policy"] = reader.run(&choose, json!([object, pair, opaque]), true)?;
    let complete = reader.run(&choose, defs, true)?;
    let local = reader.call(&["snapshot", "review", "--parent", issued])?;
    let assess = ["assess", local.as_str().unwrap(), "-"];
    for (q, code, id) in [
        (known.clone(), "unadmitted_definition", axiom.as_str()),
        (unknown, "invalid_science_definition", opaque.as_str()),
    ] {
        let result = reader.run(&assess, q, true)?;
        assert_eq!(result["receipt"]["result"], "unresolved");
        assert!(
            result["receipt"]["open_tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|task| task["key"]["code"] == code && task["key"]["inputs"] == json!([id]))
        );
    }
    known["policy"] = complete;
    let checked = reader.run(&assess, known, true)?;
    assert_eq!(checked["receipt"]["result"], "supported");
    assert_eq!(
        checked["receipt"]["branches"],
        report["receipt"]["branches"]
    );
    let calculation = &checked["receipt"]["branches"][0]["calculation"];
    assert_eq!(calculation["assumptions"], json!([axiom]));
    assert_eq!(calculation["value"]["schema"], pair);
    assert_eq!(calculation["value"]["constructor"], relation);
    assert_eq!(calculation["value"]["args"][1]["constructor"], "C");
    Ok(())
}
