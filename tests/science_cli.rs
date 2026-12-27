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

impl<'a> Client<'a> {
    fn pair(root: &'a Path) -> [Self; 2] {
        ["sender.nao", "reader.nao"].map(|db| Self { root, db })
    }

    fn replay(&self, issued: &str, report: &Value) -> Result<()> {
        let replay = self.call(&[
            "replay",
            report["id"].as_str().unwrap(),
            "--head",
            issued,
            "--require-match",
        ])?;
        assert_eq!(replay["replayed"], report["receipt"]);
        Ok(())
    }

    fn assess(&self, head: &Value, query: &Value, standing: &str) -> Result<Value> {
        let report = self.run(
            &["assess", head.as_str().unwrap(), "-"],
            query.clone(),
            true,
        )?;
        assert_eq!(report["receipt"]["result"], standing);
        Ok(report)
    }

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
        let path = format!("{}-{}.nao", self.db, issued.replace(':', "-"));
        self.call(&["extract", issued, &path])?;
        let merge = ["merge", &path, "--expected-head", issued];
        reader.run(&["show", issued, claim], Value::Null, false)?;
        let first = reader.call(&merge)?;
        assert_eq!(reader.call(&merge)?, first);
        assert_eq!(first[0]["head"], issued);
        Ok(())
    }

    fn blob(&self, file: &str, contents: &str) -> Result<String> {
        std::fs::write(self.root.join(file), contents)?;
        Ok(serde_json::from_value(
            self.call(&["blob", file])?["id"].clone(),
        )?)
    }

    fn definitions<'b>(
        &'b self,
        subject: &'b str,
        scope: &'b str,
        domain: &'b str,
        source: &'b str,
        owner: &'b str,
        access: Option<&'b str>,
    ) -> impl Fn(Value, Vec<Value>) -> Result<String> + 'b {
        move |body, mut links| {
            links.extend([
                edge("source-input", source, ""),
                edge("responsible", owner, ""),
            ]);
            let mut args = vec!["put", "-"];
            if let Some(id) = access {
                args.extend(["--access", id]);
            }
            Ok(serde_json::from_value(self.run(
                &args,
                json!({
                    "kind":"profile","subject":subject,"scope":scope,"inputs":links,
                    "fields":{"domain":domain,"version":"1","definition":body}
                }),
                true,
            )?)?)
        }
    }

    fn records<'b>(
        &'b self,
        subject: &'b str,
        scope: &'b str,
    ) -> impl Fn(&str, Value, Vec<Value>) -> Result<String> + 'b {
        move |kind, fields, inputs| {
            Ok(serde_json::from_value(self.run(
                &["put", "-"],
                json!({
                    "kind":kind,"subject":subject,"scope":scope,"fields":fields,"inputs":inputs
                }),
                true,
            )?)?)
        }
    }
}

fn edge(role: &str, target: &str, key: &str) -> Value {
    json!({"role":role,"target":target,"qualifier":key})
}

#[test]
fn a_recipient_checks_a_signed_report_under_its_own_policy() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [sender, reader] = Client::pair(dir.path());
    let investigator: String = serde_json::from_value(sender.call(&["keygen", "investigator"])?)?;
    let worker: String = serde_json::from_value(sender.call(&["keygen", "worker"])?)?;
    let access = sender.blob("grant", r#"{"purposes":["read"],"version":1}"#)?;
    let program = sender.blob("method", "Count nonzero observations")?;
    let environment = sender.blob("environment", "Integer counter")?;
    std::fs::write(dir.path().join("samples"), "3 0 7")?;
    let data: String = serde_json::from_value(
        sender.run(&["blob", "samples", "--access", &access], Value::Null, true)?["id"].clone(),
    )?;
    let put = sender.records("count", "study");
    let question = put("question", json!({}), vec![])?;
    let plan = put(
        "plan",
        json!({"parameters":{}, "worker":worker, "valid":[10,20], "limits":{"runs":1}}),
        vec![
            edge("question", &question, ""),
            edge("program", &program, ""),
            edge("environment", &environment, ""),
            edge("input", &data, "samples"),
        ],
    )?;
    let first = sender.call(&["snapshot", "study"])?;
    let procedure: String = serde_json::from_value(sender.call(&[
        "sign",
        first.as_str().unwrap(),
        &plan,
        "investigator",
        "procedure",
        "study",
    ])?)?;
    let output = sender.blob("output", "2")?;
    let observation = put(
        "occurrence",
        json!({"execution":"observed","time":15,"spent":{"runs":1}}),
        vec![
            edge("plan", &plan, ""),
            edge("procedure-signature", &procedure, ""),
            edge("outcome", &output, ""),
        ],
    )?;
    let reported = sender.call(&["snapshot", "study", "--continue"])?;
    let signature: String = serde_json::from_value(sender.call(&[
        "sign",
        reported.as_str().unwrap(),
        &observation,
        "worker",
        "readback",
        "study",
    ])?)?;
    let issued: String =
        serde_json::from_value(sender.call(&["snapshot", "study", "--continue"])?)?;
    sender.send(&reader, &issued, &observation)?;
    let admit = |key: &str| -> Result<String> {
        Ok(serde_json::from_value(reader.run(
            &[
                "science",
                "admit",
                "peer",
                "-",
                "--procedure",
                &plan,
                "--procedure-key",
                &investigator,
                "--readback-key",
                key,
            ],
            json!([]),
            true,
        )?)?)
    };
    let accepted = admit(&worker)?;
    let rejected = admit(&investigator)?;
    let local: String =
        serde_json::from_value(reader.call(&["snapshot", "peer", "--parent", &issued])?)?;
    let check = |policy: &str, success| {
        reader.run(
            &["verify-execution", &local, policy, &plan, &signature],
            Value::Null,
            success,
        )
    };
    assert_eq!(check(&rejected, false)?["code"], "untrusted_worker");
    let verified = check(&accepted, true)?;
    assert_eq!(verified["output"], output);
    assert_eq!(verified["inputs"]["samples"], data);
    assert_eq!(verified["occurrence"], observation);
    for id in [&procedure, &signature] {
        reader.run(
            &["show", &local, id, "--purpose", "train"],
            Value::Null,
            false,
        )?;
    }
    Ok(())
}

#[test]
fn post_build_units_and_median_travel_by_verified_pages_and_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let [sender, reader] = Client::pair(root);
    let capabilities = sender.call(&["capabilities"])?;
    let scope = capabilities["science"]["scope"].as_str().unwrap();
    let role = capabilities["science"]["rule_role"].as_str().unwrap();
    assert_eq!(
        capabilities["science"]["study_roles"],
        json!(["question", "plan", "context"])
    );
    assert_eq!(
        capabilities["science"]["distinct_operands"]["roles_from"],
        "occurrence"
    );
    let name = format!("Δ{}", root.file_name().unwrap().to_string_lossy());
    let owner = sender.blob("sender", "Instrument group")?;
    let protocol = sender.blob("protocol","One scale unit equals 7/3 reference units. The median of three readings must exceed 3 scale units.")?;
    let raw = sender.blob("readings", "2,9,6")?;
    let define = sender.definitions(&name, scope, "study", &protocol, &owner, None);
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
    let put = sender.records(&name, "study");
    let plan = put("plan", json!({"design":"median of three"}), vec![])?;
    let mut inputs = vec![edge("method", &method, ""), edge("plan", &plan, "")];
    for (param, n) in [("x", 2), ("y", 9), ("z", 6)] {
        let id = put(
            "occurrence",
            json!({"value":[n,1]}),
            vec![edge("unit", &unit, ""), edge("source-input", &raw, param)],
        )?;
        inputs.push(edge("input", &id, param));
    }
    let median = put("derivation", json!({}), inputs)?;
    let proposition = |client: &Client, rule: &str, text: &str, policy: &Value| -> Result<Value> {
        let mut links = vec![edge(role, rule, ""), edge("input", &median, "median")];
        let put = client.records(&name, "study");
        let claim = put(
            "claim",
            json!({"predicate":"least-element","statement":text}),
            links.clone(),
        )?;
        links.push(edge("claim", &claim, ""));
        let arg = put("argument", json!({"method":"defined-rule"}), links)?;
        Ok(json!({"target":claim,"arguments":[arg],"policy":policy,"budget":1000}))
    };
    let admit = ["science", "admit", "sender", "-"];
    let mut defs = vec![
        dim,
        kind.clone(),
        unit.clone(),
        method.clone(),
        rule.clone(),
    ];
    let issuer = sender.run(&admit, json!(defs), true)?;
    let mut query = proposition(&sender, &rule, "中央値は3を超える", &issuer)?;
    let head = sender.call(&["snapshot", "study"])?;
    let report = sender.assess(&head, &query, "supported")?;
    assert!(
        report["receipt"]["dependencies"]
            .as_array()
            .unwrap()
            .contains(&json!(plan))
    );
    let issued = sender.call(&["snapshot", "study", "--continue"])?;
    let issued = issued.as_str().unwrap();
    sender.send(&reader, issued, query["target"].as_str().unwrap())?;
    reader.replay(issued, &report)?;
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
    let revised = reader.records(&name, scope)(
        "profile",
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
    let decision = reader.assess(&second, &proposal, "refuted")?;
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
    let checked = sender.assess(&accepted, &proposal, "refuted")?;
    assert_eq!(
        checked["receipt"]["branches"],
        decision["receipt"]["branches"]
    );
    for prior in [&report, &decision] {
        sender.replay(returned, prior)?;
    }
    Ok(())
}

#[test]
fn an_imported_relation_and_checker_need_independent_admission_even_after_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let [sender, reader] = Client::pair(root);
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
    let define = sender.definitions("order", scope, "*", &source, &owner, Some(&read_only));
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
    let put = sender.records("catalogue", "order");
    let input = put(
        "occurrence",
        json!({"value":[relation,["B"],["C"]]}),
        vec![edge("type", &pair, ""), edge("source-input", &witness, "")],
    )?;
    let goal = json!([relation, ["A"], ["C"]]);
    let query = |rule: &str| -> Result<Value> {
        let claim = put(
            "claim",
            json!({"predicate":science["goal_predicate"],"goal":goal}),
            vec![edge("science-rule", rule, "")],
        )?;
        let argument = put(
            "argument",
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
    let report = sender.assess(&initial, &known, "supported")?;
    let issued = sender.call(&["snapshot", "order", "--continue"])?;
    let issued = issued.as_str().unwrap();
    sender.send(&reader, issued, &opaque)?;
    assert_eq!(
        reader.call(&["show", issued, &opaque])?["fields"]["definition"],
        future
    );
    reader.call(&["show", issued, &input, "--purpose", "read"])?;
    reader.run(
        &["show", issued, &checker, "--purpose", "train"],
        Value::Null,
        false,
    )?;
    reader.replay(issued, &report)?;

    let choose = ["science", "admit", "reviewer", "-"];
    known["policy"] = reader.run(&choose, json!([object, pair, transitive, checker]), true)?;
    unknown["policy"] = reader.run(&choose, json!([object, pair, opaque]), true)?;
    let complete = reader.run(&choose, defs, true)?;
    let local = reader.call(&["snapshot", "review", "--parent", issued])?;
    for (q, code, id) in [
        (known.clone(), "unadmitted_definition", axiom.as_str()),
        (unknown, "invalid_science_definition", opaque.as_str()),
    ] {
        let result = reader.assess(&local, &q, "unresolved")?;
        assert!(
            result["receipt"]["open_tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|task| task["key"]["code"] == code && task["key"]["inputs"] == json!([id]))
        );
    }
    known["policy"] = complete;
    let checked = reader.assess(&local, &known, "supported")?;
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

#[test]
fn the_recipient_selects_the_machine_and_replays_a_typed_comparison() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let [sender, reader] = Client::pair(root);
    let caps = sender.call(&["capabilities"])?;
    let spec = &caps["science"];
    assert!(
        spec["definition_types"]
            .as_array()
            .unwrap()
            .contains(&json!("machine"))
    );
    let original = sender.blob("trace", "go")?;
    let owner = sender.blob("author", "Test team")?;
    let put = sender.records("trace", "trial");
    let define = sender.definitions(
        "trace",
        spec["scope"].as_str().unwrap(),
        "trial",
        &original,
        &owner,
        None,
    );
    let state = define(
        json!({"type":"datatype","constructors":{"go":[],"done":[]}}),
        vec![],
    )?;
    let other = define(
        json!({"type":"datatype","constructors":{"done":[]}}),
        vec![],
    )?;
    let tag = define(
        json!({"type":"datatype","constructors":{"supported":[],"unresolved":[]}}),
        vec![],
    )?;
    let function = |input: &str, output: Option<&str>, cases: Value| {
        let mut links = vec![edge("parameter", input, "x")];
        if let Some(value) = output {
            links.push(edge("result-type", value, ""));
        }
        define(
            json!({"type":"evaluator","parameters":["x"],"cases":cases}),
            links,
        )
    };
    let identity = function(&state, Some(&state), json!([{"when":["s"],"then":"s"}]))?;
    let halt = function(
        &state,
        None,
        json!([
            {"when":[["done"]],"then":true},{"when":["_"],"then":false}
        ]),
    )?;
    let step = function(
        &state,
        Some(&state),
        json!([{"when":[["go"]],"then":["done"]}]),
    )?;
    let unrelated = function(
        &state,
        Some(&other),
        json!([{"when":[["go"]],"then":["done"]}]),
    )?;
    let verdict = function(&tag, Some(&tag), json!([{"when":["s"],"then":"s"}]))?;
    let machine = define(
        json!({"type":"machine","parameters":["x"]}),
        vec![
            edge("parameter", &state, "x"),
            edge("result-type", &state, ""),
            edge("initialize", &identity, ""),
            edge("halt", &halt, ""),
            edge("step", &step, ""),
            edge("output", &identity, ""),
        ],
    )?;
    let value = put(
        "occurrence",
        json!({"value":["go"]}),
        vec![
            edge("type", &state, ""),
            edge("source-input", &original, ""),
        ],
    )?;
    let claim = put(
        "claim",
        json!({"predicate":"derivable","goal":["done"]}),
        vec![edge("goal-type", &state, "")],
    )?;
    let apply = |rule| {
        put(
            "argument",
            json!({"method":"defined-rule"}),
            vec![
                edge("claim", &claim, ""),
                edge("science-rule", rule, ""),
                edge("input", &value, "x"),
            ],
        )
    };
    let first = apply(&machine)?;
    let second = apply(&step)?;
    let wrong = apply(&unrelated)?;
    let compare = put(
        "derivation",
        json!({"facts":{"x":["standing","execution"]}}),
        vec![
            edge("method", &verdict, ""),
            edge("argument", &first, "execution"),
        ],
    )?;
    let defs = [
        &state, &other, &tag, &identity, &halt, &step, &unrelated, &verdict, &machine,
    ];
    let permit = |client: &Client, name: &str, limit: u32| {
        client.run(
            &[
                "science",
                "admit",
                name,
                "-",
                "--argument",
                &first,
                "--argument",
                &second,
                "--argument",
                &wrong,
                "--machine",
                &format!("{machine}={limit}"),
                "--synthesis",
                &compare,
            ],
            json!(defs),
            true,
        )
    };
    let mut query = json!({"target":claim,"arguments":[first],"policy":permit(&sender,"issuer",1)?,"budget":2000});
    let head = sender.call(&["snapshot", "trial"])?;
    let result = sender.run(
        &["assess", head.as_str().unwrap(), "-"],
        query.clone(),
        true,
    )?;
    let calculation = &result["receipt"]["branches"][0]["calculation"];
    assert_eq!(calculation["machines"][&machine]["transitions"], 1);
    assert_eq!(result["receipt"]["synthesis"]["facts"]["x"], "supported");

    // Both cases share the same archive and policy. Each requests a scan,
    // one argument and a separate synthesis at 2,000 steps apiece.
    {
        let db = naome_protocol::store::Archive::open_for_read(root.join(sender.db))?;
        let snapshot = db.head(serde_json::from_value(head.clone())?)?;
        db.extract(
            snapshot.id()?,
            root.join("trial.nao"),
            &Default::default(),
            Default::default(),
        )?;
        let case = json!({"family":"trace","archive":"trial.nao","head":head,"query":query});
        std::fs::write(
            root.join("cases.json"),
            serde_json::to_vec(&json!({"a":case, "b":case}))?,
        )?;
        let suite =
            |steps, ok| sender.run(&["suite", ".", "--max-total-steps", steps], Value::Null, ok);
        assert!(
            suite("11999", false)?["error"]
                .as_str()
                .unwrap()
                .contains("--max-total-steps")
        );
        let good = suite("12000", true)?;
        assert_eq!(good["b"]["receipt"], result["receipt"]);
    }
    let issued = sender.call(&["snapshot", "trial", "--continue"])?;
    let issued = issued.as_str().unwrap();
    sender.send(&reader, issued, &claim)?;
    reader.replay(issued, &result)?;

    let blocked = permit(&reader, "recipient", 0)?;
    let granted = permit(&reader, "recipient", 1)?;
    let head = reader.call(&["snapshot", "reader", "--parent", issued])?;
    let assess = ["assess", head.as_str().unwrap(), "-"];
    query["policy"] = blocked;
    let r = reader.run(&assess, query.clone(), true)?;
    assert_eq!(r["receipt"]["synthesis"]["facts"]["x"], "unresolved");
    assert_eq!(r["receipt"]["result"], "unresolved");
    query["policy"] = granted;
    query["arguments"] = json!([first, second, wrong]);
    let r = reader.run(&assess, query, true)?;
    let receipt = &r["receipt"];
    let outcomes: Vec<_> = receipt["argument_evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["result"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["supported", "supported", "unresolved"]);
    assert!(
        receipt["open_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["key"]["code"] == "incompatible_science_types"
                && t["key"]["argument"] == wrong)
    );
    assert!(receipt.get("synthesis").is_none());
    Ok(())
}

#[test]
fn a_recipient_can_regenerate_a_theoretical_plan_without_an_action_catalog() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [sender, reader] = Client::pair(dir.path());
    let owner = sender.blob("owner", "Research group")?;
    let source = sender.blob("method", "Study the next dimension after the observed one.")?;
    let caps = sender.call(&["capabilities"])?;
    let science = &caps["science"];
    let define = sender.definitions(
        "conjectures",
        science["scope"].as_str().unwrap(),
        "trial",
        &source,
        &owner,
        None,
    );
    let bytes = define(json!({"type":"bytes"}), vec![])?;
    // The test question has one single-digit dimension. Generate a nested
    // research plan based on its canonical JSON, with no supplied proposals.
    let plan = br#"[{"hypothesis":{"dimension":0}}]"#;
    let offset = plan.iter().position(|c| *c == b'0').unwrap();
    let template = plan
        .iter()
        .map(|b| format!(r"\{b:02x}"))
        .collect::<String>();
    let module = wat::parse_str(format!(
        r#"(module
            (memory (export "memory") 1)
            (data (i32.const 0) "{template}")
            (func (export "nao_alloc") (param i32) (result i32) i32.const 256)
            (func (export "nao_eval") (param i32 i32) (result i64)
                i32.const {offset}
                local.get 0 local.get 1 i32.add i32.const 2 i32.sub i32.load8_u
                i32.const 1 i32.add i32.store8
                i64.const {}))"#,
        plan.len()
    ))?;
    let generator = define(
        json!({
            "type":"wasm", "abi":science["wasm"]["abi"],
            "parameters":["question"], "module":hex::encode(module)
        }),
        vec![
            edge("parameter", &bytes, "question"),
            edge("result-type", &bytes, ""),
        ],
    )?;
    let put = sender.records("dimensions", "trial");
    let question = put(
        "question",
        json!({"dimension":4}),
        vec![edge("generator", &generator, "")],
    )?;
    let definitions = json!([bytes, generator]);
    let admit = ["science", "admit", "reader", "-"];
    let denied = sender.run(&admit, definitions.clone(), true)?;
    let mut permit = admit.to_vec();
    let grant = format!("{generator}=10000,1");
    permit.extend(["--wasm", &grant]);
    let policy = sender.run(&permit, definitions, true)?;
    let head = sender.call(&["snapshot", "trial"])?;
    let request = json!({"question":question,"generator":generator,"limit":1,"budget":1000});
    let propose = |client: &Client<'_>, policy: &Value, success| {
        client.run(
            &[
                "propose",
                head.as_str().unwrap(),
                policy.as_str().unwrap(),
                "-",
            ],
            request.clone(),
            success,
        )
    };
    assert_eq!(
        propose(&sender, &denied, false)?["code"],
        "wasm_not_authorized"
    );
    let generated = propose(&sender, &policy, true)?;
    let issued = sender.call(&["snapshot", "trial", "--continue"])?;
    let issued = issued.as_str().unwrap();
    sender.send(&reader, issued, &question)?;
    assert_eq!(propose(&reader, &policy, true)?, generated);
    let plan = reader.call(&["show", issued, generated["proposals"][0].as_str().unwrap()])?;
    assert_eq!(plan["fields"], json!({"hypothesis":{"dimension":5}}));
    Ok(())
}

#[test]
fn encoded_source_limits_are_independent_of_storage_layout() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [author, peer] = Client::pair(dir.path());
    let owner = author.blob("owner", "lab")?;
    let blob = author.blob("sample", "xABy")?;
    let file: String = serde_json::from_value(author.call(&[
        "capture",
        "sample",
        "text/plain",
        "--chunk-size",
        "2",
    ])?)?;
    let schema = author.definitions("tag", "science-definition/1", "study", &blob, &owner, None)(
        json!({"type":"datatype","constructors":{"tag":[]},"tokens":{"tag":"4142"}}),
        vec![],
    )?;
    let mut ids = vec![];
    for source in [&file, &blob] {
        ids.push(author.records("tag", "study")(
            "occurrence",
            json!({"value":["tag"],"byte_range":[1,3]}),
            vec![edge("type", &schema, ""), edge("source-input", source, "")],
        )?);
    }
    let head: String = serde_json::from_value(author.call(&["snapshot", "study"])?)?;
    author.send(&peer, &head, &ids[0])?;
    for limit in [1, 2, 3] {
        let policy = peer.run(
            &[
                "science",
                "admit",
                "reader",
                "-",
                "--max-source-bytes",
                &limit.to_string(),
            ],
            json!([schema]),
            true,
        )?;
        let horizon = peer.call(&["snapshot", "reader", "--parent", &head])?;
        for id in &ids {
            let result = peer.run(
                &[
                    "science",
                    "compute",
                    horizon.as_str().unwrap(),
                    policy.as_str().unwrap(),
                    id,
                ],
                Value::Null,
                limit >= 2,
            )?;
            if limit < 2 {
                assert_eq!(result["code"], "science_limit");
            } else {
                assert_eq!(result["value"]["constructor"], "tag");
                assert_eq!(result["source_reads"][id]["byte_range"], json!([1, 3]));
                assert_eq!(result["source_reads"][id]["total_bytes"], 4);
                assert!(result.get("matched_source_bytes").is_none());
            }
        }
    }
    Ok(())
}

#[test]
fn independent_readers_recover_precise_differences_after_archive_merge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [author, peer] = Client::pair(dir.path());
    let owner = author.blob("owner", "laboratory")?;
    let specification = author.blob(
        "procedure",
        "Subtract the second reading using the same reference scale.",
    )?;
    let declare = author.definitions(
        "instrument",
        "science-definition/1",
        "study",
        &specification,
        &owner,
        None,
    );
    let dimension = declare(json!({"type":"base_dimension"}), vec![])?;
    let count = declare(
        json!({"type":"quantity"}),
        vec![edge("dimension", &dimension, "")],
    )?;
    let unit = declare(
        json!({"type":"unit","symbol":"n","factor":[1,1]}),
        vec![edge("quantity", &count, "")],
    )?;
    let difference = declare(
        json!({"type":"method","parameters":["end","start"],"steps":[
            {"op":"input","name":"end"},{"op":"input","name":"start"},{"op":"subtract","left":0,"right":1}
        ]}),
        vec![
            edge("parameter", &count, "end"),
            edge("parameter", &count, "start"),
            edge("result-type", &count, ""),
        ],
    )?;
    let put = author.records("instrument", "study");
    let mut tasks = vec![];
    for (a, b, expected) in [
        (
            "9223372036854775807",
            "-9223372036854775808",
            json!([u64::MAX, 1]),
        ),
        (
            "18446744073709551617",
            "18446744073709551616",
            json!([1, 1]),
        ),
        (
            "1.000000000000000000000002",
            "1.000000000000000000000001",
            json!([1, 10_i128.pow(24)]),
        ),
    ] {
        let mut operands = vec![edge("method", &difference, "")];
        for (role, text) in [("end", a), ("start", b)] {
            let original = author.blob(role, text)?;
            let id = put(
                "occurrence",
                json!({"value":serde_json::from_str::<Value>(text)?}),
                vec![edge("source-input", &original, ""), edge("unit", &unit, "")],
            )?;
            operands.push(edge("input", &id, role));
        }
        let output = put("derivation", json!({}), operands)?;
        tasks.push((output, expected));
    }
    let head: String = serde_json::from_value(author.call(&["snapshot", "study"])?)?;
    author.send(&peer, &head, &tasks[0].0)?;
    for (client, name) in [(&author, "author"), (&peer, "recipient")] {
        let policy = client.run(
            &["science", "admit", name, "-"],
            json!([dimension, count, unit, difference]),
            true,
        )?;
        let horizon = client.call(&["snapshot", name, "--parent", &head])?;
        for (id, expected) in &tasks {
            let result = client.call(&[
                "science",
                "compute",
                horizon.as_str().unwrap(),
                policy.as_str().unwrap(),
                id,
            ])?;
            assert_eq!(result["value"]["value"], *expected);
            assert_eq!(result["sources"].as_array().unwrap().len(), 2);
        }
    }
    Ok(())
}
