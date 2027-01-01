#![cfg(feature = "cli")]

use anyhow::Result;
use serde_json::{Value, json};
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
#[path = "support/cli.rs"]
pub mod cli;

fn client(root: &Path) -> cli::Cli<'_> {
    cli::Cli(Path::new("ambiguous"), root)
}

fn argument<'a>(node: &'a Value, name: &str) -> &'a Value {
    node["arguments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == name)
        .unwrap()
}

fn inspect(
    root: &Path,
    cmd: &clap::Command,
    path: &mut Vec<String>,
    nodes: &mut std::slice::Iter<Value>,
    defs: &Value,
) -> Result<()> {
    let names = path.iter().map(String::as_str).collect::<Vec<_>>();
    let branch = client(root).run(&[&["describe"], &names[..]].concat())?;
    let subtree = nodes.as_slice();
    let expand = |kind: &str, value: &Value| {
        let mut expanded = branch["metadata_defaults"][kind].clone();
        expanded
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        expanded
    };
    let node = expand("command", nodes.next().unwrap());
    assert_eq!(node["path"], json!(path));
    let children: Vec<_> = cmd.get_subcommands().map(clap::Command::get_name).collect();
    assert_eq!(node["children"], json!(children));
    assert!(cmd.get_all_aliases().next().is_none());
    let args = node["arguments"].as_array().unwrap();
    assert_eq!(args.len(), cmd.get_arguments().count());
    for (arg, slot) in cmd.get_arguments().zip(args) {
        assert!(arg.get_all_aliases().unwrap_or_default().is_empty());
        assert!(arg.get_all_short_aliases().unwrap_or_default().is_empty());
        let name = arg
            .get_long()
            .map(|s| format!("--{s}"))
            .unwrap_or_else(|| arg.get_id().to_string());
        let meta = expand(
            "argument",
            match slot.as_str() {
                Some(key) => {
                    assert_eq!(key, name);
                    &branch["shared"][key]
                }
                None => slot,
            },
        );
        assert_eq!(meta["name"], name);
        assert_eq!(
            meta["repeatable"],
            matches!(arg.get_action(), clap::ArgAction::Append)
        );
        let range = arg.get_num_args().unwrap();
        assert_eq!(meta["min_values"], range.min_values());
        let maximum = range.max_values();
        assert_eq!(
            meta["max_values"],
            json!((maximum != usize::MAX).then_some(maximum))
        );
        assert_eq!(meta["position"], json!(arg.get_index()));
        assert_eq!(
            meta["short"],
            json!(arg.get_short().map(|s| format!("-{s}")))
        );
        assert_eq!(meta["global"], arg.is_global_set());
        assert_eq!(meta["required"], arg.is_required_set());
        assert_eq!(
            meta["defaults"],
            json!(
                arg.get_default_values()
                    .iter()
                    .map(|s| s.to_str().unwrap())
                    .collect::<Vec<_>>()
            )
        );
        assert_eq!(
            meta["choices"],
            json!(
                arg.get_possible_values()
                    .iter()
                    .map(|v| v.get_name())
                    .collect::<Vec<_>>()
            )
        );
        if let Some(schema) = meta["file"]["schema"].as_str() {
            assert!(defs.get(schema).is_some(), "{schema}");
            assert_eq!(meta["stdin"], "-");
        }
        if matches!(meta["type"].as_str(), Some("usize" | "u64")) {
            assert!(meta["unit"].is_string());
        }
    }
    for flag in ["-h", "--help"] {
        let help = client(root).invoke(&[&names[..], &[flag]].concat())?;
        assert!(help.status.success() && help.stderr.is_empty() && !help.stdout.is_empty());
    }
    let unknown = client(root).invoke(&[&names[..], &["--unknown-option"]].concat())?;
    let reason = cli::failure(&unknown)?;
    assert_eq!(reason["code"], "invalid_arguments");
    assert_eq!(reason["reason"], "unknown_argument");
    assert_eq!(reason["arguments"], json!(["--unknown-option"]));
    if children.is_empty() {
        assert_eq!(node["kind"], "operation");
        for operation in [&node["operation"], &node["when_present"]["operation"]] {
            if operation.is_null() {
                continue;
            }
            for key in ["archive", "effect", "retry", "output", "stdout"] {
                assert!(operation[key].is_string(), "{path:?} {key}");
            }
            for key in ["output", "stdin"] {
                if let Some(name) = operation[key].as_str() {
                    assert!(defs.get(name).is_some(), "{path:?} {name}");
                }
            }
        }
    } else {
        assert_eq!(node["kind"], "group");
        client(root).reject(&[&names[..], &["help"]].concat(), "invalid_arguments")?;
        for child in cmd.get_subcommands() {
            path.push(child.get_name().to_owned());
            inspect(root, child, path, nodes, defs)?;
            path.pop();
        }
    }
    assert_eq!(
        branch["commands"].as_array().unwrap().as_slice(),
        &subtree[..subtree.len() - nodes.len()]
    );
    Ok(())
}

#[test]
fn discovery_covers_the_executable_parser_and_its_resolved_contracts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let caps = client(root).run(&["describe", "--capabilities"])?;
    let discovery = caps["cli"]["discovery"][0].as_str().unwrap();
    let module = caps["cli"]["module"].as_str().unwrap();
    let spec = client(root).run(&["specification", "--module", module, "--resolve"])?;
    let tree = client(root).run(&[discovery])?;
    assert_eq!(tree["version"], caps["version"]);
    assert_eq!(tree, client(root).run(&[discovery])?);
    assert_eq!(tree["specification_id"], caps["specification"]["id"]);
    let mut nodes = tree["commands"].as_array().unwrap().iter();
    let mut parser = naome_protocol::cli::command();
    // The short help shown by each parent must survive construction of
    // deferred arguments, including flattened types with their own Rust docs.
    for node in nodes.clone() {
        assert_eq!(node["arguments"][0], "--db", "{}", node["path"]);
        let mut command = &parser;
        for word in node["path"].as_array().unwrap() {
            command = command.find_subcommand(word.as_str().unwrap()).unwrap();
        }
        assert_eq!(
            node["about"],
            json!(command.get_about().map(ToString::to_string)),
            "{}",
            node["path"]
        );
    }
    parser.build();
    inspect(
        root,
        &parser,
        &mut Vec::new(),
        &mut nodes,
        &spec["schema"]["$defs"],
    )?;
    assert_eq!(nodes.len(), 0);
    let unknown = client(root).invoke(&[discovery, "custody", "unknown"])?;
    let failure = cli::failure(&unknown)?;
    assert_eq!(failure["code"], "unknown_command_path");
    assert_eq!(failure["path"], json!(["custody"]));
    assert!(
        failure["available"]
            .as_array()
            .unwrap()
            .contains(&json!("trace"))
    );
    assert_eq!(std::fs::read_dir(root)?.count(), 0);
    Ok(())
}

#[test]
fn discovery_exposes_selection_rules_in_argv_spelling() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let snapshot = client(root).run(&["describe", "snapshot"])?;
    let cmd = &snapshot["commands"][0];
    let argument = |name: &str| argument(cmd, name);
    assert_eq!(argument("source")["required_unless"], json!(["--continue"]));
    assert_eq!(argument("--max-bytes")["requires"], json!(["--root"]));
    assert_eq!(
        argument("--continue")["conflicts"],
        json!(["--parent", "--root"])
    );
    assert_eq!(cmd["when_present"]["argument"], "--continue");
    assert_eq!(cmd["when_present"]["operation"]["archive"], "write");
    let review = client(root).run(&["describe", "custody", "trace"])?;
    let cmd = &review["commands"][0];
    assert_eq!(cmd["operation"]["archive"], "none");
    assert_eq!(cmd["when_present"]["argument"], "--receipt");
    assert_eq!(cmd["when_present"]["operation"]["effect"], "receipt_saved");
    Ok(())
}

#[test]
fn report_preserves_native_values_and_directs_an_exchange_and_scan() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let caps = client(root).run(&["describe", "--capabilities"])?;
    let option = caps["cli"]["report"]["raw"].as_str().unwrap();
    let run = |db: &str, args: &[&str]| client(root).report(&[&["--db", db][..], args].concat());
    let source = |args: &[&str]| run("source.nao", args);
    let missing = source(&["status"])?;
    assert_eq!(missing["status"], "open");
    assert_eq!(missing["next_action"], "initialize_archive");
    assert!(!root.join("source.nao").exists());

    std::fs::write(root.join("sample"), b"reading")?;
    let blob = source(&["blob", "sample"])?;
    let payload = blob["data"]["id"].as_str().unwrap();
    for media in ["text/plain", "application/octet-stream"] {
        let captured = source(&["capture", "file", "sample", media])?;
        assert_eq!(captured["effect"], "deposited");
        assert_eq!(captured["status"], "complete");
    }
    let seal = source(&["snapshot", "sample"])?;
    let head = seal["data"].as_str().unwrap();
    let partial = source(&["extract", head, "selection.nao", "--omit", payload])?;
    assert_eq!(partial["status"], "partial");
    assert_eq!(partial["effect"], "file_published");
    assert_eq!(partial["next_action"], "obtain_missing_evidence");
    let full = source(&["extract", head, "study.nao"])?;
    assert_eq!(full["status"], "complete");
    let admitted = run("peer.nao", &["merge", "--source", "study.nao", head])?;
    assert_eq!(admitted["effect"], "merged");
    assert_eq!(admitted["next_action"], admitted["data"][0]["next_action"]);
    assert_eq!(admitted["data"][0]["head"], head);
    let first = run("peer.nao", &["search", "--head", head, "--inventory", "1"])?;
    assert_eq!(first["status"], "partial");
    assert_eq!(first["effect"], "none");
    assert_eq!(first["next_action"], "continue_scan");
    assert_eq!(first["resume"]["value"], first["data"]["after"]);
    let resume = &first["resume"];
    let next = run(
        "peer.nao",
        &[
            "search",
            "--head",
            head,
            "--inventory",
            "100",
            resume["argument"].as_str().unwrap(),
            resume["value"].as_str().unwrap(),
        ],
    )?;
    assert_eq!(next["status"], "complete");
    assert!(next.get("resume").is_none());
    assert_eq!(next["data"]["examined"], 1);
    assert_ne!(first["data"]["ids"], next["data"]["ids"]);

    let written = source(&["show", head, payload, "--output", "copy"])?;
    assert_eq!(
        written,
        json!({"status":"complete","next_action":"none","effect":"file_published","data":null})
    );
    assert_eq!(std::fs::read(root.join("copy"))?, b"reading");
    let withdrawn = source(&["withdraw", payload])?;
    assert_eq!(withdrawn["effect"], "withdrawn");
    let refused = source(&["blob", "sample"])?;
    assert_eq!(refused["status"], "open");
    assert_eq!(refused["effect"], "none");
    assert_eq!(refused["data"]["availability"], "withdrawn");
    let peer = run(
        "peer.nao",
        &["show", head, payload, "--output", "independent"],
    )?;
    assert_eq!(peer["effect"], "file_published");
    for args in [
        &["--report", "status"][..],
        &["status", "--raw"],
        &["specification", "--raw", "--resolve"],
        &["science", "admit", "lab", "--require-audit"],
    ] {
        client(root).reject(args, "invalid_arguments")?;
    }
    for resource in ["kits/A.json", "kits/research-profile.txt"] {
        let command = ["specification", "--resource", resource];
        let raw = client(root).invoke(&[&command[..], &[option]].concat())?;
        assert!(raw.status.success());
        let message = source(&command)?;
        assert_eq!(message["data"].as_str().unwrap().as_bytes(), raw.stdout);
    }
    Ok(())
}

#[test]
fn discovery_distinguishes_filtered_records_from_unreadable_inputs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let run = |args: &[&str]| client(root).report(&[&["--db", "scan.nao"][..], args].concat());
    let document =
        json!({"kind":"question","scope":"local","subject":"reading","fields":{},"inputs":[]});
    std::fs::write(root.join("question"), serde_json::to_vec(&document)?)?;
    run(&["put", "question"])?;
    let first = run(&["snapshot", "local"])?;
    std::fs::write(root.join("filter"), br#"{"kind":"descriptor"}"#)?;
    let scan = |head: &Value| {
        run(&[
            "search",
            "--head",
            head["data"].as_str().unwrap(),
            "--inventory",
            "100",
            "--filter",
            "filter",
        ])
    };
    let filtered = scan(&first)?;
    assert_eq!(filtered["status"], "complete");
    assert_eq!(filtered["data"]["ids"], json!([]));
    assert_eq!(filtered["data"]["examined"], 1);
    assert_eq!(filtered["data"]["limited"], false);

    let missing = naome_protocol::wire::Id::blob(b"missing grant").to_string();
    let private = run(&["put", "question", "--access", &missing])?;
    let second = run(&["snapshot", "local"])?;
    let limited = scan(&second)?;
    assert_eq!(limited["status"], "partial");
    assert_eq!(limited["next_action"], "obtain_readable_input");
    assert_eq!(limited["effect"], "none");
    assert_eq!(limited["data"]["ids"], json!([]));
    assert_eq!(limited["data"]["examined"], 1);
    assert_eq!(limited["data"]["limited"], true);
    assert!(limited["data"]["after"].is_null() && limited.get("resume").is_none());
    assert!(
        !limited
            .to_string()
            .contains(private["data"].as_str().unwrap())
    );
    assert_eq!(filtered, scan(&first)?);
    Ok(())
}

#[test]
fn interrupted_custody_capture_reports_the_committed_prefix_on_each_retry() -> Result<()> {
    use naome_protocol::store::custody::BATCH_BYTES;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let run = |args: &[&str]| client(root).report(&[&["--db", "lab.nao"][..], args].concat());
    std::fs::write(root.join("instrument"), b"instrument")?;
    let descriptor = run(&["blob", "instrument"])?;
    let stream = descriptor["data"]["id"].as_str().unwrap();
    let initial = run(&["custody", "append", "site", "--file", "instrument"])?;
    let parent = initial["data"]["head"].as_str().unwrap();
    // The final block already has a different immutable grant.
    std::fs::write(root.join("end"), b"secret")?;
    run(&["blob", "end", "--access", stream])?;
    let mut bytes = vec![0; BATCH_BYTES];
    bytes.extend_from_slice(b"secret");
    std::fs::write(root.join("input"), bytes)?;
    let capture = || -> Result<Value> {
        let error = client(root).invoke(&[
            "--db", "lab.nao", "capture", "stream", "site", stream, "input", "--parent", parent,
        ])?;
        cli::failure(&error)
    };
    let failed = capture()?;
    assert_eq!(failed["code"], "object_conflict");
    assert_eq!(failed["effect"], "stream_prefix_saved");
    assert_eq!(failed["retry"], "use_original_parent");
    let progress = &failed["stream_progress"];
    assert_eq!(progress["parent"], parent);
    assert_eq!(progress["stream"], stream);
    assert_eq!(progress["start_offset"], 0);
    assert_eq!(progress["end_offset"], BATCH_BYTES);
    assert_eq!(capture()?["stream_progress"], *progress);
    let local = |args: &[&str]| {
        client(root)
            .local()
            .args(["--db", "lab.nao"])
            .args(args)
            .output()
    };
    let name = format!("b:{}", &stream[4..16]);
    let repeated = cli::failure(&local(&[
        "capture",
        "stream",
        "site",
        &name,
        "input",
        "--parent",
        &parent[4..16],
    ])?)?;
    let compact = &repeated["stream_progress"];
    assert_eq!(repeated["effect"], "stream_prefix_saved");
    assert_eq!(compact["end_offset"], progress["end_offset"]);
    assert_eq!(compact["stream"], name);
    assert_eq!(compact["parent"], &parent[4..16]);
    let tip = compact["head"].as_str().unwrap();
    assert_eq!(tip, &progress["head"].as_str().unwrap()[4..16]);
    let page = cli::report(&local(&["history", "--tips", "site", "--limit", "1"])?)?;
    assert_eq!(page["data"], json!([tip]));
    assert_eq!(page["resume"]["value"], tip);
    assert_eq!(
        cli::data(&local(&["history", "--tips", "site", "--after", tip])?)?,
        json!([])
    );
    cli::data(&local(&[
        "recover", "stream", tip, &name, "31", "77", "selected",
    ])?)?;
    assert_eq!(std::fs::read(root.join("selected"))?, [0; 77]);
    let tips = run(&["history", "--tips", "site", "--limit", "1"])?;
    assert_eq!(tips["data"], json!([progress["head"]]));
    assert_eq!(tips["resume"]["value"], progress["head"]);
    let last = run(&[
        "history",
        "--tips",
        "site",
        "--after",
        progress["head"].as_str().unwrap(),
    ])?;
    assert_eq!(last["status"], "complete");
    assert_eq!(last["data"], json!([]));
    Ok(())
}

#[test]
#[cfg(unix)]
fn response_failure_preserves_the_committed_effect_and_a_retry_finds_it() -> Result<()> {
    use std::{io::Write, process::Stdio};
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let data = br#"{"kind":"question","subject":"term","scope":"scope","fields":{},"inputs":[]}"#;
    use naome_protocol::{
        profile::{Document, PUBLIC},
        wire::Id,
    };
    let document: Document = serde_json::from_slice(data)?;
    let expected = Id::record(&document.encode(Id::blob(PUBLIC))?.encode());
    for _ in 0..2 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nao"))
            .current_dir(root)
            .args(["--db", "local.nao", "put", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Closing the reader before sending the request makes EPIPE deterministic.
        drop(child.stdout.take());
        child.stdin.take().unwrap().write_all(data)?;
        let result = child.wait_with_output()?;
        let failure = cli::failure(&result)?;
        assert_eq!(failure["code"], "response_write_failed");
        assert_eq!(failure["effect"], "deposited");
        assert_eq!(failure["next_action"], "inspect_responses");
        let head = client(root).run(&["--db", "local.nao", "snapshot", "recovery"])?;
        let records = client(root).run(&[
            "--db",
            "local.nao",
            "search",
            "--head",
            head.as_str().unwrap(),
            "--inventory",
            "100",
        ])?;
        assert_eq!(records["ids"], json!([expected]));
    }
    Ok(())
}

#[test]
fn validate_source_bytes_and_custody_batches_before_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let run = |args: &[&str]| client(root).invoke(&[&["--db", "new.nao"][..], args].concat());
    let rejected = |args: &[&str], code: &str, action: &str| -> Result<()> {
        let process = run(args)?;
        let err = cli::failure(&process)?;
        assert_eq!(err["code"], code);
        assert_eq!(err["next_action"], action);
        assert_eq!(err["effect"], "none");
        assert!(!root.join("new.nao").exists());
        Ok(())
    };
    let caps = client(root).run(&["describe", "--capabilities"])?;
    let tree = client(root).run(&["describe", "snapshot"])?;
    let limit = argument(&tree["commands"][0], "source")["maximum_bytes"]
        .as_u64()
        .unwrap() as usize;
    let valid = "é".repeat(limit / 2);
    assert_eq!(valid.len(), limit);
    let invalid = format!("{valid}x");
    std::fs::write(root.join("file"), b"reading")?;
    for name in ["", &invalid] {
        rejected(&["snapshot", name], "invalid_source_name", "check_input")?;
        rejected(
            &["custody", "append", name, "--file", "file"],
            "invalid_source_name",
            "check_input",
        )?;
    }
    let manifest = root.join("manifest");
    let request = ["custody", "append", &valid, "manifest"];
    std::fs::write(&manifest, b"[]")?;
    rejected(&request, "invalid_custody_batch", "check_input")?;
    let bytes = caps["archive"]["custody"]["batch_bytes"].as_u64().unwrap();
    let file = std::fs::File::create(root.join("block"))?;
    file.set_len(bytes)?;
    drop(file);
    let entries = ["block", "file"].map(|file| {
        let id = naome_protocol::wire::Id::blob(&std::fs::read(root.join(file)).unwrap());
        json!({"file":file,"access":caps["public"],"id":id})
    });
    std::fs::write(&manifest, serde_json::to_vec(&entries)?)?;
    rejected(&request, "custody_batch_byte_limit", "split_request")?;
    let seal = cli::report(&run(&["snapshot", &valid])?)?;
    let mut parent = seal["data"].as_str().unwrap().to_owned();
    for entry in entries {
        std::fs::write(&manifest, serde_json::to_vec(&[entry])?)?;
        let result = run(&[&request[..], &["--parent", &parent]].concat())?;
        let reply = cli::report(&result)?;
        assert_eq!(reply["effect"], "batch_admitted");
        parent = reply["data"]["head"].as_str().unwrap().to_owned();
    }
    Ok(())
}

#[test]
fn scan_failures_match_discovered_limits_and_preserve_the_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let run = |cmd: &[&str]| client(root).run(&[&["--db", "local.nao"][..], cmd].concat());
    let head = run(&["snapshot", "lab"])?;
    let pin = head.as_str().unwrap();
    std::fs::write(
        root.join("sources"),
        serde_json::to_vec(&json!([{"db":"local.nao","head":pin}]))?,
    )?;
    let before = std::fs::read(root.join("local.nao"))?;
    for (path, args) in [
        (&["question"][..], vec!["question", pin]),
        (
            &["custody", "trace"],
            vec!["custody", "trace", "sources", pin],
        ),
    ] {
        let description = run(&[&["describe"][..], path].concat())?;
        let limit = argument(&description["commands"][0], "--budget");
        for rejected in [
            limit["minimum"].as_u64().unwrap() - 1,
            limit["maximum"].as_u64().unwrap() + 1,
        ] {
            let failure = client(root).invoke(
                &[
                    &["--db", "local.nao"][..],
                    args.as_slice(),
                    &["--budget", &rejected.to_string()],
                ]
                .concat(),
            )?;
            let err = cli::failure(&failure)?;
            assert_eq!(err["code"], "invalid_scan_budget");
            assert_eq!(err["next_action"], "check_limits");
            assert_eq!(err["requested"], rejected);
            assert_eq!(err["minimum"], limit["minimum"]);
            assert_eq!(err["maximum"], limit["maximum"]);
        }
    }
    assert_eq!(before, std::fs::read(root.join("local.nao"))?);
    Ok(())
}

#[test]
fn wire_reports_the_limit_separately_from_invalid_encoding() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let bounds = client(root).run(&["describe", "--capabilities"])?["wire_limits"].clone();
    let mut nested = vec![0x81; bounds["depth"].as_u64().unwrap() as usize + 1];
    nested.push(0);
    for (bytes, code) in [
        (&nested[..], "decoder_limit"),
        (&[0x81][..], "invalid_wire_record"),
    ] {
        std::fs::write(root.join("input"), bytes)?;
        let failed = client(root).invoke(&["--db", "local.nao", "wire", "input"])?;
        let error = cli::failure(&failed)?;
        assert_eq!(error["code"], code);
        if code == "decoder_limit" {
            assert_eq!(error["limit"], "depth");
            assert_eq!(error["next_action"], "check_limits");
        }
        assert!(!root.join("local.nao").exists());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn status_rejects_non_unicode_paths_before_writing_a_response() -> Result<()> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let dir = tempfile::tempdir()?;
    let raw = OsStr::from_bytes(b"local-\xff.nao");
    let response = cli::explicit(dir.path(), raw, &["status"]).output()?;
    let err = cli::failure(&response)?;
    assert_eq!(err["code"], "invalid_archive_path_encoding");
    assert_eq!(err["next_action"], "select_archive_explicitly");
    assert_eq!(err["effect"], "none");
    assert!(std::fs::read_dir(dir.path())?.next().is_none());
    Ok(())
}

#[test]
fn science_admission_rejects_ambiguous_permissions_before_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let request = root.join("request.json");
    let args = ["--db", "local.nao", "science", "admit", "request.json"];
    for invalid in [
        r#"[]"#,
        r#"{"receiver":"r","definitions":[]} {}"#,
        r#"{"receiver":"r","receiver":"x","definitions":[]}"#,
        r#"{"receiver":"r","definitions":[],"access":null}"#,
        r#"{"receiver":"r","definitions":[],"permissions":{"require_audit":false,"require_audit":true}}"#,
        r#"{"receiver":"r","definitions":[],"permissions":{"limits":{"depth":1,"depth":2}}}"#,
        r#"{"receiver":"r","definitions":[],"permissions":{"grant_all":true}}"#,
    ] {
        std::fs::write(&request, invalid)?;
        let failure = client(root).invoke(&args)?;
        let error = cli::failure(&failure)?;
        assert!(!root.join("local.nao").exists());
        assert_eq!(error["code"], "invalid_json");
        assert_eq!(error["effect"], "none");
    }
    std::fs::write(&request, br#"{"receiver":"r","definitions":[]}"#)?;
    let id = client(root).run(&args)?;
    std::fs::write(
        &request,
        serde_json::to_vec(
            &json!({"receiver":"r","definitions":[],"permissions":naome_protocol::science::Permissions::default()}),
        )?,
    )?;
    assert_eq!(id, client(root).run(&args)?);
    Ok(())
}
