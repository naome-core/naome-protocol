use anyhow::Result;
use naome_protocol::{
    profile::{Document, Kind, PUBLIC},
    store::{Archive, ArchiveError, HeadRef, RecordRef},
    wire::Id,
};
use serde_json::json;
use std::collections::BTreeMap;

fn doc(n: usize) -> Result<Document> {
    Document::new(
        Kind::Question,
        &format!("investigation {n}"),
        "test",
        json!({}),
        vec![],
    )
}

fn prefix(id: &Id) -> String {
    id.to_string()[4..8].to_owned()
}

// Find real colliding IDs without injecting any catalog rows.
fn collision(grants: [Id; 2]) -> Result<[(Document, Id); 2]> {
    let mut first = BTreeMap::new();
    for n in 0..10_000 {
        let d = doc(n)?;
        let id = Id::record(&d.encode(grants[n % 2])?.encode());
        if n % 2 == 0 {
            first.insert(prefix(&id), (d, id));
        } else if let Some(other) = first.remove(&prefix(&id)) {
            return Ok([other, (d, id)]);
        }
    }
    anyhow::bail!("no four-digit collision")
}

#[test]
fn prefixes_cannot_change_wire_ids_or_consider_other_scopes() -> Result<()> {
    for invalid in ["", "a", "123", "ABCD", "a:b:f1d0", "0cab ", "1:0:xyz1"] {
        assert!(invalid.parse::<RecordRef>().is_err());
        assert!(invalid.parse::<HeadRef>().is_err());
    }
    assert!("1:1:1234".parse::<RecordRef>().is_err());
    assert!("1:0:1234".parse::<HeadRef>().is_err());
    assert!(
        Id::record(b"record")
            .to_string()
            .parse::<HeadRef>()
            .is_err()
    );
    assert!("@".parse::<RecordRef>().is_err());
    assert!("1:0:1234".parse::<Id>().is_err());
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let custom = archive
        .blob(br#"{"purposes":["analyze"],"version":1}"#, public)?
        .id;
    let [(a, readable), (b, private)] = collision([public, custom])?;
    archive.document(&a, public)?;
    archive.document(&b, custom)?;
    let head = archive.snapshot_id("data", Default::default())?;
    let pin = prefix(&readable).parse()?;
    let resolve = |purpose| archive.resolve_record_ref(head, &pin, purpose);
    assert_eq!(resolve("read")?, readable);
    assert_eq!(resolve("analyze")?, private);
    assert!(matches!(
        resolve("unknown").unwrap_err().downcast_ref(),
        Some(ArchiveError::UnavailableInput)
    ));
    archive.withdraw(custom)?;
    assert_eq!(resolve("read")?, readable);
    assert!(matches!(
        resolve("analyze").unwrap_err().downcast_ref(),
        Some(ArchiveError::UnavailableInput)
    ));
    Ok(())
}

#[test]
fn head_collisions_and_competing_tips_are_explicit() -> Result<()> {
    let archive = Archive::memory()?;
    let mut seen = BTreeMap::new();
    assert_eq!(
        archive
            .resolve_head_ref(&HeadRef::default())
            .unwrap_err()
            .downcast_ref(),
        Some(&ArchiveError::NoSnapshot)
    );
    for n in 0..2000 {
        let source = format!("source{n}");
        let id = archive.snapshot_id(&source, Default::default())?;
        if let Some(previous) = seen.insert(prefix(&id), id) {
            for pin in ["@", &prefix(&previous), &id.to_string()[..8]] {
                assert_eq!(
                    archive
                        .resolve_head_ref(&pin.parse()?)
                        .unwrap_err()
                        .downcast_ref(),
                    Some(&ArchiveError::AmbiguousHeadReference)
                );
            }
            assert_eq!(
                archive.resolve_head_ref(&format!("@{source}").parse()?)?,
                id
            );
            return Ok(());
        }
    }
    anyhow::bail!("no four-digit collision")
}

#[cfg(feature = "cli")]
#[path = "support/cli.rs"]
pub mod cli;

#[cfg(feature = "cli")]
#[test]
fn cli_follows_visible_history_and_keeps_exchange_and_signatures_pinned() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.nao");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let [(a, first), (b, second)] = collision([public; 2])?;
    archive.document(&a, public)?;
    let parent = archive.snapshot_id("lab", Default::default())?;
    archive.document(&b, public)?;
    let both = archive.snapshot_id("lab", [parent].into())?;
    let branch = archive
        .selected_snapshot("branch", [parent].into(), [second].into())?
        .id()?;
    let pinned = parent.to_string();
    let head = &pinned[4..14];
    let record = prefix(&first);
    let cli = cli::Cli(&path, dir.path());
    let before = std::fs::read(&path)?;
    let show = |h: &str| cli.run(&["show", h, &record]);
    assert_eq!(show(head)?, json!(a));
    assert_eq!(show("@branch")?, json!(b));
    cli.reject(&["show", "@", &record], "ambiguous_head_reference")?;
    let error = cli.reject(&["show", "@lab", &record], "ambiguous_record_reference")?;
    for id in [first, second] {
        assert!(!error.to_string().contains(&id.to_string()));
    }
    let question = cli.run(&["question", &record, "--head", head])?;
    assert_eq!(question["head"], pinned);
    cli.reject(&["question", &record], "ambiguous_head_reference")?;
    assert_eq!(
        cli.run(&["search", "--head", head, "--inventory", "100"])?["ids"],
        json!([first])
    );
    assert_eq!(
        cli.run(&["custody", "head", head, "--manifest"])?["source"],
        "lab"
    );
    for args in [
        &["open", head][..],
        &["merge", "--source", "evidence.nao", head],
        &["sign", head, &record, "key", "role", "scope"],
        &["verify", head, &record, &record, "role", "scope", "key"],
        &["withdraw", head],
    ] {
        cli.reject(args, "invalid_arguments")?;
    }
    let literal = first.to_string();
    assert_eq!(
        cli.run(&["history", "--record", &literal])?["record"],
        literal
    );
    cli.reject(&["history", "--tips", ""], "invalid_source_name")?;
    for args in [
        &["history", "--tips", "lab", "--head", head][..],
        &["history", "--tips", "lab", "--record", &record],
        &[
            "history", "--tips", "lab", "--record", &record, "--head", head,
        ],
        &["describe", "show", "--capabilities"],
        &["resolve", head, &literal, "output"],
        &["custody", "tips", "lab"],
        &["custody", "review", "path", &literal],
        &["custody", "range", head, &literal, "0", "1", "output"],
        &[
            "custody", "capture", "lab", &literal, "path", "--parent", head,
        ],
        &["capabilities"],
    ] {
        cli.reject(args, "invalid_arguments")?;
    }
    assert!(!dir.path().join("output").exists());
    let args = [
        "history", "--record", &record, "--head", head, "--limit", "1",
    ];
    let mut page = cli.report(&args)?;
    let mut entries = BTreeMap::new();
    loop {
        let entry = &page["data"]["entries"][0];
        let id = serde_json::from_value::<Id>(entry["head"].clone())?;
        let local = archive
            .references(None, "read")
            .compact("HistoryEntry", entry)?;
        assert_eq!(
            archive.resolve_head_ref(&local["head"].as_str().unwrap().parse()?)?,
            id
        );
        if id != parent {
            assert_eq!(entry["parents"], json!([parent]));
        }
        assert!(
            entries
                .insert(id, entry["readable"].as_bool().unwrap())
                .is_none()
        );
        let Some(after) = page["resume"]["value"].as_str() else {
            break;
        };
        assert_eq!(page["next_action"], "continue_scan");
        page = cli.report(&[&args[..], &["--after", after]].concat())?;
    }
    assert_eq!(
        entries,
        [(parent, true), (branch, false), (both, true)].into()
    );
    assert_eq!(before, std::fs::read(&path)?);
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn show_selects_the_same_permitted_member_for_decoding_and_publication() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.nao");
    let archive = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let custom = archive
        .blob(br#"{"purposes":["analyze"],"version":1}"#, public)?
        .id;
    let [(a, first), (b, second)] = collision([public, custom])?;
    archive.document(&a, public)?;
    archive.document(&b, custom)?;
    let snapshot = archive.snapshot("lab", Default::default())?;
    let head = snapshot.id()?;
    let cli = cli::Cli(&path, dir.path());
    let both = prefix(&first);
    for (purpose, id, doc, grant) in [("read", first, a, public), ("analyze", second, b, custom)] {
        let args = ["show", "@", &both, "--purpose", purpose];
        assert_eq!(cli.run(&args)?, json!(doc));
        assert_eq!(archive.read(head, id, purpose)?, doc);
        assert_eq!(archive.read(&snapshot, id, purpose)?, doc);
        let write = [&args[..], &["--output", purpose]].concat();
        assert_eq!(cli.report(&write)?["effect"], "file_published");
        cli.reject(&write, "output_exists")?;
        assert_eq!(
            std::fs::read(dir.path().join(purpose))?,
            doc.encode(grant)?.encode()
        );
    }
    archive.withdraw(custom)?;
    for selection in [&both, &second.to_string()] {
        cli.reject(
            &[
                "show",
                "@",
                selection,
                "--purpose",
                "analyze",
                "--output",
                "hidden",
            ],
            "unavailable_input",
        )?;
    }
    assert!(!dir.path().join("hidden").exists());
    assert!(archive.resolve(&snapshot, second, "analyze").is_err());
    Ok(())
}

#[test]
fn binary_prefix_ranges_include_both_nibbles_and_never_round() -> Result<()> {
    let a = Archive::memory()?;
    let head = a.snapshot_id("numbers", Default::default())?;
    for end in 8..=68 {
        let text = head.to_string();
        for input in [&text[4..end], &text[..end]] {
            assert_eq!(a.resolve_head_ref(&input.parse()?)?, head);
        }
    }
    for absent in ["0000", "ffff", "fffff", "1:1:fffffffffffffff"] {
        assert_eq!(
            a.resolve_head_ref(&absent.parse()?)
                .unwrap_err()
                .downcast_ref(),
            Some(&ArchiveError::UnknownSnapshot)
        );
    }
    Ok(())
}

#[test]
fn cursors_keep_full_classed_bytes_and_distinct_domains() -> Result<()> {
    use naome_protocol::store::{RecordCursor, search::SearchCursor};
    let head: Id =
        "1:1:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".parse()?;
    let record: Id =
        "1:0:202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f".parse()?;
    let body =
        "AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fACAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_";
    let scan = RecordCursor { head, record };
    let search = SearchCursor { view: head, record };
    assert_eq!(scan.to_string(), format!("r{body}"));
    assert_eq!(search.to_string(), format!("s{body}"));
    assert_eq!(
        serde_json::from_value::<SearchCursor>(json!(search))?,
        search
    );
    assert_eq!(serde_json::from_value::<RecordCursor>(json!(scan))?, scan);
    assert!(search.to_string().parse::<RecordCursor>().is_err());
    assert!(scan.to_string().parse::<SearchCursor>().is_err());
    for bad in [
        format!("{head}/{record}"),
        format!("{head}/{head}/{head}/{record}"),
        format!("r{body}="),
        format!("s{body}="),
        format!("r{}", &body[1..]),
        format!("s!{}", &body[1..]),
        RecordCursor {
            head: record,
            record,
        }
        .to_string(),
        SearchCursor {
            view: head,
            record: head,
        }
        .to_string(),
    ] {
        assert!(bad.parse::<RecordCursor>().is_err());
        assert!(bad.parse::<SearchCursor>().is_err());
    }
    Ok(())
}

fn short(id: Id) -> String {
    let name = id.to_string()[4..16].to_owned();
    if id.is_record() {
        name
    } else {
        format!("b:{name}")
    }
}

#[test]
fn presentation_uses_declared_slots_only_even_in_maps_nested_terms_and_literals() -> Result<()> {
    use naome_protocol::profile::link;
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let known = db.document(&doc(1)?, public)?;
    let blob = db.blob(b"reference", public)?.id;
    let missing = Id::record(b"external");
    let stored = Document::new(
        Kind::Occurrence,
        &known.to_string(),
        "q",
        json!({
            "id":known,"record":short(known),"inputs":[{"target":known}],
            "params":{(known.to_string()):blob}, "$serde_json::private::Number":"unchanged",
        }),
        vec![
            link("record", known),
            link("content", blob),
            link("unknown", missing),
        ],
    )?;
    let head = db.snapshot_id("view", Default::default())?;
    let names = db.references(Some(head), "read");
    let value = names.compact("Document", &stored)?;
    assert_eq!(value["fields"], json!(stored.fields));
    assert_eq!(value["subject"], known.to_string());
    for (i, key) in [short(known), short(blob), missing.to_string()]
        .iter()
        .enumerate()
    {
        assert_eq!(&value["inputs"][i]["target"], key);
    }
    let bytes = serde_json::to_vec(&value)?;
    assert_eq!(names.decode::<Document>("Document", &bytes)?, stored);
    assert_eq!(names.expand("Document", value)?, json!(stored));
    assert!(serde_json::from_slice::<Document>(&bytes).is_err());
    let measurement = json!({
        "sources":[[known,blob]],
        "source_reads":{(known.to_string()):{"interpreter":known}},
        "derivations":{(known.to_string()):{"type":"term","schema":known,"constructor":known,
            "args":[{"type":"json","schema":known,"value":{"schema":known,"record":blob}}]}},
        "assumptions":[known],
    });
    let presentation = names.compact("Calculation", &measurement)?;
    assert_eq!(
        presentation["sources"],
        json!([[short(known), short(blob)]])
    );
    assert_eq!(
        presentation["source_reads"][short(known)]["interpreter"],
        short(known)
    );
    let derived = &presentation["derivations"][short(known)];
    assert_eq!(derived["constructor"], known.to_string());
    assert_eq!(derived["args"][0]["schema"], short(known));
    assert_eq!(
        derived["args"][0]["value"],
        json!({"schema":known,"record":blob})
    );
    assert_eq!(names.expand("Calculation", presentation)?, measurement);
    let diagnostic = json!({"argument":known,"calibration":known,"fields":{"target":known}});
    assert_eq!(names.compact("ReceiptBranch", &diagnostic)?, diagnostic);
    let duplicates = json!({"source_reads":{ (short(known)): {},(known.to_string()):{} }});
    assert_eq!(
        names
            .expand("Calculation", duplicates)
            .unwrap_err()
            .downcast_ref(),
        Some(&ArchiveError::InvalidReference)
    );
    db.withdraw(blob)?;
    assert_eq!(names.compact("member", &blob)?, json!(blob));
    assert!(names.resolve(&short(blob).parse()?).is_err());
    Ok(())
}

#[test]
fn prefixes_follow_the_selected_purpose_and_do_not_leak_a_hidden_collision() -> Result<()> {
    let db = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let use_only = db
        .blob(br#"{"purposes":["analyze"],"version":1}"#, public)?
        .id;
    let [(left, read), (right, analyze)] = collision([public, use_only])?;
    db.document(&left, public)?;
    let prior = db.snapshot_id("scope", Default::default())?;
    db.document(&right, use_only)?;
    let head = db.snapshot_id("scope", [prior].into())?;
    let request = json!({"all":[{"link":{"direction":"out","filter":{"id":prefix(&read)}}},
        {"field":{"path":["id"],"test":{"eq":{"id":prefix(&read)}}}}]});
    let reference = db
        .references(Some(prior), "read")
        .expand("Filter", request.clone())?;
    for (purpose, allowed, other) in [("read", read, analyze), ("analyze", analyze, read)] {
        let names = db.references(Some(head), purpose);
        let full = names.expand("Filter", request.clone())?;
        if purpose == "read" {
            assert_eq!(full, reference);
        }
        assert_eq!(full["all"][0]["link"]["filter"]["id"], json!(allowed));
        assert_eq!(full["all"][1], request["all"][1]);
        assert_eq!(names.compact("member", &allowed)?, short(allowed));
        assert_eq!(names.compact("member", &other)?, json!(other));
    }
    assert!(
        db.references(None, "analyze")
            .resolve(&prefix(&read).parse()?)
            .is_err()
    );
    db.withdraw(use_only)?;
    let names = db.references(Some(head), "analyze");
    assert_eq!(
        names.expand("Filter", request).unwrap_err().downcast_ref(),
        Some(&ArchiveError::UnavailableInput)
    );
    Ok(())
}

#[test]
fn one_policy_across_readers_stays_bound_to_the_usage_and_horizon() -> Result<()> {
    use naome_protocol::store::{Selection, search::Filter};
    let dir = tempfile::tempdir()?;
    let partial = dir.path().join("partial.nao");
    let source = Archive::memory()?;
    let grant = source
        .blob(
            br#"{"purposes":["read","observe"],"version":1}"#,
            Id::blob(PUBLIC),
        )?
        .id;
    let data = doc(42)?;
    let id = source.document(&data, grant)?;
    let head = source.snapshot_id("observations", Default::default())?;
    source.extract(
        head,
        &partial,
        &Selection::Except([id].into()),
        Default::default(),
    )?;
    let db = Archive::memory()?;
    db.merge_head(&Archive::open_for_read(&partial)?, head)?;
    let view = db.head(head)?;
    let key: RecordRef = short(id).parse()?;
    let all: Filter = serde_json::from_value(json!({"all":[]}))?;
    let check = |purpose: &str, allowed: bool| -> Result<()> {
        let refs = db.references(Some(head), purpose);
        let page = db.search_records(&view, &all, purpose, 10, None)?;
        assert_eq!(page.examined, usize::from(allowed));
        assert_eq!(page.limited, !allowed);
        assert_eq!(page.ids, if allowed { vec![id] } else { vec![] });
        for read in [db.read(&view, id, purpose), db.read(head, id, purpose)] {
            if allowed {
                assert_eq!(read?, data)
            } else {
                assert!(read.is_err())
            }
        }
        if allowed {
            assert_eq!(refs.resolve_all(&[key.clone(), key.clone()])?, [id, id]);
            assert_eq!(refs.compact("member", &id)?, json!(short(id)));
        } else {
            assert_eq!(
                refs.resolve(&key).unwrap_err().downcast_ref(),
                Some(&ArchiveError::UnavailableInput)
            );
            assert_eq!(refs.compact("member", &id)?, json!(id));
        }
        Ok(())
    };
    check("read", false)?;
    db.merge_points(&source, head, [id].into(), Default::default())?;
    check("read", true)?;
    check("observe", false)?;
    db.merge_head(&source, head)?;
    check("observe", true)?;
    check("read", true)?;
    check("other", false)?;
    db.withdraw(grant)?;
    check("observe", false)?;
    check("read", false)
}

#[test]
fn omitted_collisions_only_compete_once_the_same_view_gains_access() -> Result<()> {
    use naome_protocol::store::Selection;
    let dir = tempfile::tempdir()?;
    let partial = dir.path().join("partial.nao");
    let origin = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let [(a, first), (b, second)] = collision([public; 2])?;
    let key = prefix(&first).parse()?;
    origin.document(&a, public)?;
    origin.document(&b, public)?;
    let head = origin.snapshot_id("lab", Default::default())?;
    origin.extract(
        head,
        &partial,
        &Selection::Except([second].into()),
        Default::default(),
    )?;
    let receiver = Archive::memory()?;
    // Both records can be present in local storage without both being
    // disclosed under this particular pin.
    receiver.document(&b, public)?;
    receiver.merge_head(&Archive::open_for_read(&partial)?, head)?;
    let scope = receiver.references(Some(head), "read");
    assert_eq!(scope.resolve(&key)?, first);
    assert_eq!(scope.compact("member", &second)?, json!(second));
    assert_eq!(
        receiver.local_record_ref(&key).unwrap_err().downcast_ref(),
        Some(&ArchiveError::AmbiguousRecordReference)
    );
    receiver.merge_head(&origin, head)?;
    assert_eq!(
        scope.resolve(&key).unwrap_err().downcast_ref(),
        Some(&ArchiveError::AmbiguousRecordReference)
    );
    assert_eq!(scope.resolve(&short(first).parse()?)?, first);
    let point = Archive::memory()?;
    point.merge_points(&origin, head, [first].into(), Default::default())?;
    // A standalone point proof pins both names independently. No snapshot
    // inventory or private object catalog becomes searchable by accepting it.
    assert_eq!(point.read(head, first, "read")?, a);
    let point_view = point.references(Some(head), "read");
    assert_eq!(point_view.compact("member", &first)?, json!(first));
    assert_eq!(
        point_view.resolve(&key).unwrap_err().downcast_ref(),
        Some(&ArchiveError::UnknownSnapshot)
    );
    assert!(point.references(Some(head), "audit").resolve(&key).is_err());
    assert!(point.local_record_ref(&key).is_err());
    assert!(
        point
            .resolve_head_ref(&head.to_string()[4..16].parse()?)
            .is_err()
    );
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn default_cli_round_trips_native_slots_and_scopes_without_an_extra_lookup() -> Result<()> {
    use naome_protocol::profile::link;
    use serde_json::Value;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("view.nao");
    let cli = cli::Cli(&file, dir.path());
    let run = |args: &[&str]| cli::data(&cli.local().args(args).output()?);
    let send = |args: &[&str], data: &[u8]| cli::pipe(cli.local().args(args), data);
    let question = doc(1)?;
    let known = Id::record(&question.encode(Id::blob(PUBLIC))?.encode());
    let first = cli::data(&send(&["put", "-"], &serde_json::to_vec(&question)?)?)?;
    assert_eq!(first, short(known));
    let bytes = b"anchored data";
    let blob = Id::blob(bytes);
    std::fs::write(dir.path().join("input"), bytes)?;
    let payload = run(&["blob", "input"])?;
    assert_eq!(payload["id"], short(blob));
    assert_eq!(
        run(&["refs", "--local", &short(known), &short(blob)])?,
        json!([known, blob])
    );
    let parent = run(&["snapshot", "lab"])?;
    let parent = parent.as_str().unwrap();
    let pin = run(&["refs", "--snapshots", parent, "@lab"])?;
    assert_eq!(pin[0], pin[1]);
    assert_eq!(parent, &pin[0].as_str().unwrap()[4..16]);
    let raw = format!(
        r#"{{"kind":"plan","scope":"obs","subject":"{}","fields":{{"target":"{}","inputs":[{{"target":"{}"}}],"x":123.45678901234567890123456789123456789}},"inputs":[{{"target":"{}","role":"question"}},{{"role":"source","target":"{}"}}]}}"#,
        known,
        known,
        short(known),
        short(known),
        short(blob)
    );
    let plan = cli::data(&send(&["put", "--head", parent, "-"], raw.as_bytes())?)?;
    let id = plan.as_str().unwrap();
    let snapshot = run(&["snapshot", "--continue"])?;
    let head = snapshot.as_str().unwrap();
    assert_eq!(run(&["status"])?["archive"]["full_snapshot"]["id"], head);
    let full: Id = serde_json::from_value(run(&["refs", "--snapshots", head])?[0].clone())?;
    let key: Id = serde_json::from_value(run(&["refs", "--head", head, id])?[0].clone())?;
    let db = Archive::open_for_read(&file)?;
    let canonical = db.read(full, key, "read")?;
    assert_eq!(
        canonical.inputs,
        vec![link("question", known), link("source", blob)]
    );
    assert_eq!(
        key,
        Id::record(&canonical.encode(Id::blob(PUBLIC))?.encode())
    );
    let file_before = std::fs::read(&file)?;
    let shown = run(&["show", "@", id])?;
    assert_eq!(shown["inputs"][0]["target"], short(known));
    assert_eq!(shown["inputs"][1]["target"], short(blob));
    assert_eq!(shown["fields"]["target"], json!(known));
    assert_eq!(shown["fields"]["inputs"][0]["target"], short(known));
    assert_eq!(
        shown["fields"]["x"].to_string(),
        "123.45678901234567890123456789123456789"
    );
    assert_eq!(cli.run(&["show", head, id])?, json!(canonical));
    let names = db.references(Some(full), "read");
    for (ty, argv) in [
        (
            "QuestionView",
            vec!["question", first.as_str().unwrap(), "--head", head],
        ),
        ("ArgumentGraph", vec!["explain", head, id]),
        ("Head", vec!["custody", "head", head]),
        ("Manifest", vec!["custody", "head", head, "--manifest"]),
        (
            "HistoryPage",
            vec!["history", "--head", head, "--record", id],
        ),
        ("RecordPage", vec!["search", "--inventory", "100"]),
        ("Document", vec!["show", "@", id]),
    ] {
        let response = run(&argv)?;
        let original = cli.run(&argv)?;
        assert!(
            response.to_string().len() < original.to_string().len(),
            "{ty}"
        );
        assert_eq!(names.expand(ty, response)?, original, "{ty}");
    }
    let mut next = None::<String>;
    let mut seen = 0;
    loop {
        let mut args = vec!["history", "--limit", "1"];
        if let Some(after) = &next {
            args.extend(["--after", after]);
        }
        let page = cli::report(&cli.local().args(&args).output()?)?;
        seen += page["data"]["entries"].as_array().unwrap().len();
        let Some(cursor) = page["resume"]["value"].as_str() else {
            break;
        };
        assert_eq!(cursor.len(), 12);
        assert!(page["data"].get("after").is_none());
        next = Some(cursor.to_owned());
        assert!(seen < 3);
    }
    assert_eq!(seen, 2);
    let query =
        json!({"filter":{"link":{"direction":"out","filter":{"id":short(known)}}},"since":parent});
    let page = cli::data(&send(&["search", "-"], &serde_json::to_vec(&query)?)?)?;
    assert_eq!(page["since"], parent);
    assert_eq!(page["hits"][0]["id"], id);
    assert_eq!(page["hits"][0]["links"][0]["source"], id);
    assert_eq!(page["hits"][0]["links"][0]["target"], short(known));
    let full_query = names.expand("SearchQuery", query)?;
    let full_response =
        cli::data(&cli.stdin(&["search", "-"], &serde_json::to_vec(&full_query)?)?)?;
    assert_eq!(names.expand("SearchPage", page)?, full_response);
    run(&["show", head, &short(blob), "--output", "original"])?;
    assert_eq!(std::fs::read(dir.path().join("original"))?, bytes);
    assert_eq!(std::fs::read(&file)?, file_before);
    let repeated = cli::data(&send(
        &["put", "--head", head, "-"],
        &serde_json::to_vec(&shown)?,
    )?)?;
    assert_eq!(repeated, plan);
    let mut extension = shown;
    extension["inputs"][0]["target"] = json!("not-an-id");
    let failure = cli::failure(&send(
        &["put", "--head", head, "-"],
        &serde_json::to_vec(&extension)?,
    )?)?;
    assert_eq!(failure["code"], "invalid_reference");
    assert_eq!(
        run(&["status"])?["archive"]["pending_objects"],
        Value::from(0)
    );
    Ok(())
}
