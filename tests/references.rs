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
        assert_eq!(
            archive.resolve_head_ref(&entry["reference"].as_str().unwrap().parse()?)?,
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
