use super::*;
use naome_protocol::science::{Permissions, ScienceLimits};

const MEDIA: &str = "application/octet-stream";

#[test]
fn captured_windows_match_reference_bytes_across_storage_layouts() -> Result<()> {
    let mut study = Study::new()?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let tokens = study.define(
        json!({"type":"datatype","constructors":{"sample":[]},"tokens":{"sample":"00ff4100ff4100"}}),
        vec![],
    )?;
    let policy = study.grants(Permissions {
        require_source_bytes: true,
        ..Default::default()
    })?;
    let data = b"\x00\xffA\x00\xffA\x00\xffAZ";
    let blob = study.db.blob(data, study.access)?.id;
    let mut sources = vec![blob];
    for width in [1, 2, 3, 5, 16] {
        let file = study.db.capture(&data[..], MEDIA, width, study.access)?;
        assert_eq!(
            file,
            study.db.capture(&data[..], MEDIA, width, study.access)?
        );
        sources.push(file);
    }
    let mut cases = vec![];
    for source in sources {
        for range in [[0, 1], [9, 10], [0, 3], [3, 6], [1, 9], [0, 10], [0, 7]] {
            let schema = if range == [0, 7] { tokens } else { raw };
            let mut fields = json!({"byte_range":range});
            if schema == tokens {
                fields["value"] = json!(["sample"]);
            }
            let input = study.put(
                Kind::Occurrence,
                fields,
                vec![link("type", schema), link("source-input", source)],
            )?;
            cases.push((input, source, range, schema));
        }
    }
    let head = study
        .db
        .snapshot_id("different partitions", Default::default())?;
    for (input, source, [start, end], schema) in cases {
        let result = study.db.compute(head, policy, input, None, 1000)?;
        assert_eq!(result.sources, [(input, source)].into());
        let read = &result.source_reads[&input];
        assert_eq!(read.byte_range, [start, end]);
        assert_eq!(read.total_bytes, data.len());
        assert_eq!(read.chunk_bytes, None);
        let full = [start, end] == [0, data.len()];
        assert_eq!(
            read.payload_sha256_verified,
            source.is_record().then_some(full)
        );
        assert_eq!(
            json!(read).get("payload_sha256_verified").is_some(),
            source.is_record()
        );
        assert_eq!(result.matched_source_bytes.contains(&input), full);
        if schema == raw {
            assert_eq!(json!(result.value)["hex"], hex::encode(&data[start..end]));
        } else {
            assert_eq!(json!(result.value)["constructor"], "sample");
        }
    }
    Ok(())
}

fn bytes_at(study: &Study, schema: Id, source: Id, fields: Value) -> Result<Id> {
    study.put(
        Kind::Occurrence,
        fields,
        vec![link("type", schema), link("source-input", source)],
    )
}

#[test]
fn token_matches_obey_the_window_limit_even_without_an_explicit_range() -> Result<()> {
    let mut study = Study::new()?;
    let tag = study.define(
        json!({"type":"datatype","constructors":{"tag":[]},"tokens":{"tag":"4142"}}),
        vec![],
    )?;
    let policy = study.grants(Permissions {
        limits: ScienceLimits {
            source_bytes: 1,
            ..Default::default()
        },
        ..Default::default()
    })?;
    let source = study.db.blob(b"AB", study.access)?.id;
    for fields in [
        json!({"value":["tag"]}),
        json!({"value":["tag"],"byte_range":[0,2]}),
    ] {
        let id = bytes_at(&study, tag, source, fields)?;
        let head = study.db.snapshot_id("whole input", Default::default())?;
        rejects(
            study.db.compute(head, policy, id, None, 1000),
            Problem::Limit,
        )?;
    }
    Ok(())
}

#[test]
fn two_visible_bytes_charge_the_complete_reads_at_the_shared_budget_boundary() -> Result<()> {
    use naome_protocol::evaluation::{assess, assess_with_coverage};
    let mut study = Study::new()?;
    let tag = study.define(
        json!({"type":"datatype","constructors":{"tag":[]},"tokens":{"tag":"4141"}}),
        vec![],
    )?;
    let rule = study.define(
        json!({"type":"rule","parameters":["x"],"steps":[
            {"op":"input","name":"x"},{"op":"equal","left":0,"right":0}]}),
        vec![named("parameter", "x", tag)],
    )?;
    let policy = study.grants(Permissions {
        limits: ScienceLimits {
            source_bytes: 2,
            ..Default::default()
        },
        ..Default::default()
    })?;
    let data = [b'A'; 4096];
    let full = study.db.blob(b"AA", study.access)?.id;
    let blob = study.db.blob(&data, study.access)?.id;
    let file = study.db.capture(&data[..], MEDIA, 512, study.access)?;
    let chunk = Id::blob(&data[..512]);
    let query = |source, range: Option<[usize; 2]>| {
        let mut fields = json!({"value":["tag"]});
        if let Some(window) = range {
            fields["byte_range"] = json!(window);
        }
        let id = bytes_at(&study, tag, source, fields)?;
        study.submission(rule, json!({"predicate":"consistent"}), "x", id, policy)
    };
    let mut baseline = query(full, None)?;
    let cases = [
        (query(full, Some([0, 2]))?, full, 2),
        (query(blob, Some([511, 513]))?, blob, 4096),
        (query(file, Some([512, 514]))?, chunk, 512),
        (query(file, Some([511, 513]))?, chunk, 1024),
    ];
    let head = study.db.snapshot("same inventory", Default::default())?;
    // The scan charges records. An identity match needs no extra fetch.
    // Each reader additionally pays for its grant once and every block.
    let mut scan = 0;
    for &id in head.objects.iter().filter(|id| id.is_record()) {
        scan += study.db.resolve(&head, id, "read")?.len();
    }
    baseline.byte_limit = scan;
    assert_eq!(
        assess(&study.db, &head, &baseline)?.result,
        Some(Standing::Supported)
    );
    for (mut q, block, charge) in cases {
        q.byte_limit = scan + PUBLIC.len() + charge - 1;
        let (receipt, gaps) = assess_with_coverage(&study.db, &head, &q)?;
        assert_eq!(receipt.result, Some(Standing::Unresolved), "{charge}");
        assert!(gaps.byte_budget.contains(&block), "{charge}: {gaps:?}");
        assert!(
            receipt
                .open_tasks
                .keys()
                .any(|key| key.code == "source_byte_budget_exhausted")
        );
        q.byte_limit += 1;
        let actual = assess(&study.db, &head, &q)?;
        assert_eq!(actual.result, Some(Standing::Supported), "{charge}");
    }
    Ok(())
}

#[test]
fn no_invalid_or_unchecked_layout_can_certify_a_file() -> Result<()> {
    let mut study = Study::new()?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let policy = study.policy(None)?;
    let file = study
        .db
        .capture(&b"abcdefghij"[..], MEDIA, 3, study.access)?;
    let empty = study.db.capture(&b""[..], MEDIA, 3, study.access)?;
    let head = study.db.snapshot("captures", Default::default())?;
    let original = study.db.read(&head, file, "read")?;
    let replace = |change: fn(&mut Document)| -> Result<Id> {
        let mut d = original.clone();
        change(&mut d);
        study.db.document(&d, study.access)
    };
    let mut bad = vec![];
    for change in [
        (|d: &mut Document| d.scope = "other".into()) as fn(&mut Document),
        |d| d.kind = Kind::Occurrence,
        |d| *d.fields.get_mut("media").unwrap() = json!("text/plain"),
        |d| *d.fields.get_mut("algorithm").unwrap() = json!("unknown"),
        |d| *d.fields.get_mut("sha256").unwrap() = json!("A".repeat(64)),
        |d| *d.fields.get_mut("length").unwrap() = json!(u64::MAX),
        |d| *d.fields.get_mut("length").unwrap() = json!(9),
        |d| d.inputs[1].role = "data".into(),
        |d| d.inputs[0].qualifier = "1".into(),
        |d| d.inputs[1].qualifier = "03".into(),
        |d| d.inputs[2].qualifier = "7".into(),
        |d| d.inputs[3].qualifier = u64::MAX.to_string(),
        |d| d.inputs.swap(0, 1),
        |d| {
            d.inputs.pop();
        },
    ] {
        let src = replace(change)?;
        bad.push((
            bytes_at(&study, raw, src, json!({"byte_range":[0,1]}))?,
            src,
        ));
    }
    let wrong = replace(|d| *d.fields.get_mut("sha256").unwrap() = json!("0".repeat(64)))?;
    let partial = bytes_at(&study, raw, wrong, json!({"byte_range":[2,6]}))?;
    let all = bytes_at(&study, raw, wrong, json!({}))?;
    let explicit = bytes_at(&study, raw, wrong, json!({"byte_range":[0,10]}))?;
    let good = bytes_at(&study, raw, file, json!({}))?;
    let zero = bytes_at(&study, raw, empty, json!({}))?;
    let mut invalid = vec![bytes_at(&study, raw, empty, json!({"byte_range":[0,1]}))?];
    for range in [
        json!([0, 0]),
        json!([8, 2]),
        json!([-1, 1]),
        json!([0, 11]),
        json!([0, u64::MAX]),
        json!([u64::MAX, 0]),
        json!([1.5, 2]),
        json!([0]),
        json!(null),
    ] {
        invalid.push(bytes_at(&study, raw, file, json!({"byte_range":range}))?);
    }
    let view = study.db.snapshot_id("layout checks", Default::default())?;
    let compute = |id| study.db.compute(view, policy, id, None, 1000);
    for id in invalid {
        rejects(compute(id), Problem::InvalidRange(id))?;
    }
    for (id, source) in bad {
        rejects(compute(id), Problem::InvalidPayload(source))?;
    }
    for id in [all, explicit] {
        rejects(compute(id), Problem::InvalidPayload(wrong))?;
    }
    let excerpt = compute(partial)?;
    assert_eq!(json!(excerpt.value)["hex"], "63646566");
    assert_eq!(
        excerpt.source_reads[&partial].payload_sha256_verified,
        Some(false)
    );
    assert!(excerpt.matched_source_bytes.is_empty());
    for id in [good, zero] {
        let result = compute(id)?;
        assert!(result.matched_source_bytes.contains(&id));
        assert_eq!(result.source_reads[&id].payload_sha256_verified, Some(true));
    }
    Ok(())
}

#[test]
fn source_membership_rights_and_withdrawals_are_checked_even_on_retry() -> Result<()> {
    use naome_protocol::profile::PUBLIC;
    let mut study = Study::new()?;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let policy = study.policy(None)?;
    let file = study.db.capture(&b"123456"[..], MEDIA, 2, study.access)?;
    let denied = study
        .db
        .blob(br#"{"purposes":[],"version":1}"#, Id::blob(PUBLIC))?
        .id;
    let blocked = study.db.blob(b"xx", denied)?.id;
    let original = study.db.snapshot("file", Default::default())?;
    let doc = study.db.read(&original, file, "read")?;
    let window = |source| bytes_at(&study, raw, source, json!({"byte_range":[1,3]}));
    let input = window(file)?;
    let hidden = window(study.db.document(&doc, denied)?)?;
    let modified = |target| -> Result<_> {
        let mut d = doc.clone();
        d.inputs[1].target = target;
        window(study.db.document(&d, study.access)?)
    };
    let unreadable = modified(blocked)?;
    let later = Id::blob(b"yy");
    let missing = modified(later)?;
    let before = study.db.snapshot_id("before", Default::default())?;
    study.db.blob(b"yy", study.access)?;
    let after = study.db.snapshot_id("after", [before].into())?;
    let compute = |head, id| study.db.compute(head, policy, id, None, 1000);
    rejects(compute(before, missing), Problem::Unavailable(later))?;
    assert_eq!(json!(compute(after, missing)?.value)["hex"], "3279");
    rejects(compute(after, unreadable), Problem::Unavailable(blocked))?;
    rejects(
        compute(after, hidden),
        Problem::Unavailable(study.db.document(&doc, denied)?),
    )?;
    assert_eq!(json!(compute(before, input)?.value)["hex"], "3233");
    study.db.withdraw(Id::blob(b"34"))?;
    rejects(
        compute(before, input),
        Problem::Unavailable(Id::blob(b"34")),
    )?;
    // Outside the window, membership and a readable length still matter.
    study.db.withdraw(Id::blob(b"56"))?;
    rejects(
        compute(after, missing),
        Problem::Unavailable(Id::blob(b"56")),
    )?;
    Ok(())
}

#[test]
fn small_window_of_a_large_capture_charges_whole_overlapping_blocks_only() -> Result<()> {
    use naome_protocol::evaluation::{assess_with_coverage, default_byte_limit};
    use std::io::Read;
    const MIB: usize = 1 << 20;
    // The unique bytes exceed compute's entire default budget. Generate them
    // directly into capture to avoid holding an additional full file.
    let mut study = Study::new()?;
    let n = study.count()?;
    let unit = study.unit(n, [1, 1])?;
    let rule = study.above(n, unit, 0)?;
    let sequence = study.define(json!({"type":"sequence"}), vec![link("item-type", n)])?;
    let last = study.define(
        json!({"type":"method","parameters":["s"],"steps":[
        {"op":"input","name":"s"},{"op":"at","sequence":0,"index":1}]}),
        vec![named("parameter", "s", sequence), link("result-type", n)],
    )?;
    let blocks = default_byte_limit() / MIB + 1;
    struct Ramp(usize);
    impl Read for Ramp {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let count = buf.len().min(MIB - self.0 % MIB);
            buf[..count].fill((self.0 / MIB) as u8);
            self.0 += count;
            Ok(count)
        }
    }
    let source = study.db.capture(
        Ramp(0).take((blocks * MIB) as u64),
        MEDIA,
        MIB,
        study.access,
    )?;
    let policy = study.grants(Permissions {
        limits: ScienceLimits {
            source_bytes: 2,
            ..Default::default()
        },
        ..Default::default()
    })?;
    let point = 30 * MIB;
    let read = |range| {
        study.put(
            Kind::Occurrence,
            json!({"byte_range":range}),
            vec![link("source-input", source), link("interpret", last)],
        )
    };
    let id = read([point - 1, point + 1])?;
    let wider = read([point - 1, point + 2])?;
    let mut q = study.query(rule, id, policy)?;
    let head = study.db.snapshot("large file", Default::default())?;
    let compute = |id, budget| study.db.compute(head.id()?, policy, id, None, budget);
    let result = compute(id, 1000)?;
    assert_eq!(json!(result.value)["value"], json!([30, 1]));
    assert_eq!(result.source_reads[&id].total_bytes, blocks * MIB);
    rejects(compute(wider, 1000), Problem::Limit)?;
    rejects(compute(id, blocks - 1), Problem::Budget)?;
    q.byte_limit = 2 * MIB;
    let (receipt, coverage) = assess_with_coverage(&study.db, &head, &q)?;
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert!(coverage.byte_budget.contains(&Id::blob(&vec![30; MIB])));
    q.byte_limit += 64 * 1024;
    checked(&study.db, head.id()?, &q, Standing::Supported)?;
    Ok(())
}

#[test]
fn only_reproduced_file_windows_exclude_corrections_in_review_and_impact() -> Result<()> {
    use crate::support::fixture;
    use naome_protocol::{
        profile::PUBLIC,
        review::{RejectionCode, ReviewRequest, ReviewStanding},
    };
    let mut study = Study::with_access(Id::blob(PUBLIC))?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let rule = study.above(count, unit, 0)?;
    let seq = study.define(json!({"type":"sequence"}), vec![link("item-type", count)])?;
    let method = study.define(
        json!({"type":"method","parameters":["s"],"steps":[
        {"op":"input","name":"s"},{"op":"at","sequence":0,"index":0}]}),
        vec![named("parameter", "s", seq), link("result-type", count)],
    )?;
    let selector = study.define(json!({
        "type":"rule","parameters":["change","start","end"],"steps":[
            {"op":"input","name":"change"},{"op":"input","name":"start"},{"op":"input","name":"end"},
            {"op":"greater","left":1,"right":0},{"op":"not","input":3},
            {"op":"greater","left":2,"right":0},{"op":"and","left":4,"right":5}
        ]
    }), ["change","start","end"].map(|name| named("parameter",name,count)).into())?;
    let file = study.db.capture(&b"abcdefgh"[..], MEDIA, 2, study.access)?;
    let restricted =
        study
            .db
            .capture(&b"ijklmnop"[..], MEDIA, 2, support::audit_grant(&study.db)?)?;
    let cut = study.db.snapshot("capture", Default::default())?;
    // The descriptor may be public while its blocks carry a custom grant.
    let limited = study
        .db
        .document(&study.db.read(&cut, restricted, "read")?, study.access)?;
    let cite = |source, fields, binding| {
        study.put(
            Kind::Occurrence,
            fields,
            vec![
                named(
                    "source-input",
                    &json!({"profile":selector,"selector":null}).to_string(),
                    source,
                ),
                link("selector-profile", selector),
                binding,
            ],
        )
    };
    let read = |source| {
        cite(
            source,
            json!({"byte_range":[1,5]}),
            link("interpret", method),
        )
    };
    let input = read(file)?;
    let other = read(limited)?;
    let whole = cite(file, json!({}), link("interpret", method))?;
    let fake = cite(
        file,
        json!({"byte_range":[1,5],"value":[1,1]}),
        link("unit", unit),
    )?;
    let false_report = cite(
        file,
        json!({"byte_range":[1,5],"value":[1,1]}),
        link("interpret", method),
    )?;
    let grant = |allow, omit| -> Result<_> {
        let mut policy = Permissions {
            selectors: if allow { vec![selector] } else { vec![] },
            require_source_bytes: true,
            ..Default::default()
        }
        .document("reader", &study.selected(omit))?;
        policy.fields.insert(
            "keys".into(),
            json!({"data-origin":[fixture::public_key(6)]}),
        );
        policy.fields.insert(
            "input_correction_keys".into(),
            json!({SCOPE:{
                (file.to_string()):[fixture::public_key(9)]
            }}),
        );
        study.db.document(&policy, study.access)
    };
    let policy = grant(true, None)?;
    let no_selector = grant(false, None)?;
    let no_method = grant(true, Some(method))?;
    let signed = |id| -> Result<_> {
        let mut q = study.query(rule, id, policy)?;
        let argument = study.put(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"observed"}),
            vec![
                link("claim", q.target),
                link("science-rule", rule),
                named("input", "x", id),
            ],
        )?;
        fixture::sign(&study.db, argument, SCOPE, "data-origin", 6)?;
        q.arguments = argument.into();
        Ok(q)
    };
    let q = signed(input)?;
    let restricted_q = signed(other)?;
    let before = study.db.snapshot_id("prior", [cut.id()?].into())?;
    let (prior, proof) = study.db.assess_and_deposit(before, &q)?;
    let (private, restricted_proof) = study.db.assess_and_deposit(before, &restricted_q)?;
    for report in [&proof, &restricted_proof] {
        assert_eq!(report.result, Some(Standing::Supported));
    }
    let correct = |offset| -> Result<_> {
        let notice = study.put(
            Kind::Notice,
            json!({"action":"correct-input",
          "coverage":{"profile":selector,"selector":[offset,1]}}),
            vec![
                link("source-version", file),
                link("selector-profile", selector),
                link("evidence", study.source),
            ],
        )?;
        fixture::sign(&study.db, notice, SCOPE, "input-correction", 9)?;
        Ok(notice)
    };
    let outside = correct(5)?;
    let after = study.db.snapshot("outside", [before].into())?;
    let inside = correct(4)?;
    let current = study.db.snapshot("inside", [after.id()?].into())?;
    let peer = Archive::memory()?;
    for view in [&study.db.head(before)?, &after, &current] {
        assert_eq!(peer.merge_head(&study.db, view.id()?)?, view.id()?);
    }
    let review = |db: &Archive, head, receipt, standing| -> Result<_> {
        let request: ReviewRequest = serde_json::from_value(json!({
            "horizon":head,"feature_cutoff":before,"policy":policy,"standing":standing,
            "independent_roles":[],"cases":[{"features":[study.source],"partition":"one",
                "receipt":receipt,"origin":"observed"}]
        }))?;
        Ok(db.review_evidence(&request)?.rows[0]
            .rejection
            .as_ref()
            .map(|r| r.code))
    };
    for db in [&study.db, &peer] {
        let head = after.id()?;
        let now = current.id()?;
        let history = db.replay_assessment(&current, prior)?;
        assert!(history.matches);
        assert_eq!(history.replayed, proof);
        let calc = db.compute(head, policy, input, None, 1000)?;
        assert_eq!(calc.sources, [(input, file)].into());
        assert_eq!(calc.source_reads[&input].interpreter, Some(method));
        assert_eq!(calc.source_reads[&input].byte_range, [1, 5]);
        assert_eq!(calc.source_reads[&input].total_bytes, 8);
        rejects(
            db.compute(head, no_method, input, None, 1000),
            Problem::Unadmitted(method),
        )?;
        let report = db.impact_head(head, outside, 1000, Some(policy))?;
        assert_eq!(report.outside_scope["occurrence"], [input].into());
        assert!(report.outside_scope["assessment"].contains(&prior));
        for id in [fake, whole, false_report] {
            assert!(report.needs_reassessment["occurrence"].contains(&id));
        }
        for policy in [no_selector, no_method] {
            let open = db.impact_head(head, outside, 1000, Some(policy))?;
            assert!(open.needs_reassessment["occurrence"].contains(&input));
            checked(
                db,
                head,
                &Query {
                    policy,
                    ..q.clone()
                },
                Standing::Unresolved,
            )?;
        }
        let hit = db.impact_head(now, inside, 1000, Some(policy))?;
        assert!(hit.by_kind["occurrence"].contains(&input));
        assert!(hit.by_kind["assessment"].contains(&prior));
        checked(db, head, &q, Standing::Supported)?;
        checked(db, now, &q, Standing::Unresolved)?;
        for id in [prior, private] {
            assert!(db.resolve_head(head, id, "audit").is_err());
            assert_eq!(review(db, head, id, ReviewStanding::Current)?, None);
        }
        assert_eq!(
            review(db, now, prior, ReviewStanding::Current)?,
            Some(RejectionCode::ReassessmentRequired)
        );
        assert_eq!(review(db, now, prior, ReviewStanding::Historical)?, None);
    }
    // A once-proven exclusion cannot be reused when the recipient loses a
    // block needed to reproduce the range. The sender retains its own view.
    let lost = Id::blob(b"cd");
    peer.withdraw(lost)?;
    let head = after.id()?;
    rejects(
        peer.compute(head, policy, input, None, 1000),
        Problem::Unavailable(lost),
    )?;
    let open = peer.impact_head(head, outside, 1000, Some(policy))?;
    assert!(open.needs_reassessment["occurrence"].contains(&input));
    assert!(open.needs_reassessment["assessment"].contains(&prior));
    assert!(review(&peer, head, prior, ReviewStanding::Historical)?.is_some());
    assert_eq!(
        review(&study.db, head, prior, ReviewStanding::Current)?,
        None
    );
    Ok(())
}
