use super::*;
use naome_protocol::science::Permissions;

impl Study {
    fn correction_policy(&self, source: Id, grants: Permissions) -> Result<Id> {
        let mut policy = grants.document("reader", &self.definitions)?;
        policy.fields.insert(
            "input_correction_keys".into(),
            json!({SCOPE:{(source.to_string()):[crate::support::fixture::public_key(9)]}}),
        );
        self.db.document(&policy, self.access)
    }

    pub(super) fn count(&mut self) -> Result<Id> {
        let dim = self.define_for("*", json!({"type":"dimension","powers":[]}), vec![])?;
        self.define_for(
            "*",
            json!({"type":"quantity"}),
            vec![link("dimension", dim)],
        )
    }

    pub(super) fn digit(&mut self, quantity: Id, unit: Id) -> Result<Id> {
        let bytes = self.define(
            json!({"type":"sequence"}),
            vec![link("item-type", quantity)],
        )?;
        self.define(
            json!({"type":"method","parameters":["bytes"],"steps":[
            {"op":"input","name":"bytes"},
            {"op":"length","sequence":0}, {"op":"constant","value":[1,1]},
            {"op":"equal","left":1,"right":2},
            {"op":"at","sequence":0,"index":0}, {"op":"constant","value":[48,1]},
            {"op":"constant","value":[47,1]}, {"op":"constant","value":[58,1]},
            {"op":"greater","left":4,"right":6}, {"op":"greater","left":7,"right":4},
            {"op":"subtract","left":4,"right":5}
        ],"requires":[3,8,9]}),
            vec![
                named("parameter", "bytes", bytes),
                named("result-kind", "1", quantity),
                named("unit", "2", unit),
                named("unit", "5", unit),
                named("unit", "6", unit),
                named("unit", "7", unit),
                link("result-type", quantity),
            ],
        )
    }
}

#[test]
fn decode_an_excerpt_compare_the_report_and_replay_on_a_second_peer() -> Result<()> {
    let mut study = Study::new()?;
    let quantity = study.count()?;
    let unit = study.unit(quantity, [1, 1])?;
    let parser = study.digit(quantity, unit)?;
    let rule = study.above(quantity, unit, 5)?;
    let token = study.define(
        json!({"type":"datatype","constructors":{"four":[]},"tokens":{"four":"34"}}),
        vec![],
    )?;
    let source = study.db.blob(b"event=4.", Id::blob(PUBLIC))?.id;
    let observation = |binding, fields| {
        study.put(
            Kind::Occurrence,
            fields,
            vec![link("source-input", source), binding],
        )
    };
    let parse = |fields| observation(link("interpret", parser), fields);
    let correct = parse(json!({"byte_range":[6,7]}))?;
    let false_report = parse(json!({"byte_range":[6,7],"value":[7,1]}))?;
    let bad_format = parse(json!({"byte_range":[7,8]}))?;
    let extra = parse(json!({}))?;
    let unchecked = observation(link("unit", unit), json!({"value":[7,1]}))?;
    let four = observation(
        link("type", token),
        json!({"value":["four"],"byte_range":[6,7]}),
    )?;
    let wrong = observation(
        link("type", token),
        json!({"value":["four"],"byte_range":[5,6]}),
    )?;
    let bad_ranges = [
        json!(null),
        json!([6, 6]),
        json!([4, 3]),
        json!([-1, 1]),
        json!([6, 9]),
    ]
    .map(|range| parse(json!({"byte_range":range})))
    .into_iter()
    .collect::<Result<Vec<_>>>()?;
    let strict = study.grants(Permissions {
        require_source_bytes: true,
        ..Default::default()
    })?;
    let q = study.query(rule, correct, strict)?;
    let invalid = study.query(rule, false_report, strict)?;
    let missing = study.query(rule, unchecked, strict)?;
    let trusting = study.query(rule, unchecked, study.policy(None)?)?;
    let refused = study.query(rule, correct, study.policy(Some(parser))?)?;
    let view = study.db.snapshot("raw readings", Default::default())?;
    let head = view.id()?;
    let receiver = Archive::memory()?;
    receiver.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &receiver] {
        let compute = |id| db.compute(head, strict, id, None, 1000);
        let calculated = compute(correct)?;
        assert_eq!(json!(calculated.value)["value"], json!([4, 1]));
        assert_eq!(calculated.source_reads[&correct].interpreter, Some(parser));
        assert_eq!(calculated.source_reads[&correct].total_bytes, 8);
        assert_eq!(compute(four)?.source_reads[&four].byte_range, [6, 7]);
        rejects(compute(wrong), Problem::SourceMismatch(wrong))?;
        rejects(compute(bad_format), Problem::Prerequisite)?;
        rejects(compute(extra), Problem::Prerequisite)?;
        for &bad in &bad_ranges {
            rejects(compute(bad), Problem::InvalidRange(bad))?;
        }
        checked(db, head, &q, Standing::Refuted)?;
        checked(db, head, &trusting, Standing::Supported)?;
        unresolved(db, head, &missing, Problem::UncheckedSource(unchecked))?;
        unresolved(db, head, &invalid, Problem::SourceMismatch(false_report))?;
        unresolved(db, head, &refused, Problem::Unadmitted(parser))?;
    }
    Ok(())
}

#[test]
fn a_common_scale_error_can_preserve_a_ratio_without_verifying_its_operands() -> Result<()> {
    let mut study = Study::new()?;
    let q = study.count()?;
    let unit = study.unit(q, [1, 1])?;
    let parse = study.digit(q, unit)?;
    let divide = study.binary("divide", q, q, q)?;
    let rule = study.above(q, unit, 3)?;
    let pair = |n: u8| -> Result<_> {
        let raw = study.db.blob(&[b'0' + n], study.access)?.id;
        let value = |binding, fields| {
            study.put(
                Kind::Occurrence,
                fields,
                vec![link("source-input", raw), binding],
            )
        };
        let wrong = json!({"value":[n,10]});
        Ok((
            value(link("unit", unit), wrong.clone())?,
            value(link("interpret", parse), json!({}))?,
            value(link("interpret", parse), wrong)?,
        ))
    };
    let (a, x, wrong_x) = pair(7)?;
    let (b, y, wrong_y) = pair(3)?;
    let ratio = |a, b| study.derive(divide, &[("a", a), ("b", b)]);
    let declared = ratio(a, b)?;
    let decoded = ratio(x, y)?;
    let reports = study.policy(None)?;
    let reads = study.grants(Permissions {
        require_source_bytes: true,
        ..Default::default()
    })?;
    let reported = study.query(rule, declared, reports)?;
    let checked_input = study.query(rule, decoded, reads)?;
    let partial = study.query(rule, ratio(x, b)?, reads)?;
    let view = study.db.snapshot("scale", Default::default())?;
    let peer = Archive::memory()?;
    let head = peer.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &peer] {
        let compute = |policy, id| db.compute(head, policy, id, None, 1000);
        let claim = compute(reports, declared)?;
        let observed = compute(reads, decoded)?;
        assert_eq!(json!(claim.value)["value"], json!([7, 3]));
        assert_eq!(claim.value, observed.value);
        assert!(claim.source_reads.is_empty());
        assert!(observed.matched_source_bytes.is_empty() && observed.audits.is_empty());
        for (report, input, wrong) in [(a, x, wrong_x), (b, y, wrong_y)] {
            assert_ne!(
                compute(reports, report)?.value,
                compute(reads, input)?.value
            );
            assert_eq!(observed.source_reads[&input].interpreter, Some(parse));
            rejects(compute(reads, wrong), Problem::SourceMismatch(wrong))?;
        }
        for (query, expected) in [(&reported, claim), (&checked_input, observed)] {
            let receipt = checked(db, head, query, Standing::Refuted)?;
            let [naome_protocol::evaluation::ReceiptBranch::Calculation { calculation }] =
                receipt.branches.as_slice()
            else {
                panic!("missing calculation")
            };
            assert_eq!(calculation.source_reads, expected.source_reads);
            assert_eq!(calculation.sources, expected.sources);
            assert_eq!(calculation.derivations, expected.derivations);
        }
        unresolved(db, head, &partial, Problem::UncheckedSource(b))?;
    }
    Ok(())
}

#[test]
fn a_mapping_is_an_exact_independently_admitted_computation() -> Result<()> {
    let mut s = Study::new()?;
    let qty = s.count()?;
    let unit = s.unit(qty, [1, 1])?;
    let foreign = s.define_for(
        "survey",
        json!({"type":"unit","symbol":"pair","factor":[2,1]}),
        vec![link("quantity", qty)],
    )?;
    let convert = s.define(
        json!({"type":"method","parameters":["original","adjustment"],"steps":[
            {"op":"input","name":"original"},{"op":"input","name":"adjustment"},
            {"op":"subtract","left":0,"right":1}
        ]}),
        vec![
            named("parameter", "original", qty),
            named("parameter", "adjustment", qty),
            link("result-type", qty),
        ],
    )?;
    let rule = s.above(qty, unit, 5)?;
    let raw = s.db.blob(b"three pairs", Id::blob(PUBLIC))?.id;
    let original = s.db.document(
        &Document::new(
            Kind::Occurrence,
            "subsample",
            "survey",
            json!({"value":[3,1]}),
            vec![link("unit", foreign), link("source-input", raw)],
        )?,
        Id::blob(PUBLIC),
    )?;
    let question = s.put(
        Kind::Question,
        json!({"question":"How many are separate?"}),
        vec![],
    )?;
    let unresolved_method = s.undecided(qty)?;
    let other = s.quantity()?;
    let other_unit = s.unit(other, [1, 1])?;
    let incompatible = s.undecided(other)?;
    let map = |scope, adjustment| {
        s.put(Kind::Mapping,
        json!({"source_subject":"subsample","source_scope":scope,"basis":"Remove the overlapping observations."}),
        vec![link("question",question),link("source-value",original),link("method",convert),named("input","adjustment",adjustment)])
    };
    let local = s.number(unit, 1)?;
    let good = map("survey", local)?;
    let pending = map("survey", s.derive(unresolved_method, &[("x", local)])?)?;
    let wrong = map(
        "survey",
        s.derive(incompatible, &[("x", s.number(other_unit, 1)?)])?,
    )?;
    let no_mapping = s.policy(None)?;
    let incorrect = map("other", local)?;
    let leak = map("survey", original)?;
    let unapproved = map("survey", s.number(unit, 2)?)?;
    let policy = Permissions {
        mappings: vec![good, incorrect, leak, pending, wrong],
        ..Default::default()
    }
    .document("reviewer", &s.definitions)?;
    let policy = {
        let mut policy = policy;
        policy.fields.insert(
            "keys".into(),
            json!({"notice":[crate::support::fixture::public_key(6)]}),
        );
        policy
    };
    let p = s.db.document(&policy, Id::blob(PUBLIC))?;
    let q = s.query(rule, good, p)?;
    let direct = s.query(rule, original, p)?;
    let before = s.db.snapshot("mapped", Default::default())?;
    let head = before.id()?;
    let view = s.db.question_at(Some(head), question, 1000)?;
    assert!(view.records.iter().any(|r| r.id == good));
    assert!(view.records.iter().any(|r| r.id == original));
    let compute = |id| s.db.compute(head, p, id, None, 1000);
    let result = compute(good)?;
    assert_eq!(json!(result.value)["value"], json!([5, 1]));
    assert_eq!(result.mappings[&good], original);
    assert!(result.sources.contains(&(original, raw)));
    assert!(result.definitions.contains(&foreign));
    let unknown = compute(pending)?;
    assert_eq!(json!(unknown.value)["type"], "unknown");
    assert_eq!(unknown.mappings[&pending], original);
    assert_eq!(unknown.sources, result.sources);
    rejects(compute(wrong), Problem::Incompatible)?;
    rejects(
        s.db.compute(head, no_mapping, pending, None, 1000),
        Problem::UnadmittedMapping(pending),
    )?;
    rejects(compute(incorrect), Problem::OutsideScope)?;
    rejects(compute(leak), Problem::OutsideScope)?;
    rejects(compute(unapproved), Problem::UnadmittedMapping(unapproved))?;
    unresolved(&s.db, head, &direct, Problem::OutsideScope)?;
    checked(&s.db, head, &q, Standing::Refuted)?;
    {
        use crate::support::fixture;
        let withdraw = |target| -> Result<_> {
            let id = fixture::put(
                &s.db,
                Kind::Notice,
                "subsample",
                "survey",
                json!({"action":"withdraw","reason":"Incorrect count"}),
                vec![link("target", target)],
            )?;
            fixture::sign(&s.db, id, "survey", "notice", 6)?;
            Ok(id)
        };
        let sibling = withdraw(local)?;
        let independent = s.db.snapshot_id("local adjustment", Default::default())?;
        checked(&s.db, independent, &q, Standing::Refuted)?;
        let withdrawn = withdraw(raw)?;
        let after = s.db.snapshot("withdrawn", Default::default())?;
        let peer = Archive::memory()?;
        peer.merge_head(&s.db, after.id()?)?;
        for db in [&s.db, &peer] {
            let report = checked(db, after.id()?, &q, Standing::Unresolved)?;
            assert!(report.applicable_notices.contains(&withdrawn));
            imported_impact(db, after.id()?, &q, withdrawn, sibling)?;
        }
        checked(&s.db, head, &q, Standing::Refuted)?;
    }
    Ok(())
}

#[test]
fn an_admitted_image_overlap_rule_drives_both_routing_and_reassessment() -> Result<()> {
    use crate::support::fixture;
    let mut s = Study::new()?;
    let qty = s.count()?;
    let unit = s.unit(qty, [1, 1])?;
    let rule = s.above(qty, unit, 5)?;
    let tile = s.define(
        json!({"type":"datatype","constructors":{"tile":["xy","xy","xy","xy"]}}),
        vec![named("component-type", "xy", qty)],
    )?;
    let parameters = ["x", "y", "u", "v", "a", "b", "c", "d"];
    let mut steps: Vec<_> = parameters
        .iter()
        .map(|name| json!({"op":"input","name":name}))
        .collect();
    for (left, right) in [
        (2, 0),
        (3, 1),
        (6, 4),
        (7, 5),
        (2, 4),
        (3, 5),
        (6, 0),
        (7, 1),
    ] {
        steps.push(json!({"op":"greater","left":left,"right":right}));
    }
    for (left, right) in [(12, 13), (14, 15), (16, 17)] {
        steps.push(json!({"op":"and","left":left,"right":right}));
    }
    let intersects = s.define(
        json!({"type":"rule","parameters":parameters,"steps":steps,"requires":[8,9,10,11]}),
        parameters
            .iter()
            .map(|name| named("parameter", name, qty))
            .collect(),
    )?;
    let selector = s.define(
        json!({"type":"evaluator","parameters":["change","use"],"cases":[{
            "when":[["tile","x","y","u","v"],["tile","a","b","c","d"]],
            "then":{"call":"intersects","args":parameters}
        }]}),
        vec![
            named("parameter", "change", tile),
            named("parameter", "use", tile),
            named("function", "intersects", intersects),
        ],
    )?;
    let source = s.db.blob(b"image version", Id::blob(PUBLIC))?.id;
    let region =
        |a, b, c, d| json!({"profile":selector,"selector":["tile",[a,1],[b,1],[c,1],[d,1]]});
    let citation = |range: Value| {
        s.put(
            Kind::Occurrence,
            json!({"value":[9,1]}),
            vec![
                named("source-input", &range.to_string(), source),
                link("selector-profile", selector),
                link("unit", unit),
            ],
        )
    };
    let inside = citation(region(4, 4, 8, 8))?;
    let adjacent = citation(region(4, 5, 8, 9))?;
    let invalid = citation(region(4, 5, 8, 4))?;
    let notice = s.put(
        Kind::Notice,
        json!({"action":"correct-input","coverage":region(0,0,5,5)}),
        vec![
            link("source-version", source),
            link("selector-profile", selector),
            link("evidence", s.source),
        ],
    )?;
    let signature = fixture::sign(&s.db, notice, SCOPE, "input-correction", 9)?;
    let policy = |selectors, omit| {
        let mut policy = Permissions {
            selectors,
            ..Default::default()
        }
        .document("image reader", &s.selected(omit))?;
        policy.fields.insert(
            "input_correction_keys".into(),
            json!({SCOPE:{(source.to_string()):[fixture::public_key(9)]}}),
        );
        policy
            .fields
            .insert("keys".into(), json!({"notice":[fixture::public_key(9)]}));
        s.db.document(&policy, Id::blob(PUBLIC))
    };
    let admitted = policy(vec![selector], None)?;
    let plain = policy(vec![], None)?;
    let partial = policy(vec![selector], Some(intersects))?;
    let hit = s.query(rule, inside, admitted)?;
    let miss = s.query(rule, adjacent, admitted)?;
    let bad = s.query(rule, invalid, admitted)?;
    let view = s.db.snapshot("image comparison", Default::default())?;
    let head = view.id()?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, view.id()?)?;
    for db in [&s.db, &peer] {
        let impact = db.impact_head(head, notice, 1000, Some(admitted))?;
        assert_eq!(impact.correction_authority, Some(signature));
        assert_eq!(impact.by_kind["occurrence"], [inside].into());
        assert_eq!(impact.outside_scope["occurrence"], [adjacent].into());
        assert_eq!(impact.needs_reassessment["occurrence"], [invalid].into());
        for policy in [plain, partial] {
            let report = db.impact_head(head, notice, 1000, Some(policy))?;
            assert!(report.outside_scope.is_empty());
            assert!(report.by_kind.is_empty());
            checked(
                db,
                head,
                &Query {
                    policy,
                    ..miss.clone()
                },
                Standing::Unresolved,
            )?;
        }
        checked(db, head, &miss, Standing::Supported)?;
        let affected = checked(db, head, &hit, Standing::Unresolved)?;
        assert!(affected.applicable_notices.contains(&notice));
        let open = checked(db, head, &bad, Standing::Unresolved)?;
        assert!(!open.applicable_notices.contains(&notice));
    }
    let withdrawal = s.put(
        Kind::Notice,
        json!({"action":"withdraw","reason":"Incorrect axes"}),
        vec![link("target", intersects)],
    )?;
    fixture::sign(&s.db, withdrawal, SCOPE, "notice", 9)?;
    let after = s.db.snapshot_id("withdrawn selector", Default::default())?;
    assert!(
        s.db.impact_head(after, notice, 1000, Some(admitted))?
            .outside_scope
            .is_empty()
    );
    checked(&s.db, after, &miss, Standing::Unresolved)?;
    Ok(())
}

#[test]
fn a_range_comparison_uses_the_decoder_offsets_and_rejects_a_second_location() -> Result<()> {
    use crate::support::fixture;
    let mut study = Study::new()?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let read = study.digit(count, unit)?;
    let positive = study.above(count, unit, 0)?;
    let selector = study.define(json!({
        "type":"rule","parameters":["change","start","end"],"steps":[
            {"op":"input","name":"change"},{"op":"input","name":"start"},{"op":"input","name":"end"},
            {"op":"greater","left":1,"right":0},{"op":"not","input":3},
            {"op":"greater","left":2,"right":0},{"op":"and","left":4,"right":5}
        ]
    }), ["change","start","end"].map(|name| named("parameter",name,count)).into())?;
    let declared = study.define(json!({"type":"rule","parameters":["change","use"],"steps":[
        {"op":"input","name":"change"},{"op":"input","name":"use"},{"op":"equal","left":0,"right":1}
    ]}), vec![named("parameter","change",count),named("parameter","use",count)])?;
    let source = study.db.blob(b"49", study.access)?.id;
    let cite = |profile, extent: Value, offsets: [usize; 2]| {
        let usage = json!({"profile":profile,"selector":extent});
        study.put(
            Kind::Occurrence,
            json!({"byte_range":offsets}),
            vec![
                named("source-input", &usage.to_string(), source),
                link("selector-profile", profile),
                link("interpret", read),
            ],
        )
    };
    let first = cite(selector, Value::Null, [0, 1])?;
    let second = cite(selector, Value::Null, [1, 2])?;
    let conflicting = cite(selector, json!([0, 1]), [1, 2])?;
    let invalid = cite(selector, Value::Null, [2, 3])?;
    let unbound = cite(declared, json!([0, 1]), [1, 2])?;
    let policy = study.correction_policy(
        source,
        Permissions {
            selectors: vec![selector, declared],
            require_source_bytes: true,
            ..Default::default()
        },
    )?;
    let queries = [first, second, conflicting, unbound]
        .map(|x| study.query(positive, x, policy))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let prior = study.db.snapshot_id("prior", Default::default())?;
    for query in &queries {
        checked(&study.db, prior, query, Standing::Supported)?;
    }
    let correct = |profile| -> Result<_> {
        let notice = study.put(
            Kind::Notice,
            json!({"action":"correct-input",
            "coverage":{"profile":profile,"selector":[1,1]}}),
            vec![
                link("source-version", source),
                link("selector-profile", profile),
                link("evidence", study.source),
            ],
        )?;
        fixture::sign(&study.db, notice, SCOPE, "input-correction", 9)?;
        Ok(notice)
    };
    let change = correct(selector)?;
    let view = study.db.snapshot("byte offset", [prior].into())?;
    let head = view.id()?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &peer] {
        let impact = db.impact_head(head, change, 1000, Some(policy))?;
        assert_eq!(impact.by_kind["occurrence"], [second].into());
        assert_eq!(impact.outside_scope["occurrence"], [first].into());
        assert_eq!(
            impact.needs_reassessment["occurrence"],
            [invalid, conflicting, unbound].into()
        );
        checked(db, head, &queries[0], Standing::Supported)?;
        for query in &queries[1..] {
            checked(db, head, query, Standing::Unresolved)?;
        }
    }
    let other = correct(declared)?;
    let next = study.db.snapshot_id("declared extent", [head].into())?;
    let impact = study.db.impact_head(next, other, 1000, Some(policy))?;
    assert!(impact.outside_scope.is_empty());
    assert!(impact.needs_reassessment["occurrence"].contains(&unbound));
    Ok(())
}

#[test]
fn a_declared_region_cannot_narrow_a_whole_source_read() -> Result<()> {
    check_whole_source(false)?;
    check_whole_source(true)
}

fn check_whole_source(file: bool) -> Result<()> {
    use crate::support::fixture;
    let mut study = Study::new()?;
    let count = study.count()?;
    let unit = study.unit(count, [1, 1])?;
    let positive = study.above(count, unit, 0)?;
    let bytes = study.define(json!({"type":"sequence"}), vec![link("item-type", count)])?;
    let second = study.define(
        json!({"type":"method","parameters":["raw"],"steps":[
            {"op":"input","name":"raw"},{"op":"at","sequence":0,"index":1}
        ]}),
        vec![named("parameter", "raw", bytes), link("result-type", count)],
    )?;
    let word = study.define(
        json!({"type":"datatype","constructors":{"both":[]},"tokens":{"both":"3439"}}),
        vec![],
    )?;
    let loc = study.define(json!({"type":"rule","parameters":["change","use"],"steps":[
        {"op":"input","name":"change"},{"op":"input","name":"use"},{"op":"equal","left":0,"right":1}
    ]}), vec![named("parameter","change",count),named("parameter","use",count)])?;
    let source = if file {
        study
            .db
            .capture(&b"49"[..], "text/plain", 1, study.access)?
    } else {
        study.db.blob(b"49", study.access)?.id
    };
    let point = |index| json!({"profile":loc,"selector":[index,1]});
    let cite = |fields, link_type| {
        study.put(
            Kind::Occurrence,
            fields,
            vec![
                named("source-input", &point(0).to_string(), source),
                link("selector-profile", loc),
                link_type,
            ],
        )
    };
    let interpreted = cite(json!({}), link("interpret", second))?;
    let encoded = cite(json!({"value":["both"]}), link("type", word))?;
    let reported = cite(json!({"value":[4,1]}), link("unit", unit))?;
    // The report concerns the first digit. Its audit reads both digits,
    // so a correction to the second must still reach that derivation.
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let auditor = study.wasm(
        &[("text", raw), ("n", count)],
        None,
        "i32.const 0 local.get $ptr i32.load16_u offset=4 i32.const 0x3934 i32.eq
         local.get $ptr i64.load offset=10 i64.const 4 i64.eq i32.and i32.store8 i64.const 1",
    )?;
    let audit = study.put(
        Kind::Derivation,
        json!({}),
        vec![link("observation", reported), link("audit-source", auditor)],
    )?;
    let policy = study.correction_policy(
        source,
        Permissions {
            selectors: vec![loc],
            auditors: vec![auditor],
            wasm: vec![(
                auditor,
                naome_protocol::science::WasmGrant {
                    pages: 2,
                    fuel: 1000,
                },
            )],
            require_source_bytes: true,
            ..Default::default()
        },
    )?;
    // A copy must match the entire original value, regardless of its locator.
    let copy = study.put(
        Kind::Occurrence,
        json!({"value":[4,1]}),
        vec![
            named("source-input", &point(0).to_string(), reported),
            link("selector-profile", loc),
            link("unit", unit),
        ],
    )?;
    let copy_policy = study.correction_policy(
        reported,
        Permissions {
            selectors: vec![loc],
            ..Default::default()
        },
    )?;
    let copy_query = study.query(positive, copy, copy_policy)?;
    let query = study.query(positive, interpreted, policy)?;
    let audit_query = study.query(positive, audit, policy)?;
    let before = study.db.snapshot_id("prior", Default::default())?;
    checked(&study.db, before, &audit_query, Standing::Supported)?;
    let (prior, receipt) = study.db.assess_and_deposit(before, &query)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    checked(&study.db, before, &copy_query, Standing::Supported)?;
    let correct = |target| -> Result<_> {
        let notice = study.put(
            Kind::Notice,
            json!({"action":"correct-input","coverage":point(1)}),
            vec![
                link("source-version", target),
                link("selector-profile", loc),
                link("evidence", study.source),
            ],
        )?;
        fixture::sign(&study.db, notice, SCOPE, "input-correction", 9)?;
        Ok(notice)
    };
    let notice = correct(source)?;
    let copied = correct(reported)?;
    let view = study.db.snapshot("corrected", [before].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &peer] {
        let head = view.id()?;
        assert!(
            db.compute(head, policy, encoded, None, 1000)?
                .matched_source_bytes
                .contains(&encoded)
        );
        assert!(db.replay_assessment(&view, prior)?.matches);
        checked(db, head, &query, Standing::Unresolved)?;
        checked(db, head, &audit_query, Standing::Unresolved)?;
        checked(db, head, &copy_query, Standing::Unresolved)?;
        let copy_impact = db.impact_head(head, copied, 1000, Some(copy_policy))?;
        assert!(copy_impact.needs_reassessment["occurrence"].contains(&copy));
        let impact = db.impact_head(head, notice, 1000, Some(policy))?;
        assert_eq!(impact.outside_scope["occurrence"], [reported, copy].into());
        assert!(impact.needs_reassessment["derivation"].contains(&audit));
        assert_eq!(
            impact.needs_reassessment["occurrence"],
            [interpreted, encoded].into()
        );
    }
    Ok(())
}

#[test]
fn json_data_preserve_the_original_source_and_distinguish_exact_operands() -> Result<()> {
    let mut study = Study::new()?;
    let schema = study.define(json!({"type":"json"}), vec![])?;
    let identity = study.define(
        json!({"type":"method","parameters":["x"],"steps":[{"op":"input","name":"x"}]}),
        vec![named("parameter", "x", schema), link("result-type", schema)],
    )?;
    let rule = study.define(
        json!({"type":"rule","parameters":["a","b"],"steps":[
            {"op":"input","name":"a"},{"op":"input","name":"b"},{"op":"equal","left":0,"right":1}
        ]}),
        vec![
            named("parameter", "a", schema),
            named("parameter", "b", schema),
        ],
    )?;
    let first = br#" { "b":[18446744073709551617,0.2000000000000000001], "a":null } "#;
    let sorted = br#"{"a":null,"b":[18446744073709551617,0.2000000000000000001]}"#;
    let observed = |bytes: &[u8], fields| {
        study.put(
            Kind::Occurrence,
            fields,
            vec![
                link("type", schema),
                link("source-input", study.db.blob(bytes, study.access)?.id),
            ],
        )
    };
    let original = observed(first, json!({}))?;
    let a = study.derive(identity, &[("x", original)])?;
    let literal = observed(br#"{"$serde_json::private::Number":"42"}"#, json!({}))?;
    let retained = study.derive(identity, &[("x", literal)])?;
    let b = observed(
        sorted,
        json!({"value":serde_json::from_slice::<Value>(sorted)?}),
    )?;
    let c = observed(
        br#"{"a":null,"b":[18446744073709551616,0.2000000000000000001]}"#,
        json!({}),
    )?;
    let wrong = observed(first, json!({"value":[1]}))?;
    let malformed = observed(br#"{"a":1,"a":2}"#, json!({}))?;
    let trailing = observed(b"{} {}", json!({}))?;
    let policy = study.grants(Permissions {
        require_source_bytes: true,
        ..Default::default()
    })?;
    let query = |other| {
        study.bound_query(
            rule,
            json!({"predicate":"same readings"}),
            vec![named("input", "a", a), named("input", "b", other)],
            policy,
        )
    };
    let preserved = query(retained)?;
    let same = query(b)?;
    let different = query(c)?;
    let view = study.db.snapshot("JSON readings", Default::default())?;
    let head = view.id()?;
    let receiver = Archive::memory()?;
    receiver.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &receiver] {
        let read = |id| db.compute(head, policy, id, None, 100);
        let value = read(a)?;
        assert_eq!(db.resolve(&view, Id::blob(first), "read")?, first);
        assert!(value.matched_source_bytes.is_empty());
        assert_eq!(read(b)?.matched_source_bytes, [b].into());
        assert_eq!(value.value, read(b)?.value);
        assert_ne!(value.value, read(c)?.value);
        let serial = serde_json::to_value(&value.value)?;
        assert_eq!(serde_json::to_vec(&serial["value"])?, sorted);
        assert_eq!(
            serde_json::from_slice::<naome_protocol::science::Value>(&serde_json::to_vec(
                &serial
            )?)?,
            value.value
        );
        rejects(read(wrong), Problem::SourceMismatch(wrong))?;
        for id in [malformed, trailing] {
            rejects(read(id), Problem::InvalidEncoding(schema))?;
        }
        let (id, report) = db.assess_and_deposit(head, &preserved)?;
        assert_eq!(report.result, Some(Standing::Refuted));
        assert!(db.replay_local_assessment(id)?.matches);
        let marker = read(retained)?.value;
        let encoded = serde_json::to_vec(&marker)?;
        use naome_protocol::science::Value as ScientificValue;
        assert_eq!(serde_json::from_slice::<ScientificValue>(&encoded)?, marker);
        let object = serde_json::to_value(&marker)?;
        assert_eq!(
            <ScientificValue as serde::Deserialize>::deserialize(&object)?,
            marker
        );
        assert_eq!(serde_json::from_value::<ScientificValue>(object)?, marker);
        assert_eq!(
            serde_json::from_slice::<Receipt>(&serde_json::to_vec(&report)?)?,
            report
        );
        let history = db.snapshot("stored values", [head].into())?;
        let read_back: Receipt = db
            .read(&history, id, "read")?
            .structured_field("original_transcript")?;
        assert_eq!(read_back, report);
        checked(db, head, &same, Standing::Supported)?;
        checked(db, head, &different, Standing::Refuted)?;
    }
    Ok(())
}

#[test]
fn an_auditor_sees_both_sequences_and_preserves_the_reported_value() -> Result<()> {
    let mut study = Study::new()?;
    let count = study.count()?;
    let sequence = study.define(json!({"type":"sequence"}), vec![link("item-type", count)])?;
    let first = study.define(
        json!({"type":"method","parameters":["s"],"steps":[
            {"op":"input","name":"s"},{"op":"at","sequence":0,"index":0}
        ]}),
        vec![
            named("parameter", "s", sequence),
            link("result-type", count),
        ],
    )?;
    let mut checker = |op| {
        study.define(
            json!({"type":"rule","parameters":["raw","reported"],"steps":[
                {"op":"input","name":"raw"},{"op":"input","name":"reported"},
                {"op":"at","sequence":0,"index":0},{"op":"at","sequence":1,"index":0},
                {"op":op,"left":3,"right":2}
            ]}),
            vec![
                named("parameter", "raw", sequence),
                named("parameter", "reported", sequence),
            ],
        )
    };
    let same = checker("equal")?;
    let greater = checker("greater")?;
    let unit = study.unit(count, [1, 1])?;
    let threshold = study.above(count, unit, 8)?;
    let denied = study.policy(None)?;
    let policy = study.grants(Permissions {
        auditors: vec![same, greater],
        require_source_bytes: true,
        require_audit: true,
        ..Default::default()
    })?;
    let blob = study.db.blob(&[7], study.access)?.id;
    let mut inputs = vec![];
    for (n, test, valid) in [
        (7, same, true),
        (9, same, false),
        (9, greater, true),
        (7, greater, false),
    ] {
        let observation = study.put(
            Kind::Occurrence,
            json!({"value":[n]}),
            vec![link("type", sequence), link("source-input", blob)],
        )?;
        let audited = study.put(
            Kind::Derivation,
            json!({}),
            vec![link("observation", observation), link("audit-source", test)],
        )?;
        let id = study.derive(first, &[("s", audited)])?;
        let query = study.query(threshold, id, policy)?;
        inputs.push((n, test, valid, observation, audited, id, query));
    }
    let head = study
        .db
        .snapshot_id("sequence audits", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, head)?;
    for db in [&study.db, &peer] {
        for &(n, test, valid, observation, audited, id, ref query) in &inputs {
            rejects(
                db.compute(head, denied, id, None, 1000),
                Problem::UnadmittedAuditor(test),
            )?;
            let value = db.compute(head, policy, id, None, 1000);
            if valid {
                let result = value?;
                assert_eq!(json!(result.value)["value"], json!([n, 1]));
                assert_eq!(
                    result.derivations[&audited],
                    naome_protocol::science::Value::Group {
                        schema: sequence,
                        record: observation
                    }
                );
                assert_eq!(result.audits[&observation], [test].into());
                assert_eq!(result.source_reads[&observation].byte_range, [0, 1]);
                assert!(result.sources.contains(&(observation, blob)));
                assert!(!result.matched_source_bytes.contains(&observation));
                assert_eq!(
                    db.compute(head, policy, id, None, result.operations)?,
                    result
                );
                rejects(
                    db.compute(head, policy, id, None, result.operations - 1),
                    Problem::Budget,
                )?;
                checked(
                    db,
                    head,
                    query,
                    if n > 8 {
                        Standing::Supported
                    } else {
                        Standing::Refuted
                    },
                )?;
            } else {
                rejects(value, Problem::AuditFailed(observation))?;
                unresolved(db, head, query, Problem::AuditFailed(observation))?;
            }
        }
    }
    Ok(())
}
