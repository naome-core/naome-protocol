pub mod support;
use support::{assert_rejected, assert_standing, assert_verified};

use crate::support::fixture::{self, fixture_key, put, research_policy, sign};
use anyhow::Result;
use naome_protocol::{
    evaluation::{Query, Standing, Status, assess, assess_with_coverage, deposit_receipt},
    profile::{Kind, Link, PUBLIC, link, measurement_profile},
    review::{RejectionCode, ReviewStanding},
    store::Archive,
    wire::Id,
};
use serde_json::{Value, json};
use support::{Cells, definition, named, review_case, review_request};

const SUBJECT: &str = "threshold study";
const SCOPE: &str = "source publisher";
const ISSUER: u8 = 9;

struct Study<'a> {
    archive: &'a Archive,
}

impl Study<'_> {
    fn record(&self, kind: Kind, fields: Value, links: Vec<Link>) -> Result<Id> {
        put(self.archive, kind, SUBJECT, SCOPE, fields, links)
    }

    fn threshold(&self, threshold: i64) -> Result<Id> {
        self.record(
            Kind::Claim,
            json!({"predicate":"raw-change-above","unit":"tick","threshold":threshold}),
            vec![link("science-rule", fixture::difference(self.archive)?)],
        )
    }

    fn policy(&self, fields: Value) -> Result<Id> {
        self.policy_for(fields, &Cells::new(self.archive)?)
    }

    fn policy_for(&self, fields: Value, cells: &Cells) -> Result<Id> {
        research_policy(
            self.archive,
            SUBJECT,
            fields,
            cells
                .grants()
                .into_iter()
                .chain([link("admit-definition", fixture::difference(self.archive)?)])
                .collect(),
        )
    }

    fn correction_policy(&self, version: Id) -> Result<Id> {
        let key = fixture::public_key(ISSUER);
        self.policy(json!({"keys":{"data-origin":[key]},
            "input_correction_keys":{SCOPE:{(version.to_string()):[key]}}}))
    }

    fn use_source(&self, version: Id, scope: &Value) -> Link {
        let mut input = link("source-input", version);
        if !scope.is_null() {
            input.qualifier = scope.to_string();
        }
        input
    }

    fn query(
        &self,
        claim: Id,
        policy: Id,
        version: Link,
        value: i64,
        audit: Vec<Link>,
    ) -> Result<Query> {
        let mut citations = vec![];
        if !version.qualifier.is_empty() {
            let scope: Value = serde_json::from_str(&version.qualifier)?;
            citations.push(link(
                "selector-profile",
                serde_json::from_value(scope["profile"].clone())?,
            ));
        }
        citations.push(version);
        let reading = self.record(
            Kind::Occurrence,
            json!({"positions":[0, value],"unit":"tick"}),
            citations,
        )?;
        let mut premises = vec![
            link("claim", claim),
            link("reading", reading),
            link("science-rule", fixture::difference(self.archive)?),
        ];
        premises.extend(audit);
        let argument = self.record(
            Kind::Argument,
            json!({"method":"defined-rule","origin":"synthetic"}),
            premises,
        )?;
        sign(self.archive, argument, SCOPE, "data-origin", ISSUER)?;
        Ok(Query {
            byte_limit: 1_048_576,
            ..fixture::query(claim, policy, &[argument])?
        })
    }

    fn notice(&self, version: Id, scope: &Value, evidence: Id, seed: u8) -> Result<(Id, Id)> {
        let notice = self.record(
            Kind::Notice,
            json!({"action":"correct-input","reason":"checked input revision","coverage":scope}),
            vec![
                link("source-version", version),
                link("evidence", evidence),
                link(
                    "selector-profile",
                    serde_json::from_value(scope["profile"].clone())?,
                ),
            ],
        )?;
        let signature = sign(self.archive, notice, SCOPE, "input-correction", seed)?;
        Ok((notice, signature))
    }
}

#[test]
fn a_rule_cannot_read_a_corrected_observation_through_an_audit_role() -> Result<()> {
    let db = Archive::memory()?;
    let study = Study { archive: &db };
    let source = db.blob(b"original", Id::blob(PUBLIC))?.id;
    let proof = db.blob(b"correction", Id::blob(PUBLIC))?.id;
    let cells = Cells::new(&db)?;
    let row = cells.row(1);
    let observed = study.record(
        Kind::Occurrence,
        json!({"accepted":true}),
        vec![study.use_source(source, &row), cells.pin()],
    )?;
    let base = study.correction_policy(source)?;
    let mut policy = db.read(
        db.snapshot_id("before rules", Default::default())?,
        base,
        "read",
    )?;
    let mut cases = Vec::new();
    for (role, recorded) in [
        ("observation", &[][..]),
        ("entry", &["entry"][..]),
        ("previous-result", &[][..]),
        ("previous-version", &[][..]),
        ("correction", &[][..]),
    ] {
        let rule = fixture::predicate_rule(
            &db,
            "verified",
            json!([
                {"op":"observe","test":"all","role":role,"field":"accepted","value":true}
            ]),
            recorded,
        )?;
        policy.inputs.push(link("admit-definition", rule));
        let claim = study.record(
            Kind::Claim,
            json!({"predicate":"verified"}),
            vec![link("science-rule", rule)],
        )?;
        let arg = study.record(
            Kind::Argument,
            json!({"method":"defined-rule"}),
            vec![
                link("claim", claim),
                link("science-rule", rule),
                link(role, observed),
            ],
        )?;
        cases.push((role, claim, arg));
    }
    let policy = db.document(&policy, Id::blob(PUBLIC))?;
    let before = db.snapshot_id("before correction", Default::default())?;
    let (notice, _) = study.notice(source, &row, proof, ISSUER)?;
    let after = db.snapshot_id("corrected", [before].into())?;
    for (role, claim, arg) in cases {
        let q = fixture::query(claim, policy, &[arg])?;
        let (old_id, old) = db.assess_and_deposit(before, &q)?;
        let (id, current) = db.assess_and_deposit(after, &q)?;
        assert_eq!(current.result, Some(Standing::Unresolved), "{role}");
        if matches!(role, "observation" | "entry") {
            assert_eq!(old.result, Some(Standing::Supported));
            assert_eq!(current.applicable_notices, [notice].into());
            assert!(old.dependencies.contains(&source));
            let impact = db.impact(after, notice, 1000, Some(policy))?;
            assert!(impact.by_kind["argument"].contains(&arg));
        } else {
            for result in [old, current] {
                support::assert_task(&result, |k| k.code == "invalid_science_record");
                assert!(result.branches.is_empty());
            }
        }
        for receipt in [old_id, id] {
            assert!(db.replay_local_assessment(receipt)?.matches);
        }
    }
    Ok(())
}

#[test]
fn custody_routes_known_corrections_only_to_uses_of_their_declared_targets() -> Result<()> {
    use naome_protocol::store::custody::{Federation, ReviewOutcome};
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let source = archive.blob(b"original table", Id::blob(PUBLIC))?.id;
    let evidence = archive.blob(b"comparison table", Id::blob(PUBLIC))?.id;
    let cells = Cells::new(&archive)?;
    let scope = cells.row(0);
    let reading = |id| {
        study.record(
            Kind::Occurrence,
            json!({}),
            vec![study.use_source(id, &scope), cells.pin()],
        )
    };
    let affected = reading(source)?;
    let control = reading(evidence)?;
    let (notice, _) = study.notice(source, &scope, evidence, ISSUER)?;
    let mut expected = std::collections::BTreeSet::from([notice]);
    for action in ["withdraw", "challenge", "replace"] {
        expected.insert(study.record(
            Kind::Notice,
            json!({"action":action,"reason":"source requires reassessment"}),
            vec![link("target", source), link("evidence", evidence)],
        )?);
    }
    let head = archive.snapshot_id("corrected table", Default::default())?;
    let federation = Federation::new([head].into())?;
    let review = |id| federation.corrections(&[(&archive, head)], id, 1000);
    for id in [source, affected] {
        assert_eq!(review(id)?.notices, expected);
    }
    for id in [evidence, control] {
        assert_eq!(review(id)?.outcome, ReviewOutcome::Outside);
    }
    Ok(())
}

#[test]
fn custody_routes_calibration_notices_by_declared_endpoints() -> Result<()> {
    use naome_protocol::store::custody::{Federation, ReviewOpenReason, ReviewOutcome};
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let cal = study.record(Kind::Calibration, json!({"mode":"axial"}), vec![])?;
    let report = study.record(Kind::Occurrence, json!({"bias":80}), vec![])?;
    let target = study.record(Kind::Claim, json!({}), vec![])?;
    let citation = study.record(Kind::Claim, json!({}), vec![link("evidence", report)])?;
    let notice = study.record(
        Kind::Notice,
        json!({"bias":80}),
        vec![
            link("calibration", cal),
            link("evidence", report),
            link("target", target),
        ],
    )?;
    let head = archive.snapshot_id("calibration report", Default::default())?;
    let view = Federation::new([head].into())?;
    for id in [cal, target] {
        assert_eq!(
            view.corrections(&[(&archive, head)], id, 1000)?.notices,
            [notice].into()
        );
    }
    for id in [report, citation] {
        assert_eq!(
            view.corrections(&[(&archive, head)], id, 1000)?.outcome,
            ReviewOutcome::Outside
        );
    }
    let other = study.record(Kind::Calibration, json!({"mode":"radial"}), vec![])?;
    study.record(
        Kind::Notice,
        json!({"bias":80}),
        vec![
            link("calibration", cal),
            link("calibration", other),
            link("evidence", report),
        ],
    )?;
    let next = archive.snapshot_id("ambiguous calibration", [head].into())?;
    let view = Federation::new([next].into())?;
    assert_eq!(
        view.corrections(&[(&archive, next)], report, 1000)?.outcome,
        ReviewOutcome::Open {
            reason: ReviewOpenReason::IncompleteCoverage
        }
    );
    Ok(())
}

#[test]
fn mixed_notice_impact_keeps_explicit_targets_independent_of_calibration_limits() -> Result<()> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let calibration = study.record(Kind::Calibration, json!({}), vec![])?;
    let target = study.record(Kind::Claim, json!({}), vec![])?;
    let reading = |mode: &str, event: i64| {
        study.record(
            Kind::Occurrence,
            json!({"mode":mode,"event":event,"gauge":"A"}),
            vec![link("calibration", calibration), measurement_profile()],
        )
    };
    let affected = reading("axial", 3)?;
    let other_mode = reading("radial", 3)?;
    reading("axial", 7)?;
    let argument = study.record(
        Kind::Argument,
        json!({"method":"defined-rule"}),
        vec![
            link("reading", other_mode),
            link("claim", target),
            link("science-rule", fixture::difference(&archive)?),
        ],
    )?;
    let derivation = study.record(
        Kind::Derivation,
        json!({"check":"arithmetic replay"}),
        vec![link("argument", argument)],
    )?;
    for action in ["challenge", "replace", "withdraw"] {
        let notice = study.record(
            Kind::Notice,
            json!({"action":action,"mode":"axial","interval":[3,3],"bias":2}),
            vec![link("target", target), link("calibration", calibration)],
        )?;
        let head = archive.snapshot("instrument correction", Default::default())?;
        let impact = archive.impact(head.id()?, notice, 1000, None)?;
        assert_eq!(impact, archive.impact(&head, notice, 1000, None)?);
        assert!(impact.frontier.is_empty() && impact.unscanned.is_none());
        let mut expected = std::collections::BTreeMap::from([
            ("claim".into(), [target].into()),
            ("occurrence".into(), [affected].into()),
        ]);
        if action != "withdraw" {
            expected.insert("argument".into(), [argument].into());
            expected.insert("derivation".into(), [derivation].into());
        }
        assert_eq!(impact.by_kind, expected, "{action}");
    }
    Ok(())
}

#[test]
fn input_corrections_always_use_source_version_authority() -> Result<()> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let original = archive.blob(b"original table", public)?.id;
    let evidence = archive
        .blob(b"comparison identifies a wrong row", public)?
        .id;
    let cells = Cells::new(&archive)?;
    let coverage = cells.row(7);
    let key = crate::support::fixture::public_key(ISSUER);
    let claim = study.threshold(200)?;
    let ordinary_policy = json!({"keys":{"notice":[key]}});
    let policy = study.policy(ordinary_policy.clone())?;
    let mut query = study.query(
        claim,
        policy,
        study.use_source(original, &coverage),
        220,
        vec![],
    )?;
    let notice = study.record(
        Kind::Notice,
        json!({"action":"correct-input","reason":"checked input revision","coverage":coverage}),
        vec![
            link("source-version", original),
            link("evidence", evidence),
            link("target", query.arguments[0]),
            cells.pin(),
        ],
    )?;
    sign(&archive, notice, SCOPE, "notice", ISSUER)?;
    let signature = sign(&archive, notice, SCOPE, "input-correction", ISSUER)?;
    for (input_keys, expected) in [
        (None, Standing::Supported),
        (Some(json!({})), Standing::Supported),
        (
            Some(json!({SCOPE:{(original.to_string()):[key]}})),
            Standing::Unresolved,
        ),
    ] {
        let mut policy = ordinary_policy.clone();
        if let Some(input_keys) = input_keys {
            policy["input_correction_keys"] = input_keys;
        }
        query.policy = study.policy(policy)?;
        let head = archive.snapshot("recipient input correction policy", Default::default())?;
        let receipt = assess(&archive, &head, &query)?;
        let peer = Archive::memory()?;
        peer.merge_head(&archive, head.id()?)?;
        let expected_authority = (expected == Standing::Unresolved).then_some(signature);
        for db in [&archive, &peer] {
            let impact = db.impact(head.id()?, notice, query.budget, Some(query.policy))?;
            assert_eq!(impact.correction_authority, expected_authority);
        }
        assert!(receipt.horizon_complete && receipt.visible_notices.contains(&notice));
        assert_eq!(receipt.result, Some(expected));
        assert_eq!(
            receipt.applicable_notices.contains(&notice),
            expected == Standing::Unresolved
        );
        assert!(
            !receipt
                .checks
                .iter()
                .any(|check| check.test == "scoped notice")
        );
    }
    Ok(())
}

// These two study definitions compare a correction span with one or two
// ordered half-open spans. A repeated pattern variable requires the same axis.
fn spans(db: &Archive, name: &str, axes: &[&str]) -> Result<(Id, Vec<Link>)> {
    let dim = definition(db, name, json!({"type":"dimension","powers":[]}), vec![])?;
    let q = definition(
        db,
        name,
        json!({"type":"quantity"}),
        vec![link("dimension", dim)],
    )?;
    let axis = definition(db, name, json!({"type":"vocabulary","terms":axes}), vec![])?;
    let region = definition(
        db,
        name,
        json!({"type":"datatype","constructors":{
        "span":["axis","q","q"], "union":["axis","q","q","q","q"]}}),
        vec![
            named("component-type", "axis", axis),
            named("component-type", "q", q),
        ],
    )?;
    let mut defs = vec![dim, q, axis, region];
    let mut links = vec![
        named("parameter", "change", region),
        named("parameter", "use", region),
    ];
    let mut cases = Vec::new();
    for (tag, count) in [("span", 4), ("union", 6)] {
        let args = &["a", "b", "x", "y", "u", "v"][..count];
        let mut steps: Vec<_> = args
            .iter()
            .map(|name| json!({"op":"input","name":name}))
            .collect();
        let mut requires = Vec::new();
        let mut op = |op: &str, left: usize, right: usize| {
            let i = steps.len();
            steps.push(json!({"op":op,"left":left,"right":right}));
            i
        };
        requires.push(op("greater", 1, 0));
        let mut hits = Vec::new();
        for start in (2..count).step_by(2) {
            requires.push(op("greater", start + 1, start));
            if start > 2 {
                let after = op("greater", start, start - 1);
                let adjacent = op("equal", start, start - 1);
                requires.push(op("or", after, adjacent));
            }
            let left = op("greater", 1, start);
            let right = op("greater", start + 1, 0);
            hits.push(op("and", left, right));
        }
        if let [a, b] = hits[..] {
            op("or", a, b);
        }
        let rule = definition(
            db,
            name,
            json!({"type":"rule","parameters":args,"steps":steps,"requires":requires}),
            args.iter()
                .map(|&name| named("parameter", name, q))
                .collect(),
        )?;
        defs.push(rule);
        links.push(named("function", tag, rule));
        let usage: Vec<_> = [tag, "axis"]
            .into_iter()
            .chain(args[2..].iter().copied())
            .collect();
        cases.push(json!({"when":[["span","axis","a","b"],usage],"then":{"call":tag,"args":args}}));
    }
    let method = definition(
        db,
        name,
        json!({"type":"evaluator","parameters":["change","use"],"cases":cases}),
        links,
    )?;
    defs.push(method);
    let grants = defs
        .into_iter()
        .map(|id| link("admit-definition", id))
        .chain([link("compare-selector", method)])
        .collect();
    Ok((method, grants))
}

#[test]
fn profiles_share_correction_gates_and_preserve_historical_replay() -> Result<()> {
    for (label, axes, cases) in [
        (
            "rows",
            &["Tot_Srvcs"][..],
            [
                json!(["span", "Tot_Srvcs", 5775541, 5775542]),
                json!(["union", "Tot_Srvcs", 10, 15, 5775540, 5775543]),
                json!(["union", "Tot_Srvcs", 10, 15, 5775542, 5775544]),
                json!(["span", "Tot_Srvcs", 5775544, 5775542]),
            ],
        ),
        (
            "survey transects",
            &["east", "west"][..],
            [
                json!(["span", "east", 30, 35]),
                json!(["union", "east", 29, 30, 34, 36]),
                json!(["span", "east", 22, 30]),
                json!(["span", "west", 31, 32]),
            ],
        ),
        (
            "axial events",
            &["sample-clock-1", "unrelated-clock"][..],
            [
                json!(["span", "sample-clock-1", 10, 20]),
                json!(["span", "sample-clock-1", 9, 11]),
                json!(["span", "sample-clock-1", 20, 30]),
                json!(["span", "unrelated-clock", 20, 30]),
            ],
        ),
    ] {
        let archive = Archive::memory()?;
        let (profile, grants) = spans(&archive, label, axes)?;
        run_profile(
            &archive,
            grants,
            cases.map(|selector| json!({"profile":profile,"selector":selector})),
        )?;
    }
    Ok(())
}

fn run_profile(archive: &Archive, mut grants: Vec<Link>, cases: [Value; 4]) -> Result<()> {
    let [changed, affected, outside, unknown] = &cases;
    let study = Study { archive };
    let public = Id::blob(PUBLIC);
    let old = archive.blob(b"immutable original series", public)?.id;
    let new = archive.blob(b"immutable revised series", public)?.id;
    let evidence = archive
        .blob(b"comparison identifies one erroneous value", public)?
        .id;
    let absent_evidence = Id::blob(b"missing evidence");
    let procedure = archive
        .blob(
            b"recompute selected raw input against the same threshold",
            public,
        )?
        .id;
    let key = fixture::public_key(ISSUER);
    grants.push(link("admit-definition", fixture::difference(archive)?));
    let policy = research_policy(
        archive,
        SUBJECT,
        json!({
        "keys":{"data-origin":[key]},"input_correction_keys":{SCOPE:{(old.to_string()):[key]}}}),
        grants,
    )?;
    let claim = study.threshold(200)?;
    let affected_query =
        study.query(claim, policy, study.use_source(old, affected), 220, vec![])?;
    let outside_query = study.query(claim, policy, study.use_source(old, outside), 250, vec![])?;
    let coarse_query = study.query(claim, policy, link("dataset", old), 220, vec![])?;
    let unknown_query = study.query(claim, policy, study.use_source(old, unknown), 250, vec![])?;
    let original = archive.snapshot("as originally assessed", Default::default())?;
    let original_id = original.id()?;
    let original_receipt = assess(archive, &original, &affected_query)?;
    assert_eq!(original_receipt.result, Some(Standing::Supported));
    let historical = deposit_receipt(archive, &original, &affected_query, &original_receipt)?;
    let before = archive.snapshot("original receipt", [original_id].into())?;
    archive.verify_origin(&before, historical, "synthetic")?;
    let derived = study.record(
        Kind::Derivation,
        json!({"operation":"downstream review"}),
        vec![link("assessment", historical)],
    )?;
    let coarse_derived = study.record(
        Kind::Derivation,
        json!({"operation":"downstream review"}),
        vec![link("argument", coarse_query.arguments[0])],
    )?;
    let (unauthorized, _) = study.notice(old, changed, evidence, 11)?;
    let (wrong_source, _) = study.notice(new, changed, evidence, ISSUER)?;
    let untrusted = archive.snapshot("untrusted reports", [before.id()?].into())?;
    for notice in [unauthorized, wrong_source] {
        let result = assess(archive, &untrusted, &affected_query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        assert!(!result.applicable_notices.contains(&notice));
        assert_eq!(
            archive
                .impact(&untrusted, notice, 1000, Some(policy))?
                .correction_authority,
            None
        );
    }

    let (missing, _) = study.notice(old, changed, absent_evidence, ISSUER)?;
    let missing_head =
        archive.snapshot("unavailable correction evidence", [untrusted.id()?].into())?;
    let result = assess(archive, &missing_head, &outside_query)?;
    assert_eq!(result.result, Some(Standing::Unresolved));
    support::assert_check(&result, |c| {
        c.status == Status::Unknown && c.inputs.contains(&missing)
    });
    // Exclude the incomplete candidate from the complete correction branch.
    let (admitted, authority) = study.notice(old, changed, evidence, ISSUER)?;
    let amended_head = archive.selected_snapshot(
        "admitted correction",
        [untrusted.id()?].into(),
        [
            admitted,
            authority,
            policy,
            derived,
            coarse_derived,
            outside_query.arguments[0],
            unknown_query.arguments[0],
            historical,
        ]
        .into_iter()
        .chain(original.objects.iter().copied())
        .collect(),
    )?;
    assert!(!amended_head.objects.contains(&missing));
    let impact = archive.impact(&amended_head, admitted, 1000, Some(policy))?;
    assert_eq!(
        archive.impact(amended_head.id()?, admitted, 1000, Some(policy))?,
        impact
    );
    assert!(impact.frontier.is_empty());
    assert_eq!(impact.correction_authority, Some(authority));
    assert_eq!(impact.by_kind["assessment"], [historical].into());
    assert_eq!(
        impact.outside_scope["argument"],
        [outside_query.arguments[0]].into()
    );
    assert_eq!(impact.by_kind["derivation"], [derived].into());
    assert_eq!(
        impact.by_kind["argument"],
        [affected_query.arguments[0]].into()
    );
    assert_eq!(
        impact.needs_reassessment["derivation"],
        [coarse_derived].into()
    );
    assert_eq!(
        impact.needs_reassessment["argument"],
        [coarse_query.arguments[0], unknown_query.arguments[0]].into()
    );
    for (query, status, standing) in [
        (&affected_query, Status::Pass, Standing::Unresolved),
        (&outside_query, Status::NotApplicable, Standing::Supported),
        (&coarse_query, Status::Unknown, Standing::Unresolved),
        (&unknown_query, Status::Unknown, Standing::Unresolved),
    ] {
        let (_, gaps) = assess_with_coverage(archive, &amended_head, query)?;
        assert_eq!(
            gaps.unresolved_notice.contains(&admitted),
            status == Status::Unknown
        );
        let mut query = query.clone();
        query.required_notices = vec![admitted];
        let receipt = assess(archive, &amended_head, &query)?;
        assert_eq!(
            receipt.result,
            Some(standing),
            "{:?}",
            receipt.obligations()
        );
        support::assert_check(&receipt, |c| {
            c.status == status && c.inputs.contains(&authority)
        });
    }
    let exact_old = archive.head(original_id)?;
    let replayed = assess(archive, &exact_old, &affected_query)?;
    assert_eq!(
        serde_json::to_value(&replayed)?,
        serde_json::to_value(&original_receipt)?
    );
    assert_eq!(
        deposit_receipt(archive, &exact_old, &affected_query, &replayed)?,
        historical
    );
    let mut review = review_request(
        original_id,
        amended_head.id()?,
        policy,
        vec![review_case(procedure, historical, "first")],
    );
    let current = archive.review_evidence(&review)?;
    assert_rejected(&current.rows[0], RejectionCode::ReassessmentRequired);
    review.standing = ReviewStanding::Historical;
    assert_verified(archive, &review, &[historical])?;

    let revised = study.query(
        claim,
        policy,
        study.use_source(new, affected),
        190,
        vec![
            link("previous-result", historical),
            link("correction", admitted),
            link("procedure", procedure),
        ],
    )?;
    let revised_head = archive.selected_snapshot(
        "recomputed source",
        [amended_head.id()?].into(),
        [revised.arguments[0], policy, authority].into(),
    )?;
    let revised_receipt = assess(archive, &revised_head, &revised)?;
    assert_eq!(revised_receipt.result, Some(Standing::Refuted));
    assert!(
        [new, historical, admitted, procedure]
            .iter()
            .all(|id| revised_receipt.dependencies.contains(id))
    );
    let revised_id = deposit_receipt(archive, &revised_head, &revised, &revised_receipt)?;
    assert_ne!(revised_id, historical);
    Ok(())
}

fn unrelated_raw_reading_setup() -> Result<(Archive, Query, Id, Id, Id, Value)> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let old = archive.blob(b"original version of source A", public)?.id;
    let unrelated = archive
        .blob(b"unrelated provenance blob for raw reading B", public)?
        .id;
    let evidence = archive.blob(b"source A comparison", public)?.id;
    let policy = study.correction_policy(old)?;
    let claim = study.threshold(200)?;
    let query = study.query(claim, policy, link("dataset", unrelated), 220, vec![])?;
    let coverage = Cells::new(&archive)?.row(1);
    Ok((archive, query, old, unrelated, evidence, coverage))
}

#[test]
fn malformed_authorized_notice_cannot_block_unrelated_assessment() -> Result<()> {
    let (archive, query, old, unrelated, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    let dependent = study.query(
        query.target,
        query.policy,
        study.use_source(old, &coverage),
        220,
        vec![],
    )?;
    let before = archive.snapshot("original", Default::default())?;
    for candidate in [&query, &dependent] {
        assert_standing(&archive, &before, candidate, Standing::Supported)?;
    }
    let notice = study.record(
        Kind::Notice,
        json!({"action":"correct-input","reason":"checked input revision","coverage":coverage}),
        vec![
            link("source-version", old),
            link("evidence", evidence),
            link("calibration", unrelated),
        ],
    )?;
    sign(&archive, notice, SCOPE, "input-correction", ISSUER)?;
    let after = archive.snapshot("after malformed correction", [before.id()?].into())?;
    let result = assess(&archive, &after, &query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    assert!(result.horizon_complete && result.frontier.is_empty());
    let impact = archive.impact(&after, notice, 1000, Some(query.policy))?;
    assert!(impact.by_kind.is_empty());
    assert_eq!(
        impact.needs_reassessment["argument"],
        [dependent.arguments[0]].into()
    );
    let result = assess(&archive, &after, &dependent)?;
    assert_eq!(result.result, Some(Standing::Unresolved));
    support::assert_check(&result, |check| {
        check.test == "input correction applicability"
            && check.status == Status::Unknown
            && check.inputs.contains(&notice)
    });
    Ok(())
}

#[test]
fn unrelated_valid_notice_does_not_require_raw_provenance() -> Result<()> {
    let (archive, query, old, unrelated, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    archive.withdraw(unrelated)?;
    let before = archive.snapshot("after provenance withdrawal", Default::default())?;
    assert_standing(&archive, &before, &query, Standing::Supported)?;
    study.notice(old, &coverage, evidence, ISSUER)?;
    let after = archive.snapshot("after unrelated correction", [before.id()?].into())?;
    let result = assess(&archive, &after, &query)?;
    assert_eq!(result.result, Some(Standing::Supported));
    Ok(())
}

#[test]
fn missing_provenance_record_keeps_possible_correction_exposure_open() -> Result<()> {
    let (archive, query, old, _, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    let derivation = study.record(
        Kind::Derivation,
        json!({"method":"calculated a summary"}),
        vec![
            study.use_source(old, &coverage),
            Cells::new(&archive)?.pin(),
        ],
    )?;
    let query = study.query(
        query.target,
        query.policy,
        link("dataset", derivation),
        220,
        vec![],
    )?;
    let before = archive.snapshot(
        "raw value without its provenance record",
        Default::default(),
    )?;
    let mut members = before.objects.clone();
    assert!(members.remove(&derivation));
    let before = archive.seal_members(&before.source, before.parents.clone(), members)?;
    let original = assess(&archive, &before, &query)?;
    assert_eq!(original.result, Some(Standing::Supported));

    let (notice, _) = study.notice(old, &coverage, evidence, ISSUER)?;
    let after = archive.snapshot("after input correction", [before.id()?].into())?;
    let mut members = after.objects.clone();
    assert!(members.remove(&derivation));
    let after = archive.seal_members(&after.source, after.parents.clone(), members)?;
    let current = assess(&archive, &after, &query)?;
    assert_eq!(current.result, Some(Standing::Unresolved));
    assert!(current.frontier.contains(&derivation));
    support::assert_check(&current, |check| {
        check.test == "input correction applicability"
            && check.status == Status::Unknown
            && check.inputs.contains(&notice)
    });
    Ok(())
}

#[test]
fn unrelated_payloads_do_not_spend_the_notice_and_impact_record_budget() -> Result<()> {
    let (archive, mut query, source, _, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &archive };
    let used = Cells::new(&archive)?.row(4);
    query = study.query(
        query.target,
        query.policy,
        study.use_source(source, &used),
        220,
        vec![],
    )?;
    let (notice, signature) = study.notice(source, &coverage, evidence, ISSUER)?;
    query.required_notices.push(notice);
    let original = archive.snapshot("assessment inputs", Default::default())?;
    query.budget = original.objects.iter().filter(|id| id.is_record()).count();

    let verify = |snapshot, query: &Query| -> Result<()> {
        let receipt = assess(&archive, snapshot, query)?;
        assert_eq!(receipt.result, Some(Standing::Supported));
        assert!(receipt.horizon_complete && receipt.frontier.is_empty());
        let impact = archive.impact(snapshot, notice, query.budget, Some(query.policy))?;
        assert_eq!(impact.correction_authority, Some(signature));
        assert!(impact.frontier.is_empty());
        assert!(impact.outside_scope["argument"].contains(&query.arguments[0]));
        let graph =
            archive.argument_graph(snapshot, query.target, "read", query.budget, 48, None)?;
        assert!(graph.unsearched.is_empty());
        Ok(())
    };
    verify(&original, &query)?;
    let payload: Vec<_> = (0u16..256).flat_map(u16::to_be_bytes).collect();
    archive.capture(
        payload.as_slice(),
        "application/octet-stream",
        2,
        Id::blob(PUBLIC),
    )?;
    let omitted = archive
        .blob(
            b"unrelated attachment",
            Id::blob(naome_protocol::profile::PUBLIC),
        )?
        .id;
    let larger = archive.snapshot("with separate dataset", [original.id()?].into())?;
    query.budget += 1; // The payload descriptor is itself a record.
    verify(&larger, &query)?;

    query.budget -= 1;
    let limited = assess(&archive, &larger, &query)?;
    assert_eq!(limited.result, Some(Standing::Unresolved));
    assert!(!limited.horizon_complete);
    assert_eq!(limited.frontier.len(), 1);
    assert!(limited.frontier.iter().all(|id| id.is_record()));
    let next = *limited.frontier.first().unwrap();
    let routed = archive.impact(&larger, notice, query.budget, Some(query.policy))?;
    assert!(
        routed.unscanned.is_none()
            && routed.outside_scope["argument"].contains(&query.arguments[0])
    );
    let peer = Archive::memory()?;
    peer.merge_head(&archive, larger.id()?)?;
    assert_eq!(
        peer.impact(&larger, notice, query.budget, Some(query.policy))?,
        routed
    );
    // An incomplete disclosure cannot assume complete reverse links. Exercise every
    // prefix of its unindexed scan without removing any scientific record.
    let peer = support::without(&archive, &larger, &[omitted])?;
    let impact = peer.impact(&larger, notice, query.budget, Some(query.policy))?;
    assert_eq!(impact.snapshot, larger.id()?);
    assert_eq!(impact.unscanned.unwrap().next, next);
    // ID order can change as the cited definitions change. Derive the
    // missing premises of every prefix from the exchanged records.
    let mut pending = std::collections::BTreeSet::new();
    let mut reached = false;
    for (n, &id) in larger
        .objects
        .iter()
        .filter(|id| id.is_record())
        .enumerate()
    {
        let partial = peer.impact(&larger, notice, n, Some(query.policy))?;
        assert_eq!(partial.unscanned.unwrap().next, id);
        assert_eq!(partial.frontier, pending);
        assert!(partial.correction_authority.is_none() && partial.outside_scope.is_empty());
        reached |= pending.remove(&id);
        let doc = peer.read(&larger, id, "read")?;
        if doc.kind != Kind::Notice {
            pending.extend(
                doc.inputs
                    .into_iter()
                    .map(|link| link.target)
                    .filter(|target| target.is_record() && *target > id),
            );
        }
    }
    assert!(reached && pending.is_empty());
    assert!(impact.outside_scope.is_empty());
    assert!(impact.correction_authority.is_none());

    let page = archive.argument_graph(&larger, query.target, "read", query.budget, 48, None)?;
    assert!(page.unsearched.is_empty());
    let rest = page.unscanned.unwrap();
    assert_eq!(rest.next, next);
    let tail = archive.argument_graph(
        &larger,
        query.target,
        "read",
        1,
        48,
        Some(rest.after.unwrap()),
    )?;
    assert!(tail.unsearched.is_empty());
    assert!(tail.unscanned.is_none());
    let graph =
        archive.argument_graph(larger.id()?, query.target, "read", query.budget, 48, None)?;
    assert_eq!(json!(graph), json!(page));
    Ok(())
}

#[test]
fn indexed_input_review_stays_inside_the_candidate_budget() -> Result<()> {
    let a = Archive::memory()?;
    let study = Study { archive: &a };
    let version = a.blob(b"input version", Id::blob(PUBLIC))?.id;
    let evidence = a.blob(b"source revision", Id::blob(PUBLIC))?.id;
    let cells = Cells::new(&a)?;
    let scope = cells.row(1);
    let policy = study.correction_policy(version)?;
    let read = study.record(
        Kind::Occurrence,
        json!({}),
        vec![study.use_source(version, &scope), cells.pin()],
    )?;
    let (notice, _) = study.notice(version, &scope, evidence, ISSUER)?;
    for n in 0..1100 {
        study.record(Kind::Claim, json!({"independent":n}), vec![])?;
    }
    let omitted = a
        .blob(
            b"unrelated attachment",
            Id::blob(naome_protocol::profile::PUBLIC),
        )?
        .id;
    let s = a.snapshot("bounded routing", Default::default())?;
    let offline = support::without(&a, &s, &[omitted])?;
    let rebuilt = Archive::memory()?;
    rebuilt.merge_head(&a, s.id()?)?;
    assert!(offline.custody_head(s.id()?).is_err());
    let expected = offline.impact(&s, notice, 2000, Some(policy))?;
    assert!(a.impact(&s, notice, 16, None)?.needs_reassessment["occurrence"].contains(&read));
    assert!(
        offline
            .impact(s.id()?, notice, 1000, Some(policy))?
            .unscanned
            .is_some()
    );
    assert!(expected.by_kind["occurrence"].contains(&read));
    let mut costs = Vec::new();
    for db in [&a, &offline] {
        let run = |limit| db.impact_with_limits(s.id()?, notice, 2000, limit, Some(policy));
        let full = run(naome_protocol::evaluation::default_byte_limit())?;
        assert_eq!(full.trace, expected);
        assert!(full.trace.policy_applied);
        assert_eq!(run(full.bytes_read)?.trace, expected);
        costs.push(full.bytes_read);
        for limit in [0, full.bytes_read - 1] {
            let partial = run(limit)?;
            assert!(partial.bytes_read <= limit);
            let trace = partial.trace;
            assert!(trace.byte_limit_reached && !trace.policy_applied);
            assert_eq!(trace.frontier, [notice].into());
            assert!(trace.by_kind.is_empty() && trace.outside_scope.is_empty());
            assert!(trace.correction_authority.is_none());
        }
    }
    assert!(costs[0] < costs[1]);
    for budget in [0, 1, 16, 1000] {
        assert_eq!(
            offline.impact(s.id()?, notice, budget, None)?,
            offline.impact(&s, notice, budget, None)?
        );
    }
    for budget in [16, 1000] {
        let routed = a.impact(s.id()?, notice, budget, Some(policy))?;
        assert_eq!(routed, expected);
        assert_eq!(
            rebuilt.impact(s.id()?, notice, budget, Some(policy))?,
            expected
        );
        assert_eq!(routed, a.impact(&s, notice, budget, Some(policy))?);
    }
    assert!(offline.impact(&s, notice, 16, None)?.unscanned.is_some());
    Ok(())
}

#[test]
fn compact_explanation_pages_can_match_notices_to_other_pages_dependencies() -> Result<()> {
    use std::collections::{BTreeMap, BTreeSet};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.nao");
    let a = Archive::open(&path)?;
    let public = Id::blob(PUBLIC);
    let claim = a.blob(b"claim", public)?.id;
    let premise = a.blob(b"premise", public)?.id;
    let unrelated = a.blob(b"unrelated", public)?.id;
    let first = Study { archive: &a };
    first.record(
        Kind::Argument,
        json!({}),
        vec![link("claim", claim), link("premise", premise)],
    )?;
    for n in 0..7 {
        first.record(Kind::Occurrence, json!({"index": n}), vec![])?;
    }
    let mut expected = BTreeSet::new();
    for role in ["target", "calibration", "source-version"] {
        expected.insert(first.record(Kind::Notice, json!({}), vec![link(role, premise)])?);
    }
    let citation = first.record(
        Kind::Notice,
        json!({}),
        vec![
            link("target", unrelated),
            link("evidence", premise),
            link("selector-profile", claim),
        ],
    )?;
    let snapshot = a.snapshot("study", Default::default())?;
    let full = a.argument_graph(&snapshot, claim, "read", 100, 48, None)?;
    assert!(full.candidate_notices.iter().eq(&expected));
    assert_eq!(full.notice_targets[&citation], [unrelated].into());
    #[cfg(feature = "cli")]
    {
        let cli = support::run_json(
            dir.path(),
            &path,
            &[
                "explain",
                &snapshot.id()?.to_string(),
                &claim.to_string(),
                "--budget",
                "100",
                "--depth",
                "48",
            ],
        )?;
        assert_eq!(cli, json!(full));
    }
    let mut visited = BTreeSet::<Id>::new();
    let mut links = BTreeMap::<Id, BTreeSet<Id>>::new();
    let mut after = None;
    loop {
        let page = a.argument_graph(&snapshot, claim, "read", 8, 48, after)?;
        visited.extend(page.dependencies.visited);
        links.extend(page.notice_targets);
        let Some(rest) = page.unscanned else {
            break;
        };
        after = rest.after;
    }
    let matches: Vec<_> = links
        .iter()
        .filter(|(_, targets)| !targets.is_disjoint(&visited))
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(matches, full.candidate_notices);
    Ok(())
}

#[test]
fn partial_exchange_separates_notice_coverage_from_a_missing_reading() -> Result<()> {
    let (author, mut query, source, _, evidence, coverage) = unrelated_raw_reading_setup()?;
    let study = Study { archive: &author };
    let issuer = fixture_key(ISSUER);
    let key = issuer.verifying_key().to_string();
    let policy = author.read(
        &author.snapshot("initial policy", Default::default())?,
        query.policy,
        "read",
    )?;
    let original_policy = query.policy;
    let mut opted_in = policy;
    opted_in.fields.get_mut("keys").unwrap()["notice-search-exclusion"] = json!([key]);
    query.policy = author.document(&opted_in, Id::blob(PUBLIC))?;

    let outside = Cells::new(&author)?.row(4);
    let outside_query = study.query(
        query.target,
        query.policy,
        study.use_source(source, &outside),
        220,
        vec![],
    )?;
    let affected_query = study.query(
        query.target,
        query.policy,
        study.use_source(source, &coverage),
        220,
        vec![],
    )?;
    let (notice, correction_signature) = study.notice(source, &coverage, evidence, ISSUER)?;
    let new_source = author.blob(b"revised source version", Id::blob(PUBLIC))?.id;
    let replacement = study.query(
        query.target,
        query.policy,
        study.use_source(new_source, &coverage),
        170,
        vec![link("correction", notice)],
    )?;
    let initial = author.snapshot("inputs with replacement", Default::default())?;
    let omitted = author
        .read(&initial, replacement.arguments[0], "read")?
        .one("reading")?;
    let coverage_signature = author.certify_notice_search_exclusion(&initial, omitted, &issuer)?;
    assert!(
        author
            .certify_notice_search_exclusion(&initial, notice, &issuer)
            .is_err()
    );

    let forged_notice_class = sign(
        &author,
        notice,
        "notice-coverage",
        "notice-search-exclusion",
        ISSUER,
    )?;
    let contradiction = author.snapshot("correction and classification", [initial.id()?].into())?;
    assert!(
        author
            .verify_notice_search_exclusion(
                &contradiction,
                notice,
                forged_notice_class,
                &[key.parse()?].into()
            )
            .is_err()
    );
    let mut roots = initial.objects.clone();
    roots.insert(coverage_signature);
    let revised = author.selected_snapshot(
        "verified correction and classification",
        [initial.id()?].into(),
        roots,
    )?;
    let receive = |omissions: &[Id]| support::without(&author, &revised, omissions);
    let receiver = receive(&[omitted])?;
    let pinned = receiver.head(revised.id()?)?;
    receiver.verify_notice_search_exclusion(
        &pinned,
        omitted,
        coverage_signature,
        &[key.parse()?].into(),
    )?;

    let mut affected = affected_query;
    for &id in replacement.arguments.iter() {
        affected.arguments.push(id)?;
    }
    let (receipt, reasons) = assess_with_coverage(&receiver, &pinned, &affected)?;
    assert!(reasons.unavailable_record.is_empty());
    assert_eq!(reasons.unavailable_input, [omitted].into());
    assert_eq!(receipt.result, Some(Standing::Unresolved));
    assert!(receipt.horizon_complete);
    assert_eq!(receipt.frontier, [omitted].into());
    support::assert_check(&receipt, |check| check.test == "argument evidence");
    support::assert_check(&receipt, |check| {
        check.test == "input correction authority"
            && check.status == Status::Pass
            && check.inputs.contains(&correction_signature)
    });

    let (receipt, reasons) = assess_with_coverage(&receiver, &pinned, &outside_query)?;
    assert_eq!(reasons, Default::default());
    assert_eq!(receipt.result, Some(Standing::Supported));
    assert!(receipt.horizon_complete && receipt.frontier.is_empty());
    let search = receipt.notice_search.as_ref().unwrap();
    assert!(search.complete);
    assert_eq!(
        search.classified_records,
        Some([(omitted, coverage_signature)].into())
    );
    assert!(search.unresolved_records.is_empty());
    assert!(receipt.dependencies.contains(&coverage_signature));
    support::assert_check(&receipt, |check| {
        check.test == "input correction applicability"
            && check.status == Status::NotApplicable
            && check.inputs.contains(&notice)
    });
    let receipt_id = deposit_receipt(&receiver, &pinned, &outside_query, &receipt)?;
    assert!(receiver.replay_local_assessment(receipt_id)?.matches);
    let publication = receiver.snapshot("partial evidence", [pinned.id()?].into())?;
    let envelope = receiver.resolve(&publication, receipt_id, "read")?;
    assert_eq!(
        naome_protocol::wire::Record::decode(&envelope)?.access,
        Id::blob(naome_protocol::profile::PUBLIC)
    );
    assert!(receiver.resolve(&publication, receipt_id, "audit").is_err());

    let mut untrusted = outside_query.clone();
    untrusted.policy = original_policy;
    for value in [
        assess(&receiver, &pinned, &untrusted)?,
        assess(
            &receive(&[omitted, coverage_signature])?,
            &pinned,
            &outside_query,
        )?,
    ] {
        assert_eq!(value.result, Some(Standing::Unresolved));
        assert!(!value.horizon_complete);
        assert!(value.frontier.contains(&omitted));
    }

    let mut bounded = outside_query.clone();
    bounded.budget = 1;
    let over_budget = assess(&receiver, &pinned, &bounded)?;
    assert_eq!(over_budget.result, Some(Standing::Unresolved));
    assert!(!over_budget.notice_search.unwrap().complete);

    let (missing_notice, reasons) =
        assess_with_coverage(&receive(&[omitted, notice])?, &pinned, &outside_query)?;
    assert_eq!(reasons.unavailable_record, [notice].into());
    assert_eq!(missing_notice.result, Some(Standing::Unresolved));
    let search = missing_notice.notice_search.unwrap();
    assert!(!search.complete && search.unresolved_records.contains(&notice));
    assert_eq!(
        search.classified_records.as_ref().unwrap().get(&omitted),
        Some(&coverage_signature)
    );

    let impact = receiver.impact(
        &pinned,
        notice,
        outside_query.budget,
        Some(outside_query.policy),
    )?;
    assert_eq!(impact.correction_authority, Some(correction_signature));
    assert!(impact.frontier.contains(&omitted));
    Ok(())
}

#[test]
fn exchanged_selectors_require_a_readable_definition_and_a_known_comparison() -> Result<()> {
    let archive = Archive::memory()?;
    let study = Study { archive: &archive };
    let public = Id::blob(PUBLIC);
    let source = archive.blob(b"source edition", public)?.id;
    let evidence = archive.blob(b"publisher amendment", public)?.id;
    let (rows, mut grants) = spans(&archive, "edition", &["column"])?;
    let (time, time_grants) = spans(&archive, "manuscript scan", &["local clock", "other clock"])?;
    grants.extend(time_grants);
    let policy = research_policy(&archive, SUBJECT, json!({"keys":{}}), grants)?;
    let folio = archive
        .blob(
            b"Folio and column coordinates in the critical edition.",
            public,
        )?
        .id;
    let range = |start, end| json!(["span", "column", start, end]);
    let interval = |basis| json!(["span", basis, 1, 3]);
    let citation = |definition: Id, selector: Value, binding: Option<Id>| {
        let scope = json!({"profile":definition,"selector":selector});
        let source_edge = study.use_source(source, &scope);
        let inputs = std::iter::once(source_edge)
            .chain(binding.map(|id| link("selector-profile", id)))
            .collect();
        study.record(Kind::Occurrence, json!({}), inputs)
    };
    let amendment = |definition: Id, selector: Value, binding: Option<Id>| {
        let scope = json!({"profile":definition,"selector":selector});
        let mut inputs = vec![link("source-version", source), link("evidence", evidence)];
        inputs.extend(binding.map(|id| link("selector-profile", id)));
        study.record(
            Kind::Notice,
            json!({"action":"correct-input","coverage":scope}),
            inputs,
        )
    };
    let row = citation(rows, range(1, 3), Some(rows))?;
    let disjoint = citation(rows, range(3, 4), Some(rows))?;
    let unbound = citation(rows, range(3, 4), None)?;
    let misbound = citation(rows, range(3, 4), Some(folio))?;
    let local = citation(time, interval("local clock"), Some(time))?;
    let other = citation(time, interval("other clock"), Some(time))?;
    let custom = citation(folio, json!({"recto":"β","column":"II"}), Some(folio))?;
    let row_notice = amendment(rows, range(1, 3), Some(rows))?;
    let malformed = study.record(
        Kind::Occurrence,
        json!({}),
        vec![
            study.use_source(source, &json!([rows, range(3, 4)])),
            link("selector-profile", rows),
        ],
    )?;
    let invalid_notice = study.record(
        Kind::Notice,
        json!({"action":"correct-input","coverage":[rows,range(1,3)]}),
        vec![
            link("source-version", source),
            link("evidence", evidence),
            link("selector-profile", rows),
        ],
    )?;
    let malformed_head = archive.snapshot("selector forms", Default::default())?;
    for (notice, input) in [(row_notice, malformed), (invalid_notice, disjoint)] {
        let impact = archive.impact(&malformed_head, notice, 1000, Some(policy))?;
        assert!(
            impact
                .needs_reassessment
                .get("occurrence")
                .is_some_and(|s| s.contains(&input)),
            "{:?}",
            impact.outside_scope
        );
    }

    let time_notice = amendment(time, interval("local clock"), Some(time))?;
    let custom_notice = amendment(folio, json!({"recto":"β","column":"II"}), Some(folio))?;
    let misbound_notice = amendment(rows, range(1, 3), Some(folio))?;
    let head = archive.selected_snapshot(
        "critical edition",
        Default::default(),
        [
            row,
            disjoint,
            unbound,
            misbound,
            local,
            other,
            custom,
            row_notice,
            time_notice,
            custom_notice,
            misbound_notice,
            policy,
        ]
        .into(),
    )?;
    let receiver = Archive::memory()?;
    receiver.merge_head(&archive, head.id()?)?;
    assert_eq!(
        receiver.resolve(&head, folio, "read")?,
        b"Folio and column coordinates in the critical edition."
    );
    for db in [&archive, &receiver] {
        assert!(
            db.impact(&head, row_notice, 1000, None)?
                .outside_scope
                .is_empty()
        );
        let impact = db.impact(&head, row_notice, 1000, Some(policy))?;
        assert_eq!(impact.by_kind["occurrence"], [row].into());
        assert_eq!(impact.outside_scope["occurrence"], [disjoint].into());
        assert_eq!(
            impact.needs_reassessment["occurrence"],
            [unbound, misbound, local, other, custom].into()
        );
        let impact = db.impact(&head, time_notice, 1000, Some(policy))?;
        assert_eq!(impact.by_kind["occurrence"], [local].into());
        assert!(impact.needs_reassessment["occurrence"].contains(&other));
        for notice in [custom_notice, misbound_notice] {
            let impact = db.impact(&head, notice, 1000, Some(policy))?;
            assert!(impact.by_kind.is_empty() && impact.outside_scope.is_empty());
            assert_eq!(impact.needs_reassessment["occurrence"].len(), 7);
        }
    }

    // A definition record is immutable. Withdraw its actual source material.
    receiver.withdraw(receiver.read(&head, rows, "read")?.one("source-input")?)?;
    let impact = receiver.impact(&head, row_notice, 1000, Some(policy))?;
    assert!(impact.by_kind.is_empty() && impact.outside_scope.is_empty());
    assert!(impact.needs_reassessment["occurrence"].contains(&disjoint));
    Ok(())
}

#[test]
fn mapped_and_derived_sources_have_the_same_correction_impact_as_reassessment() -> Result<()> {
    let db = Archive::memory()?;
    let study = Study { archive: &db };
    let public = Id::blob(PUBLIC);
    let table = db
        .blob(b"North inlet station offsets: 120, 170", public)?
        .id;
    let erratum = db
        .blob(
            b"The first station belongs to the neighboring inlet.",
            public,
        )?
        .id;
    let cells = Cells::new(&db)?;
    let row = |n| cells.row(n);
    let key = crate::support::fixture::public_key(ISSUER);
    let policy = research_policy(
        &db,
        SUBJECT,
        json!({"keys":{"notice":[key]},"input_correction_keys":{SCOPE:{(table.to_string()):[key]}}}),
        cells
            .grants()
            .into_iter()
            .chain([
                link("admit-definition", fixture::count(&db)?),
                link("admit-definition", fixture::difference(study.archive)?),
            ])
            .collect(),
    )?;
    let claim = study.threshold(100)?;
    let count = study.record(
        Kind::Claim,
        json!({"predicate":"sample-reports","count":1}),
        vec![link("science-rule", fixture::count(&db)?)],
    )?;
    let mut cases = Vec::new();
    for kind in [Kind::Mapping, Kind::Derivation] {
        for n in [0, 1] {
            let transform = study.record(
                kind,
                json!({"transform":"historical chart station to surveyed transect"}),
                vec![study.use_source(table, &row(n)), cells.pin()],
            )?;
            let q = study.query(
                claim,
                policy,
                link("source-input", transform),
                [120, 170][n],
                vec![],
            )?;
            // Counting surveyed stations depends on the mapped station identity.
            let station = study.record(
                Kind::Occurrence,
                json!({"population":SUBJECT,"respondent":"North inlet"}),
                vec![link("source-input", transform)],
            )?;
            let count_arg = study.record(
                Kind::Argument,
                json!({"method":"defined-rule"}),
                vec![
                    link("science-rule", fixture::count(&db)?),
                    link("claim", count),
                    link("response", station),
                ],
            )?;
            let count_query = Query {
                target: count,
                arguments: count_arg.into(),
                ..q.clone()
            };
            cases.push((n, transform, q, count_query));
        }
    }
    let original = db.snapshot("original chart", Default::default())?;
    let mut originals = std::collections::BTreeMap::new();
    for (_, _, q, count) in &cases {
        for query in [q, count] {
            let receipt = assess(&db, &original, query)?;
            assert_eq!(receipt.result, Some(Standing::Supported));
            let id = deposit_receipt(&db, &original, query, &receipt)?;
            originals.insert(query.arguments[0], id);
        }
    }
    let (notice, signature) = study.notice(table, &row(0), erratum, ISSUER)?;
    let after = db.snapshot("corrected chart", [original.id()?].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&db, after.id()?)?;
    let impact = peer.impact(&after, notice, 1000, Some(policy))?;
    assert_eq!(impact.correction_authority, Some(signature));
    assert!(impact.frontier.is_empty());
    let mut history = std::collections::BTreeMap::new();
    for (argument, first) in originals {
        let next = db.reassess(after.id()?, first, &[], None)?;
        history.insert(argument, (first, next.id));
    }
    // Withdrawing the whole source also follows mappings in the unscoped report.
    let withdrawal = study.record(
        Kind::Notice,
        json!({"action":"withdraw","reason":"chart withdrawn"}),
        vec![link("target", table)],
    )?;
    sign(&db, withdrawal, SCOPE, "notice", ISSUER)?;
    let withdrawn = db.snapshot("withdrawn chart", [after.id()?].into())?;
    peer.merge_head(&db, withdrawn.id()?)?;
    let whole_table = peer.impact(&withdrawn, withdrawal, 1000, Some(policy))?;
    for (n, transform, query, count_query) in cases {
        let arg = query.arguments[0];
        let reading = peer.read(&after, arg, "read")?.one("reading")?;
        let corrected = if n == 0 {
            Standing::Unresolved
        } else {
            Standing::Supported
        };
        // A recorded field survives withdrawal of documentary provenance alone.
        // Counting stations still requires the mapped station identity.
        for (q, current) in [(&query, corrected), (&count_query, Standing::Unresolved)] {
            let (first, second) = history[&q.arguments[0]];
            for (id, head, result) in [
                (first, original.id()?, Standing::Supported),
                (second, after.id()?, corrected),
            ] {
                let replay = peer.replay_assessment(&withdrawn, id)?;
                assert!(replay.matches);
                assert_eq!(replay.head, head);
                assert_eq!(replay.replayed.result, Some(result));
                assert_eq!(
                    replay.replayed.applicable_notices.contains(&notice),
                    head == after.id()? && n == 0
                );
            }
            let latest = peer.reassess(withdrawn.id()?, second, &[], None)?;
            assert_eq!(latest.receipt.result, Some(current));
            assert_eq!(assess(&peer, &withdrawn, q)?.result, Some(current));
            if n == 1 {
                assert_eq!(
                    latest.receipt.applicable_notices.contains(&withdrawal),
                    current == Standing::Unresolved
                );
            }
        }
        assert!(whole_table.by_kind["argument"].contains(&count_query.arguments[0]));
        let class = if n == 0 {
            &impact.by_kind
        } else {
            &impact.outside_scope
        };
        for id in [transform, reading, arg] {
            assert!(
                class.values().any(|group| group.contains(&id)),
                "row {n}: {id}"
            );
        }
    }
    Ok(())
}

#[test]
fn selector_challenges_cover_the_rule_its_type_and_their_sources() -> Result<()> {
    for input_correction in [false, true] {
        let db = Archive::memory()?;
        let study = Study { archive: &db };
        let mut cells = Cells::new(&db)?;
        let old = cells.method;
        let mut revision = db.read(db.snapshot_id("first", Default::default())?, old, "read")?;
        revision.fields.insert("version".into(), json!("2"));
        revision.inputs.push(link("previous-version", old));
        cells.method = db.document(&revision, Id::blob(PUBLIC))?;
        let version = db.blob(b"two cells", Id::blob(PUBLIC))?.id;
        let evidence = db.blob(b"publisher report", Id::blob(PUBLIC))?.id;
        let claim = study.threshold(0)?;
        let (notice, authority) = study.notice(version, &cells.row(1), evidence, ISSUER)?;
        let original = db.snapshot("published definitions", Default::default())?;
        let method = db.read(&original, cells.method, "read")?;
        let kind = method.roles("parameter").next().unwrap();
        let inputs = [
            cells.method,
            kind,
            method.one("source-input")?,
            db.read(&original, kind, "read")?.one("source-input")?,
            old,
        ];
        let key = fixture::public_key(ISSUER);
        let authorities: std::collections::BTreeMap<_, _> = inputs
            .iter()
            .copied()
            .chain([version])
            .map(|id| (id, [&key]))
            .collect();
        let policy = study.policy_for(
            json!({"keys":{"notice":[key]},"input_correction_keys":{SCOPE:authorities}}),
            &cells,
        )?;
        let q = study.query(
            claim,
            policy,
            study.use_source(version, &cells.row(2)),
            10,
            vec![],
        )?;
        let reading = db
            .read(
                &db.snapshot("query", Default::default())?,
                q.arguments[0],
                "read",
            )?
            .one("reading")?;
        for input in inputs {
            let (action, reference, role) = if input_correction {
                ("correct-input", "source-version", "input-correction")
            } else {
                ("withdraw", "target", "notice")
            };
            let challenge = study.record(
                Kind::Notice,
                json!({"action":action,"reason":"Incorrect published locator"}),
                vec![link(reference, input), link("evidence", evidence)],
            )?;
            for seed in [42, ISSUER] {
                let signature = sign(&db, challenge, SCOPE, role, seed)?;
                let checked = db.selected_snapshot(
                    "review of definitions",
                    Default::default(),
                    [authority, q.arguments[0], policy, signature].into(),
                )?;
                let peer = Archive::memory()?;
                peer.merge_head(&db, checked.id()?)?;
                let routed = db.impact(checked.id()?, notice, 1000, Some(policy))?;
                assert_eq!(routed, peer.impact(&checked, notice, 1000, Some(policy))?);
                let active = seed == ISSUER && input != old;
                let group = if active {
                    &routed.needs_reassessment
                } else {
                    &routed.outside_scope
                };
                assert!(
                    group
                        .get("occurrence")
                        .is_some_and(|ids| ids.contains(&reading)),
                    "active {active}, prior {}, {action}, {seed}: {routed:?}",
                    input == old
                );
                for store in [&db, &peer] {
                    let result = assess(store, &checked, &q)?;
                    assert_eq!(
                        result.result,
                        Some(if active {
                            Standing::Unresolved
                        } else {
                            Standing::Supported
                        })
                    );
                    support::assert_check(&result, |c| {
                        c.test == "selector admission"
                            && c.inputs.contains(&notice)
                            && c.status
                                == if active {
                                    Status::Unknown
                                } else {
                                    Status::Pass
                                }
                    });
                }
            }
        }
    }
    Ok(())
}

#[test]
fn the_steps_for_all_uses_of_a_correction_share_one_bound() -> Result<()> {
    let a = Archive::memory()?;
    let study = Study { archive: &a };
    let cells = Cells::new(&a)?;
    let source = a.blob(b"original", Id::blob(PUBLIC))?.id;
    let policy = study.correction_policy(source)?;
    let report = a.blob(b"revised", Id::blob(PUBLIC))?.id;
    let (notice, _) = study.notice(source, &cells.row(1), report, ISSUER)?;
    for (row, bound) in [(0, 9), (2, 14)] {
        study.record(
            Kind::Occurrence,
            json!({}),
            vec![study.use_source(source, &cells.row(row)), cells.pin()],
        )?;
        let head = a.snapshot("cell use", Default::default())?;
        let b = Archive::memory()?;
        b.merge_head(&a, head.id()?)?;
        // Three definition requests and one reported correction. Each
        // use takes one reported value, one call and three instructions.
        for steps in [bound - 1, bound] {
            let impact = a.impact(head.id()?, notice, steps, Some(policy))?;
            assert_eq!(impact, b.impact(&head, notice, steps, Some(policy))?);
            assert!(impact.unscanned.is_none() && impact.by_kind.is_empty());
            assert_eq!(impact.needs_reassessment.is_empty(), steps == bound);
            let uses = impact
                .outside_scope
                .get("occurrence")
                .map_or(0, |group| group.len());
            assert_eq!(uses, (steps - 4) / 5);
        }
    }
    Ok(())
}

#[test]
fn audit_only_links_preserve_access_without_reopening_independent_readings() -> Result<()> {
    let db = Archive::memory()?;
    let study = Study { archive: &db };
    let key = fixture::public_key(ISSUER);
    let policy = study.policy(json!({"keys":{"data-origin":[key],"notice":[key]}}))?;
    let claim = study.threshold(200)?;
    let old = db.blob(b"earlier instrument", Id::blob(PUBLIC))?.id;
    let new = db.blob(b"independent instrument", Id::blob(PUBLIC))?.id;
    let mut cases = vec![];
    for role in ["previous-version", "previous-result", "correction"] {
        for active in [false, true] {
            let mut links = vec![link(role, old)];
            if active {
                links.push(link("premise", old));
            }
            let query = study.query(claim, policy, link("source-input", new), 250, links)?;
            cases.push((role, active, query));
        }
    }
    let before = db.snapshot("two instruments", Default::default())?;
    let mut receipts = vec![];
    for (_, _, query) in &cases {
        let result = assess(&db, &before, query)?;
        assert_eq!(result.result, Some(Standing::Supported));
        assert!(result.dependencies.contains(&old));
        receipts.push(deposit_receipt(&db, &before, query, &result)?);
    }
    let notice = study.record(
        Kind::Notice,
        json!({"action":"withdraw","reason":"earlier instrument recalled"}),
        vec![link("target", old)],
    )?;
    sign(&db, notice, SCOPE, "notice", ISSUER)?;
    let after = db.snapshot("recall", [before.id()?].into())?;
    let impact = db.impact(&after, notice, 1000, Some(policy))?;
    let peer = Archive::memory()?;
    let pin = peer.merge_head(&db, after.id()?)?;
    assert_eq!(peer.impact(pin, notice, 1000, Some(policy))?, impact);
    assert_eq!(
        peer.impact(pin, notice, 1000, None)?.by_kind,
        impact.by_kind
    );
    for ((role, active, query), receipt) in cases.iter().zip(receipts) {
        let current = assess(&db, &after, query)?;
        assert_eq!(
            current.applicable_notices.contains(&notice),
            *active,
            "{role}"
        );
        assert_eq!(
            current.result,
            Some(if *active {
                Standing::Unresolved
            } else {
                Standing::Supported
            })
        );
        support::assert_impact(&impact, "argument", query.arguments[0], *active);
        support::assert_impact(&impact, "assessment", receipt, *active);
        assert!(peer.replay_assessment(&after, receipt)?.matches);
        let review = review_request(
            before.id()?,
            pin,
            policy,
            vec![review_case(new, receipt, "first")],
        );
        if *active {
            assert_rejected(
                &peer.review_evidence(&review)?.rows[0],
                RejectionCode::ReassessmentRequired,
            );
        } else {
            assert_verified(&peer, &review, &[receipt])?;
        }
    }
    peer.withdraw(old)?;
    let unavailable = assess(&peer, &after, &cases[0].2)?;
    assert!(unavailable.frontier.contains(&old));
    assert_ne!(unavailable.result, Some(Standing::Supported));
    Ok(())
}
