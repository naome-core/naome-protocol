//! The author and recipient use the same runtime and choose different authorities.
use super::*;
use naome_protocol::science::{Judgment, Permissions, ScienceLimits};
use support::fixture::{public_key, sign};

impl Study {
    fn echo(&mut self, ty: Id) -> Result<Id> {
        self.program(
            &[("voice", ty)],
            json!({"type":"method","steps":[{"op":"input","name":"voice"}]}),
            vec![link("result-type", ty)],
        )
    }

    fn checker(&mut self, method: Id, witness: Value, previous: Option<Id>) -> Result<Id> {
        let mut edges = vec![link("method", method)];
        edges.extend(previous.map(|id| link("previous-version", id)));
        self.define(
            json!({"type":"checker","method":"rhythmic displacement",
            "predicate":"entry","witnesses":{"voice":witness}}),
            edges,
        )
    }

    fn reading(
        &self,
        checker: Id,
        claim: Id,
        witness: Id,
        result: Value,
        mut links: Vec<Link>,
    ) -> Result<Id> {
        links.extend([
            link("claim", claim),
            link("checker", checker),
            named("witness", "voice", witness),
        ]);
        self.put(
            Kind::Argument,
            json!({"method":"rhythmic displacement","result":result,"origin":"synthetic"}),
            links,
        )
    }

    fn interpretation(&self, method: Id, argument: Id) -> Result<Id> {
        self.put(
            Kind::Derivation,
            json!({"facts":{"voice":["value","part"]}}),
            vec![link("method", method), named("argument", "part", argument)],
        )
    }

    pub(super) fn receive(&self, permissions: Permissions, keys: Value) -> Result<Id> {
        let mut policy = permissions.document("reader", &self.definitions)?;
        policy.fields.insert("keys".into(), keys);
        self.db.document(&policy, self.access)
    }
}

fn issued(r: &Receipt) -> Value {
    let Some(value) = r.judgment.as_ref().and_then(Judgment::issued) else {
        panic!("no conclusion: {r:?}")
    };
    assert!(r.claim_standing(None).is_err());
    json!(value.calculation.value)
}

#[test]
fn a_registered_checker_label_has_only_the_meaning_of_the_selected_method() -> Result<()> {
    for label in ["derivable", "calibration-event-identity"] {
        let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
        let echo = s.echo(ticks)?;
        let checker = s.define(
            json!({"type":"checker","method":"rhythmic displacement",
                "predicate":label,"witnesses":{"voice":null}}),
            vec![link("method", echo)],
        )?;
        let target = s.put(
            Kind::Claim,
            json!({"predicate":label}),
            vec![link("checker", checker)],
        )?;
        let argument = s.reading(checker, target, s.number(unit, 3)?, json!(3), vec![])?;
        let judgment = s.interpretation(echo, argument)?;
        let policy = s.grants(Permissions {
            checkers: vec![checker],
            judgment: Some(judgment),
            ..Default::default()
        })?;
        let head = s.db.snapshot_id("terminology", Default::default())?;
        let (id, receipt) =
            s.db.assess_and_deposit(head, &assessment(target, policy, &[argument])?)?;
        assert_eq!(issued(&receipt)["value"], json!([3, 1]));
        assert_eq!(receipt.argument_evidence[0].result, None);
        assert!(s.db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn the_checker_reproduces_a_contribution_but_cannot_admit_itself_or_vote() -> Result<()> {
    let (mut s, ticks, unit) = Study::with_unit([1, 2])?;
    let eval = s.program(
        &[("voice", ticks), ("beat", ticks)],
        json!({"type":"method","steps":[
        {"op":"input","name":"voice"},{"op":"input","name":"beat"},
        {"op":"subtract","left":0,"right":1}]}),
        vec![link("result-type", ticks)],
    )?;
    let judge = s.echo(ticks)?;
    let first = s.checker(eval, Value::Null, None)?;
    let profile = s.checker(eval, Value::Null, Some(first))?;
    let always = s.program(
        &[("voice", ticks)],
        json!({"type":"rule","steps":[
        {"op":"input","name":"voice"},{"op":"equal","left":0,"right":0}]}),
        vec![],
    )?;
    let invalid = s.checker(always, Value::Null, None)?;
    let claim = |checker| {
        s.put(
            Kind::Claim,
            json!({"predicate":"entry"}),
            vec![link("checker", checker)],
        )
    };
    let target = claim(profile)?;
    let voice = s.number(unit, 7)?;
    let beat = s.number(unit, 2)?;
    let submit = |v, result| {
        s.reading(
            profile,
            target,
            v,
            result,
            vec![named("input", "beat", beat)],
        )
    };
    let argument = submit(voice, json!([5, 2]))?;
    let judgment = s.interpretation(judge, argument)?;
    let granted = |checkers: Vec<Id>, judgment| {
        s.grants(Permissions {
            checkers,
            judgment,
            ..Default::default()
        })
    };
    let ordinary = granted(vec![profile], None)?;
    let accepted = granted(vec![profile], Some(judgment))?;
    let earlier = granted(vec![first], None)?;
    let denied = s.policy(None)?;
    let wrong = submit(voice, json!([5, 1]))?;
    let underdefined = s.reading(profile, target, voice, json!(2), vec![])?;
    let fake = claim(invalid)?;
    let tautology = s.reading(invalid, fake, voice, json!(true), vec![])?;
    let trust = granted(vec![invalid], None)?;
    let unpinned = s.put(Kind::Claim, json!({"predicate":"entry"}), vec![])?;
    let free = s.reading(
        profile,
        unpinned,
        voice,
        json!([5, 2]),
        vec![named("input", "beat", beat)],
    )?;
    let head = s.db.snapshot_id("new music", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    let q = assessment(target, accepted, &[argument])?;
    let (id, verified) = peer.assess_and_deposit(head, &q)?;
    assert_eq!(issued(&verified)["value"], json!([5, 2]));
    assert_eq!(
        verified.argument_evidence[0].basis,
        Some(WarrantBasis::Computed)
    );
    assert_eq!(verified.argument_evidence[0].result, None);
    assert_eq!(verified.argument_evidence[0].sources.len(), 2);
    assert_eq!(peer.replay_local_assessment(id)?.replayed, verified);
    assert_eq!(s.db.assess_and_deposit(head, &q)?.0, id);
    let no_vote = checked(
        &peer,
        head,
        &assessment(target, ordinary, &[argument])?,
        Standing::Unresolved,
    )?;
    assert_eq!(no_vote.branches, verified.branches);
    for policy in [earlier, denied] {
        unresolved(
            &peer,
            head,
            &assessment(target, policy, &[argument])?,
            Problem::UnadmittedChecker(profile),
        )?;
    }
    for (arg, problem) in [
        (wrong, Problem::ConclusionMismatch),
        (underdefined, Problem::Invalid),
    ] {
        unresolved(&peer, head, &assessment(target, ordinary, &[arg])?, problem)?;
    }
    unresolved(
        &peer,
        head,
        &assessment(fake, trust, &[tautology])?,
        Problem::Incompatible,
    )?;
    let restricted = checked(
        &peer,
        head,
        &assessment(unpinned, ordinary, &[free])?,
        Standing::Unresolved,
    )?;
    support::assert_task(&restricted, |k| {
        k.code == "unadmitted_argument" && k.argument == Some(free)
    });
    #[cfg(feature = "cli")]
    {
        use support::cli::{Cli, data};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("music.nao");
        Archive::open(&path)?.merge_head(&s.db, head)?;
        let cli = Cli(&path, dir.path());
        let registration = json!({"receiver":"recipient","definitions":s.definitions,
            "permissions":{"judgment":judgment,"checkers":[profile]}});
        assert_eq!(
            data(&cli.stdin(
                &["science", "admit", "-"],
                &serde_json::to_vec(&registration)?
            )?)?,
            json!(accepted)
        );
        let answer = data(&cli.stdin(
            &["assess", &head.to_string(), "-"],
            &serde_json::to_vec(&q)?,
        )?)?;
        assert_eq!(answer["id"], json!(id));
        assert_eq!(answer["receipt"], json!(verified));
    }
    Ok(())
}

#[test]
fn signed_readings_retain_their_sources_authority_and_alternative_explanations() -> Result<()> {
    let mut s = Study::new()?;
    let vocabulary = s.define(
        json!({"type":"vocabulary","terms":["canon","response","imitation"]}),
        vec![],
    )?;
    let identity = s.echo(vocabulary)?;
    let profile = s.checker(identity, json!("musicologist"), None)?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("checker", profile)],
    )?;
    let review = |reading: &str, assumption: &str, role: &str| {
        let annotation = s.typed_reading(vocabulary, s.source, json!({"value":reading}))?;
        let witness = s.put(
            Kind::Assessment,
            json!({
            "criterion":"voice","observation":"Staggered entry over a sustained fifth",
            "reason":"The second voice restates the opening interval","limits":"One folio",
            "assumptions":[assumption]}),
            vec![
                link("claim", claim),
                link("checker", profile),
                link("source-input", annotation),
            ],
        )?;
        let signature = sign(&s.db, witness, SCOPE, role, 3)?;
        let argument = s.reading(profile, claim, witness, json!(reading), vec![])?;
        Ok::<_, anyhow::Error>((argument, signature))
    };
    let (a, sig) = review("canon", "Preserved tempo", "musicologist")?;
    let (b, _) = review("response", "Independent tempi", "musicologist")?;
    let (missing, _) = review("imitation", " ", "musicologist")?;
    // A second signature on the same review leaves the authorized one intact.
    assert_eq!(review("canon", "Preserved tempo", "scribe")?.0, a);
    let (unauthorized, _) = review("canon", "Ornamented return", "scribe")?;
    assert_ne!(unauthorized, a);
    let mut select = |i| {
        s.program(
            &[("a", vocabulary), ("b", vocabulary)],
            json!({"type":"method","steps":[
                {"op":"input","name":"a"},{"op":"input","name":"b"},
                {"op":"equal","left":0,"right":1},{"op":"choose","condition":2,"yes":0,"no":i}
            ]}),
            vec![link("result-type", vocabulary)],
        )
    };
    let [lead, other] = [select(0)?, select(1)?];
    let interpret = |method| {
        s.put(
            Kind::Derivation,
            json!({"facts":{"a":["value","first"],"b":["value","second"]}}),
            vec![
                link("method", method),
                named("argument", "first", a),
                named("argument", "second", b),
            ],
        )
    };
    let permissions = || {
        Ok::<_, anyhow::Error>(Permissions {
            checkers: vec![profile],
            judgment: Some(interpret(lead)?),
            interpretations: vec![("alternative".into(), interpret(other)?)],
            ..Default::default()
        })
    };
    let policy = s.receive(
        permissions()?,
        json!({"musicologist":[public_key(3)],"notice":[public_key(9)]}),
    )?;
    let wrong = s.receive(permissions()?, json!({"musicologist":[public_key(8)]}))?;
    let head = s.db.snapshot_id("folio", Default::default())?;
    let q = assessment(claim, policy, &[a, b])?;
    let (id, report) = s.db.assess_and_deposit(head, &q)?;
    assert_eq!(issued(&report)["term"], "canon");
    assert_eq!(
        json!(
            report.interpretations["alternative"]
                .issued()
                .unwrap()
                .calculation
                .value
        )["term"],
        "response"
    );
    support::assert_task(&report, |k| k.code == "compare-interpretations");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.test == "criterion witness" && c.inputs.contains(&sig))
    );
    for (p, argument) in [(wrong, a), (policy, missing), (policy, unauthorized)] {
        let (_, open) =
            s.db.assess_and_deposit(head, &assessment(claim, p, &[argument, b])?)?;
        assert_eq!(open.argument_evidence[0].basis, None);
        assert!(open.judgment.unwrap().issued().is_none());
    }
    let notice = s.withdraw(sig, "The attestation was withdrawn")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let after = s.db.snapshot_id("challenge", [head].into())?;
    let impact = s.db.impact(after, notice, 10_000, Some(policy))?;
    support::assert_impact(&impact, "argument", a, true);
    support::assert_impact(&impact, "argument", b, false);
    support::assert_impact(
        &s.db.impact(after, notice, 10_000, Some(wrong))?,
        "argument",
        a,
        false,
    );
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, after)?;
    let revision = peer.reassess(after, id, &[], None)?;
    assert!(
        revision
            .receipt
            .judgment
            .as_ref()
            .unwrap()
            .issued()
            .is_none()
    );
    assert!(revision.receipt.applicable_notices.contains(&notice));
    assert!(peer.replay_local_assessment(id).is_err());
    let old = peer.replay_assessment(&peer.head(after)?, id)?;
    assert!(old.matches);
    assert_eq!(old.replayed, report);
    assert!(peer.replay_local_assessment(revision.id)?.matches);
    Ok(())
}

#[test]
fn a_manuscript_review_preserves_two_role_specific_datings_and_their_disagreement() -> Result<()> {
    let mut study = Study::new()?;
    let date = study.datatype(json!({"early":[],"late":[],"split":["self","self"]}))?;
    let method = study.program(
        &[("script", date), ("watermark", date)],
        json!({"type":"evaluator","cases":[
            {"when":["x","x"],"then":"x"},
            {"when":["x","y"],"then":["split","x","y"]}]}),
        vec![link("result-type", date)],
    )?;
    let profile = study.define(
        json!({"type":"checker","method":"folio dating","predicate":"period",
        "witnesses":{"script":"palaeographer","watermark":"paper historian"}}),
        vec![link("method", method)],
    )?;
    let judge = study.echo(date)?;
    let target = study.put(
        Kind::Claim,
        json!({"predicate":"period"}),
        vec![link("checker", profile)],
    )?;
    let reading =
        |criterion: &str, role: &str, key, observation: &str, term: &str| -> Result<_> {
            let source = study.db.blob(observation.as_bytes(), study.access)?.id;
            let datum = study.typed_reading(date, source, json!({"value":[term]}))?;
            let witness = study.put(Kind::Assessment,json!({
            "criterion":criterion,"observation":observation,"assumptions":["Original binding"],
            "reason":"The motif matches a dated exemplar","limits":"Regional attribution only"
        }),vec![link("claim",target),link("checker",profile),link("source-input",datum)])?;
            Ok((
                witness,
                sign(&study.db, witness, SCOPE, role, key)?,
                datum,
                source,
            ))
        };
    let script = reading("script", "palaeographer", 1, "Elongated final s", "early")?;
    let paper = reading("watermark", "paper historian", 2, "Double cross", "late")?;
    let later = reading("script", "palaeographer", 1, "Rounded final s", "late")?;
    let assess = |left, right, result, keys| -> Result<_> {
        let argument = study.put(
            Kind::Argument,
            json!({"method":"folio dating","result":result}),
            vec![
                link("claim", target),
                link("checker", profile),
                named("witness", "script", left),
                named("witness", "watermark", right),
            ],
        )?;
        let policy = study.receive(
            Permissions {
                checkers: vec![profile],
                judgment: Some(study.interpretation(judge, argument)?),
                ..Default::default()
            },
            keys,
        )?;
        assessment(target, policy, &[argument])
    };
    let keys = json!({"palaeographer":[public_key(1)],"paper historian":[public_key(2)]});
    let both = json!(["split", ["early"], ["late"]]);
    let split = assess(script.0, paper.0, both.clone(), keys.clone())?;
    let agreement = assess(later.0, paper.0, json!(["late"]), keys.clone())?;
    let invalid = [
        assess(script.0, paper.0, json!(["late"]), keys.clone())?,
        assess(
            paper.0,
            script.0,
            json!(["split", ["late"], ["early"]]),
            keys.clone(),
        )?,
        assess(script.0, script.0, json!(["early"]), keys)?,
        assess(
            script.0,
            paper.0,
            both,
            json!({"palaeographer":[public_key(1)],"paper historian":[public_key(1)]}),
        )?,
    ];
    let head = study.db.snapshot_id("folio", Default::default())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, head)?;
    let (id, report) = peer.assess_and_deposit(head, &split)?;
    let result = issued(&report);
    assert_eq!(result["constructor"], "split");
    assert_eq!(result["args"][0]["constructor"], "early");
    assert_eq!(result["args"][1]["constructor"], "late");
    for (witness, sig, record, source) in [script, paper] {
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.inputs == [split.arguments[0], profile, witness, sig, record])
        );
        assert!(
            report.argument_evidence[0]
                .sources
                .iter()
                .any(|s| s.record == record && s.source == source)
        );
    }
    assert_eq!(study.db.assess_and_deposit(head, &split)?.0, id);
    assert_eq!(peer.replay_local_assessment(id)?.replayed, report);
    assert_eq!(
        issued(&peer.assess_and_deposit(head, &agreement)?.1)["constructor"],
        "late"
    );
    for q in invalid {
        let (id, r) = peer.assess_and_deposit(head, &q)?;
        assert!(r.typed_results().next().is_none() && r.result.is_none());
        assert!(peer.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn a_review_can_select_only_an_actually_consumed_condition() -> Result<()> {
    use naome_protocol::review::{RejectionCode, ReviewStanding};
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let identity = s.echo(ticks)?;
    let checker = s.checker(identity, Value::Null, None)?;
    let adjust = s.binary("subtract", ticks, ticks, ticks)?;
    let [lead, late, noise] = [s.number(unit, 1)?, s.number(unit, 8)?, s.number(unit, 3)?];
    let cutoff = s.db.snapshot_id("scores", Default::default())?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("checker", checker)],
    )?;
    let argument = s.reading(checker, claim, s.number(unit, 6)?, json!(6), vec![])?;
    sign(&s.db, argument, SCOPE, "data-origin", 2)?;
    let scenario = |condition| {
        s.put(
            Kind::Derivation,
            json!({"facts":{"a":["value","reading"]}}),
            vec![
                link("method", adjust),
                named("argument", "reading", argument),
                named("condition", "b", condition),
            ],
        )
    };
    let policy = s.receive(
        Permissions {
            checkers: vec![checker],
            judgment: Some(scenario(lead)?),
            interpretations: vec![("late".into(), scenario(late)?)],
            ..Default::default()
        },
        json!({"data-origin":[public_key(2)],"notice":[public_key(9)]}),
    )?;
    let named = s.receive(
        Permissions {
            checkers: vec![checker],
            synthesis: Some(scenario(lead)?),
            interpretations: vec![("late".into(), scenario(late)?)],
            ..Default::default()
        },
        json!({"data-origin":[public_key(2)],"notice":[public_key(9)]}),
    )?;
    let head = s.db.snapshot_id("conditions", [cutoff].into())?;
    let q = assessment(claim, policy, &[argument])?;
    let (id, report) = s.db.assess_and_deposit(head, &q)?;
    let values = report
        .typed_results()
        .map(|r| (r.condition, json!(r.calculation.value)["value"].clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        values,
        [(Some(lead), json!([5, 1])), (Some(late), json!([-2, 1]))]
    );
    assert!(report.open_tasks.is_empty());
    let (secondary, ordinary) =
        s.db.assess_and_deposit(head, &assessment(claim, named, &[argument])?)?;
    assert_eq!(ordinary.result, Some(Standing::Unresolved));
    assert_eq!(ordinary.typed_results().count(), 2);
    let issued = s.db.snapshot_id("both", [head].into())?;
    let case = |condition| {
        let mut row = support::review_case(noise, id, "first");
        row.condition = Some(condition);
        row
    };
    let mut request = support::review_request(
        cutoff,
        issued,
        policy,
        vec![case(lead), case(late), case(noise)],
    );
    let review = s.db.review_evidence(&request)?;
    assert_eq!(
        support::accepted_receipts(&review),
        [id, id],
        "{:?}",
        review.rows
    );
    support::assert_rejected(&review.rows[2], RejectionCode::InvalidCase);
    let supplemental = |condition| {
        let mut row = case(condition);
        row.receipt = secondary;
        row
    };
    let other = support::review_request(
        cutoff,
        issued,
        named,
        vec![supplemental(lead), supplemental(late)],
    );
    assert_eq!(
        support::accepted_receipts(&s.db.review_evidence(&other)?),
        [secondary, secondary]
    );
    let withdrawal = s.withdraw(late, "Incorrect reference entry")?;
    sign(&s.db, withdrawal, SCOPE, "notice", 9)?;
    request.horizon = s.db.snapshot_id("revision", [issued].into())?;
    let current = s.db.review_evidence(&request)?;
    for row in &current.rows[..2] {
        support::assert_rejected(row, RejectionCode::ReassessmentRequired);
    }
    request.standing = ReviewStanding::Historical;
    assert_eq!(
        support::accepted_receipts(&s.db.review_evidence(&request)?),
        [id, id]
    );
    let changed = s.db.reassess(request.horizon, id, &[], None)?;
    assert_eq!(report.judgment, changed.receipt.judgment);
    assert!(changed.receipt.interpretations["late"].issued().is_none());
    assert!(s.db.replay_local_assessment(changed.id)?.matches);
    Ok(())
}

#[test]
fn secondary_interpretations_can_use_non_boolean_contributions_without_casting_votes() -> Result<()>
{
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let identity = s.echo(ticks)?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("science-rule", identity)],
    )?;
    let argument = s.rule_argument(vec![
        link("claim", claim),
        link("science-rule", identity),
        named("input", "voice", s.number(unit, 4)?),
    ])?;
    let reading = s.interpretation(identity, argument)?;
    for permissions in [
        Permissions {
            synthesis: Some(reading),
            ..Default::default()
        },
        Permissions {
            interpretations: vec![("timing".into(), reading)],
            ..Default::default()
        },
    ] {
        let q = assessment(claim, s.grants(permissions)?, &[argument])?;
        let head = s.db.snapshot_id("timing", Default::default())?;
        let result = checked(&s.db, head, &q, Standing::Unresolved)?;
        assert_eq!(
            json!(result.typed_results().next().unwrap().calculation.value)["value"],
            json!([4, 1])
        );
        assert_eq!(result.argument_evidence[0].result, None);
    }
    Ok(())
}

// Keep the signed links and the serialized dependencies in canonical order.
fn substitute_issuer(
    source: &Document,
    receipt: &Receipt,
    original: Id,
    replacement: Id,
) -> Document {
    let mut doc = source.clone();
    doc.fields.get_mut("original_query").unwrap()["policy"] = json!(replacement);
    let mut dependencies = receipt.dependencies.clone();
    assert!(dependencies.remove(&original));
    assert!(dependencies.insert(replacement));
    doc.fields.get_mut("original_transcript").unwrap()["dependencies"] = json!(dependencies);
    let mut ordered = dependencies.into_iter();
    for edge in &mut doc.inputs {
        match edge.role.as_str() {
            "policy" => edge.target = replacement,
            "dependency" => edge.target = ordered.next().unwrap(),
            _ => {}
        }
    }
    assert!(ordered.next().is_none());
    doc
}

#[test]
fn a_forwarded_verdict_requires_the_issuers_own_application_and_capacity() -> Result<()> {
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(ticks, unit, 0)?;
    let claim = s.put(Kind::Claim, json!({"predicate":"counts"}), vec![])?;
    let argument = s.application(claim, rule, s.number(unit, 3)?)?;
    let allowed = || Permissions {
        arguments: vec![argument],
        ..Default::default()
    };
    let issuer = s.grants(allowed())?;
    let recipient = s.receive(allowed(), json!({"assessor":[public_key(3)]}))?;
    let limited = s.grants(Permissions {
        limits: ScienceLimits {
            program_steps: 2,
            ..Default::default()
        },
        ..allowed()
    })?;
    let absent = s.grants(Permissions::default())?;
    let head = s.db.snapshot_id("count", Default::default())?;
    let (record, receipt) =
        s.db.assess_and_deposit(head, &assessment(claim, issuer, &[argument])?)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    let sealed = s.db.snapshot_id("contribution", [head].into())?;
    let source = s.db.read(&s.db.head(sealed)?, record, "read")?;
    for (policy, expected) in [
        (issuer, Standing::Supported),
        (limited, Standing::Unresolved),
        (absent, Standing::Unresolved),
    ] {
        let signed = if policy == issuer {
            record
        } else {
            let alternative = substitute_issuer(&source, &receipt, issuer, policy);
            s.db.document(&alternative, s.access)?
        };
        sign(&s.db, signed, SCOPE, "assessor", 3)?;
        let forwarded = s.put(
            Kind::Argument,
            json!({"method":"delegated"}),
            vec![link("claim", claim), link("receipt", signed)],
        )?;
        let current = s.db.snapshot_id("read", [sealed].into())?;
        let (id, r) =
            s.db.assess_and_deposit(current, &assessment(claim, recipient, &[forwarded])?)?;
        assert_eq!(r.result, Some(expected), "issuer policy {policy}");
        assert!(s.db.replay_local_assessment(id)?.matches);
    }
    Ok(())
}

#[test]
fn forwarding_a_native_calculation_keeps_the_issuers_query_budget() -> Result<()> {
    use naome_protocol::evaluation::ReceiptBranch;

    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    // Use enough steps for calculation cost to exceed both inventory and premise counts.
    let mut steps = vec![
        json!({"op":"input","name":"x"}),
        json!({"op":"equal","left":0,"right":0}),
    ];
    steps.extend((1..=64).map(|input| json!({"op":"not","input":input})));
    let rule = s.program(
        &[("x", ticks)],
        json!({"type":"rule","steps":steps}),
        vec![],
    )?;
    let claim = s.put(Kind::Claim, json!({"predicate":"counts"}), vec![])?;
    let argument = s.application(claim, rule, s.number(unit, 3)?)?;
    let policy = s.receive(
        Permissions {
            arguments: vec![argument],
            ..Default::default()
        },
        json!({"assessor":[public_key(3)]}),
    )?;
    let head = s.db.snapshot_id("data", Default::default())?;
    let mut query = assessment(claim, policy, &[argument])?;
    let sample = naome_protocol::evaluation::assess(&s.db, &s.db.head(head)?, &query)?;
    let [ReceiptBranch::Calculation { calculation }] = sample.branches.as_slice() else {
        panic!("{sample:?}")
    };
    query.budget = calculation.operations;
    let (id, issued) = s.db.assess_and_deposit(head, &query)?;
    assert_eq!(issued.result, Some(Standing::Supported));
    assert!(s.db.replay_local_assessment(id)?.matches);
    let sealed = s.db.snapshot_id("issued", [head].into())?;
    let mut short = s.db.read(&s.db.head(sealed)?, id, "read")?;
    short.fields.get_mut("original_query").unwrap()["budget"] = json!(query.budget - 1);
    let short = s.db.document(&short, s.access)?;
    for (record, expected) in [(id, Standing::Supported), (short, Standing::Unresolved)] {
        sign(&s.db, record, SCOPE, "assessor", 3)?;
        let forwarded = s.put(
            Kind::Argument,
            json!({"method":"delegated"}),
            vec![link("claim", claim), link("receipt", record)],
        )?;
        let current = s.db.snapshot_id("received", [sealed].into())?;
        let receiving = assessment(claim, policy, &[forwarded])?;
        assert!(receiving.budget > query.budget);
        checked(&s.db, current, &receiving, expected)?;
    }
    Ok(())
}

#[test]
fn shared_computation_in_two_signed_reports_keeps_each_issuers_resource_grant() -> Result<()> {
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(ticks, unit, 0)?;
    let claim = s.put(Kind::Claim, json!({"predicate":"counts"}), vec![])?;
    let argument = s.application(claim, rule, s.number(unit, 3)?)?;
    let permissions = |steps| Permissions {
        arguments: vec![argument],
        limits: ScienceLimits {
            program_steps: steps,
            ..Default::default()
        },
        ..Default::default()
    };
    let issuer = s.grants(permissions(12))?;
    let second = s.grants(permissions(16))?;
    let limited = s.grants(permissions(2))?;
    let recipient = s.receive(permissions(32), json!({"assessor":[public_key(3)]}))?;
    let head = s.db.snapshot_id("data", Default::default())?;
    let (source, original) =
        s.db.assess_and_deposit(head, &assessment(claim, issuer, &[argument])?)?;
    assert_eq!(original.result, Some(Standing::Supported));
    let sealed = s.db.snapshot_id("results", [head].into())?;
    let document = s.db.read(&s.db.head(sealed)?, source, "read")?;
    let delegate = |id| {
        sign(&s.db, id, SCOPE, "assessor", 3)?;
        s.put(
            Kind::Argument,
            json!({"method":"delegated"}),
            vec![link("claim", claim), link("receipt", id)],
        )
    };
    let first = delegate(source)?;
    for policy in [second, limited, issuer] {
        let alternative = if policy == issuer {
            // Same policy and same calculation, but a different, insufficient query budget.
            let mut short = document.clone();
            short.fields.get_mut("original_query").unwrap()["budget"] = json!(1);
            short
        } else {
            substitute_issuer(&document, &original, issuer, policy)
        };
        let other = delegate(s.db.document(&alternative, s.access)?)?;
        let contributions = s.db.snapshot_id("contributions", [sealed].into())?;
        for arguments in [[first, other], [other, first]] {
            let (combined, report) =
                s.db.assess_and_deposit(contributions, &assessment(claim, recipient, &arguments)?)?;
            assert_eq!(report.result, Some(Standing::Supported));
            let signed = s.db.snapshot_id("signed", [contributions].into())?;
            let mut assertion = s.db.read(&s.db.head(signed)?, combined, "read")?;
            // This issuer claims that both reports justified its conclusion.
            // Verify every contributing assessment even if the first one sufficed.
            for proof in
                assertion.fields.get_mut("original_transcript").unwrap()["argument_evidence"]
                    .as_array_mut()
                    .unwrap()
            {
                proof["result"] = json!(Standing::Supported);
            }
            let outer = delegate(s.db.document(&assertion, s.access)?)?;
            let view = s.db.snapshot_id("recipient", [signed].into())?;
            let expected = if policy == second {
                Standing::Supported
            } else {
                Standing::Unresolved
            };
            let r = checked(
                &s.db,
                view,
                &assessment(claim, recipient, &[outer])?,
                expected,
            )?;
            if expected == Standing::Unresolved {
                assert!(
                    r.checks.iter().any(|c| c.basis
                        == "recorded computation differs from the checked evidence; reassess"),
                    "{:?}",
                    r.checks
                );
            }
        }
    }
    Ok(())
}

#[test]
fn forwarding_a_typed_result_compares_usage_and_enforces_both_grants() -> Result<()> {
    use naome_protocol::science::WasmGrant;
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let (identity, step, stop) = s.counter(ticks, unit, 4)?;
    let machine = s.interpreter(ticks, identity, step, stop)?;
    let capture = s.program(
        &[("voice", ticks)],
        json!({"type":"method","steps":[{"op":"input","name":"voice"},{"op":"call","args":[0]}]}),
        vec![named("function", "1", machine), link("result-type", ticks)],
    )?;
    let profile = s.checker(capture, Value::Null, None)?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("checker", profile)],
    )?;
    // The first tick above four takes three transitions when starting at two.
    let argument = s.reading(profile, claim, s.number(unit, 2)?, json!(5), vec![])?;
    // Echo the 16-byte rational after its frame length at the allocator's offset 32.
    let echo = s.wasm(&[("voice", ticks)], Some(ticks), "i64.const 0x2400000010")?;
    let direct = s.interpretation(echo, argument)?;
    let policy = |selected, transitions, fuel, pages| {
        s.receive(
            Permissions {
                checkers: vec![profile],
                judgment: Some(selected),
                machines: vec![(machine, transitions)],
                wasm: vec![(echo, WasmGrant { fuel, pages })],
                ..Default::default()
            },
            json!({"assessor":[public_key(3)]}),
        )
    };
    let issuer = policy(direct, 3, 5000, 2)?;
    let head = s.db.snapshot_id("ticks", Default::default())?;
    let (id, original) =
        s.db.assess_and_deposit(head, &assessment(claim, issuer, &[argument])?)?;
    assert_eq!(issued(&original)["value"], json!([5, 1]));
    let usage = &original.typed_results().next().unwrap().calculation.wasm[&echo];
    assert!(usage.fuel > 0 && usage.fuel < 5000);
    assert_eq!(usage.peak_pages, 2);
    let bind = |receipt| -> Result<_> {
        sign(&s.db, receipt, SCOPE, "assessor", 3)?;
        s.put(
            Kind::Derivation,
            json!({}),
            vec![link("receipt", receipt), link("interpretation", direct)],
        )
    };
    let forwarded = bind(id)?;
    let mut cases = vec![
        (policy(forwarded, 3, 5000, 2)?, true),
        (policy(forwarded, 4, 5000, 2)?, true),
        (policy(forwarded, 3, usage.fuel, 3)?, true),
        (policy(forwarded, 2, 5000, 2)?, false),
        (policy(forwarded, 3, usage.fuel - 1, 2)?, false),
        (policy(forwarded, 3, 5000, 1)?, false),
    ];
    let snapshot = s.db.snapshot("issued", [head].into())?;
    let record = s.db.read(&snapshot, id, "read")?;
    for (path, changed) in [
        (
            format!("/branches/0/calculation/machines/{machine}/limit"),
            4,
        ),
        (
            format!("/branches/0/calculation/machines/{machine}/transitions"),
            2,
        ),
        (format!("/judgment/calculation/wasm/{echo}/limit/pages"), 3),
        (format!("/judgment/calculation/wasm/{echo}/fuel"), 0),
    ] {
        let mut modified = record.clone();
        *modified
            .fields
            .get_mut("original_transcript")
            .unwrap()
            .pointer_mut(&path)
            .unwrap() = json!(changed);
        let reference = bind(s.db.document(&modified, s.access)?)?;
        cases.push((policy(reference, 4, 5000, 3)?, false));
    }
    let final_head = s.db.snapshot_id("receiver", [snapshot.id()?].into())?;
    let receiver = Archive::memory()?;
    receiver.merge_head(&s.db, final_head)?;
    for (i, (policy, valid)) in cases.into_iter().enumerate() {
        let (receipt, r) =
            receiver.assess_and_deposit(final_head, &assessment(claim, policy, &[argument])?)?;
        assert_eq!(
            r.typed_results().count(),
            usize::from(valid),
            "grant case {i}: {:?}",
            r.open_tasks
        );
        if valid {
            assert_eq!(issued(&r)["value"], json!([5, 1]));
            assert_eq!(
                r.typed_results().next().unwrap().calculation.wasm[&echo].fuel,
                usage.fuel
            );
        }
        assert!(receiver.replay_local_assessment(receipt)?.matches);
    }
    Ok(())
}

#[test]
fn signed_interpretations_are_recomputed_at_each_recipient_and_never_votes() -> Result<()> {
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let identity = s.echo(ticks)?;
    let previous = s.checker(identity, Value::Null, None)?;
    let rule = s.checker(identity, Value::Null, Some(previous))?;
    let offset = s.binary("subtract", ticks, ticks, ticks)?;
    let target = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("checker", rule)],
    )?;
    let argument = s.reading(rule, target, s.number(unit, 6)?, json!(6), vec![])?;
    let zero = s.number(unit, 0)?;
    let delay = s.number(unit, 2)?;
    let at = |condition| {
        s.put(
            Kind::Derivation,
            json!({"facts":{"a":["value","lead"]}}),
            vec![
                link("method", offset),
                named("argument", "lead", argument),
                named("condition", "b", condition),
            ],
        )
    };
    let first = at(zero)?;
    let second = at(delay)?;
    let third = s.interpretation(identity, argument)?;
    let issuer = || Permissions {
        checkers: vec![rule],
        judgment: Some(first),
        synthesis: Some(third),
        interpretations: vec![("offset".into(), second)],
        ..Default::default()
    };
    // Two inputs and a subtraction exactly fill both limits. Receivers use
    // different limits, so comparing the policies for equality would fail.
    let original = s.grants(Permissions {
        limits: ScienceLimits {
            program_steps: 3,
            arity: 2,
            ..Default::default()
        },
        ..issuer()
    })?;
    let mut invalid_policies = Vec::new();
    for requirement in [None, Some("audit"), Some("execution"), Some("source bytes")] {
        invalid_policies.push(s.grants(Permissions {
            checkers: if requirement.is_some() {
                vec![rule]
            } else {
                vec![]
            },
            require_audit: requirement == Some("audit"),
            require_execution: requirement == Some("execution"),
            require_source_bytes: requirement == Some("source bytes"),
            ..issuer()
        })?);
    }
    for (program_steps, arity, depth) in [(2, 32, 16), (256, 1, 16), (256, 32, 0)] {
        invalid_policies.push(s.grants(Permissions {
            limits: ScienceLimits {
                program_steps,
                arity,
                depth,
                ..Default::default()
            },
            ..issuer()
        })?);
    }
    let narrow = s.grants(Permissions {
        limits: ScienceLimits {
            program_steps: 1,
            arity: 1,
            ..Default::default()
        },
        checkers: vec![rule],
        judgment: Some(third),
        ..Default::default()
    })?;
    let head = s.db.snapshot_id("celesta", Default::default())?;
    let (id, issued_here) =
        s.db.assess_and_deposit(head, &assessment(target, original, &[argument])?)?;
    assert_eq!(issued_here.typed_results().count(), 3);
    let signature = sign(&s.db, id, SCOPE, "assessor", 3)?;
    let wrap = |receipt, result| {
        s.put(
            Kind::Derivation,
            json!({}),
            vec![link("receipt", receipt), link("interpretation", result)],
        )
    };
    let direct = wrap(id, first)?;
    let alternate = wrap(id, second)?;
    let extra = wrap(id, third)?;
    // A wider sibling must not raise the demands of the selected computation.
    let (one, narrow_report) =
        s.db.assess_and_deposit(head, &assessment(target, narrow, &[argument])?)?;
    assert_eq!(narrow_report.typed_results().count(), 1);
    sign(&s.db, one, SCOPE, "assessor", 3)?;
    let mixed = s.receive(
        Permissions {
            checkers: vec![rule],
            judgment: Some(alternate),
            synthesis: Some(wrap(one, third)?),
            ..Default::default()
        },
        json!({"assessor":[public_key(3)]}),
    )?;
    let receiver = |which, key, checkers| {
        s.receive(
            Permissions {
                checkers,
                judgment: Some(which),
                ..Default::default()
            },
            json!({"assessor":[public_key(key)],"notice":[public_key(9)]}),
        )
    };
    let policy = s.receive(
        Permissions {
            checkers: vec![rule],
            judgment: Some(alternate),
            synthesis: Some(direct),
            interpretations: vec![("unconditional".into(), extra)],
            ..Default::default()
        },
        json!({"assessor":[public_key(3)],"notice":[public_key(9)]}),
    )?;
    let mut rejected = vec![
        receiver(direct, 8, vec![rule])?,
        receiver(direct, 3, vec![])?,
        receiver(wrap(id, at(s.number(unit, 5)?)?)?, 3, vec![rule])?,
    ];
    let saved = s.db.snapshot_id("signed", [head].into())?;
    let source = s.db.read(&s.db.head(saved)?, id, "read")?;
    for (field, changed) in [
        ("/judgment/calculation/value/value", json!([19, 1])),
        ("/judgment/calculation/operations", json!(0)),
        ("/judgment/condition", json!(delay)),
        ("/branches/0/calculation/operations", json!(1)),
        ("/argument_evidence/0/sources", json!([])),
    ] {
        let mut altered = source.clone();
        *altered
            .fields
            .get_mut("original_transcript")
            .unwrap()
            .pointer_mut(field)
            .unwrap() = changed;
        let forgery = s.db.document(&altered, s.access)?;
        sign(&s.db, forgery, SCOPE, "assessor", 3)?;
        rejected.push(receiver(wrap(forgery, first)?, 3, vec![rule])?);
    }
    // A real signature cannot move the same computation to a different
    // policy slot or declare an impossible budget for the original work.
    let mut switched = source.clone();
    let data = switched.fields.get_mut("original_transcript").unwrap();
    let prior = data["judgment"].take();
    data["judgment"] = data["interpretations"]["offset"].take();
    data["interpretations"]["offset"] = prior;
    let mut too_small = source.clone();
    too_small.fields.get_mut("original_query").unwrap()["budget"] = json!(0);
    let mut no_scan = source.clone();
    no_scan.fields.get_mut("original_query").unwrap()["byte_limit"] = json!(1);
    let wrong_policy = |id| substitute_issuer(&source, &issued_here, original, id);
    let without = |missing| {
        let mut uncited = source.clone();
        let dependencies = uncited.fields.get_mut("original_transcript").unwrap()["dependencies"]
            .as_array_mut()
            .unwrap();
        let count = dependencies.len();
        dependencies.retain(|d| d != &json!(missing));
        assert_eq!(dependencies.len() + 1, count);
        uncited
            .inputs
            .retain(|l| l.role != "dependency" || l.target != missing);
        uncited
    };
    for altered in [
        switched,
        too_small,
        no_scan,
        without(s.source),
        without(s.access),
        without(Id::blob(naome_protocol::profile::PROFILE)),
    ]
    .into_iter()
    .chain(invalid_policies.into_iter().map(wrong_policy))
    {
        let forgery = s.db.document(&altered, s.access)?;
        sign(&s.db, forgery, SCOPE, "assessor", 3)?;
        rejected.push(receiver(wrap(forgery, first)?, 3, vec![rule])?);
    }
    let incoming = s.db.snapshot_id("first reader", [saved].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, incoming)?;
    let check = |policy| assessment(target, policy, &[argument]);
    let (accepted, receipt) = peer.assess_and_deposit(incoming, &check(policy)?)?;
    assert_eq!(issued(&receipt)["value"], json!([4, 1]));
    assert_eq!(
        receipt
            .typed_results()
            .map(|v| v.condition)
            .collect::<Vec<_>>(),
        [Some(delay), None, Some(zero)]
    );
    assert_eq!(receipt.argument_evidence, issued_here.argument_evidence);
    assert_eq!(receipt.branches, issued_here.branches);
    let (independent, r) = peer.assess_and_deposit(incoming, &check(mixed)?)?;
    assert_eq!(r.typed_results().count(), 2);
    assert!(peer.replay_local_assessment(independent)?.matches);
    for (i, p) in rejected.into_iter().enumerate() {
        let (failed, r) = peer.assess_and_deposit(incoming, &check(p)?)?;
        assert!(r.typed_results().next().is_none(), "case {i}: {p}");
        assert!(r.result.is_none());
        assert!(peer.replay_local_assessment(failed)?.matches);
    }
    assert_eq!(
        s.db.assess_and_deposit(incoming, &check(policy)?)?.0,
        accepted
    );
    sign(&s.db, accepted, SCOPE, "assessor", 3)?;
    let forwarded = wrap(accepted, alternate)?;
    let chain = receiver(forwarded, 3, vec![rule])?;
    let final_head = s.db.snapshot_id("second reader", [incoming].into())?;
    let (retained, report) = s.db.assess_and_deposit(final_head, &check(chain)?)?;
    assert_eq!(issued(&report)["value"], json!([4, 1]));
    assert_eq!(
        report
            .checks
            .iter()
            .filter(|c| c.test == "delegated interpretation")
            .count(),
        2
    );
    let notice = s.withdraw(signature, "Lost authentication of the source")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let changed = s.db.snapshot_id("challenge", [final_head].into())?;
    let impact = s.db.impact(changed, notice, 10_000, Some(chain))?;
    support::assert_impact(&impact, "derivation", forwarded, true);
    support::assert_impact(&impact, "derivation", third, false);
    let fresh = s.db.reassess(changed, retained, &[], None)?;
    assert!(fresh.receipt.applicable_notices.contains(&notice));
    assert!(fresh.receipt.typed_results().next().is_none());
    assert!(s.db.replay_local_assessment(retained)?.matches);
    assert!(s.db.replay_local_assessment(fresh.id)?.matches);
    Ok(())
}

#[test]
fn disclosure_proves_an_equation_over_public_values_and_keeps_the_mapping_private() -> Result<()> {
    use naome_protocol::projection::{DisclosureSelection, SELECTED_FIELDS};
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let identity = s.echo(ticks)?;
    let method = s.program(
        &[("voice", ticks), ("beat", ticks)],
        json!({
            "type":"method","steps":[{"op":"input","name":"voice"},{"op":"input","name":"beat"},
            {"op":"subtract","left":0,"right":1}]
        }),
        vec![link("result-type", ticks)],
    )?;
    let profile = s.checker(method, Value::Null, None)?;
    let public_programs = s.db.snapshot_id("common definitions", Default::default())?;
    let (v, b) = (s.number(unit, 7)?, s.number(unit, 2)?);
    let target = s.put(
        Kind::Claim,
        json!({"predicate":"entry","notes":"restricted source name"}),
        vec![link("checker", profile)],
    )?;
    let a = s.reading(
        profile,
        target,
        v,
        json!(5),
        vec![named("input", "beat", b)],
    )?;
    let selected = s.interpretation(identity, a)?;
    let policy = s.grants(Permissions {
        checkers: vec![profile],
        judgment: Some(selected),
        ..Default::default()
    })?;
    let head = s.db.snapshot_id("private take", [public_programs].into())?;
    let (id, report) =
        s.db.assess_and_deposit(head, &assessment(target, policy, &[a])?)?;
    assert_eq!(issued(&report)["value"], json!([5, 1]));
    let source = s.db.snapshot("closed result", [head].into())?;
    let request = json!({"subject":"session 1","scope":SCOPE,"fields":{
        "voice":{"source":{"dependency":v},"path":["value"]},
        "beat":{"source":{"dependency":b},"path":["value"]}},
        "preserves":{"method":method,"interpretation":selected}});
    let disclose = |request: Value| {
        let selection: DisclosureSelection = serde_json::from_value(request)?;
        s.db.project(
            &source,
            id,
            &support::fixture::fixture_key(4),
            s.access,
            Some(&selection),
        )
    };
    for (field, wrong) in [
        ("/fields/beat/source/dependency", v),
        ("/preserves/method", identity),
        ("/preserves/interpretation", a),
    ] {
        let mut bad = request.clone();
        *bad.pointer_mut(field).unwrap() = json!(wrong);
        assert!(disclose(bad).is_err());
    }
    let published = disclose(request.clone())?;
    assert!(published.queries.is_empty());
    let public = published.archive.head(published.head)?;
    assert_eq!(public.objects.iter().filter(|id| id.is_record()).count(), 2);
    let projection = published.projection;
    let attestation = published.attestation;
    let mut doc = published.archive.read(&public, projection, "read")?;
    assert_eq!(
        json!(doc.fields),
        json!({"method":SELECTED_FIELDS,"values":{"voice":[7,1],"beat":[2,1]},
        "preserves":{"method":method,"value":issued(&report)}})
    );
    let local = s.db.snapshot("custody", [source.id()?].into())?;
    assert!(
        s.db.read(&local, published.private_mapping, "read")
            .is_err()
    );
    let mapping = s.db.read(&local, published.private_mapping, "custody")?;
    assert_eq!(mapping.fields["selection"], request);
    assert_eq!(
        disclose(mapping.fields["selection"].clone())?.head,
        published.head
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("public.nao");
    let peer = Archive::open(&path)?;
    peer.merge_head(&published.archive, published.head)?;
    peer.merge_head(&s.db, public_programs)?;
    let trust = |key, omit| {
        let mut d = Permissions::default().document("recipient", &s.selected(omit))?;
        d.fields
            .insert("keys".into(), json!({(SELECTED_FIELDS):[public_key(key)]}));
        peer.document(&d, s.access)
    };
    let allowed = trust(4, None)?;
    let denied = trust(4, Some(method))?;
    let untrusted = trust(2, None)?;
    doc.fields.get_mut("preserves").unwrap()["value"]["value"] = json!([6, 1]);
    let altered = peer.document(&doc, s.access)?;
    let resigned = sign(&peer, altered, SCOPE, SELECTED_FIELDS, 4)?;
    let received = peer.snapshot_id(
        "independent recipient",
        [public_programs, published.head].into(),
    )?;
    let verify = |policy, n| peer.verify_disclosure(received, policy, projection, attestation, n);
    let value = verify(allowed, 500)?;
    assert_eq!(json!(value.value), issued(&report));
    assert!(verify(untrusted, 500).is_err());
    rejects(verify(denied, 500), Problem::Unadmitted(method))?;
    rejects(verify(allowed, 0), Problem::Budget)?;
    rejects(
        peer.verify_disclosure(received, allowed, altered, resigned, 500),
        Problem::ConclusionMismatch,
    )?;
    assert!(
        peer.verify_disclosure(received, allowed, altered, attestation, 500)
            .is_err()
    );
    let inventory = peer.head(received)?;
    for private in [target, selected, v, b, a, id, published.private_mapping] {
        assert!(!inventory.objects.contains(&private));
    }
    #[cfg(feature = "cli")]
    {
        use support::cli::{Cli, data};
        let answer = Cli(&path, dir.path()).invoke(&[
            "science",
            "verify-disclosure",
            &received.to_string(),
            &allowed.to_string(),
            &projection.to_string(),
            &attestation.to_string(),
        ])?;
        assert_eq!(data(&answer)?, json!(value));
    }
    Ok(())
}

#[test]
fn the_recipient_pins_a_new_checkers_plan_and_checks_real_witness_availability() -> Result<()> {
    use naome_protocol::review::RejectionCode::*;
    let mut s = Study::new()?;
    let plan = s.put(Kind::Plan, json!({"design":"timing"}), vec![])?;
    let other = s.put(Kind::Plan, json!({"design":"phrasing"}), vec![])?;
    let exposed = s.db.blob(b"7", s.access)?.id;
    let cutoff = s.db.snapshot_id("declared plan", Default::default())?;
    s.db.deposit_manifest(&s.db.head(cutoff)?)?;
    // No referenced outcome input may predate the seal, including its type sources.
    s.source = s.db.blob(b"new instrument scale", s.access)?.id;
    s.author = s.db.blob(b"instrument makers", s.access)?.id;
    let ticks = s.quantity()?;
    let unit = s.unit(ticks, [1, 1])?;
    let method = s.echo(ticks)?;
    let checker = s.checker(method, Value::Null, None)?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("checker", checker)],
    )?;
    let release = |released| {
        let w = s.put(
            Kind::Occurrence,
            json!({"concealed":true,"sealed":12,"released":released}),
            vec![link("plan", plan), link("feature-cutoff", cutoff)],
        )?;
        sign(&s.db, w, SCOPE, "release", 5)?;
        Ok::<_, anyhow::Error>(w)
    };
    let reader = s.receive(
        Permissions {
            checkers: vec![checker],
            ..Default::default()
        },
        json!({"release":[public_key(5)],"data-origin":[public_key(7)]}),
    )?;
    let issue = |number, when| {
        let witness = s.number(unit, number)?;
        let argument = s.reading(
            checker,
            claim,
            witness,
            json!(number),
            vec![link("release", release(when)?), link("plan", plan)],
        )?;
        sign(&s.db, argument, SCOPE, "data-origin", 7)?;
        let evidence = s.db.snapshot_id("observed", [cutoff].into())?;
        let (receipt, r) =
            s.db.assess_and_deposit(evidence, &assessment(claim, reader, &[argument])?)?;
        assert_eq!(
            r.argument_evidence[0].basis,
            Some(WarrantBasis::Computed),
            "{:?}",
            r.open_tasks
        );
        let mut row = support::review_case(plan, receipt, "recording");
        row.inputs.clear();
        Ok::<_, anyhow::Error>(row)
    };
    let cases = vec![issue(6, 13)?, issue(7, 13)?, issue(8, 12)?];
    let horizon = s.db.snapshot_id("releases", [cutoff].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, horizon)?;
    let mut request = support::review_request(cutoff, horizon, reader, cases);
    let pin = |target| {
        let mut c = support::commitment(cutoff, Some(plan));
        c.bindings.push(link("plan", target));
        Some(c)
    };
    request.commitment = pin(plan);
    for db in [&s.db, &peer] {
        let report = db.review_evidence(&request)?;
        assert!(report.rows[0].rejection.is_none(), "{:?}", report.rows[0]);
        support::assert_rejected(&report.rows[1], OutcomeExposed);
        support::assert_rejected(&report.rows[2], ReleaseUnverified);
    }
    assert!(s.db.head(cutoff)?.objects.contains(&exposed));
    request.cases.truncate(1);
    request.commitment = pin(other);
    support::assert_rejected(&peer.review_evidence(&request)?.rows[0], InvalidCase);
    request.commitment = pin(plan);
    request
        .commitment
        .as_mut()
        .unwrap()
        .bindings
        .push(link("checker", checker));
    support::assert_rejected(&peer.review_evidence(&request)?.rows[0], InputUnavailable);
    Ok(())
}

#[test]
fn preregistered_checker_metadata_never_exempts_the_observation_or_its_source() -> Result<()> {
    use naome_protocol::review::RejectionCode::OutcomeExposed;
    for signed in [false, true] {
        let mut s = Study::new()?;
        let (kind, role, schema) = if signed {
            let code = s.define(
                json!({"type":"vocabulary","terms":["6","7","8","9"]}),
                vec![],
            )?;
            (code, "type", code)
        } else {
            let ticks = s.quantity()?;
            (ticks, "unit", s.unit(ticks, [1, 1])?)
        };
        let method = s.echo(kind)?;
        let checker = s.checker(
            method,
            if signed {
                json!("observer")
            } else {
                Value::Null
            },
            None,
        )?;
        let claim = s.put(
            Kind::Claim,
            json!({"predicate":"entry"}),
            vec![link("checker", checker)],
        )?;
        let reader = s.receive(
            Permissions { checkers: vec![checker], ..Default::default() },
            json!({"observer":[public_key(3)],"release":[public_key(5)],"data-origin":[public_key(7)]}),
        )?;
        let early = s.db.blob(b"7", s.access)?.id;
        let register = |role| {
            s.put(
                Kind::Plan,
                json!({"design":"timing"}),
                vec![
                    named("shared-context", role, schema),
                    named("shared-context", "claim", claim),
                    named("shared-context", "checker", checker),
                    named("shared-context", "source-input", early),
                ],
            )
        };
        let plan = register(role)?;
        let wrong_role = register(if signed { "unit" } else { "type" })?;
        let cutoff = s.db.snapshot_id("preregistered", Default::default())?;
        s.db.deposit_manifest(&s.db.head(cutoff)?)?;
        let issue = |n: i64, plan, source: Option<Id>| {
            let release = s.put(
                Kind::Occurrence,
                json!({"concealed":true,"sealed":12,"released":13}),
                vec![link("plan", plan), link("feature-cutoff", cutoff)],
            )?;
            sign(&s.db, release, SCOPE, "release", 5)?;
            let raw = match source {
                Some(id) => id,
                None => s.db.blob(n.to_string().as_bytes(), s.access)?.id,
            };
            let (value, recorded) = if signed {
                (json!(n.to_string()), json!(n.to_string()))
            } else {
                (json!(n), json!([n, 1]))
            };
            let mut witness = s.put(
                Kind::Occurrence,
                json!({"value":recorded}),
                vec![link(role, schema), link("source-input", raw)],
            )?;
            if signed {
                witness = s.put(
                    Kind::Assessment,
                    json!({"criterion":"voice","observation":"Measured delay","reason":"Instrument ticks",
                        "limits":"One phrase","assumptions":["Stable tempo"]}),
                    vec![link("claim",claim),link("checker",checker),link("source-input",witness)],
                )?;
                sign(&s.db, witness, SCOPE, "observer", 3)?;
            }
            let argument = s.reading(
                checker,
                claim,
                witness,
                value,
                vec![link("plan", plan), link("release", release)],
            )?;
            sign(&s.db, argument, SCOPE, "data-origin", 7)?;
            let head = s.db.snapshot_id("acquired", [cutoff].into())?;
            let (id, receipt) =
                s.db.assess_and_deposit(head, &assessment(claim, reader, &[argument])?)?;
            assert_eq!(
                receipt.argument_evidence[0].basis,
                source.is_none().then_some(WarrantBasis::Computed),
                "{:?}",
                receipt.open_tasks
            );
            Ok::<_, anyhow::Error>(support::review_case(plan, id, "recording"))
        };
        let later = issue(6, plan, None)?;
        let exposed = issue(7, plan, None)?;
        let reused = issue(8, plan, Some(schema))?;
        let unregistered = issue(9, wrong_role, None)?;
        let horizon = s.db.snapshot_id("tested", [cutoff].into())?;
        let root = tempfile::tempdir()?;
        let path = root.path().join("verification.nao");
        let peer = Archive::open(&path)?;
        peer.merge_head(&s.db, horizon)?;
        assert!(
            peer.replay_assessment(&peer.head(horizon)?, later.receipt)?
                .matches
        );
        let mut request = support::review_request(
            cutoff,
            horizon,
            reader,
            vec![later.clone(), exposed, reused],
        );
        let mut commitment = support::commitment(cutoff, Some(plan));
        commitment.bindings = vec![link("checker", checker), link("claim", claim)];
        request.commitment = Some(commitment);
        for db in [&s.db, &peer] {
            let report = db.review_evidence(&request)?;
            assert!(report.rows[0].rejection.is_none(), "{:?}", report.rows[0]);
            for row in &report.rows[1..] {
                support::assert_rejected(row, OutcomeExposed);
            }
        }
        #[cfg(feature = "cli")]
        {
            use support::cli::{Cli, data};
            let out =
                Cli(&path, root.path()).stdin(&["review", "-"], &serde_json::to_vec(&request)?)?;
            let frame = data(&out)?;
            assert!(frame["checked_at"].is_u64());
            assert_eq!(frame["horizon"], json!(horizon));
            assert_eq!(frame["rows"], json!(peer.review_evidence(&request)?.rows));
        }
        let c = request.commitment.as_mut().unwrap();
        c.plan = Some(wrong_role);
        request.cases = vec![unregistered];
        support::assert_rejected(&peer.review_evidence(&request)?.rows[0], OutcomeExposed);
        request.commitment.as_mut().unwrap().plan = Some(plan);
        request.commitment.as_mut().unwrap().bindings.clear();
        request.cases = vec![later];
        support::assert_rejected(&peer.review_evidence(&request)?.rows[0], OutcomeExposed);
    }
    Ok(())
}

#[test]
fn one_method_reproduces_a_contribution_and_both_registered_comparisons() -> Result<()> {
    use naome_protocol::comparison::{Comparison, ComparisonRule::*, TrialRejection};
    let (mut s, ticks, unit) = Study::with_unit([1, 1])?;
    let series = s.sequence(ticks)?;
    let sum = s.plus(ticks)?;
    let drift = s.program(
        &[("voice", series), ("beat", series)],
        json!({
        "type":"method","steps":[{"op":"input","name":"voice"},{"op":"input","name":"beat"},
        {"op":"constant","value":0},{"op":"fold","sequence":0,"initial":2},
        {"op":"fold","sequence":1,"initial":2},{"op":"subtract","left":3,"right":4}]}),
        vec![
            named("unit", "2", unit),
            named("function", "3", sum),
            named("function", "4", sum),
            link("result-type", ticks),
        ],
    )?;
    let bound = s.above(ticks, unit, 3)?;
    let checker = s.checker(drift, Value::Null, None)?;
    let read = s.echo(ticks)?;
    let claim = s.put(
        Kind::Claim,
        json!({"predicate":"entry"}),
        vec![link("checker", checker)],
    )?;
    let mut programs = vec![link("comparison", drift), link("criterion", bound)];
    let named_plan = s.put(
        Kind::Plan,
        json!({"rule":"evidence-comparison","comparison_budget":1000}),
        programs.clone(),
    )?;
    let task = |sample| {
        s.put(
            Kind::Question,
            json!({"measure":"onset"}),
            vec![link("sample", s.db.blob(sample, s.access)?.id)],
        )
    };
    let bars = [task(b"one")?, task(b"two")?];
    let protected = s.put(
        Kind::Manifest,
        json!({}),
        bars.map(|bar| link("task", bar)).into(),
    )?;
    programs.extend([
        link("protected", protected),
        named("arm", "voice", support::study_arm(&s.db, 8, vec![])?),
        named("arm", "beat", support::study_arm(&s.db, 9, vec![])?),
    ]);
    let experiment = s.put(
        Kind::Plan,
        json!({
            "rule":"defined-study","comparison_budget":1000,"schedule":["beat","voice"],
            "limits":{"beat":{"runs":2},"voice":{"runs":2}},"independent_roles":["sample"],
            "design":"paired bars","use_range":"binary meter","reassess_when":"new performer"
        }),
        programs,
    )?;
    let sealed_head = s.db.snapshot_id("scores declared", Default::default())?;
    s.db.deposit_manifest(&s.db.head(sealed_head)?)?;
    let beats = [3, 5];
    let voice = [2, 9];
    let expected = voice.iter().sum::<i32>() - beats.iter().sum::<i32>();
    let series_input = |data: [i32; 2]| {
        s.typed_reading(
            series,
            s.db.blob(&serde_json::to_vec(&data)?, s.access)?.id,
            json!({"value":data}),
        )
    };
    let v = series_input(voice)?;
    let b = series_input(beats)?;
    let argument = s.reading(
        checker,
        claim,
        v,
        json!(expected),
        vec![named("input", "beat", b)],
    )?;
    let policy = s.grants(Permissions {
        checkers: vec![checker],
        judgment: Some(s.interpretation(read, argument)?),
        ..Default::default()
    })?;
    let observation = s.put(
        Kind::Occurrence,
        json!({}),
        vec![
            link("plan", named_plan),
            link("sealed-head", sealed_head),
            named("input", "beat", b),
            named("input", "voice", v),
        ],
    )?;
    let pair = Comparison {
        plan: named_plan,
        sealed_head,
        observation,
        signature: sign(&s.db, observation, SCOPE, "comparison-witness", 4)?,
    };
    let mut rows = vec![];
    for (i, bar) in bars.iter().enumerate() {
        for (arm, value) in [("beat", beats[i]), ("voice", voice[i])] {
            rows.push(json!({"task":bar,"id":format!("{arm}-{i}"),"arm":arm,"value":value,"costs":{"runs":1}}));
        }
    }
    let trial = |prior| {
        s.signed_trial(
            experiment,
            sealed_head,
            &rows,
            prior,
            &support::fixture::fixture_key(4),
        )
    };
    let signed = trial(0)?;
    let contaminated = trial(1)?;
    let independent = s.policy(None)?;
    let missing = s.policy(Some(sum))?;
    let head =
        s.db.snapshot_id("registered performances", [sealed_head].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    let trusted = [support::fixture::fixture_key(4).verifying_key().into()].into();
    let mut reference = vec![];
    for db in [&s.db, &peer] {
        let q = assessment(claim, policy, &[argument])?;
        let (id, receipt) = db.assess_and_deposit(head, &q)?;
        assert_eq!(issued(&receipt)["value"], json!([expected, 1]));
        assert!(db.replay_local_assessment(id)?.matches);
        unresolved(
            db,
            head,
            &assessment(claim, independent, &[argument])?,
            Problem::UnadmittedChecker(checker),
        )?;
        let view = db.head(head)?;
        assert_eq!(
            db.compare_registered(&view, &contaminated, &trusted, independent, DefinedStudy)
                .unwrap_err()
                .downcast::<TrialRejection>()?,
            TrialRejection::ProtectedTaskExposure
        );
        let mut results = vec![id];
        for (request, rule) in [(&pair, EvidenceComparison), (&signed, DefinedStudy)] {
            assert_eq!(
                db.compare_registered(&view, request, &trusted, missing, rule)
                    .unwrap_err()
                    .downcast::<Problem>()?,
                Problem::Unadmitted(sum)
            );
            let result = db.compare_registered(&view, request, &trusted, independent, rule)?;
            let doc = db.read(&db.snapshot("reproduced", [head].into())?, result, "read")?;
            assert_eq!(doc.one("comparison")?, drift);
            assert_eq!(doc.fields["calculation"]["value"], issued(&receipt));
            assert_eq!(doc.fields["criterion_met"], false);
            assert_eq!(doc.one("signature")?, request.signature);
            results.push(result);
        }
        if !reference.is_empty() {
            assert_eq!(results, reference);
        }
        reference = results;
    }
    Ok(())
}

#[test]
fn lineage_and_measurement_projections_feed_a_typed_non_voting_score() -> Result<()> {
    let (mut s, _, unit) = Study::with_unit([1, 1])?;
    let rating = s.define(
        json!({"type":"vocabulary","terms":["pass","fail","unknown"]}),
        vec![],
    )?;
    let method = s.echo(rating)?;
    let rule = s.define(json!({"type":"rule","predicate":"compatible-transcripts","parameters":[],
        "steps":[
          {"op":"observe","test":"shared","role":"copy","parent":"folio"},
          {"op":"observe","test":"embedding","source":"source-profile","target":"target-profile",
           "samples":"trace","field":"positions","frame":"reference_frame","projection":"projection",
           "limit":"max_ticks","unit":"unit","probe":["low","high"]},
          {"op":"and","left":0,"right":1},{"op":"score","input":2}]}),vec![])?;
    let article = |folio| s.put(Kind::Occurrence, json!({"folio":folio}), vec![]);
    let copy = |name, parent: Option<Id>| {
        s.put(
            Kind::Derivation,
            json!({"copy":name}),
            parent.into_iter().map(|id| link("folio", id)).collect(),
        )
    };
    let a = article("A")?;
    let b = article("B")?;
    let left = copy("left", Some(a))?;
    let right = copy("right", Some(a))?;
    let solo = copy("independent", Some(b))?;
    let missing = copy("orphan", None)?;
    let from = s.grid_profile(unit, ENDPOINTS, 8, None)?;
    let exact = s.grid_profile(unit, ENDPOINTS, 8, None)?;
    let narrow = s.grid_profile(unit, ENDPOINTS, 7, None)?;
    let different = s.grid_profile(unit, EXTREMA, 8, None)?;
    for (second, to, marks, expected) in [
        (right, exact, [1, 7, 9], "pass"),
        (right, narrow, [1, 7, 9], "fail"),
        (solo, exact, [1, 7, 9], "fail"),
        (missing, exact, [1, 7, 9], "unknown"),
        (right, different, [1, 7, 9], "unknown"),
        (right, different, [2, 0, 9], "fail"),
    ] {
        let readings = s.put(Kind::Occurrence, json!({"positions":marks}), vec![])?;
        let mut query = s.bound_query(
            rule,
            json!({"predicate":"compatible-transcripts","score_only":true}),
            vec![
                link("source-profile", from),
                link("target-profile", to),
                link("trace", readings),
                link("copy", left),
                link("copy", second),
            ],
            s.policy(None)?,
        )?;
        let derivation = s.put(
            Kind::Derivation,
            json!({"facts":{"voice":["score","transcripts"]}}),
            vec![
                link("method", method),
                named("argument", "transcripts", query.arguments[0]),
            ],
        )?;
        query.policy = s.grants(Permissions {
            interpretations: vec![("alignment".into(), derivation)],
            ..Default::default()
        })?;
        let head =
            s.db.snapshot_id("computed compatibility", Default::default())?;
        let (receipt, r) = s.db.assess_and_deposit(head, &query)?;
        assert_eq!(r.result, None);
        assert_eq!(r.argument_evidence[0].result, None);
        let value = r.typed_results().next().expect("checked forecast");
        assert_eq!(json!(value.calculation.value)["term"], json!(expected));
        let diagnostic = json!(&r.branches);
        assert_eq!(
            diagnostic[0]["shared"],
            if second == right {
                json!(a)
            } else {
                Value::Null
            }
        );
        if to == different && expected == "fail" {
            assert_eq!(
                diagnostic[2]["witness"],
                json!({"trace":marks,"source_ticks":7,"target_ticks":9})
            );
        }
        let peer = Archive::memory()?;
        let after = s.db.snapshot_id("scored", [head].into())?;
        peer.merge_head(&s.db, after)?;
        assert!(peer.replay_local_assessment(receipt).is_err());
        let replay = peer.replay_assessment(&peer.head(after)?, receipt)?;
        assert!(replay.matches);
        assert_eq!(replay.replayed, r);
    }
    Ok(())
}

/// A signed checklist, a reasoned warrant and an authored reading may agree on
/// evidence while differing on what the recipient authorizes them to conclude.
#[test]
fn three_accounts_of_a_geological_contact_keep_their_own_authority() -> Result<()> {
    use naome_protocol::evaluation::Status;
    let mut study = Study::new()?;
    let vocabulary = study.define(
        json!({"type":"vocabulary","terms":["continuous","erosional","indeterminate"]}),
        vec![],
    )?;
    let echo = study.echo(vocabulary)?;
    let checker = study.define(
        json!({"type":"checker","method":"contact description","predicate":"continuity",
        "witnesses":{"voice":"stratigrapher"}}),
        vec![link("method", echo)],
    )?;
    let profile = study.db.document(
        &Document::new(
            Kind::Profile,
            "section",
            "reviewed-warrant",
            json!({"predicate":"continuity","polarity":"pro",
        "reviewer_role":"stratigrapher","criteria":{"contact":"Undisturbed boundary"}}),
            vec![],
        )?,
        study.access,
    )?;
    let claim = |links| study.put(Kind::Claim, json!({"predicate":"continuity"}), links);
    let native = claim(vec![])?;
    let typed = claim(vec![link("checker", checker)])?;
    let policy = |reader, judgment| {
        let mut policy = Permissions {
            checkers: vec![checker],
            judgment,
            ..Default::default()
        }
        .document("section reader", &study.definitions)?;
        policy.inputs.push(link("warrant-profile", profile));
        policy.fields.extend([
            ("source_required_for".into(),json!(["continuity"])),
            ("keys".into(),json!({"stratigrapher":[public_key(reader)],"notice":[public_key(9)]})),
            ("rules".into(),json!({"continuous":{"predicate":"continuity","polarity":"pro",
                "role":"stratigrapher","scientific":["contact"],"required":["contact"],"exemptions":{}}})),
        ]);
        study.db.document(&policy, study.access)
    };
    for (status, term, observation) in [
        (Status::Pass, "continuous", "Unbroken laminae"),
        (Status::Fail, "erosional", "Truncated bedding"),
        (Status::Unknown, "indeterminate", "Obscured interface"),
    ] {
        let source = study.db.blob(observation.as_bytes(), study.access)?.id;
        let reading = study.typed_reading(vocabulary, source, json!({"value":term}))?;
        let witness = |target, role, profile, criterion| -> Result<_> {
            let id = study.put(
                Kind::Assessment,
                json!({
                    "rule":"continuous","test":"contact","status":status,"criterion":criterion,
                    "observation":observation, "reason":"Continuity requires unbroken bedding",
                    "assumptions":["Original orientation"],"limits":"One exposed contact"
                }),
                vec![
                    link("claim", target),
                    link(role, profile),
                    link("source-input", reading),
                ],
            )?;
            Ok((id, sign(&study.db, id, SCOPE, "stratigrapher", 3)?))
        };
        let (review, signed) = witness(native, "warrant-profile", profile, "contact")?;
        let (criterion, attestation) = witness(typed, "checker", checker, "voice")?;
        let tests = study.put(
            Kind::Argument,
            json!({"method":"signed-tests","rule":"continuous"}),
            vec![link("claim", native), link("test", review)],
        )?;
        let reasons = study.put(
            Kind::Argument,
            json!({"method":"reviewed-warrant"}),
            vec![
                link("claim", native),
                link("warrant-profile", profile),
                link("review", review),
            ],
        )?;
        let method = study.put(
            Kind::Argument,
            json!({"method":"contact description","result":term}),
            vec![
                link("claim", typed),
                link("checker", checker),
                named("witness", "voice", criterion),
            ],
        )?;
        let judgment = Some(study.interpretation(echo, method)?);
        let requests = |reader| -> Result<_> {
            let ordinary = policy(reader, None)?;
            Ok([
                assessment(native, ordinary, &[tests])?,
                assessment(native, ordinary, &[reasons])?,
                assessment(typed, policy(reader, judgment)?, &[method])?,
            ])
        };
        let good = requests(3)?;
        let wrong = requests(4)?;
        let head = study.db.snapshot_id("fieldwork", Default::default())?;
        let peer = Archive::memory()?;
        peer.merge_head(&study.db, head)?;
        let mut receipts = vec![];
        for (index, query) in good.iter().enumerate() {
            let (id, report) = study.db.assess_and_deposit(head, query)?;
            let (received, checked) = peer.assess_and_deposit(head, query)?;
            assert_eq!(received, id);
            assert_eq!(checked, report);
            let proof = &report.argument_evidence[0];
            let has_source = |a, b| proof.sources.iter().any(|s| (s.record, s.source) == (a, b));
            if index == 2 {
                assert_eq!(issued(&report)["term"], term);
                assert!(has_source(reading, source));
                assert_eq!(proof.result, None);
                assert!(
                    report
                        .checks
                        .iter()
                        .any(|c| c.inputs.contains(&attestation))
                );
            } else {
                let vote = if status == Status::Pass {
                    Standing::Supported
                } else {
                    Standing::Unresolved
                };
                assert_eq!(report.result, Some(vote));
                assert!(report.checks.iter().any(|c| c.inputs.contains(&signed)));
                if index == 1 || status == Status::Pass {
                    assert!(has_source(review, reading));
                }
            }
            let (_, rejected) = peer.assess_and_deposit(head, &wrong[index])?;
            assert_eq!(
                rejected.result,
                (index != 2).then_some(Standing::Unresolved)
            );
            assert!(rejected.typed_results().next().is_none());
            receipts.push((id, report));
        }
        let notice = study.withdraw(reading, "The sample was mislabeled")?;
        sign(&study.db, notice, SCOPE, "notice", 9)?;
        let after = study.db.snapshot_id("corrected", [head].into())?;
        peer.merge_head(&study.db, after)?;
        for (id, original) in receipts {
            let revision = peer.reassess(after, id, &[], None)?;
            assert!(revision.receipt.applicable_notices.contains(&notice));
            assert!(revision.receipt.typed_results().next().is_none());
            assert_ne!(revision.receipt.result, Some(Standing::Supported));
            assert_eq!(peer.replay_local_assessment(id)?.replayed, original);
            assert!(peer.replay_local_assessment(revision.id)?.matches);
        }
    }
    Ok(())
}
