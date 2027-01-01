//! Two independent clients. One records a documented fault and a proposed
//! repair. The other computes both versions on fresh data and signs the log.
use super::{adaptation::WORK, *};
use naome_protocol::profile::SigningKey;
use naome_protocol::{
    investigation::{Adoption, ResearchResult, ResearchState, ResearchStep},
    science::{Permissions, WasmGrant},
};
use std::collections::BTreeMap;
use support::fixture::{public_key, sign};

#[test]
fn an_explicit_adoption_grant_requires_distinct_record_ids() -> Result<()> {
    let s = Study::new()?;
    let observation = s.put(Kind::Occurrence, json!({}), vec![])?;
    for adoptions in [vec![s.source], vec![observation, observation]] {
        let permissions = Permissions {
            adoptions,
            ..Default::default()
        };
        assert!(permissions.document("reader", &[]).is_err());
    }
    Ok(())
}

/// Compare the two exact mismatch totals on a registered alternating schedule.
/// This reader only handles this fixture's canonical row grammar.
fn metric(s: &mut Study, raw: Id) -> Result<Id> {
    let messages = [
        r#"{"selected":["candidate"],"result":"gain"}"#,
        r#"{"selected":["original"],"result":"regression"}"#,
        r#"{"selected":[],"result":"tie"}"#,
    ];
    let [gain, regression, tie] = messages.map(|text| text.len());
    let data = messages
        .iter()
        .enumerate()
        .map(|(i, msg)| {
            format!(
                r#"(data (i32.const {}) "{}")"#,
                128 * i,
                msg.replace('"', r#"\""#)
            )
        })
        .collect::<String>();
    let token = u64::from_le_bytes(*br#""error":"#);
    s.wasm_module(&[("study",raw)],Some(raw),&format!(r#"(module
        (memory (export "memory") 2)
        {data}
        (func (export "nao_alloc") (param i32) (result i32) i32.const 1024)
        (func (export "nao_eval") (param $ptr i32) (param $len i32) (result i64)
          (local $i i32) (local $d i32) (local $sign i32)
          i32.const 4 local.set $i i32.const 1 local.set $sign
          (loop $read
             local.get $i local.get $ptr i32.add i64.load i64.const {token} i64.eq
             if
                local.get $d local.get $i local.get $ptr i32.add i32.load8_u offset=8
                i32.const 48 i32.sub local.get $sign i32.mul i32.add local.set $d
                i32.const 0 local.get $sign i32.sub local.set $sign
             end
             local.get $i i32.const 1 i32.add local.tee $i i32.const 9 i32.add local.get $len i32.le_u br_if $read)
          i64.const {} i64.const {gain} i64.const {}
          local.get $d i32.const 0 i32.gt_s select
          local.get $d i32.eqz select))"#,(256u64<<32)+tie as u64,(128u64<<32)+regression as u64))
}

#[derive(Clone, Copy)]
enum Discipline {
    Calibration,
    Manuscript,
}

impl Discipline {
    fn setup(self, s: &mut Study) -> Result<(Id, Id, Id)> {
        let (ty, tag) = match self {
            Self::Calibration => {
                let qty = s.quantity()?;
                (qty, s.unit(qty, [1, 1])?)
            }
            Self::Manuscript => {
                let term = s.define(
                    json!({"type":"vocabulary","terms":["faint","open","sealed"]}),
                    vec![],
                )?;
                (term, term)
            }
        };
        let old = s.program(
            &[("x", ty)],
            json!({"type":"method","steps":[{"op":"input","name":"x"}]}),
            vec![link("result-type", ty)],
        )?;
        Ok((tag, ty, old))
    }

    fn revise(self, s: &mut Study, tag: Id, ty: Id, old: Id) -> Result<Id> {
        let mut links = vec![link("previous-version", old), link("result-type", ty)];
        let steps = match self {
            Self::Calibration => {
                links.push(named("unit", "1", tag));
                json!([{"op":"input","name":"x"},{"op":"constant","value":[1,1]},{"op":"add","left":0,"right":1}])
            }
            Self::Manuscript => {
                links.extend([named("vocabulary", "1", ty), named("vocabulary", "3", ty)]);
                json!([{"op":"input","name":"x"},{"op":"symbol","term":"faint"},{"op":"equal","left":0,"right":1},
                 {"op":"symbol","term":"open"},{"op":"choose","condition":2,"yes":3,"no":0}])
            }
        };
        s.program(&[("x", ty)], json!({"type":"method","steps":steps}), links)
    }
    fn example(self, s: &Study, tag: Id, n: usize) -> Result<Id> {
        match self {
            Self::Calibration => s.number(tag, n as i64),
            Self::Manuscript => s.typed_reading(
                tag,
                s.db.blob(format!("folio {n}: faint").as_bytes(), s.access)?
                    .id,
                json!({"value":"faint"}),
            ),
        }
    }
    fn answer(self, n: usize, changed: bool) -> Value {
        match self {
            Self::Calibration => json!([n + usize::from(changed), 1]),
            Self::Manuscript => json!(if changed { "open" } else { "faint" }),
        }
    }
    fn output(self, c: &Calculation) -> Value {
        json!(c.value)[match self {
            Self::Calibration => "value",
            Self::Manuscript => "term",
        }]
        .clone()
    }
}

#[test]
fn the_recipient_can_adopt_decline_and_revoke_a_freshly_compared_calibration() -> Result<()> {
    exercise(Discipline::Calibration)
}

#[test]
fn a_new_manuscript_reading_requires_its_own_scope_and_recipient_decision() -> Result<()> {
    exercise(Discipline::Manuscript)
}

fn exercise(d: Discipline) -> Result<()> {
    let mut s = Study::new()?;
    s.author = s.db.blob(public_key(8).as_bytes(), s.access)?.id;
    let (tag, ty, old) = d.setup(&mut s)?;
    let raw = s.bytes()?;
    let compare = metric(&mut s, raw)?;
    let check = s.count_in_log(raw, br#""error":"#, 4, &[1], &[0], None)?;
    let question=s.put(Kind::Question,json!({"objective":match d {
        Discipline::Calibration=>"recover the reference count", Discipline::Manuscript=>"read faint characters under oblique light"
    }}),vec![])?;
    let other = s.put(
        Kind::Question,
        json!({"objective":"different setting"}),
        vec![],
    )?;
    let fault = d.example(&s, tag, 4)?;
    let part = s.derive(old, &[("x", fault)])?;
    let task = s.put(
        Kind::Plan,
        json!({"operations":2000,"read_bytes":1024}),
        vec![link("question", question), link("calculation", part)],
    )?;
    let author = s.policy(None)?;
    let start = s.db.snapshot_id("before discovery", Default::default())?;
    let (observed, first) = rounds::transfer(
        &s.db,
        start,
        author,
        &ResearchStep::Compute {
            plan: task,
            part,
            contributions: Default::default(),
        },
        WORK,
    )?;
    let ResearchResult::Computed {
        calculation,
        complete: true,
        ..
    } = &first.events[0].finding
    else {
        panic!()
    };
    let reference = d.answer(4, true);
    assert_eq!(d.output(calculation), d.answer(4, false));
    assert_ne!(d.output(calculation), reference);
    let initial = first.events[0].id;
    let failure = s.put(
        Kind::Occurrence,
        json!({"reason":"the reading disagrees with a reference","reference":reference}),
        vec![
            link("question", question),
            link("method", old),
            named("input", "x", fault),
            link("source-input", initial),
            link(
                "reference",
                s.db.blob(&serde_json::to_vec(&reference)?, s.access)?.id,
            ),
        ],
    )?;
    let new = d.revise(&mut s, tag, ty, old)?;
    assert!(!s.db.head(observed)?.objects.contains(&new));
    let mut conditions = Vec::new();
    if let Discipline::Calibration = d {
        let quantity =
            s.db.read(s.db.snapshot_id("units", Default::default())?, tag, "read")?
                .one("quantity")?;
        conditions.extend([
            named("trigger", "use_range", s.above(quantity, tag, 3)?),
            named(
                "trigger",
                "reassess_when",
                s.program(
                    &[("control", quantity)],
                    json!({"type":"rule","steps":[{"op":"input","name":"control"},
                    {"op":"constant","value":[27,1]},{"op":"greater","left":0,"right":1}]}),
                    vec![named("unit", "1", tag)],
                )?,
            ),
        ]);
    }
    let design = "mismatches against independent readings";
    let schedule = ["original", "candidate"];
    let proposal = s.put(
        Kind::Plan,
        json!({"revision_reason":"correct the documented discrepancy","use_range":"within the original question","reassess_when":"new source",
            "design":design,"schedule":schedule}),
        vec![
            link("question", question),
            link("method", new),
            link("failure", failure),
            named("arm", "original", old),
            named("arm", "candidate", new),
            link("comparison", compare),
            link("study-check", check),
        ].into_iter().chain(conditions.clone()).collect(),
    )?;
    let proposed_at =
        s.db.deposit_manifest(&s.db.snapshot("proposal", [observed].into())?)?;
    let invite = s.db.snapshot_id("invite", [proposed_at].into())?;
    let mut recipient = Study::new()?;
    recipient.db.merge_head(&s.db, invite)?;
    recipient.definitions = s.definitions.clone();
    let policy = recipient.controllers("observer", &[check, compare], 4)?;
    let independent = recipient.db.snapshot_id("replication", [invite].into())?;
    assert_eq!(
        recipient.db.revisit(independent, policy, initial, WORK)?,
        first
    );
    let disclosed = recipient.db.read(independent, failure, "read")?;
    let expected = recipient
        .db
        .resolve(independent, disclosed.one("reference")?, "read")?;
    assert_eq!(serde_json::from_slice::<Value>(&expected)?, reference);
    assert_ne!(d.output(calculation), disclosed.fields["reference"]);

    // Only the recipient creates the protected tasks, after sealing the proposal.
    let mut series = Vec::new();
    let mut divergent = Vec::new();
    for (i, answers) in [[true, true], [false, false], [true, false]]
        .into_iter()
        .enumerate()
    {
        let mut cases = Vec::new();
        for (j, answer) in answers.into_iter().enumerate() {
            let n = 10 + i * 2 + j;
            let x = d.example(&recipient, tag, n)?;
            assert!(!s.db.head(invite)?.objects.contains(&x));
            let gold = d.answer(n, answer);
            let task = recipient.put(
                Kind::Question,
                json!({"reference":gold}),
                vec![link("sample", x)],
            )?;
            cases.push((n, x, task, gold));
        }
        let manifest = recipient.put(
            Kind::Manifest,
            json!({}),
            cases.iter().map(|c| link("task", c.2)).collect(),
        )?;
        let plan=recipient.put(Kind::Plan,json!({
            "rule":"defined-study","limits":{"original":{"reads":2},"candidate":{"reads":2}},
            "independent_roles":["sample"],"use_range":"within the original question","reassess_when":"new source",
            "comparison_budget":5000,"design":design,"schedule":schedule
        }),vec![link("question",question),link("source-input",proposal),link("source-input",proposed_at),
            link("comparison",compare),link("study-check",check),link("protected",manifest),named("arm","original",old),named("arm","candidate",new)].into_iter().chain(conditions.clone()).collect())?;
        if i == 0 {
            let at = recipient
                .db
                .snapshot_id("before registration", [independent].into())?;
            let intended = recipient.db.read(at, plan, "read")?;
            let mut swapped = intended.clone();
            for arm in swapped.inputs.iter_mut().filter(|link| link.role == "arm") {
                arm.target = if arm.target == old { new } else { old };
            }
            divergent.push(recipient.db.document(&swapped, recipient.access)?);
            for (key, value) in [
                ("use_range", "all settings"),
                ("design", "number of agreements"),
            ] {
                let mut changed = intended.clone();
                changed.fields.insert(key.into(), json!(value));
                divergent.push(recipient.db.document(&changed, recipient.access)?);
            }
        }
        series.push((plan, cases));
    }
    let reference = series[0].1[0].2;
    let second = series[0].1[1].2;
    let unrelated = series[1].1[0].2;
    let cut = recipient.db.deposit_manifest(
        &recipient
            .db
            .snapshot("protected tasks", [independent].into())?,
    )?;
    let sent = recipient.db.snapshot_id("sealed cases", [cut].into())?;
    let db = &recipient.db;
    let controller = SigningKey::from_seed([4; 32]);
    let mut recorded = Vec::new();
    let mut altered = Vec::new();
    for (plan, cases) in series {
        let mut rows = Vec::new();
        for (n, x, task, gold) in cases {
            for (method, label, changed) in [(old, "original", false), (new, "candidate", true)] {
                let derivation = recipient.derive(method, &[("x", x)])?;
                let run = db.snapshot_id("method run", [sent].into())?;
                let actual = d.output(&db.compute(run, policy, derivation, None, WORK)?);
                assert_eq!(actual, d.answer(n, changed));
                let loss = u8::from(actual != gold);
                rows.push(json!({"id":format!("{n}-{label}"),"arm":label,"task":task,"value":{"error":loss},"costs":{"reads":1}}));
            }
        }
        for changed in divergent.drain(..) {
            altered.push(recipient.signed_trial(changed, cut, &rows, 0, &controller)?);
        }
        let trial = recipient.signed_trial(plan, cut, &rows, 0, &controller)?;
        recorded.push(trial);
    }
    let permissions = Permissions {
        trial_keys: vec![controller.verifying_key()],
        adoptions: recorded
            .iter()
            .chain(&altered)
            .map(|t| t.observation)
            .collect(),
        wasm: [check, compare]
            .map(|id| {
                (
                    id,
                    WasmGrant {
                        fuel: 6_000_000,
                        pages: 2,
                    },
                )
            })
            .to_vec(),
        ..Default::default()
    };
    let mut acceptance = permissions.document("reader", &recipient.definitions)?;
    let mut restricted = permissions;
    restricted.wasm[0].1.fuel = 1;
    let limited = db.document(
        &restricted.document("limited", &recipient.definitions)?,
        recipient.access,
    )?;
    assert_eq!(
        acceptance.fields["keys"]["trial-controller"],
        json!([public_key(4)])
    );
    acceptance.fields.get_mut("keys").unwrap()["notice"] = json!([public_key(9)]);
    acceptance.fields.insert(
        "input_correction_keys".into(),
        json!({SCOPE:{(reference.to_string()):[public_key(6)],(unrelated.to_string()):[public_key(6)]}}),
    );
    let adopt = db.document(&acceptance, recipient.access)?;
    let mut annotated = acceptance.clone();
    annotated
        .inputs
        .iter_mut()
        .filter(|l| l.role == "adopt-trial")
        .for_each(|l| {
            l.qualifier = "archive shelf".into();
        });
    let annotation = db.document(&annotated, recipient.access)?;
    let head = db.snapshot_id("observations", [sent].into())?;
    let consider = |trial| ResearchStep::Consider {
        trial,
        proposal,
        proposed_at,
    };
    rounds::blocked(
        db,
        head,
        annotation,
        &consider(recorded[0].clone()),
        WORK,
        None,
    )?;
    for trial in altered {
        let rejected = db
            .investigate(head, adopt, &consider(trial), WORK)
            .unwrap_err();
        assert_eq!(
            rejected.downcast::<naome_protocol::comparison::TrialRejection>()?,
            naome_protocol::comparison::TrialRejection::TrialProtocolMismatch
        );
    }
    let mut decisions = Vec::new();
    for (trial, expected) in
        recorded
            .iter()
            .zip([Adoption::Adopt, Adoption::Retain, Adoption::Inconclusive])
    {
        let (sealed, result) = rounds::transfer(db, head, adopt, &consider(trial.clone()), WORK)?;
        assert_eq!(result.is_open(), expected == Adoption::Inconclusive);
        let ResearchResult::Considered {
            decision,
            baseline,
            revision,
            ..
        } = &result.events[0].finding
        else {
            panic!()
        };
        assert_eq!(*decision, expected);
        assert_eq!(d.output(baseline), d.answer(4, false));
        assert_eq!(d.output(revision), d.answer(4, true));
        decisions.push((sealed, result));
    }
    let (_, declined) = rounds::transfer(db, head, policy, &consider(recorded[0].clone()), WORK)?;
    assert!(matches!(
        declined.events[0].finding,
        ResearchResult::Considered {
            decision: Adoption::Decline,
            ..
        }
    ));
    let (sealed, accepted) = &decisions[0];
    let id = accepted.events[0].id;
    assert_eq!(db.revisit(*sealed, policy, id, WORK)?, *accepted);
    // Reproducing the issuer's decision never consumes a local adoption grant.
    assert_eq!(db.revisit(*sealed, annotation, id, WORK)?, *accepted);
    assert_eq!(
        db.revisit(*sealed, limited, id, WORK)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::ModuleLimit(check)
    );
    let next = d.example(&recipient, tag, 27)?;
    let invalid = [
        d.example(&recipient, tag, 3)?,
        d.example(&recipient, tag, 28)?,
    ];
    let independent_control = d.example(&recipient, tag, 26)?;
    let future = db.snapshot_id("application", [*sealed].into())?;
    let apply = |adoption, question| {
        let mut inputs = BTreeMap::from([("x".into(), next)]);
        if let Discipline::Calibration = d {
            inputs.insert("control".into(), independent_control);
        }
        ResearchStep::Apply {
            adoption,
            question,
            inputs,
        }
    };
    assert!(
        db.investigate(future, policy, &apply(id, question), WORK)
            .is_err()
    );
    rounds::blocked(db, future, annotation, &apply(id, question), WORK, None)?;
    assert!(
        db.investigate(future, adopt, &apply(id, other), WORK)
            .is_err()
    );
    for (_, negative) in &decisions[1..] {
        assert!(
            db.investigate(future, adopt, &apply(negative.events[0].id, question), WORK)
                .is_err()
        );
    }
    if let Discipline::Calibration = d {
        let incomplete = ResearchStep::Apply {
            adoption: id,
            question,
            inputs: [("x".into(), next)].into(),
        };
        rounds::blocked(
            db,
            future,
            adopt,
            &incomplete,
            WORK,
            Some(ResearchState::NeedEvidence),
        )?;
        let stray = ResearchStep::Apply {
            adoption: id,
            question,
            inputs: [
                ("x".into(), next),
                ("control".into(), next),
                ("unused".into(), fault),
            ]
            .into(),
        };
        rounds::blocked(db, future, adopt, &stray, WORK, None)?;
        for (x, control) in [(invalid[0], independent_control), (next, invalid[1])] {
            let outside = ResearchStep::Apply {
                adoption: id,
                question,
                inputs: [("x".into(), x), ("control".into(), control)].into(),
            };
            assert_eq!(
                db.investigate(future, adopt, &outside, WORK)
                    .unwrap_err()
                    .downcast::<Problem>()?,
                Problem::OutsideScope
            );
        }
    }
    let (used, result) = rounds::transfer(db, future, adopt, &apply(id, question), WORK)?;
    let ResearchResult::Applied {
        conditions: validated,
        method,
        calculation,
    } = &result.events[1].finding
    else {
        panic!()
    };
    assert_eq!(validated.len(), conditions.len());
    if let Discipline::Calibration = d {
        assert!(
            validated["use_range"]
                .sources
                .iter()
                .any(|(i, _)| *i == next)
        );
        assert!(
            validated["reassess_when"]
                .sources
                .iter()
                .any(|(i, _)| *i == independent_control)
        );
        assert!(
            calculation
                .sources
                .iter()
                .all(|(i, _)| *i != independent_control)
        );
    }
    assert_eq!(*method, new);
    assert_eq!(d.output(calculation), d.answer(27, true));
    // A reference correction and a log withdrawal are separate branches.
    let revised = Study::new()?;
    revised.db.merge_head(db, *sealed)?;
    revised.db.merge_head(db, used)?;
    let revise = |source, answer: Value| -> Result<_> {
        let task = db.read(used, source, "read")?;
        assert_ne!(task.fields["reference"], answer);
        let replacement = revised.put(Kind::Question, json!({"reference":answer}), task.inputs)?;
        let evidence = revised
            .db
            .blob(&serde_json::to_vec(&answer)?, revised.access)?
            .id;
        let notice = revised.put(
            Kind::Notice,
            json!({"action":"correct-input","reason":"the reference was transcribed incorrectly"}),
            vec![
                link("source-version", source),
                link("replacement", replacement),
                link("evidence", evidence),
            ],
        )?;
        let signature = sign(&revised.db, notice, SCOPE, "input-correction", 6)?;
        Ok((notice, signature))
    };
    let retract = |(notice, signature)| ResearchStep::Reverse {
        adoption: id,
        notice,
        signature,
        reason: "correcting one of the two references removes the sole advantage".into(),
    };
    let separate = revise(unrelated, d.answer(12, true))?;
    let unaffected = revised.db.snapshot_id("different panel", [used].into())?;
    assert_eq!(revised.db.revisit(unaffected, adopt, id, WORK)?, *accepted);
    rounds::blocked(
        &revised.db,
        unaffected,
        adopt,
        &retract(separate),
        WORK,
        None,
    )?;
    let change = revise(reference, d.answer(10, false))?;
    let wrong = sign(&revised.db, change.0, SCOPE, "input-correction", 9)?;
    let corrected = revised
        .db
        .snapshot_id("corrected reference", [unaffected].into())?;
    // Check the reason for reversal independently of the notice and of the
    // comparison program. Only the reference changes, never the input.
    let replacement = revised
        .db
        .read(corrected, change.0, "read")?
        .one("replacement")?;
    let errors = |first| -> Result<_> {
        let mut errors = [0; 2];
        for case in [first, second] {
            let item = revised.db.read(corrected, case, "read")?;
            let sample = item.one("sample")?;
            for (i, method) in [old, new].into_iter().enumerate() {
                let input = revised.derive(method, &[("x", sample)])?;
                let output = revised.db.compute(corrected, policy, input, None, WORK)?;
                errors[i] += i32::from(d.output(&output) != item.fields["reference"]);
            }
        }
        Ok(errors)
    };
    assert_eq!(errors(reference)?, [2, 0]);
    assert_eq!(errors(replacement)?, [1, 1]);
    let reopen = revised.db.revisit(corrected, adopt, id, WORK)?;
    assert_eq!(reopen.notices, [change.0].into());
    assert_eq!(reopen.state, ResearchState::Reassess);
    rounds::blocked(
        &revised.db,
        corrected,
        adopt,
        &apply(id, question),
        WORK,
        Some(ResearchState::Reassess),
    )?;
    rounds::blocked(
        &revised.db,
        corrected,
        adopt,
        &retract((change.0, wrong)),
        WORK,
        None,
    )?;
    let (review, changed) =
        rounds::transfer(&revised.db, corrected, adopt, &retract(change), WORK)?;
    assert!(
        matches!(changed.events[1].finding,ResearchResult::Reversed{method,notice} if method==new && notice==change.0)
    );
    assert_eq!(revised.db.revisit(*sealed, adopt, id, WORK)?, *accepted);
    assert!(
        revised
            .db
            .revisit(review, policy, changed.events[1].id, WORK)
            .is_err()
    );
    let notice = recipient.withdraw(
        recorded[0].observation,
        "the independent reference was corrected",
    )?;
    let signature = sign(db, notice, SCOPE, "notice", 9)?;
    let other_signature = sign(db, notice, SCOPE, "notice", 7)?;
    let challenge = db.snapshot_id("correction", [used].into())?;
    let pending = db.revisit(challenge, adopt, id, WORK)?;
    assert_eq!(pending.state, ResearchState::Reassess);
    assert_eq!(pending.notices, [notice].into());
    // A grant to inspect a second trial is not a use of the withdrawn log.
    // These decisions concern the very same methods but disjoint observations.
    for (_, independent) in &decisions[1..] {
        assert_eq!(
            &db.revisit(challenge, adopt, independent.events[0].id, WORK)?,
            independent
        );
    }
    let blocked = db.investigate(challenge, adopt, &apply(id, question), WORK)?;
    assert_eq!(blocked.events.len(), 1);
    rounds::blocked(
        db,
        challenge,
        adopt,
        &apply(id, question),
        WORK,
        Some(ResearchState::Reassess),
    )?;
    rounds::blocked(db, future, adopt, &apply(id, other), WORK, None)?;
    let retract = |signature| ResearchStep::Reverse {
        adoption: id,
        notice,
        signature,
        reason: "the original comparison cannot support continued use".into(),
    };
    assert!(
        db.investigate(challenge, adopt, &retract(other_signature), WORK)
            .is_err()
    );
    let (_, reversed) = rounds::transfer(db, challenge, adopt, &retract(signature), WORK)?;
    assert!(
        matches!(reversed.events[1].finding,ResearchResult::Reversed{method,..} if method==new)
    );
    assert_eq!(db.revisit(*sealed, adopt, id, WORK)?, *accepted);
    assert_eq!(db.revisit(challenge, policy, initial, WORK)?, first);
    db.withdraw(Id::blob(public_key(8).as_bytes()))?;
    assert_eq!(
        db.revisit(*sealed, adopt, id, WORK)?.state,
        ResearchState::NeedEvidence
    );
    Ok(())
}
