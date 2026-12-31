use super::*;
use naome_protocol::profile::SigningKey;
use naome_protocol::{
    comparison::{Comparison, TrialRejection},
    investigation::{ResearchResult, ResearchState, ResearchStep},
    science::{Permissions, WasmGrant},
};
use support::fixture::{public_key, sign};

pub(super) const WORK: usize = 50_000;

impl Study {
    /// Select between two outcomes using actual counts in a fixed canonical log.
    /// The small fixture grammar reserves this key for a controlled observation.
    pub(super) fn count_in_log(
        &mut self,
        ty: Id,
        key: &[u8; 8],
        count: usize,
        yes: &[u8],
        no: &[u8],
        output: Option<Id>,
    ) -> Result<Id> {
        let encode = |data: &[u8]| {
            data.iter()
                .map(|b| format!(r"\{b:02x}"))
                .collect::<String>()
        };
        let tag = u64::from_le_bytes(*key);
        let code = format!(
            r#"(module
          (memory (export "memory") 2)
          (data (i32.const 0) "{}")
          (data (i32.const 8192) "{}")
          (func (export "nao_alloc") (param i32) (result i32) i32.const 16384)
          (func (export "nao_eval") (param $ptr i32) (param $len i32) (result i64)
             (local $i i32) (local $n i32)
             i32.const 4 local.set $i
             (loop $read
               local.get $i local.get $ptr i32.add i64.load i64.const {tag} i64.eq
               local.get $n i32.add local.set $n
               local.get $i i32.const 1 i32.add local.tee $i i32.const 8 i32.add local.get $len i32.le_u br_if $read)
             i64.const {} i64.const {}
             local.get $n i32.const {count} i32.eq select))"#,
            encode(yes),
            encode(no),
            yes.len(),
            (8192u64 << 32) + no.len() as u64
        );
        self.wasm_module(&[("study", ty)], output, &code)
    }

    pub(super) fn controllers(
        &self,
        receiver: &str,
        programs: &[Id],
        controller: u8,
    ) -> Result<Id> {
        let permissions = Permissions {
            wasm: programs
                .iter()
                .map(|&id| {
                    (
                        id,
                        WasmGrant {
                            fuel: 5_000_000,
                            pages: 2,
                        },
                    )
                })
                .collect(),
            ..Default::default()
        };
        let mut policy = permissions.document(receiver, &self.definitions)?;
        policy.fields.insert(
            "keys".into(),
            json!({"trial-controller":[public_key(controller)],"notice":[public_key(9)]}),
        );
        self.db.document(&policy, self.access)
    }

    pub(super) fn sample_manifest(&self, sample: Id) -> Result<(Id, Id)> {
        let task = self.put(
            Kind::Question,
            json!({"measure":"unseen case"}),
            vec![link("sample", sample)],
        )?;
        Ok((
            self.put(Kind::Manifest, json!({}), vec![link("task", task)])?,
            task,
        ))
    }
}

fn adapt(trial: Comparison, previous: Option<Id>) -> ResearchStep {
    ResearchStep::Adapt { trial, previous }
}

#[test]
fn five_candidates_drop_two_and_retry_one_revision_only_on_a_fresh_case() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let raw = s.bytes()?;
    let continue_with_three=br#"{"selected":["a","b","c"],"result":{"a":{"observations":1,"limits":{"ticks":1}},"b":{"observations":1,"limits":{"ticks":1}},"c":{"observations":2,"limits":{"ticks":2}}}}"#;
    let stop = br#"{"selected":[],"result":{}}"#;
    let method = s.count_in_log(raw, br#""miss":1"#, 2, continue_with_three, stop, Some(raw))?;
    let check = s.count_in_log(raw, br#""miss":2"#, 0, &[1], &[0], None)?;
    // The controller runs each submitted calibration on the protected measurement.
    // The tolerance is one tick. Only the two larger offsets miss the first case.
    let mut methods = vec![];
    for (index, offset) in [0, 1, -1, 2, -2].into_iter().enumerate() {
        s.author =
            s.db.blob(public_key(10 + index as u8).as_bytes(), s.access)?
                .id;
        methods.push(s.program(&[("x",qty)],json!({"type":"method","steps":[
             {"op":"input","name":"x"},{"op":"constant","value":[offset,1]},{"op":"add","left":0,"right":1}
        ]}),vec![link("result-type",qty),named("unit","1",unit)])?);
    }
    let policy = s.controllers("investigator", &[check, method], 4)?;
    let peer_policy = s.controllers("receiver", &[check, method], 4)?;
    let unapproved = s.controllers("unapproved", &[check, method], 6)?;
    let controller = SigningKey::from_seed([4; 32]);
    let question = s.put(
        Kind::Question,
        json!({"objective":"repeat ambiguous readings"}),
        vec![],
    )?;
    let strategy = s.put(
        Kind::Plan,
        json!({"version":"one","limits":{"ticks":9}}),
        vec![link("question", question), link("method", method)],
    )?;
    let first_input = s.number(unit, 4)?;
    let (manifest, task) = s.sample_manifest(first_input)?;
    let plan = |candidates: &[Id], protected, previous: Option<Id>, extra: u64| {
        let mut links = vec![
            link("strategy", strategy),
            link("comparison", method),
            link("study-check", check),
            link("protected", protected),
        ];
        links.extend(previous.map(|id| link("previous-step", id)));
        let mut limits = json!({});
        for (&candidate, arm) in candidates.iter().zip(["a", "b", "c", "d", "e"]) {
            links.push(named("arm", arm, candidate));
            limits[arm] = json!({"ticks":1+if arm=="c"{extra}else{0}});
        }
        s.put(Kind::Plan,json!({"rule":"defined-study","limits":limits,"independent_roles":["sample"],
             "use_range":"within this family","reassess_when":"new source","comparison_budget":5000,"design":"adaptive"}),links)
    };
    let first = plan(&methods, manifest, None, 0)?;
    let too_large = plan(&methods, manifest, None, 6)?;
    let setup = s.db.snapshot_id("declared plans", Default::default())?;
    let mut missing = s.db.read(setup, first, "read")?;
    let late = b"controller instructions added after registration";
    missing.inputs.push(link("source-input", Id::blob(late)));
    let late_plan = s.db.document(&missing, s.access)?;
    let head = s.db.snapshot("registration", Default::default())?;
    let initial = s.db.deposit_manifest(&head)?;
    s.db.blob(late, s.access)?;
    let signed = |plan, cut, task, entries: &[(&str, usize)]| {
        let rows: Vec<_> = entries
            .iter()
            .enumerate()
            .map(|(n, &(arm, miss))| {
                json!(
          {"arm":arm,"task":task,"id":n.to_string(),"costs":{"ticks":1},"value":{"miss":miss}})
            })
            .collect();
        s.signed_trial(plan, cut, &rows, 0, &controller)
    };
    let run = |input, expected: i64, program, grants, sealed| -> Result<_> {
        let request = s.derive(program, &[("x", input)])?;
        let pin = s.db.snapshot_id("application", [sealed].into())?;
        let answer = s.db.compute(pin, grants, request, None, WORK)?;
        assert_eq!(json!(answer.value)["value"], json!([expected, 1]));
        Ok(json!(answer.value)["value"][0].as_i64().unwrap())
    };
    let mut rows = [("a", 0), ("b", 0), ("c", 0), ("d", 0), ("e", 0)];
    for ((row, &candidate), reference) in rows.iter_mut().zip(&methods).zip([4, 5, 3, 6, 2]) {
        let result = run(first_input, reference, candidate, policy, initial)?;
        row.1 = usize::from(result.abs_diff(4) > 1);
    }
    assert_eq!(rows.map(|(_, n)| n), [0, 0, 0, 1, 1]);
    let trial = signed(first, initial, task, &rows)?;
    let alternative = signed(first, initial, task, &rows.map(|(arm, _)| (arm, 0)))?;
    let expensive = signed(too_large, initial, task, &rows)?;
    let late_source = adapt(signed(late_plan, initial, task, &rows)?, None);
    let prior = adapt(trial.clone(), None);
    assert_eq!(
        s.db.investigate(initial, policy, &prior, WORK)?.state,
        ResearchState::NeedEvidence
    );
    let observed = s.db.snapshot_id("observed", [initial].into())?;
    rounds::blocked(
        &s.db,
        initial,
        policy,
        &prior,
        WORK,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(&s.db, observed, unapproved, &prior, WORK, None)?;
    // Present today, absent from the registration cut. Method dependencies
    // and the protected manifest alone cannot establish this declared input.
    assert_eq!(
        s.db.investigate(observed, policy, &late_source, WORK)
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialRejection::InvalidPrecommitment
    );
    rounds::blocked(&s.db, observed, policy, &late_source, WORK, None)?;
    assert_eq!(
        s.db.investigate(observed, policy, &adapt(expensive, None), WORK)
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialRejection::TrialBudgetMismatch
    );
    assert_eq!(
        s.db.investigate(observed, policy, &adapt(alternative, None), WORK)?
            .state,
        ResearchState::Stopped
    );
    let (kept, decision) = rounds::transfer(&s.db, observed, policy, &prior, WORK)?;
    let id = decision.events[0].id;
    let ResearchResult::Adapted {
        retained,
        reported,
        remaining,
        exploratory,
        allocations,
        ..
    } = &decision.events[0].finding
    else {
        panic!()
    };
    assert_eq!(retained.values().copied().collect::<Vec<_>>(), methods[..3]);
    assert_eq!(allocations["c"].observations, 2);
    assert_eq!(
        (reported["ticks"], remaining["ticks"], *exploratory),
        (5, 4, false)
    );
    let mut revision = s.db.read(kept, methods[2], "read")?;
    revision.fields.insert("version".into(), json!("2"));
    revision.fields.get_mut("definition").unwrap()["steps"][1]["value"] = json!([0, 1]);
    revision.inputs.push(link("previous-version", methods[2]));
    let replacement = s.db.document(&revision, s.access)?;
    let retained = [methods[0], methods[1], replacement];
    let later_input = s.number(unit, 9)?;
    let (fresh, next) = s.sample_manifest(later_input)?;
    let mut admitted = s.definitions.clone();
    admitted.push(replacement);
    let grants =
        s.db.science_policy("revised calibrations", &admitted, s.access)?;
    let second = plan(&retained, fresh, Some(id), 1)?;
    let replayed = plan(&retained, manifest, Some(id), 1)?;
    let swapped = plan(&[methods[0], methods[4], replacement], fresh, Some(id), 1)?;
    let first_not_seen = plan(&retained, fresh, None, 1)?;
    let cut =
        s.db.deposit_manifest(&s.db.snapshot("second registration", [kept].into())?)?;
    let mut sequence = [("a", 0), ("b", 0), ("c", 0), ("c", 0)];
    for ((row, arm), reference) in sequence.iter_mut().zip([0, 1, 2, 2]).zip([9, 10, 9, 9]) {
        let result = run(later_input, reference, retained[arm], grants, cut)?;
        row.1 = usize::from(result.abs_diff(9) > 1);
    }
    assert_eq!(sequence.map(|(_, n)| n), [0; 4]);
    let progression = signed(second, cut, next, &sequence)?;
    let follow = adapt(progression.clone(), Some(id));
    let bad = [
        signed(replayed, cut, task, &sequence)?,
        signed(swapped, cut, next, &sequence)?,
        signed(second, cut, next, &sequence[..3])?,
        signed(first_not_seen, cut, next, &sequence)?,
        signed(second, initial, next, &sequence)?,
    ];
    let end = s.db.snapshot_id("new evidence", [cut].into())?;
    for trial in bad {
        assert!(
            s.db.investigate(end, policy, &adapt(trial, Some(id)), WORK)
                .is_err()
        );
    }
    assert!(
        s.db.investigate(end, policy, &adapt(progression, None), WORK)
            .is_err()
    );
    let (after, finalized) = rounds::transfer(&s.db, end, policy, &follow, WORK)?;
    assert_eq!(finalized.state, ResearchState::Stopped);
    let last = &finalized.events[1];
    let ResearchResult::Adapted {
        remaining,
        exploratory,
        reported,
        ..
    } = &last.finding
    else {
        panic!()
    };
    assert_eq!(
        (*exploratory, reported["ticks"], remaining["ticks"]),
        (true, 4, 0)
    );
    let notice = s.withdraw(methods[2], "the measurement scale changed")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let challenged = s.db.snapshot_id("challenge", [after].into())?;
    let peer = Archive::memory()?;
    // A witness can replay a nested cut by its linked manifest. Direct use
    // of an earlier head requires exchanging that head independently.
    for cut in [kept, after, challenged] {
        peer.merge_head(&s.db, cut)?;
    }
    assert_eq!(peer.revisit(after, peer_policy, last.id, WORK)?, finalized);
    assert_eq!(
        peer.revisit(challenged, peer_policy, last.id, WORK)?
            .notices,
        [notice].into()
    );
    assert_eq!(peer.revisit(kept, peer_policy, id, WORK)?, decision);
    peer.withdraw(Id::blob(b"4"))?;
    assert_eq!(
        peer.revisit(challenged, peer_policy, last.id, WORK)?.state,
        ResearchState::NeedEvidence
    );
    Ok(())
}

#[test]
fn changing_the_registered_order_after_a_result_marks_the_continuation_exploratory() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    s.author = s.db.blob(public_key(8).as_bytes(), s.access)?.id;
    let a = s.above(qty, unit, 2)?;
    let b = s.above(qty, unit, 5)?;
    let raw = s.bytes()?;
    let repeat=br#"{"selected":["a","b"],"result":{"a":{"observations":1,"limits":{"ticks":1}},"b":{"observations":1,"limits":{"ticks":1}}}}"#;
    let method = s.count_in_log(
        raw,
        br#""miss":1"#,
        1,
        repeat,
        br#"{"selected":[],"result":{}}"#,
        Some(raw),
    )?;
    let check = s.count_in_log(raw, br#""miss":2"#, 0, &[1], &[0], None)?;
    let policy = s.controllers("receiver", &[method, check], 4)?;
    let controller = SigningKey::from_seed([4; 32]);
    let q = s.put(
        Kind::Question,
        json!({"objective":"repeat if discordant"}),
        vec![],
    )?;
    let strategy = s.put(
        Kind::Plan,
        json!({"version":"pilot","limits":{"ticks":4}}),
        vec![link("question", q), link("method", method)],
    )?;
    let register = |manifest, order: [&str; 2], prior: Option<Id>| {
        let mut links = vec![
            link("strategy", strategy),
            link("comparison", method),
            link("study-check", check),
            link("protected", manifest),
            named("arm", "a", a),
            named("arm", "b", b),
        ];
        links.extend(prior.map(|id| link("previous-step", id)));
        s.put(
            Kind::Plan,
            json!({"rule":"defined-study","limits":{"a":{"ticks":1},"b":{"ticks":1}},
            "independent_roles":["sample"],"use_range":"trial only","reassess_when":"new source",
            "comparison_budget":5000,"design":"paired","schedule":order}),
            links,
        )
    };
    let run = |plan, cut, task, order: [&str; 2], prior: Option<Id>| {
        let rows = order.map(|arm| {
            json!({"arm":arm,"task":task,"id":arm,"costs":{"ticks":1},
            "value":{"miss":usize::from(prior.is_none() && arm=="a")}})
        });
        Ok::<_, anyhow::Error>(adapt(
            s.signed_trial(plan, cut, &rows, 0, &controller)?,
            prior,
        ))
    };
    let order = ["a", "b"];
    let reversed = ["b", "a"];
    let (m, t) = s.sample_manifest(s.number(unit, 4)?)?;
    let initial = register(m, order, None)?;
    let start =
        s.db.deposit_manifest(&s.db.snapshot("registered", Default::default())?)?;
    let request = run(initial, start, t, order, None)?;
    let observed = s.db.snapshot_id("observed", [start].into())?;
    let (after, first) = rounds::transfer(&s.db, observed, policy, &request, WORK)?;
    let prior = Some(first.events[0].id);
    let (m, t) = s.sample_manifest(s.number(unit, 8)?)?;
    let same = register(m, order, prior)?;
    let changed = register(m, reversed, prior)?;
    let cut =
        s.db.deposit_manifest(&s.db.snapshot("next", [after].into())?)?;
    let keep = run(same, cut, t, order, prior)?;
    let revise = run(changed, cut, t, reversed, prior)?;
    let current = s.db.snapshot_id("second reading", [cut].into())?;
    for (request, expected) in [(keep, false), (revise, true)] {
        let (_, trace) = rounds::transfer(&s.db, current, policy, &request, WORK)?;
        assert_eq!(trace.state, ResearchState::Stopped);
        assert!(
            matches!(trace.events[1].finding,ResearchResult::Adapted{exploratory,..} if exploratory==expected)
        );
    }
    Ok(())
}
