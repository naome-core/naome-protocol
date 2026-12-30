use super::*;
use naome_protocol::{
    investigation::{ResearchResult, ResearchState, ResearchStep, ResearchTrace},
    science::Permissions,
};
use support::fixture::{public_key, sign};

const RUN: usize = 10_000;

fn plan(s: &Study, root: Id, operations: usize, bytes: usize) -> Result<Id> {
    s.put(
        Kind::Plan,
        json!({"operations":operations, "read_bytes":bytes}),
        vec![link("calculation", root)],
    )
}

fn part(plan: Id, part: Id, inputs: &[Id]) -> ResearchStep {
    ResearchStep::Compute {
        plan,
        part,
        contributions: inputs.iter().copied().collect(),
    }
}

fn last(trace: &ResearchTrace, finished: bool) -> (Id, &Calculation, usize) {
    let last = trace.events.last().unwrap();
    let ResearchResult::Computed {
        calculation,
        read_bytes,
        complete,
    } = &last.finding
    else {
        panic!()
    };
    assert_eq!(*complete, finished);
    (last.id, calculation, *read_bytes)
}

#[test]
fn two_checkpoints_resume_in_a_third_archive_without_trusting_the_partials() -> Result<()> {
    let mut s = Study::new()?;
    let qty = s.count()?;
    let unit = s.unit(qty, [1, 1])?;
    let digit = s.digit(qty, unit)?;
    let add = s.binary("add", qty, qty, qty)?;
    let reading = |text: &[u8]| {
        let source = s.db.blob(text, s.access)?.id;
        s.put(
            Kind::Occurrence,
            json!({"byte_range":[2,3]}),
            vec![link("interpret", digit), link("source-input", source)],
        )
    };
    let x = reading(b"a=1")?;
    let sum = |a, b| s.derive(add, &[("a", a), ("b", b)]);
    let a = sum(x, reading(b"b=2")?)?;
    let b = sum(reading(b"c=3")?, reading(b"d=4")?)?;
    let root = sum(a, b)?;
    let contract = plan(&s, root, 1000, 1024)?;
    let alternative = plan(&s, root, 1500, 1024)?;
    let policy = s.receive(Default::default(), json!({"notice":[public_key(9)]}))?;
    let peer = s.grants(Permissions::default())?;
    let declined = s.policy(Some(digit))?;
    let alpha = s.policy(None)?;
    let head = s.db.snapshot_id("data", Default::default())?;
    let single = s.db.compute(head, policy, root, None, RUN)?;
    assert_eq!(json!(single.value)["value"], json!([10, 1]));
    let lab = Archive::memory()?;
    lab.merge_head(&s.db, head)?;
    let (ha, one) = rounds::transfer(&s.db, head, alpha, &part(contract, a, &[]), RUN)?;
    let (ia, ca, ra) = last(&one, false);
    let (hb, two) = rounds::transfer(&lab, head, peer, &part(contract, b, &[]), RUN)?;
    let (ib, cb, rb) = last(&two, false);
    assert_eq!(json!(ca.value)["value"], json!([3, 1]));
    assert_eq!(json!(cb.value)["value"], json!([7, 1]));
    assert_eq!(ca.source_reads.len() + cb.source_reads.len(), 4);
    let db = Archive::memory()?;
    db.merge_head(&s.db, ha)?;
    assert_eq!(db.revisit(ha, policy, ia, RUN)?, one);
    let resume = part(contract, root, &[ia, ib]);
    assert_eq!(
        db.investigate(ha, policy, &resume, RUN)?.state,
        ResearchState::NeedEvidence
    );
    db.merge_head(&lab, hb)?;
    let both = db.snapshot_id("both laboratories", [ha, hb].into())?;
    assert_eq!(
        db.investigate(both, policy, &part(contract, root, &[ia]), RUN)?
            .state,
        ResearchState::NeedEvidence
    );
    assert!(
        db.investigate(both, policy, &part(alternative, root, &[ia, ib]), RUN)
            .is_err()
    );
    rounds::blocked(
        &db,
        both,
        policy,
        &part(contract, root, &[ia]),
        RUN,
        Some(ResearchState::NeedEvidence),
    )?;
    rounds::blocked(&db, both, declined, &resume, RUN, None)?;
    assert!(db.investigate(both, policy, &resume, 10).is_err());
    let (result, complete) = rounds::transfer(&db, both, policy, &resume, RUN)?;
    assert_eq!(db.investigate(both, policy, &resume, RUN)?, complete);
    let (id, combined, total) = last(&complete, true);
    assert_eq!(complete.events.len(), 3);
    assert_eq!(combined.value, single.value);
    assert_eq!(combined.derivations, single.derivations);
    assert!(combined.operations > ca.operations + cb.operations);
    assert_eq!(total, ra + rb);
    assert!(total >= 12 && combined.source_reads.is_empty());
    assert_eq!(db.revisit(result, peer, id, RUN)?, complete);
    // Determine the exact issuance boundary independently through the public
    // API. The final step alone is cheaper than verifying its predecessors.
    let other = Archive::memory()?;
    other.merge_head(&db, both)?;
    let (mut low, mut high) = (0, RUN);
    while high - low > 1 {
        let n = low + (high - low) / 2;
        match other.investigate(both, policy, &resume, n) {
            Ok(trace) => {
                assert_eq!(trace.state, ResearchState::Continue);
                high = n;
            }
            Err(error) => {
                assert_eq!(error.downcast::<Problem>()?, Problem::Budget);
                low = n;
            }
        }
    }
    let at_limit = other.investigate(both, policy, &resume, high)?;
    let exact = last(&at_limit, true).0;
    let cut = other.snapshot_id("exact", [both].into())?;
    assert_eq!(other.revisit(cut, peer, exact, RUN)?, at_limit);
    let mut underreported = other.read(cut, exact, "read")?;
    underreported.fields.insert("budget".into(), json!(low));
    let under = other.document(&underreported, s.access)?;
    let rejected = other.snapshot_id("understated work", [cut].into())?;
    assert_eq!(
        other
            .revisit(rejected, peer, under, RUN)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Budget
    );
    let repeated = db.investigate(both, peer, &part(contract, a, &[]), RUN)?;
    let duplicate = part(contract, root, &[ia, ib, last(&repeated, false).0]);
    let mut forged = db.read(result, ia, "read")?;
    forged.fields.get_mut("finding").unwrap()["calculation"]["value"]["value"] = json!([8, 1]);
    let bad_value = db.document(&forged, s.access)?;
    forged = db.read(result, ia, "read")?;
    forged.fields.get_mut("finding").unwrap()["read_bytes"] = json!(0);
    let bad_meter = db.document(&forged, s.access)?;
    let challenged = db.snapshot_id("independent checks", [result].into())?;
    assert!(db.investigate(challenged, policy, &duplicate, RUN).is_err());
    for falsified in [bad_value, bad_meter] {
        assert!(
            db.investigate(
                challenged,
                policy,
                &part(contract, root, &[falsified, ib]),
                RUN
            )
            .is_err()
        );
    }
    let notice = s.withdraw(x, "the calibration changed")?;
    sign(&s.db, notice, SCOPE, "notice", 9)?;
    let challenged_a = s.db.snapshot_id("recalibrate", [ha].into())?;
    db.merge_head(&s.db, challenged_a)?;
    let now = db.snapshot_id("latest", [challenged, challenged_a].into())?;
    assert_eq!(db.revisit(now, policy, id, RUN)?.notices, [notice].into());
    assert_eq!(db.revisit(result, policy, id, RUN)?, complete);
    db.withdraw(Id::blob(b"a=1"))?;
    assert_eq!(
        db.revisit(result, policy, id, RUN)?.state,
        ResearchState::NeedEvidence
    );
    Ok(())
}

fn join(
    s: &Study,
    root: Id,
    parts: [Id; 2],
    policy: Id,
    operations: usize,
    bytes: usize,
) -> Result<ResearchTrace> {
    let contract = plan(s, root, operations, bytes)?;
    let head = s.db.snapshot_id("batch", Default::default())?;
    let compute = |input| -> Result<_> {
        Ok(last(
            &s.db
                .investigate(head, policy, &part(contract, input, &[]), RUN)?,
            false,
        )
        .0)
    };
    let receipts = [compute(parts[0])?, compute(parts[1])?];
    let resumed = s.db.snapshot_id("resume", [head].into())?;
    s.db.investigate(resumed, policy, &part(contract, root, &receipts), RUN)
}

#[test]
fn no_split_resets_the_contract_or_the_recipients_machine_allowance() -> Result<()> {
    let mut s = Study::new()?;
    let qty = s.count()?;
    let unit = s.unit(qty, [1, 1])?;
    let digit = s.digit(qty, unit)?;
    let add = s.binary("add", qty, qty, qty)?;
    let (initialize, step, stop) = s.counter(qty, unit, 3)?;
    let machine = s.interpreter(qty, initialize, step, stop)?;
    let run = |n: &[u8]| {
        let source = s.db.blob(n, s.access)?.id;
        let x = s.put(
            Kind::Occurrence,
            json!({}),
            vec![link("interpret", digit), link("source-input", source)],
        )?;
        s.derive(machine, &[("x", x)])
    };
    let a = run(b"1")?;
    let b = run(b"2")?;
    let root = s.derive(add, &[("a", a), ("b", b)])?;
    let admit = |transitions| {
        s.grants(Permissions {
            machines: vec![(machine, transitions)],
            ..Default::default()
        })
    };
    let exact = admit(5)?;
    let less = admit(4)?;
    let perform = |policy, ops, bytes| join(&s, root, [a, b], policy, ops, bytes);
    let ok = perform(exact, 1000, 2000)?;
    let (_, calculation, bytes) = last(&ok, true);
    let ops = calculation.operations;
    assert_eq!(json!(calculation.value)["value"], json!([8, 1]));
    assert_eq!(calculation.machines[&machine].transitions, 5);
    assert_eq!(calculation.machines[&machine].calls, 2);
    let extra = admit(6)?;
    let pin = s.db.snapshot_id("replay", Default::default())?;
    assert_eq!(s.db.revisit(pin, extra, last(&ok, true).0, RUN)?, ok);
    assert!(s.db.revisit(pin, less, last(&ok, true).0, RUN).is_err());
    assert!(ops > 0 && bytes >= 2);
    assert_eq!(last(&perform(exact, ops, bytes)?, true).1, calculation);
    assert_eq!(
        perform(exact, ops - 1, bytes)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Budget
    );
    assert_eq!(
        perform(exact, ops, bytes - 1)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Budget
    );
    assert_eq!(
        perform(less, ops, bytes)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::MachineLimit(machine)
    );
    Ok(())
}

#[test]
fn portable_fuel_and_the_tightest_definition_profile_follow_the_partial_result() -> Result<()> {
    use naome_protocol::science::WasmGrant;
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let add = s.binary("add", qty, qty, qty)?;
    let bytes = [1i64.to_le_bytes(), 1i64.to_le_bytes()].concat();
    let module = s.returning(&[("x", qty)], Some(qty), &bytes, "")?;
    let x = s.number(unit, 1)?;
    let y = s.number(unit, 2)?;
    let a = s.derive(module, &[("x", x)])?;
    let b = s.derive(module, &[("x", y)])?;
    let root = s.derive(add, &[("a", a), ("b", b)])?;
    let approve = |fuel| {
        s.grants(Permissions {
            wasm: vec![(module, WasmGrant { fuel, pages: 2 })],
            ..Default::default()
        })
    };
    let generous = approve(10_000)?;
    let head = s.db.snapshot_id("module", Default::default())?;
    let single = s.db.compute(head, generous, root, None, RUN)?;
    let needed = single.wasm[&module].fuel;
    let exact = approve(needed)?;
    let less = approve(needed - 1)?;
    let checked = join(&s, root, [a, b], exact, 1000, 1024)?;
    let (_, combined, _) = last(&checked, true);
    assert_eq!(combined.value, single.value);
    assert_eq!(combined.wasm[&module].fuel, needed);
    assert_eq!(combined.wasm[&module].calls, 2);
    // Each producer has a different ceiling. A consumer reproduces the actual
    // charges against its own budget and preserves all three original grants.
    let contract = plan(&s, root, 1000, 1024)?;
    let issued = s.db.snapshot_id("issued", Default::default())?;
    assert_eq!(
        s.db.revisit(issued, generous, last(&checked, true).0, RUN)?,
        checked
    );
    let issue = |policy, input| -> Result<_> {
        Ok(last(
            &s.db
                .investigate(issued, policy, &part(contract, input, &[]), RUN)?,
            false,
        )
        .0)
    };
    let issued_a = issue(generous, a)?;
    let issued_b = issue(exact, b)?;
    let joined = s.db.snapshot_id("mixed limits", [issued].into())?;
    let request = part(contract, root, &[issued_a, issued_b]);
    let (after, bounded) = rounds::transfer(&s.db, joined, exact, &request, RUN)?;
    assert_eq!(last(&bounded, true).1, combined);
    assert_eq!(
        s.db.revisit(after, generous, last(&bounded, true).0, RUN)?,
        bounded
    );
    assert_eq!(
        s.db.investigate(joined, less, &request, RUN)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::ModuleLimit(module)
    );
    let mut altered = s.db.read(joined, issued_a, "read")?;
    altered.fields.get_mut("finding").unwrap()["calculation"]["wasm"][module.to_string()]["limit"]
        ["fuel"] = json!(needed);
    let altered_id = s.db.document(&altered, s.access)?;
    let another = s.db.snapshot_id("wrong allowance", [after].into())?;
    assert!(s.db.revisit(another, exact, altered_id, RUN).is_err());
    assert_eq!(
        join(&s, root, [a, b], less, 1000, 1024)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::ModuleLimit(module)
    );
    // Both intermediate values fit alone. Their parent has no profile of its own.
    for (steps, nodes, error) in [(12, 100, Problem::Budget), (100, 4, Problem::Limit)] {
        let profile = s.define(
            json!({"type":"resources","operations":steps,"result_nodes":nodes}),
            vec![],
        )?;
        let identity = s.program(
            &[("x", qty)],
            json!({"type":"method","steps":[{"op":"input","name":"x"}]}),
            vec![link("resources", profile), link("result-type", qty)],
        )?;
        let a = s.derive(identity, &[("x", x)])?;
        let b = s.derive(identity, &[("x", y)])?;
        let root = s.derive(add, &[("a", a), ("b", b)])?;
        let policy = s.policy(None)?;
        let original = s.db.snapshot_id("individual", Default::default())?;
        for input in [a, b] {
            s.db.compute(original, policy, input, None, RUN)?;
        }
        assert_eq!(
            join(&s, root, [a, b], policy, 1000, 1024)
                .unwrap_err()
                .downcast::<Problem>()?,
            error
        );
    }
    Ok(())
}
