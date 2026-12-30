//! These public operations do not ask for a workflow certificate.
use super::*;

#[test]
fn ordinary_calculation_does_not_consume_a_research_adoption_grant() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let rule = s.above(qty, unit, 3)?;
    let measure = s.number(unit, 4)?;
    let policy = s.policy(None)?;
    let pin = s.db.snapshot_id("prior", Default::default())?;
    let mut local = s.db.read(pin, policy, "read")?;
    local
        .inputs
        .push(named("adopt-trial", "archive shelf", measure));
    let custom = s.db.document(&local, s.access)?;
    let q = s.query(rule, measure, custom)?;
    let head = s.db.snapshot_id("local vocabulary", [pin].into())?;
    let reference = s.db.compute(head, policy, measure, None, 1000)?;
    let (id, receipt) = s.db.assess_and_deposit(head, &q)?;
    assert_eq!(receipt.result, Some(Standing::Supported));
    let sealed = s.db.snapshot_id("judgment", [head].into())?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("peer.nao");
    let peer = Archive::open(&file)?;
    peer.merge_head(&s.db, head)?;
    peer.merge_head(&s.db, sealed)?;
    for db in [&s.db, &peer] {
        assert_eq!(db.compute(head, custom, measure, None, 1000)?, reference);
        assert!(db.replay_assessment(&db.head(sealed)?, id)?.matches);
    }
    #[cfg(feature = "cli")]
    {
        let client = support::cli::Cli(&file, dir.path());
        assert_eq!(
            client.run(&[
                "science",
                "compute",
                &head.to_string(),
                &custom.to_string(),
                &measure.to_string(),
                "--budget",
                "1000"
            ])?,
            json!(reference)
        );
        let assessed = client.stdin(
            &["assess", &head.to_string(), "-"],
            &serde_json::to_vec(&q)?,
        )?;
        assert_eq!(support::cli::data(&assessed)?["receipt"], json!(receipt));
        client.run(&[
            "replay",
            &id.to_string(),
            "--head",
            &sealed.to_string(),
            "--require-match",
        ])?;
    }
    Ok(())
}

#[test]
fn an_unregistered_field_study_can_branch_reinterpret_and_compute_on_its_own_terms() -> Result<()> {
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let adjust = s.program(
        &[("context", qty), ("trigger", qty)],
        json!({"type":"method","steps":[{"op":"input","name":"context"},
            {"op":"input","name":"trigger"},{"op":"add","left":0,"right":1}]}),
        vec![link("result-type", qty)],
    )?;
    let test = s.above(qty, unit, 5)?;
    let policy = s.notice_policy(None)?;
    let declined = s.policy(Some(adjust))?;
    let x = s.number(unit, 4)?;
    let adjusted = s.derive(adjust, &[("context", x), ("trigger", s.number(unit, 2)?)])?;
    let initial = s.put(Kind::Question, json!({"objective":"count strata"}), vec![])?;
    let mut branches = Vec::new();
    for reading in ["layers", "depositional episodes"] {
        let q = s.put(
            Kind::Question,
            json!({"objective":{"facet":reading},
                "revision_reason":{"source":"field notes"},"trial":{"previous":[1,null]}}),
            vec![link("revised-from", initial), link("revision-evidence", x)],
        )?;
        let note = s.put(
            Kind::Plan,
            json!({"limits":"unknown","frozen":"permafrost",
            "use_range":[1,7],"reassess_when":["thaw"],"stop":false}),
            vec![
                link("question", q),
                named("trigger", "field observation", x),
                link("strategy", adjust),
            ],
        )?;
        let choice = s.put(
            Kind::Decision,
            json!({"method":"field notes",
            "request":{"step":"choose"},"finding":{"result":"assigned","reading":reading}}),
            vec![
                link("question", q),
                link("plan", note),
                link("contribution", adjusted),
            ],
        )?;
        branches.push((q, note, choice));
    }
    let raw = s.query(test, x, policy)?;
    let corrected = s.query(test, adjusted, policy)?;
    let head = s.db.snapshot_id("fieldwork", Default::default())?;
    let reference = s.db.compute(head, policy, adjusted, None, 1000)?;
    rejects(
        s.db.compute(head, declined, adjusted, None, 1000),
        Problem::Unadmitted(adjust),
    )?;
    checked(&s.db, head, &raw, Standing::Refuted)?;
    let (receipt, result) = s.db.assess_and_deposit(head, &corrected)?;
    assert_eq!(result.result, Some(Standing::Supported));
    let notice = s.withdraw(adjust, "unjustified adjustment")?;
    support::fixture::sign(&s.db, notice, SCOPE, "notice", 10)?;
    let later = s.db.snapshot_id("reappraisal", [head].into())?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("field.nao");
    let peer = Archive::open(&file)?;
    peer.merge_head(&s.db, head)?;
    peer.merge_head(&s.db, later)?;
    for db in [&s.db, &peer] {
        assert_eq!(db.compute(head, policy, adjusted, None, 1000)?, reference);
        assert!(db.replay_assessment(&db.head(later)?, receipt)?.matches);
        checked(db, later, &corrected, Standing::Unresolved)?;
        checked(db, later, &raw, Standing::Refuted)?;
    }
    for (q, note, choice) in branches {
        let navigation = peer.question(head, q, 1000, None)?;
        assert!(!navigation.limited_coverage);
        assert!(navigation.records.iter().any(|r| r.id == note));
        let original = s.db.read(head, choice, "read")?;
        assert_eq!(peer.read(head, choice, "read")?, original);
        #[cfg(feature = "cli")]
        {
            let client = support::cli::Cli(&file, dir.path());
            assert_eq!(
                client.run(&["show", &head.to_string(), &choice.to_string()])?,
                json!(original)
            );
            assert_eq!(
                client.run(&[
                    "question",
                    &q.to_string(),
                    "--head",
                    &head.to_string(),
                    "--budget",
                    "1000"
                ])?,
                json!(navigation)
            );
        }
    }
    #[cfg(feature = "cli")]
    {
        let client = support::cli::Cli(&file, dir.path());
        assert_eq!(
            client.run(&[
                "science",
                "compute",
                &head.to_string(),
                &policy.to_string(),
                &adjusted.to_string(),
                "--budget",
                "1000"
            ])?,
            json!(reference)
        );
        client.run(&[
            "replay",
            &receipt.to_string(),
            "--head",
            &later.to_string(),
            "--require-match",
        ])?;
    }
    Ok(())
}
