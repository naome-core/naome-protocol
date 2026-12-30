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
