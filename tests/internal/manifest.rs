use super::{Standing, assess};
use crate::{
    profile::{Kind, PUBLIC, link},
    store::Archive,
    test_support as fixture,
    wire::Id,
};
use anyhow::Result;
use serde_json::json;

#[test]
fn bounded_reads_charge_the_original_size_before_decoding() -> Result<()> {
    use crate::store::{InventoryBudgetExceeded, ReadBudget};
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let data = public.to_string().repeat(64);
    let id = archive.blob(data.as_bytes(), public)?.id;
    let head = archive.snapshot_id("compressed", Default::default())?;
    let view = archive.inventory_reader(head)?;
    let full = PUBLIC.len() + data.len();
    let mut budget = ReadBudget::new(full);
    assert_eq!(view.resolve_bounded(id, &mut budget)?, data.as_bytes());
    assert_eq!(budget.remaining(), 0);

    // A truncated encoding cannot make an attempted read cheaper. If its
    // original length exceeds the allowance, do not attempt to decode it.
    archive
        .db
        .execute("UPDATE objects SET data=x'ff' WHERE id=?", [id])?;
    for (limit, exhausted) in [(full - 1, true), (full, false)] {
        let mut budget = ReadBudget::new(limit);
        let error = view.resolve_bounded(id, &mut budget).unwrap_err();
        assert_eq!(error.is::<InventoryBudgetExceeded>(), exhausted);
        assert_eq!(
            budget.remaining(),
            if exhausted { data.len() - 1 } else { 0 }
        );
    }
    Ok(())
}

#[test]
fn derived_rights_recheck_scoped_grants_with_the_same_byte_allowance() -> Result<()> {
    use crate::{
        profile::allows,
        store::{InventoryBudgetExceeded, ReadBudget, Selection},
    };
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let grant = br#"{"purposes":["read","audit"],"version":1}"#;
    let refusal = br#"{"purposes":[],"version":1}"#;
    let pair = |policy, a: &[u8], b: &[u8]| -> Result<_> {
        let acl = archive.blob(policy, public)?.id;
        Ok([archive.blob(a, acl)?.id, archive.blob(b, acl)?.id])
    };
    let shared = pair(grant, b"one", b"two")?;
    let blocked = pair(refusal, b"three", b"four")?;
    let head = archive.snapshot_id("distinct grants", Default::default())?;
    let full = archive.inventory_reader(head)?;
    let mut budget = ReadBudget::new(2 * grant.len());
    full.readable_bounded(shared[0], &mut budget)?;
    assert_eq!(budget.remaining(), grant.len());
    assert_eq!(full.derived_access(&shared, &mut budget, None)?, PUBLIC);
    assert_eq!(budget.remaining(), 0);

    // A denied transfer cannot discount another attempt on the same policy.
    let denied = |limit| full.derived_access(&blocked, &mut ReadBudget::new(limit), None);
    assert!(
        denied(2 * refusal.len() - 1)
            .unwrap_err()
            .is::<InventoryBudgetExceeded>()
    );
    assert!(!allows(&denied(2 * refusal.len())?, "read"));

    let dir = tempfile::tempdir()?;
    let file = dir.path().join("partial.nao");
    let first = shared[0];
    archive.extract(
        head,
        &file,
        &Selection::Except([first].into()),
        Default::default(),
    )?;
    let peer = Archive::open(file)?;
    peer.merge_points(&archive, head, [first].into(), Default::default())?;
    let partial = peer.inventory_reader(head)?;
    let mut budget = ReadBudget::new(2 * grant.len());
    partial.readable_bounded(first, &mut budget)?;
    assert!(!allows(
        &partial.derived_access(&[first], &mut budget, None)?,
        "read"
    ));
    assert_eq!(budget.remaining(), grant.len());
    Ok(())
}

#[test]
fn nested_delegation_checks_each_calibration_condition_against_its_source() -> Result<()> {
    use super::{ReceiptBranch, Status};

    let archive = Archive::memory()?;
    let case = fixture::seed(&archive)?;
    let query = &case.queries[2];
    let pro = fixture::notice(&archive, case.calibration, 10, 1)?;
    let con = fixture::notice(&archive, case.calibration, 80, 2)?;
    let measured = archive.snapshot("competing calibrations", [case.published].into())?;
    let (source, _) = archive.assess_and_deposit(measured.id()?, query)?;
    let delegate = |source| -> Result<super::Query> {
        fixture::sign(&archive, source, "transition-1", "assessor", 4)?;
        let relay = fixture::put(
            &archive,
            Kind::Argument,
            "bar-7",
            "transition-1",
            json!({"method":"delegated"}),
            vec![link("claim", query.target), link("receipt", source)],
        )?;
        Ok(super::Query {
            arguments: relay.into(),
            ..query.clone()
        })
    };
    let first = delegate(source)?;
    let issued = archive.snapshot("signed measurement", [measured.id()?].into())?;
    let (intermediate, mut report) = archive.assess_and_deposit(issued.id()?, &first)?;
    let second = delegate(intermediate)?;
    let latest = archive.snapshot("signed delegation", [issued.id()?].into())?;
    let (id, forwarded) = archive.assess_and_deposit(latest.id()?, &second)?;
    assert!(archive.replay_local_assessment(id)?.matches);
    assert_eq!(forwarded.result, Some(Standing::Contested));
    assert_eq!(forwarded.claim_standing(Some(pro))?, Standing::Supported);
    assert_eq!(forwarded.claim_standing(Some(con))?, Standing::Refuted);

    // Transposing the two case labels preserves the aggregate judgement.
    for branch in &mut report.branches {
        if let ReceiptBranch::Delegated { condition, .. } = branch {
            *condition = if *condition == pro { con } else { pro };
        }
    }
    assert_eq!(report.claim_standing(None)?, Standing::Contested);
    let mut altered = archive.read(&latest, intermediate, "read")?;
    altered
        .fields
        .insert("original_transcript".into(), serde_json::to_value(report)?);
    let relayed = delegate(archive.document(&altered, Id::blob(PUBLIC))?)?;
    let head = archive.snapshot_id("transposed conditions", [latest.id()?].into())?;
    let (id, rejected) = archive.assess_and_deposit(head, &relayed)?;
    assert_eq!(rejected.result, Some(Standing::Unresolved));
    assert!(
        rejected
            .checks
            .iter()
            .any(|check| check.test == "argument warrant"
                && check.status == Status::Unknown
                && check.basis.contains("recorded delegated cases differ")),
        "{:?}",
        rejected.checks
    );
    assert!(archive.replay_local_assessment(id)?.matches);
    Ok(())
}

#[test]
fn freshness_requires_canonical_manifest_bytes() -> Result<()> {
    for canonical in [false, true] {
        let archive = Archive::memory()?;
        let case = fixture::seed(&archive)?;
        let west = archive.snapshot("West", Default::default())?;
        let bytes = if canonical {
            west.manifest().bytes()?
        } else {
            serde_json::to_vec_pretty(west.manifest())?
        };
        let id = archive.blob(&bytes, Id::blob(PUBLIC))?.id;
        let witness = fixture::put(
            &archive,
            Kind::Occurrence,
            "West",
            "notice-horizon",
            json!({"time": 99}),
            vec![link("inventory", id)],
        )?;
        fixture::sign(&archive, witness, "notice-horizon", "horizon", 5)?;
        let head = archive.snapshot("authority review", Default::default())?;
        let mut query = case.queries[2].clone();
        query.current_at = Some(100);
        let new = assess(&archive, &head, &query)?;
        assert_eq!(new.horizon_complete, canonical);
        if canonical {
            assert_eq!(new.result, Some(Standing::Supported));
        } else {
            assert_eq!(new.result, Some(Standing::Unresolved));
            assert!(
                new.obligations()
                    .contains("required notice authority unavailable or stale: West")
            );
        }
    }
    Ok(())
}

#[test]
fn reassessment_distinguishes_missing_freshness_by_authority() -> Result<()> {
    let archive = Archive::memory()?;
    let seed = fixture::seed(&archive)?;
    let mut query = seed.queries[2].clone();
    let mut policy = archive.read(&archive.head(seed.s0)?, query.policy, "read")?;
    policy
        .fields
        .insert("required_sources".into(), json!(["West", "East"]));
    query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    query.current_at = Some(100);
    let attest_inventory = |issuer, time| -> Result<()> {
        let head = archive.snapshot(issuer, Default::default())?;
        let id = archive.deposit_manifest(&head)?;
        let witness = fixture::put(
            &archive,
            Kind::Occurrence,
            issuer,
            "notice-horizon",
            json!({"time": time}),
            vec![link("inventory", id)],
        )?;
        fixture::sign(&archive, witness, "notice-horizon", "horizon", 5)?;
        Ok(())
    };
    let empty = archive.snapshot_id("neither issuer", Default::default())?;
    let (both_missing, receipt) = archive.assess_and_deposit(empty, &query)?;
    let missing: std::collections::BTreeSet<_> = receipt
        .open_tasks
        .keys()
        .filter_map(|task| task.authority.as_deref())
        .collect();
    assert_eq!(missing, ["West", "East"].into());
    attest_inventory("East", 99)?;
    let first = archive.snapshot_id("first", Default::default())?;
    let initial = archive.reassess(first, both_missing, &[], None)?;
    assert!(initial.new_open_tasks.is_empty());
    assert_eq!(initial.cleared_open_tasks.len(), 1);
    assert_eq!(
        initial
            .cleared_open_tasks
            .keys()
            .next()
            .unwrap()
            .authority
            .as_deref(),
        Some("East")
    );
    let previous = initial.id;
    attest_inventory("West", 199)?;
    let later = archive.snapshot_id("later", [first].into())?;
    let update = archive.reassess(later, previous, &[], Some(200))?;
    assert!(!update.receipt.horizon_complete);
    for (tasks, issuer) in [
        (&update.cleared_open_tasks, "West"),
        (&update.new_open_tasks, "East"),
    ] {
        assert_eq!(tasks.len(), 1);
        let key = serde_json::to_value(tasks.keys().next().unwrap())?;
        assert_eq!(key["authority"], issuer);
    }
    assert!(archive.replay_local_assessment(previous)?.matches);
    assert!(archive.replay_local_assessment(update.id)?.matches);
    Ok(())
}

#[test]
fn fresh_inventory_requires_a_surviving_attestation_and_occurrence() -> Result<()> {
    let archive = Archive::memory()?;
    let seed = fixture::seed(&archive)?;
    let mut query = seed.queries[2].clone();
    let mut policy = archive.read(&archive.head(seed.s0)?, query.policy, "read")?;
    policy.fields.get_mut("keys").unwrap()["notice"] = json!([fixture::public_key(9)]);
    policy.fields.get_mut("keys").unwrap()["horizon"] =
        json!([fixture::public_key(5), fixture::public_key(6)]);
    query.policy = archive.document(&policy, Id::blob(PUBLIC))?;
    query.current_at = Some(100);
    let scope = "notice-horizon";
    let witness = |time| -> Result<Id> {
        let west = archive.snapshot("West", Default::default())?;
        fixture::put(
            &archive,
            Kind::Occurrence,
            "West",
            scope,
            json!({"time":time}),
            vec![link("inventory", archive.deposit_manifest(&west)?)],
        )
    };
    let retire = |id| -> Result<(Id, Id)> {
        let notice = fixture::put(
            &archive,
            Kind::Notice,
            "West",
            scope,
            json!({"action":"withdraw","reason":"Authority corrected its inventory"}),
            vec![link("target", id)],
        )?;
        let signature = fixture::sign(&archive, notice, scope, "notice", 9)?;
        Ok((notice, signature))
    };
    let first = witness(98)?;
    let sig = fixture::sign(&archive, first, scope, "horizon", 5)?;
    let alternative = fixture::sign(&archive, first, scope, "horizon", 6)?;
    let (signature_withdrawal, _) = retire(sig)?;
    let head = archive.snapshot_id("surviving attestation", Default::default())?;
    let (historical, receipt) = archive.assess_and_deposit(head, &query)?;
    assert!(receipt.horizon_complete);
    assert!(
        receipt.checks.iter().any(|check| {
            check.test == "notice freshness" && check.inputs.contains(&alternative)
        })
    );
    let (withdrawal, notice_signature) = retire(first)?;
    let head = archive.snapshot_id("inventory withdrawn", [head].into())?;
    let mut required = query.clone();
    required.required_notices = vec![withdrawal];
    for query in [&query, &required] {
        let (id, receipt) = archive.assess_and_deposit(head, query)?;
        assert!(!receipt.horizon_complete);
        assert!(receipt.applicable_notices.contains(&withdrawal));
        assert!(
            [first, withdrawal, notice_signature]
                .into_iter()
                .all(|id| receipt.dependencies.contains(&id))
        );
        assert!(receipt.open_tasks.keys().any(|task| {
            task.code == "notice-freshness" && task.authority.as_deref() == Some("West")
        }));
        assert!(
            !receipt
                .obligations()
                .contains("required notice applicability unknown")
        );
        assert!(archive.replay_local_assessment(id)?.matches);
    }
    fixture::sign(&archive, witness(99)?, scope, "horizon", 5)?;
    let head = archive.snapshot_id("inventory reissued", [head].into())?;
    assert!(archive.assess_and_deposit(head, &query)?.1.horizon_complete);
    assert!(archive.replay_local_assessment(historical)?.matches);
    let manifest = archive.read(head, first, "read")?.one("inventory")?;
    let (manifest_withdrawal, _) = retire(manifest)?;
    required.required_notices = vec![withdrawal, signature_withdrawal, manifest_withdrawal];
    let enclosed = archive.snapshot("reissued with required notices", [head].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&archive, enclosed.id()?)?;
    let (id, receipt) = peer.assess_and_deposit(enclosed.id()?, &required)?;
    assert!(receipt.horizon_complete);
    assert_eq!(receipt.result, Some(Standing::Supported));
    assert_eq!(
        receipt.applicable_notices,
        required.required_notices.iter().copied().collect()
    );
    assert!(
        [first, sig, manifest, notice_signature]
            .into_iter()
            .all(|id| receipt.dependencies.contains(&id))
    );
    assert!(receipt.open_tasks.is_empty());
    assert!(peer.replay_local_assessment(id)?.matches);
    Ok(())
}

#[test]
fn targeted_notice_lookup_keeps_declared_edge_order() -> Result<()> {
    let archive = Archive::memory()?;
    let put_notice = |reason, inputs| {
        fixture::put(
            &archive,
            Kind::Notice,
            "Field study",
            "Survey register",
            json!({"action":"withdraw","reason":reason}),
            inputs,
        )
    };
    let relevant = [
        Id::blob(b"first observation"),
        Id::blob(b"second observation"),
    ];
    for sequence in 0_u64..32 {
        put_notice(
            "Unrelated reading",
            vec![link("target", Id::blob(&sequence.to_le_bytes()))],
        )?;
    }
    let notice = put_notice(
        "Two readings on different sheets",
        vec![
            link("target", relevant[1]),
            link("target", relevant[0]),
            crate::profile::qualified_link("target", "another sheet", relevant[1]),
        ],
    )?;
    let head = archive.snapshot("notice index", Default::default())?;
    let index = super::ReadInventory::load(&archive, &head, false, |_, _| {})?;
    let document = archive.read(&head, notice, "read")?;
    assert_eq!(
        index.matching_notices(&relevant).collect::<Vec<_>>(),
        [(
            notice,
            &document,
            vec![relevant[1], relevant[0], relevant[1]]
        )]
    );
    assert_eq!(
        index.matching_notices(&[relevant[1]]).collect::<Vec<_>>(),
        [(notice, &document, vec![relevant[1], relevant[1]])]
    );
    assert_eq!(index.notices.len(), 33);
    Ok(())
}

#[test]
fn impact_at_a_head_reads_only_the_needed_inventory_pages() -> Result<()> {
    let archive = Archive::memory()?;
    archive.db.set_prepared_statement_cache_capacity(128);
    let public = Id::blob(PUBLIC);
    for value in 0..2048_u32 {
        archive.blob(&value.to_le_bytes(), public)?;
    }
    let claim = fixture::put(&archive, Kind::Claim, "sample", "review", json!({}), vec![])?;
    let notice = fixture::put(
        &archive,
        Kind::Notice,
        "sample",
        "review",
        json!({"action":"withdraw"}),
        vec![link("target", claim)],
    )?;
    let head = archive
        .snapshot("impact review", Default::default())?
        .id()?;
    // Count calls to the archive's page backing store, including repeated reads.
    let page_reads = || -> Result<i32> {
        Ok(archive
            .db
            .prepare_cached("SELECT data FROM custody_pages WHERE id=? AND length(data)<=?")?
            .reset_status(rusqlite::StatementStatus::Run))
    };
    page_reads()?;
    let materialized = archive.impact(&archive.head(head)?, notice, 1, None)?;
    let full_reads = page_reads()?;
    let paged = archive.impact(head, notice, 1, None)?;
    let bounded_reads = page_reads()?;
    eprintln!("Impact inventory page reads: {bounded_reads} paged, {full_reads} materialized");
    assert_eq!(materialized, paged);
    assert!(paged.unscanned.is_some());
    assert!(
        bounded_reads > 0 && bounded_reads < full_reads,
        "bounded {bounded_reads}, materialized {full_reads}"
    );
    Ok(())
}
