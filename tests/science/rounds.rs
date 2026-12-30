//! Replay an actual research transition as a second archive and as a separate CLI process.
use super::*;
use naome_protocol::investigation::{ResearchStep, ResearchTrace};

pub(super) fn transfer(
    db: &Archive,
    head: Id,
    policy: Id,
    step: &ResearchStep,
    budget: usize,
) -> Result<(Id, ResearchTrace)> {
    let recorded = db.investigate(head, policy, step, budget)?;
    if let ResearchStep::Consequence { notice, .. } | ResearchStep::Reverse { notice, .. } = step {
        assert!(recorded.is_open());
        assert_eq!(recorded.notices, [*notice].into());
    } else if matches!(step, ResearchStep::Consider { .. }) {
        assert!(!recorded.events.is_empty());
    } else {
        assert!(!recorded.is_open(), "{recorded:?}");
    }
    let id = recorded.recorded(step).unwrap().id;
    let sealed = db.snapshot_id("hand-off", [head].into())?;
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("peer.nao");
    let peer = Archive::open(&file)?;
    peer.merge_head(db, sealed)?;
    assert_eq!(peer.revisit(sealed, policy, id, budget)?, recorded);
    // Exercise every kind of issued result, including after relabeling.
    let mut copy = peer.read(sealed, id, "read")?;
    let grant = support::audit_grant(&peer)?;
    let reissued = peer.document(&copy, grant)?;
    copy.fields.remove("method");
    let relabeled = peer.document(&copy, grant)?;
    let broader = peer.snapshot_id("new grant", [sealed].into())?;
    for edited in [reissued, relabeled] {
        peer.read(broader, edited, "read")?;
        assert!(peer.read(broader, edited, "audit").is_err());
        assert!(peer.revisit(broader, policy, edited, budget).is_err());
    }
    drop(peer);
    #[cfg(feature = "cli")]
    {
        use support::cli;
        let local = cli::Cli(&file, directory.path());
        let policy = policy.to_string();
        let limit = budget.to_string();
        let inspect = [
            "science",
            "revisit",
            &sealed.to_string(),
            &policy,
            &id.to_string(),
            "--budget",
            &limit,
        ];
        assert_eq!(local.run(&inspect)?, json!(recorded));
        let peer = Archive::open_for_read(&file)?;
        let names = peer.references(Some(sealed), "read");
        let entry = names.compact("member", &id)?;
        let mut compact = inspect;
        compact[4] = entry.as_str().unwrap();
        assert!(compact[4].len() < inspect[4].len());
        let shown = cli::data(&local.local().args(compact).output()?)?;
        assert_eq!(shown, names.compact("ResearchTrace", &recorded)?);
        assert_eq!(names.expand("ResearchTrace", shown)?, json!(recorded));
        // Recreate the deposit in a file containing only the original cut.
        let copy = directory.path().join("copy.nao");
        Archive::open(&copy)?.merge_head(db, head)?;
        let caller = cli::Cli(&copy, directory.path());
        let args = [
            "science",
            "investigate",
            &head.to_string(),
            &policy,
            "-",
            "--budget",
            &limit,
        ];
        let request = serde_json::to_vec(step)?;
        let sent = cli::report(&caller.stdin(&args, &request)?)?;
        assert_eq!(sent["effect"], "deposited");
        assert_eq!(sent["data"], json!(recorded));
        let input = Archive::open_for_read(&copy)?;
        let selector = input.references(Some(head), "read");
        let short = serde_json::to_vec(&selector.compact("ResearchStep", step)?)?;
        assert!(short.len() < request.len());
        assert_eq!(
            selector.decode::<ResearchStep>("ResearchStep", &short)?,
            *step
        );
        drop(input);
        let compact = cli::data(&cli::pipe(caller.local().args(args), &short)?)?;
        let input = Archive::open_for_read(&copy)?;
        assert_eq!(
            input
                .references(None, "read")
                .expand("ResearchTrace", compact)?,
            json!(recorded)
        );
    }
    Ok((sealed, recorded))
}

/// A failed request and a successful open result are distinct. Neither
/// deposits the requested transition. Check both envelopes on the same input.
pub(super) fn blocked(
    db: &Archive,
    head: Id,
    policy: Id,
    step: &ResearchStep,
    budget: usize,
    expected: Option<naome_protocol::investigation::ResearchState>,
) -> Result<()> {
    let checked = db.investigate(head, policy, step, budget);
    assert_eq!(
        checked.as_ref().ok().map(|trace| &trace.state),
        expected.as_ref()
    );
    if let Ok(ref trace) = checked {
        assert!(trace.is_open() && trace.recorded(step).is_none())
    }
    #[cfg(feature = "cli")]
    {
        use support::cli;
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("independent.nao");
        let client = cli::Cli(&file, dir.path());
        let local = Archive::open(&file)?;
        local.merge_head(db, head)?;
        let before = local.snapshot_id("unchanged", [head].into())?;
        drop(local);
        let args = [
            "science",
            "investigate",
            &head.to_string(),
            &policy.to_string(),
            "-",
            "--budget",
            &budget.to_string(),
        ];
        let response = client.stdin(&args, &serde_json::to_vec(step)?)?;
        let envelope = match checked {
            Ok(trace) => {
                let frame = cli::report(&response)?;
                assert_eq!(frame["status"], "open");
                assert_eq!(frame["data"], json!(trace));
                frame
            }
            Err(_) => {
                let frame = cli::failure(&response)?;
                assert_ne!(frame["code"], "command_failed");
                frame
            }
        };
        assert_eq!(envelope["effect"], "none");
        assert_eq!(
            Archive::open(&file)?.snapshot_id("unchanged", [head].into())?,
            before
        );
    }
    Ok(())
}

/// Check a scientific receipt at both ends of a real archive exchange.
pub(super) fn exchange(db: &Archive, head: Id, q: &Query) -> Result<(Id, Receipt)> {
    let (id, receipt) = db.assess_and_deposit(head, q)?;
    assert!(db.replay_local_assessment(id)?.matches);
    let sealed = db.snapshot_id("hand-off", [head].into())?;
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("peer.nao");
    let peer = Archive::open(&file)?;
    peer.merge_head(db, sealed)?;
    assert!(peer.replay_assessment(&peer.head(sealed)?, id)?.matches);
    drop(peer);
    #[cfg(feature = "cli")]
    {
        use support::cli::{Cli, data};
        let reader = Cli(&file, directory.path());
        let replay = reader.run(&[
            "replay",
            &id.to_string(),
            "--head",
            &sealed.to_string(),
            "--require-match",
        ])?;
        assert_eq!(replay["matches"], true);
        let args = ["assess", &head.to_string(), "-"];
        // The serialized receipt and query are also the public CLI contract.
        let copy = directory.path().join("original.nao");
        Archive::open(&copy)?.merge_head(db, head)?;
        let answer = data(&Cli(&copy, directory.path()).stdin(&args, &serde_json::to_vec(q)?)?)?;
        assert_eq!(answer["receipt"], json!(receipt));
        assert_eq!(answer["id"], json!(id));
    }
    Ok((id, receipt))
}
