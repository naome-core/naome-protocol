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
    let id = recorded.events.last().unwrap().id;
    let sealed = db.snapshot_id("hand-off", [head].into())?;
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("peer.nao");
    let peer = Archive::open(&file)?;
    peer.merge_head(db, sealed)?;
    assert_eq!(peer.revisit(sealed, policy, id, budget)?, recorded);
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
        assert_eq!(cli::data(&caller.stdin(&args, &request)?)?, json!(recorded));
    }
    Ok((sealed, recorded))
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
