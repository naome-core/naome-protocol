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
    assert!(!recorded.is_open(), "{recorded:?}");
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
