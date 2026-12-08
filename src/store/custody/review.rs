//! Root-scoped dependency routing. Scientific adjudication requires its own profile and evidence.
use super::*;
use crate::evaluation::{correction::Notice, dependency_correction::DependencyCorrection};
use std::collections::VecDeque;

#[derive(Serialize, Deserialize)]
pub struct Federation {
    pub heads: BTreeSet<Id>,
}
impl Federation {
    pub fn new(heads: BTreeSet<Id>) -> Result<Self> {
        ensure!((1..=64).contains(&heads.len()), "invalid federation size");
        Ok(Self { heads })
    }
    pub fn id(&self) -> Result<Id> {
        Ok(Id::blob(&serde_json::to_vec(self)?))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "standing", rename_all = "snake_case")]
pub enum ReviewOutcome {
    Outside,
    Review,
    Open { reason: ReviewOpenReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOpenReason {
    MissingPinnedSource,
    IncompleteCoverage,
    WithdrawnMember,
    TargetOutsideView,
    BudgetExhausted,
    UnresolvedDependency,
    InventoryUnavailable,
}

impl std::fmt::Display for ReviewOpenReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingPinnedSource => "missing pinned source",
            Self::IncompleteCoverage => "restricted, opaque or incomplete coverage",
            Self::WithdrawnMember => "withdrawn member in the selected inventory",
            Self::TargetOutsideView => "target outside the selected view",
            Self::BudgetExhausted => "review budget exhausted",
            Self::UnresolvedDependency => "unresolved declared dependency",
            Self::InventoryUnavailable => "inventory unavailable",
        })
    }
}
impl std::error::Error for ReviewOpenReason {}

#[derive(Serialize)]
pub struct Review {
    pub correction_search: bool,
    pub notices: BTreeSet<Id>,
    pub view: Id,
    pub heads: BTreeSet<Id>,
    pub evaluator: &'static str,
    pub target: Id,
    pub budget: usize,
    #[serde(flatten)]
    pub outcome: ReviewOutcome,
    pub dependents: BTreeSet<Id>,
    pub io: PageIo,
}

impl Archive {
    pub(super) fn check_withdrawals(
        &self,
        h: &Head,
        tree: &mut Tree<'_>,
        budget: usize,
    ) -> Result<usize> {
        // Custody is live: a pinned inventory alone does not prove continued availability.
        let sql = "SELECT object FROM custody_withdrawal_log WHERE serial>coalesce((SELECT serial FROM custody_grant_checks WHERE head=?1),0) ORDER BY serial LIMIT ?2";
        let mut statement = self.db.prepare_cached(sql)?;
        let mut rows = statement.query(params![
            h.manifest()?.id()?.to_string(),
            budget.saturating_add(1).min(i64::MAX as usize) as i64
        ])?;
        let mut checked = 0;
        while let Some(row) = rows.next()? {
            checked += 1;
            let id: Id = row.get::<_, String>(0)?.parse()?;
            ensure!(checked <= budget, ReviewOpenReason::BudgetExhausted);
            ensure!(
                tree.get(h.tree, &object(id))?.is_none(),
                ReviewOpenReason::WithdrawnMember
            );
        }
        Ok(budget - checked)
    }
}
impl Federation {
    /// The caller supplies the custody archive for each pinned head (these can be separate files).
    pub fn review(&self, stores: &[(&Archive, Id)], target: Id, budget: usize) -> Result<Review> {
        self.trace(stores, target, budget, false)
    }
    /// Find candidate correction notices for a target and its declared transitive premises.
    pub fn corrections(
        &self,
        stores: &[(&Archive, Id)],
        target: Id,
        budget: usize,
    ) -> Result<Review> {
        self.trace(stores, target, budget, true)
    }
    fn trace(
        &self,
        stores: &[(&Archive, Id)],
        target: Id,
        budget: usize,
        corrections: bool,
    ) -> Result<Review> {
        ensure!((1..=100_000).contains(&budget), "invalid review budget");
        let mut notices = BTreeSet::new();
        let mut dependents = BTreeSet::new();
        ensure!(stores.len() <= 64, "too many sources");
        let mut ordered = stores.to_vec();
        ordered.sort_by_key(|(_, id)| *id);
        let stores = ordered.as_slice();
        // Acquire one SQLite read transaction per distinct connection. A vector of pinned local cuts
        // is meaningful across independent labs; a simultaneous distributed wall clock is unnecessary.
        let mut guards = Vec::new();
        for &(archive, _) in stores {
            if archive.db.is_autocommit() {
                guards.push(archive.db.unchecked_transaction()?);
            }
        }
        let mut inventories = Vec::new();
        let result = (|| -> Result<()> {
            ensure!(
                (1..=64).contains(&self.heads.len())
                    && stores.len() == self.heads.len()
                    && stores.iter().map(|(_, id)| *id).collect::<BTreeSet<_>>() == self.heads,
                ReviewOpenReason::MissingPinnedSource
            );

            let mut remaining = budget;
            let mut present = false;
            let mut unresolved = BTreeSet::new();
            for &(store, id) in stores {
                let h = store
                    .custody_head_if_present(id)?
                    .ok_or(ReviewOpenReason::MissingPinnedSource)?;
                inventories.push((store, h, Tree::new(&store.db)));
                let (_, h, tree) = inventories.last_mut().unwrap();
                ensure!(
                    !h.restricted && h.opaque == 0 && h.missing == h.unresolved.len() as u64,
                    ReviewOpenReason::IncompleteCoverage
                );
                unresolved.extend(h.unresolved.iter().copied());
                remaining = store.check_withdrawals(h, tree, remaining)?;
                remaining = remaining
                    .checked_sub(1)
                    .ok_or(ReviewOpenReason::BudgetExhausted)?;
                present |= tree.get(h.tree, &object(target))?.is_some();
            }
            ensure!(present, ReviewOpenReason::TargetOutsideView);
            let mut pending = VecDeque::from([target]);
            let mut visited = BTreeSet::from([target]);
            let mut candidates = BTreeMap::new();
            for id in unresolved {
                let mut found = false;
                for (_, h, tree) in &mut inventories {
                    ensure!(remaining > 0, ReviewOpenReason::BudgetExhausted);
                    remaining -= 1;
                    if tree.get(h.tree, &object(id))?.is_some() {
                        found = true;
                        break;
                    }
                }
                ensure!(found, ReviewOpenReason::UnresolvedDependency);
            }
            while let Some(parent) = pending.pop_front() {
                for (source, (_, h, tree)) in inventories.iter_mut().enumerate() {
                    ensure!(remaining > 0, ReviewOpenReason::BudgetExhausted);
                    remaining -= 1;
                    let mut ids = Vec::new();
                    if corrections {
                        tree.prefix(h.tree, &format!("c/{parent}/"), remaining + 1, &mut ids)?;
                        ensure!(ids.len() <= remaining, ReviewOpenReason::BudgetExhausted);
                        remaining -= ids.len();
                        for id in ids.drain(..) {
                            candidates.entry(id).or_insert(source);
                        }
                    }
                    let direction = if corrections { "f" } else { "r" };
                    tree.prefix(
                        h.tree,
                        &format!("{direction}/{parent}/"),
                        remaining + 1,
                        &mut ids,
                    )?;
                    ensure!(ids.len() <= remaining, ReviewOpenReason::BudgetExhausted);
                    remaining -= ids.len();
                    for id in ids {
                        if visited.insert(id) {
                            if !corrections {
                                dependents.insert(id);
                            }
                            pending.push_back(id);
                        }
                    }
                }
            }

            // The committed index includes every notice edge, including evidence.
            // Check each candidate once against the complete set of reached premises.
            for (id, source) in candidates {
                let (store, h, tree) = &mut inventories[source];
                let (bytes, _) = store.read_member(tree, h, id, "read")?;
                let notice = Document::decode(&crate::wire::Record::decode(&bytes)?)?;
                if DependencyCorrection::is_correction(&notice) {
                    let corrected = notice
                        .one("source-version")
                        .map_err(|_| ReviewOpenReason::IncompleteCoverage)?;
                    if !visited.contains(&corrected) {
                        continue;
                    }
                } else if notice.roles("calibration").next().is_some() {
                    let calibration = notice
                        .one("calibration")
                        .map_err(|_| ReviewOpenReason::IncompleteCoverage)?;
                    // A calibration notice can also explicitly challenge another target.
                    if !visited.contains(&calibration)
                        && Notice(&notice).matching_targets(&visited).next().is_none()
                    {
                        continue;
                    }
                } else if matches!(
                    Notice(&notice).action(),
                    Some("withdraw" | "challenge" | "replace")
                ) {
                    ensure!(
                        notice.roles("target").next().is_some(),
                        ReviewOpenReason::IncompleteCoverage
                    );
                    if Notice(&notice).matching_targets(&visited).next().is_none() {
                        continue;
                    }
                }
                notices.insert(id);
            }
            Ok(())
        })();
        let mut io = PageIo::default();
        for (_, _, tree) in inventories {
            io += tree.io;
        }
        let outcome = match result {
            Ok(()) if dependents.is_empty() && notices.is_empty() => ReviewOutcome::Outside,
            Ok(()) => ReviewOutcome::Review,
            Err(error) => {
                dependents.clear();
                notices.clear();
                ReviewOutcome::Open {
                    reason: error
                        .downcast_ref()
                        .copied()
                        .unwrap_or(ReviewOpenReason::InventoryUnavailable),
                }
            }
        };
        for guard in guards {
            guard.commit()?;
        }
        Ok(Review {
            correction_search: corrections,
            notices,
            dependents,
            view: self.id()?,
            heads: self.heads.clone(),
            evaluator: "rep/declared-dependencies",
            target,
            budget,
            outcome,
            io,
        })
    }
}

impl Review {
    /// Canonical compact observation. The sorted result digest bounds receipt size irrespective of fan-out.
    pub fn receipt(&self) -> Result<Vec<u8>> {
        let matches = if self.correction_search {
            &self.notices
        } else {
            &self.dependents
        };
        let outcome = serde_json::to_value(self.outcome)?;
        Ok(serde_json::to_vec(&serde_json::json!({
            "evaluator": self.evaluator, "view": self.view, "heads": self.heads, "target": self.target,
            "correction_search": self.correction_search, "budget": self.budget,
            "standing": outcome["standing"], "reason": outcome.get("reason"),
            "result_count": matches.len(), "result_digest": Id::blob(&serde_json::to_vec(matches)?)
        }))?)
    }
}

impl Archive {
    /// Private custody metadata; excluded from member replication.
    pub fn custody_save_receipt(&self, review: &Review) -> Result<Id> {
        let data = review.receipt()?;
        let id = Id::blob(&data);
        self.db.execute(
            "INSERT OR IGNORE INTO custody_receipts VALUES(?,?)",
            params![id.to_string(), data],
        )?;
        Ok(id)
    }
    pub fn custody_receipt(&self, id: Id) -> Result<Vec<u8>> {
        let data: Vec<u8> = self.db.query_row(
            "SELECT data FROM custody_receipts WHERE id=?",
            [id.to_string()],
            |r| r.get(0),
        )?;
        id.verify(&data)?;
        Ok(data)
    }
}
