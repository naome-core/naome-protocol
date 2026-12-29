//! Root-scoped dependency routing. Scientific adjudication requires its own profile and evidence.
use super::*;
use crate::evaluation::{correction::Notice, dependency_correction::DependencyCorrection};
use crate::store::scalar;
use std::collections::VecDeque;

#[derive(Serialize, Deserialize)]
pub struct Federation {
    pub heads: BTreeSet<Id>,
}
impl Federation {
    pub const MAX_HEADS: usize = 64;
    pub const BUDGET: std::ops::RangeInclusive<usize> = 1..=100_000;

    pub fn new(heads: BTreeSet<Id>) -> Result<Self> {
        ensure!(
            (1..=Self::MAX_HEADS).contains(&heads.len()),
            "invalid federation size"
        );
        Ok(Self { heads })
    }
    pub fn id(&self) -> Result<Id> {
        Ok(Id::blob(&serde_json::to_vec(self)?))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "standing", rename_all = "snake_case")]
pub enum ReviewOutcome {
    Outside,
    Review,
    Open { reason: ReviewOpenReason },
}

#[derive(thiserror::Error, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewOpenReason {
    #[error("missing pinned source")]
    MissingPinnedSource,
    #[error("restricted, opaque or incomplete coverage")]
    IncompleteCoverage,
    #[error("withdrawn member in the selected inventory")]
    WithdrawnMember,
    #[error("target outside the selected view")]
    TargetOutsideView,
    #[error("review budget exhausted")]
    BudgetExhausted,
    #[error("unresolved declared dependency")]
    UnresolvedDependency,
    #[error("inventory unavailable")]
    InventoryUnavailable,
}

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

// The index includes evidence edges for candidate lookup. Only declared endpoints
// route a known correction; a calibrated use also relies on the correction and its signing evidence.
struct NoticeRoute {
    endpoints: Option<BTreeSet<Id>>,
    calibration: Option<(Id, String)>,
}

impl NoticeRoute {
    fn from_document(doc: &Document) -> Result<Self> {
        let notice = Notice(doc);
        let mut calibration = None;
        let endpoints = if DependencyCorrection::is_correction(doc) {
            Some([doc.one("source-version")?].into())
        } else if doc.roles("calibration").next().is_some() {
            let source = doc.one("calibration")?;
            calibration = Some((source, doc.scope.clone()));
            let mut endpoints = notice.target_endpoints();
            endpoints.insert(source);
            Some(endpoints)
        } else if matches!(notice.action(), Some("withdraw" | "replace" | "challenge")) {
            let endpoints = notice.target_endpoints();
            ensure!(!endpoints.is_empty(), "missing notice target");
            Some(endpoints)
        } else {
            None
        };
        Ok(Self {
            endpoints,
            calibration,
        })
    }
}

impl Archive {
    fn calibration_attestations(
        &self,
        h: &Head,
        tree: &mut Tree<'_>,
        correction: Id,
        scope: &str,
        remaining: &mut usize,
    ) -> Result<Vec<Id>> {
        ensure!(*remaining > 0, ReviewOpenReason::BudgetExhausted);
        *remaining -= 1;
        let candidates = tree
            .complete_links(h.tree, "r", correction, remaining)?
            .context(ReviewOpenReason::BudgetExhausted)?;
        let mut signatures = Vec::new();
        for candidate in candidates.into_iter().filter(|id| id.is_record()) {
            let (bytes, _) = self.read_member(tree, h, candidate, "read")?;
            let doc = Document::decode(&crate::wire::Record::decode(&bytes)?)?;
            if doc
                .attested_by(correction, scope, "calibration", None)
                .is_ok()
            {
                signatures.push(candidate);
            }
        }
        Ok(signatures)
    }

    pub(super) fn check_withdrawals(
        &self,
        h: &Head,
        tree: &mut Tree<'_>,
        budget: usize,
    ) -> Result<usize> {
        // Custody is live: a pinned inventory alone does not prove continued availability.
        let sql =
            "SELECT object FROM custody_withdrawal_log WHERE serial>0 ORDER BY serial LIMIT ?";
        let mut statement = self.db.prepare_cached(sql)?;
        let mut rows = statement.query(params![
            budget.saturating_add(1).min(i64::MAX as usize) as i64
        ])?;
        let mut checked = 0;
        while let Some(row) = rows.next()? {
            checked += 1;
            let id: Id = row.get::<_, Id>(0)?;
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
        crate::store::InvalidScanBudget::check(budget, Self::BUDGET)?;
        let mut notices = BTreeSet::new();
        let mut dependents = BTreeSet::new();
        ensure!(stores.len() <= Self::MAX_HEADS, "too many sources");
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
                (1..=Self::MAX_HEADS).contains(&self.heads.len())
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
                    !h.restricted && h.opaque == 0 && h.missing == h.unresolved.len() as u64
                        // A successor can reconstruct this index without granting
                        // access to every member at the earlier pin.
                        && !store.has_omissions(id)?,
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
            let mut routes = BTreeMap::new();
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
                let mut enqueue = |id| {
                    if visited.insert(id) {
                        pending.push_back(id);
                    }
                };
                let mut corrections_to_check = Vec::new();
                for (store, h, tree) in &mut inventories {
                    ensure!(remaining > 0, ReviewOpenReason::BudgetExhausted);
                    remaining -= 1;
                    if corrections {
                        let notices_here = tree
                            .complete_links(h.tree, "c", parent, &mut remaining)?
                            .context(ReviewOpenReason::BudgetExhausted)?;
                        for id in notices_here {
                            let route = match routes.entry(id) {
                                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                                std::collections::btree_map::Entry::Vacant(e) => {
                                    let (bytes, _) = store.read_member(tree, h, id, "read")?;
                                    let doc =
                                        Document::decode(&crate::wire::Record::decode(&bytes)?)?;
                                    e.insert(
                                        NoticeRoute::from_document(&doc)
                                            .map_err(|_| ReviewOpenReason::IncompleteCoverage)?,
                                    )
                                }
                            };
                            if route
                                .endpoints
                                .as_ref()
                                .is_none_or(|ids| ids.contains(&parent))
                            {
                                notices.insert(id);
                            }
                            if let Some((_, scope)) =
                                route.calibration.take_if(|(source, _)| parent == *source)
                            {
                                enqueue(id);
                                corrections_to_check.push((id, scope));
                            }
                        }
                    }
                    let direction = if corrections { "f" } else { "r" };
                    let ids = tree
                        .complete_links(h.tree, direction, parent, &mut remaining)?
                        .context(ReviewOpenReason::BudgetExhausted)?;
                    ids.into_iter().for_each(&mut enqueue);
                }
                for (id, scope) in corrections_to_check {
                    for (store, h, tree) in &mut inventories {
                        store
                            .calibration_attestations(h, tree, id, &scope, &mut remaining)?
                            .into_iter()
                            .for_each(&mut enqueue);
                    }
                }
            }
            if !corrections {
                visited.remove(&target);
                dependents = visited;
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
        Ok(crate::profile::unique_json::canonical_bytes(
            serde_json::json!({
                "evaluator": self.evaluator, "view": self.view, "heads": self.heads, "target": self.target,
                "correction_search": self.correction_search, "budget": self.budget,
                "standing": outcome["standing"], "reason": outcome.get("reason"),
                "result_count": matches.len(), "result_digest": Id::blob(&serde_json::to_vec(matches)?)
            }),
        )?)
    }
}

impl Archive {
    /// Private custody metadata; excluded from published archives.
    pub fn custody_save_receipt(&self, review: &Review) -> Result<Id> {
        let data = review.receipt()?;
        let id = Id::blob(&data);
        self.db.execute(
            "INSERT OR IGNORE INTO custody_receipts VALUES(?,?)",
            params![id, data],
        )?;
        Ok(id)
    }
    pub fn custody_receipt(&self, id: Id) -> Result<Vec<u8>> {
        let data: Vec<u8> = scalar(
            &self.db,
            "SELECT data FROM custody_receipts WHERE id=?",
            [id],
        )
        .optional()?
        .context(crate::store::ArchiveError::UnknownCustodyReceipt)?;
        id.verify(&data)?;
        Ok(data)
    }
}
