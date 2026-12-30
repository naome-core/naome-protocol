//! Root-scoped dependency routing. Scientific adjudication requires its own profile and evidence.
use super::*;
use crate::evaluation::{correction::Notice, dependency_correction::DependencyCorrection};
use crate::store::BreadthFirst;
use ReviewOpenReason::*;

#[derive(Serialize, Deserialize)]
pub struct Federation {
    pub heads: IdSet,
}
impl Federation {
    pub const MAX_HEADS: usize = 64;
    pub const BUDGET: std::ops::RangeInclusive<usize> = 1..=100_000;

    pub fn new(heads: IdSet) -> Result<Self> {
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
    pub notices: IdSet,
    pub view: Id,
    pub heads: IdSet,
    pub evaluator: &'static str,
    pub target: Id,
    pub budget: usize,
    #[serde(flatten)]
    pub outcome: ReviewOutcome,
    pub dependents: IdSet,
    pub io: PageIo,
}

// The index includes evidence edges for candidate lookup. Only declared endpoints
// route a known correction; a calibrated use also relies on the correction and its signing evidence.
struct NoticeRoute {
    endpoints: Option<IdSet>,
    calibration: Option<(Id, String)>,
}

impl NoticeRoute {
    fn from_document(doc: &Document) -> Result<Self> {
        let notice = Notice(doc);
        let mut calibration = None;
        let endpoints = if DependencyCorrection::is_correction(doc) {
            Some([doc.one("source-version")?].into())
        } else if doc.has_role("calibration") {
            let source = doc.one("calibration")?;
            calibration = Some((source, doc.scope.clone()));
            let mut endpoints = notice.target_endpoints();
            endpoints.insert(source);
            Some(endpoints)
        } else if notice.action().is_some() {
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

// Keep each authenticated tree, descriptor and payload reader on the same pin.
struct Source<'a> {
    archive: &'a Archive,
    head: Head,
    tree: Tree<'a>,
}

fn step(remaining: &mut usize) -> Result<()> {
    *remaining = remaining.checked_sub(1).context(BudgetExhausted)?;
    Ok(())
}

impl Source<'_> {
    fn contains(&mut self, id: Id, remaining: &mut usize) -> Result<bool> {
        step(remaining)?;
        Ok(self.tree.get(self.head.tree, &object(id))?.is_some())
    }

    fn document(&mut self, id: Id) -> Result<Document> {
        let (bytes, _) = self
            .archive
            .read_member(&mut self.tree, &self.head, id, "read")?;
        Document::decode(&crate::wire::Record::decode(&bytes)?)
    }

    fn links(&mut self, direction: &str, id: Id, remaining: &mut usize) -> Result<Vec<Id>> {
        self.tree
            .link_page(self.head.tree, direction, id, remaining)?
            .complete()
            .context(BudgetExhausted)
    }

    fn check_withdrawals(&mut self, remaining: &mut usize) -> Result<()> {
        // Custody is live: a pinned inventory alone does not prove continued availability.
        let sql =
            "SELECT object FROM custody_withdrawal_log WHERE serial>0 ORDER BY serial LIMIT ?";
        let mut statement = self.archive.db.prepare_cached(sql)?;
        let limit = i64::try_from(*remaining)? + 1;
        for id in statement.query_map([limit], |row| row.get(0))? {
            ensure!(!self.contains(id?, remaining)?, WithdrawnMember);
        }
        Ok(())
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
    pub(crate) fn trace(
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
        let guards = Archive::read_sources(stores)?;
        let mut ordered = stores.to_vec();
        ordered.sort_by_key(|(_, id)| *id);
        let stores = ordered.as_slice();
        let mut inventories = Vec::new();
        let result = (|| -> Result<()> {
            ensure!(
                (1..=Self::MAX_HEADS).contains(&self.heads.len())
                    && stores.iter().map(|(_, id)| id).eq(&self.heads),
                MissingPinnedSource
            );

            let mut remaining = budget;
            let mut present = false;
            let mut unresolved = BTreeSet::new();
            for &(store, id) in stores {
                let h = store
                    .custody_head_if_present(id)?
                    .ok_or(MissingPinnedSource)?;
                ensure!(
                    !h.restricted && h.opaque == 0 && h.missing == h.unresolved.len() as u64
                        // A successor can reconstruct this index without granting
                        // access to every member at the earlier pin.
                        && !store.has_omissions(id)?,
                    IncompleteCoverage
                );
                unresolved.extend(h.unresolved.iter().copied());
                inventories.push(Source {
                    archive: store,
                    head: h,
                    tree: Tree::new(&store.db),
                });
                let source = inventories.last_mut().unwrap();
                source.check_withdrawals(&mut remaining)?;
                present |= source.contains(target, &mut remaining)?;
            }
            ensure!(present, TargetOutsideView);
            let mut routes = BTreeMap::new();
            for id in unresolved {
                let mut found = false;
                for source in &mut inventories {
                    if source.contains(id, &mut remaining)? {
                        found = true;
                        break;
                    }
                }
                ensure!(found, UnresolvedDependency);
            }
            let direction = if corrections { "f" } else { "r" };
            let mut walk = BreadthFirst::new([target]);
            while let Some((parent, _)) = walk.pop() {
                let mut corrections_to_check = Vec::new();
                for source in &mut inventories {
                    step(&mut remaining)?;
                    if corrections {
                        for id in source.links("c", parent, &mut remaining)? {
                            let route = match routes.entry(id) {
                                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                                std::collections::btree_map::Entry::Vacant(e) => {
                                    let doc = source.document(id)?;
                                    e.insert(
                                        NoticeRoute::from_document(&doc)
                                            .map_err(|_| IncompleteCoverage)?,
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
                                walk.extend([id]);
                                corrections_to_check.push((id, scope));
                            }
                        }
                    }
                    walk.extend(source.links(direction, parent, &mut remaining)?);
                }
                for (id, scope) in corrections_to_check {
                    for source in &mut inventories {
                        step(&mut remaining)?;
                        for signer in source.links("r", id, &mut remaining)? {
                            if signer.is_record()
                                && source
                                    .document(signer)?
                                    .attested_by(id, &scope, "calibration", None)
                                    .is_ok()
                            {
                                walk.extend([signer]);
                            }
                        }
                    }
                }
            }
            if !corrections {
                walk.seen.remove(&target);
                dependents = walk.seen;
            }
            Ok(())
        })();
        let mut io = PageIo::default();
        for source in inventories {
            io += source.tree.io;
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
                        .unwrap_or(InventoryUnavailable),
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
            params![id, crate::store::packing::json(data)],
        )?;
        Ok(id)
    }
    pub fn custody_receipt(&self, id: Id) -> Result<Vec<u8>> {
        let data: Vec<u8> = self
            .lookup("SELECT data FROM custody_receipts WHERE id=?", [id])?
            .context(crate::store::ArchiveError::UnknownCustodyReceipt)?;
        let data = crate::store::packing::read_json(data, crate::wire::MAX_BYTES)?;
        id.verify(&data)?;
        Ok(data)
    }
}
