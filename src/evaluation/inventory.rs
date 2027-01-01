use super::{
    Assessment, DependencyCorrection, MeasurementUse, Notice, NoticeSearch, Query,
    coverage_session::CoverageCache, notice_coverage,
};
use crate::prelude::*;
use crate::{
    profile::{PublicKey, RoleKeys},
    store::{Archive, InventoryReader, RecordCursor},
};

/// Readable records and their indexes for one snapshot in the current archive transaction.
#[derive(Default)]
pub(crate) struct ReadInventory {
    pub(crate) documents: Documents,
    pub(crate) notices: IdSet,
    inspected: BTreeMap<Id, Inspection>,
    remaining_cache_bytes: Option<usize>,
    attestations: BTreeMap<Id, IdSet>,
    // Keep edge positions so checks preserve the notice's declared target order.
    notice_targets: BTreeMap<Id, Vec<(Id, usize)>>,
    pub(super) review_alternatives: BTreeMap<Id, IdSet>,
    identity_checks: IdSet,
    skipped_identity_checks: bool,
    complete_scan: Option<(usize, usize)>,
}

struct Inspection {
    bytes: Option<usize>,
    hidden: bool,
}

pub use crate::store::UnscannedRecords;

impl ReadInventory {
    pub(crate) fn for_replay() -> Self {
        Self {
            remaining_cache_bytes: Some(super::MAX_EVALUATION_BYTE_LIMIT),
            ..Self::default()
        }
    }

    pub(crate) fn load(
        horizon: &InventoryReader<'_>,
        retain_for_replay: bool,
        mut observe: impl FnMut(Id, &Document),
    ) -> Result<Self> {
        let mut inventory = Self::for_replay();
        horizon.scan_documents(None, usize::MAX, "read", |id, read| {
            let bytes = retain_for_replay
                .then(|| horizon.archive.size(id))
                .transpose()?;
            if let Ok(doc) = &read {
                observe(id, doc);
            }
            inventory.record_read(horizon, id, read, bytes);
            Ok(())
        })?;
        Ok(inventory)
    }

    pub(super) fn bounded(
        horizon: &InventoryReader<'_>,
        budget: usize,
    ) -> Result<(Self, IdSet, Option<UnscannedRecords>)> {
        let mut inventory = Self::default();
        let mut frontier = BTreeSet::new();
        let unscanned = horizon.scan_records(None, budget, |id| {
            if let Err(error) = inventory.read_for_impact(horizon, id) {
                if error.is::<crate::store::InventoryBudgetExceeded>() {
                    return Err(error);
                }
                frontier.insert(id);
            }
            Ok(true)
        })?;
        Ok((inventory, frontier, unscanned))
    }

    pub(crate) fn notice_search_complete(&self) -> bool {
        !self.inspected.values().any(|entry| entry.hidden)
    }

    pub(crate) fn verified_signatures<'a>(
        &'a self,
        id: Id,
        scope: &'a str,
        role: &'a str,
        trusted: impl Into<Option<&'a BTreeSet<PublicKey>>>,
    ) -> impl Iterator<Item = Id> + 'a {
        trusted.into().into_iter().flat_map(move |trusted| {
            self.attestations(id)
                .filter_map(move |(signature, record)| {
                    record
                        .attested_by(id, scope, role, Some(trusted))
                        .ok()
                        .map(|_| signature)
                })
        })
    }

    /// A review or proof of disjointness can only dismiss an issuer when
    /// every candidate is absent or defeated. An unresolved signer still matters.
    pub(crate) fn may_have_authority(
        &self,
        id: Id,
        keys: &RoleKeys,
        measurement: MeasurementUse<'_>,
    ) -> bool {
        !matches!(
            self.notice_signature(id, keys.get("notice"), measurement),
            Ok(None)
        )
    }

    /// A selector or identity proof has no measurement of its own.
    pub(super) fn challenged(
        &self,
        inputs: &IdSet,
        keys: &RoleKeys,
        relevant: impl Fn(&Document, &[Id]) -> bool,
    ) -> bool {
        keys.contains_key("notice")
            && self.matching_notices(inputs).any(|(id, notice, targets)| {
                relevant(notice, &targets)
                    && self.may_have_authority(id, keys, MeasurementUse::default())
            })
    }

    /// Rejected alternatives must not add notice dependencies to the receipt.
    pub(super) fn notice_signature(
        &self,
        id: Id,
        trusted: Option<&BTreeSet<PublicKey>>,
        measurement: MeasurementUse<'_>,
    ) -> Result<Option<Id>, IdSet> {
        use super::correction::Survival;
        let Some(keys) = trusted else { return Ok(None) };
        let scope = &self.documents[&id].scope;
        let mut pending = BTreeSet::new();
        for signature in self.verified_signatures(id, scope, "notice", keys) {
            let intact = super::correction::survives::<IdSet>(signature, |witness| {
                let mut blockers = vec![];
                for (other, notice) in self.ordinary_notices(witness) {
                    if notice.in_scope(scope)
                        && let Some(effect) = notice.signature_challenge(other, measurement)
                    {
                        blockers.extend(
                            self.verified_signatures(other, scope, "notice", keys)
                                .map(|id| (id, effect)),
                        );
                    }
                }
                Ok(blockers)
            })?;
            match intact {
                Survival::Intact => return Ok(Some(signature)),
                Survival::Blocked => {}
                Survival::Unknown(notices) => pending.extend(notices),
            }
        }
        if pending.is_empty() {
            Ok(None)
        } else {
            Err(pending)
        }
    }

    pub(crate) fn attestations(&self, target: Id) -> impl Iterator<Item = (Id, &Document)> {
        self.attestations
            .get(&target)
            .into_iter()
            .flatten()
            .map(|&id| (id, &self.documents[&id]))
    }

    fn classifications<'a>(
        &'a self,
        target: Id,
        authority: &'a BTreeSet<PublicKey>,
    ) -> impl Iterator<Item = Id> + 'a {
        self.verified_signatures(
            target,
            notice_coverage::SCOPE,
            notice_coverage::ROLE,
            authority,
        )
        .filter(move |_| target.is_record())
    }

    // Corrections use their own selector against both closures.
    fn ordinary(&self, id: Id) -> Option<(Id, Notice<'_>)> {
        let doc = &self.documents[&id];
        (!DependencyCorrection::is_correction(doc)).then_some((id, Notice(doc)))
    }

    pub(super) fn calibration_notices(&self) -> impl Iterator<Item = (Id, Notice<'_>)> {
        self.notices.iter().filter_map(|&id| self.ordinary(id))
    }

    // One notice posts all its positions together, even on a repeated target.
    pub(crate) fn ordinary_notices(&self, target: Id) -> impl Iterator<Item = (Id, Notice<'_>)> {
        self.notice_targets
            .get(&target)
            .into_iter()
            .flat_map(|postings| postings.chunk_by(|a, b| a.0 == b.0))
            .filter_map(|entries| self.ordinary(entries[0].0))
    }

    pub(crate) fn matching_notices<'i>(
        &self,
        premises: impl IntoIterator<Item = &'i Id>,
    ) -> impl Iterator<Item = (Id, &Document, Vec<Id>)> {
        let mut matches = BTreeMap::<Id, Vec<(usize, Id)>>::new();
        for &target in premises {
            if let Some(postings) = self.notice_targets.get(&target) {
                for &(notice, position) in postings {
                    matches.entry(notice).or_default().push((position, target));
                }
            }
        }
        matches.into_iter().map(|(notice, mut targets)| {
            targets.sort_unstable();
            (
                notice,
                &self.documents[&notice],
                targets.into_iter().map(|(_, id)| id).collect(),
            )
        })
    }

    pub(crate) fn identity_checks(&self) -> Result<&IdSet> {
        ensure!(
            !self.skipped_identity_checks,
            "identity check retention budget exhausted"
        );
        Ok(&self.identity_checks)
    }

    // Impact reports gaps directly in the frontier. They never replay a scan
    // or reuse its charges, so only retain the document and its evidence indexes.
    pub(super) fn read_for_impact(&mut self, horizon: &InventoryReader<'_>, id: Id) -> Result<()> {
        self.index_document(id, horizon.read(id)?, true);
        Ok(())
    }

    pub(crate) fn record_read(
        &mut self,
        horizon: &InventoryReader<'_>,
        id: Id,
        read: Result<Document>,
        bytes: Option<usize>,
    ) -> bool {
        // Only a replay cache is bounded across assessments. An index-only
        // review skips body retention, but still records notice uncertainty.
        let retain = match (&mut self.remaining_cache_bytes, bytes) {
            (None, _) => true,
            (Some(left), Some(size)) if *left >= size => {
                *left -= size;
                true
            }
            _ => false,
        };
        let hidden = read.is_err() && horizon.may_be_notice(id);
        self.inspected.insert(id, Inspection { bytes, hidden });
        let Ok(document) = read else { return false };
        self.index_document(id, document, retain);
        true
    }

    fn index_document(&mut self, id: Id, document: Document, retain: bool) {
        match document.notice_kind() {
            Some(Kind::Notice) => {
                if self.notices.insert(id) {
                    for (position, target) in document.roles("target").enumerate() {
                        self.notice_targets
                            .entry(target)
                            .or_default()
                            .push((id, position));
                    }
                }
            }
            Some(Kind::Attestation) => {
                if let Ok(target) = document.one("signed-original") {
                    self.attestations.entry(target).or_default().insert(id);
                }
            }
            Some(Kind::Assessment) if retain => {
                self.identity_checks.insert(id);
            }
            kind if !retain => {
                self.skipped_identity_checks |= kind == Some(Kind::Assessment);
                return;
            }
            _ => {}
        }
        if document.kind == Kind::Profile && document.scope == "reviewed-alternatives" {
            self.review_alternatives
                .insert(id, document.roles("alternative").collect());
        }
        self.documents.insert(id, document);
    }

    /// Reuse a scan charge only for a record actually decoded in this view.
    pub(super) fn inspected_size(&self, id: Id) -> Option<usize> {
        self.documents.get(&id)?;
        self.inspected.get(&id)?.bytes
    }

    pub(super) fn search(
        &mut self,
        horizon: &InventoryReader<'_>,
        query: &Query,
        assessment: &mut Assessment,
        coverage: Option<&BTreeSet<PublicKey>>,
        mut cache: Option<&mut CoverageCache>,
    ) -> Result<()> {
        let out = &mut assessment.trace.receipt;
        let reasons = &mut assessment.trace.coverage;
        let bytes_left = &mut assessment.read_budget;
        if let Some((records, bytes)) = self.complete_scan
            && records <= query.budget
            && bytes <= bytes_left.remaining()
        {
            bytes_left.charge(bytes)?;
            out.visible_notices.extend(&self.notices);
            if coverage.is_some() {
                out.notice_search = Some(coverage_report(BTreeMap::new(), BTreeSet::new()));
            }
            return Ok(());
        }

        let mut hidden = BTreeSet::new();
        let starting_bytes = bytes_left.remaining();
        let mut records = 0;
        let mut profile_read = false;
        let unscanned = horizon.scan_records(None, query.budget, |id| {
            if bytes_left.remaining() == 0 {
                return Ok(false);
            }
            records += 1;
            let prior = self.inspected.get(&id);
            let size = match self.inspected_size(id) {
                Some(size) => size,
                None => horizon.archive.size(id)?,
            };
            if bytes_left.charge(size).is_err() {
                reasons.byte_budget.insert(id);
                out.frontier.insert(id);
                return Ok(true);
            }
            if prior.is_none() {
                let read =
                    CoverageCache::read(cache.as_deref_mut(), horizon, id, size, &mut profile_read);
                self.record_read(horizon, id, read, Some(size));
            }
            if self.notices.contains(&id) {
                out.visible_notices.insert(id);
            }
            if self.inspected[&id].hidden {
                hidden.insert(id);
            }
            Ok(true)
        })?;
        if let Some(UnscannedRecords { next, .. }) = unscanned {
            if records == query.budget {
                reasons.step_budget.insert(next);
            }
            if bytes_left.remaining() == 0 {
                reasons.byte_budget.insert(next);
            }
            out.unscanned_records_from = Some(next);
            out.frontier.insert(next);
        }

        // A covered scan depends on the current recipient policy and cannot populate the
        // policy-independent cache. A cut short by budget cannot borrow cached attestations.
        let cacheable_scan = hidden.is_empty();
        if let Some(coverage) = coverage {
            let mut classified = BTreeMap::new();
            if out.frontier.is_empty() {
                hidden.retain(|id| {
                    // Available bytes with an opaque or invalid profile still need inspection.
                    if horizon.readable(*id).is_ok() {
                        return true;
                    }
                    if let Some(signature) = self.classifications(*id, coverage).next() {
                        classified.insert(*id, signature);
                        out.dependencies.insert(signature);
                        false
                    } else {
                        true
                    }
                });
            }
            let unresolved = out.frontier.union(&hidden).copied().collect();
            out.notice_search = Some(coverage_report(classified, unresolved));
        }
        out.frontier.extend(&hidden);
        reasons.unavailable_record = hidden;
        ensure!(
            reasons.unavailable_record.is_empty(),
            "notice horizon contains inaccessible or opaque records"
        );
        ensure!(out.frontier.is_empty(), "notice search budget exhausted");
        if cacheable_scan {
            self.complete_scan = Some((records, starting_bytes - bytes_left.remaining()));
        }
        Ok(())
    }
}

fn coverage_report(classified: BTreeMap<Id, Id>, unresolved_records: IdSet) -> NoticeSearch {
    NoticeSearch {
        complete: unresolved_records.is_empty(),
        unresolved_records,
        classified_records: Some(classified),
    }
}

#[derive(Debug, serde::Serialize)]
pub struct ArgumentGraph {
    pub arguments: Vec<Id>,
    pub budget_per_phase: usize,
    pub candidate_notices: Vec<Id>,
    pub dependencies: crate::store::Closure,
    pub notice_targets: BTreeMap<Id, IdSet>,
    pub snapshot: Id,
    pub source: String,
    pub target: Id,
    pub unscanned: Option<crate::store::UnscannedRecords>,
    pub unsearched: IdSet,
}

impl Archive {
    /// Include arguments citing the target and candidate defeaters in the declared inventory.
    pub fn argument_graph<'a>(
        &'a self,
        pin: impl Into<crate::store::Inventory<'a>>,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
        after: Option<RecordCursor>,
    ) -> Result<ArgumentGraph> {
        self.with_inventory(pin, |view| {
            ensure!(budget > 0, crate::store::ArchiveError::InvalidPageBudget);
            let head = view.id();
            let mut unsearched = BTreeSet::new();
            let mut arguments = Vec::new();
            let mut notices: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
            let unscanned = view.scan_documents(after, budget, purpose, |id, read| {
                match read {
                    Ok(doc) if doc.kind == Kind::Argument && doc.links_to("claim", target) => {
                        arguments.push(id);
                    }
                    Ok(doc) if doc.kind == Kind::Notice => {
                        let endpoints = doc
                            .inputs
                            .iter()
                            .filter(|edge| crate::profile::notice_endpoint(&edge.role))
                            .map(|edge| edge.target);
                        notices.insert(id, endpoints.collect());
                    }
                    Ok(_) => {}
                    Err(_) => {
                        unsearched.insert(id);
                    }
                }
                Ok(())
            })?;
            let roots: Vec<_> = arguments.iter().copied().chain([target]).collect();
            let graph = view.explain(&roots, purpose, budget, depth);
            let contrary: Vec<_> = notices
                .iter()
                .filter(|(_, targets)| !targets.is_disjoint(&graph.visited))
                .map(|(&id, _)| id)
                .collect();
            Ok(ArgumentGraph {
                snapshot: head,
                source: view.source().to_owned(),
                target,
                arguments,
                dependencies: graph,
                candidate_notices: contrary,
                unsearched,
                budget_per_phase: budget,
                notice_targets: notices,
                unscanned,
            })
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EvidenceView<'a, 'db> {
    pub horizon: &'a InventoryReader<'db>,
    pub inventory: &'a ReadInventory,
}

impl EvidenceView<'_, '_> {
    pub(super) fn signatures<'a>(
        &'a self,
        id: Id,
        scope: &'a str,
        role: &'a str,
        trusted: impl Into<Option<&'a BTreeSet<PublicKey>>>,
    ) -> impl Iterator<Item = Id> + 'a {
        let trusted = trusted.into().filter(|_| self.horizon.resolve(id).is_ok());
        self.inventory.verified_signatures(id, scope, role, trusted)
    }
}
