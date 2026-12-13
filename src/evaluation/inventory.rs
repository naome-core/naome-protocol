use super::{
    Assessment, NoticeSearch, Query,
    coverage_session::CoverageCache,
    notice_coverage::{CoverageAuthority, SearchRole, search_role},
};
use crate::{
    profile::{Document, Kind, PublicKey, RESEARCH_POLICY, verify_attestation},
    store::{Archive, InventoryReader, RecordCursor, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Readable records and their indexes for one snapshot in the current archive transaction.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct ReadInventory {
    pub(crate) documents: BTreeMap<Id, Document>,
    pub(crate) notices: BTreeSet<Id>,
    inspected: BTreeMap<Id, bool>,
    remaining_cache_bytes: Option<usize>,
    attestations: BTreeMap<Id, BTreeSet<Id>>,
    // Keep edge positions so checks preserve the notice's declared target order.
    notice_targets: BTreeMap<Id, Vec<(Id, usize)>>,
    pub(super) review_alternatives: BTreeMap<Id, BTreeSet<Id>>,
    identity_checks: BTreeSet<Id>,
    skipped_identity_checks: bool,
    sizes: BTreeMap<Id, usize>,
    complete_scan: Option<(usize, usize)>,
}

/// A suffix of the record order in the report's immutable snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnscannedRecords {
    pub after: Option<RecordCursor>,
    pub next: Id,
}

impl ReadInventory {
    pub(crate) fn for_replay() -> Self {
        Self {
            remaining_cache_bytes: Some(super::MAX_EVALUATION_BYTE_LIMIT),
            ..Self::default()
        }
    }

    pub(crate) fn load(
        store: &Archive,
        snapshot: &Snapshot,
        retain_for_replay: bool,
    ) -> Result<Self> {
        let mut inventory = Self::for_replay();
        let horizon = InventoryReader::materialized(store, snapshot);
        for id in snapshot.records() {
            let retain = if retain_for_replay {
                let size = inventory.size(store, id)?;
                inventory.reserve_cache_bytes(size)
            } else {
                false
            };
            inventory.read(&horizon, id, retain);
        }
        Ok(inventory)
    }

    pub(super) fn bounded(
        horizon: &InventoryReader<'_>,
        budget: usize,
    ) -> Result<(Self, BTreeSet<Id>, Option<UnscannedRecords>)> {
        let head = horizon.id()?;
        let mut inventory = Self::default();
        let mut frontier = BTreeSet::new();
        let mut remaining = budget;
        let mut after = None;
        loop {
            let limit = remaining.saturating_add(1).min(128);
            let page = horizon.records_after(after, limit)?;
            let finished = page.len() < limit;
            for id in page {
                if remaining > 0 {
                    remaining -= 1;
                    if !inventory.read(horizon, id, true) {
                        frontier.insert(id);
                    }
                } else {
                    return Ok((
                        inventory,
                        frontier,
                        Some(UnscannedRecords {
                            after: after.map(|record| RecordCursor { head, record }),
                            next: id,
                        }),
                    ));
                }
                after = Some(id);
            }
            if finished {
                return Ok((inventory, frontier, None));
            }
        }
    }

    pub(crate) fn notice_search_complete(&self) -> bool {
        !self.inspected.values().any(|&hidden| hidden)
    }

    fn size(&mut self, store: &Archive, id: Id) -> Result<usize> {
        if let Some(&size) = self.sizes.get(&id) {
            return Ok(size);
        }
        let size = store.size(id)?;
        self.sizes.insert(id, size);
        Ok(size)
    }

    fn reserve_cache_bytes(&mut self, size: usize) -> bool {
        let Some(remaining) = &mut self.remaining_cache_bytes else {
            return true;
        };
        if size > *remaining {
            return false;
        }
        *remaining -= size;
        true
    }

    pub(crate) fn attestations(&self, target: Id) -> impl Iterator<Item = (Id, &Document)> {
        self.attestations
            .get(&target)
            .into_iter()
            .flatten()
            .map(|&id| (id, &self.documents[&id]))
    }

    #[cfg(feature = "cli")]
    pub(crate) fn adjudicated_classifications(
        &self,
        archive: &Archive,
        snapshot: &Snapshot,
        policy: Id,
    ) -> Result<BTreeMap<Id, BTreeSet<Id>>> {
        let policy = archive.read(snapshot, policy, "read")?;
        let Some(authority) = CoverageAuthority::from_policy(&policy)? else {
            return Ok(BTreeMap::new());
        };
        let mut allowed = BTreeMap::new();
        for (&id, &hidden) in &self.inspected {
            if hidden && archive.readable(snapshot, id).is_err() {
                let signatures: BTreeSet<_> = self.classifications(id, &authority).collect();
                ensure!(
                    !signatures.is_empty(),
                    "missing notice classification for {id}"
                );
                allowed.insert(id, signatures);
            }
        }
        Ok(allowed)
    }

    fn classifications(
        &self,
        target: Id,
        authority: &CoverageAuthority,
    ) -> impl Iterator<Item = Id> {
        self.attestations(target)
            .filter_map(move |(id, doc)| authority.admits(doc, target).then_some(id))
    }

    pub(super) fn matching_notices(
        &self,
        premises: &BTreeSet<Id>,
    ) -> impl Iterator<Item = (Id, Vec<Id>)> {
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
            (notice, targets.into_iter().map(|(_, id)| id).collect())
        })
    }

    pub(crate) fn identity_checks(&self) -> Result<&BTreeSet<Id>> {
        ensure!(
            !self.skipped_identity_checks,
            "identity check retention budget exhausted"
        );
        Ok(&self.identity_checks)
    }

    pub(crate) fn read(&mut self, horizon: &InventoryReader<'_>, id: Id, retain: bool) -> bool {
        self.record_read(horizon, id, horizon.read(id), retain)
    }

    fn record_read(
        &mut self,
        horizon: &InventoryReader<'_>,
        id: Id,
        read: Result<Document>,
        retain: bool,
    ) -> bool {
        let hidden = match read {
            Ok(document) => {
                match search_role(&document) {
                    SearchRole::Notice => {
                        if self.notices.insert(id) {
                            for (position, target) in document.roles("target").enumerate() {
                                self.notice_targets
                                    .entry(target)
                                    .or_default()
                                    .push((id, position));
                            }
                        }
                    }
                    SearchRole::Attestation => {
                        if let Ok(target) = document.one("signed-original") {
                            self.attestations.entry(target).or_default().insert(id);
                        }
                    }
                    SearchRole::IdentityCheck => {
                        if !retain {
                            self.skipped_identity_checks = true;
                            self.inspected.insert(id, false);
                            return true;
                        }
                        self.identity_checks.insert(id);
                    }
                    _ if !retain => {
                        self.inspected.insert(id, false);
                        return true;
                    }
                    _ => {}
                }
                if document.kind == Kind::Profile && document.scope == "reviewed-alternatives" {
                    self.review_alternatives
                        .insert(id, document.roles("alternative").collect());
                }
                self.documents.insert(id, document);
                self.inspected.insert(id, false);
                return true;
            }
            Err(_) => horizon.may_be_notice(id),
        };
        self.inspected.insert(id, hidden);
        false
    }

    pub(super) fn search(
        &mut self,
        horizon: &InventoryReader<'_>,
        query: &Query,
        assessment: &mut Assessment,
        coverage: Option<&CoverageAuthority>,
        mut cache: Option<&mut CoverageCache>,
    ) -> Result<()> {
        let out = &mut assessment.receipt;
        let reasons = &mut assessment.coverage_reasons;
        let bytes_left = assessment.read_budget.bytes_mut();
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
        let mut after = None;
        let mut index = 0;
        'pages: loop {
            let limit = 128.min(query.budget.saturating_sub(index).saturating_add(1));
            let page = horizon.records_after(after, limit)?;
            let complete = page.len() < limit;
            for id in page {
                after = Some(id);
                let position = index;
                index += 1;
                if position >= query.budget || bytes_left.remaining() == 0 {
                    if position >= query.budget {
                        reasons.step_budget.insert(id);
                    }
                    if bytes_left.remaining() == 0 {
                        reasons.byte_budget.insert(id);
                    }
                    out.unscanned_records_from = Some(id);
                    out.frontier.insert(id);
                    break 'pages;
                }
                records += 1;
                let size = self.size(horizon.archive, id)?;
                if bytes_left.charge(size).is_err() {
                    reasons.byte_budget.insert(id);
                    out.frontier.insert(id);
                    continue;
                }
                if !self.inspected.contains_key(&id) {
                    let retain = self.reserve_cache_bytes(size);
                    let read = match cache.as_deref_mut() {
                        Some(cache) => cache.read(horizon, id, size),
                        None => horizon.read(id),
                    };
                    self.record_read(horizon, id, read, retain);
                }
                if self.notices.contains(&id) {
                    out.visible_notices.insert(id);
                }
                if self.inspected.get(&id) == Some(&true) {
                    hidden.insert(id);
                }
            }
            if complete {
                break;
            }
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

fn coverage_report(classified: BTreeMap<Id, Id>, unresolved_records: BTreeSet<Id>) -> NoticeSearch {
    NoticeSearch {
        complete: unresolved_records.is_empty(),
        unresolved_records,
        classified_records: Some(classified),
    }
}

impl Archive {
    /// Include arguments citing the target and candidate defeaters in the declared inventory.
    pub fn argument_graph(
        &self,
        snapshot: &Snapshot,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
    ) -> Result<Value> {
        self.argument_graph_page(snapshot, target, purpose, budget, depth, None)
    }

    /// Use a compact record frontier. The returned cursor can resume the scan at the same snapshot.
    pub fn argument_graph_page(
        &self,
        snapshot: &Snapshot,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
        after: Option<RecordCursor>,
    ) -> Result<Value> {
        self.with_read_view(|| {
            Self::argument_graph_report(
                InventoryReader::materialized(self, snapshot),
                target,
                purpose,
                budget,
                depth,
                after,
            )
        })
    }

    #[cfg(feature = "cli")]
    pub(crate) fn argument_graph_at(
        &self,
        head: Id,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
        after: Option<RecordCursor>,
    ) -> Result<Value> {
        self.with_read_view(|| {
            Self::argument_graph_report(
                self.inventory_reader(head)?,
                target,
                purpose,
                budget,
                depth,
                after,
            )
        })
    }

    fn argument_graph_report(
        inventory: InventoryReader<'_>,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
        after: Option<RecordCursor>,
    ) -> Result<Value> {
        ensure!(budget > 0, "positive page budget required");
        let head = inventory.id()?;
        let mut after = after
            .map(|cursor| cursor.resume(head, |id| inventory.contains(id)))
            .transpose()?;
        let mut remaining = budget;
        let mut unscanned = None;
        let mut unsearched = BTreeSet::new();
        let mut arguments = Vec::new();
        let mut notices: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        'pages: loop {
            let limit = remaining.saturating_add(1).min(64);
            let page = inventory.records_after(after, limit)?;
            if page.is_empty() {
                break;
            }
            for id in page {
                if remaining == 0 {
                    unscanned = Some(UnscannedRecords {
                        after: after.map(|record| RecordCursor { head, record }),
                        next: id,
                    });
                    break 'pages;
                } else {
                    remaining -= 1;
                    match inventory.read_for(id, purpose) {
                        Ok(doc)
                            if doc.kind == Kind::Argument
                                && doc.roles("claim").any(|claim| claim == target) =>
                        {
                            arguments.push(id);
                        }
                        Ok(doc) if doc.kind == Kind::Notice => {
                            notices.insert(
                                id,
                                doc.inputs.into_iter().map(|edge| edge.target).collect(),
                            );
                        }
                        Ok(_) => {}
                        Err(_) => {
                            unsearched.insert(id);
                        }
                    }
                }
                after = Some(id);
            }
        }
        let roots: Vec<_> = arguments.iter().copied().chain([target]).collect();
        let graph = inventory.explain(&roots, purpose, budget, depth);
        let contrary: Vec<_> = notices
            .iter()
            .filter(|(_, targets)| !targets.is_disjoint(&graph.visited))
            .map(|(&id, _)| id)
            .collect();
        Ok(json!({
            "snapshot": head,
            "source": inventory.source(),
            "target": target,
            "arguments": arguments,
            "dependencies": graph,
            "candidate_notices": contrary,
            "unsearched": unsearched,
            "budget_per_phase": budget,
            "notice_targets": notices,
            "unscanned": unscanned,
        }))
    }
}

pub(crate) struct EvidenceView<'a, 'db> {
    pub store: &'a Archive,
    pub horizon: &'a InventoryReader<'db>,
    pub inventory: &'a ReadInventory,
}

impl EvidenceView<'_, '_> {
    pub(crate) fn signature(
        &self,
        id: Id,
        scope: &str,
        role: &str,
        trusted: &BTreeSet<PublicKey>,
    ) -> Option<Id> {
        self.signatures(id, scope, role, trusted).next()
    }

    pub(super) fn signatures<'a>(
        &'a self,
        id: Id,
        scope: &'a str,
        role: &'a str,
        trusted: &'a BTreeSet<PublicKey>,
    ) -> impl Iterator<Item = Id> + 'a {
        let readable = self.horizon.resolve(id).is_ok();
        self.inventory
            .attestations(id)
            .filter_map(move |(signature, record)| {
                (readable
                    && verify_attestation(record, id, scope, role, RESEARCH_POLICY, trusted)
                        .is_ok())
                .then_some(signature)
            })
    }
}
