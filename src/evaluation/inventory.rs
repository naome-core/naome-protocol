use super::{
    NoticeSearch, Query, Receipt,
    notice_coverage::{CoverageAuthority, Exclusion, SearchRole, search_role},
    rules::NoticeBudget,
};
use crate::{
    migration::Equivalence,
    profile::{Document, Kind, verify_attestation},
    store::{Archive, InventoryReader, Snapshot},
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
    identity_checks: BTreeSet<Id>,
    skipped_identity_checks: bool,
    sizes: BTreeMap<Id, usize>,
    complete_scan: Option<(usize, usize)>,
}

/// A suffix of the record order in the report's immutable snapshot.
#[derive(Clone, Copy, Serialize)]
pub(super) struct UnscannedRecords {
    after: Option<Id>,
    next: Id,
}

impl ReadInventory {
    pub(crate) fn for_replay() -> Self {
        Self {
            remaining_cache_bytes: Some(super::default_byte_limit()),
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
        store: &Archive,
        snapshot: &Snapshot,
        budget: usize,
    ) -> (Self, BTreeSet<Id>, Option<UnscannedRecords>) {
        let horizon = InventoryReader::materialized(store, snapshot);
        let mut records = snapshot.records();
        let mut inventory = Self::default();
        let mut frontier = BTreeSet::new();
        let mut after = None;
        for id in records.by_ref().take(budget) {
            after = Some(id);
            if !inventory.read(&horizon, id, true) {
                frontier.insert(id);
            }
        }
        let unscanned = records.next().map(|next| UnscannedRecords { after, next });
        (inventory, frontier, unscanned)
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

    pub(crate) fn identity_checks(&self) -> Result<&BTreeSet<Id>> {
        ensure!(
            !self.skipped_identity_checks,
            "identity check retention budget exhausted"
        );
        Ok(&self.identity_checks)
    }

    pub(crate) fn read(&mut self, horizon: &InventoryReader<'_>, id: Id, retain: bool) -> bool {
        let hidden = match horizon.read(id) {
            Ok(document) => {
                match search_role(&document) {
                    SearchRole::Notice => {
                        self.notices.insert(id);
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
        store: &Archive,
        horizon: &InventoryReader<'_>,
        query: &Query,
        out: &mut Receipt,
        budget_rule: &NoticeBudget,
        coverage: Option<&CoverageAuthority>,
    ) -> Result<()> {
        let records_only = !matches!(budget_rule, NoticeBudget::Objects);
        if let Some((records, bytes)) = self.complete_scan
            && (if records_only {
                records
            } else {
                horizon.member_count()
            }) <= query.budget
            && bytes <= query.byte_limit
        {
            out.visible_notices.extend(&self.notices);
            if let Some(coverage) = coverage {
                out.notice_search = Some(coverage_report(
                    coverage.version,
                    BTreeMap::new(),
                    BTreeSet::new(),
                ));
            }
            return Ok(());
        }

        let mut hidden = BTreeSet::new();
        let mut bytes_left = query.byte_limit;
        let mut records = 0;
        let mut after = None;
        let mut index = 0;
        'pages: loop {
            let limit = if matches!(budget_rule, NoticeBudget::CompactRecords) {
                128.min(query.budget.saturating_sub(index).saturating_add(1))
            } else {
                128
            };
            let page = if records_only {
                horizon.records_after(after, limit)?
            } else {
                horizon.objects_after(after, limit)?
            };
            let complete = page.len() < limit;
            for id in page {
                after = Some(id);
                let position = index;
                index += 1;
                if matches!(budget_rule, NoticeBudget::CompactRecords)
                    && (position >= query.budget || bytes_left == 0)
                {
                    out.unscanned_records_from = Some(id);
                    out.frontier.insert(id);
                    break 'pages;
                }
                if position >= query.budget {
                    out.frontier.insert(id);
                    continue;
                }
                if id.format().is_none() {
                    continue;
                }
                records += 1;
                let size = self.size(store, id)?;
                if size > bytes_left {
                    out.frontier.insert(id);
                    continue;
                }
                bytes_left -= size;
                if !self.inspected.contains_key(&id) {
                    let retain = self.reserve_cache_bytes(size);
                    self.read(horizon, id, retain);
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
                    if let Some((signature, _)) = self
                        .attestations(*id)
                        .find(|(_, attestation)| coverage.admits(attestation, *id))
                    {
                        classified.insert(*id, signature);
                        out.dependencies.insert(signature);
                        false
                    } else {
                        true
                    }
                });
            }
            let unresolved = out.frontier.union(&hidden).copied().collect();
            out.notice_search = Some(coverage_report(coverage.version, classified, unresolved));
        }
        out.frontier.extend(hidden.iter().copied());
        ensure!(
            hidden.is_empty(),
            "notice horizon contains inaccessible or opaque records"
        );
        ensure!(out.frontier.is_empty(), "notice search budget exhausted");
        if cacheable_scan {
            self.complete_scan = Some((records, query.byte_limit - bytes_left));
        }
        Ok(())
    }
}

fn coverage_report(
    version: Exclusion,
    classified: BTreeMap<Id, Id>,
    unresolved_records: BTreeSet<Id>,
) -> NoticeSearch {
    let mut report = NoticeSearch {
        complete: unresolved_records.is_empty(),
        unresolved_records,
        ..NoticeSearch::default()
    };
    match version {
        Exclusion::Occurrence => report.classified_occurrences = Some(classified),
        Exclusion::Record => report.classified_records = Some(classified),
    }
    report
}

impl UnscannedRecords {
    pub(super) fn expand(self, snapshot: &Snapshot, frontier: &mut BTreeSet<Id>) {
        frontier.extend(snapshot.records_after(self.after));
    }
}

enum GraphScan {
    Legacy,
    Compact { after: Option<Id> },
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
        self.with_read_view(|| {
            Self::argument_graph_report(
                InventoryReader::materialized(self, snapshot),
                target,
                purpose,
                budget,
                depth,
                GraphScan::Legacy,
            )
        })
    }

    /// Use a compact record frontier. The returned cursor can resume the scan at the same snapshot.
    pub fn argument_graph_page(
        &self,
        snapshot: &Snapshot,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
        after: Option<Id>,
    ) -> Result<Value> {
        self.with_read_view(|| {
            Self::argument_graph_report(
                InventoryReader::materialized(self, snapshot),
                target,
                purpose,
                budget,
                depth,
                GraphScan::Compact { after },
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
        after: Option<Id>,
    ) -> Result<Value> {
        self.with_read_view(|| {
            Self::argument_graph_report(
                self.inventory_reader(head)?,
                target,
                purpose,
                budget,
                depth,
                GraphScan::Compact { after },
            )
        })
    }

    fn argument_graph_report(
        inventory: InventoryReader<'_>,
        target: Id,
        purpose: &str,
        budget: usize,
        depth: usize,
        scan: GraphScan,
    ) -> Result<Value> {
        let mut after = match scan {
            GraphScan::Legacy => None,
            GraphScan::Compact { after } => after,
        };
        if let Some(id) = after {
            ensure!(
                id.format().is_some() && inventory.contains(id)?,
                "scan cursor is outside the snapshot record inventory"
            );
        }
        let compact = matches!(scan, GraphScan::Compact { .. });
        let mut remaining = budget;
        let mut unscanned = None;
        let mut unsearched = BTreeSet::new();
        let mut arguments = Vec::new();
        let mut notices: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        'pages: loop {
            let limit = if compact {
                remaining.saturating_add(1).min(64)
            } else {
                64
            };
            let page = inventory.records_after(after, limit)?;
            if page.is_empty() {
                break;
            }
            for id in page {
                if remaining == 0 {
                    if compact {
                        unscanned = Some(UnscannedRecords { after, next: id });
                        break 'pages;
                    }
                    unsearched.insert(id);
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
        let mut report = json!({
            "snapshot": inventory.id()?,
            "source": inventory.source(),
            "target": target,
            "arguments": arguments,
            "dependencies": graph,
            "candidate_notices": contrary,
            "unsearched": unsearched,
            "budget_per_phase": budget,
        });
        if compact {
            // A notice and the argument exposing its premise may fall on different pages.
            // Keep the endpoints of every readable notice for the cross-page join.
            report["notice_targets"] = json!(notices);
            report["unscanned"] = json!(unscanned);
        }
        Ok(report)
    }
}

pub(crate) struct EvidenceView<'a, 'db> {
    pub store: &'a Archive,
    pub horizon: &'a InventoryReader<'db>,
    pub inventory: &'a ReadInventory,
    pub aliases: &'a Equivalence,
}

impl EvidenceView<'_, '_> {
    pub(crate) fn signature(
        &self,
        id: Id,
        scope: &str,
        role: &str,
        trusted: &BTreeSet<String>,
    ) -> Option<Id> {
        for endpoint in self.aliases.members(id) {
            if self.horizon.resolve(endpoint).is_err() {
                continue;
            }
            for (signature, record) in self.inventory.attestations(endpoint) {
                if verify_attestation(record, endpoint, scope, role, "research-policy-1", trusted)
                    .is_ok()
                {
                    return Some(signature);
                }
            }
        }
        None
    }
}
