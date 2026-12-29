mod origin;
mod prospective;

use crate::{
    evaluation::{
        Assessment, EvidenceView, ReadInventory, assess_with_inventory,
        correction::{MeasurementUse, Notice},
        dependency_correction::{
            CorrectionImpact, CorrectionKeys, DependencyCorrection, admitted_corrections,
            correction_keys,
        },
        rebuild_receipt,
    },
    profile::{Document, Kind, RESEARCH_POLICY},
    store::{AccessUse, Archive, InventoryReader, Snapshot},
    wire::Id,
};
use RejectionCode::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A recipient may constrain all origins together or pin each signed argument.
/// Omission still requires an admitted witness for every declared origin.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OriginExpectation {
    Uniform(String),
    PerArgument(
        #[serde(deserialize_with = "crate::profile::unique_json::named")] BTreeMap<Id, String>,
    ),
    #[default]
    #[serde(skip)]
    Declared,
}

impl From<&str> for OriginExpectation {
    fn from(origin: &str) -> Self {
        Self::Uniform(origin.to_owned())
    }
}

impl OriginExpectation {
    fn declared(&self) -> bool {
        matches!(self, Self::Declared)
    }
}

crate::profile::unique_json::json_object! {
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Case {
        /// Extra inputs to verify at the independently supplied cutoff.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub features: Vec<Id>,
        pub receipt: Id,
        #[serde(default, skip_serializing_if = "OriginExpectation::declared")]
        pub origin: OriginExpectation,
        #[serde(default)]
        pub condition: Option<Id>,
        /// Optional exact witnesses. Otherwise find surviving signatures at the review horizon.
        #[serde(default)]
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub origin_attestations: BTreeSet<Id>,
        /// Declare on every row to request cross-partition independence.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub partition: Option<String>,
    }
}
crate::profile::unique_json::json_object! {
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct ReviewRequest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub feature_cutoff: Option<Id>,
        #[serde(default)]
        pub forecast_plan: Option<Id>,
        pub horizon: Id,
        /// The recipient independently admits this policy.
        pub policy: Id,
        #[serde(default)]
        pub standing: ReviewStanding,
        pub cases: Vec<Case>,
        #[serde(default)]
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub independent_roles: BTreeSet<String>,
    }
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStanding {
    #[default]
    Current,
    Historical,
}

#[derive(Debug, Serialize)]
pub struct Review {
    pub horizon: Id,
    pub checked_at: u64,
    pub rows: Vec<ReviewRow>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCode {
    InvalidCase,
    InvalidEvidence,
    InputUnavailable,
    ReplayMismatch,
    PolicyMismatch,
    OriginUnverified,
    ReleaseUnverified,
    OutcomeExposed,
    ReassessmentRequired,
    PartitionConflict,
    DuplicateCase,
    MissingIndependenceAxis,
}

#[derive(thiserror::Error, Clone, Debug, Serialize)]
#[error("{detail}")]
pub struct Rejection {
    pub code: RejectionCode,
    pub detail: String,
}

impl RejectionCode {
    fn reason(self, detail: impl std::fmt::Display) -> Rejection {
        Rejection {
            code: self,
            detail: detail.to_string(),
        }
    }
}

impl Rejection {
    fn from_error(error: anyhow::Error) -> Self {
        error
            .downcast()
            .unwrap_or_else(|error| InvalidEvidence.reason(error))
    }
}

#[derive(Debug, Serialize)]
pub struct ReviewRow {
    pub receipt: Id,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub argument_origins: BTreeMap<Id, String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub origin_attestations: BTreeSet<Id>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub release_attestations: BTreeSet<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection: Option<Rejection>,
}

struct ValidatedCase {
    groups: BTreeSet<(String, Id)>,
    release_attestations: BTreeSet<Id>,
    origins: origin::Verified,
}

struct ReviewTrust {
    policy: Document,
    keys: crate::profile::RoleKeys,
    correction_keys: CorrectionKeys,
    inventory: ReadInventory,
}

fn policy_keys(policy: &Document) -> Result<crate::profile::RoleKeys> {
    ensure!(
        policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
        crate::store::ArchiveError::UnsupportedReviewPolicy
    );
    policy.role_keys()
}

impl ReviewTrust {
    fn admits_notice(&self, id: Id, usage: MeasurementUse<'_>) -> bool {
        !matches!(
            self.inventory
                .notice_signature(id, self.keys.get("notice"), usage),
            Ok(None)
        )
    }

    fn signatures<'a>(
        &'a self,
        inventory: &'a ReadInventory,
        target: Id,
        scope: &'a str,
        role: &'a str,
    ) -> impl Iterator<Item = Id> + 'a {
        self.keys
            .get(role)
            .into_iter()
            .flat_map(move |keys| inventory.verified_signatures(target, scope, role, keys))
    }
}

// All reads at one review cut share its membership proofs. A review always
// requires its own read grant. A point disclosure is insufficient.
struct ReviewView<'a> {
    snapshot: &'a Snapshot,
    reader: InventoryReader<'a>,
}

impl<'a> ReviewView<'a> {
    fn new(store: &'a Archive, snapshot: &'a Snapshot) -> Self {
        Self {
            snapshot,
            reader: InventoryReader::materialized(store, snapshot),
        }
    }

    fn resolve(&self, id: Id) -> Result<Vec<u8>> {
        Ok(self.reader.resolve_with(id, AccessUse::ReviewRead)?.0)
    }

    fn read(&self, id: Id) -> Result<Document> {
        self.reader.archive.read_with(id, |key| self.resolve(key))
    }

    fn chunk(&self, id: Id, remaining: u64) -> Result<Vec<u8>> {
        Ok(self
            .reader
            .resolve_chunk(id, remaining, AccessUse::ReviewRead)?
            .0)
    }

    fn feature_notice_blocks(
        &self,
        roots: &[Id],
        members: &BTreeSet<Id>,
        notices: &BTreeMap<Id, Vec<Id>>,
        trust: &ReviewTrust,
    ) -> Result<bool> {
        let records = members
            .iter()
            .copied()
            .filter(|id| id.is_record())
            .map(|id| {
                let bytes = self.resolve(id)?;
                let record = crate::wire::Record::decode(&bytes)?;
                let doc = Document::decode(&record).ok();
                let inputs = match &doc {
                    Some(doc) => [record.profile, record.access]
                        .into_iter()
                        .chain(doc.active_links().map(|edge| edge.target))
                        .collect::<Vec<_>>(),
                    None => record.inputs().collect(),
                };
                Ok((id, (doc, inputs)))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let document = |id| records.get(&id).and_then(|(doc, _)| doc.as_ref());
        let mut reports = BTreeMap::new();
        let mut pending: Vec<_> = roots.iter().map(|&id| (id, None)).collect();
        let mut visited = BTreeSet::new();
        while let Some((id, enclosing)) = pending.pop() {
            // A collection cannot impose its own scope or measurement on a member.
            // A scientific use can supply coordinates for its same-scope premises.
            let context = match document(id) {
                Some(doc)
                    if doc.kind != Kind::Argument
                        && enclosing.and_then(document).is_some_and(|parent| {
                            parent.scope == doc.scope
                                && (parent.kind == Kind::Argument
                                    || (matches!(parent.kind, Kind::Occurrence | Kind::Projection)
                                        && !matches!(
                                            doc.kind,
                                            Kind::Occurrence | Kind::Projection
                                        )))
                        }) =>
                {
                    enclosing
                }
                Some(_) => Some(id),
                None if id.is_record() => None,
                None => enclosing,
            };
            if !visited.insert((id, context)) {
                continue;
            }
            if let Some(notices) = notices.get(&id) {
                let owner = context.and_then(document);
                let (common, report) = match owner {
                    Some(doc) if doc.kind == Kind::Argument => (
                        MeasurementUse::for_argument(doc, document).unwrap_or_default(),
                        reports
                            .entry(context)
                            .or_insert_with(|| MeasurementUse::reports(doc, document))
                            .as_ref()
                            .and_then(|resolve| resolve(id)),
                    ),
                    _ => (
                        owner.map(MeasurementUse::from_reading).unwrap_or_default(),
                        None,
                    ),
                };
                if common.uses(report).any(|measurement| {
                    notices.iter().any(|&id| {
                        let notice = Notice(&trust.inventory.documents[&id]);
                        let scope = owner.map_or(notice.0.scope.as_str(), |doc| doc.scope.as_str());
                        notice.blocks_use(scope, measurement)
                            && trust.admits_notice(id, measurement)
                    })
                }) {
                    return Ok(true);
                }
            }
            if let Some((_, inputs)) = records.get(&id) {
                pending.extend(inputs.iter().map(|&input| (input, context)));
            }
        }
        Ok(false)
    }
}

struct Reviewer<'a> {
    before: Option<ReviewView<'a>>,
    after: ReviewView<'a>,
    partitioned: bool,
    request: &'a ReviewRequest,
    trust: ReviewTrust,
    checked_at: u64,
    // A bounded working set for the most recently replayed historical inventory.
    historical: Option<(Id, Snapshot, ReadInventory)>,
    cutoff_payloads: prospective::CutoffPayloads,
}

impl Reviewer<'_> {
    fn origins(
        &self,
        case: &Case,
        receipt: &Document,
        bytes: usize,
        steps: usize,
    ) -> Result<origin::Verified> {
        let bound = &case.origin_attestations;
        if bound.is_empty() {
            return origin::attestations(
                self.after.reader.archive,
                self.after.snapshot,
                receipt,
                &case.origin,
                &mut crate::store::ReadBudget::new(bytes),
                steps,
            );
        }
        let arguments =
            origin::declared_arguments(|id| self.after.reader.read(id), receipt, &case.origin)?;
        let mut witnesses = BTreeSet::new();
        for &argument in arguments.keys() {
            let signature = self
                .trust
                .signatures(
                    &self.trust.inventory,
                    argument,
                    &receipt.scope,
                    "data-origin",
                )
                .find(|id| bound.contains(id))
                .context("missing bound, admitted data-origin attestation")?;
            witnesses.insert(signature);
        }
        ensure!(
            bound.len() == witnesses.len(),
            "ambiguous origin attestations"
        );
        Ok(origin::Verified {
            arguments,
            witnesses,
        })
    }

    fn validate(&mut self, ex: &Case) -> Result<ValidatedCase> {
        let request = self.request;
        let store = self.after.reader.archive;
        let after = self.after.snapshot;

        let receipt_id = ex.receipt;
        let condition = ex.condition;
        ensure!(
            ex.features.is_empty() || request.feature_cutoff.is_some(),
            InvalidCase.reason("features require a feature cutoff")
        );
        ensure!(
            request.forecast_plan.is_none() || !ex.features.is_empty(),
            InvalidCase.reason("a forecast requires cutoff inputs")
        );
        ensure!(
            !self.partitioned || ex.partition.as_ref().is_some_and(|s| !s.trim().is_empty()),
            InvalidCase.reason("every partitioned case needs a nonblank partition")
        );
        let receipt = self
            .after
            .read(receipt_id)
            .map_err(|e| InputUnavailable.reason(e))?;
        ensure!(
            receipt.kind == Kind::Assessment,
            InvalidCase.reason("expected assessment")
        );
        let claim = receipt.one("claim")?;
        let original = crate::evaluation::native_assessment_query(&receipt)?;
        ensure!(
            original.policy == request.policy,
            PolicyMismatch.reason("receipt policy differs from admitted review policy")
        );
        let receipt_head = receipt.one("snapshot")?;
        if self
            .historical
            .as_ref()
            .is_none_or(|(head, _, _)| *head != receipt_head)
        {
            let cut = store.receipt_horizon(after, receipt_head)?;
            // A controlled release needs its own historical notice scan, even
            // for a receipt whose evaluation stopped before reaching a witness.
            let inventory = if request.forecast_plan.is_some() {
                ReadInventory::load(store, &cut, true, |_, _| {})?
            } else {
                ReadInventory::for_replay()
            };
            self.historical = Some((receipt_head, cut, inventory));
        }
        let (historical_head, historical, inventory) =
            self.historical.as_mut().expect("selected horizon");
        let rebuilt = rebuild_receipt(
            store,
            historical,
            *historical_head,
            original,
            &receipt,
            inventory,
        )?;
        ensure!(
            rebuilt.identity == receipt_id,
            ReplayMismatch.reason("receipt fields or dependencies do not replay")
        );
        let mut original = rebuilt.query;
        let replay = rebuilt.receipt;

        ensure!(
            condition.is_none() || replay.judgment.is_none(),
            InvalidCase.reason("a primary judgment covers the complete submitted evidence")
        );
        let selected = (condition.is_some()
            || request.standing == ReviewStanding::Current && replay.judgment.is_none())
        .then(|| replay.claim_standing(condition))
        .transpose()?;
        let origins = self
            .origins(ex, &receipt, rebuilt.bytes_left, original.budget)
            .map_err(|error| OriginUnverified.reason(error))?;
        let roots: Vec<_> = std::iter::once(receipt_id)
            .chain(origins.witnesses.iter().copied())
            .collect();
        let witnesses = prospective::witnesses(self, &receipt, &original.arguments)?;
        let mut axes = BTreeSet::from([("claim".to_owned(), claim)]);
        let roles = &request.independent_roles;
        let check_notices =
            request.standing == ReviewStanding::Current && !self.trust.inventory.notices.is_empty();
        // Reuse the records checked for access below. Keep only the active
        // edges, and require a readable profile only on a reached active path.
        let mut active = BTreeMap::new();
        let mut include = |id, record: &crate::wire::Record, doc: Result<Document>| {
            let links = doc.map(|doc| {
                [(record.profile, None), (record.access, None)]
                    .into_iter()
                    .chain(
                        doc.active_links()
                            .map(|edge| (edge.target, roles.get(&edge.role))),
                    )
                    .collect::<Vec<_>>()
            });
            active.insert(id, links);
        };
        let features = self
            .before
            .as_ref()
            .map_or_else(Default::default, |before| {
                store.dependency_walk(
                    &ex.features,
                    before.snapshot.objects.len(),
                    crate::store::EVIDENCE_DEPTH,
                    |id, record| {
                        if !roles.is_empty() {
                            include(id, record, Document::decode(record));
                        }
                        false
                    },
                    |id| before.resolve(id),
                )
            });
        // The replay just reverified these exact reads. The review still needs
        // fresh read permission for every block.
        let mut reads = BTreeSet::new();
        for branch in &replay.branches {
            if let crate::evaluation::ReceiptBranch::Calculation { calculation } = branch {
                reads.extend(calculation.source_reads.keys().copied());
            }
        }
        let horizon = &self.after.reader;
        let closure = crate::science::walk_sources(
            &roots,
            after.objects.len(),
            |id| reads.contains(&id),
            |id, mode| {
                if mode == crate::science::Read::ChunkAccess {
                    let acl = horizon.read_access(id, false)?;
                    store.check_access(acl, |policy| AccessUse::ReviewRead.permits(policy))?;
                    Ok(vec![])
                } else {
                    self.after.resolve(id)
                }
            },
            |id, record, doc| {
                if check_notices || !roles.is_empty() {
                    include(id, record, doc);
                }
                Ok(())
            },
        )?;
        ensure!(
            features.frontier.is_empty() && closure.frontier.is_empty(),
            InputUnavailable.reason("unavailable, late, or prohibited review input")
        );
        let mut evidence_inputs = |roots: &[Id]| {
            crate::store::reachable(roots.iter().copied(), |id, pending| {
                if id.is_record() {
                    for &(target, role) in active[&id]
                        .as_ref()
                        .map_err(|error| InvalidEvidence.reason(error))?
                    {
                        if let Some(role) = role {
                            axes.insert((role.clone(), target));
                        }
                        pending.push(target);
                    }
                }
                Ok(())
            })
        };
        if !roles.is_empty() {
            evidence_inputs(&ex.features)?;
        }
        let dependencies = if check_notices || !roles.is_empty() {
            evidence_inputs(&roots)?
        } else {
            BTreeSet::new()
        };
        if request.standing == ReviewStanding::Current {
            let trust = &mut self.trust;
            ensure!(
                trust.inventory.notice_search_complete(),
                InputUnavailable.reason(
                    "requested notice horizon has unreadable notices or records of unknown kind"
                )
            );
            if original.current_at.is_some() {
                original.current_at = Some(self.checked_at);
            }
            let Assessment {
                receipt: current,
                withdrawals,
                ..
            } = assess_with_inventory(store, after, &original, &mut trust.inventory)?;
            ensure!(
                current.horizon_complete
                    && current.frontier.is_empty()
                    && current.judgment == replay.judgment
                    && (selected.is_none() || Some(current.claim_standing(condition)?) == selected)
                    && current.result.is_some() == replay.result.is_some()
                    && current.synthesis == replay.synthesis
                    && current.interpretations == replay.interpretations
                    && current.same_observations(&replay, condition)?
                    && current.applicable_notices == replay.applicable_notices,
                ReassessmentRequired
                    .reason("evidence requires reassessment at the requested notice horizon")
            );
            let evidence = EvidenceView {
                horizon,
                inventory: &trust.inventory,
            };
            let corrections = admitted_corrections(
                &evidence,
                &trust.correction_keys,
                &trust.policy,
                original.budget,
                &crate::store::ReadBudget::new(original.byte_limit),
            )?;
            let siblings = condition
                .filter(|_| !corrections.is_empty())
                .map(|id| current.sibling_review_edges(receipt_id, id, &trust.inventory))
                .unwrap_or_default();
            for admitted in corrections {
                ensure!(
                    admitted
                        .correction
                        .exposure(&evidence, &ex.features, &features)?
                        == CorrectionImpact::Outside
                        && admitted.correction.exposure_where(
                            &evidence,
                            &roots,
                            &closure,
                            |record, edge| !siblings.contains(&(
                                record,
                                edge.role.as_str(),
                                edge.target
                            ))
                        )? == CorrectionImpact::Outside,
                    ReassessmentRequired.reason(
                        "an admitted input correction requires reassessment of a review dependency"
                    )
                );
            }
            let mut feature_notices = BTreeMap::<Id, Vec<Id>>::new();
            let targets = features.visited.union(&dependencies);
            for (id, hits) in trust.inventory.matching_notices(targets) {
                let notice = &trust.inventory.documents[&id];
                if DependencyCorrection::is_correction(notice) {
                    continue;
                }
                // A warrant's exclusion applies to the evidence's use. An
                // independent feature cannot reuse that exclusion.
                let correction = Notice(notice);
                // A notice already applied to the argument can independently
                // withdraw the signature selected for this review.
                let affects_target = |&target: &Id| {
                    let origin = origins.witnesses.contains(&target);
                    if !origin
                        && (!dependencies.contains(&target)
                            || current.applicable_notices.contains(&id)
                            || withdrawals.excludes_target(id, target))
                    {
                        return false;
                    }
                    let docs = &trust.inventory.documents;
                    let measurement = docs
                        .get(&target)
                        .and_then(|doc| {
                            let item = if doc.kind == Kind::Attestation {
                                docs.get(&doc.one("signed-original").ok()?)?
                            } else {
                                doc
                            };
                            match item.kind {
                                Kind::Argument => {
                                    MeasurementUse::for_argument(item, |id| docs.get(&id))
                                }
                                Kind::Occurrence | Kind::Projection => {
                                    Some(MeasurementUse::from_reading(item))
                                }
                                _ => None,
                            }
                        })
                        .unwrap_or_default();
                    (!origin || correction.blocks_use(&receipt.scope, measurement))
                        && trust.admits_notice(id, measurement)
                };
                let affects_evidence =
                    correction.in_scope(&receipt.scope) && hits.iter().any(affects_target);
                ensure!(
                    !affects_evidence,
                    ReassessmentRequired.reason("an admitted notice affects a review dependency")
                );
                for target in hits.into_iter().filter(|id| features.visited.contains(id)) {
                    feature_notices.entry(target).or_default().push(id);
                }
            }
            ensure!(
                feature_notices.is_empty()
                    || !self
                        .before
                        .as_ref()
                        .context("missing feature cutoff")?
                        .feature_notice_blocks(
                            &ex.features,
                            &features.visited,
                            &feature_notices,
                            trust,
                        )?,
                ReassessmentRequired.reason("an admitted notice affects a review dependency")
            );
        }
        for axis in &request.independent_roles {
            ensure!(
                axes.iter().any(|(role, _)| role == axis),
                MissingIndependenceAxis.reason(format!("unknown independence axis {axis}"))
            );
        }
        Ok(ValidatedCase {
            groups: axes,
            origins,
            release_attestations: witnesses,
        })
    }
}

impl Archive {
    /// Verify each original and delegated argument and return the actual witnesses.
    pub fn verify_origin(&self, s: &Snapshot, receipt: Id, origin: &str) -> Result<BTreeSet<Id>> {
        self.with_read_view(|| {
            let (d, _, verified) = self.verified_receipt(s, receipt)?;
            origin::attestations(
                self,
                s,
                &d,
                &origin.into(),
                &mut crate::store::ReadBudget::new(verified.bytes_left),
                verified.query.budget,
            )
            .map(|verified| verified.witnesses)
        })
    }

    /// Check existing receipts in one stable read view. No new records are issued.
    pub fn review_evidence(&self, request: &ReviewRequest) -> Result<Review> {
        self.with_read_view(|| {
            let after = self.head(request.horizon)?;
            let cutoff = request
                .feature_cutoff
                .map(|id| InventoryReader::materialized(self, &after).study_cut(id))
                .transpose()?;
            if let Some(before) = &cutoff {
                ensure!(
                    before.objects.is_subset(&after.objects),
                    "feature cutoff outside outcome history"
                );
            }
            // Group work by the reported horizon during the existing inventory scan.
            // This is a scheduling hint only. Each row still reads its own receipt
            // under the requested permissions and verifies the actual snapshot.
            let mut heads: BTreeMap<_, _> = request
                .cases
                .iter()
                .map(|c| (c.receipt, c.receipt))
                .collect();
            let policy = self.read(&after, request.policy, "read")?;
            let trust = ReviewTrust {
                keys: policy_keys(&policy)?,
                correction_keys: correction_keys(&policy)?,
                policy,
                inventory: ReadInventory::load(
                    self,
                    &after,
                    request.standing == ReviewStanding::Current,
                    |id, doc| {
                        if let Some(head) = heads.get_mut(&id)
                            && let Ok(snapshot) = doc.one("snapshot")
                        {
                            *head = snapshot;
                        }
                    },
                )?,
            };
            let checked_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let before = cutoff.as_ref().map(|cut| ReviewView::new(self, cut));
            let mut review = Reviewer {
                partitioned: request.cases.iter().any(|case| case.partition.is_some()),
                cutoff_payloads: before
                    .as_ref()
                    .filter(|_| request.forecast_plan.is_some() && !request.cases.is_empty())
                    .map(prospective::CutoffPayloads::load)
                    .unwrap_or_default(),
                before,
                after: ReviewView::new(self, &after),
                checked_at,
                request,
                trust,
                historical: None,
            };
            // Only eligible rows establish partition assignments. Decide conflicts across
            // the whole request before admitting any member of a shared group.
            let mut partitions = BTreeMap::new();
            let mut validated = BTreeMap::new();
            let mut cases: Vec<_> = request.cases.iter().collect();
            cases.sort_by_key(|ex| heads[&ex.receipt]);
            for ex in cases {
                let std::collections::btree_map::Entry::Vacant(slot) = validated.entry(ex) else {
                    continue;
                };
                let row = review.validate(ex).map_err(Rejection::from_error);
                if let (Ok(case), Some(name)) = (&row, ex.partition.as_deref()) {
                    for group in &case.groups {
                        let partition = Some(name);
                        let assigned = partitions.entry(group.clone()).or_insert(partition);
                        if *assigned != partition {
                            *assigned = None;
                        }
                    }
                }
                slot.insert(row);
            }
            let mut rows = Vec::with_capacity(request.cases.len());
            let mut exact_rows = BTreeSet::new();
            for ex in &request.cases {
                let rejection = match &validated[ex] {
                    Err(error) => Some(error.clone()),
                    Ok(case) if case.groups.iter().any(|g| partitions.get(g) == Some(&None)) => {
                        Some(
                            PartitionConflict.reason("shared ancestor crosses declared partitions"),
                        )
                    }
                    Ok(_) if !exact_rows.insert((ex.receipt, ex.condition, &ex.features)) => {
                        Some(DuplicateCase.reason("duplicate review case"))
                    }

                    Ok(_) => None,
                };
                let checked = validated[ex].as_ref().ok();
                rows.push(ReviewRow {
                    receipt: ex.receipt,
                    rejection,
                    argument_origins: checked
                        .map(|v| v.origins.arguments.clone())
                        .unwrap_or_default(),
                    origin_attestations: checked
                        .map(|v| v.origins.witnesses.clone())
                        .unwrap_or_default(),
                    release_attestations: checked
                        .map(|v| v.release_attestations.clone())
                        .unwrap_or_default(),
                });
            }
            Ok(Review {
                horizon: request.horizon,
                checked_at,
                rows,
            })
        })
    }
}
