mod origin;
mod prospective;

use crate::prelude::*;
use crate::{
    evaluation::{
        EvidenceView, ReadInventory, RebuiltReceipt, assess_with_inventory,
        correction::{MeasurementUse, Notice},
        dependency_correction::{
            CorrectionImpact, CorrectionKeys, DependencyCorrection, admitted_corrections,
            correction_keys,
        },
        rebuild_receipt,
    },
    store::{AccessUse, Archive, InventoryReader, Snapshot},
};
use RejectionCode::*;

/// A recipient may constrain all origins together or pin each signed argument.
/// Omission still requires an admitted witness for every declared origin.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OriginExpectation {
    Uniform(String),
    PerArgument(#[serde(deserialize_with = "unique_json::named")] BTreeMap<Id, String>),
    #[default]
    #[serde(skip)]
    Declared,
}

impl<T: Into<String>> From<T> for OriginExpectation {
    fn from(origin: T) -> Self {
        Self::Uniform(origin.into())
    }
}

impl OriginExpectation {
    fn declared(&self) -> bool {
        matches!(self, Self::Declared)
    }
}

json_object! {
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Case {
        /// Extra inputs to verify at the independently supplied cutoff.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub inputs: Vec<Id>,
        pub receipt: Id,
        #[serde(default, skip_serializing_if = "OriginExpectation::declared")]
        pub origin: OriginExpectation,
        #[serde(default)]
        pub condition: Option<Id>,
        /// Optional exact witnesses. Otherwise find surviving signatures at the review horizon.
        #[serde(default)]
        #[serde(deserialize_with = "unique_json::set")]
        pub origin_attestations: IdSet,
        /// Declare on every row to request independence between groups.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
    }
}
json_object! {
    /// The recipient chooses the earlier inventory and the constraints to verify.
    #[derive(Debug, Clone)]
    pub struct Commitment {
        pub cutoff: Id,
        /// Require an admitted controlled release for this exact plan.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub plan: Option<Id>,
        /// Pin the exact uses on each original argument, including delegated evidence.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub bindings: Vec<Link>,
        /// Conceal these additional argument roles under the controlled release.
        #[serde(default, deserialize_with = "unique_json::set", skip_serializing_if = "BTreeSet::is_empty")]
        pub concealed_roles: BTreeSet<String>,
    }
}

json_object! {
    #[derive(Debug, Clone)]
    pub struct ReviewRequest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub commitment: Option<Commitment>,
        pub horizon: Id,
        /// The recipient independently admits this policy.
        pub policy: Id,
        #[serde(default)]
        pub standing: ReviewStanding,
        pub cases: Vec<Case>,
        #[serde(default)]
        #[serde(deserialize_with = "unique_json::set")]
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

fn require_case(valid: bool, detail: &'static str) -> Result<()> {
    ensure!(valid, InvalidCase.reason(detail));
    Ok(())
}

impl Rejection {
    fn from_error(error: anyhow::Error) -> Self {
        error
            .downcast()
            .unwrap_or_else(|error| InvalidEvidence.reason(error))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewRow {
    pub receipt: Id,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub argument_origins: BTreeMap<Id, String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub origin_attestations: IdSet,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub release_attestations: IdSet,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection: Option<Rejection>,
}

type Axes<'a> = BTreeSet<(&'a str, Id)>;

struct ReviewTrust {
    policy: Document,
    keys: crate::profile::RoleKeys,
    correction_keys: CorrectionKeys,
    inventory: ReadInventory,
}

fn policy_keys(policy: &Document) -> Result<crate::profile::RoleKeys> {
    ensure!(
        policy.is_research_policy(),
        crate::store::ArchiveError::UnsupportedReviewPolicy
    );
    policy.role_keys()
}

impl ReviewTrust {
    fn signatures<'a>(
        &'a self,
        target: Id,
        scope: &'a str,
        role: &'a str,
    ) -> impl Iterator<Item = Id> + 'a {
        self.inventory
            .verified_signatures(target, scope, role, self.keys.get(role))
    }

    fn blocks(
        &self,
        inventory: &ReadInventory,
        notice: Id,
        scope: Option<&str>,
        usage: MeasurementUse<'_>,
    ) -> bool {
        let doc = &inventory.documents[&notice];
        Notice(doc).blocks_use(scope.unwrap_or(&doc.scope), usage)
            && inventory.may_have_authority(notice, &self.keys, usage)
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
        Archive::read_with(id, |key| self.resolve(key))
    }

    fn input(&self, id: Id) -> Result<Document> {
        self.read(id).map_err(|e| InputUnavailable.reason(e).into())
    }
}

/// Retain only the active links used for independence or notice checks.
/// A cutoff member can also occur in the receipt. Each walk must still
/// authorize it, even when both read the same immutable bytes.
#[derive(Default)]
struct ReviewInputs<'a> {
    edges: BTreeMap<Id, Vec<(Id, Option<&'a str>)>>,
    opaque: BTreeMap<Id, anyhow::Error>,
    uncached: Documents,
}

impl ReviewInputs<'_> {
    fn input_notice_blocks(
        &self,
        roots: &[Id],
        members: &IdSet,
        notices: &BTreeMap<Id, Vec<Id>>,
        trust: &ReviewTrust,
    ) -> bool {
        let document = |id| {
            members.get(&id)?;
            trust
                .inventory
                .documents
                .get(&id)
                .or_else(|| self.uncached.get(&id))
        };
        let mut uses = BTreeMap::new();
        let mut pending: Vec<_> = roots.iter().map(|&id| (id, None)).collect();
        let mut visited = BTreeSet::new();
        while let Some((id, enclosing)) = pending.pop() {
            // A collection cannot impose its own scope or measurement on a member.
            // A scientific use can supply coordinates for its same-scope premises.
            let reading = |kind| matches!(kind, Kind::Occurrence | Kind::Projection);
            let context = match document(id) {
                Some(doc) => enclosing
                    .filter(|&parent| {
                        document(parent).is_some_and(|p| {
                            p.scope == doc.scope
                                && doc.kind != Kind::Argument
                                && (p.kind == Kind::Argument
                                    || reading(p.kind) && !reading(doc.kind))
                        })
                    })
                    .or(Some(id)),
                None if id.is_record() => None,
                None => enclosing,
            };
            if !visited.insert((id, context)) {
                continue;
            }
            if let Some(notices) = notices.get(&id) {
                let owner = context.and_then(document);
                let (common, reports) = uses.entry(context).or_insert_with(|| {
                    let Some(doc) = owner else {
                        return (MeasurementUse::default(), None);
                    };
                    let reports = (doc.kind == Kind::Argument)
                        .then(|| MeasurementUse::reports(doc, document))
                        .flatten();
                    (MeasurementUse::for_document(doc, document), reports)
                });
                let report = reports.as_ref().and_then(|resolve| resolve(id));
                let scope = owner.map(|doc| doc.scope.as_str());
                if common.uses(report).any(|usage| {
                    notices
                        .iter()
                        .any(|&id| trust.blocks(&trust.inventory, id, scope, usage))
                }) {
                    return true;
                }
            }
            if let Some(inputs) = self.edges.get(&id) {
                pending.extend(inputs.iter().map(|&(input, _)| (input, context)));
            }
        }
        false
    }
}

// A commitment always travels with the exact earlier inventory that was
// verified for this request. Only controlled releases need payload comparisons.
struct Cutoff<'a> {
    terms: &'a Commitment,
    pins: BTreeMap<(&'a str, &'a str), Id>,
    view: ReviewView<'a>,
    payloads: std::cell::OnceCell<prospective::CutoffPayloads>,
}

struct Reviewer<'a> {
    before: Option<Cutoff<'a>>,
    after: ReviewView<'a>,
    grouped: bool,
    request: &'a ReviewRequest,
    trust: ReviewTrust,
    checked_at: u64,
    // A bounded working set for the most recently replayed historical inventory.
    historical: Option<(Id, Snapshot, ReadInventory)>,
}

impl<'a> Reviewer<'a> {
    fn release(&self) -> Option<(&Cutoff<'a>, Id)> {
        let cutoff = self.before.as_ref()?;
        Some((cutoff, cutoff.terms.plan?))
    }

    fn origins(
        &self,
        case: &Case,
        receipt: &Document,
        verified: &RebuiltReceipt,
    ) -> Result<origin::Verified> {
        let bound = &case.origin_attestations;
        if bound.is_empty() {
            return origin::attestations(&self.after, receipt, &case.origin, verified);
        }
        let arguments =
            origin::declared_arguments(|id| self.after.reader.read(id), receipt, &case.origin)?;
        let mut witnesses = BTreeSet::new();
        for &argument in arguments.keys() {
            let signature = self
                .trust
                .signatures(argument, &receipt.scope, "data-origin")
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

    /// Pins constrain the signed uses, independently of any extra inputs the
    /// caller supplies for availability and independence checks.
    fn committed_inputs(&self, case: &Case, origins: &origin::Verified) -> Result<Vec<Id>> {
        let Some(Cutoff { terms: c, pins, .. }) = &self.before else {
            return Ok(vec![]);
        };
        let mut roots = case.inputs.clone();
        roots.extend(c.plan);
        if c.bindings.is_empty() && c.concealed_roles.is_empty() {
            return Ok(roots);
        }
        require_case(
            pins.len() == c.bindings.len(),
            "duplicate commitment binding",
        )?;
        roots.extend(c.bindings.iter().map(|e| e.target));
        require_case(
            c.concealed_roles.is_empty() || c.plan.is_some(),
            "concealed roles need a controlled release",
        )?;
        let mut original = false;
        for &id in origins.arguments.keys() {
            let arg = self.after.input(id)?;
            if arg.argument_method() == Some(crate::evaluation::Method::Delegated) {
                continue;
            }
            original = true;
            let mut matched = BTreeSet::new();
            let mut concealed = BTreeSet::new();
            for link in arg.inputs.iter().filter(|e| arg.is_premise(&e.role)) {
                if c.concealed_roles.contains(&link.role) {
                    concealed.insert(&link.role);
                }
                let slot = (link.role.as_str(), link.qualifier.as_str());
                if let Some(&target) = pins.get(&slot) {
                    require_case(
                        target == link.target && matched.insert(slot),
                        "ambiguous or different committed input",
                    )?;
                }
            }
            require_case(
                matched.len() == pins.len() && concealed.len() == c.concealed_roles.len(),
                "missing committed role or input",
            )?;
        }
        require_case(original, "no original argument for commitment")?;
        Ok(roots)
    }

    fn validate(&mut self, ex: &Case) -> Result<(Axes<'a>, ReviewRow)> {
        let request = self.request;
        let store = self.after.reader.archive;
        let after = self.after.snapshot;

        let receipt_id = ex.receipt;
        let condition = ex.condition;
        if let Some(cutoff) = &self.before {
            require_case(
                cutoff.terms.plan.is_none() || !ex.inputs.is_empty() || !cutoff.pins.is_empty(),
                "a controlled release requires cutoff inputs",
            )?;
        } else {
            require_case(
                ex.inputs.is_empty(),
                "additional inputs require a commitment",
            )?;
        }
        require_case(
            !self.grouped || ex.group.as_ref().is_some_and(|s| !s.trim().is_empty()),
            "every grouped case needs a nonblank group",
        )?;
        let receipt = self.after.input(receipt_id)?;
        require_case(receipt.kind == Kind::Assessment, "expected assessment")?;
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
            let inventory = if self.release().is_some() {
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
        let replay = &rebuilt.receipt;

        // A condition on a typed conclusion selects an actual method input.
        // It never narrows review of the other arguments or their dependencies.
        let typed = condition.is_some()
            && replay
                .typed_results()
                .any(|r| r.condition == condition && r.calculation.value.closed());
        require_case(
            condition.is_none()
                || replay
                    .judgment
                    .as_ref()
                    .is_none_or(|j| typed && j.issued().is_some()),
            "no issued interpretation covers this condition",
        )?;
        let condition = condition.filter(|_| !typed);
        let selected = (replay.judgment.is_none()
            && (condition.is_some() || request.standing == ReviewStanding::Current))
            .then(|| replay.claim_standing(condition))
            .transpose()?;
        let origins = self
            .origins(ex, &receipt, &rebuilt)
            .map_err(|error| OriginUnverified.reason(error))?;
        let roots: Vec<_> = std::iter::once(receipt_id)
            .chain(origins.witnesses.iter().copied())
            .collect();
        let inputs = self.committed_inputs(ex, &origins)?;
        let witnesses = prospective::witnesses(self, &receipt, &rebuilt)?;
        let mut original = rebuilt.query;
        let mut axes = BTreeSet::from([("claim", claim)]);
        let roles = &request.independent_roles;
        let check_notices =
            request.standing == ReviewStanding::Current && !self.trust.inventory.notices.is_empty();
        // The replay just reverified these exact reads. The review still needs
        // fresh read permission for every block.
        let reads: BTreeSet<_> = replay
            .calculations()
            .flat_map(|c| c.source_reads.keys().copied())
            .collect();
        let horizon = &self.after.reader;
        let mut active = ReviewInputs::default();
        let mut walk = |view: &ReviewView<'_>, roots: &[Id], cutoff: bool| {
            view.reader.walk_sources(
                roots,
                view.snapshot.objects.len(),
                crate::science::SourceAccess::For(AccessUse::ReviewRead),
                |id| !cutoff && reads.contains(&id),
                |id, record, decoded| {
                    if (!check_notices && roles.is_empty()) || active.edges.contains_key(&id) {
                        return Ok(());
                    }
                    let links = match decoded {
                        Ok(doc) => {
                            let mut links = vec![(record.profile, None), (record.access, None)];
                            links.extend(
                                doc.active_links()
                                    .map(|e| (e.target, roles.get(&e.role).map(String::as_str))),
                            );
                            if cutoff
                                && check_notices
                                && !self.trust.inventory.documents.contains_key(&id)
                            {
                                active.uncached.insert(id, doc);
                            }
                            links
                        }
                        Err(error) => {
                            active.opaque.insert(id, error);
                            record.inputs().map(|target| (target, None)).collect()
                        }
                    };
                    active.edges.insert(id, links);
                    Ok(())
                },
            )
        };
        let earlier = self
            .before
            .as_ref()
            .map(|b| walk(&b.view, &inputs, true))
            .transpose()?
            .unwrap_or_default();
        let closure = walk(&self.after, &roots, false)?;
        ensure!(
            earlier.frontier.is_empty() && closure.frontier.is_empty(),
            InputUnavailable.reason("unavailable, late, or prohibited review input")
        );
        let mut evidence_inputs = |roots: &[Id]| {
            crate::store::reachable(roots.iter().copied(), |id, pending| {
                if id.is_record() {
                    if let Some(error) = active.opaque.get(&id) {
                        return Err(InvalidEvidence.reason(error).into());
                    }
                    for &(target, role) in &active.edges[&id] {
                        if let Some(role) = role {
                            axes.insert((role, target));
                        }
                        pending.push(target);
                    }
                }
                Ok(())
            })
        };
        if !roles.is_empty() {
            evidence_inputs(&inputs)?;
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
            let trace = assess_with_inventory(store, after, &original, &mut trust.inventory);
            let current = &trace.receipt;
            ensure!(
                current.horizon_complete
                    && current.frontier.is_empty()
                    && current.judgment == replay.judgment
                    && (selected.is_none() || Some(current.claim_standing(condition)?) == selected)
                    && current.result.is_some() == replay.result.is_some()
                    && current.synthesis == replay.synthesis
                    && current.interpretations == replay.interpretations
                    && current.same_observations(replay, condition)?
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
                    admitted.correction.exposure(&evidence, &inputs, &earlier)?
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
            let mut input_notices = BTreeMap::<Id, Vec<Id>>::new();
            let targets = earlier.visited.union(&dependencies);
            for (id, notice, hits) in trust.inventory.matching_notices(targets) {
                if DependencyCorrection::is_correction(notice) {
                    continue;
                }
                // A warrant's exclusion applies to the evidence's use. A
                // separate cutoff input cannot reuse that exclusion.
                let correction = Notice(notice);
                // A notice already applied to the argument can independently
                // withdraw the signature selected for this review.
                let affects_target = |&target: &Id| {
                    let origin = origins.witnesses.contains(&target);
                    if !origin
                        && (!dependencies.contains(&target)
                            || current.applicable_notices.contains(&id)
                            || trace.excludes_target(id, target))
                    {
                        return false;
                    }
                    let docs = &trust.inventory.documents;
                    let lookup = |id| docs.get(&id);
                    let item = lookup(target).and_then(|doc| match doc.kind {
                        Kind::Attestation => lookup(doc.one("signed-original").ok()?),
                        _ => Some(doc),
                    });
                    let measurement = item
                        .filter(|d| {
                            matches!(d.kind, Kind::Argument | Kind::Occurrence | Kind::Projection)
                        })
                        .map(|doc| MeasurementUse::for_document(doc, lookup))
                        .unwrap_or_default();
                    (!origin || correction.blocks_use(&receipt.scope, measurement))
                        && trust
                            .inventory
                            .may_have_authority(id, &trust.keys, measurement)
                };
                let affects_evidence =
                    correction.in_scope(&receipt.scope) && hits.iter().any(affects_target);
                ensure!(
                    !affects_evidence,
                    ReassessmentRequired.reason("an admitted notice affects a review dependency")
                );
                for target in hits.into_iter().filter(|id| earlier.visited.contains(id)) {
                    input_notices.entry(target).or_default().push(id);
                }
            }
            ensure!(
                input_notices.is_empty()
                    || !active.input_notice_blocks(
                        &inputs,
                        &earlier.visited,
                        &input_notices,
                        trust
                    ),
                ReassessmentRequired.reason("an admitted notice affects a review dependency")
            );
        }
        for axis in &request.independent_roles {
            ensure!(
                axes.iter().any(|&(role, _)| role == axis),
                MissingIndependenceAxis.reason(format!("unknown independence axis {axis}"))
            );
        }
        Ok((
            axes,
            ReviewRow {
                receipt: ex.receipt,
                rejection: None,
                argument_origins: origins.arguments,
                origin_attestations: origins.witnesses,
                release_attestations: witnesses,
            },
        ))
    }
}

impl Archive {
    /// Verify each original and delegated argument and return the actual witnesses.
    /// Pass a common label or the same [OriginExpectation] used in a review case.
    pub fn verify_origin(
        &self,
        s: &Snapshot,
        receipt: Id,
        origin: impl Into<OriginExpectation>,
    ) -> Result<IdSet> {
        self.with_read_view(|| {
            let (d, _, verified, _) = self.verified_receipt(s, receipt)?;
            origin::attestations(&ReviewView::new(self, s), &d, &origin.into(), &verified)
                .map(|verified| verified.witnesses)
        })
    }

    /// Check existing receipts in one stable read view. No new records are issued.
    pub fn review_evidence(&self, request: &ReviewRequest) -> Result<Review> {
        self.with_read_view(|| {
            let horizon = self.head(request.horizon)?;
            let after = ReviewView::new(self, &horizon);
            let cutoff;
            let before = if let Some(terms) = &request.commitment {
                cutoff = after.reader.committed_cut(terms.cutoff)?;
                Some(Cutoff {
                    terms,
                    pins: terms
                        .bindings
                        .iter()
                        .map(|e| ((e.role.as_str(), e.qualifier.as_str()), e.target))
                        .collect(),
                    view: ReviewView::new(self, &cutoff),
                    payloads: Default::default(),
                })
            } else {
                None
            };
            // Group work by the reported horizon during the existing inventory scan.
            // This is a scheduling hint only. Each row still reads its own receipt
            // under the requested permissions and verifies the actual snapshot.
            let mut heads: BTreeMap<_, _> = request
                .cases
                .iter()
                .map(|c| (c.receipt, c.receipt))
                .collect();
            let policy = after.reader.read(request.policy)?;
            let trust = ReviewTrust {
                keys: policy_keys(&policy)?,
                correction_keys: correction_keys(&policy)?,
                policy,
                inventory: ReadInventory::load(
                    self,
                    &horizon,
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
            let mut review = Reviewer {
                grouped: request.cases.iter().any(|case| case.group.is_some()),
                before,
                after,
                checked_at,
                request,
                trust,
                historical: None,
            };
            // Only eligible rows establish group assignments. Decide conflicts across
            // the whole request before admitting any member of a shared group.
            let mut assignments = BTreeMap::new();
            let mut validated = BTreeMap::new();
            let mut cases: Vec<_> = request.cases.iter().collect();
            cases.sort_unstable_by_key(|&ex| (heads[&ex.receipt], ex));
            cases.dedup();
            for ex in cases {
                let (axes, row) = review.validate(ex).unwrap_or_else(|error| {
                    (
                        Axes::new(),
                        ReviewRow {
                            receipt: ex.receipt,
                            argument_origins: BTreeMap::new(),
                            origin_attestations: BTreeSet::new(),
                            release_attestations: BTreeSet::new(),
                            rejection: Some(Rejection::from_error(error)),
                        },
                    )
                });
                if let Some(name) = ex.group.as_deref() {
                    for &axis in &axes {
                        let assigned = assignments.entry(axis).or_insert(Some(name));
                        if *assigned != Some(name) {
                            *assigned = None;
                        }
                    }
                }
                validated.insert(ex, (axes, row));
            }
            let mut rows = Vec::with_capacity(request.cases.len());
            let mut exact_rows = BTreeSet::new();
            for ex in &request.cases {
                let (axes, row) = &validated[ex];
                let mut row = row.clone();
                if review.grouped && axes.iter().any(|g| assignments[g].is_none()) {
                    row.rejection = Some(
                        PartitionConflict.reason("shared ancestor crosses independent groups"),
                    );
                } else if row.rejection.is_none()
                    && !exact_rows.insert((ex.receipt, ex.condition, &ex.inputs))
                {
                    row.rejection = Some(DuplicateCase.reason("duplicate review case"));
                }
                rows.push(row);
            }
            Ok(Review {
                horizon: request.horizon,
                checked_at,
                rows,
            })
        })
    }
}
