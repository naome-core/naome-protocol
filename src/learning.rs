mod origin;
mod prospective;

pub use crate::evaluation::Impact;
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
    profile::{Document, Kind, PUBLIC, PublicKey, RESEARCH_POLICY, link, verify_attestation},
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    pub features: Vec<Id>,
    pub label: Id,
    pub partition: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrainingRequest {
    pub feature_cutoff: Id,
    #[serde(default)]
    pub forecast_plan: Option<Id>,
    pub label_head: Id,
    /// The recipient independently admits this policy.
    pub policy: Id,
    #[serde(default)]
    pub standing: LabelStanding,
    #[serde(default)]
    pub project: Option<String>,
    pub examples: Vec<Example>,
    pub independent_roles: BTreeSet<String>,
    pub binary: bool,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelStanding {
    #[default]
    Current,
    Historical,
}

#[derive(Debug, Serialize)]
pub struct Extraction {
    pub manifest: Id,
    /// Decisions corresponding positionally to the request examples.
    pub rows: Vec<TrainingRow>,
}

impl Extraction {
    /// Accepted labels in example order, including repeated labels from distinct feature rows.
    pub fn included(&self) -> impl Iterator<Item = Id> + '_ {
        self.rows
            .iter()
            .filter(|row| row.rejection.is_none())
            .map(|row| row.label)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCode {
    InvalidExample,
    InvalidLabelSelector,
    InvalidEvidence,
    InputUnavailable,
    BinaryValueRequired,
    ReplayMismatch,
    PolicyMismatch,
    OriginUnverified,
    ReleaseUnverified,
    OutcomeExposed,
    ReassessmentRequired,
    PartitionConflict,
    DuplicateExample,
    MissingIndependenceAxis,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrainingRejection {
    pub code: RejectionCode,
    pub detail: String,
}

impl TrainingRejection {
    fn new(code: RejectionCode, detail: impl std::fmt::Display) -> Self {
        Self {
            code,
            detail: detail.to_string(),
        }
    }

    fn from_error(error: anyhow::Error) -> Self {
        error
            .downcast()
            .unwrap_or_else(|error| Self::new(RejectionCode::InvalidEvidence, error))
    }
}

impl std::fmt::Display for TrainingRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for TrainingRejection {}

#[derive(Debug, Serialize)]
pub struct TrainingRow {
    pub label: Id,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection: Option<TrainingRejection>,
}

fn reading_sources(value: &Value) -> Result<BTreeSet<(String, Id)>> {
    if value.get("kind").and_then(Value::as_str) != Some("readings") {
        return Ok(BTreeSet::new());
    }
    let target: crate::training_target::AttestedTarget = serde_json::from_value(value.clone())?;
    ensure!(
        target.fully_bound(),
        "label lacks reading source attribution"
    );
    Ok(target
        .reading_sources
        .into_iter()
        .flat_map(|(witness, sources)| {
            sources
                .into_iter()
                .map(move |source| (witness.clone(), source))
        })
        .collect())
}

/// The one aspect of a receipt used to derive a learning label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelSelector<'a> {
    Claim,
    Check(&'a str),
    Condition(Id),
}

#[derive(Debug)]
pub struct InvalidLabelSelector;

impl std::fmt::Display for InvalidLabelSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a label can select one nonblank check name or one condition")
    }
}

impl std::error::Error for InvalidLabelSelector {}

impl<'a> LabelSelector<'a> {
    pub fn from_parts(
        check: Option<&'a str>,
        condition: Option<Id>,
    ) -> Result<Self, InvalidLabelSelector> {
        match (check, condition) {
            (None, None) => Ok(Self::Claim),
            (Some(name), None) if !name.trim().is_empty() => Ok(Self::Check(name)),
            (None, Some(id)) => Ok(Self::Condition(id)),
            (Some(_), _) => Err(InvalidLabelSelector),
        }
    }

    fn condition(self) -> Option<Id> {
        match self {
            Self::Condition(id) => Some(id),
            _ => None,
        }
    }

    fn predicate(self, receipt_predicate: &'a str) -> &'a str {
        match self {
            Self::Check(name) => name,
            _ => receipt_predicate,
        }
    }
}

fn label_value(
    receipt: &crate::evaluation::Receipt,
    predicate: &str,
    selector: LabelSelector<'_>,
) -> Result<Value> {
    if !receipt.horizon_complete {
        return Ok(json!("unknown"));
    }
    let mut values = BTreeSet::new();
    let condition = selector.condition();
    if let LabelSelector::Check(name) = selector {
        for test in receipt.checks.iter().filter(|test| test.test == name) {
            values.insert(
                serde_json::to_value(test.status)?
                    .as_str()
                    .context("check status")?
                    .to_owned(),
            );
        }
    } else if let Some(aggregate) = receipt.result {
        let standing = match condition {
            Some(id) => receipt.claim_standing(Some(id))?,
            None => {
                receipt.check_branch_warrants()?;
                aggregate
            }
        };
        if predicate == "training-target" && standing == crate::evaluation::Standing::Supported {
            let targets = receipt
                .training_targets(condition)?
                .filter(|values| !values.is_empty())
                .context("missing typed outcome in receipt; reassess before using its target")?;
            let mut values = targets.into_iter();
            let first = values.next().context("missing training target")?;
            if values.len() == 0 {
                return Ok(serde_json::to_value(first)?);
            }
            let agreed = first.reduced();
            if values.any(|target| target.reduced() != agreed) {
                return Ok(json!("contested"));
            }
            return Ok(serde_json::to_value(agreed)?);
        }
        return Ok(serde_json::to_value(standing)?);
    } else if let Some(id) = condition {
        for branch in &receipt.branches {
            if let crate::evaluation::ReceiptBranch::Measurement {
                notice: Some(notice),
                score,
                ..
            } = branch
                && *notice == id
            {
                values.insert(score.as_str().to_owned());
            }
        }
        ensure!(!values.is_empty(), "unknown branch condition");
    } else {
        values.extend(
            receipt
                .branches
                .iter()
                .filter_map(|branch| branch.score().map(|score| score.as_str().to_owned())),
        );
    }
    Ok(match values.len() {
        0 => json!("unknown"),
        1 => json!(values.into_iter().next().context("missing value")?),
        _ => json!("contested"),
    })
}

struct ValidatedExample {
    groups: BTreeSet<(String, Id)>,
    release_attestations: BTreeSet<Id>,
}

struct TrainingTrust {
    keys: BTreeMap<String, BTreeSet<PublicKey>>,
    correction_keys: CorrectionKeys,
    inventory: ReadInventory,
}

fn policy_keys(policy: &Document) -> Result<BTreeMap<String, BTreeSet<PublicKey>>> {
    ensure!(
        policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
        "unsupported training policy"
    );
    policy.field("keys")
}

impl TrainingTrust {
    fn load(store: &Archive, head: &Snapshot, policy: Id, retain_for_replay: bool) -> Result<Self> {
        let policy = store.read(head, policy, "read")?;
        Ok(Self {
            keys: policy_keys(&policy)?,
            correction_keys: correction_keys(&policy)?,
            inventory: ReadInventory::load(store, head, retain_for_replay)?,
        })
    }

    fn signatures(&self, target: Id, scope: &str, role: &str) -> BTreeSet<Id> {
        self.signatures_in(&self.inventory, target, scope, role)
    }

    fn signatures_in(
        &self,
        inventory: &ReadInventory,
        target: Id,
        scope: &str,
        role: &str,
    ) -> BTreeSet<Id> {
        let Some(keys) = self.keys.get(role) else {
            return BTreeSet::new();
        };
        inventory
            .attestations(target)
            .filter_map(|(sig, doc)| {
                verify_attestation(doc, target, scope, role, RESEARCH_POLICY, keys)
                    .ok()
                    .map(|()| sig)
            })
            .collect()
    }
}

/// Follow dependencies used by the example. The full archival closure is
/// checked separately for availability and permissions.
fn training_inputs(
    store: &Archive,
    head: &Snapshot,
    roots: &[Id],
    access: &crate::profile::TrainingAccess<'_>,
    independent_roles: &BTreeSet<String>,
    axes: &mut BTreeSet<(String, Id)>,
) -> Result<BTreeSet<Id>> {
    let mut inputs = BTreeSet::new();
    let mut pending = roots.to_vec();
    while let Some(id) = pending.pop() {
        if inputs.insert(id) && id.is_record() {
            let bytes = store.resolve_for_training(head, id, access)?;
            let record = crate::wire::Record::decode(&bytes)?;
            let doc = Document::decode(&record)?;
            pending.extend([record.profile, record.access]);
            for edge in &doc.inputs {
                if matches!(
                    edge.role.as_str(),
                    "visible-notice" | "previous-receipt" | "reassessed-from"
                ) && doc.dependency_role(edge) == crate::profile::DependencyRole::ReceiptContext
                {
                    continue;
                }
                if independent_roles.contains(&edge.role) {
                    axes.insert((edge.role.clone(), edge.target));
                }
                pending.push(edge.target);
            }
        }
    }
    Ok(inputs)
}

fn feature_coordinate_input<'a>(
    argument: &Document,
    lookup: impl Fn(Id) -> Option<&'a Document>,
) -> Option<&'a Document> {
    let read = |id| {
        lookup(id)
            .filter(|input| input.scope == argument.scope && input.subject == argument.subject)
    };
    let id = MeasurementUse::coordinate_input(argument)?;
    let input = read(id)?;
    if argument.fields.get("method").and_then(Value::as_str) == Some("simultaneous-bounds") {
        // Simultaneous readings must describe the same use. A disagreement
        // cannot establish that the feature is outside the withdrawal.
        let measurement = MeasurementUse::from_reading(input);
        if !argument
            .roles("reading")
            .filter(|other| *other != id)
            .all(|other| {
                read(other).is_some_and(|doc| {
                    doc.kind == Kind::Occurrence && MeasurementUse::from_reading(doc) == measurement
                })
            })
        {
            return None;
        }
    }
    Some(input)
}

fn feature_notice_blocks(
    store: &Archive,
    cutoff: &Snapshot,
    access: &crate::profile::TrainingAccess<'_>,
    roots: &[Id],
    members: &BTreeSet<Id>,
    notices: &BTreeMap<Id, Vec<Notice<'_>>>,
) -> Result<bool> {
    let records = members
        .iter()
        .copied()
        .filter(|id| id.is_record())
        .map(|id| {
            let bytes = store.resolve_for_training(cutoff, id, access)?;
            let record = crate::wire::Record::decode(&bytes)?;
            let inputs = record.inputs().collect::<Vec<_>>();
            Ok((id, (Document::decode(&record).ok(), inputs)))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let document = |id| records.get(&id).and_then(|(doc, _)| doc.as_ref());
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
                                    && !matches!(doc.kind, Kind::Occurrence | Kind::Projection)))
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
            let measurement = owner.map_or_else(MeasurementUse::default, |doc| {
                if doc.kind == Kind::Argument {
                    MeasurementUse::for_argument(doc, |_| feature_coordinate_input(doc, document))
                        .unwrap_or_default()
                } else {
                    MeasurementUse::from_reading(doc)
                }
            });
            if notices.iter().any(|notice| {
                let scope = owner.map_or(notice.0.scope.as_str(), |doc| doc.scope.as_str());
                notice.blocks_use(scope, measurement)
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

fn optional_link(doc: &Document, role: &str) -> Result<Option<Id>> {
    let mut inputs = doc.roles(role);
    let value = inputs.next();
    ensure!(inputs.next().is_none(), "ambiguous {role}");
    Ok(value)
}

mod replay_cache;

struct TrainingReview<'a> {
    store: &'a Archive,
    before: &'a Snapshot,
    after: &'a Snapshot,
    request: &'a TrainingRequest,
    trust: TrainingTrust,
    // A bounded working set for the most recently replayed historical inventory.
    historical: Option<(Id, Snapshot, ReadInventory)>,
    previous_horizons: replay_cache::Cache,
    access: &'a crate::profile::TrainingAccess<'a>,
    freshness_checked_at: Option<u64>,
    cutoff_payloads: prospective::CutoffPayloads,
}

impl TrainingReview<'_> {
    fn validate(&mut self, ex: &Example) -> Result<ValidatedExample> {
        let Self {
            store,
            before,
            after,
            request,
            access,
            ..
        } = *self;
        let l = store
            .read_for_training(after, ex.label, access)
            .map_err(|e| TrainingRejection::new(RejectionCode::InputUnavailable, e))?;
        ensure!(
            l.kind == Kind::Label,
            TrainingRejection::new(RejectionCode::InvalidExample, "expected label")
        );
        let value = l.fields.get("value").context("missing label value")?;
        let sources: BTreeSet<_> = l
            .inputs
            .iter()
            .filter(|edge| edge.role == "variant-source")
            .map(|edge| (edge.qualifier.clone(), edge.target))
            .collect();
        ensure!(
            sources == reading_sources(value)?,
            "label source references differ from its readings"
        );
        let check = l
            .fields
            .get("check")
            .map(|field| field.as_str().context("invalid label check"))
            .transpose()?;
        let selector = LabelSelector::from_parts(check, optional_link(&l, "condition")?)
            .map_err(|error| TrainingRejection::new(RejectionCode::InvalidLabelSelector, error))?;
        let condition = selector.condition();
        ensure!(
            !request.binary
                || (condition.is_none()
                    && value
                        .as_str()
                        .is_some_and(|v| ["pass", "fail", "supported", "refuted"].contains(&v))),
            TrainingRejection::new(
                RejectionCode::BinaryValueRequired,
                "label has no single unconditional binary value"
            )
        );
        ensure!(
            !ex.features.is_empty() && !ex.partition.is_empty(),
            TrainingRejection::new(RejectionCode::InvalidExample, "empty features or partition")
        );
        let receipt_id = l.one("receipt")?;
        let receipt = store
            .read_for_training(after, receipt_id, access)
            .map_err(|e| TrainingRejection::new(RejectionCode::InputUnavailable, e))?;
        let claim = l.one("claim")?;
        let predicate: String = receipt.field("predicate")?;
        ensure!(
            receipt.kind == Kind::Assessment
                && receipt.one("claim")? == claim
                && receipt.one("snapshot")? == l.one("snapshot")?
                && receipt.subject == l.subject
                && receipt.scope == l.scope
                && selector.predicate(&predicate) == l.field::<String>("predicate")?,
            "label target or horizon differs from its receipt"
        );
        let mut original = crate::evaluation::native_assessment_query(&receipt)?;
        ensure!(
            original.policy == request.policy,
            TrainingRejection::new(
                RejectionCode::PolicyMismatch,
                "receipt policy differs from admitted training policy"
            )
        );
        let receipt_head = receipt.one("snapshot")?;
        if self
            .historical
            .as_ref()
            .is_none_or(|(head, _, _)| *head != receipt_head)
        {
            let saved = self.previous_horizons.take(receipt_head)?;
            if let Some((id, snapshot, inventory)) = self.historical.take() {
                self.previous_horizons.remember(id, &snapshot, &inventory)?;
            }
            let (snapshot, inventory) = match saved {
                Some(pair) => pair,
                None => (
                    store.receipt_horizon(after, receipt_head)?,
                    ReadInventory::for_replay(),
                ),
            };
            self.historical = Some((receipt_head, snapshot, inventory));
        }
        let (historical_head, historical, inventory) = self
            .historical
            .as_mut()
            .context("missing receipt inventory")?;
        let rebuilt = rebuild_receipt(
            store,
            historical,
            *historical_head,
            &original,
            &receipt,
            inventory,
        )?;
        ensure!(
            rebuilt.identity == receipt_id,
            TrainingRejection::new(
                RejectionCode::ReplayMismatch,
                "receipt fields or dependencies do not replay"
            )
        );
        let replay = rebuilt.receipt;
        ensure!(
            &label_value(&replay, &predicate, selector)? == value,
            TrainingRejection::new(
                RejectionCode::ReplayMismatch,
                "label disagrees with the assessed predicate"
            )
        );
        let bound_signatures = l.roles("origin-attestation").collect::<BTreeSet<_>>();
        let arguments = origin::declared_arguments(
            |id| store.read(after, id, "read"),
            &receipt,
            &l.field::<String>("origin")?,
        )
        .map_err(|e| TrainingRejection::new(RejectionCode::OriginUnverified, e))?;
        let origins = arguments
            .into_iter()
            .map(|argument| {
                self.trust
                    .signatures(argument, &receipt.scope, "data-origin")
                    .intersection(&bound_signatures)
                    .next()
                    .copied()
                    .ok_or_else(|| {
                        TrainingRejection::new(
                            RejectionCode::OriginUnverified,
                            "missing bound, admitted data-origin attestation",
                        )
                        .into()
                    })
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            bound_signatures.len() == origins.len(),
            TrainingRejection::new(
                RejectionCode::OriginUnverified,
                "ambiguous origin attestations"
            )
        );
        let witnesses = prospective::witnesses(self, &receipt, &original.arguments)?;
        let mut axes = BTreeSet::from([("claim".to_owned(), claim)]);
        let features = store.explain_for_training(before, &ex.features, access);
        let label = store.explain_for_training(after, &[ex.label], access);
        ensure!(
            features.frontier.is_empty() && label.frontier.is_empty(),
            TrainingRejection::new(
                RejectionCode::InputUnavailable,
                "unavailable, late, or prohibited training input"
            )
        );
        let roles = &request.independent_roles;
        if !roles.is_empty() {
            training_inputs(store, before, &ex.features, access, roles, &mut axes)?;
        }
        let check_notices =
            request.standing == LabelStanding::Current && !self.trust.inventory.notices.is_empty();
        let label_inputs = if check_notices || !roles.is_empty() {
            training_inputs(store, after, &[ex.label], access, roles, &mut axes)?
        } else {
            BTreeSet::new()
        };
        if request.standing == LabelStanding::Current {
            let trust = &mut self.trust;
            ensure!(
                trust.inventory.notice_search_complete(),
                TrainingRejection::new(
                    RejectionCode::InputUnavailable,
                    "requested notice horizon has unreadable notices or records of unknown kind"
                )
            );
            if original.current_at.is_some() {
                original.current_at = Some(access.checked_at);
                self.freshness_checked_at = original.current_at;
            }
            let Assessment {
                receipt: current,
                withdrawals,
                ..
            } = assess_with_inventory(store, after, &original, &mut trust.inventory)?;
            ensure!(
                current.horizon_complete
                    && current.frontier.is_empty()
                    && label_value(&current, &predicate, selector)? == *value
                    && current.applicable_notices == replay.applicable_notices,
                TrainingRejection::new(
                    RejectionCode::ReassessmentRequired,
                    "label requires reassessment at the requested notice horizon"
                )
            );
            let evidence = EvidenceView {
                store,
                horizon: &crate::store::InventoryReader::materialized(store, after),
                inventory: &trust.inventory,
            };
            let corrections = admitted_corrections(&evidence, &trust.correction_keys)?;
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
                            &[ex.label],
                            &label,
                            |record, edge| !siblings.contains(&(
                                record,
                                edge.role.as_str(),
                                edge.target
                            ))
                        )? == CorrectionImpact::Outside,
                    TrainingRejection::new(
                        RejectionCode::ReassessmentRequired,
                        "an admitted input correction requires reassessment of a training dependency"
                    )
                );
            }
            let mut feature_notices = BTreeMap::<Id, Vec<Notice<'_>>>::new();
            for &id in &trust.inventory.notices {
                let notice = &trust.inventory.documents[&id];
                if DependencyCorrection::is_correction(notice) {
                    continue;
                }
                // A warrant's exclusion applies to the label's use. An
                // independent feature cannot reuse that exclusion.
                let correction = Notice(notice);
                let scoped = !correction.in_scope(&receipt.scope);
                let feature_targets: Vec<_> =
                    correction.matching_targets(&features.visited).collect();
                // A provenance signature vouches for the origin of its own argument.
                let origin_excluded = |target: Id| {
                    if correction.action() != Some("withdraw") || !origins.contains(&target) {
                        return false;
                    }
                    let docs = &trust.inventory.documents;
                    let measurement = docs
                        .get(&target)
                        .and_then(|signature| docs.get(&signature.one("signed-original").ok()?))
                        .and_then(|argument| {
                            MeasurementUse::for_argument(argument, |id| docs.get(&id))
                        })
                        .unwrap_or_default();
                    correction.excludes_current_withdrawal(&receipt.scope, measurement)
                };
                let affects_label = !scoped
                    && !current.applicable_notices.contains(&id)
                    && correction.matching_targets(&label_inputs).any(|target| {
                        !withdrawals.excludes_target(id, target) && !origin_excluded(target)
                    });
                if (feature_targets.is_empty() && !affects_label)
                    || trust.signatures(id, &notice.scope, "notice").is_empty()
                {
                    continue;
                }
                ensure!(
                    !affects_label,
                    TrainingRejection::new(
                        RejectionCode::ReassessmentRequired,
                        "an admitted notice affects a training dependency"
                    )
                );
                for target in feature_targets {
                    feature_notices.entry(target).or_default().push(correction);
                }
            }
            ensure!(
                feature_notices.is_empty()
                    || !feature_notice_blocks(
                        store,
                        before,
                        access,
                        &ex.features,
                        &features.visited,
                        &feature_notices
                    )?,
                TrainingRejection::new(
                    RejectionCode::ReassessmentRequired,
                    "an admitted notice affects a training dependency"
                )
            );
        }
        for axis in &request.independent_roles {
            ensure!(
                axes.iter().any(|(role, _)| role == axis),
                TrainingRejection::new(
                    RejectionCode::MissingIndependenceAxis,
                    format!("unknown independence axis {axis}")
                )
            );
        }
        Ok(ValidatedExample {
            groups: axes,
            release_attestations: witnesses,
        })
    }
}

impl Archive {
    pub fn label(
        &self,
        s: &Snapshot,
        receipt: Id,
        origin: &str,
        selector: LabelSelector<'_>,
    ) -> Result<Id> {
        let tx = self
            .db
            .is_autocommit()
            .then(|| self.db.unchecked_transaction())
            .transpose()?;
        if matches!(selector, LabelSelector::Check(name) if name.trim().is_empty()) {
            return Err(InvalidLabelSelector.into());
        }
        let (d, _, verified) = self.verified_receipt(s, receipt)?;
        let query: crate::evaluation::Query = d.field("original_query")?;
        let mut budget = crate::store::InventoryReadBudget::with_bytes(verified.bytes_left);
        let origins = origin::attestations(self, s, &d, origin, &mut budget, query.budget)?;
        let predicate: String = d.field("predicate")?;
        let value = label_value(&verified.receipt, &predicate, selector)?;
        let predicate = selector.predicate(&predicate);
        let sources = reading_sources(&value)?;
        let mut fields = json!({"value":value,"origin":origin,"predicate":predicate});
        if let LabelSelector::Check(c) = selector {
            fields["check"] = json!(c);
        }
        let mut links = vec![
            link("receipt", receipt),
            link("claim", d.one("claim")?),
            link("snapshot", d.one("snapshot")?),
        ];
        for (witness, source) in sources {
            let mut edge = link("variant-source", source);
            edge.qualifier = witness;
            links.push(edge);
        }
        links.extend(origins.into_iter().map(|id| link("origin-attestation", id)));
        if let LabelSelector::Condition(id) = selector {
            links.push(link("condition", id));
        }
        let label = Document::new(Kind::Label, &d.subject, &d.scope, fields, links)?;
        let id = crate::store::InventoryReader::materialized(self, s).deposit_derived(
            &label,
            budget.bytes_mut(),
            None,
        )?;
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(id)
    }
    pub fn training_manifest(&self, request: &TrainingRequest) -> Result<Extraction> {
        // Hold a stable custody view across cached reads and the manifest write.
        let transaction = self
            .db
            .is_autocommit()
            .then(|| {
                rusqlite::Transaction::new_unchecked(
                    &self.db,
                    rusqlite::TransactionBehavior::Immediate,
                )
            })
            .transpose()?;
        let before = self.head(request.feature_cutoff)?;
        let after = self.head(request.label_head)?;
        ensure!(
            before.objects.is_subset(&after.objects),
            "feature cutoff outside outcome history"
        );
        let trust = TrainingTrust::load(
            self,
            &after,
            request.policy,
            request.standing == LabelStanding::Current,
        )?;
        let access = crate::profile::TrainingAccess::new(request.project.as_deref())?;
        let mut review = TrainingReview {
            store: self,
            before: &before,
            after: &after,
            request,
            trust,
            historical: None,
            previous_horizons: Default::default(),
            access: &access,
            freshness_checked_at: None,
            cutoff_payloads: if request.forecast_plan.is_some() && !request.examples.is_empty() {
                prospective::CutoffPayloads::load(self, &before, &access)
            } else {
                Default::default()
            },
        };
        // Only eligible rows establish partition assignments. Decide conflicts across
        // the whole request before admitting any member of a shared group.
        let mut partitions = BTreeMap::new();
        let mut conflicts = BTreeSet::new();
        let mut validated = BTreeMap::new();
        for ex in &request.examples {
            let std::collections::btree_map::Entry::Vacant(slot) = validated.entry(ex) else {
                continue;
            };
            let row = review.validate(ex).map_err(TrainingRejection::from_error);
            if let Ok(example) = &row {
                for group in &example.groups {
                    let assigned = partitions
                        .entry(group.clone())
                        .or_insert(ex.partition.as_str());
                    if *assigned != ex.partition {
                        conflicts.insert(group.clone());
                    }
                }
            }
            slot.insert(row);
        }
        let mut rows = Vec::with_capacity(request.examples.len());
        let mut release_signatures = BTreeSet::new();
        let mut exact_rows = BTreeSet::new();
        for ex in &request.examples {
            let rejection = match &validated[ex] {
                Err(error) => Some(error.clone()),
                Ok(example) if !example.groups.is_disjoint(&conflicts) => {
                    Some(TrainingRejection::new(
                        RejectionCode::PartitionConflict,
                        "shared ancestor crosses declared partitions",
                    ))
                }
                Ok(_) if !exact_rows.insert((ex.label, &ex.features)) => {
                    Some(TrainingRejection::new(
                        RejectionCode::DuplicateExample,
                        "duplicate training example",
                    ))
                }
                Ok(example) => {
                    release_signatures.extend(example.release_attestations.iter().copied());
                    None
                }
            };
            rows.push(TrainingRow {
                label: ex.label,
                rejection,
            });
        }
        let mut links = vec![link("policy", request.policy)];
        let mut included_count = 0;
        for (ex, row) in request.examples.iter().zip(&rows) {
            if row.rejection.is_some() {
                continue;
            }
            included_count += 1;
            let mut label = link("label", row.label);
            label.qualifier = format!("{}:{}", included_count, ex.partition);
            links.push(label);
            for (i, &id) in ex.features.iter().enumerate() {
                let mut feature = link("feature", id);
                feature.qualifier = format!("{}:{i}", included_count);
                links.push(feature);
            }
        }
        for (role, s) in [("feature-cutoff", &before), ("label-horizon", &after)] {
            let id = self.deposit_manifest(s)?;
            links.push(link(role, id));
        }
        if let Some(plan) = request.forecast_plan {
            links.push(link("forecast-plan", plan));
        }

        links.extend(
            release_signatures
                .into_iter()
                .map(|id| link("release-attestation", id)),
        );
        let mut fields = json!({
            "rule": "as-of-feature-and-label",
            "label_standing": request.standing,
            "project": request.project,
            "permission_checked_at": request.project.as_ref().map(|_| access.checked_at),
            "split_identity": "claim and declared dependency roles",
            "exposure": if included_count == 0 { "no eligible examples" }
                else if request.forecast_plan.is_some() { "controlled release" }
                else { "retrospective or unknown" },
            "binary": request.binary,
            "independent_roles": request.independent_roles,
            "withheld_count": request.examples.len()-included_count,
            "requested": request.examples.len(),
        });
        if let Some(time) = review.freshness_checked_at {
            fields["freshness_checked_at"] = json!(time);
        }
        let d = Document::new(
            Kind::Manifest,
            "training extraction",
            "research-training",
            fields,
            links,
        )?;
        let manifest = self.document(&d, Id::blob(PUBLIC))?;
        if let Some(transaction) = transaction {
            transaction.commit()?;
        }
        Ok(Extraction { manifest, rows })
    }
}
