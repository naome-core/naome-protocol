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
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub features: Vec<Id>,
    pub receipt: Id,
    pub origin: String,
    #[serde(default)]
    pub condition: Option<Id>,
    /// Optional exact witnesses. Otherwise find surviving signatures at the review horizon.
    #[serde(default)]
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub origin_attestations: BTreeSet<Id>,
    pub partition: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    pub feature_cutoff: Id,
    #[serde(default)]
    pub forecast_plan: Option<Id>,
    pub horizon: Id,
    /// The recipient independently admits this policy.
    pub policy: Id,
    #[serde(default)]
    pub standing: ReviewStanding,
    #[serde(default)]
    pub project: Option<String>,
    pub cases: Vec<Case>,
    #[serde(deserialize_with = "crate::profile::unique_json::set")]
    pub independent_roles: BTreeSet<String>,
    #[serde(default)]
    pub purpose: Purpose,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStanding {
    #[default]
    Current,
    Historical,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    #[default]
    Read,
    Train,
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

impl Rejection {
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

#[derive(Debug, Serialize)]
pub struct ReviewRow {
    pub receipt: Id,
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
    origins: BTreeSet<Id>,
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
        "unsupported review policy"
    );
    policy.role_keys()
}

impl ReviewTrust {
    fn load(store: &Archive, head: &Snapshot, policy: Id, retain_for_replay: bool) -> Result<Self> {
        let policy = store.read(head, policy, "read")?;
        Ok(Self {
            keys: policy_keys(&policy)?,
            correction_keys: correction_keys(&policy)?,
            policy,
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
            .verified_signatures(target, scope, role, keys)
            .collect()
    }
}

fn evidence_inputs(
    store: &Archive,
    head: &Snapshot,
    roots: &[Id],
    access: &crate::profile::ReviewAccess<'_>,
    independent_roles: &BTreeSet<String>,
    axes: &mut BTreeSet<(String, Id)>,
) -> Result<BTreeSet<Id>> {
    let mut inputs = BTreeSet::new();
    let mut pending = roots.to_vec();
    while let Some(id) = pending.pop() {
        if inputs.insert(id) && id.is_record() {
            let bytes = store.resolve_for_review(head, id, access)?;
            let record = crate::wire::Record::decode(&bytes)?;
            let doc = Document::decode(&record)?;
            pending.extend([record.profile, record.access]);
            for edge in doc.active_links() {
                if independent_roles.contains(&edge.role) {
                    axes.insert((edge.role.clone(), edge.target));
                }
                pending.push(edge.target);
            }
        }
    }
    Ok(inputs)
}

fn feature_notice_blocks(
    store: &Archive,
    cutoff: &Snapshot,
    access: &crate::profile::ReviewAccess<'_>,
    roots: &[Id],
    members: &BTreeSet<Id>,
    notices: &BTreeMap<Id, Vec<Notice<'_>>>,
) -> Result<bool> {
    let records = members
        .iter()
        .copied()
        .filter(|id| id.is_record())
        .map(|id| {
            let bytes = store.resolve_for_review(cutoff, id, access)?;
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
                notices.iter().any(|notice| {
                    let scope = owner.map_or(notice.0.scope.as_str(), |doc| doc.scope.as_str());
                    notice.blocks_use(scope, measurement)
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

mod replay_cache;

struct Reviewer<'a> {
    store: &'a Archive,
    before: &'a Snapshot,
    after: &'a Snapshot,
    request: &'a ReviewRequest,
    trust: ReviewTrust,
    // A bounded working set for the most recently replayed historical inventory.
    historical: Option<(Id, Snapshot, ReadInventory)>,
    previous_horizons: replay_cache::Cache,
    access: &'a crate::profile::ReviewAccess<'a>,
    cutoff_payloads: prospective::CutoffPayloads,
}

impl Reviewer<'_> {
    fn validate(&mut self, ex: &Case) -> Result<ValidatedCase> {
        let Self {
            store,
            before,
            after,
            request,
            access,
            ..
        } = *self;

        let receipt_id = ex.receipt;
        let condition = ex.condition;
        ensure!(
            !ex.features.is_empty() && !ex.partition.trim().is_empty(),
            Rejection::new(RejectionCode::InvalidCase, "empty inputs or partition")
        );
        let receipt = store
            .read_for_review(after, receipt_id, access)
            .map_err(|e| Rejection::new(RejectionCode::InputUnavailable, e))?;
        ensure!(
            receipt.kind == Kind::Assessment,
            Rejection::new(RejectionCode::InvalidCase, "expected assessment")
        );
        let claim = receipt.one("claim")?;
        let original = crate::evaluation::native_assessment_query(&receipt)?;
        ensure!(
            original.policy == request.policy,
            Rejection::new(
                RejectionCode::PolicyMismatch,
                "receipt policy differs from admitted review policy"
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
            original,
            &receipt,
            inventory,
        )?;
        ensure!(
            rebuilt.identity == receipt_id,
            Rejection::new(
                RejectionCode::ReplayMismatch,
                "receipt fields or dependencies do not replay"
            )
        );
        let mut original = rebuilt.query;
        let replay = rebuilt.receipt;

        if condition.is_some() {
            ensure!(
                replay.judgment.is_none(),
                Rejection::new(
                    RejectionCode::InvalidCase,
                    "a primary judgment covers the complete submitted evidence"
                )
            );
            replay.claim_standing(condition)?;
        }
        let origins = if ex.origin_attestations.is_empty() {
            origin::attestations(
                store,
                after,
                &receipt,
                &ex.origin,
                &mut crate::store::ReadBudget::new(rebuilt.bytes_left),
                original.budget,
            )
            .map_err(|e| Rejection::new(RejectionCode::OriginUnverified, e))?
        } else {
            let bound_signatures = &ex.origin_attestations;
            let arguments = origin::declared_arguments(
                |id| store.read(after, id, "read"),
                &receipt,
                &ex.origin,
            )
            .map_err(|e| Rejection::new(RejectionCode::OriginUnverified, e))?;
            let origins = arguments
                .into_iter()
                .map(|argument| {
                    self.trust
                        .signatures(argument, &receipt.scope, "data-origin")
                        .intersection(bound_signatures)
                        .next()
                        .copied()
                        .ok_or_else(|| {
                            Rejection::new(
                                RejectionCode::OriginUnverified,
                                "missing bound, admitted data-origin attestation",
                            )
                            .into()
                        })
                })
                .collect::<Result<BTreeSet<_>>>()?;
            ensure!(
                bound_signatures.len() == origins.len(),
                Rejection::new(
                    RejectionCode::OriginUnverified,
                    "ambiguous origin attestations"
                )
            );

            origins
        };
        let roots: Vec<_> = std::iter::once(receipt_id)
            .chain(origins.iter().copied())
            .collect();
        let witnesses = prospective::witnesses(self, &receipt, &original.arguments)?;
        let mut axes = BTreeSet::from([("claim".to_owned(), claim)]);
        let features = store.explain_for_review(before, &ex.features, access);
        // The replay just reverified these exact reads. The review still needs
        // fresh permission for every block, including for training.
        let mut reads = BTreeSet::new();
        for branch in &replay.branches {
            if let crate::evaluation::ReceiptBranch::Calculation { calculation } = branch {
                reads.extend(calculation.source_reads.keys().copied());
            }
        }
        let horizon = crate::store::InventoryReader::materialized(store, after);
        let closure = crate::science::walk_sources(
            &roots,
            after.objects.len(),
            |id| reads.contains(&id),
            |id, mode| {
                if mode == crate::science::Read::ChunkAccess {
                    let acl = horizon.read_access(id, false)?;
                    store.check_access(acl, |policy| access.allows(policy))?;
                    Ok(vec![])
                } else {
                    store.resolve_for_review(after, id, access)
                }
            },
            |_, _, _| Ok(()),
        )?
        .closure;
        ensure!(
            features.frontier.is_empty() && closure.frontier.is_empty(),
            Rejection::new(
                RejectionCode::InputUnavailable,
                "unavailable, late, or prohibited review input"
            )
        );
        let roles = &request.independent_roles;
        if !roles.is_empty() {
            evidence_inputs(store, before, &ex.features, access, roles, &mut axes)?;
        }
        let check_notices =
            request.standing == ReviewStanding::Current && !self.trust.inventory.notices.is_empty();
        let dependencies = if check_notices || !roles.is_empty() {
            evidence_inputs(store, after, &roots, access, roles, &mut axes)?
        } else {
            BTreeSet::new()
        };
        if request.standing == ReviewStanding::Current {
            let trust = &mut self.trust;
            ensure!(
                trust.inventory.notice_search_complete(),
                Rejection::new(
                    RejectionCode::InputUnavailable,
                    "requested notice horizon has unreadable notices or records of unknown kind"
                )
            );
            if original.current_at.is_some() {
                original.current_at = Some(access.checked_at);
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
                    && (current.judgment.is_some()
                        || current.claim_standing(condition)?
                            == replay.claim_standing(condition)?)
                    && current.result.is_some() == replay.result.is_some()
                    && current.synthesis == replay.synthesis
                    && current.outcomes(condition)? == replay.outcomes(condition)?
                    && current
                        .branches
                        .iter()
                        .filter(|b| condition.is_none() || b.condition() == condition)
                        .map(|b| b.score())
                        .eq(replay
                            .branches
                            .iter()
                            .filter(|b| condition.is_none() || b.condition() == condition)
                            .map(|b| b.score()))
                    && current.applicable_notices == replay.applicable_notices,
                Rejection::new(
                    RejectionCode::ReassessmentRequired,
                    "evidence requires reassessment at the requested notice horizon"
                )
            );
            let evidence = EvidenceView {
                horizon: &crate::store::InventoryReader::materialized(store, after),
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
                    Rejection::new(
                        RejectionCode::ReassessmentRequired,
                        "an admitted input correction requires reassessment of a review dependency"
                    )
                );
            }
            let mut feature_notices = BTreeMap::<Id, Vec<Notice<'_>>>::new();
            for &id in &trust.inventory.notices {
                let notice = &trust.inventory.documents[&id];
                if DependencyCorrection::is_correction(notice) {
                    continue;
                }
                // A warrant's exclusion applies to the evidence's use. An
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
                let affects_evidence = !scoped
                    && !current.applicable_notices.contains(&id)
                    && correction.matching_targets(&dependencies).any(|target| {
                        !withdrawals.excludes_target(id, target) && !origin_excluded(target)
                    });
                if (feature_targets.is_empty() && !affects_evidence)
                    || trust.signatures(id, &notice.scope, "notice").is_empty()
                {
                    continue;
                }
                ensure!(
                    !affects_evidence,
                    Rejection::new(
                        RejectionCode::ReassessmentRequired,
                        "an admitted notice affects a review dependency"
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
                Rejection::new(
                    RejectionCode::ReassessmentRequired,
                    "an admitted notice affects a review dependency"
                )
            );
        }
        for axis in &request.independent_roles {
            ensure!(
                axes.iter().any(|(role, _)| role == axis),
                Rejection::new(
                    RejectionCode::MissingIndependenceAxis,
                    format!("unknown independence axis {axis}")
                )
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
                origin,
                &mut crate::store::ReadBudget::new(verified.bytes_left),
                verified.query.budget,
            )
        })
    }

    /// Check existing receipts in one stable read view. No new records are issued.
    pub fn review_evidence(&self, request: &ReviewRequest) -> Result<Review> {
        self.with_read_view(|| {
            let after = self.head(request.horizon)?;
            let before = crate::store::InventoryReader::materialized(self, &after)
                .study_cut(request.feature_cutoff)?;
            ensure!(
                before.objects.is_subset(&after.objects),
                "feature cutoff outside outcome history"
            );
            let trust = ReviewTrust::load(
                self,
                &after,
                request.policy,
                request.standing == ReviewStanding::Current,
            )?;
            let access =
                crate::profile::ReviewAccess::new(request.purpose, request.project.as_deref())?;
            let mut review = Reviewer {
                store: self,
                before: &before,
                after: &after,
                request,
                trust,
                historical: None,
                previous_horizons: Default::default(),
                access: &access,
                cutoff_payloads: if request.forecast_plan.is_some() && !request.cases.is_empty() {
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
            for ex in &request.cases {
                let std::collections::btree_map::Entry::Vacant(slot) = validated.entry(ex) else {
                    continue;
                };
                let row = review.validate(ex).map_err(Rejection::from_error);
                if let Ok(case) = &row {
                    for group in &case.groups {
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
            let mut rows = Vec::with_capacity(request.cases.len());
            let mut exact_rows = BTreeSet::new();
            for ex in &request.cases {
                let rejection = match &validated[ex] {
                    Err(error) => Some(error.clone()),
                    Ok(case) if !case.groups.is_disjoint(&conflicts) => Some(Rejection::new(
                        RejectionCode::PartitionConflict,
                        "shared ancestor crosses declared partitions",
                    )),
                    Ok(_) if !exact_rows.insert((ex.receipt, ex.condition, &ex.features)) => Some(
                        Rejection::new(RejectionCode::DuplicateCase, "duplicate review case"),
                    ),

                    Ok(_) => None,
                };
                let checked = validated[ex].as_ref().ok();
                rows.push(ReviewRow {
                    receipt: ex.receipt,
                    rejection,
                    origin_attestations: checked.map(|v| v.origins.clone()).unwrap_or_default(),
                    release_attestations: checked
                        .map(|v| v.release_attestations.clone())
                        .unwrap_or_default(),
                });
            }
            Ok(Review {
                horizon: request.horizon,
                checked_at: access.checked_at,
                rows,
            })
        })
    }
}
