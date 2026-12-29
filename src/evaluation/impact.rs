mod calibration_warrants;

use super::{
    EvidenceView, Method, ReadInventory,
    calibration_identity::CalibrationIdentities,
    correction::{CalibrationLimits, MeasurementUse, Notice},
    dependency_correction::{CorrectionImpact, DependencyCorrection, correction_keys},
    inventory::UnscannedRecords,
};
use crate::{
    profile::{CALIBRATION_EVENT_IDENTITY, Document, Kind, RESEARCH_POLICY},
    store::{Archive, InventoryReader, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

impl Archive {
    /// Route an exact-version input correction from a pinned head. Other notice types,
    /// aliases and incompletely indexed horizons retain the general bounded scan.
    pub fn impact_head(
        &self,
        head: Id,
        notice: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<Impact> {
        self.with_read_view(|| {
            self.inventory_reader(head)?
                .notice_impact(notice, budget, policy)
        })
    }

    pub fn impact(&self, s: &Snapshot, notice: Id, budget: usize) -> Result<Impact> {
        self.impact_with_policy(s, notice, budget, None)
    }

    /// Trace a correction. An explicit recipient policy admits physical identity
    /// links between independently recorded calibrations at this snapshot.
    pub fn impact_with_policy(
        &self,
        s: &Snapshot,
        notice: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<Impact> {
        self.with_read_view(|| {
            InventoryReader::materialized(self, s).notice_impact(notice, budget, policy)
        })
    }
}

/// Backlinks restrict the search only when custody proves complete coverage.
/// The selector and its challenges must come from the same authorized view.
struct IndexedInputs {
    inventory: ReadInventory,
    policy: Option<Document>,
    selector: Option<BTreeSet<Id>>,
}

impl InventoryReader<'_> {
    fn impact_policy(&self, id: Option<Id>) -> Result<Option<Document>> {
        let Some(id) = id else { return Ok(None) };
        let policy = self.read(id)?;
        ensure!(
            policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
            crate::store::ArchiveError::UnsupportedImpactPolicy
        );
        Ok(Some(policy))
    }

    fn indexed_inputs(
        &self,
        notice: Id,
        correction: &DependencyCorrection<'_>,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<Option<IndexedInputs>> {
        let head = self.id()?;
        let Ok(proof) = self.archive.custody_head(head) else {
            return Ok(None);
        };
        if !crate::store::custody::Federation::BUDGET.contains(&budget) {
            return Ok(None);
        }
        let source = correction.source;
        let federation = crate::store::custody::Federation::new([head].into())?;
        let route = federation.review(&[(self.archive, head)], source, budget)?;
        if matches!(
            route.outcome,
            crate::store::custody::ReviewOutcome::Open { .. }
        ) || !route.dependents.contains(&notice)
        {
            return Ok(None);
        }
        let mut inventory = ReadInventory::default();
        for id in route.dependents.iter().copied().filter(|id| id.is_record()) {
            if !inventory.read(self, id) {
                return Ok(None);
            }
        }
        let policy = self.impact_policy(policy)?;
        let selector = policy
            .as_ref()
            .and_then(|p| correction.selector_inputs(self, p, budget));
        if let Some(inputs) = &selector {
            // Source backlinks alone omit challenges to a program and its
            // inputs. Use the same complete custody cut for both searches.
            let Some(mut extra) =
                self.notice_witnesses(proof.tree, inputs, budget - inputs.len())?
            else {
                return Ok(None);
            };
            extra.extend(inputs);
            if source.is_record() {
                extra.insert(source);
            }
            // Only an explicit range may narrow a whole-source read. A
            // scalar citation needs its type to distinguish the two.
            extra.extend(
                inventory
                    .documents
                    .values()
                    .filter(|d| {
                        d.kind == Kind::Occurrence && d.roles("source-input").any(|id| id == source)
                    })
                    .flat_map(|d| d.roles("type")),
            );
            if extra.len() > budget {
                return Ok(None);
            }
            for target in extra.into_iter().filter(|id| id.is_record()) {
                if !inventory.documents.contains_key(&target) && !inventory.read(self, target) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(IndexedInputs {
            inventory,
            policy,
            selector,
        }))
    }

    fn notice_impact(&self, notice: Id, budget: usize, policy: Option<Id>) -> Result<Impact> {
        let n = self.read(notice)?;
        ensure!(
            n.kind == Kind::Notice,
            crate::store::ArchiveError::ExpectedNotice
        );
        let correction_notice = Notice(&n);
        let is_input = DependencyCorrection::is_correction(&n);
        let has_calibration = !is_input && n.roles("calibration").next().is_some();
        let targets = correction_notice.target_endpoints();
        ensure!(
            is_input || has_calibration || !targets.is_empty(),
            crate::store::ArchiveError::MissingNoticeTarget
        );
        let (inventory, frontier, unscanned);
        let input = is_input
            .then(|| DependencyCorrection::parse(&n, self))
            .transpose()?;
        let candidates = if let Some(correction) = &input {
            self.indexed_inputs(notice, correction, budget, policy)?
        } else {
            None
        };
        let indexed = candidates.is_some();
        let (selected_policy, selector) = if let Some(inputs) = candidates {
            inventory = inputs.inventory;
            frontier = BTreeSet::new();
            unscanned = None;
            (inputs.policy, inputs.selector)
        } else {
            (inventory, frontier, unscanned) = ReadInventory::bounded(self, budget)?;
            let policy =
                policy.filter(|_| unscanned.is_none() && (frontier.is_empty() || is_input));
            let policy = self.impact_policy(policy)?;
            let selector = match (&input, &policy) {
                (Some(c), Some(p)) if frontier.is_empty() => c.selector_inputs(self, p, budget),
                _ => None,
            };
            (policy, selector)
        };
        let docs = &inventory.documents;
        let evidence = EvidenceView {
            horizon: self,
            inventory: &inventory,
        };
        let mut result = Impact {
            snapshot: self.id()?,
            unscanned,
            notice,
            frontier,
            by_kind: BTreeMap::new(),
            needs_reassessment: BTreeMap::new(),
            outside_scope: BTreeMap::new(),
            correction_authority: None,
        };
        if let Some(mut correction) = input {
            if let Some(policy) = &selected_policy {
                let keys = correction_keys(policy)?;
                if let Some(inputs) = selector {
                    correction.bind(
                        evidence,
                        policy,
                        budget,
                        inputs,
                        &ReadBudget::new(super::default_byte_limit()),
                        |active| {
                            evidence
                                .signed_corrections(&keys, Some(active))
                                .next()
                                .is_some()
                        },
                    );
                }
                result.correction_authority = evidence.correction_signature(&keys, notice, &n);
            }
            let impacts = correction.trace_documents(docs, &mut result.frontier, |id| {
                indexed
                    || if id.is_record() {
                        docs.contains_key(&id)
                    } else {
                        self.readable(id).is_ok()
                    }
            });
            for (id, impact) in impacts {
                result.record(docs, id, impact)?;
            }
            return Ok(result);
        }
        let identities = match &selected_policy {
            Some(policy) => CalibrationIdentities::admit(&evidence, policy, budget)?,
            None => CalibrationIdentities::default(),
        };
        // A mixed notice has two independent routes. Limits on a calibration use
        // do not narrow an explicit challenge, and a target cannot widen the calibration.
        let mut affected = BTreeSet::new();
        let recorded = selected_policy
            .as_ref()
            .and_then(|p| crate::science::Grants::read(p).ok())
            .map(|grants| {
                super::correction::RecordedUses::resolve(docs, docs.keys().copied(), grants, budget)
            })
            .unwrap_or_default();
        let linked_uses =
            || identities.affected_uses(&evidence, notice, &n, docs.keys().copied(), budget, None);
        if has_calibration {
            match (n.one("calibration"), correction_notice.calibration_limits()) {
                (Ok(source), Ok(limits)) => {
                    affected = trace_notice_impact(
                        docs,
                        &recorded,
                        correction_notice,
                        &[source].into(),
                        Some(&limits),
                        linked_uses()?.collect_into(&mut result.frontier),
                        |_| Ok(BTreeSet::new()),
                    )?;
                }
                _ => {
                    result.frontier.insert(notice);
                }
            }
        }
        if !targets.is_empty() {
            let warrants = calibration_warrants::CalibrationWarrants::new(docs, correction_notice);
            let mut linked_targets = if has_calibration {
                BTreeSet::new()
            } else {
                linked_uses()?.collect_into(&mut result.frontier)
            };
            linked_targets.extend(attestation_uses(
                docs,
                correction_notice,
                &targets,
                selected_policy.as_ref(),
            )?);
            affected.extend(trace_notice_impact(
                docs,
                &recorded,
                correction_notice,
                &targets,
                None,
                linked_targets,
                |id| {
                    warrants.users(
                        id,
                        correction_notice,
                        &evidence,
                        &identities,
                        budget,
                        &mut result.frontier,
                    )
                },
            )?);
        }
        for id in affected {
            result.record(docs, id, CorrectionImpact::Affected)?;
        }
        Ok(result)
    }
}

/// Warrant signatures are selected by a reverse lookup at assessment time.
fn attestation_uses(
    docs: &BTreeMap<Id, Document>,
    notice: Notice<'_>,
    targets: &BTreeSet<Id>,
    policy: Option<&Document>,
) -> Result<BTreeSet<Id>> {
    let mut witnesses = BTreeMap::<Id, BTreeSet<&str>>::new();
    let mut authorities = None;
    for signature in targets.iter().filter_map(|id| docs.get(id)) {
        if signature.kind != Kind::Attestation || !notice.in_scope(&signature.scope) {
            continue;
        }
        let Ok(original) = signature.one("signed-original") else {
            continue;
        };
        let Some(role) = signature.text_field("role") else {
            continue;
        };
        let Some(source) = docs.get(&original) else {
            continue;
        };
        if !matches!(
            source.kind,
            Kind::Assessment | Kind::Occurrence | Kind::Projection
        ) {
            continue;
        }
        let Ok(key) = signature.attested_by(original, &source.scope, role, None) else {
            continue;
        };
        if let Some(policy) = policy {
            let keys = match &authorities {
                Some(keys) => keys,
                None => authorities.insert(policy.role_keys()?),
            };
            if !keys.get(role).is_some_and(|trusted| trusted.contains(&key)) {
                continue;
            }
        }
        if role == "outcome"
            && notice.action() == Some("withdraw")
            && notice
                .excludes_current_withdrawal(&source.scope, MeasurementUse::from_reading(source))
        {
            continue;
        }
        witnesses.entry(original).or_default().insert(role);
    }
    let mut uses = BTreeSet::new();
    if witnesses.is_empty() {
        return Ok(uses);
    }
    for (&id, argument) in docs {
        if argument.kind != Kind::Argument || !notice.in_scope(&argument.scope) {
            continue;
        }
        let (operand, role) = match argument.argument_method() {
            Some(Method::DefinedRule) => ("outcome", Some("outcome")),
            Some(Method::Delegated) => ("receipt", Some("assessor")),
            Some(Method::CertifiedHull) => ("projection", Some("projection")),
            Some(Method::ReviewedWarrant) => {
                let profile = argument.one("warrant-profile").ok();
                if policy.is_some_and(|p| !p.roles("warrant-profile").any(|id| Some(id) == profile))
                {
                    continue;
                }
                let role = profile
                    .and_then(|id| docs.get(&id))
                    .and_then(|d| d.text_field("reviewer_role"));
                ("review", role)
            }
            Some(Method::SignedTests) => {
                let role = match policy {
                    Some(p) => {
                        let Some(name) = argument.text_field("rule") else {
                            continue;
                        };
                        let Some(role) = p
                            .fields
                            .get("rules")
                            .and_then(|r| r.get(name)?.get("role")?.as_str())
                        else {
                            continue;
                        };
                        Some(role)
                    }
                    None => None,
                };
                ("test", role)
            }
            _ => continue,
        };
        if !argument.roles(operand).any(|original| {
            witnesses
                .get(&original)
                .is_some_and(|roles| role.is_none_or(|r| roles.contains(r)))
        }) {
            continue;
        }
        let measurement =
            MeasurementUse::for_argument(argument, |id| docs.get(&id)).unwrap_or_default();
        if notice.action() != Some("withdraw")
            || !notice.excludes_current_withdrawal(&argument.scope, measurement)
        {
            uses.insert(id);
        }
    }
    Ok(uses)
}

fn trace_notice_impact(
    docs: &BTreeMap<Id, Document>,
    recorded: &super::correction::RecordedUses,
    notice: Notice<'_>,
    initial: &BTreeSet<Id>,
    calibration: Option<&CalibrationLimits<'_>>,
    linked_uses: BTreeSet<Id>,
    mut warrant_users: impl FnMut(Id) -> Result<BTreeSet<Id>>,
) -> Result<BTreeSet<Id>> {
    let withdrawal = calibration.is_none() && notice.action() == Some("withdraw");
    let lookup = |id| docs.get(&id);
    let report_exclusions = |id| {
        let owner = lookup(id)?;
        let report = MeasurementUse::reports(owner, lookup)?;
        Some(move |target| {
            report(target).is_some_and(|binding| {
                !binding.also_source
                    && notice.excludes_current_withdrawal(&owner.scope, binding.coordinates)
            })
        })
    };
    let argument_excluded = |id: Id, argument: &Document| {
        if argument.kind != Kind::Argument || linked_uses.contains(&id) {
            return false;
        }
        if let Some(limits) = calibration {
            return argument
                .roles("calibration")
                .any(|cal| initial.contains(&cal) && limits.excludes(argument, docs.get(&cal)));
        }
        if !withdrawal {
            return false;
        }
        let common = MeasurementUse::for_argument(argument, |id| docs.get(&id)).unwrap_or_default();
        if notice.excludes_current_withdrawal(&argument.scope, common) {
            return true;
        }
        let Some(excludes) = report_exclusions(id) else {
            return false;
        };
        let mut exclusions = initial.iter().copied().map(&excludes);
        let Some(first) = exclusions.next() else {
            return false;
        };
        if exclusions.all(|excluded| excluded == first) {
            return first;
        }
        // Only a mixed withdrawal needs to distinguish which other targets
        // are reachable. Search the already bounded inventory without I/O.
        let inputs = super::correction::active_inputs(vec![id], lookup);
        initial.intersection(&inputs).copied().all(excludes)
    };
    let mut dependents = BTreeMap::<Id, Vec<Id>>::new();
    let mut imports = BTreeSet::new();
    let mut excluded_uses = BTreeSet::new();
    if withdrawal || calibration.is_some() {
        excluded_uses.extend(
            docs.iter()
                .filter_map(|(&id, doc)| argument_excluded(id, doc).then_some(id)),
        );
    }
    let mut direct = BTreeSet::new();
    for (&id, d) in docs {
        if matches!(d.kind, Kind::Notice | Kind::Attestation | Kind::Policy) {
            continue;
        }
        if withdrawal || calibration.is_some() {
            let excluded =
                match d.kind {
                    Kind::Occurrence if calibration.is_some() => {
                        d.roles("calibration").any(|id| initial.contains(&id))
                            && calibration.is_some_and(|limits| limits.excludes(d, None))
                    }
                    Kind::Occurrence if d.fields.contains_key("gauge") => notice
                        .excludes_current_withdrawal(&d.scope, MeasurementUse::from_reading(d)),
                    Kind::Assessment => {
                        let mut arguments = d.roles("argument").peekable();
                        arguments.peek().is_some()
                            && arguments.all(|id| {
                                excluded_uses.contains(&id) && docs[&id].kind == Kind::Argument
                            })
                            && !d.inputs.iter().any(|edge| {
                                edge.role != "dependency" && initial.contains(&edge.target)
                            })
                    }
                    _ => false,
                };
            if excluded {
                excluded_uses.insert(id);
            }
        }
        // Claims and arguments can themselves be reported before any
        // assessment or other record links them to a downstream use.
        if calibration.is_none()
            && initial.contains(&id)
            && matches!(d.kind, Kind::Argument | Kind::Claim)
            && notice.in_scope(&d.scope)
            && !excluded_uses.contains(&id)
        {
            direct.insert(id);
        }
        let reports = std::cell::LazyCell::new(|| report_exclusions(id));
        let mut imported = BTreeSet::new();
        if withdrawal {
            d.study_imports(docs, &mut imported);
        }
        for edge in d.active_links() {
            if recorded.repeated(id, edge)
                || (recorded.fields(id, edge) && !initial.contains(&edge.target))
            {
                continue;
            }
            // A receipt also lists the report as a flat dependency. Route a
            // disjoint observation through its actual uses, never this shortcut.
            if withdrawal
                && d.kind == Kind::Assessment
                && edge.role == "dependency"
                && initial.contains(&edge.target)
                && d.dependency_role(edge) == crate::profile::DependencyRole::ReceiptContext
                && reports
                    .as_ref()
                    .is_some_and(|excludes| excludes(edge.target))
            {
                continue;
            }
            if matches!(
                edge.role.as_str(),
                "source-calibration" | "recipient-calibration"
            ) && d.kind == Kind::Claim
                && d.builtin_predicate() == Some(CALIBRATION_EVENT_IDENTITY)
            {
                continue;
            }
            if initial.contains(&edge.target)
                && calibration.is_some_and(|limits| limits.excludes(d, docs.get(&edge.target)))
            {
                continue;
            }
            if imported.contains(&edge.target)
                && lookup(edge.target).is_some_and(|root| notice.in_scope(&root.scope))
            {
                imports.insert((edge.target, id));
            }
            dependents.entry(edge.target).or_default().push(id);
        }
    }
    let mut reached_without_impact = BTreeSet::new();
    let mut via_import = BTreeSet::new();
    let mut affected = linked_uses;
    affected.extend(initial);
    let mut pending: Vec<_> = affected.iter().copied().collect();
    while let Some(id) = pending.pop() {
        let propagates = affected.contains(&id);
        if propagates {
            for argument in warrant_users(id)? {
                if affected.insert(argument) {
                    pending.push(argument);
                }
            }
        }
        if let Some(children) = dependents.get(&id) {
            for &child in children {
                // Only a path crossing an explicit import carries the
                // source study's withdrawal into a foreign argument. Its
                // local coordinates cannot exclude the imported use.
                let newly_imported = (via_import.contains(&id) || imports.contains(&(id, child)))
                    && via_import.insert(child);
                // An unaffected use can still carry premises into another
                // argument, which evaluates them in its own context.
                let newly_reached = if (newly_imported && !notice.in_scope(&docs[&child].scope))
                    || (!excluded_uses.contains(&child)
                        && (propagates || docs[&child].kind == Kind::Argument))
                {
                    affected.insert(child)
                } else {
                    withdrawal && !affected.contains(&child) && reached_without_impact.insert(child)
                };
                if newly_reached || newly_imported {
                    pending.push(child);
                }
            }
        }
    }
    affected.retain(|id| !initial.contains(id));
    affected.extend(direct);
    Ok(affected)
}

impl Impact {
    fn record(
        &mut self,
        docs: &BTreeMap<Id, Document>,
        id: Id,
        impact: CorrectionImpact,
    ) -> Result<()> {
        let groups = match impact {
            CorrectionImpact::Affected => &mut self.by_kind,
            CorrectionImpact::Open => &mut self.needs_reassessment,
            CorrectionImpact::Outside if self.unscanned.is_none() && self.frontier.is_empty() => {
                &mut self.outside_scope
            }
            CorrectionImpact::Outside => return Ok(()),
        };
        if let Some(document) = docs.get(&id) {
            let kind = serde_json::to_value(document.kind)?;
            groups
                .entry(kind.as_str().context("kind")?.into())
                .or_default()
                .insert(id);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Impact {
    pub snapshot: Id,
    /// Unexamined suffix of the snapshot’s record order.
    pub unscanned: Option<UnscannedRecords>,
    pub notice: Id,
    pub by_kind: BTreeMap<String, BTreeSet<Id>>,
    /// Possible uses whose declared input coverage cannot exclude the change.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub needs_reassessment: BTreeMap<String, BTreeSet<Id>>,
    /// Recorded uses with disjoint selectors and a complete search frontier.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub outside_scope: BTreeMap<String, BTreeSet<Id>>,
    /// Admitted signer for an input correction. Without it the impact trace is advisory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correction_authority: Option<Id>,
    pub frontier: BTreeSet<Id>,
}
