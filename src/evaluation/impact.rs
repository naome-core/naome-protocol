mod calibration_warrants;

use super::{
    EvidenceView, Method, ReadInventory,
    calibration_identity::CalibrationIdentities,
    correction::{CalibrationLimits, MeasurementUse, Notice},
    dependency_correction::{
        CorrectionImpact, DependencyCorrection, correction_keys, correction_signature,
    },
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
            if let Some(report) = self.indexed_input_impact(head, notice, budget, policy)? {
                return Ok(report);
            }
            self.scan_impact(&self.inventory_reader(head)?, notice, budget, policy)
        })
    }

    fn indexed_input_impact(
        &self,
        head: Id,
        notice: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<Option<Impact>> {
        let Ok(proof) = self.custody_head(head) else {
            return Ok(None);
        };
        if !(1..=100_000).contains(&budget) {
            return Ok(None);
        }
        let n = self.read_head(head, notice, "read")?;
        if !DependencyCorrection::is_correction(&n) {
            return Ok(None);
        }
        let source = n.one("source-version")?;
        let federation = crate::store::custody::Federation::new([head].into())?;
        let route = federation.review(&[(self, head)], source, budget)?;
        if matches!(
            route.outcome,
            crate::store::custody::ReviewOutcome::Open { .. }
        ) || !route.dependents.contains(&notice)
        {
            return Ok(None);
        }
        let horizon = self.inventory_reader(head)?;
        let mut inventory = ReadInventory::default();
        for id in route.dependents.iter().copied().filter(|id| id.is_record()) {
            if !inventory.read(&horizon, id, true) {
                return Ok(None);
            }
        }
        let mut correction = DependencyCorrection::parse(&n, &horizon)?;
        let authority = if let Some(id) = policy {
            let policy = horizon.read(id)?;
            ensure!(
                policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
                "unsupported impact policy"
            );
            if let Some(inputs) = correction.selector_inputs(&horizon, &policy, budget) {
                // Source backlinks alone omit challenges to a program and its
                // inputs. Use the same complete custody cut for both searches.
                let Some(mut extra) =
                    horizon.notice_witnesses(proof.tree, &inputs, budget - inputs.len())?
                else {
                    return Ok(None);
                };
                extra.extend(&inputs);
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
                            d.kind == Kind::Occurrence
                                && d.roles("source-input").any(|id| id == source)
                        })
                        .flat_map(|d| d.roles("type")),
                );
                if extra.len() > budget {
                    return Ok(None);
                }
                for target in extra.into_iter().filter(|id| id.is_record()) {
                    if !inventory.documents.contains_key(&target)
                        && !inventory.read(&horizon, target, true)
                    {
                        return Ok(None);
                    }
                }
                correction.bind_checked(
                    &n,
                    EvidenceView {
                        horizon: &horizon,
                        inventory: &inventory,
                    },
                    &policy,
                    budget,
                    &inputs,
                    &ReadBudget::new(super::default_byte_limit()),
                );
            }
            correction_signature(
                &horizon,
                &correction_keys(&policy)?,
                notice,
                &n,
                inventory.attestations(notice),
            )
        } else {
            None
        };
        let mut frontier = BTreeSet::new();
        let docs = &inventory.documents;
        let impacts = correction.trace_documents(docs, &mut frontier, |_| true);
        Ok(Some(input_report(
            head, notice, docs, impacts, frontier, None, authority,
        )?))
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
            if let Some(impact) = self.indexed_input_impact(s.id()?, notice, budget, policy)? {
                Ok(impact)
            } else {
                self.scan_impact(
                    &InventoryReader::materialized(self, s),
                    notice,
                    budget,
                    policy,
                )
            }
        })
    }

    fn scan_impact(
        &self,
        horizon: &InventoryReader<'_>,
        notice: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<Impact> {
        let n = horizon.read(notice)?;
        ensure!(n.kind == Kind::Notice, "expected notice");
        let correction_notice = Notice(&n);
        let is_input = DependencyCorrection::is_correction(&n);
        let has_calibration = !is_input && n.roles("calibration").next().is_some();
        let targets = correction_notice.target_endpoints();
        ensure!(
            is_input || has_calibration || !targets.is_empty(),
            "missing notice target"
        );
        let (inventory, mut frontier, unscanned) = ReadInventory::bounded(horizon, budget)?;
        let mut input_correction = is_input
            .then(|| DependencyCorrection::parse(&n, horizon))
            .transpose()?;
        let docs = &inventory.documents;
        let evidence = EvidenceView {
            horizon,
            inventory: &inventory,
        };
        let mut identities = CalibrationIdentities::default();
        let mut correction_authority = None;
        let mut selected_policy = None;
        if let Some(policy_id) = policy
            && unscanned.is_none()
            && (frontier.is_empty() || input_correction.is_some())
        {
            let policy = horizon.read(policy_id)?;
            ensure!(
                policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
                "unsupported impact policy"
            );
            if let Some(correction) = &mut input_correction {
                if frontier.is_empty() {
                    correction.bind(
                        &n,
                        evidence,
                        &policy,
                        budget,
                        &ReadBudget::new(super::default_byte_limit()),
                    );
                }
                correction_authority = correction_signature(
                    horizon,
                    &correction_keys(&policy)?,
                    notice,
                    &n,
                    inventory.attestations(notice),
                );
            } else {
                identities = CalibrationIdentities::admit(&evidence, &policy, budget)?;
                selected_policy = Some(policy);
            }
        }
        if let Some(correction) = input_correction {
            let impacts = correction.downstream(horizon, &inventory, &mut frontier);
            return input_report(
                horizon.id()?,
                notice,
                docs,
                impacts,
                frontier,
                unscanned,
                correction_authority,
            );
        }
        // A mixed notice has two independent routes. Limits on a calibration use
        // do not narrow an explicit challenge, and a target cannot widen the calibration.
        let mut affected = BTreeSet::new();
        let linked_uses =
            || identities.affected_uses(&evidence, notice, &n, docs.keys().copied(), budget);
        if has_calibration {
            match (n.one("calibration"), correction_notice.calibration_limits()) {
                (Ok(source), Ok(limits)) => {
                    affected = trace_notice_impact(
                        docs,
                        correction_notice,
                        &[source].into(),
                        Some(&limits),
                        linked_uses()?.collect_into(&mut frontier),
                        |_| Ok(BTreeSet::new()),
                    )?;
                }
                _ => {
                    frontier.insert(notice);
                }
            }
        }
        if !targets.is_empty() {
            let warrants = calibration_warrants::CalibrationWarrants::new(docs, correction_notice);
            let mut linked_targets = if has_calibration {
                BTreeSet::new()
            } else {
                linked_uses()?.collect_into(&mut frontier)
            };
            linked_targets.extend(attestation_uses(
                docs,
                correction_notice,
                &targets,
                selected_policy.as_ref(),
            )?);
            affected.extend(trace_notice_impact(
                docs,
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
                        &mut frontier,
                    )
                },
            )?);
        }
        Ok(Impact {
            snapshot: horizon.id()?,
            unscanned,
            notice,
            by_kind: group_impact(docs, affected.iter())?,
            needs_reassessment: BTreeMap::new(),
            outside_scope: BTreeMap::new(),
            correction_authority: None,
            frontier,
        })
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
        let Some(key) =
            super::correction::signer_for_role(signature, original, &source.scope, role)
        else {
            continue;
        };
        if let Some(policy) = policy {
            let keys: BTreeMap<String, BTreeSet<crate::profile::PublicKey>> =
                policy.field("keys")?;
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
        for edge in d.active_links() {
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
            dependents.entry(edge.target).or_default().push(id);
        }
    }
    let mut reached_without_impact = BTreeSet::new();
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
                // An unaffected use can still carry premises into another
                // argument, which evaluates them in its own context.
                let newly_reached = if !excluded_uses.contains(&child)
                    && (propagates || docs[&child].kind == Kind::Argument)
                {
                    affected.insert(child)
                } else {
                    withdrawal && !affected.contains(&child) && reached_without_impact.insert(child)
                };
                if newly_reached {
                    pending.push(child);
                }
            }
        }
    }
    affected.retain(|id| !initial.contains(id));
    affected.extend(direct);
    Ok(affected)
}

fn input_report(
    snapshot: Id,
    notice: Id,
    docs: &BTreeMap<Id, Document>,
    impacts: BTreeMap<Id, CorrectionImpact>,
    frontier: BTreeSet<Id>,
    unscanned: Option<UnscannedRecords>,
    correction_authority: Option<Id>,
) -> Result<Impact> {
    let matching = |status| {
        impacts
            .iter()
            .filter_map(move |(id, &impact)| (impact == status).then_some(id))
    };
    Ok(Impact {
        snapshot,
        unscanned,
        notice,
        by_kind: group_impact(docs, matching(CorrectionImpact::Affected))?,
        needs_reassessment: group_impact(docs, matching(CorrectionImpact::Open))?,
        outside_scope: if unscanned.is_none() && frontier.is_empty() {
            group_impact(docs, matching(CorrectionImpact::Outside))?
        } else {
            BTreeMap::new()
        },
        correction_authority,
        frontier,
    })
}

fn group_impact<'a>(
    docs: &BTreeMap<Id, Document>,
    records: impl Iterator<Item = &'a Id>,
) -> Result<BTreeMap<String, BTreeSet<Id>>> {
    let mut groups: BTreeMap<String, BTreeSet<Id>> = BTreeMap::new();
    for id in records {
        if let Some(d) = docs.get(id) {
            groups
                .entry(
                    serde_json::to_value(d.kind)?
                        .as_str()
                        .context("kind")?
                        .into(),
                )
                .or_default()
                .insert(*id);
        }
    }
    Ok(groups)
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
