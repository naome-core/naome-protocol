mod calibration_warrants;

use super::{
    EvidenceView, Method, ReadInventory,
    calibration_identity::CalibrationIdentities,
    correction::{CalibrationLimits, MeasurementUse, Notice},
    dependency_correction::{CorrectionImpact, DependencyCorrection, correction_keys},
    inventory::UnscannedRecords,
};
use crate::prelude::*;
use crate::{
    profile::CALIBRATION_EVENT_IDENTITY,
    store::{Archive, InventoryReader, ReadBudget},
};

impl Archive {
    /// Trace the scientific effects of a correction. Only an explicit recipient
    /// policy can admit links between independently recorded calibrations.
    pub fn impact<'a>(
        &'a self,
        pin: impl Into<crate::store::Inventory<'a>>,
        notice: Id,
        budget: usize,
        policy: Option<Id>,
    ) -> Result<Impact> {
        self.with_read_view(|| self.inventory(pin)?.notice_impact(notice, budget, policy))
    }
}

/// Backlinks restrict the search only when custody proves complete coverage.
/// The selector and its challenges must come from the same authorized view.
struct IndexedInputs {
    inventory: ReadInventory,
    policy: Option<Document>,
    selector: Option<IdSet>,
}

impl InventoryReader<'_> {
    fn impact_policy(&self, id: Option<Id>) -> Result<Option<Document>> {
        let Some(id) = id else { return Ok(None) };
        let policy = self.read(id)?;
        ensure!(
            policy.is_research_policy(),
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
        let read = |inventory: &mut ReadInventory, ids: &IdSet| {
            ids.iter().all(|&id| {
                !id.is_record() || inventory.documents.contains_key(&id) || inventory.read(self, id)
            })
        };
        if !read(&mut inventory, &route.dependents) {
            return Ok(None);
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
                    .filter(|d| d.kind == Kind::Occurrence && d.links_to("source-input", source))
                    .flat_map(|d| d.roles("type")),
            );
            if extra.len() > budget || !read(&mut inventory, &extra) {
                return Ok(None);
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
        let has_calibration = !is_input && n.has_role("calibration");
        let targets = correction_notice.target_endpoints();
        ensure!(
            is_input || has_calibration || !targets.is_empty(),
            crate::store::ArchiveError::MissingNoticeTarget
        );
        let (inventory, frontier, unscanned);
        let input = is_input
            .then(|| DependencyCorrection::parse(&n, self))
            .transpose()?;
        let candidates = match &input {
            Some(correction) => self.indexed_inputs(notice, correction, budget, policy)?,
            None => None,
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
                        &ReadBudget::standard(),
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
        let recorded = selected_policy
            .as_ref()
            .and_then(|p| crate::science::Grants::read(p).ok())
            .map(|grants| {
                super::correction::RecordedUses::resolve(docs, docs.keys().copied(), grants, budget)
            })
            .unwrap_or_default();
        let calibration = n
            .optional("calibration")
            .ok()
            .flatten()
            .and_then(|source| Some((source, correction_notice.calibration_limits().ok()?)));
        let mut linked = if has_calibration && calibration.is_none() {
            result.frontier.insert(notice);
            BTreeSet::new()
        } else {
            identities
                .affected_uses(&evidence, notice, &n, docs.keys().copied(), budget, None)?
                .collect_into(&mut result.frontier)
        };
        let mut affected = BTreeSet::new();
        if let Some((source, limits)) = calibration {
            affected = trace_notice_impact(
                docs,
                &recorded,
                correction_notice,
                &[source].into(),
                Some(&limits),
                std::mem::take(&mut linked),
                |_| Ok(BTreeSet::new()),
            )?;
        }
        if !targets.is_empty() {
            let warrants = calibration_warrants::CalibrationWarrants::new(docs, correction_notice);
            linked.extend(attestation_uses(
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
                linked,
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
    docs: &Documents,
    notice: Notice<'_>,
    targets: &IdSet,
    policy: Option<&Document>,
) -> Result<IdSet> {
    use crate::science::{ADMISSION_ROLE, CHECKER_ADMISSION, CHECKER_ROLE};
    let mut witnesses = BTreeMap::<Id, BTreeSet<&str>>::new();
    let mut authorities = None;
    for signature in targets.iter().filter_map(|id| docs.get(id)) {
        let (Ok(original), Some(role)) = (
            signature.one("signed-original"),
            signature.text_field("role"),
        ) else {
            continue;
        };
        let Some(source) = docs.get(&original) else {
            continue;
        };
        if !notice.in_scope(&signature.scope)
            || !matches!(
                source.kind,
                Kind::Assessment | Kind::Occurrence | Kind::Projection
            )
            || (role == "outcome"
                && notice.action() == Some("withdraw")
                && notice.excludes_current_withdrawal(
                    &source.scope,
                    MeasurementUse::from_reading(source),
                ))
        {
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
        witnesses.entry(original).or_default().insert(role);
    }
    if witnesses.is_empty() {
        return Ok(BTreeSet::new());
    }
    let signed = |id, role: Option<&str>| {
        witnesses
            .get(&id)
            .is_some_and(|roles| role.is_none_or(|r| roles.contains(r)))
    };
    let affected = |doc: &Document| -> Option<bool> {
        let uses = |input: &str, role| doc.roles(input).any(|id| signed(id, role));
        if doc.kind == Kind::Derivation && doc.has_role("interpretation") {
            return Some(uses("receipt", Some("assessor")));
        }
        Some(match doc.argument_method()? {
            Method::DefinedRule => uses("outcome", Some("outcome")),
            Method::Delegated => uses("receipt", Some("assessor")),
            Method::CertifiedHull => uses("projection", Some("projection")),
            Method::ReviewedWarrant => {
                let profile = doc.one("warrant-profile").ok();
                if policy.is_some_and(|p| !p.roles("warrant-profile").any(|id| Some(id) == profile))
                {
                    return None;
                }
                uses(
                    "review",
                    profile.and_then(|id| docs.get(&id)?.text_field("reviewer_role")),
                )
            }
            Method::SignedTests => match policy {
                None => uses("test", None),
                Some(p) => {
                    let rule = p.fields.get("rules")?.get(doc.text_field("rule")?)?;
                    uses("test", Some(rule.get("role")?.as_str()?))
                }
            },
            Method::Custom => {
                let id = doc.one(CHECKER_ROLE).ok()?;
                if policy.is_some_and(|p| {
                    !p.links_to(CHECKER_ADMISSION, id) || !p.links_to(ADMISSION_ROLE, id)
                }) {
                    return None;
                }
                let roles = docs.get(&id)?.fields.get("definition")?.get("witnesses")?;
                doc.links("witness").any(|link| {
                    roles
                        .get(&link.qualifier)
                        .and_then(|r| r.as_str())
                        .is_some_and(|role| signed(link.target, Some(role)))
                })
            }
        })
    };
    Ok(docs
        .iter()
        .filter_map(|(&id, doc)| {
            (notice.in_scope(&doc.scope)
                && affected(doc)?
                && (notice.action() != Some("withdraw")
                    || !notice.excludes_current_withdrawal(
                        &doc.scope,
                        MeasurementUse::for_document(doc, |id| docs.get(&id)),
                    )))
            .then_some(id)
        })
        .collect())
}

fn trace_notice_impact(
    docs: &Documents,
    recorded: &super::correction::RecordedUses,
    notice: Notice<'_>,
    initial: &IdSet,
    calibration: Option<&CalibrationLimits<'_>>,
    linked_uses: IdSet,
    mut warrant_users: impl FnMut(Id) -> Result<IdSet>,
) -> Result<IdSet> {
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
        let common = MeasurementUse::for_document(argument, |id| docs.get(&id));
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
    let mut dependents = BTreeMap::<Id, Vec<(Id, bool)>>::new();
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
                    Kind::Occurrence => notice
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
                && edge.role == "dependency"
                && initial.contains(&edge.target)
                && d.has_transcript()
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
            let crosses = imported.contains(&edge.target)
                && lookup(edge.target).is_some_and(|root| notice.in_scope(&root.scope));
            let users = dependents.entry(edge.target).or_default();
            if users.last() != Some(&(id, crosses)) {
                users.push((id, crosses));
            }
        }
    }

    // One record may be reached in more than one capacity. A locally
    // disjoint use still carries its premises to arguments downstream.
    // Only an explicit import transfers the original study's withdrawal.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Route {
        Affected,
        Premise,
        Imported,
    }
    use Route::*;
    let roots = initial.union(&linked_uses).map(|&id| (id, Affected));
    let mut affected = direct;
    let mut walk = crate::store::BreadthFirst::new(roots);
    while let Some(((id, route), _)) = walk.pop() {
        if route == Affected {
            if !initial.contains(&id) {
                affected.insert(id);
            }
            walk.extend(warrant_users(id)?.into_iter().map(|arg| (arg, Affected)));
        } else if route == Imported && !notice.in_scope(&docs[&id].scope) {
            walk.extend([(id, Affected)]);
        }
        for &(child, crosses) in dependents.get(&id).into_iter().flatten() {
            if route == Imported || crosses {
                walk.extend([(child, Imported)]);
            }
            if !excluded_uses.contains(&child)
                && (route == Affected || docs[&child].kind == Kind::Argument)
            {
                walk.extend([(child, Affected)]);
            } else if withdrawal {
                walk.extend([(child, Premise)]);
            }
        }
    }
    Ok(affected)
}

impl Impact {
    fn record(&mut self, docs: &Documents, id: Id, impact: CorrectionImpact) -> Result<()> {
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
    pub by_kind: BTreeMap<String, IdSet>,
    /// Possible uses whose declared input coverage cannot exclude the change.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub needs_reassessment: BTreeMap<String, IdSet>,
    /// Recorded uses with disjoint selectors and a complete search frontier.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub outside_scope: BTreeMap<String, IdSet>,
    /// Admitted signer for an input correction. Without it the impact trace is advisory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correction_authority: Option<Id>,
    pub frontier: IdSet,
}
