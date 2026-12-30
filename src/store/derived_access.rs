//! Rights of scientific values derived from a pinned evidence graph.
use super::{Archive, Closure, InventoryReader, ObjectAvailability, ReadBudget, Snapshot};
use crate::{
    profile::{Access, AccessUse, Document, Kind, PROFILE_ID, PUBLIC, PUBLIC_ID},
    wire::{Id, Record},
};
use anyhow::{Result, ensure};

const NO_GRANT: &[u8] = br#"{"purposes":[],"version":1}"#;

impl InventoryReader<'_> {
    pub(crate) fn derived_access(
        &self,
        sources: &[Id],
        bytes: &mut ReadBudget,
        verified_head: Option<&Snapshot>,
    ) -> Result<Vec<u8>> {
        let closure = self.collect_source_grants(sources, bytes, |_, _| false)?;
        if !closure.frontier.is_empty() {
            // A locally verified precommitment can exist only in the head catalog.
            if let Some(head) = verified_head.map(Snapshot::id).transpose()?
                && closure.frontier.len() == 1
                && closure.frontier.contains_key(&head)
                && !self.contains(head)?
            {
                return Ok(PUBLIC.to_vec());
            }
            // A signed classification can stand in for an absent record during
            // notice discovery. It conveys no values from the absent record.
            let missing_records = closure.frontier.keys().all(|&id| {
                id.is_record()
                    && self.contains(id).unwrap_or(false)
                    && self.archive.size(id).is_ok_and(|size| size == 0)
            });
            if !missing_records
                || !self
                    .collect_source_grants(sources, bytes, |_, record| {
                        record
                            .edges
                            .first()
                            .is_some_and(|edge| closure.frontier.contains_key(&edge.target))
                            && crate::evaluation::notice_coverage::is_classification(record)
                    })?
                    .frontier
                    .is_empty()
            {
                return Ok(NO_GRANT.to_vec());
            }
        }
        Ok(PUBLIC.to_vec())
    }

    fn collect_source_grants(
        &self,
        sources: &[Id],
        budget: &mut ReadBudget,
        value_only: impl Fn(Id, &Record) -> bool,
    ) -> Result<Closure> {
        // A transfer gets a fresh policy check, still charged to the caller.
        let mut grants = budget.shared_allowance();
        Archive::walk_dependencies(sources, 100_000, super::EVIDENCE_DEPTH, value_only, |id| {
            self.authorize(id, AccessUse::ReviewRead, Some(&mut grants))?;
            if id.is_record() {
                self.read_payload(id, &grants)
            } else {
                // Blob contents are unnecessary to establish their rights.
                Ok(Vec::new())
            }
        })
    }

    pub(crate) fn projection_grant(
        &self,
        receipt: Id,
        requested: Id,
        budget: &mut ReadBudget,
    ) -> Result<Vec<u8>> {
        let policy = if requested == *PUBLIC_ID {
            PUBLIC.to_vec()
        } else {
            ensure!(
                !requested.is_record() && self.read_access(requested, false)? == *PUBLIC_ID,
                "expected an admitted public access descriptor"
            );
            self.read_payload(requested, budget)?
        };
        let sources = self.derived_access(&[receipt], budget, None)?;
        Access::check_projection(&policy, &sources)?;
        Ok(policy)
    }

    pub(crate) fn access_for_derivative(
        &self,
        doc: &Document,
        budget: &mut ReadBudget,
        verified_head: Option<&Snapshot>,
    ) -> Result<Vec<u8>> {
        // The newly deposited manifest commits to this inventory and is outside its own horizon.
        let sources = doc
            .inputs
            .iter()
            .filter(|edge| {
                !matches!(
                    doc.kind,
                    Kind::Assessment | Kind::Derivation | Kind::Decision
                ) || edge.role != "snapshot"
            })
            .map(|edge| edge.target)
            .collect::<Vec<_>>();
        self.derived_access(&sources, budget, verified_head)
    }

    pub(crate) fn deposit_derived(
        &self,
        doc: &Document,
        budget: &mut ReadBudget,
        verified_head: Option<&Snapshot>,
    ) -> Result<Id> {
        let bytes = self.access_for_derivative(doc, budget, verified_head)?;
        self.archive.deposit_with_grant(doc, &bytes)
    }
}

impl Archive {
    pub(crate) fn deposit_with_grant(&self, doc: &Document, bytes: &[u8]) -> Result<Id> {
        let crate::store::BlobDeposit {
            id: acl,
            availability: state,
        } = self.blob(bytes, *PUBLIC_ID)?;
        ensure!(
            state == ObjectAvailability::Available,
            "derived access descriptor unavailable"
        );
        self.document(doc, acl)
    }
}

impl AccessUse<'_> {
    /// A derived record can convey only read access. Reissuing the same
    /// result under a broader custom policy cannot confer an extra purpose.
    pub(super) fn check_derivative(self, id: Id, bytes: &[u8]) -> Result<()> {
        if !id.is_record() || matches!(self, Self::Purpose("read") | Self::ReviewRead) {
            return Ok(());
        }
        let record = Record::decode(bytes)?;
        if record.profile != *PROFILE_ID {
            return Ok(());
        }
        let derived = match Kind::decode(record.kind) {
            Ok(Kind::Assessment) => true,
            Ok(Kind::Decision) => Document::decode(&record)?.investigation_derivative(),
            Ok(Kind::Derivation) => {
                let doc = Document::decode(&record)?;
                doc.has_role("generator") && doc.has_role("snapshot")
                    || crate::comparison::is_trial_result(&doc)?
            }
            Ok(Kind::Plan) => Document::decode(&record)?.has_role("generated-by"),
            Ok(Kind::Occurrence | Kind::Attestation) => {
                Document::decode(&record).is_ok_and(|document| match document.kind {
                    Kind::Occurrence => document.execution_report(),
                    Kind::Attestation => {
                        matches!(document.text_field("role"), Some("readback" | "procedure"))
                    }
                    _ => false,
                })
            }
            _ => false,
        };
        ensure!(!derived, super::NotVisible("use withheld"));
        Ok(())
    }
}
