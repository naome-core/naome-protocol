//! Rights of scientific values derived from a pinned evidence graph.
use super::{Archive, ByteBudget, Closure, InventoryReader, ObjectAvailability, Snapshot};
use crate::{
    profile::{
        Access, Document, Kind, PUBLIC, READ_ONLY, TrainingAccess, allows, supported_profile,
    },
    wire::{Id, Record},
};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;

const NO_GRANT: &[u8] = br#"{"purposes":[],"version":1}"#;

impl InventoryReader<'_> {
    pub(crate) fn derived_access(
        &self,
        sources: &[Id],
        bytes: &mut ByteBudget,
        verified_head: Option<&Snapshot>,
    ) -> Result<Vec<u8>> {
        let mut access = Access::derived();
        let closure = self.collect_source_grants(sources, &mut access, bytes, |_, _| false)?;
        if !closure.frontier.is_empty() {
            // A locally verified precommitment can exist only in the head catalog.
            // It supports a readable decision, but confers no transferable training grant.
            if let Some(head) = verified_head.map(Snapshot::id).transpose()?
                && closure.frontier.len() == 1
                && closure.frontier.contains_key(&head)
                && !self.contains(head)?
            {
                access.restrict_to(READ_ONLY)?;
                return access.bytes();
            }
            // A signed classification can stand in for an absent record during
            // notice discovery. It conveys no values or training rights from it.
            let missing_records = closure.frontier.keys().all(|&id| {
                id.is_record()
                    && self.contains(id).unwrap_or(false)
                    && self.archive.size(id).is_ok_and(|size| size == 0)
            });
            access.restrict_to(READ_ONLY)?;
            if !missing_records
                || !self
                    .collect_source_grants(sources, &mut access, bytes, |_, record| {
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
        access.bytes()
    }

    fn collect_source_grants(
        &self,
        sources: &[Id],
        access: &mut Access,
        budget: &mut ByteBudget,
        value_only: impl Fn(Id, &Record) -> bool,
    ) -> Result<Closure> {
        self.archive
            .collect_source_grants(sources, access, budget, value_only, |id| {
                self.read_access(id, false)
            })
    }

    pub(crate) fn projection_grant(
        &self,
        receipt: Id,
        requested: Id,
        budget: &mut ByteBudget,
    ) -> Result<Vec<u8>> {
        let policy = if requested == Id::blob(READ_ONLY) {
            READ_ONLY.to_vec()
        } else if requested == Id::blob(PUBLIC) {
            PUBLIC.to_vec()
        } else {
            ensure!(
                !requested.is_record() && self.read_access(requested, false)? == Id::blob(PUBLIC),
                "expected an admitted public access descriptor"
            );
            budget.charge(self.archive.size(requested)?)?;
            self.archive
                .raw(requested)?
                .context("unavailable projection access descriptor")?
                .0
        };
        let sources = self.derived_access(&[receipt], budget, None)?;
        Access::check_projection(&policy, &sources)?;
        Ok(policy)
    }

    pub(crate) fn access_for_derivative(
        &self,
        doc: &Document,
        budget: &mut ByteBudget,
        verified_head: Option<&Snapshot>,
    ) -> Result<Vec<u8>> {
        // The newly deposited manifest commits to this inventory and is outside its own horizon.
        let sources = doc
            .inputs
            .iter()
            .filter(|edge| {
                !matches!(doc.kind, Kind::Assessment | Kind::Selection) || edge.role != "snapshot"
            })
            .map(|edge| edge.target)
            .collect::<Vec<_>>();
        if doc.kind == Kind::Selection {
            // Ranking can record an ineligible plan. Issuing that
            // selection still requires a readable grant covering every cited source.
            let mut access = Access::derived();
            let closure =
                self.collect_source_grants(&sources, &mut access, budget, |_, _| false)?;
            ensure!(
                closure.frontier.is_empty(),
                crate::investigation::SelectionInputsUnavailable {
                    inputs: closure.frontier.into_keys().collect(),
                }
            );
            return access.bytes();
        }
        self.derived_access(&sources, budget, verified_head)
    }

    pub(crate) fn deposit_derived(
        &self,
        doc: &Document,
        budget: &mut ByteBudget,
        verified_head: Option<&Snapshot>,
    ) -> Result<Id> {
        let bytes = self.access_for_derivative(doc, budget, verified_head)?;
        self.archive.deposit_with_grant(doc, &bytes)
    }
}

impl Archive {
    fn collect_source_grants(
        &self,
        sources: &[Id],
        access: &mut Access,
        budget: &mut ByteBudget,
        value_only: impl Fn(Id, &Record) -> bool,
        mut read_access: impl FnMut(Id) -> Result<Id>,
    ) -> Result<Closure> {
        let mut checked = BTreeSet::new();
        self.walk_dependencies(sources, 100_000, 48, value_only, |id| {
            // A head-specific point disclosure cannot confer transferable rights.
            let acl = read_access(id)?;
            if !checked.contains(&acl) {
                budget.charge(self.size(acl)?)?;
                let (bytes, parent) = self.raw(acl)?.context("missing source access policy")?;
                ensure!(
                    !acl.is_record() && parent == Id::blob(PUBLIC),
                    "invalid source access policy"
                );
                access.restrict_to(&bytes)?;
                checked.insert(acl);
            }
            if id.is_record() {
                budget.charge(self.size(id)?)?;
                Ok(self.raw(id)?.context("unavailable source record")?.0)
            } else {
                // Blob contents are unnecessary to establish their rights.
                Ok(Vec::new())
            }
        })
        .map(|walk| walk.closure)
    }

    /// The signed observation can postdate the dispatch snapshot. Follow just the
    /// closure's dependencies in the same transaction that reconciles the witness.
    pub(crate) fn deposit_local_closure(
        &self,
        doc: &Document,
        budget: &mut ByteBudget,
    ) -> Result<Id> {
        ensure!(
            doc.kind == Kind::Closure && !self.db.is_autocommit(),
            "expected a local closure transaction"
        );
        let sources = doc
            .inputs
            .iter()
            .map(|edge| edge.target)
            .collect::<Vec<_>>();
        let mut grant = Access::derived();
        let mut deposits = self
            .db
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM archive_deposits WHERE id=?)")?;
        let closure = self.collect_source_grants(
            &sources,
            &mut grant,
            budget,
            |_, _| false,
            |id| {
                self.read_access_with(
                    id,
                    |member| Ok(deposits.query_row([member.to_string()], |row| row.get(0))?),
                    |acl| self.require_point_scope(id, acl, None),
                )
            },
        )?;
        if closure.frontier.is_empty() {
            self.deposit_with_grant(doc, &grant.bytes()?)
        } else {
            self.deposit_with_grant(doc, NO_GRANT)
        }
    }

    fn deposit_with_grant(&self, doc: &Document, bytes: &[u8]) -> Result<Id> {
        let crate::store::BlobDeposit {
            id: acl,
            availability: state,
        } = self.blob(bytes, Id::blob(PUBLIC))?;
        ensure!(
            state == ObjectAvailability::Available,
            "derived access descriptor unavailable"
        );
        self.document(doc, acl)
    }
}

pub(crate) enum AccessUse<'a> {
    Purpose(&'a str),
    Training(&'a TrainingAccess<'a>),
    Public,
}

impl AccessUse<'_> {
    pub(super) fn permits(&self, policy: &[u8]) -> bool {
        match self {
            Self::Purpose(purpose) => allows(policy, purpose),
            Self::Training(access) => access.allows(policy),
            Self::Public => policy == PUBLIC,
        }
    }

    /// A derivative's envelope cannot grant broader use than its evidence.
    pub(super) fn check_sources<'a>(
        &self,
        id: Id,
        bytes: &[u8],
        inventory: impl FnOnce() -> Result<InventoryReader<'a>>,
    ) -> Result<()> {
        if !id.is_record() || matches!(self, Self::Purpose("read")) {
            return Ok(());
        }
        let record = Record::decode(bytes)?;
        let Some(profile) = supported_profile(record.profile) else {
            return Ok(());
        };
        let derived = match Kind::decode(record.kind) {
            Ok(Kind::Assessment | Kind::Label | Kind::Selection) => true,
            Ok(Kind::Decision) => crate::adoption::is_trial_result(&Document::decode(&record)?)?,
            Ok(Kind::Occurrence | Kind::Attestation | Kind::Closure)
                if profile == crate::profile::PROFILE =>
            {
                Document::decode(&record).is_ok_and(|document| match document.kind {
                    Kind::Occurrence => {
                        document.fields.contains_key("execution")
                            && document.roles("decision").next().is_some()
                    }
                    Kind::Attestation => {
                        document
                            .fields
                            .get("role")
                            .and_then(serde_json::Value::as_str)
                            == Some("readback")
                    }
                    Kind::Closure => document.roles("occurrence").next().is_some(),
                    _ => false,
                })
            }
            _ => false,
        };
        if derived {
            let sources = record.inputs().collect::<Vec<_>>();
            ensure!(
                self.permits(&inventory()?.derived_access(
                    &sources,
                    &mut ByteBudget::new(crate::evaluation::default_byte_limit()),
                    None
                )?),
                "use withheld"
            );
        }
        Ok(())
    }
}
