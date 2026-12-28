//! The recipient selects definitions, rule applications and execution limits by ID.
use super::{
    ADMISSION_ROLE, ARGUMENT_ROLE, Document, Id, Kind, MACHINE_ROLE, MAPPING_ROLE,
    Problem::Invalid, RELATION_ROLE, RESEARCH_POLICY, SELECTOR_ROLE, SYNTHESIS_ROLE, WASM_ROLE,
    label,
};
use crate::{
    evaluation::MAX_EVALUATION_STEPS,
    execution::ExecutionTrust,
    profile::{PublicKey, link},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

crate::profile::unique_json::json_object! {
    #[derive(Debug, PartialEq, Eq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct MachineUse {
        pub limit: usize,
        pub calls: usize,
        pub transitions: usize,
    }
}

crate::profile::unique_json::json_object! {
    /// Fuel is cumulative per module and calculation. Pages bound each fresh instance.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct WasmGrant {
        pub fuel: u64,
        pub pages: usize,
    }
}

impl WasmGrant {
    pub const MAX: Self = Self {
        fuel: 102_400_000,
        pages: 256,
    };

    fn parse(value: &str) -> Result<Self> {
        let (fuel, pages) = value.split_once(',').context(Invalid)?;
        let grant = Self {
            fuel: fuel.parse().context(Invalid)?,
            pages: pages.parse().context(Invalid)?,
        };
        ensure!(
            grant.fuel <= Self::MAX.fuel
                && (1..=Self::MAX.pages).contains(&grant.pages)
                && value == grant.qualifier(),
            Invalid
        );
        Ok(grant)
    }

    fn qualifier(self) -> String {
        format!("{},{}", self.fuel, self.pages)
    }
}

crate::profile::unique_json::json_object! {
    #[derive(Debug, PartialEq, Eq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct WasmUse {
        pub limit: WasmGrant,
        pub calls: usize,
        pub fuel: u64,
        pub peak_pages: usize,
    }
}

crate::profile::unique_json::json_object! {
    /// Bounds the recipient can tighten or widen independently of the method.
    /// The request still supplies one operation budget for the entire calculation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
    #[cfg_attr(feature = "cli", derive(clap::Args))]
    #[serde(deny_unknown_fields, default)]
    pub struct ScienceLimits {
        /// Maximum instructions or cases per native program, up to 100000.
        #[cfg_attr(feature = "cli", arg(long = "max-program-steps", default_value_t = super::MAX_STEPS))]
        pub program_steps: usize,
        /// Maximum parameters, operands per call or constructor slots, up to 1024.
        #[cfg_attr(feature = "cli", arg(long = "max-arity", default_value_t = super::MAX_ARITY))]
        pub arity: usize,
        /// Maximum native call and term nesting depth, up to 48. Portable modules have their own stack.
        #[cfg_attr(feature = "cli", arg(long = "max-depth", default_value_t = super::MAX_DEPTH))]
        pub depth: usize,
        /// Limit the whole source window, including all chunks (0..134217728 bytes).
        /// Each binary value is at most 4 MiB. Read and operation budgets also apply.
        #[cfg_attr(feature = "cli", arg(long = "max-source-bytes", default_value_t = super::MAX_ITEMS))]
        pub source_bytes: usize,
    }
}

impl Default for ScienceLimits {
    fn default() -> Self {
        Self {
            program_steps: super::MAX_STEPS,
            arity: super::MAX_ARITY,
            depth: super::MAX_DEPTH,
            source_bytes: super::MAX_ITEMS,
        }
    }
}

impl ScienceLimits {
    pub const CEILINGS: Self = Self {
        program_steps: MAX_EVALUATION_STEPS,
        arity: super::MAX_ITEMS,
        depth: 48,
        source_bytes: crate::evaluation::MAX_EVALUATION_BYTE_LIMIT,
    };

    fn check(&self) -> Result<()> {
        let caps = Self::CEILINGS;
        ensure!(
            self.program_steps <= caps.program_steps
                && self.arity <= caps.arity
                && self.depth <= caps.depth
                && self.source_bytes <= caps.source_bytes,
            super::Problem::Limit
        );
        Ok(())
    }
}

/// Optional additions to the recipient's research policy.
#[derive(Default, Debug)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct Permissions {
    #[cfg_attr(feature = "cli", command(flatten))]
    pub limits: ScienceLimits,
    /// Apply this exact defined-rule argument to a claim without a pinned rule. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "argument"))]
    pub arguments: Vec<Id>,
    /// Permit this exact Mapping to bring a value into its stated study. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "mapping"))]
    pub mappings: Vec<Id>,
    /// Compare a correction with a declared selector or with the two byte_range offsets.
    /// The latter takes three operands and requires a null use selector. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "selector"))]
    pub selectors: Vec<Id>,
    /// Follow this admitted relation definition in a question view. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "relation"))]
    pub relations: Vec<Id>,
    /// Require admission of every function and premise, even in an unused case.
    #[cfg_attr(feature = "cli", arg(long))]
    pub require_all_imports: bool,
    /// Require a whole-source byte match or a recorded read for every citation.
    /// A read may cover an excerpt. Use --require-audit to also check each value.
    #[cfg_attr(feature = "cli", arg(long))]
    pub require_source_bytes: bool,
    /// Admit a Boolean checker for an audit-source derivation. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "auditor"))]
    pub auditors: Vec<Id>,
    /// Require a successful admitted audit for every cited observation.
    #[cfg_attr(feature = "cli", arg(long))]
    pub require_audit: bool,
    /// Admit the signed procedure in this plan for checking reported results.
    #[cfg_attr(feature = "cli", arg(long = "procedure"))]
    pub procedures: Vec<Id>,
    /// Trust this public key to attest the procedure. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "procedure-key"))]
    pub procedure_keys: Vec<PublicKey>,
    /// Trust this public key to attest reported outcomes. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "readback-key"))]
    pub readback_keys: Vec<PublicKey>,
    /// Require every cited observation to bind the output of a verified signed report.
    #[cfg_attr(feature = "cli", arg(long))]
    pub require_execution: bool,
    /// Allow an admitted machine 0 to 100000 transitions per calculation. Repeatable.
    /// Without a grant the machine cannot run, even if its definition is admitted.
    #[cfg_attr(feature = "cli", arg(long = "machine", value_name = "ID=LIMIT", value_parser = machine_grant))]
    pub machines: Vec<(Id, usize)>,
    /// Execute an admitted portable program. Allow 0..102400000 fuel per calculation
    /// and 1..256 pages of 64 KiB per invocation. Repeatable.
    #[cfg_attr(feature = "cli", arg(long = "wasm", value_name = "ID=FUEL,PAGES", value_parser = wasm_grant))]
    pub wasm: Vec<(Id, WasmGrant)>,
    /// Interpret the checked arguments separately from the primary result.
    #[cfg_attr(feature = "cli", arg(long))]
    pub synthesis: Option<Id>,
    /// Use a typed derivation as the primary judgment. A synthesis cannot replace it.
    #[cfg_attr(feature = "cli", arg(long))]
    pub judgment: Option<Id>,
    /// Add a named interpretation over the same arguments. Repeat for independent
    /// methods. Each needs its own grants and receives a separate operation budget.
    #[cfg_attr(feature = "cli", arg(long = "interpretation", value_name = "NAME=ID", value_parser = interpretation))]
    pub interpretations: Vec<(String, Id)>,
}

#[cfg(feature = "cli")]
fn interpretation(value: &str) -> Result<(String, Id), String> {
    let (name, id) = value.rsplit_once('=').ok_or("expected NAME=ID")?;
    Ok((
        name.into(),
        id.parse().map_err(|_| "invalid derivation ID")?,
    ))
}

/// Selection order is independent of the order of the links in the policy.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Interpretation {
    Judgment,
    Synthesis,
    Named(String),
}

impl Interpretation {
    pub(crate) fn role(&self) -> &'static str {
        match self {
            Self::Judgment => super::JUDGMENT_ROLE,
            Self::Synthesis | Self::Named(_) => SYNTHESIS_ROLE,
        }
    }
}

impl Document {
    pub(crate) fn interpretations(&self) -> Result<BTreeMap<Interpretation, Id>> {
        let mut selected = BTreeMap::new();
        for edge in &self.inputs {
            let name = edge.qualifier.as_str();
            let slot = match edge.role.as_str() {
                super::JUDGMENT_ROLE => {
                    ensure!(name.is_empty(), Invalid);
                    Interpretation::Judgment
                }
                SYNTHESIS_ROLE if name.is_empty() => Interpretation::Synthesis,
                SYNTHESIS_ROLE => {
                    ensure!(label(name), Invalid);
                    Interpretation::Named(name.to_owned())
                }
                _ => continue,
            };
            ensure!(
                edge.target.is_record() && selected.insert(slot, edge.target).is_none(),
                Invalid
            );
            ensure!(selected.len() <= super::MAX_ITEMS, super::Problem::Limit);
        }
        Ok(selected)
    }
}

#[cfg(feature = "cli")]
fn wasm_grant(value: &str) -> Result<(Id, WasmGrant), String> {
    let (id, limits) = value.split_once('=').ok_or("expected ID=FUEL,PAGES")?;
    Ok((
        id.parse().map_err(|_| "invalid module ID")?,
        WasmGrant::parse(limits).map_err(|_| "expected 0..102400000 fuel and 1..256 pages")?,
    ))
}

#[cfg(feature = "cli")]
fn machine_grant(value: &str) -> Result<(Id, usize), String> {
    let (id, limit) = value.split_once('=').ok_or("expected ID=LIMIT")?;
    Ok((
        id.parse().map_err(|_| "invalid machine ID")?,
        limit.parse().map_err(|_| "invalid transition limit")?,
    ))
}

impl Permissions {
    /// Build a policy without notice authorities. The caller can add keys and profiles
    /// before depositing the document with Archive::document.
    pub fn document(&self, receiver: &str, definitions: &[Id]) -> Result<Document> {
        ensure!(label(receiver), Invalid);
        let mut links = Vec::new();
        for (role, records) in [
            (ADMISSION_ROLE, definitions),
            (ARGUMENT_ROLE, &self.arguments),
            (MAPPING_ROLE, &self.mappings),
            (SELECTOR_ROLE, &self.selectors),
            (RELATION_ROLE, &self.relations),
            (super::EXECUTION_ROLE, &self.procedures),
            (super::AUDITOR_ROLE, &self.auditors),
        ] {
            links.extend(records.iter().map(|&id| link(role, id)));
        }
        for &(id, limit) in &self.machines {
            let mut grant = link(MACHINE_ROLE, id);
            grant.qualifier = limit.to_string();
            links.push(grant);
        }
        for &(id, limit) in &self.wasm {
            let mut grant = link(WASM_ROLE, id);
            grant.qualifier = limit.qualifier();
            links.push(grant);
        }
        for (role, selection) in [
            (super::JUDGMENT_ROLE, self.judgment),
            (SYNTHESIS_ROLE, self.synthesis),
        ] {
            if let Some(id) = selection {
                links.push(link(role, id));
            }
        }
        for (name, id) in &self.interpretations {
            ensure!(label(name), Invalid);
            let mut selected = link(SYNTHESIS_ROLE, *id);
            selected.qualifier.clone_from(name);
            links.push(selected);
        }
        links.sort_by(|a, b| {
            (&a.role, a.target, &a.qualifier).cmp(&(&b.role, b.target, &b.qualifier))
        });
        let mut fields = serde_json::json!({"keys":{}});
        if self.limits != ScienceLimits::default() {
            fields["science_limits"] = serde_json::json!(self.limits);
        }
        for (key, required) in [
            ("require_all_imports", self.require_all_imports),
            ("require_source_bytes", self.require_source_bytes),
            ("require_audit", self.require_audit),
            ("require_execution", self.require_execution),
        ] {
            if required {
                fields[key] = true.into();
            }
        }
        for (role, trusted) in [
            ("procedure", &self.procedure_keys),
            ("readback", &self.readback_keys),
        ] {
            if !trusted.is_empty() {
                fields["keys"][role] = serde_json::json!(trusted.iter().collect::<BTreeSet<_>>());
            }
        }
        let doc = Document::new(Kind::Policy, receiver, RESEARCH_POLICY, fields, links)?;
        doc.interpretations()?;
        Grants::read(&doc)?;
        Ok(doc)
    }
}

/// Read the same constraints for CLI-created and independently authored policies.
/// Only immutable permissions are shared. Usage belongs to a single calculation.
#[derive(Default)]
pub(crate) struct Grants {
    pub(super) custody: bool,
    pub(super) limits: ScienceLimits,
    pub(super) definitions: BTreeSet<Id>,
    pub(super) arguments: BTreeSet<Id>,
    pub(super) mappings: BTreeSet<Id>,
    pub(super) selectors: BTreeSet<Id>,
    pub(super) relations: BTreeSet<Id>,
    pub(super) require_all_imports: bool,
    pub(super) require_source_bytes: bool,
    pub(super) auditors: BTreeSet<Id>,
    pub(super) require_audit: bool,
    pub(super) execution: ExecutionTrust,
    pub(super) require_execution: bool,
    pub(super) machines: BTreeMap<Id, usize>,
    pub(super) wasm: BTreeMap<Id, WasmGrant>,
}

impl Grants {
    pub(crate) fn read(policy: &Document) -> Result<Rc<Self>> {
        let execution = ExecutionTrust::read(policy)?;
        let limits: ScienceLimits = policy.field_or_default("science_limits").context(Invalid)?;
        limits.check()?;
        let mut grants = Self {
            custody: policy.text_field("acquisition_basis") == Some("admitted-custody"),
            execution,
            limits,
            require_all_imports: policy
                .field_or_default("require_all_imports")
                .context(Invalid)?,
            require_source_bytes: policy
                .field_or_default("require_source_bytes")
                .context(Invalid)?,
            require_audit: policy.field_or_default("require_audit").context(Invalid)?,
            require_execution: policy
                .field_or_default("require_execution")
                .context(Invalid)?,
            ..Self::default()
        };
        for edge in &policy.inputs {
            let id = edge.target;
            let ids = match edge.role.as_str() {
                ADMISSION_ROLE => &mut grants.definitions,
                ARGUMENT_ROLE => &mut grants.arguments,
                MAPPING_ROLE => &mut grants.mappings,
                SELECTOR_ROLE => &mut grants.selectors,
                RELATION_ROLE => &mut grants.relations,
                super::AUDITOR_ROLE => &mut grants.auditors,
                WASM_ROLE => {
                    let limit = WasmGrant::parse(&edge.qualifier)?;
                    ensure!(grants.wasm.insert(id, limit).is_none(), Invalid);
                    continue;
                }
                MACHINE_ROLE => {
                    let limit: usize = edge.qualifier.parse().context(Invalid)?;
                    ensure!(
                        limit <= MAX_EVALUATION_STEPS && edge.qualifier == limit.to_string(),
                        Invalid
                    );
                    ensure!(grants.machines.insert(id, limit).is_none(), Invalid);
                    continue;
                }
                _ => continue,
            };
            ensure!(
                edge.qualifier.is_empty() && id.is_record() && ids.insert(id),
                Invalid
            );
        }
        ensure!(
            grants
                .selectors
                .iter()
                .chain(&grants.auditors)
                .chain(&grants.relations)
                .chain(grants.wasm.keys())
                .chain(grants.machines.keys())
                .all(|id| grants.definitions.contains(id)),
            Invalid
        );
        Ok(Rc::new(grants))
    }
}
