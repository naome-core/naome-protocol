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
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineUse {
    pub limit: usize,
    pub calls: usize,
    pub transitions: usize,
}

/// Fuel is cumulative per module and calculation. Pages bound each fresh instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmGrant {
    pub fuel: u64,
    pub pages: usize,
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

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmUse {
    pub limit: WasmGrant,
    pub calls: usize,
    pub fuel: u64,
    pub peak_pages: usize,
}

/// Bounds the recipient can tighten or widen independently of the method.
/// The request still supplies one operation budget for the entire calculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "cli", derive(clap::Args))]
#[serde(default, deny_unknown_fields)]
pub struct ScienceLimits {
    /// Maximum instructions or cases per native program, up to 100000.
    #[cfg_attr(feature = "cli", arg(long = "max-program-steps", default_value_t = super::MAX_STEPS))]
    pub program_steps: usize,
    /// Maximum parameters, operands per call or constructor slots, up to 1024.
    #[cfg_attr(feature = "cli", arg(long = "max-arity", default_value_t = super::MAX_ARITY))]
    pub arity: usize,
    /// Maximum native call and term nesting depth, up to 32. Portable modules have their own stack.
    #[cfg_attr(feature = "cli", arg(long = "max-depth", default_value_t = super::MAX_DEPTH))]
    pub depth: usize,
    /// Limit the whole source window, including all chunks (0..134217728 bytes).
    /// Each binary value is at most 4 MiB. Read and operation budgets also apply.
    #[cfg_attr(feature = "cli", arg(long = "max-source-bytes", default_value_t = super::MAX_ITEMS))]
    pub source_bytes: usize,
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
        depth: 32,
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
    /// Require every cited observation in a calculation to be checked against source bytes.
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
    /// Derivation that interprets the selected arguments after their assessment.
    #[cfg_attr(feature = "cli", arg(long))]
    pub synthesis: Option<Id>,
    /// Use a typed derivation as the primary judgment. Excludes --synthesis.
    #[cfg_attr(feature = "cli", arg(long, conflicts_with = "synthesis"))]
    pub judgment: Option<Id>,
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
        ensure!(self.judgment.is_none() || self.synthesis.is_none(), Invalid);
        if let Some(id) = self.judgment {
            ensure!(id.is_record(), Invalid);
            links.push(link(super::JUDGMENT_ROLE, id));
        }
        if let Some(id) = self.synthesis {
            ensure!(id.is_record(), Invalid);
            links.push(link(SYNTHESIS_ROLE, id));
        }
        links.sort_by(|a, b| {
            (&a.role, a.target, &a.qualifier).cmp(&(&b.role, b.target, &b.qualifier))
        });
        let mut fields = serde_json::json!({"keys":{}});
        if self.limits != ScienceLimits::default() {
            fields["science_limits"] = serde_json::json!(self.limits);
        }
        if self.require_source_bytes {
            fields["require_source_bytes"] = true.into();
        }
        if self.require_audit {
            fields["require_audit"] = true.into();
        }
        if self.require_execution {
            fields["require_execution"] = true.into();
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
        Grants::read(&doc)?;
        Ok(doc)
    }
}

/// Read the same constraints for CLI-created and independently authored policies.
/// Each calculation owns fresh machine counters.
#[derive(Default)]
pub(super) struct Grants {
    pub limits: ScienceLimits,
    pub definitions: BTreeSet<Id>,
    pub arguments: BTreeSet<Id>,
    pub mappings: BTreeSet<Id>,
    pub selectors: BTreeSet<Id>,
    pub relations: BTreeSet<Id>,
    pub require_source_bytes: bool,
    pub auditors: BTreeSet<Id>,
    pub require_audit: bool,
    pub execution: ExecutionTrust,
    pub require_execution: bool,
    pub machines: BTreeMap<Id, MachineUse>,
    pub wasm: BTreeMap<Id, WasmUse>,
}

impl Grants {
    pub fn machine(&mut self, id: Id) -> Result<&mut MachineUse> {
        self.machines
            .get_mut(&id)
            .context(super::Problem::UnapprovedMachine(id))
    }

    pub fn read(policy: &Document) -> Result<Self> {
        ensure!(
            policy.kind == Kind::Policy && policy.scope == RESEARCH_POLICY,
            Invalid
        );
        let mut grants = Self {
            execution: ExecutionTrust::read(policy)?,
            ..Self::default()
        };
        if policy.fields.contains_key("science_limits") {
            grants.limits = policy.field("science_limits").context(Invalid)?;
            grants.limits.check()?;
        }
        if policy.fields.contains_key("require_source_bytes") {
            grants.require_source_bytes = policy.field("require_source_bytes").context(Invalid)?;
        }
        if policy.fields.contains_key("require_audit") {
            grants.require_audit = policy.field("require_audit").context(Invalid)?;
        }
        if policy.fields.contains_key("require_execution") {
            grants.require_execution = policy.field("require_execution").context(Invalid)?;
        }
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
                    let usage = WasmUse {
                        limit,
                        calls: 0,
                        fuel: 0,
                        peak_pages: 0,
                    };
                    ensure!(grants.wasm.insert(id, usage).is_none(), Invalid);
                    continue;
                }
                MACHINE_ROLE => {
                    let limit: usize = edge.qualifier.parse().context(Invalid)?;
                    ensure!(
                        limit <= MAX_EVALUATION_STEPS && edge.qualifier == limit.to_string(),
                        Invalid
                    );
                    let usage = MachineUse {
                        limit,
                        calls: 0,
                        transitions: 0,
                    };
                    ensure!(grants.machines.insert(id, usage).is_none(), Invalid);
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
            grants.selectors.is_subset(&grants.definitions)
                && grants.auditors.is_subset(&grants.definitions)
                && grants.relations.is_subset(&grants.definitions)
                && grants.wasm.keys().all(|id| grants.definitions.contains(id))
                && grants
                    .machines
                    .keys()
                    .all(|id| grants.definitions.contains(id)),
            Invalid
        );
        Ok(grants)
    }
}
