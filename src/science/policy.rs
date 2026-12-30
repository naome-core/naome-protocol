//! The recipient selects definitions, rule applications and execution limits by ID.
use super::{
    ADMISSION_ROLE, ARGUMENT_ROLE, MACHINE_ROLE, MAPPING_ROLE, Problem::Invalid, RELATION_ROLE,
    RESEARCH_POLICY, SELECTOR_ROLE, SYNTHESIS_ROLE, WASM_ROLE, check_record, label,
};
use crate::prelude::*;
use crate::{
    evaluation::MAX_EVALUATION_STEPS,
    execution::ExecutionTrust,
    profile::{PublicKey, link, qualified_link},
};
use std::rc::Rc;

json_object! {
    #[derive(Debug, PartialEq, Eq)]
    pub struct MachineUse {
        pub limit: usize,
        pub calls: usize,
        pub transitions: usize,
    }
}

json_object! {
    /// Fuel is cumulative per module and calculation. Pages bound each fresh instance.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        check_record(
            grant.fuel <= Self::MAX.fuel
                && (1..=Self::MAX.pages).contains(&grant.pages)
                && value == grant.qualifier(),
        )?;
        Ok(grant)
    }

    fn qualifier(self) -> String {
        format!("{},{}", self.fuel, self.pages)
    }
}

json_object! {
    #[derive(Debug, PartialEq, Eq)]
    pub struct WasmUse {
        pub limit: WasmGrant,
        pub calls: usize,
        pub fuel: u64,
        pub peak_pages: usize,
    }
}

json_object! {
    /// Bounds the recipient can tighten or widen independently of the method.
    /// The request still supplies one operation budget for the entire calculation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[serde(default)]
    pub struct ScienceLimits {
        /// Maximum instructions or cases per native program, up to 100000.
        pub program_steps: usize,
        /// Maximum parameters, operands per call or constructor slots, up to 1024.
        pub arity: usize,
        /// Maximum native call and term nesting depth, up to 48. Portable modules have their own stack.
        pub depth: usize,
        /// Limit the whole source window, including all chunks (0..134217728 bytes).
        /// Each binary value is at most 4 MiB. Read and operation budgets also apply.
        pub source_bytes: usize,
    }
}

/// Track the largest admitted request at the point where it is checked.
/// Never use a sender's limits to run a program on the recipient's machine.
pub(super) struct Ceiling {
    maximum: usize,
    used: std::cell::Cell<usize>,
}

impl Ceiling {
    pub fn new(maximum: usize) -> Self {
        Self {
            maximum,
            used: 0.into(),
        }
    }

    pub fn permits(&self, n: usize) -> bool {
        self.used.set(self.used.get().max(n));
        n <= self.maximum
    }
}

// Keep protocol defaults, hard ceilings and receiver-side measurement
// in lockstep. Every new dimension also participates in delegation.
macro_rules! limits {
    ($($name:ident => $default:expr, $ceiling:expr;)*) => {
        impl Default for ScienceLimits {
            fn default() -> Self {
                Self { $($name: $default,)* }
            }
        }

        impl ScienceLimits {
            pub const CEILINGS: Self = Self { $($name: $ceiling,)* };

            pub(crate) fn covers(self, required: Self) -> bool {
                $(self.$name >= required.$name)&&*
            }

        }

        pub(super) struct Meter { $(pub $name: Ceiling,)* }

        impl Meter {
            pub fn new(caps: ScienceLimits) -> Self {
                Self { $($name: Ceiling::new(caps.$name),)* }
            }

            pub fn used(&self) -> ScienceLimits {
                ScienceLimits { $($name: self.$name.used.get(),)* }
            }
        }
    };
}

limits! {
    program_steps => super::MAX_STEPS, MAX_EVALUATION_STEPS;
    arity => super::MAX_ARITY, super::MAX_ITEMS;
    depth => super::MAX_DEPTH, 48;
    source_bytes => super::MAX_ITEMS, crate::evaluation::MAX_EVALUATION_BYTE_LIMIT;
}

json_object! {
    /// Optional additions to the recipient's research policy.
    #[derive(Default, Debug)]
    #[serde(default)]
    pub struct Permissions {
        pub limits: ScienceLimits,
        /// Apply this exact defined-rule argument to a claim without a pinned rule.
        pub arguments: Vec<Id>,
        /// Allow a favorable controlled comparison to authorize this exact
        /// observation for its registered question. Separate from execution.
        #[serde(skip_serializing_if="Vec::is_empty")]
        pub adoptions: Vec<Id>,
        /// Select an admitted checker by content ID for non-voting contributions.
        pub checkers: Vec<Id>,
        /// Permit this exact Mapping to bring a value into its stated study.
        pub mappings: Vec<Id>,
        /// Compare a correction with a declared selector or with the two byte_range offsets.
        /// The latter takes three operands and requires a null use selector.
        pub selectors: Vec<Id>,
        /// Follow this admitted relation definition in a question view.
        pub relations: Vec<Id>,
        /// Require admission of every function and premise, even in an unused case.
        pub require_all_imports: bool,
        /// Require a whole-source byte match or a recorded read for every citation.
        /// A read may cover an excerpt. Set require_audit to also check each value.
        pub require_source_bytes: bool,
        /// Admit a Boolean checker for an audit-source derivation.
        pub auditors: Vec<Id>,
        /// Require a successful admitted audit for every cited observation.
        pub require_audit: bool,
        /// Admit the signed procedure in this plan for checking reported results.
        pub procedures: Vec<Id>,
        /// Trust this public key to attest the procedure.
        pub procedure_keys: Vec<PublicKey>,
        /// Trust this public key to attest reported outcomes.
        pub readback_keys: Vec<PublicKey>,
        /// Trust these independent controllers for signed research rounds.
        #[serde(skip_serializing_if="Vec::is_empty")]
        pub trial_keys: Vec<PublicKey>,
        /// Require every cited observation to bind the output of a verified signed report.
        pub require_execution: bool,
        /// Allow an admitted machine 0 to 100000 transitions per calculation.
        /// Without a grant the machine cannot run, even if its definition is admitted.
        pub machines: Vec<(Id, usize)>,
        /// Execute an admitted portable program. Allow 0..102400000 fuel per calculation
        /// and 1..256 pages of 64 KiB per invocation.
        pub wasm: Vec<(Id, WasmGrant)>,
        /// Interpret the checked arguments separately from the primary result.
        pub synthesis: Option<Id>,
        /// Use a typed derivation as the primary judgment. A synthesis cannot replace it.
        pub judgment: Option<Id>,
        /// Named interpretations over the same arguments use independent
        /// methods. Each needs its own grants and receives a separate operation budget.
        pub interpretations: Vec<(String, Id)>,
    }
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
    /// Each unqualified grant names a distinct record, independently of its use.
    pub(crate) fn admissions(&self, role: &str) -> Result<IdSet> {
        let mut ids = BTreeSet::new();
        for edge in self.links(role) {
            check_record(
                edge.qualifier.is_empty() && edge.target.is_record() && ids.insert(edge.target),
            )?;
        }
        Ok(ids)
    }

    fn restricted<T>(
        &self,
        role: &str,
        definitions: &IdSet,
        parse: impl Fn(&str) -> Result<T>,
    ) -> Result<BTreeMap<Id, T>> {
        let mut grants = BTreeMap::new();
        for edge in self.links(role) {
            let limit = parse(&edge.qualifier)?;
            check_record(
                definitions.contains(&edge.target) && grants.insert(edge.target, limit).is_none(),
            )?;
        }
        Ok(grants)
    }

    pub(crate) fn interpretations(&self) -> Result<BTreeMap<Interpretation, Id>> {
        let mut selected = BTreeMap::new();
        for edge in &self.inputs {
            let name = edge.qualifier.as_str();
            let slot = match edge.role.as_str() {
                super::JUDGMENT_ROLE => {
                    check_record(name.is_empty())?;
                    Interpretation::Judgment
                }
                SYNTHESIS_ROLE if name.is_empty() => Interpretation::Synthesis,
                SYNTHESIS_ROLE => {
                    check_record(label(name))?;
                    Interpretation::Named(name.to_owned())
                }
                _ => continue,
            };
            check_record(edge.target.is_record() && selected.insert(slot, edge.target).is_none())?;
            ensure!(selected.len() <= super::MAX_ITEMS, super::Problem::Limit);
        }
        Ok(selected)
    }
}

impl Permissions {
    /// Build a policy without notice authorities. The caller can add keys and profiles
    /// before depositing the document with Archive::document.
    pub fn document(&self, receiver: &str, definitions: &[Id]) -> Result<Document> {
        check_record(label(receiver))?;
        let mut links = Vec::new();
        for (role, records) in [
            (ADMISSION_ROLE, definitions),
            (ARGUMENT_ROLE, &self.arguments),
            (super::ADOPTION_ROLE, &self.adoptions),
            (super::CHECKER_ADMISSION, &self.checkers),
            (MAPPING_ROLE, &self.mappings),
            (SELECTOR_ROLE, &self.selectors),
            (RELATION_ROLE, &self.relations),
            (super::EXECUTION_ROLE, &self.procedures),
            (super::AUDITOR_ROLE, &self.auditors),
            (super::JUDGMENT_ROLE, self.judgment.as_slice()),
            (SYNTHESIS_ROLE, self.synthesis.as_slice()),
        ] {
            links.extend(records.iter().map(|&id| link(role, id)));
        }
        for &(id, limit) in &self.machines {
            links.push(qualified_link(MACHINE_ROLE, limit.to_string(), id));
        }
        for &(id, limit) in &self.wasm {
            links.push(qualified_link(WASM_ROLE, limit.qualifier(), id));
        }
        for (name, id) in &self.interpretations {
            check_record(label(name))?;
            links.push(qualified_link(SYNTHESIS_ROLE, name, *id));
        }
        links.sort_by(|a, b| {
            (&a.role, a.target, &a.qualifier).cmp(&(&b.role, b.target, &b.qualifier))
        });
        let mut fields = json!({"keys":{}});
        if self.limits != ScienceLimits::default() {
            fields["science_limits"] = json!(self.limits);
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
            ("trial-controller", &self.trial_keys),
        ] {
            if !trusted.is_empty() {
                fields["keys"][role] = json!(trusted.iter().collect::<BTreeSet<_>>());
            }
        }
        let doc = Document::new(Kind::Policy, receiver, RESEARCH_POLICY, fields, links)?;
        doc.interpretations()?;
        // The builder explicitly requests this grant. An independently
        // authored policy needs it checked only when using an adoption.
        doc.admissions(super::ADOPTION_ROLE)?;
        Grants::read(&doc)?;
        Ok(doc)
    }
}

/// Read the same constraints for CLI-created and independently authored policies.
/// Only immutable permissions are shared. Usage belongs to a single calculation.
#[derive(Default)]
pub(crate) struct Grants {
    pub(super) custody: bool,
    pub(super) interprets: bool,
    pub(super) limits: ScienceLimits,
    pub(super) definitions: IdSet,
    pub(super) arguments: IdSet,
    pub(super) checkers: IdSet,
    pub(super) mappings: IdSet,
    pub(super) selectors: IdSet,
    pub(super) relations: IdSet,
    pub(super) require_all_imports: bool,
    pub(super) require_source_bytes: bool,
    pub(super) auditors: IdSet,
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
        ensure!(
            ScienceLimits::CEILINGS.covers(limits),
            super::Problem::Limit
        );
        let required = |name| policy.field_or_default(name).context(Invalid);
        let definitions = policy.admissions(ADMISSION_ROLE)?;
        let admitted = |role| -> Result<_> {
            let ids = policy.admissions(role)?;
            check_record(ids.is_subset(&definitions))?;
            Ok(ids)
        };
        Ok(Rc::new(Self {
            arguments: policy.admissions(ARGUMENT_ROLE)?,
            mappings: policy.admissions(MAPPING_ROLE)?,
            selectors: admitted(SELECTOR_ROLE)?,
            auditors: admitted(super::AUDITOR_ROLE)?,
            checkers: admitted(super::CHECKER_ADMISSION)?,
            relations: admitted(RELATION_ROLE)?,
            machines: policy.restricted(MACHINE_ROLE, &definitions, |text| {
                let limit: usize = text.parse().context(Invalid)?;
                check_record(limit <= MAX_EVALUATION_STEPS && text == limit.to_string())?;
                Ok(limit)
            })?,
            wasm: policy.restricted(WASM_ROLE, &definitions, WasmGrant::parse)?,
            definitions,
            interprets: policy.has_role(super::JUDGMENT_ROLE) || policy.has_role(SYNTHESIS_ROLE),
            custody: policy.text_field("acquisition_basis") == Some("admitted-custody"),
            execution,
            limits,
            require_all_imports: required("require_all_imports")?,
            require_source_bytes: required("require_source_bytes")?,
            require_audit: required("require_audit")?,
            require_execution: required("require_execution")?,
        }))
    }
}
