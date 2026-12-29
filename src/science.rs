//! Scientific definitions live in ordinary research records. Computation checks
//! the declared relationships between reported values. Only an assessment also
//! considers notices, the evidence horizon and other arguments.
//!
//! Use `Archive::document` or `nao put` for authoring. Load the record and
//! instruction vocabulary with [`crate::specification::resolve`] and `Some("science")`.
// The decoder and CLI describe exactly the same wire vocabulary.
macro_rules! vocabulary {
    ($vis:vis enum $enum:ident, $key:literal, $list:ident; $($tag:literal => $kind:ident $fields:tt),* $(,)?) => {
        #[derive(Deserialize)]
        #[serde(tag = $key, deny_unknown_fields)]
        $vis enum $enum { $(#[serde(rename = $tag)] $kind $fields,)* }
        #[cfg(feature="cli")]
        pub(crate) const $list:&[&str]=&[$($tag,)*];
    };
}

mod comparison;
mod data;
mod definition;
mod evaluator;
mod evidence;
mod inputs;
mod number;
mod policy;
mod portable;
mod program;
mod proposal;
mod relation;
mod report;
mod selector;
mod source;
mod synthesis;
mod term;

use crate::evaluation::{Receipt, Standing, Warrants};
use crate::{
    profile::{Document, Kind, RESEARCH_POLICY},
    store::{Archive, InventoryBudgetExceeded, ReadBudget},
    wire::Id,
};
use Problem::*;
use anyhow::{Context, Result, bail, ensure};
pub(crate) use comparison::{compare_evidence, compare_study};
#[cfg(feature = "cli")]
pub(crate) use definition::DEFINITION_TYPES;
pub(crate) use definition::label;
use definition::{Bindings, Type};
#[cfg(feature = "cli")]
pub(crate) use evidence::OBSERVATIONS;
pub(crate) use evidence::{Comparison, IntervalTest};
pub(crate) use inputs::{Read, walk_sources};
pub use number::Fraction;
pub(crate) use policy::{Grants, Interpretation};
pub use policy::{MachineUse, Permissions, ScienceLimits, WasmGrant, WasmUse};
#[cfg(feature = "cli")]
pub(crate) use portable::{BLOCK as BINARY_BLOCK_BYTES, FUEL_PER_STEP, PAGE as WASM_PAGE_BYTES};
#[cfg(feature = "cli")]
pub(crate) use program::MACHINE_OPERATIONS;
pub(crate) use proposal::generate_plans;
pub use relation::RelationMatch;
pub(crate) use relation::Relations;
pub use report::Report;
pub(crate) use selector::{Scope as SelectorScope, SelectorRule};
use serde::Serialize;
pub use source::SourceRead;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    sync::Arc,
};
pub(crate) use synthesis::synthesize;
#[cfg(feature = "cli")]
pub(crate) use synthesis::{Binary, Unary};
pub use synthesis::{Judgment, Synthesis};

pub const SCOPE: &str = "science-definition/1";
pub const METHOD: &str = "defined-rule";
pub const EVIDENCE_RULE_ROLE: &str = "evidence-rule";
pub const REPORT_ROLE: &str = "report-rule";
pub const RULE_ROLE: &str = "science-rule";
pub const ADMISSION_ROLE: &str = "admit-definition";
pub const ARGUMENT_ROLE: &str = "admit-argument";
pub const MAPPING_ROLE: &str = "admit-mapping";
pub const SELECTOR_ROLE: &str = "compare-selector";
pub const RELATION_ROLE: &str = "use-relation";
pub const EXECUTION_ROLE: &str = "admit-procedure";
pub const MACHINE_ROLE: &str = "run-machine";
pub const WASM_ROLE: &str = "run-wasm";
pub const AUDITOR_ROLE: &str = "admit-auditor";
pub const WASM_ABI: &str = "nao-wasm/1";
pub const MAX_MODULE_BYTES: usize = 1024 * 1024;
pub const MAX_VALUE_BYTES: usize = 4 * 1024 * 1024;
pub const SYNTHESIS_ROLE: &str = "synthesis";
pub const JUDGMENT_ROLE: &str = "judgment";
pub const CLAIM_INPUT_ROLE: &str = "claim-input";
pub const GOAL_TYPE_ROLE: &str = "goal-type";
pub const GOAL_PREDICATE: &str = "derivable";
pub(crate) const STUDY_ROLES: &[&str] = &["question", "plan", "context"];
pub const MAX_DEPTH: usize = 16;
pub const MAX_STEPS: usize = 256;
pub const MAX_ITEMS: usize = 1024;
pub const MAX_ARITY: usize = 32;
pub const MAX_TOKEN_BYTES: usize = 256;
/// Bound the fully expanded terms in a calculation, including its derivations.
pub const MAX_RESULT_NODES: usize = 8192;
/// A full structure definition can also link its source, author and predecessor.
pub const MAX_LINKS: usize = MAX_ITEMS + 3;

impl Document {
    /// An annotation carries no operands. An observation or derivation used
    /// as context must itself be an input of the calculation.
    fn data_context(&self) -> bool {
        matches!(self.kind, Kind::Occurrence | Kind::Derivation)
            && !(!self.fields.is_empty()
                && self.fields.iter().all(|(name, value)| match name.as_str() {
                    "note" => value.is_string(),
                    "annotations" => value.is_object(),
                    _ => false,
                })
                && self.inputs.iter().all(|edge| {
                    !self.is_premise(edge) || matches!(edge.role.as_str(), "question" | "plan")
                }))
    }

    pub(crate) fn science_rules(&self) -> impl Iterator<Item = &crate::profile::Link> {
        self.inputs
            .iter()
            .filter(|e| e.role == RULE_ROLE && e.qualifier.is_empty())
    }

    pub(crate) fn has_science_rule(&self) -> bool {
        matches!(self.kind, Kind::Claim | Kind::Assessment) && self.science_rules().next().is_some()
    }

    /// Recover the same operand declarations when tracing a stored argument.
    /// This does not admit a program or authorize a shorter evidence walk.
    pub(crate) fn observation_roles(&self) -> Option<evidence::ObservationRoles> {
        let definition::Definition::Rule(body) = self.structured_field("definition").ok()? else {
            return None;
        };
        // This reconstructs the recorded use, even if a different recipient
        // admitted a wider rule. Execution checks the recipient's own limit.
        body.observation_roles(ScienceLimits::CEILINGS.arity).ok()
    }
}

// The input carried by each reason is part of the CLI and open-task contract.
macro_rules! problems {
    ($($plain:ident => $code:literal,)* ; $($bound:ident => $reason:literal,)*) => {
        /// Stable reasons for an open calculation.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
        pub enum Problem {
            $(#[error($code)] $plain,)*
            $(#[error($reason)] $bound(Id),)*
        }
        /// A scientific failure without any input identifier or private context.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub enum ProblemCode {
            $(#[serde(rename = $code)] $plain,)*
            $(#[serde(rename = $reason)] $bound,)*
        }
        impl Problem {
            #[cfg(feature = "cli")]
            pub(crate) fn catalogue() -> serde_json::Value {
                serde_json::json!({"without_input": [$($code,)*], "with_input": [$($reason,)*]})
            }
            pub fn code(self) -> &'static str {
                match self {
                    $(Self::$plain => $code,)*
                    $(Self::$bound(_) => $reason,)*
                }
            }
            pub fn kind(self) -> ProblemCode {
                match self {
                    $(Self::$plain => ProblemCode::$plain,)*
                    $(Self::$bound(_) => ProblemCode::$bound,)*
                }
            }
            pub fn input(self) -> Option<Id> {
                match self {
                    $(Self::$bound(id) => Some(id),)*
                    _ => None,
                }
            }
        }
    };
}

problems! {
    Invalid => "invalid_science_record",
    SelectionMismatch => "synthesis_argument_mismatch",
    JudgmentIncomplete => "judgment_evidence_incomplete",
    TypedJudgment => "typed_judgment_has_no_standing",
    Challenged => "synthesis_premise_challenged",
    OutsideScope => "outside_science_scope",
    Incompatible => "incompatible_science_types",
    UnsupportedUnit => "unsupported_unit",
    Arithmetic => "undefined_arithmetic",
    Prerequisite => "unmet_prerequisite",
    ConclusionMismatch => "conclusion_mismatch",
    Budget => "science_budget_exhausted",
    Depth => "science_depth_limit",
    Limit => "science_limit",
    ;
    InvalidDefinition => "invalid_science_definition",
    Unavailable => "science_input_unavailable",
    Unadmitted => "unadmitted_definition",
    UnadmittedArgument => "unadmitted_argument",
    UncheckedArgument => "unchecked_argument_value",
    UnadmittedMapping => "unadmitted_mapping",
    UncheckedSource => "source_bytes_unchecked",
    UnadmittedAuditor => "unadmitted_auditor",
    AuditRequired => "source_audit_required",
    AuditFailed => "source_audit_failed",
    UnverifiedExecution => "execution_proof_required",
    InvalidExecution => "invalid_execution_proof",
    InvalidRange => "invalid_source_range",
    InvalidPayload => "invalid_source_payload",

    InvalidProposals => "invalid_generated_plans",

    ByteBudget => "source_byte_budget_exhausted",
    UnapprovedMachine => "machine_not_authorized",
    MachineLimit => "machine_transition_limit",
    UnapprovedModule => "wasm_not_authorized",
    InvalidModule => "invalid_wasm_module",
    ModuleLimit => "wasm_fuel_exhausted",
    ModuleMemory => "wasm_memory_limit",
    ModuleTrap => "wasm_execution_trap",
    ModuleOutput => "invalid_wasm_result",
    InvalidEncoding => "invalid_typed_bytes",
    NoCase => "no_matching_case",
    SourceMismatch => "source_bytes_mismatch",
    UnboundEvidence => "unbound_scientific_evidence",
}

crate::profile::unique_json::exact_enum! {
    /// Numbers are in the quantity's reference scale unless a unit was requested.
    /// Groups retain their record identity. Terms have structural equality and
    /// share immutable subtrees during evaluation.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Value {
        Number {
            quantity: Id,
            #[serde(deserialize_with = "Fraction::buffered")]
            value: Fraction,
            #[serde(skip_serializing_if = "Option::is_none")]
            unit: Option<Id>,
        },
        Symbol {
            vocabulary: Id,
            term: String,
        },
        Bytes {
            schema: Id,
            #[serde(rename = "hex", with = "portable::octets")]
            data: Arc<[u8]>,
        },
        /// Canonical field bytes internally. The wire value is a JSON subtree.
        Json {
            schema: Id,
            #[serde(rename = "value", with = "portable::json_data")]
            data: Arc<[u8]>,
        },
        Group {
            schema: Id,
            record: Id,
        },
        Term {
            schema: Id,
            constructor: String,
            args: Arc<[Value]>,
        },
        Unknown,
        Truth {
            value: bool,
        },
    }
}

impl Value {
    /// A closed result can leave an evaluation without borrowing a group's
    /// in-memory members. Unknown is never an observed value.
    pub(crate) fn closed(&self) -> bool {
        match self {
            Self::Unknown | Self::Group { .. } => false,
            Self::Term { args, .. } => args.iter().all(Self::closed),
            _ => true,
        }
    }
    pub(crate) fn kind(&self) -> Option<Id> {
        match self {
            Self::Number { quantity, .. } => Some(*quantity),
            Self::Symbol { vocabulary, .. } => Some(*vocabulary),
            Self::Group { schema, .. }
            | Self::Term { schema, .. }
            | Self::Bytes { schema, .. }
            | Self::Json { schema, .. } => Some(*schema),
            Self::Truth { .. } | Self::Unknown => None,
        }
    }
    fn normalized(quantity: Id, value: Fraction) -> Self {
        Self::Number {
            quantity,
            value,
            unit: None,
        }
    }

    fn number(&self) -> Result<(Id, Fraction)> {
        let Self::Number {
            quantity,
            value,
            unit: None,
        } = self
        else {
            bail!(Incompatible)
        };
        Ok((*quantity, *value))
    }
    fn standing(&self) -> Result<Standing> {
        Ok(match self {
            Self::Unknown => Standing::Unresolved,
            Self::Truth { value: true } => Standing::Supported,
            Self::Truth { value: false } => Standing::Refuted,
            _ => bail!(Incompatible),
        })
    }

    fn truth(&self) -> Result<bool> {
        let Self::Truth { value } = self else {
            bail!(Incompatible)
        };
        Ok(*value)
    }
}

crate::profile::unique_json::json_object! {
    /// A reproducible calculation, separate from a claim's scientific standing.
    #[derive(Debug, PartialEq, Eq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct Calculation {
        pub value: Value,
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub definitions: BTreeSet<Id>,
        /// Checked imports without a local admission. None was executed or used as a premise.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub unadmitted_imports: BTreeSet<Id>,
        /// Admitted premises read while evaluating guards and selected results.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub assumptions: BTreeSet<Id>,
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub derivations: BTreeMap<Id, Value>,
        /// Each pair identifies the citing occurrence and its original source.
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub sources: BTreeSet<(Id, Id)>,
        /// Occurrences whose bytes matched the complete source.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub matched_source_bytes: BTreeSet<Id>,
        /// Actual byte windows and any interpreter used, keyed by occurrence.
        /// The separate audits field identifies successful value checks.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub source_reads: BTreeMap<Id, SourceRead>,
        /// Verified external readback signatures by citing observation.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub executions: BTreeMap<Id, Id>,
        /// Recipient-approved recomputations that accepted each observed value.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::sets")]
        pub audits: BTreeMap<Id, BTreeSet<Id>>,
        /// Explicit cross-study mappings and the exact records they imported.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub mappings: BTreeMap<Id, Id>,
        /// Transitions used across all invocations of each authorized machine.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub machines: BTreeMap<Id, MachineUse>,
        /// Actual metered use of each portable program, including type validators.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub wasm: BTreeMap<Id, WasmUse>,
        pub operations: usize,
    }
}

impl Calculation {
    /// Each recipient enforces its own ceilings. Compare the work actually
    /// performed, including intermediate results and every source binding.
    pub(crate) fn same_evidence(
        &self,
        checked: &Self,
        issuer: &Grants,
        inspected_only: &BTreeSet<Id>,
    ) -> bool {
        self.value == checked.value
            && self.definitions == checked.definitions
            && self.assumptions == checked.assumptions
            // Unused admissions may differ, but each report must describe its own policy.
            && self.definitions.difference(&issuer.definitions).eq(&self.unadmitted_imports)
            && (!issuer.require_all_imports || self.unadmitted_imports.is_empty())
            && self.unadmitted_imports.is_subset(inspected_only)
            && self.derivations == checked.derivations
            && self.sources == checked.sources
            && self.matched_source_bytes == checked.matched_source_bytes
            && self.source_reads == checked.source_reads
            && self.executions == checked.executions
            && self.audits == checked.audits
            && self.mappings == checked.mappings
            && self.operations == checked.operations
            && self.machines.len() == checked.machines.len()
            && self.machines.iter().all(|(id, usage)| {
                issuer.machines.get(id) == Some(&usage.limit)
                    && usage.transitions <= usage.limit
                    && checked.machines.get(id).is_some_and(|other| {
                        usage.calls == other.calls && usage.transitions == other.transitions
                    })
            })
            && self.wasm.len() == checked.wasm.len()
            && self.wasm.iter().all(|(id, usage)| {
                issuer.wasm.get(id) == Some(&usage.limit)
                    && usage.fuel <= usage.limit.fuel
                    && usage.peak_pages <= usage.limit.pages
                    && checked.wasm.get(id).is_some_and(|other| {
                        usage.calls == other.calls
                            && usage.fuel == other.fuel
                            && usage.peak_pages == other.peak_pages
                    })
            })
    }
}

type Documents = BTreeMap<Id, Document>;

/// Every byte read passes through the caller's pinned, budgeted view.
pub(crate) struct Inputs<'a> {
    pub docs: &'a Documents,
    pub reader: Option<&'a mut dyn source::SourceReader>,
}

// A projected series can supply different declared types to several parameters.
enum Members<'a> {
    Fields(Vec<(&'a str, Value)>),
    Items(Rc<Vec<Value>>),
}

/// One independent evaluation. Admission and caches never survive a change
/// of policy, horizon, subject or scope.
struct Engine<'a> {
    docs: &'a Documents,
    reader: Option<&'a mut dyn source::SourceReader>,
    target: &'a Document,
    grants: Rc<Grants>,
    types: BTreeMap<Id, Type>,
    /// Only these imports could have been omitted under a different issuer's policy.
    inspected_only: BTreeSet<Id>,
    values: BTreeMap<Id, Value>,
    /// Direct observations not already counted by the typed value cache.
    observations: BTreeSet<Id>,
    contexts: BTreeSet<Id>,
    groups: BTreeMap<(Id, Id), Members<'a>>,
    registers: Vec<program::Register>,
    budget: usize,
    trace: Calculation,
}

impl<'a> Engine<'a> {
    fn new(inputs: Inputs<'a>, grants: Rc<Grants>, target: &'a Document, budget: usize) -> Self {
        Self {
            docs: inputs.docs,
            reader: inputs.reader,
            target,
            grants,
            types: BTreeMap::new(),
            inspected_only: BTreeSet::new(),
            values: BTreeMap::new(),
            observations: BTreeSet::new(),
            contexts: BTreeSet::new(),
            groups: BTreeMap::new(),
            registers: Vec::new(),
            budget,
            // Only finish can return this trace. The result and the derivation
            // subset become known once every operand and source has been checked.
            trace: Calculation {
                value: Value::Unknown,
                derivations: BTreeMap::new(),
                machines: BTreeMap::new(),
                wasm: BTreeMap::new(),
                definitions: BTreeSet::new(),
                unadmitted_imports: BTreeSet::new(),
                mappings: BTreeMap::new(),
                assumptions: BTreeSet::new(),
                sources: BTreeSet::new(),
                matched_source_bytes: BTreeSet::new(),
                source_reads: BTreeMap::new(),
                executions: BTreeMap::new(),
                audits: BTreeMap::new(),
                operations: 0,
            },
        }
    }

    fn charge(&mut self, depth: usize) -> Result<()> {
        ensure!(depth <= self.grants.limits.depth, Depth);
        self.spend(1)
    }

    fn remaining(&self) -> usize {
        self.budget - self.trace.operations
    }

    fn spend(&mut self, units: usize) -> Result<()> {
        ensure!(units <= self.remaining(), Budget);
        self.trace.operations += units;
        Ok(())
    }

    fn document(&self, id: Id) -> Result<&'a Document> {
        self.docs.get(&id).context(Unavailable(id))
    }

    fn observation(&mut self, id: Id) -> Result<&'a Document> {
        let doc = self.document(id)?;
        ensure!(doc.inputs.len() <= MAX_LINKS, Limit);
        if !self.values.contains_key(&id) && self.observations.insert(id) {
            ensure!(
                self.values.len() + self.observations.len() <= MAX_ITEMS,
                Limit
            );
        }
        Ok(doc)
    }

    /// An original remains a required operand whether named by the
    /// proposition, the argument or an intermediate observation.
    fn require_originals(&mut self, source: &Document) -> Result<()> {
        for edge in &source.inputs {
            let selected = match source.kind {
                Kind::Claim => matches!(
                    edge.role.as_str(),
                    "context" | "source-input" | "calibration"
                ),
                Kind::Argument => matches!(edge.role.as_str(), "context" | "source-input"),
                _ => source.is_premise(edge) && edge.role != "calibration",
            };
            if selected && edge.target.is_record() {
                self.spend(1)?;
                let doc = self.document(edge.target)?;
                if doc.data_context()
                    || matches!(
                        doc.kind,
                        Kind::Calibration | Kind::Guarantee | Kind::Mapping
                    )
                {
                    self.contexts.insert(edge.target);
                }
            }
        }
        Ok(())
    }

    fn group_value(&mut self, schema: Id, record: Id, members: Members<'a>) -> Value {
        self.groups.insert((schema, record), members);
        Value::Group { schema, record }
    }

    fn finish(self, value: Value) -> Result<Calculation> {
        let mut remaining = MAX_RESULT_NODES;
        self.finish_bounded(value, &mut remaining)
    }

    fn finish_bounded(self, value: Value, remaining: &mut usize) -> Result<Calculation> {
        // A context may be bound later in the same calculation. Check after
        // evaluating every parameter so that their order is immaterial.
        for id in self.contexts {
            ensure!(self.values.contains_key(&id), UnboundEvidence(id));
        }
        let mut trace = self.trace;
        let cited = || trace.sources.iter().map(|(record, _)| *record);
        if self.grants.require_audit
            && let Some(id) = cited().find(|id| !trace.audits.contains_key(id))
        {
            bail!(AuditRequired(id))
        }
        if self.grants.require_execution
            && let Some(id) = cited().find(|id| !trace.executions.contains_key(id))
        {
            bail!(UnverifiedExecution(id))
        }
        if self.grants.require_source_bytes
            && let Some(id) = cited().find(|id| {
                !trace.matched_source_bytes.contains(id) && !trace.source_reads.contains_key(id)
            })
        {
            bail!(UncheckedSource(id))
        }
        let mut values = self.values;
        values.retain(|id, _| self.docs[id].kind == Kind::Derivation);
        for result in values.values().chain([&value]) {
            if matches!(
                result,
                Value::Term { .. } | Value::Bytes { .. } | Value::Json { .. }
            ) {
                result.count_nodes(self.grants.limits.depth, remaining)?;
            }
        }
        trace.unadmitted_imports = trace
            .definitions
            .difference(&self.grants.definitions)
            .copied()
            .collect();
        trace.derivations = values;
        trace.value = value;
        Ok(trace)
    }

    fn study_bindings(&mut self, doc: &'a Document) -> Result<Bindings<'a>> {
        let mut links = Bindings::new(doc)?;
        self.bind_study(doc, &mut links)?;
        Ok(links)
    }

    /// Study links are premises for access and notices, never program arguments.
    fn bind_study(&mut self, doc: &Document, links: &mut Bindings<'_>) -> Result<()> {
        if doc.measures() {
            links.one(crate::profile::MEASUREMENT_PROFILE)?;
        }
        for &role in STUDY_ROLES {
            let Some(id) = links.optional(role)? else {
                continue;
            };
            ensure!(id.is_record(), Invalid);
            self.spend(1)?;
            let context = self.document(id)?;
            let valid = match context.kind {
                Kind::Question => role == "question" || role == "context",
                Kind::Plan => role == "plan" || role == "context",
                Kind::Occurrence | Kind::Derivation => role == "context",
                _ => false,
            };
            ensure!(valid, Invalid);
            ensure!(context.same_context(self.target), OutsideScope);
            if context.data_context() {
                self.contexts.insert(id);
            }
        }
        self.bind_relations(doc, links)
    }

    fn symbol(&self, vocabulary: Id, term: &str) -> Result<Value> {
        self.types[&vocabulary].check_symbol(term)?;
        Ok(Value::Symbol {
            vocabulary,
            term: term.to_owned(),
        })
    }

    fn data(&mut self, id: Id, depth: usize) -> Result<Value> {
        self.charge(depth)?;
        // A previous import cannot authorize another path to the same value.
        let doc = self.document(id)?;
        ensure!(doc.same_context(self.target), OutsideScope);
        if let Some(value) = self.values.get(&id) {
            return Ok(value.clone());
        }
        let mut links = self.study_bindings(doc)?;
        let value = match doc.kind {
            Kind::Mapping => self.mapped(id, doc, &mut links, depth + 1)?,
            Kind::Derivation if links.contains("audit-source") => {
                self.data_fields(doc, &[])?;
                self.audit(
                    id,
                    links.one("observation")?,
                    links.one("audit-source")?,
                    depth + 1,
                )?
            }
            Kind::Derivation => {
                self.data_fields(doc, &[])?;
                let method = links.one("method")?;
                let inputs = links.take("input");
                let program = self.function(method, depth + 1)?;
                let value = self.apply_bound(&program, inputs, None, depth + 1)?;
                ensure!(program.signature.output.is_some(), Incompatible);
                value
            }
            Kind::Occurrence if links.contains("interpret") => {
                self.interpret_source(id, doc, &mut links, depth + 1)?
            }
            Kind::Occurrence if links.contains("unit") => {
                self.data_fields(doc, &["value"])?;
                self.cite(id, &mut links)?;
                let unit = links.one("unit")?;
                self.normalize(unit, doc.field("value").context(Invalid)?, depth + 1)?
            }
            Kind::Occurrence => {
                let schema = links.one("type")?;
                match self.definition(schema, depth + 1)? {
                    kind if kind.accepts_bytes() => {
                        self.data_fields(doc, &["byte_range", "value"])?;
                        let source = self.cite(id, &mut links)?;
                        let bytes = self.read_source(id, doc, source, None)?;
                        let bytes: Arc<[u8]> = bytes.into();
                        let result = self.typed_bytes(schema, bytes.clone(), depth + 1)?;
                        if bytes.len() == self.trace.source_reads[&id].total_bytes
                            && !matches!(&result,Value::Json {data,..} if *data!=bytes)
                        {
                            self.trace.matched_source_bytes.insert(id);
                        }
                        if let Some(raw) = doc.fields.get("value") {
                            let agrees = match &result {
                                Value::Json { .. } => *raw == result.json_output()?,
                                _ => raw.as_str() == Some(hex::encode(bytes).as_str()),
                            };
                            ensure!(agrees, SourceMismatch(id));
                        }
                        result
                    }
                    Type::Datatype(datatype) => {
                        let source = self.cite(id, &mut links)?;
                        self.data_fields(
                            doc,
                            if datatype.encoded() {
                                &["value", "byte_range"]
                            } else {
                                &["value"]
                            },
                        )?;
                        let term = doc.fields.get("value").context(Invalid)?;
                        let value =
                            self.observed_term(schema, term, links.take("input"), depth + 1)?;
                        if datatype.encoded() {
                            self.match_source(id, doc, source, &value)?;
                        }
                        value
                    }
                    Type::Vocabulary(_) => {
                        self.data_fields(doc, &["value"])?;
                        self.cite(id, &mut links)?;
                        self.symbol(schema, doc.field("value").context(Invalid)?)?
                    }
                    Type::Structure(fields) => {
                        let group = self.structure(id, doc, &fields, &mut links, depth + 1)?;
                        self.group_value(schema, id, group)
                    }
                    Type::Sequence(kind) => {
                        let group = self.items(id, doc, kind, &mut links, depth + 1)?;
                        self.group_value(schema, id, group)
                    }
                    _ => bail!(Incompatible),
                }
            }
            _ => bail!(Invalid),
        };
        links.finish()?;
        // A typed copy of another measurement must reproduce its normalized
        // value. Express a transformation as a derivation on the original.
        if doc.kind == Kind::Occurrence
            && let Some(source) = doc.optional("source-input")?.filter(|id| id.is_record())
        {
            match self.document(source)?.kind {
                Kind::Occurrence | Kind::Derivation | Kind::Mapping => {
                    let original = self.data(source, depth + 1).map_err(|error| {
                        if error.downcast_ref::<Problem>() == Some(&Invalid) {
                            UnboundEvidence(source).into()
                        } else {
                            error
                        }
                    })?;
                    ensure!(self.same(&value, &original)?, SourceMismatch(id));
                }
                Kind::Calibration | Kind::Guarantee => bail!(UnboundEvidence(source)),
                _ => {}
            }
        }
        self.observations.remove(&id);
        ensure!(
            self.values.len() + self.observations.len() < MAX_ITEMS,
            Limit
        );
        self.values.insert(id, value.clone());
        Ok(value)
    }

    /// Unknown carries no wire type. Only a checked method application
    /// can produce it as a datum, under that method's exact result type.
    fn datum_kind(&self, id: Id, value: &Value) -> Result<Id> {
        if *value != Value::Unknown {
            return value.kind().context(Incompatible);
        }
        let doc = self.document(id)?;
        let role = if doc.kind == Kind::Occurrence {
            "interpret"
        } else {
            "method"
        };
        self.document(doc.one(role)?)?.one("result-type")
    }

    fn member(&mut self, id: Id, kind: Id, depth: usize) -> Result<Value> {
        let value = self.data(id, depth)?;
        ensure!(value.kind() == Some(kind), Incompatible);
        Ok(value)
    }

    fn cite(&mut self, id: Id, links: &mut Bindings<'_>) -> Result<Id> {
        let (selector, source) = links.source()?;
        if let Some(pin) = links.optional("selector-profile")? {
            ensure!(selector::cites_profile(selector, pin), Invalid);
        }
        if let Some(proof) = links.optional("execution-proof")? {
            self.check_execution(id, source, proof)?;
        }
        self.trace.sources.insert((id, source));
        Ok(source)
    }
}

/// Load a bounded graph without allowing a program to name an object
/// outside its declared inputs. A missing grant is not a partial value.
pub(crate) fn load_inputs(
    horizon: &crate::store::InventoryReader<'_>,
    roots: &[Id],
    mut budget: usize,
    bytes: &mut ReadBudget,
) -> Result<Documents> {
    extend_inputs(horizon, roots, &mut budget, bytes)
}

fn extend_inputs(
    horizon: &crate::store::InventoryReader<'_>,
    roots: &[Id],
    remaining: &mut usize,
    bytes: &mut ReadBudget,
) -> Result<Documents> {
    let budget = *remaining;
    ensure!(budget <= crate::evaluation::MAX_EVALUATION_STEPS, Limit);
    let mut docs = Documents::new();
    let walk = walk_sources(
        roots,
        budget,
        |_| true,
        |id, mode| {
            if mode == Read::ChunkAccess {
                horizon.readable_bounded(id, bytes)?;
                Ok(vec![])
            } else {
                horizon.resolve_bounded(id, bytes)
            }
        },
        |id, _, doc| {
            docs.insert(id, doc?);
            Ok(())
        },
    )
    .context(Limit)?;
    let stopped = |reason| walk.frontier.values().any(|gaps| gaps.contains(&reason));
    ensure!(!stopped(crate::store::DependencyGap::StepBudget), Budget);
    ensure!(!stopped(crate::store::DependencyGap::DepthLimit), Depth);
    if let Some(&id) = walk.frontier.keys().next() {
        bail!(Unavailable(id))
    }
    *remaining = budget.checked_sub(walk.visited.len()).context(Budget)?;
    Ok(docs)
}

impl Archive {
    /// Record the receiver's explicit choice of definitions and assumptions, with no implied
    /// permissions, transitive admission or assertion of validity. For notice
    /// keys and other conditions use the ordinary research policy document.
    pub fn science_policy(&self, receiver: &str, definitions: &[Id], access: Id) -> Result<Id> {
        self.document(
            &Permissions::default().document(receiver, definitions)?,
            access,
        )
    }

    /// Recompute an occurrence or derived value at one horizon. This does
    /// not issue a receipt or decide which conflicting claims to accept.
    pub fn compute(
        &self,
        head: Id,
        policy: Id,
        input: Id,
        unit: Option<Id>,
        budget: usize,
    ) -> Result<Calculation> {
        self.with_read_view(|| {
            ensure!(budget <= crate::evaluation::MAX_EVALUATION_STEPS, Limit);
            let horizon = self.inventory_reader(head)?;
            let mut bytes = ReadBudget::new(crate::evaluation::default_byte_limit());
            let policy = horizon.read_bounded(policy, &mut bytes).map_err(|e| {
                if e.is::<InventoryBudgetExceeded>() {
                    Limit
                } else {
                    Unavailable(policy)
                }
            })?;
            with_datum(
                &horizon,
                || Grants::read(&policy),
                input,
                unit,
                budget,
                &mut bytes,
                |engine, result| engine.finish(result),
            )
        })
    }
}

/// Standalone computation and byte selectors reproduce the same datum at
/// the pinned horizon. Only the former requests a completed calculation.
fn with_datum<T>(
    horizon: &crate::store::InventoryReader<'_>,
    grants: impl FnOnce() -> Result<Rc<Grants>>,
    input: Id,
    unit: Option<Id>,
    budget: usize,
    bytes: &mut ReadBudget,
    finish: impl FnOnce(Engine<'_>, Value) -> Result<T>,
) -> Result<T> {
    let mut roots = vec![input];
    roots.extend(unit);
    let docs = load_inputs(horizon, &roots, budget, bytes)?;
    let inputs = Inputs {
        docs: &docs,
        reader: Some(&mut (horizon, bytes)),
    };
    let target = docs.get(&input).context(Invalid)?;
    let mut engine = Engine::new(inputs, grants()?, target, budget);
    let mut value = engine.data(input, 0)?;
    if let Some(unit) = unit {
        if value == Value::Unknown {
            let quantity = engine.datum_kind(input, &value)?;
            ensure!(
                engine.definition(unit, 0)?.unit()?.quantity == quantity,
                Incompatible
            );
        } else {
            value = engine.convert(value, unit)?;
        }
    }
    finish(engine, value)
}

/// The admission decision, resolved instructions and their operation charges
/// stay together from premise selection through the last correction case.
pub(crate) struct BoundRule<'a> {
    engine: Engine<'a>,
    program: Rc<program::Program>,
    argument: &'a Document,
    id: Id,
}

pub(crate) fn bind_rule<'a>(
    docs: &'a Documents,
    grants: Rc<Grants>,
    claim: &'a Document,
    (argument, id): (&'a Document, Id),
    budget: usize,
) -> Result<BoundRule<'a>> {
    ensure!(
        claim.inputs.len() <= MAX_LINKS && argument.inputs.len() <= MAX_LINKS,
        Limit
    );
    let mut engine = Engine::new(Inputs { docs, reader: None }, grants, claim, budget);
    let predicate = claim.text_field("predicate").context(Invalid)?;
    let pinned = claim.has_science_rule();
    let report = claim.optional(REPORT_ROLE).context(Invalid)?;
    let application = claim.optional(EVIDENCE_RULE_ROLE).context(Invalid)?;
    if !pinned && report.is_none() && application.is_none() {
        ensure!(
            engine.grants.arguments.contains(&id),
            UnadmittedArgument(id)
        );
    }
    let rule = argument.one(RULE_ROLE).context(Invalid)?;
    if pinned {
        ensure!(claim.one(RULE_ROLE).context(Invalid)? == rule, Invalid);
    }
    ensure!(label(predicate), Invalid);
    let goal = claim.formal_goal()?;
    let definition = engine.definition(rule, 0)?;
    let Type::Program(program) = definition else {
        bail!(Incompatible)
    };
    let evidence_rule = program.signature.predicate.as_deref();
    if report.is_none() {
        engine.require_originals(claim)?;
        if evidence_rule.is_some() {
            engine.require_originals(argument)?;
        }
    }
    if let Some(expected) = application {
        ensure!(
            !pinned
                && report.is_none()
                && expected == rule
                && evidence_rule.is_some()
                && claim.unqualified(EVIDENCE_RULE_ROLE).is_ok(),
            Invalid
        );
    }
    if argument.calibrated() || claim.score_only() {
        ensure!(evidence_rule.is_some() && report.is_none(), Invalid);
    }
    if let Some(goal) = &goal {
        ensure!(evidence_rule.is_none() && report.is_none(), Invalid);
        engine.data_fields(claim, &["predicate", goal.name])?;
    } else if let Some(rule) = evidence_rule {
        ensure!(rule.name == predicate, Invalid);
    } else if report.is_none() && argument.roles(CLAIM_INPUT_ROLE).next().is_none() {
        // An unbound numeric threshold or other structured operand must not
        // silently become explanatory text. The score control is checked separately.
        for (name, value) in &claim.fields {
            if value.is_string() || name == "score_only" && value == false {
                continue;
            }
            ensure!(name == "annotations" && value.is_object(), Invalid);
            engine.spend(1)?;
        }
    }
    if let Some(validator) = report {
        ensure!(validator == rule && !pinned && goal.is_none(), Invalid);
    }
    if let Some(predicate) = evidence_rule {
        for role in &predicate.recorded {
            crate::evaluation::check_operand(claim, argument, role).context(Invalid)?;
            let mut ids = argument.roles(role).peekable();
            ensure!(ids.peek().is_some(), Invalid);
            for id in ids {
                let doc = engine.document(id)?;
                ensure!(
                    doc.kind == Kind::Occurrence && doc.scope == claim.scope,
                    OutsideScope
                );
            }
        }
    }
    Ok(BoundRule {
        engine,
        program,
        argument,
        id,
    })
}

impl BoundRule<'_> {
    pub(crate) fn observation_inputs(
        &self,
    ) -> Option<Vec<(Id, crate::evaluation::correction::CoordinateInput)>> {
        self.program
            .signature
            .predicate
            .as_ref()
            .map(|p| p.observations.inputs(self.argument))
    }

    pub(crate) fn binding_cost(&self) -> usize {
        self.engine.trace.operations
    }

    pub(crate) fn recorded(&self) -> Option<&BTreeSet<String>> {
        self.program
            .signature
            .predicate
            .as_ref()
            .map(|p| &p.recorded)
            .filter(|roles| !roles.is_empty())
    }
}

pub(crate) fn evaluate(
    bound: BoundRule<'_>,
    reader: &mut dyn source::SourceReader,
    corrections: &[Id],
    receipt: &mut Receipt,
) -> Result<(Calculation, Warrants, BTreeSet<Id>)> {
    let BoundRule {
        engine,
        program,
        argument,
        id,
    } = bound;
    let mut engine = Engine {
        reader: Some(reader),
        ..engine
    };
    let claim = engine.target;
    let goal = claim.formal_goal()?;
    let evidence_rule = program.signature.predicate.as_deref();
    let program = program.as_ref();
    let mut reports = Vec::new();
    let mut warrants = Warrants::default();
    let result = if claim.report_rule() {
        reports = engine.reports(program, argument, id)?;
        Value::Truth { value: true }
    } else if let Some(predicate) = evidence_rule {
        ensure!(
            argument
                .inputs
                .iter()
                .filter(|e| e.role == RULE_ROLE || e.role == "claim")
                .all(|e| e.qualifier.is_empty()),
            Invalid
        );
        let mut roles = BTreeMap::new();
        let mut used = Vec::new();
        for (index, correction) in corrections
            .iter()
            .copied()
            .map(Some)
            .chain(corrections.is_empty().then_some(None))
            .enumerate()
        {
            let mut evidence = evidence::Evidence {
                predicate,
                argument,
                id,
                receipt,
                correction,
                initial: index == 0,
                roles: &mut roles,
                ranges: None,
                score: None,
                custody: engine.grants.custody,
            };
            let value = engine.run(program, &[], 0, Some(&mut evidence))?;
            for original in std::mem::take(&mut engine.contexts) {
                ensure!(
                    engine.trace.sources.contains(&(id, original)),
                    UnboundEvidence(original)
                );
            }
            let result = value.standing()?;
            ensure!(!claim.score_only() || evidence.score.is_some(), Invalid);
            // Every correction runs the same statically bound program, with
            // the same operand roles. Reject even an alias of a checked record
            // if it was supplied in an unused role.
            if index == 0 {
                let strict =
                    argument.calibrated() || claim.roles(EVIDENCE_RULE_ROLE).next().is_some();
                let check = |edge: &crate::profile::Link| -> Result<()> {
                    ensure!(
                        evidence
                            .roles
                            .get(&edge.role)
                            .is_some_and(|ids| ids.contains(&edge.target))
                            && engine.trace.sources.contains(&(id, edge.target)),
                        UnboundEvidence(edge.target)
                    );
                    Ok(())
                };
                if strict {
                    let measured = claim.measures();
                    for edge in &claim.inputs {
                        if measured && edge.role == crate::profile::MEASUREMENT_PROFILE {
                            continue;
                        }
                        if !matches!(
                            edge.role.as_str(),
                            RULE_ROLE | EVIDENCE_RULE_ROLE | "question" | "plan"
                        ) {
                            check(edge)?;
                        }
                    }
                }
                for edge in &argument.inputs {
                    if strict && !matches!(edge.role.as_str(), RULE_ROLE | "claim") {
                        ensure!(edge.qualifier.is_empty(), UnboundEvidence(edge.target));
                        check(edge)?;
                        used.push(edge.target);
                    } else if argument.dependency_role(edge)
                        == crate::profile::DependencyRole::Outcome
                        || predicate.recorded.contains(&edge.role)
                    {
                        check(edge)?;
                    }
                }
            }
            reports.extend(evidence.branch(&engine, result)?);
            warrants.include(result);
        }
        if argument.calibrated() {
            receipt.check(
                "scope and exposure",
                crate::evaluation::Status::Pass,
                "verified the original inputs at the declared event and mode",
                &used,
            );
        }
        match warrants.alternatives().result {
            Standing::Supported => Value::Truth { value: true },
            Standing::Refuted => Value::Truth { value: false },
            _ => Value::Unknown,
        }
    } else {
        engine.argument_fields(argument)?;
        let mut bindings = engine.study_bindings(argument)?;
        let target = bindings.one("claim")?;
        bindings.one(RULE_ROLE)?;
        let inputs = bindings.take("input");
        let propositions = bindings.take(CLAIM_INPUT_ROLE);
        bindings.finish()?;
        engine.apply_bound(program, inputs, Some((target, propositions)), 0)?
    };
    if let Some(goal) = goal {
        let actual = program.signature.output.context(Incompatible)?;
        ensure!(goal.schema.is_none_or(|id| id == actual), Incompatible);
        let expected = engine.literal(actual, goal.value)?;
        if result == Value::Unknown {
            warrants.include(Standing::Unresolved);
        } else {
            ensure!(result.closed(), Incompatible);
            ensure!(engine.same(&result, &expected)?, ConclusionMismatch);
            warrants.include(Standing::Supported);
        }
    } else if warrants.is_empty()
        && !(receipt.judgment.is_some() && result.closed() && result.kind().is_some())
    {
        warrants.include(result.standing()?);
    }
    let inspected_only = std::mem::take(&mut engine.inspected_only);
    let calculation = engine.finish(result)?;
    receipt.branches.extend(reports);
    Ok((calculation, warrants, inspected_only))
}
