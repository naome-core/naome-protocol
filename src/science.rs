//! Scientific definitions live in ordinary research records. Computation checks
//! the declared relationships between reported values. Only an assessment also
//! considers notices, the evidence horizon and other arguments.
//!
//! Use `Archive::document` or `nao put` for authoring. Load the record and
//! instruction vocabulary with [`crate::specification::resolve`] and `Some("science")`.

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
pub(crate) use proposal::{RuleInputs, decision_rule};
mod relation;
mod report;
mod segment;
pub(crate) use segment::Checkpoints;
mod selector;
mod source;
mod synthesis;
mod term;

use crate::evaluation::{Method, Receipt, Standing, Warrants, check_operand, correction::Trace};
use crate::prelude::*;
use crate::{
    profile::{MEASUREMENT_PROFILE, RESEARCH_POLICY},
    store::{Archive, InventoryBudgetExceeded, InventoryReader, ReadBudget},
};
use Problem::*;
#[cfg(feature = "cli")]
pub(crate) use definition::DEFINITION_TYPES;
pub(crate) use definition::label;
use definition::{Bindings, Type};
#[cfg(feature = "cli")]
pub(crate) use evidence::OBSERVATIONS;
pub(crate) use evidence::{Comparison, IntervalTest, ObservationRoles};
pub use number::Fraction;
pub(crate) use policy::{Grants, Interpretation};
pub use policy::{MachineUse, Permissions, ScienceLimits, WasmGrant, WasmUse};
#[cfg(feature = "cli")]
pub(crate) use portable::{BLOCK as BINARY_BLOCK_BYTES, FUEL_PER_STEP, PAGE as WASM_PAGE_BYTES};
#[cfg(feature = "cli")]
pub(crate) use program::{INSTRUCTIONS, MACHINE_OPERATIONS};
pub(crate) use proposal::generate_plans;
pub use relation::RelationMatch;
pub(crate) use relation::Relations;
pub use report::Report;
pub(crate) use selector::{Scope as SelectorScope, SelectorRule};
pub use source::SourceRead;
pub(crate) use source::read_error;
use std::{rc::Rc, sync::Arc};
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
pub const ADOPTION_ROLE: &str = "adopt-trial";
pub const CHECKER_ROLE: &str = "checker";
pub const CHECKER_ADMISSION: &str = "admit-checker";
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
pub const COMPARE_READING_ROLE: &str = "compare-reading";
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
                    !self.is_premise(&edge.role)
                        || matches!(edge.role.as_str(), "question" | "plan")
                }))
    }

    pub(crate) fn science_rules(&self) -> impl Iterator<Item = &crate::profile::Link> {
        self.links(RULE_ROLE).filter(|e| e.qualifier.is_empty())
    }

    pub(crate) fn has_science_rule(&self) -> bool {
        matches!(self.kind, Kind::Claim | Kind::Assessment) && self.science_rules().next().is_some()
    }

    /// Recover the same operand declarations when tracing a stored argument.
    /// This does not admit a program or authorize a shorter evidence walk.
    pub(crate) fn observation_roles(&self) -> Option<evidence::ObservationRoles> {
        let definition::Definition::Rule(mut body) = self.structured_field("definition").ok()?
        else {
            return None;
        };
        // This reconstructs the recorded use, even if a different recipient
        // admitted a wider rule. Execution checks the recipient's own limit.
        body.take_roles(&policy::Ceiling::new(ScienceLimits::CEILINGS.arity))
            .ok()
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
                json!({"without_input": [$($code,)*], "with_input": [$($reason,)*]})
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
    MissingContext => "incomplete_relation_context",
    ConclusionMismatch => "conclusion_mismatch",
    Budget => "science_budget_exhausted",
    Depth => "science_depth_limit",
    Limit => "science_limit",
    ;
    InvalidDefinition => "invalid_science_definition",
    Unavailable => "science_input_unavailable",
    Unadmitted => "unadmitted_definition",
    UnadmittedArgument => "unadmitted_argument",
    UnadmittedChecker => "unadmitted_checker",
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

impl ProblemCode {
    /// An exhausted allowance ends the whole computation, even when
    /// another candidate would otherwise provide a sufficient witness.
    pub(crate) fn is_limit(self) -> bool {
        use ProblemCode::*;
        matches!(
            self,
            Budget | Depth | Limit | ByteBudget | MachineLimit | ModuleLimit | ModuleMemory
        )
    }
}

// Keep malformed records and incompatible scientific types distinct, even
// when both checks are part of the same binding or evaluation.
fn check_record(valid: bool) -> Result<()> {
    ensure!(valid, Invalid);
    Ok(())
}

fn check_type(compatible: bool) -> Result<()> {
    ensure!(compatible, Incompatible);
    Ok(())
}

exact_enum! {
    /// Numbers are in the quantity's reference scale unless a unit was requested.
    /// Groups retain their record identity. Terms have structural equality and
    /// share immutable subtrees during evaluation.
    #[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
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
        #[default]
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

json_object! {
    /// A reproducible calculation, separate from a claim's scientific standing.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub struct Calculation {
        pub value: Value,
        #[serde(deserialize_with = "unique_json::set")]
        pub definitions: IdSet,
        /// Checked imports without a local admission. None was executed or used as a premise.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "unique_json::set")]
        pub unadmitted_imports: IdSet,
        /// Admitted premises read while evaluating guards and selected results.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "unique_json::set")]
        pub assumptions: IdSet,
        #[serde(deserialize_with = "unique_json::named")]
        pub derivations: BTreeMap<Id, Value>,
        /// Each pair identifies the citing occurrence and its original source.
        #[serde(deserialize_with = "unique_json::set")]
        pub sources: BTreeSet<(Id, Id)>,
        /// Occurrences whose bytes matched the complete source.
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        #[serde(deserialize_with = "unique_json::set")]
        pub matched_source_bytes: IdSet,
        /// Actual byte windows and any interpreter used, keyed by occurrence.
        /// The separate audits field identifies successful value checks.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub source_reads: BTreeMap<Id, SourceRead>,
        /// Verified external readback signatures by citing observation.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub executions: BTreeMap<Id, Id>,
        /// Recipient-approved recomputations that accepted each observed value.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::sets")]
        pub audits: BTreeMap<Id, IdSet>,
        /// Explicit cross-study mappings and the exact records they imported.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub mappings: BTreeMap<Id, Id>,
        /// Transitions used across all invocations of each authorized machine.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub machines: BTreeMap<Id, MachineUse>,
        /// Actual metered use of each portable program, including type validators.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub wasm: BTreeMap<Id, WasmUse>,
        /// Expanded output and report nodes charged by registered resource profiles.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub result_nodes: Option<usize>,
        pub operations: usize,
    }
}

impl Calculation {
    /// One set of citation requirements for issuing a calculation and
    /// checking that a signed calculation satisfies its own source policy.
    fn require_sources(&self, policy: &Grants) -> Result<()> {
        let cited = || self.sources.iter().map(|(record, _)| *record);
        if policy.require_audit
            && let Some(id) = cited().find(|id| !self.audits.contains_key(id))
        {
            bail!(AuditRequired(id))
        }
        if policy.require_execution
            && let Some(id) = cited().find(|id| !self.executions.contains_key(id))
        {
            bail!(UnverifiedExecution(id))
        }
        if policy.require_source_bytes
            && let Some(id) = cited().find(|id| {
                !self.matched_source_bytes.contains(id) && !self.source_reads.contains_key(id)
            })
        {
            bail!(UncheckedSource(id))
        }
        Ok(())
    }

    /// Test actual work against an independent grant. A larger declared
    /// ceiling in a previous receipt neither authorizes nor consumes work.
    fn permitted(&self, issuer: &Grants, docs: &Documents, required: &Requirements) -> bool {
        issuer.limits.covers(required.limits)
            && self
                .definitions
                .difference(&issuer.definitions)
                .all(|id| !issuer.require_all_imports && required.inspected_only.contains(id))
            && self.definitions.iter().all(|id| {
                !issuer.require_all_imports && required.inspected_only.contains(id)
                    || issuer.wasm.contains_key(id)
                    || !docs
                        .get(id)
                        .and_then(|d| d.fields.get("definition"))
                        .is_some_and(|d| d["type"] == "wasm")
            })
            && self.require_sources(issuer).is_ok()
            && self.mappings.keys().all(|id| issuer.mappings.contains(id))
            && self
                .audits
                .values()
                .all(|ids| ids.is_subset(&issuer.auditors))
            && self
                .executions
                .values()
                .all(|&id| issuer.execution.check(docs, id).is_ok())
            && self.machines.iter().all(|(id, usage)| {
                issuer
                    .machines
                    .get(id)
                    .is_some_and(|&n| usage.transitions <= n)
            })
            && self.wasm.iter().all(|(id, usage)| {
                issuer.wasm.get(id).is_some_and(|grant| {
                    usage.fuel <= grant.fuel && usage.peak_pages <= grant.pages
                })
            })
    }

    /// Each recipient enforces its own ceilings. Compare the work actually
    /// performed, including intermediate results and every source binding.
    pub(crate) fn same_evidence(
        &self,
        checked: &Self,
        issuer: &Grants,
        docs: &Documents,
        requirements: &Requirements,
    ) -> bool {
        let machine = |(&id, m): (&Id, &MachineUse)| (id, m.calls, m.transitions);
        let wasm = |(&id, m): (&Id, &WasmUse)| (id, m.calls, m.fuel, m.peak_pages);
        self.permitted(issuer, docs, requirements)
            && self
                .definitions
                .difference(&issuer.definitions)
                .eq(&self.unadmitted_imports)
            && self
                .machines
                .iter()
                .all(|(id, m)| issuer.machines.get(id) == Some(&m.limit))
            && self
                .wasm
                .iter()
                .all(|(id, w)| issuer.wasm.get(id) == Some(&w.limit))
            && self.value == checked.value
            && self.definitions == checked.definitions
            && self.assumptions == checked.assumptions
            && self.derivations == checked.derivations
            && self.sources == checked.sources
            && self.matched_source_bytes == checked.matched_source_bytes
            && self.source_reads == checked.source_reads
            && self.executions == checked.executions
            && self.audits == checked.audits
            && self.mappings == checked.mappings
            && self.operations == checked.operations
            && self.result_nodes == checked.result_nodes
            && self
                .machines
                .iter()
                .map(machine)
                .eq(checked.machines.iter().map(machine))
            && self.wasm.iter().map(wasm).eq(checked.wasm.iter().map(wasm))
    }
}

/// The selected local policy and the distinct policy of an imported event.
#[derive(Clone, Copy)]
pub(crate) struct Policies<'a> {
    pub receiver: &'a Document,
    pub issuer: Option<&'a Document>,
}

/// Local facts for checking the issuer, never supplied by a receipt.
pub(crate) struct Requirements {
    inspected_only: IdSet,
    limits: ScienceLimits,
}

/// One independent evaluation. Admission and caches never survive a change
/// of policy, horizon, subject or scope.
pub(crate) struct Engine<'a> {
    docs: &'a Documents,
    reader: Option<&'a mut dyn source::SourceReader>,
    target: &'a Document,
    grants: Rc<Grants>,
    meter: policy::Meter,
    types: BTreeMap<Id, Type>,
    /// Only these imports could have been omitted under a different issuer's policy.
    inspected_only: IdSet,
    /// One slot per operand. A direct observation has no typed value yet.
    /// A completed computation may legitimately return Some(Value::Unknown).
    operands: BTreeMap<Id, Option<Value>>,
    contexts: IdSet,
    /// Only a reproduced report binds a decision link on an observation.
    reported: Option<&'a IdSet>,
    // A projected series can supply different declared types to several parameters.
    groups: BTreeMap<(Id, Id), Rc<Vec<Value>>>,
    registers: Vec<Value>,
    budget: usize,
    result_limit: usize,
    operation_limit: usize,
    trace: Calculation,
}

impl<'a> Engine<'a> {
    pub(crate) fn new(
        docs: &'a Documents,
        grants: Rc<Grants>,
        target: &'a Document,
        budget: usize,
    ) -> Self {
        Self {
            docs,
            reader: None,
            target,
            meter: policy::Meter::new(grants.limits),
            grants,
            types: BTreeMap::new(),
            inspected_only: BTreeSet::new(),
            operands: BTreeMap::new(),
            contexts: BTreeSet::new(),
            reported: None,
            groups: BTreeMap::new(),
            registers: Vec::new(),
            budget,
            result_limit: MAX_RESULT_NODES,
            operation_limit: crate::evaluation::MAX_EVALUATION_STEPS,
            // Only finish can return this trace. The result and the derivation
            // subset become known once every operand and source has been checked.
            trace: Calculation::default(),
        }
    }

    /// A binding alone cannot read payloads. Supply the caller's pinned,
    /// budgeted reader when the calculation is ready to run.
    pub(crate) fn reading<'b>(self, reader: &'b mut dyn source::SourceReader) -> Engine<'b>
    where
        'a: 'b,
    {
        Engine {
            reader: Some(reader),
            ..self
        }
    }

    fn charge(&mut self, depth: usize) -> Result<()> {
        ensure!(self.meter.depth.permits(depth), Depth);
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
        self.operands.entry(id).or_default();
        ensure!(self.operands.len() <= MAX_ITEMS, Limit);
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
                _ => source.is_premise(&edge.role) && edge.role != "calibration",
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

    fn group_value(&mut self, schema: Id, record: Id, members: Vec<Value>) -> Value {
        self.groups.insert((schema, record), Rc::new(members));
        Value::Group { schema, record }
    }

    fn finish(self, value: Value) -> Result<Calculation> {
        let mut remaining = MAX_RESULT_NODES;
        Ok(self.finish_bounded(value, &mut remaining)?.0)
    }

    /// Only the receiver supplies runtime limits. Reconstruct the historical
    /// grant fields after checking the measured work against the issuer too.
    fn finish_issued(
        self,
        value: Value,
        issuer: Option<&Grants>,
    ) -> Result<(Calculation, Requirements)> {
        let docs = self.docs;
        let mut nodes = MAX_RESULT_NODES;
        let (mut calculation, required) = self.finish_bounded(value, &mut nodes)?;
        if let Some(author) = issuer {
            ensure!(calculation.permitted(author, docs, &required), Invalid);
            calculation.unadmitted_imports = calculation
                .definitions
                .difference(&author.definitions)
                .copied()
                .collect();
            for (id, meter) in &mut calculation.machines {
                meter.limit = author.machines[id];
            }
            for (id, meter) in &mut calculation.wasm {
                meter.limit = author.wasm[id];
            }
        }
        Ok((calculation, required))
    }

    fn finish_bounded(
        self,
        value: Value,
        remaining: &mut usize,
    ) -> Result<(Calculation, Requirements)> {
        // A context may be bound later in the same calculation. Check after
        // evaluating every parameter so that their order is immaterial.
        for id in self.contexts {
            ensure!(
                matches!(self.operands.get(&id), Some(Some(_))),
                UnboundEvidence(id)
            );
        }
        let mut trace = self.trace;
        trace.require_sources(&self.grants)?;
        trace.derivations = self
            .operands
            .into_iter()
            .filter(|(id, _)| self.docs[id].kind == Kind::Derivation)
            .filter_map(|(id, value)| Some((id, value?)))
            .collect();
        let allowance = self
            .result_limit
            .checked_sub(trace.result_nodes.unwrap_or(0))
            .context(Limit)?
            .min(*remaining);
        let mut left = allowance;
        for result in trace.derivations.values().chain([&value]) {
            if trace.result_nodes.is_some()
                || matches!(
                    result,
                    Value::Term { .. } | Value::Bytes { .. } | Value::Json { .. }
                )
            {
                result.count_nodes(&self.meter.depth, &mut left)?;
            }
        }
        *remaining -= allowance - left;
        if let Some(nodes) = &mut trace.result_nodes {
            *nodes += allowance - left;
        }
        trace.unadmitted_imports = trace
            .definitions
            .difference(&self.grants.definitions)
            .copied()
            .collect();
        trace.value = value;
        Ok((
            trace,
            Requirements {
                inspected_only: self.inspected_only,
                limits: self.meter.used(),
            },
        ))
    }

    fn study_bindings(&mut self, doc: &'a Document) -> Result<Bindings<'a>> {
        let mut links = Bindings::new(doc)?;
        self.bind_study(doc, &mut links)?;
        Ok(links)
    }

    fn unbound_claim_fields(&mut self) -> Result<()> {
        // An unbound numeric threshold or other structured operand must not
        // silently become explanatory text. The score control is checked separately.
        for (name, value) in &self.target.fields {
            if value.is_string() || name == "score_only" && value == false {
                continue;
            }
            check_record(name == "annotations" && value.is_object())?;
            self.spend(1)?;
        }
        Ok(())
    }

    /// Native functions and registered checkers bind the claim, study and
    /// named operands once. Only the latter can request signed witnesses.
    fn apply_argument(
        &mut self,
        program: &program::Program,
        argument: &Document,
        checker: Option<&definition::Checker>,
        mut review: impl FnMut(Id, &str, Id, &str) -> Result<Id>,
    ) -> Result<Value> {
        self.argument_fields(argument)?;
        let mut links = Bindings::new(argument)?;
        let target = links.one("claim")?;
        let propositions = links.take(CLAIM_INPUT_ROLE);
        let mut inputs = links.take("input");
        if let Some(checker) = checker {
            let profile = links.one(CHECKER_ROLE)?;
            if let Some(id) = links.optional("release")? {
                self.spend(1)?;
                let release = self.document(id)?;
                ensure!(
                    release.kind == Kind::Occurrence
                        && release.same_context(self.target)
                        && release.one("plan")? == argument.one("plan")?,
                    OutsideScope
                );
            }
            let supplied = links.take("witness");
            check_record(supplied.len() == checker.witnesses.len())?;
            for (name, mut witness) in supplied {
                self.spend(1)?;
                if let Some(role) = checker.witnesses.get(name).context(Invalid)? {
                    witness = review(profile, name, witness, role)?;
                }
                check_record(inputs.insert(name, witness).is_none())?;
            }
        } else {
            links.one(RULE_ROLE)?;
        }
        self.bind_study(argument, &mut links)?;
        links.finish()?;
        let args = self.bind_arguments(program, inputs, Some((target, propositions)), 0)?;
        self.run_bound(program, &args, 0)
    }

    /// Study links are premises for access and notices, never program arguments.
    fn bind_study(&mut self, doc: &Document, links: &mut Bindings<'_>) -> Result<()> {
        if doc.measures() {
            links.one(MEASUREMENT_PROFILE)?;
        }
        for &role in STUDY_ROLES {
            let Some(id) = links.optional(role)? else {
                continue;
            };
            check_record(id.is_record())?;
            self.spend(1)?;
            let context = self.document(id)?;
            let valid = match context.kind {
                Kind::Question => role == "question" || role == "context",
                Kind::Plan => role == "plan" || role == "context",
                Kind::Occurrence | Kind::Derivation => role == "context",
                _ => false,
            };
            check_record(valid)?;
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
        if let Some(Some(value)) = self.operands.get(&id) {
            return Ok(value.clone());
        }
        let mut links = self.study_bindings(doc)?;
        if self.reported.is_some_and(|reports| reports.contains(&id))
            && links.optional("decision")?.is_some()
        {
            self.spend(1)?;
        }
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
            Kind::Derivation if !links.contains("type") => {
                self.data_fields(doc, &[])?;
                let method = links.one("method")?;
                let inputs = links.take("input");
                let program = self.function(method, depth + 1)?;
                let args = self.bind_arguments(&program, inputs, None, depth + 1)?;
                let value = self.run_bound(&program, &args, depth + 1)?;
                check_type(program.signature.output.is_some())?;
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
            Kind::Occurrence | Kind::Derivation => {
                let schema = links.one("type")?;
                match self.definition(schema, depth + 1)? {
                    Type::Structure(fields) => {
                        let group = self.structure(id, doc, &fields, &mut links, depth + 1)?;
                        self.group_value(schema, id, group)
                    }
                    _ if doc.kind == Kind::Derivation => bail!(Incompatible),
                    kind if kind.accepts_bytes() => {
                        self.data_fields(doc, &["byte_range", "value"])?;
                        let source = self.cite(id, &mut links)?;
                        let (bytes, read) = self.read_source(id, doc, source, None)?;
                        let bytes: Arc<[u8]> = bytes.into();
                        let result = self.typed_bytes(schema, bytes.clone(), depth + 1)?;
                        if bytes.len() == read.total_bytes
                            && !matches!(&result, Value::Json { data, .. } if *data != bytes)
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
        self.operands.insert(id, Some(value.clone()));
        ensure!(self.operands.len() <= MAX_ITEMS, Limit);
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
        check_type(value.kind() == Some(kind))?;
        Ok(value)
    }

    fn cite(&mut self, id: Id, links: &mut Bindings<'_>) -> Result<Id> {
        let (selector, source) = links.source()?;
        if let Some(pin) = links.optional("selector-profile")? {
            check_record(selector::cites_profile(selector, pin))?;
        }
        if let Some(proof) = links.optional("execution-proof")? {
            self.check_execution(id, source, proof)?;
        }
        self.trace.sources.insert((id, source));
        Ok(source)
    }
}

impl Document {
    /// Only the published values are operands. Program imports and all work
    /// remain subject to the selected recipient policy.
    pub(crate) fn disclosure_proof(
        &self,
        horizon: &InventoryReader<'_>,
        method: Id,
        policy: &Document,
        budget: usize,
        bytes: &mut ReadBudget,
    ) -> Result<(serde_json::Value, Calculation)> {
        check_record(policy.is_research_policy())?;
        let docs = load_inputs(horizon, &[method], budget, bytes)?;
        let mut engine = Engine::new(&docs, Grants::read(policy)?, self, budget);
        let program = engine.function(method, 0)?;
        let fields = self.raw_field("values")?.as_object().context(Invalid)?;
        let params = &program.signature.parameters;
        check_record(!fields.is_empty() && fields.len() == params.len())?;
        let inputs = params
            .iter()
            .map(|(name, schema)| engine.reported(*schema, fields.get(name).context(Invalid)?, 0))
            .collect::<Result<Vec<_>>>()?;
        let result = engine.run(&program, &inputs, 0, None)?;
        check_type(result.closed() && result.kind().is_some())?;
        let result = engine.finish(result)?;
        Ok((json!({"method":method,"value":result.value}), result))
    }
}

/// Load a bounded graph without allowing a program to name an object
/// outside its declared inputs. A missing grant is not a partial value.
pub(crate) fn load_inputs(
    horizon: &InventoryReader<'_>,
    roots: &[Id],
    mut budget: usize,
    bytes: &mut ReadBudget,
) -> Result<Documents> {
    extend_inputs(horizon, roots, &mut budget, bytes)
}

pub(crate) fn extend_inputs(
    horizon: &InventoryReader<'_>,
    roots: &[Id],
    remaining: &mut usize,
    bytes: &mut ReadBudget,
) -> Result<Documents> {
    let budget = *remaining;
    ensure!(budget <= crate::evaluation::MAX_EVALUATION_STEPS, Limit);
    let mut docs = Documents::new();
    let walk = horizon
        .walk_sources(
            roots,
            budget,
            crate::store::AccessUse::Purpose("read"),
            Some(bytes),
            |_| true,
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
            let horizon = self.inventory(head)?;
            let mut bytes = ReadBudget::standard();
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
    horizon: &InventoryReader<'_>,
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
    let target = docs.get(&input).context(Invalid)?;
    let mut reader = (horizon, bytes);
    let mut engine = Engine::new(&docs, grants()?, target, budget).reading(&mut reader);
    let mut value = engine.data(input, 0)?;
    if let Some(unit) = unit {
        if value == Value::Unknown {
            let quantity = engine.datum_kind(input, &value)?;
            check_type(engine.definition(unit, 0)?.unit()?.quantity == quantity)?;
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
    checker: Option<Rc<definition::Checker>>,
    goal: Option<term::Goal<'a>>,
}

impl Grants {
    /// Check the application separately from resolving and running its program.
    /// This also checks a signed issuer's declarations without running its policy.
    pub(crate) fn application(
        &self,
        claim: &Document,
        arg: &Document,
        id: Id,
    ) -> Result<(Id, bool)> {
        let custom = arg.argument_method() == Some(Method::Custom);
        let role = if custom { CHECKER_ROLE } else { RULE_ROLE };
        let pinned = if custom {
            claim.unqualified(role)?.is_some()
        } else {
            claim.has_science_rule()
        };
        if !pinned && !claim.report_rule() && !claim.has_role(EVIDENCE_RULE_ROLE) {
            ensure!(self.arguments.contains(&id), UnadmittedArgument(id));
        }
        let rule = arg.one(role).context(Invalid)?;
        if pinned {
            check_record(claim.one(role).context(Invalid)? == rule)?;
        }
        if custom {
            ensure!(self.checkers.contains(&rule), UnadmittedChecker(rule));
        }
        Ok((rule, pinned))
    }
}

pub(crate) fn bind_rule<'a>(
    mut engine: Engine<'a>,
    argument: &'a Document,
    id: Id,
) -> Result<BoundRule<'a>> {
    let claim = engine.target;
    ensure!(
        claim.inputs.len() <= MAX_LINKS && argument.inputs.len() <= MAX_LINKS,
        Limit
    );
    let predicate = claim.text_field("predicate").context(Invalid)?;
    let report = claim.optional(REPORT_ROLE).context(Invalid)?;
    let application = claim.optional(EVIDENCE_RULE_ROLE).context(Invalid)?;
    let custom = argument.argument_method() == Some(Method::Custom);
    let (rule, pinned) = engine.grants.application(claim, argument, id)?;
    check_record(label(predicate))?;
    let goal = claim.formal_goal()?;
    let (program, checker) = match engine.definition(rule, 0)? {
        Type::Program(program) if !custom => (program, None),
        Type::Checker(checker, program) if custom => {
            check_record(
                argument.text_field("method") == Some(&checker.method)
                    && predicate == checker.predicate
                    && goal.is_none()
                    && report.is_none(),
            )?;
            (program, Some(checker))
        }
        _ => bail!(Incompatible),
    };
    let evidence_rule = program.signature.predicate.as_deref();
    if report.is_none() {
        engine.require_originals(claim)?;
        if evidence_rule.is_some() {
            engine.require_originals(argument)?;
        }
    }
    if let Some(expected) = application {
        check_record(
            !pinned
                && report.is_none()
                && expected == rule
                && evidence_rule.is_some()
                && claim.unqualified(EVIDENCE_RULE_ROLE).is_ok(),
        )?;
    }
    if argument.calibrated() || claim.score_only() {
        check_record(evidence_rule.is_some() && report.is_none())?;
    }
    if let Some(goal) = &goal {
        check_record(evidence_rule.is_none() && report.is_none())?;
        engine.data_fields(claim, &["predicate", goal.name])?;
    } else if let Some(bound) = evidence_rule {
        check_record(bound.name == predicate)?;
        for role in &bound.observations.recorded {
            check_operand(claim, argument, role).context(Invalid)?;
            check_record(argument.has_role(role))?;
            for id in argument.roles(role) {
                let doc = engine.document(id)?;
                ensure!(
                    doc.kind == Kind::Occurrence && doc.scope == claim.scope,
                    OutsideScope
                );
            }
        }
    } else if report.is_none() && !argument.has_role(CLAIM_INPUT_ROLE) {
        engine.unbound_claim_fields()?;
    }
    if let Some(validator) = report {
        check_record(validator == rule && !pinned)?;
    }
    Ok(BoundRule {
        engine,
        program,
        argument,
        id,
        checker,
        goal,
    })
}

impl BoundRule<'_> {
    pub(crate) fn observations(&self) -> Option<&ObservationRoles> {
        self.program
            .signature
            .predicate
            .as_ref()
            .map(|p| &p.observations)
    }

    /// Only a successfully bound rule can narrow uses to recorded fields.
    pub(crate) fn recorded(&self) -> Option<(Id, Id, &BTreeSet<String>)> {
        let roles = &self.observations()?.recorded;
        (!roles.is_empty()).then_some((self.id, self.argument.one("claim").ok()?, roles))
    }

    pub(crate) fn binding_cost(&self) -> usize {
        self.engine.trace.operations
    }
}

pub(crate) fn evaluate(
    bound: BoundRule<'_>,
    reader: &mut dyn source::SourceReader,
    corrections: &[Id],
    trace: &mut Trace,
    mut review: impl FnMut(&mut Trace, Id, &str, Id, &str) -> Result<Id>,
) -> Result<(Calculation, Warrants, Requirements)> {
    let mut engine = bound.engine.reading(reader);
    let claim = engine.target;
    let (argument, id) = (bound.argument, bound.id);
    let program = &bound.program;
    let mut reports = Vec::new();
    let mut warrants = Warrants::default();
    let result = if claim.report_rule() {
        reports = engine.reports(program, argument, id)?;
        Value::Truth { value: true }
    } else if let Some(predicate) = program.signature.predicate.as_deref() {
        let receipt = &mut trace.receipt;
        let binding = |e: &Link| matches!(e.role.as_str(), RULE_ROLE | "claim");
        check_record(
            argument
                .inputs
                .iter()
                .all(|e| !binding(e) || e.qualifier.is_empty()),
        )?;
        let mut roles = BTreeMap::new();
        let mut used = Vec::new();
        // An uncorrected rule still contributes one unconditional case.
        for index in 0..corrections.len().max(1) {
            let mut evidence = evidence::Evidence {
                predicate,
                argument,
                id,
                receipt,
                correction: corrections.get(index).copied(),
                initial: index == 0,
                roles: &mut roles,
                ranges: None,
                score: None,
            };
            let value = engine.run(program, &[], 0, Some(&mut evidence))?;
            let observed = |source| engine.trace.sources.contains(&(id, source));
            for original in std::mem::take(&mut engine.contexts) {
                ensure!(observed(original), UnboundEvidence(original));
            }
            let result = value.standing()?;
            check_record(!claim.score_only() || evidence.score.is_some())?;
            if evidence.initial {
                let strict = argument.calibrated() || claim.has_role(EVIDENCE_RULE_ROLE);
                // bind_role has already checked the complete (target, qualifier)
                // set against the claim. An alias in an unused role still fails.
                let check = |edge: &Link| {
                    (evidence.roles.contains_key(&edge.role) && observed(edge.target))
                        .then_some(())
                        .context(UnboundEvidence(edge.target))
                };
                if strict {
                    let measured = claim.measures();
                    for edge in &claim.inputs {
                        match edge.role.as_str() {
                            MEASUREMENT_PROFILE if measured => (),
                            RULE_ROLE | EVIDENCE_RULE_ROLE | "question" | "plan" => (),
                            _ => check(edge)?,
                        }
                    }
                }
                let outcome = argument.outcome_test();
                let recorded = &predicate.observations.recorded;
                for edge in &argument.inputs {
                    if strict && !binding(edge) {
                        ensure!(edge.qualifier.is_empty(), UnboundEvidence(edge.target));
                        check(edge)?;
                        used.push(edge.target);
                    } else if outcome(edge) || recorded.contains(&edge.role) {
                        check(edge)?;
                    }
                }
            }
            reports.extend(evidence.branch(&engine, result)?);
            warrants.include(result);
        }
        if argument.calibrated() {
            receipt.pass(
                "scope and exposure",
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
        engine.apply_argument(
            program,
            argument,
            bound.checker.as_deref(),
            |profile, name, witness, role| review(trace, profile, name, witness, role),
        )?
    };
    if bound.checker.is_some() {
        let output = program.signature.output.context(Incompatible)?;
        let expected =
            engine.reported(output, argument.raw_field("result").context(Invalid)?, 0)?;
        ensure!(
            result.closed() && engine.same(&result, &expected)?,
            ConclusionMismatch
        );
        let trace = &engine.trace;
        ensure!(
            trace
                .sources
                .iter()
                .any(|(_, id)| !trace.definitions.contains(id))
                || !trace.assumptions.is_empty(),
            UnboundEvidence(id)
        );
    } else if let Some(goal) = bound.goal {
        let actual = program.signature.output.context(Incompatible)?;
        check_type(goal.schema.is_none_or(|id| id == actual))?;
        let expected = engine.literal(actual, goal.value)?;
        if result == Value::Unknown {
            warrants.include(Standing::Unresolved);
        } else {
            check_type(result.closed())?;
            ensure!(engine.same(&result, &expected)?, ConclusionMismatch);
            warrants.include(Standing::Supported);
        }
    } else if warrants.is_empty()
        && !(engine.grants.interprets && result.closed() && result.kind().is_some())
    {
        warrants.include(result.standing()?);
    }
    let mut remaining = MAX_RESULT_NODES;
    let (calculation, requirements) = engine.finish_bounded(result, &mut remaining)?;
    trace.receipt.branches.extend(reports);
    Ok((calculation, warrants, requirements))
}
