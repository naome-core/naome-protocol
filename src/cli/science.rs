use super::{Archive, Effect, Id, Path, PathBuf, Result, Subcommand, input};
use super::{ArgumentRules, Contract, FileRole, Quantity};
use crate::{profile::PUBLIC, science::Permissions};

crate::profile::unique_json::json_object! {
    struct ScienceAdmission {
        receiver: String,
        definitions: Vec<Id>,
        #[serde(default)]
        permissions: Permissions,
    }
}

#[derive(Subcommand)]
#[command(defer = true)]
pub(super) enum Command {
    /// Admit definitions, arguments, auditors and bounded programs by ID.
    /// No notice keys are included. Use put for a policy with authorities.
    #[command(add = Contract::deposit("Id"))]
    Admit {
        /// ScienceAdmission JSON file or - for stdin. Supply receiver, distinct
        /// definitions and optional permissions. For example
        /// {"receiver":"lab","definitions":[],"permissions":{"require_all_imports":true}}.
        #[arg(add = FileRole::Json { schema: "ScienceAdmission" })]
        request: PathBuf,
        /// Access descriptor ID. Defaults to read only.
        #[arg(long, implicit = "public")]
        access: Option<Id>,
    },
    /// Recompute a reported value or an evaluator's conclusion without issuing a verdict.
    /// Use assess with a defined-rule argument to check notices and a claim.
    ///
    /// Declare structure slots by field-type. Even values and byte_range can
    /// be slots. Mix field links with typed fields on the occurrence.
    /// Cite source-input for inline fields or a sequence in value (including []).
    /// Term slots can reuse input names. Every link must be used. The expanded
    /// result, including repeated subtrees, must fit the recipient's limits.
    ///
    /// An occurrence can cite a blob or a capture descriptor as source-input.
    /// For byte readers, byte_range selects [start,end) from zero. Omit it for the whole
    /// source. chunk_bytes partitions the selected input for an interpreter.
    /// For files, all blocks must be readable. Overlapping blocks are verified
    /// and charged in full. Only a whole read verifies the file SHA-256.
    #[command(add = Contract::read("Calculation"))]
    Compute {
        head: super::HeadRef,
        policy: Id,
        /// Occurrence, derivation or explicitly authorized Mapping ID.
        input: super::RecordRef,
        /// Convert a numeric result to this exact unit definition. Default is the reference scale.
        #[arg(long, implicit = "reference_scale")]
        unit: Option<Id>,
        /// Limit dependency traversal and interpreter work separately. Maximum 100000.
        #[arg(long, default_value_t = 10000, add = Quantity::EVALUATION)]
        #[arg(add = super::Charges(&["dependencies", "interpreter_operations"]))]
        budget: usize,
    },
}

pub(super) fn run(path: &Path, command: Command, effect: Effect) -> Result<()> {
    match command {
        Command::Admit { request, access } => {
            let request: ScienceAdmission = input(&request)?;
            let policy = request
                .permissions
                .document(&request.receiver, &request.definitions)?;
            effect.print(Archive::update(path, |db| {
                db.document(&policy, access.unwrap_or(Id::blob(PUBLIC)))
            })?)
        }
        Command::Compute {
            head,
            policy,
            input,
            unit,
            budget,
        } => {
            let db = Archive::open_for_read(path)?;
            effect.print(db.at_record(head, input, "read", |head, input| {
                db.compute(head, policy, input, unit, budget)
            })?)
        }
    }
}

pub(super) fn capabilities() -> serde_json::Value {
    use clap::ValueEnum;
    let mut information = serde_json::json!({
        "scope": crate::science::SCOPE,
        "method": crate::science::METHOD,
        "rule_role": crate::science::RULE_ROLE,
        "admission_role": crate::science::ADMISSION_ROLE,
        "argument_admission_role": crate::science::ARGUMENT_ROLE,
        "mapping_role": crate::science::MAPPING_ROLE,
        "comparison_rules":[crate::comparison::DEFINED_STUDY,crate::comparison::EVIDENCE_COMPARISON],
        "relation_role": crate::science::RELATION_ROLE,
        "selector_role": crate::science::SELECTOR_ROLE,
        "selector_operands":[["correction","use"],["correction","byte_start","byte_end"]],
        "execution_evidence":{
            "command":"verify-execution", "plan_role":crate::science::EXECUTION_ROLE,
            "with_output":crate::execution::OBSERVED,"without_execution":crate::execution::NOT_EXECUTED,
            "trace_only":crate::execution::INCOMPLETE,"decision_qualifier":"execution",
            "proof_role":"execution-proof", "policy_field":"require_execution",
            "trusted_roles":["procedure","readback"]
        },
        "relation_operands":["from_field","to_field","qualifier"],
        "source_interpretation":{
            "role":"interpret","window":"byte_range","end_exclusive":true,
            "source_role":"source-input","blob":true,
            "descriptor_scope":crate::payload::ORDERED_CHUNKS_SCOPE,
            "offset_unit":"byte","first_offset":0,
            "max_bytes":crate::science::ScienceLimits::CEILINGS.source_bytes,
            "chunk_field":"chunk_bytes","max_chunks":crate::science::MAX_ITEMS,
            "max_chunk_bytes":crate::science::MAX_VALUE_BYTES,"policy_field":"require_source_bytes"
        },
        "generate":{"command":"propose","question_parameter":"question","output":"json_plan_fields",
            "integer_estimates":crate::profile::integer_estimates()},
        "machine_role": crate::science::MACHINE_ROLE,
        "wasm":{
            "role":crate::science::WASM_ROLE, "abi":crate::science::WASM_ABI,
            "encoding":"hex","imports":false,"exports":["memory","nao_alloc","nao_eval"],
            "max_module_bytes":crate::science::MAX_MODULE_BYTES,
            "max_value_bytes":crate::science::MAX_VALUE_BYTES,
            "page_bytes":crate::science::WASM_PAGE_BYTES,
            "fuel_per_step":crate::science::FUEL_PER_STEP,
            "block_bytes":crate::science::BINARY_BLOCK_BYTES,
            "max_grant":crate::science::WasmGrant::MAX,"validator_role":"validator"
        },
        "synthesis_role": crate::science::SYNTHESIS_ROLE,
        "judgment_role":crate::science::JUDGMENT_ROLE,
        "interpretations":{"role":crate::science::SYNTHESIS_ROLE,"name":"qualifier",
            "max_selections":crate::science::MAX_ITEMS,"shared_result_nodes":crate::science::MAX_RESULT_NODES},
        "claim_input_role":crate::science::CLAIM_INPUT_ROLE,
        "auditor_role":crate::science::AUDITOR_ROLE,
        "source_audit":{"role":"audit-source","policy_field":"require_audit",
            "parameters":["source","value"],"optional_execution_parameters":["proof","inputs"]},
        "synthesis_facts": {
            "unary": crate::science::Unary::value_variants(),
            "derived": ["argument","measure"],
            "series":{"role":"series","order":"argument_label","all_arguments_order":"argument_id","maximum":crate::science::MAX_ITEMS},
            "binary": crate::science::Binary::value_variants()
        },
        "machine_operations": crate::science::MACHINE_OPERATIONS,
        "max_machine_transitions": crate::evaluation::MAX_EVALUATION_STEPS,
        "goal_type_role": crate::science::GOAL_TYPE_ROLE,
        "measurement_profile": crate::profile::measurement_profile(),
        "proof": {"goal_field":"goal","field_selector":"goal-type.qualifier",
            "fixed_checker_default":crate::science::GOAL_PREDICATE,
            "predicate":"label","strict_imports":"require_all_imports","premises":"assumptions"},
        "definition_types": crate::science::DEFINITION_TYPES,
        "observation_tests":crate::science::OBSERVATIONS,
        "study_roles": crate::science::STUDY_ROLES,
        "distinct_operands": {
            "roles_from": "occurrence", "min_roles": 2,
            "default_identity": "record", "identity_field": "key"
        },
        "goal_predicate": crate::science::GOAL_PREDICATE,
        "default_limits": crate::science::ScienceLimits::default(),
        "numbers":{"literal":"exact_decimal","fraction":"reduced_i128",
            "approximation":"defined_type","wasm_fraction_bits":64},
    });
    information["evidence"] = serde_json::json!({
        "claim_role":crate::science::EVIDENCE_RULE_ROLE,"score_request":"score_only",
        "correction_role":"calibration","interval_bindings":["range-unit","lower","upper"],
        "conversion_role":"source-unit"
    });
    information["reports"] = serde_json::json!({"claim_role":crate::science::REPORT_ROLE,
        "parameter":"type","authority":"outcome","values":"values","sources":"source-input","alternatives":"condition"});
    let caps = crate::science::ScienceLimits::CEILINGS;
    information["max_depth"] = caps.depth.into();
    information["max_arity"] = caps.arity.into();
    information["max_program_steps"] = caps.program_steps.into();
    information["max_evaluator_cases"] = caps.program_steps.into();
    information["max_term_nodes"] = crate::science::MAX_ITEMS.into();
    information["max_result_nodes"] = crate::science::MAX_RESULT_NODES.into();
    information["max_token_bytes"] = crate::science::MAX_TOKEN_BYTES.into();
    information["max_items"] = crate::science::MAX_ITEMS.into();
    information["max_links"] = crate::science::MAX_LINKS.into();
    information
}
