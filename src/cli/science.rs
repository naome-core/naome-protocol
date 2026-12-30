use super::{Archive, Id, Output, PathBuf, Result, Subcommand, input};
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
    /// Record a reproducible research decision or a separate observation.
    /// The caller executes the selected plan, using the decision ID for retries.
    /// To reinterpret evidence, use revise with the previous event and a new question.
    /// Link revised-from and revision-evidence on the question. Use revision_reason
    /// to explain what changed and why. Finding.at_basis lists citations already
    /// in the earlier choice's input snapshot. An omitted set is empty.
    /// For compute, bind the plan, part derivation and verified contribution IDs.
    /// Seal each new checkpoint. Check finding.complete before using the final result.
    /// Use consider for a proposed revision, apply for its exact approved question,
    /// and reverse for a signed withdrawal. Pin the arm labels, schedule, design
    /// and scope in the proposal. Supply the union of method and trigger inputs
    /// when applying. Reproduction alone grants no permission.
    /// Use strategize to choose between questions and allocate effort. Report spent
    /// on the observed occurrence and continue from its accounted decision.
    /// Use adapt with a signed defined-study trial. Seal the preceding decision
    /// into the next registration and stop when state is stopped.
    #[command(add = Contract::write(super::Effect::Deposited, "ResearchTrace"))]
    Investigate {
        head: super::HeadRef,
        policy: Id,
        /// ResearchStep JSON file or - for stdin.
        #[arg(add = FileRole::Json { schema: "ResearchStep" })]
        request: PathBuf,
        /// Limit the record scan, dependency reads and rule operations.
        #[arg(long, default_value_t = 10000, add = Quantity::EVALUATION)]
        #[arg(add = super::Charges(&["records", "dependencies", "interpreter_operations"]))]
        budget: usize,
    },
    /// Reproduce a research chain and check for a completed action before resuming.
    /// Use local execution limits, verify the issuer's grants and retain them in the result.
    #[command(add = Contract::read("ResearchTrace"))]
    Revisit {
        head: super::HeadRef,
        policy: Id,
        entry: super::RecordRef,
        /// Limit the record scan, dependency reads and rule operations.
        #[arg(long, default_value_t = 10000, add = Quantity::EVALUATION)]
        #[arg(add = super::Charges(&["records", "dependencies", "interpreter_operations"]))]
        budget: usize,
    },
    /// Create a policy admitting exact definitions, checkers, arguments and resource limits.
    ///
    /// List each checker in definitions and permissions.checkers. Admit linked resources profiles
    /// as definitions. They may tighten local ceilings. Set permissions.trial_keys to trust
    /// controllers and permissions.adoptions to permit exact signed trial observations.
    /// Use put for a policy with notice authorities.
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
    /// Check a signed equation over disclosed values.
    ///
    /// Admit the method and trust the signer for selected-fields. Hidden inputs and standing remain open.
    #[command(add = Contract::read("Calculation"))]
    VerifyDisclosure {
        head: Id,
        policy: Id,
        projection: Id,
        attestation: Id,
        #[arg(long, default_value_t = 10000, add = Quantity::EVALUATION)]
        #[arg(add = super::Charges(&["dependencies", "interpreter_operations"]))]
        budget: usize,
    },
    /// Recompute a typed result. Use assess for notices and a scientific verdict.
    ///
    /// Declare field-type slots and optional relation-type links and a validator. Supply typed fields
    /// or field links. Cite source-input for inline values. Every link must be used.
    /// A byte_range is zero-based and end-exclusive. chunk_bytes partitions the selected input.
    /// All file blocks must be readable. Only a whole read verifies the file SHA-256.
    #[command(add = Contract::read("Calculation"))]
    Compute {
        head: super::HeadRef,
        policy: Id,
        /// Occurrence, derivation or explicitly authorized Mapping ID.
        input: super::RecordRef,
        /// Convert a numeric result to this exact unit definition. Default is the reference scale.
        #[arg(long, implicit = "reference_scale")]
        unit: Option<super::RecordRef>,
        /// Limit dependency traversal and interpreter work separately. Maximum 100000.
        #[arg(long, default_value_t = 10000, add = Quantity::EVALUATION)]
        #[arg(add = super::Charges(&["dependencies", "interpreter_operations"]))]
        budget: usize,
    },
}

pub(super) fn run(command: Command, out: Output) -> Result<()> {
    match command {
        Command::Investigate {
            head,
            policy,
            request,
            budget,
        } => {
            let bytes = super::load_json(&request, crate::wire::MAX_BYTES)?;
            out.at(head, "read", |db, pin, scope| {
                let step = scope.decode("ResearchStep", &bytes)?;
                let trace = db.investigate(pin, policy, &step, budget)?;
                let mut reply = out;
                if trace.recorded(&step).is_none() {
                    reply.effect = super::Effect::None;
                }
                reply.prepare(
                    db.references(None, "read"),
                    &trace,
                    super::Decision::check_results(trace.is_open()),
                )
            })
        }
        Command::Revisit {
            head,
            policy,
            entry,
            budget,
        } => out.at(head, "read", |db, pin, scope| {
            let trace = db.revisit(pin, policy, scope.resolve(&entry)?, budget)?;
            out.prepare(
                scope,
                &trace,
                super::Decision::check_results(trace.is_open()),
            )
        }),
        Command::Admit { request, access } => {
            let request: ScienceAdmission = input(&request)?;
            let policy = request
                .permissions
                .document(&request.receiver, &request.definitions)?;
            out.effect.print(Archive::update(out.path, |db| {
                db.document(&policy, access.unwrap_or(Id::blob(PUBLIC)))
            })?)
        }
        Command::VerifyDisclosure {
            head,
            policy,
            projection,
            attestation,
            budget,
        } => out.at(head.into(), "read", |db, head, scope| {
            let report = db.verify_disclosure(head, policy, projection, attestation, budget)?;
            out.complete(scope, report)
        }),
        Command::Compute {
            head,
            policy,
            input,
            unit,
            budget,
        } => out.at(head, "read", |db, head, scope| {
            let input = scope.resolve(&input)?;
            let unit = unit.as_ref().map(|r| scope.resolve(r)).transpose()?;
            out.complete(scope, db.compute(head, policy, input, unit, budget)?)
        }),
    }
}

pub(super) fn capabilities() -> serde_json::Value {
    use crate::{evaluation, execution, science::*};
    use clap::ValueEnum;
    use serde_json::json;
    let caps = ScienceLimits::CEILINGS;
    let mut facts = json!({
        "scope": SCOPE,
        "method": METHOD,
        "rule_role": RULE_ROLE,
        "admission_role": ADMISSION_ROLE,
        "argument_admission_role": ARGUMENT_ROLE,
        "checker":{"role":CHECKER_ROLE, "admission":CHECKER_ADMISSION,
            "operands":evaluation::Method::Custom.operands(),"result":"typed","standing":false},
        "mapping_role": MAPPING_ROLE,
        "comparison_rules":[crate::comparison::DEFINED_STUDY,crate::comparison::EVIDENCE_COMPARISON],
        "relation_role": RELATION_ROLE,
        "selector_role": SELECTOR_ROLE,
        "selector_operands":[["correction","use"],["correction","byte_start","byte_end"]],
        "execution_evidence":{
            "command":"verify-execution", "plan_role":EXECUTION_ROLE,
            "with_output":execution::OBSERVED,"without_execution":execution::NOT_EXECUTED,
            "trace_only":execution::INCOMPLETE,"decision_qualifier":"execution",
            "proof_role":"execution-proof", "policy_field":"require_execution",
            "trusted_roles":["procedure","readback"]
        },
        "relation_operands":["from_field","to_field","qualifier","context_field","overlap"],
        "source_interpretation":{
            "role":"interpret","window":"byte_range","end_exclusive":true,
            "source_role":"source-input","blob":true,
            "descriptor_scope":crate::payload::ORDERED_CHUNKS_SCOPE,
            "offset_unit":"byte","first_offset":0,
            "max_bytes":caps.source_bytes,
            "chunk_field":"chunk_bytes","max_chunks":MAX_ITEMS,
            "max_chunk_bytes":MAX_VALUE_BYTES,"policy_field":"require_source_bytes"
        },
        "investigation":{"record":"investigate","verify":"revisit","input":"ResearchStep","output":"ResearchTrace","standing":false,
            "revise":{"original":"revised-from","evidence":"revision-evidence","reason":"revision_reason",
                "membership":"at_basis"},
            "condition_role":crate::comparison::TRIGGER,"effect_authorization":SELECTOR_ROLE,
            "adoption":{"role":ADOPTION_ROLE,"consider":"consider","use":"apply","withdraw":"reverse"},
            "strategize":{"strategy_role":"strategy","choices":"alternative","report":"observe","reserved_document_parameter":"context",
                "charges":"spent","outcome":"source-input","history":"previous","revision":"previous-version"},
            "adapt":{"profile":crate::comparison::DEFINED_STUDY,"strategy_role":"strategy","controller_role":"trial-controller","stop":"stopped"},
            "compute":{"plan_target":"calculation","inputs":"contributions","cumulative":["operations","read_bytes","machines","wasm","result_nodes"]}},
        "generate":{"command":"propose","question_parameter":"question","output":"json_plan_fields",
            "integer_estimates":crate::profile::integer_estimates()},
        "machine_role": MACHINE_ROLE,
        "wasm":{
            "role":WASM_ROLE, "abi":WASM_ABI,
            "encoding":"hex","imports":false,"exports":["memory","nao_alloc","nao_eval"],
            "max_module_bytes":MAX_MODULE_BYTES,
            "max_value_bytes":MAX_VALUE_BYTES,
            "page_bytes":WASM_PAGE_BYTES,
            "fuel_per_step":FUEL_PER_STEP,
            "block_bytes":BINARY_BLOCK_BYTES,
            "max_grant":WasmGrant::MAX,"validator_role":"validator"
        },
        "synthesis_role": SYNTHESIS_ROLE,
        "judgment_role":JUDGMENT_ROLE,
        "interpretations":{"role":SYNTHESIS_ROLE,"name":"qualifier","condition_input":"condition",
            "comparison":{"input_role":COMPARE_READING_ROLE,"count":2,"named_only":true},
            "delegation":{"links":["receipt","interpretation"],"authority":"assessor","checked_locally":true},
            "max_selections":MAX_ITEMS,"shared_result_nodes":MAX_RESULT_NODES},
        "claim_input_role":CLAIM_INPUT_ROLE,
        "auditor_role":AUDITOR_ROLE,
        "source_audit":{"role":"audit-source","policy_field":"require_audit",
            "parameters":["source","value"],"optional_execution_parameters":["proof","inputs"]},
        "synthesis_facts": {
            "unary": Unary::value_variants(),
            "derived": ["argument","measure"],
            "series":{"role":"series","order":"argument_label","all_arguments_order":"argument_id","maximum":MAX_ITEMS},
            "binary": Binary::value_variants()
        },
        "max_machine_transitions": evaluation::MAX_EVALUATION_STEPS,
        "goal_type_role": GOAL_TYPE_ROLE,
        "measurement_profile": crate::profile::measurement_profile(),
        "proof": {"goal_field":"goal","field_selector":"goal-type.qualifier",
            "fixed_checker_default":GOAL_PREDICATE,
            "predicate":"label","strict_imports":"require_all_imports","premises":"assumptions"},
        "study_roles": STUDY_ROLES,
        "distinct_operands": {
            "roles_from": "occurrence", "min_roles": 2,
            "default_identity": "record", "identity_field": "key"
        },
        "goal_predicate": GOAL_PREDICATE,
        "resource_profile":{"role":"resources","admission":ADMISSION_ROLE,
            "operations": evaluation::MAX_EVALUATION_STEPS,
            "result_nodes": MAX_RESULT_NODES,"scope":"calculation"},
        "default_limits": ScienceLimits::default(),
        "numbers":{"literal":"exact_decimal","fraction":"reduced_i128",
            "approximation":"defined_type","wasm_fraction_bits":64},
    });
    for (name, terms) in [
        ("definition_types", DEFINITION_TYPES),
        ("instructions", INSTRUCTIONS),
        ("observation_tests", OBSERVATIONS),
        ("machine_operations", &MACHINE_OPERATIONS),
    ] {
        facts[name] = json!(terms);
    }
    facts["evidence"] = json!({
            "claim_role":EVIDENCE_RULE_ROLE,"score_request":"score_only",
            "correction_role":"calibration","interval_bindings":["range-unit","lower","upper"],
            "conversion_role":"source-unit","range_parameters":["measurement","context","args"],
            "difference":{"without_compare":"linear_quantity","unit_role":"result-kind"}
    });
    facts["reports"] = json!({"claim_role":REPORT_ROLE,
            "parameter":"type","authority":"outcome","values":"values","sources":"source-input","alternatives":"condition"});
    for (name, value) in [
        ("max_depth", caps.depth),
        ("max_arity", caps.arity),
        ("max_program_steps", caps.program_steps),
        ("max_evaluator_cases", caps.program_steps),
        ("max_term_nodes", MAX_ITEMS),
        ("max_result_nodes", MAX_RESULT_NODES),
        ("max_token_bytes", MAX_TOKEN_BYTES),
        ("max_items", MAX_ITEMS),
        ("max_links", MAX_LINKS),
    ] {
        facts[name] = value.into();
    }
    facts
}
