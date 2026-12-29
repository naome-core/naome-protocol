//! Attach semantics to the same parser nodes that accept each invocation.
use super::{CommandFailure, Id, Kind, MAX_BYTES, PublicKey, session};
use anyhow::{Context, Result};
use clap::{
    Arg, ArgAction, ArgMatches, Command,
    builder::{ArgExt, CommandExt},
    parser::ValueSource,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{any::TypeId, collections::BTreeMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ArchiveAccess {
    None,
    Inspect,
    Read,
    Write,
    CreateOrWrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Effect {
    None,
    ArchiveReady,
    Indexed,
    Deposited,
    SnapshotSealed,
    Merged,
    Withdrawn,
    FilePublished,
    ProjectionPublished,
    MappingCommitted,
    BatchAdmitted,
    StreamAppended,
    StreamPrefixSaved,
    ReceiptSaved,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Retry {
    ReadAgain,
    RepeatIdentical,
    InspectArchive,
    InspectOutput,
    InspectFrames,
    UseOriginalParent,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct Operation {
    pub archive: ArchiveAccess,
    pub effect: Effect,
    pub retry: Retry,
    pub output: &'static str,
    pub stdout: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Contract {
    base: Operation,
    variant: Option<(&'static str, Operation)>,
}

impl CommandExt for Contract {}

impl Contract {
    pub fn new(archive: ArchiveAccess, effect: Effect, retry: Retry, output: &'static str) -> Self {
        Self {
            base: Operation {
                archive,
                effect,
                retry,
                output,
                stdout: "json",
                raw: None,
                stdin: None,
            },
            variant: None,
        }
    }

    pub fn lines(mut self, input: &'static str) -> Self {
        self.base.stdout = "json_lines";
        self.base.stdin = Some(input);
        self
    }

    pub fn raw(mut self, format: &'static str) -> Self {
        self.base.raw = Some(format);
        self
    }

    pub fn independent(output: &'static str) -> Self {
        Self::new(ArchiveAccess::None, Effect::None, Retry::ReadAgain, output)
    }

    pub fn read(output: &'static str) -> Self {
        Self::new(ArchiveAccess::Read, Effect::None, Retry::ReadAgain, output)
    }

    pub fn write(effect: Effect, output: &'static str) -> Self {
        Self::new(ArchiveAccess::Write, effect, Retry::RepeatIdentical, output)
    }

    pub fn deposit(output: &'static str) -> Self {
        Self::new(
            ArchiveAccess::CreateOrWrite,
            Effect::Deposited,
            Retry::RepeatIdentical,
            output,
        )
    }

    pub fn publish(output: &'static str) -> Self {
        Self::new(
            ArchiveAccess::Read,
            Effect::FilePublished,
            Retry::InspectOutput,
            output,
        )
    }

    pub fn snapshot() -> Self {
        let seal =
            |archive| Self::new(archive, Effect::SnapshotSealed, Retry::InspectArchive, "Id");
        seal(ArchiveAccess::CreateOrWrite).when("continue_tip", seal(ArchiveAccess::Write))
    }

    pub fn when(mut self, flag: &'static str, alternate: Self) -> Self {
        self.variant = Some((flag, alternate.base));
        self
    }
}

#[derive(Clone, Debug)]
struct Requires(&'static str);
impl ArgExt for Requires {}

#[derive(Clone, Debug)]
struct Unless(&'static [&'static str]);
impl ArgExt for Unless {}

/// Clap exposes conflicts via reflection, but not conditional requirements.
pub(super) trait ArgumentRules {
    fn needs(self, id: &'static str) -> Self;
    fn unless(self, ids: &'static [&'static str]) -> Self;
}
impl ArgumentRules for Arg {
    fn needs(self, id: &'static str) -> Self {
        self.requires(id).add(Requires(id))
    }
    fn unless(self, ids: &'static [&'static str]) -> Self {
        self.required_unless_present_any(ids.iter().copied())
            .add(Unless(ids))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub(super) enum FileRole {
    Archive,
    Suite,
    Json { schema: &'static str },
    Bytes,
    WireRecord,
    Member,
    Seed,
    NewFile,
    NewArchive,
    NewSeed,
}
impl ArgExt for FileRole {}

/// Resolve the same conditional contract shown by describe, including flags
/// whose parser default is present without an explicit argument.
pub(super) fn selected(mut cmd: &Command, mut args: &ArgMatches) -> Result<Operation> {
    while let Some((name, child)) = args.subcommand() {
        cmd = cmd
            .find_subcommand(name)
            .context("command missing from parser")?;
        args = child;
    }
    let contract = cmd.get::<Contract>().context("missing command contract")?;
    if let Some((flag, operation)) = contract.variant
        && args.value_source(flag) == Some(ValueSource::CommandLine)
    {
        return Ok(operation);
    }
    Ok(contract.base)
}

pub(super) fn capabilities() -> Value {
    json!({
        "discovery": ["describe"], "module":"cli",
        "report":{"result":"ResultReport","failure":"FailureReport","raw":"--raw"},
        "exits":{"success":0,"failed":1,"invalid_arguments":2},
        "references":{
            "minimum_digits":crate::store::MIN_PREFIX,
            "navigation_digits":crate::store::NAVIGATION_DIGITS,
            "max_candidates":crate::store::MAX_PREFIX_CANDIDATES,
            "max_bytes":crate::store::REFERENCE_BYTES,
            "head":"head_ref","record":"record_ref","tip":"@"
        },
        "max_capture_chunks":crate::payload::MAX_CAPTURE_CHUNKS,
        "max_federation_heads":crate::store::custody::Federation::MAX_HEADS,
        "max_custody_json_bytes":super::custody::JSON_LIMIT,
        "session_request_bytes":session::LINE_LIMIT,
        "max_single_suite_archive_bytes":crate::conformance::MAX_SINGLE_ARCHIVE_BYTES
    })
}

#[derive(Serialize)]
struct ArchiveSelection {
    environment: &'static str,
    absolute_environment_path: bool,
    default: &'static str,
    ambiguous_if_present: &'static str,
}

#[derive(Serialize)]
pub(super) struct CommandTree {
    program: String,
    archive: ArchiveSelection,
    version: String,
    specification_id: Id,
    metadata_defaults: Value,
    shared: BTreeMap<String, ArgumentInfo>,
    commands: Vec<CommandInfo>,
}

#[derive(Serialize)]
struct CommandInfo {
    path: Vec<String>,
    kind: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    children: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
    arguments: Vec<Argument>,
    about: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    when_present: Option<ConditionalOperation>,
}

#[derive(Serialize)]
struct ConditionalOperation {
    argument: String,
    operation: Operation,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Argument {
    Shared(String),
    Local(Box<ArgumentInfo>),
}

#[derive(PartialEq, Serialize)]
#[serde(untagged)]
enum ArgumentType {
    Single(&'static str),
    Pair([&'static str; 2]),
}

const DEFAULT_COUNT: usize = 1;

fn default_count(n: &(impl Copy + Into<Option<usize>>)) -> bool {
    (*n).into() == Some(DEFAULT_COUNT)
}

#[derive(PartialEq, Serialize)]
struct ArgumentInfo {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    position: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    short: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    global: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    required: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    repeatable: bool,
    #[serde(skip_serializing_if = "default_count")]
    min_values: usize,
    #[serde(skip_serializing_if = "default_count")]
    max_values: Option<usize>,
    #[serde(rename = "type")]
    value_type: ArgumentType,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    value_names: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    defaults: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    choices: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    conflicts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    requires: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    required_unless: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<FileRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit_argument: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    independent_limits: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    implicit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requires_single: Option<String>,
}

pub(super) fn describe(root: &mut Command, path: &[String]) -> Result<CommandTree> {
    // Complete the deferred branches of the parser that accepted this request.
    root.build();
    let mut node = &*root;
    for (index, word) in path.iter().enumerate() {
        node = node
            .find_subcommand(word)
            .with_context(|| CommandFailure::UnknownCommandPath {
                path: path[..index].to_vec(),
                command: word.clone(),
                available: children(node),
            })?;
    }
    let shared = root
        .get_arguments()
        .filter(|arg| arg.is_global_set() || matches!(arg.get_action(), ArgAction::Help))
        .map(|arg| Ok((name(arg), argument(root, arg)?)))
        .collect::<Result<_>>()?;
    let mut tree = CommandTree {
        shared,
        specification_id: Id::blob(crate::SPECIFICATION),
        metadata_defaults: json!({
            "command":{"children":[],"aliases":[]},
            "argument":{"position":null,"short":null,"aliases":[],"global":false,"required":false,
                        "repeatable":false,"min_values":DEFAULT_COUNT,"max_values":DEFAULT_COUNT,
                        "value_names":[],"defaults":[],"choices":[],"conflicts":[],
                        "requires":[],"required_unless":[]}
        }),
        archive: ArchiveSelection {
            environment: super::ARCHIVE_ENV,
            absolute_environment_path: true,
            default: super::DEFAULT_ARCHIVE,
            ambiguous_if_present: super::AMBIGUOUS_ARCHIVE,
        },
        program: root.get_name().to_owned(),
        version: root
            .get_version()
            .context("missing CLI version")?
            .to_owned(),
        commands: vec![],
    };
    visit(node, &mut path.to_vec(), &mut tree)?;
    Ok(tree)
}

fn children(cmd: &Command) -> Vec<String> {
    cmd.get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect()
}

fn visit(cmd: &Command, path: &mut Vec<String>, tree: &mut CommandTree) -> Result<()> {
    let children = children(cmd);
    let contract = cmd.get::<Contract>();
    anyhow::ensure!(
        children.is_empty() == contract.is_some(),
        "unclassified command {path:?}"
    );
    let when_present = match contract.and_then(|c| c.variant) {
        Some((flag, operation)) => Some(ConditionalOperation {
            argument: key(cmd, flag)?,
            operation,
        }),
        None => None,
    };
    tree.commands.push(CommandInfo {
        path: path.clone(),
        kind: if children.is_empty() {
            "operation"
        } else {
            "group"
        },
        children,
        arguments: cmd
            .get_arguments()
            .map(|arg| {
                let info = argument(cmd, arg)?;
                Ok(if tree.shared.get(&info.name) == Some(&info) {
                    Argument::Shared(info.name)
                } else {
                    Argument::Local(Box::new(info))
                })
            })
            .collect::<Result<_>>()?,
        aliases: cmd.get_all_aliases().map(str::to_owned).collect(),
        about: cmd.get_about().map(ToString::to_string),
        operation: contract.map(|c| c.base),
        when_present,
    });
    for child in cmd.get_subcommands() {
        path.push(child.get_name().to_owned());
        visit(child, path, tree)?;
        path.pop();
    }
    Ok(())
}

fn name(arg: &Arg) -> String {
    arg.get_long()
        .map(|v| format!("--{v}"))
        .unwrap_or_else(|| arg.get_id().to_string())
}

fn key(cmd: &Command, id: &str) -> Result<String> {
    cmd.get_arguments()
        .find(|arg| arg.get_id().as_str() == id)
        .map(name)
        .context("unknown argument in contract")
}

fn argument(cmd: &Command, arg: &Arg) -> Result<ArgumentInfo> {
    let count = arg.get_num_args().context("missing value count")?;
    let value_type = value_type(arg)?;
    let spelling = name(arg);
    let command = cmd.get_name();
    let unit = matches!(value_type, ArgumentType::Single("u64" | "usize"))
        .then(|| unit(command, &spelling))
        .transpose()?;
    let (minimum, maximum) = bounds(command, &spelling);
    let file = arg.get::<FileRole>().cloned();
    anyhow::ensure!(
        file.is_some()
            == matches!(
                value_type,
                ArgumentType::Single("path") | ArgumentType::Pair(["path", _])
            ),
        "unclassified path {spelling}"
    );
    let stdin = matches!(file, Some(FileRole::Json { .. })).then_some("-");
    let mut limit_argument = None;
    let source = spelling == "source" && matches!(command, "append" | "capture" | "snapshot");
    let maximum_bytes = match file {
        Some(FileRole::Json {
            schema: "Submissions",
        }) => {
            limit_argument = Some(key(cmd, "max_bytes")?);
            None
        }
        Some(FileRole::Json {
            schema: "CustodyManifest" | "CustodySources",
        }) => Some(super::custody::JSON_LIMIT),
        Some(FileRole::Json {
            schema: "SearchQuery",
        }) => Some(crate::store::search::MAX_QUERY_BYTES),
        Some(FileRole::Json { .. } | FileRole::Member | FileRole::WireRecord) => Some(MAX_BYTES),
        Some(FileRole::Bytes) if command == "blob" => Some(MAX_BYTES),
        Some(FileRole::Seed | FileRole::NewSeed) => Some(32),
        _ if source => Some(crate::store::MAX_SOURCE_BYTES),
        _ => None,
    };
    let ids = |ids: &[&str]| {
        ids.iter()
            .map(|id| key(cmd, id))
            .collect::<Result<Vec<_>>>()
    };
    Ok(ArgumentInfo {
        position: arg.get_index(),
        short: arg.get_short().map(|c| format!("-{c}")),
        aliases: arg
            .get_all_aliases()
            .unwrap_or_default()
            .into_iter()
            .map(|n| format!("--{n}"))
            .chain(
                arg.get_all_short_aliases()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|n| format!("-{n}")),
            )
            .collect(),
        global: arg.is_global_set(),
        required: arg.is_required_set(),
        repeatable: matches!(arg.get_action(), ArgAction::Append),
        min_values: count.min_values(),
        max_values: (count.max_values() != usize::MAX).then_some(count.max_values()),
        value_type,
        value_names: arg
            .get_value_names()
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect(),
        defaults: arg
            .get_default_values()
            .iter()
            .map(|v| v.to_string_lossy().into_owned())
            .collect(),
        choices: arg
            .get_possible_values()
            .iter()
            .map(|v| v.get_name().to_owned())
            .collect(),
        conflicts: cmd
            .get_arg_conflicts_with(arg)
            .into_iter()
            .map(name)
            .collect(),
        requires: arg
            .get::<Requires>()
            .map(|r| key(cmd, r.0))
            .transpose()?
            .into_iter()
            .collect(),
        required_unless: ids(arg.get::<Unless>().map_or(&[], |r| r.0))?,
        stdin,
        limit_argument,
        maximum_bytes,
        minimum_bytes: if source
            || matches!(
                (command, spelling.as_str()),
                ("sign", "scope") | ("capture", "media")
            ) {
            Some(1)
        } else if matches!(file, Some(FileRole::Seed | FileRole::NewSeed)) {
            Some(32)
        } else {
            None
        },
        file,
        unit,
        independent_limits: match (command, spelling.as_str()) {
            ("question", "--budget") => vec![
                "records",
                "indexed_candidates",
                "distinct_dependencies",
                "premises_per_walk",
                "relation_operations",
            ],
            ("compute", "--budget") => vec!["dependencies", "interpreter_operations"],
            _ => vec![],
        },
        minimum,
        maximum,
        implicit: implicit(cmd, &spelling),
        requires_single: (command == "merge" && spelling == "--member")
            .then(|| key(cmd, "source"))
            .transpose()?,
        name: spelling,
    })
}

fn bounds(cmd: &str, arg: &str) -> (Option<usize>, Option<usize>) {
    match (cmd, arg) {
        ("review" | "question", "--budget") => {
            let limits = if cmd == "question" {
                crate::evaluation::QuestionView::BUDGET
            } else {
                crate::store::custody::Federation::BUDGET
            };
            (Some(*limits.start()), Some(*limits.end()))
        }
        ("tips" | "history", "--limit") => (Some(1), Some(crate::store::custody::MAX_TIPS)),
        ("range", "length") => (Some(0), Some(crate::store::custody::BATCH_BYTES)),
        ("discover" | "explain", "--budget") => (Some(1), None),
        ("capture", "--chunk-size") => (Some(1), Some(MAX_BYTES)),
        ("compute" | "reassess", "--budget") => {
            (Some(0), Some(crate::evaluation::MAX_EVALUATION_STEPS))
        }
        ("reassess", "--byte-limit") => {
            (Some(0), Some(crate::evaluation::MAX_EVALUATION_BYTE_LIMIT))
        }
        _ => (None, None),
    }
}

// Defaults selected by the operation, after parsing. They are separate from
// literal defaults that clap itself supplies.
fn implicit(command: &Command, arg: &str) -> Option<String> {
    Some(
        match (command.get_name(), arg) {
            (_, "--db") => "working_archive",
            ("snapshot", "--max-bytes") => {
                return Some(crate::store::ArchiveLimits::default().bytes.to_string());
            }
            ("snapshot", "--max-steps") => {
                return Some(crate::store::ArchiveLimits::default().steps.to_string());
            }
            ("snapshot", "source") => "sole_full_tip_source",
            ("question" | "history", "--head") => "sole_working_tip",
            ("replay", "--head") => "local_receipt",
            ("reassess", "--budget" | "--byte-limit" | "--at") => "saved_query",
            ("capture", "--append-at") => "0",
            ("capture", "--access") if command.get_arguments().any(|a| a.get_id() == "stream") => {
                "stream_policy"
            }
            ("capture", "--access") => "target_policy_or_public",
            ("append", "--access") => "embedded_record_or_public",
            ("put", "--profile") => "research_profile",
            ("compute", "--unit") => "reference_scale",
            (_, "--access") => "public",
            _ => return None,
        }
        .into(),
    )
}

fn value_type(arg: &Arg) -> Result<ArgumentType> {
    if !arg.get_action().takes_values() {
        return Ok(ArgumentType::Single("flag"));
    }
    let id = arg.get_value_parser().type_id();
    if id == TypeId::of::<std::ffi::OsString>() && arg.get_id() == "source" {
        return Ok(ArgumentType::Pair(["path", "id"]));
    }
    macro_rules! types {
        ($($ty:ty => $name:literal),+ $(,)?) => {
            $(if id == TypeId::of::<$ty>() { return Ok(ArgumentType::Single($name)); })*
        }
    }
    types!(
        crate::comparison::ComparisonRule=>"string",
        crate::store::search::SearchCursor=>"search_cursor",
        super::HeadRef=>"head_ref",super::RecordRef=>"record_ref",
        Id=>"id",String=>"string",std::path::PathBuf=>"path",u64=>"u64",usize=>"usize",
        PublicKey=>"public_key",Kind=>"kind",crate::store::RecordCursor=>"record_cursor",
    );
    anyhow::bail!("unclassified parser type for {}", arg.get_id())
}

fn unit(command: &str, arg: &str) -> Result<&'static str> {
    Ok(match (command, arg) {
        (_, "--chunk-size" | "--append-at" | "offset" | "length" | "--byte-limit" | "--bytes") => {
            "bytes"
        }
        (_, s) if s.ends_with("-bytes") => "bytes",
        (_, "--depth") => "levels",
        (_, "--max-total-steps" | "--max-steps") => "steps",
        ("discover", "--budget") => "records",
        (_, "--budget") => "steps",
        ("tips" | "history", "--limit") => "heads",
        ("reassess", "--at") => "policy_time",
        _ => anyhow::bail!("unclassified numeric argument {arg}"),
    })
}
