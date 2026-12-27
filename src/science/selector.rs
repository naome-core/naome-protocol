//! A correction can exclude evidence only under a separately authorized,
//! well-typed comparison. The first operand is always the correction.
use super::{Document, Documents, Engine, Id, Inputs, Problem::*, Value};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value as Json;
use std::cell::RefCell;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub profile: Id,
    #[serde(deserialize_with = "crate::profile::unique_json::value")]
    pub selector: Json,
}

impl Scope {
    pub fn bound(&self, owner: &Document, readable: impl FnOnce(Id) -> bool) -> bool {
        self.profile.is_record()
            && owner.inputs.iter().any(|e| {
                e.role == "selector-profile" && e.qualifier.is_empty() && e.target == self.profile
            })
            && readable(self.profile)
    }
}

pub(super) fn cites_profile(qualifier: &str, profile: Id) -> bool {
    serde_json::from_str::<Scope>(qualifier).is_ok_and(|scope| scope.profile == profile)
}

pub(crate) struct SelectorRule<'a> {
    engine: RefCell<Engine<'a>>,
    method: Id,
    usage: Usage,
    correction: Value,
}

enum Usage {
    Declared(Id),
    Bytes { index: Id, length: usize },
}

impl<'a> SelectorRule<'a> {
    pub fn bind(
        docs: &'a Documents,
        policy: &Document,
        notice: &'a Document,
        method: Id,
        correction: &Json,
        source_bytes: Option<usize>,
        budget: usize,
    ) -> Result<Self> {
        let mut engine = Engine::new(
            Inputs {
                docs,
                read_blob: None,
            },
            policy,
            notice,
            budget,
        )?;
        ensure!(
            engine.grants.selectors.contains(&method),
            Unadmitted(method)
        );
        let definition = engine.definition(method, 0)?;
        let program = definition.function()?;
        let parameters = program.signature.parameters_for(None)?;
        let (kind, usage) = match parameters {
            [(_, kind), (_, other)] if kind == other => (*kind, Usage::Declared(*kind)),
            [(_, kind), (_, start), (_, end)] if start == end => {
                engine.dimensionless(*start)?;
                (
                    *kind,
                    Usage::Bytes {
                        index: *start,
                        length: source_bytes.context(Invalid)?,
                    },
                )
            }
            _ => bail!(Incompatible),
        };
        let correction = engine.reported(kind, correction, 0)?;
        Ok(Self {
            engine: RefCell::new(engine),
            method,
            usage,
            correction,
        })
    }

    pub fn overlaps(&self, usage: &Json, range: Option<&Json>) -> Result<bool> {
        let mut engine = self.engine.borrow_mut();
        let mut args = vec![self.correction.clone()];
        match self.usage {
            Usage::Declared(kind) => {
                // A second, independently declared region cannot establish
                // that a correction misses the bytes the decoder actually read.
                ensure!(range.is_none(), Invalid);
                args.push(engine.reported(kind, usage, 0)?);
            }
            Usage::Bytes { index, length } => {
                ensure!(usage.is_null(), Invalid);
                let [start, end] =
                    <[usize; 2]>::deserialize(range.context(Invalid)?).context(Invalid)?;
                ensure!(start < end && end <= length, Invalid);
                for offset in [start, end] {
                    args.push(engine.reported(index, &serde_json::json!([offset, 1]), 0)?);
                }
            }
        }
        engine.call(self.method, &args, 0)?.truth()
    }
}
