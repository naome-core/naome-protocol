//! A correction can exclude evidence only under a separately authorized,
//! well-typed comparison. The first operand is always the correction.
use super::{Document, Engine, Id, Inputs, Problem::*, Value};
use crate::{evaluation::EvidenceView, store::ReadBudget};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value as Json;
use std::{cell::RefCell, collections::BTreeMap};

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
    usage: Usage<'a>,
    correction: Value,
}

type Replay<'a> = dyn FnMut(Id) -> Result<[usize; 2]> + 'a;

enum Usage<'a> {
    Declared(Id),
    Bytes {
        index: Id,
        verify: RefCell<Box<Replay<'a>>>,
    },
}

impl<'a> SelectorRule<'a> {
    pub fn bind(
        view: EvidenceView<'a, '_>,
        policy: &Document,
        notice: &'a Document,
        method: Id,
        correction: &Json,
        mut bytes: ReadBudget,
        budget: usize,
    ) -> Result<Self> {
        let mut engine = Engine::new(
            Inputs {
                docs: &view.inventory.documents,
                reader: None,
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
                let source = notice.one("source-version")?;
                if source.is_record() {
                    engine.document(source)?.payload_header()?;
                }
                // A field on an arbitrary record cannot attest to a read.
                // Recheck the occurrence at this exact cut, including on an
                // indexed impact query whose backlinks omit its operands.
                let policy = policy.clone();
                let mut checked = BTreeMap::new();
                let verify = move |id| {
                    let result = checked.entry(id).or_insert_with(|| {
                        let docs =
                            super::load_inputs(view.horizon, &[id], budget, &mut bytes).ok()?;
                        let target = docs.get(&id)?;
                        let mut reader = (view.horizon, &mut bytes);
                        let mut check = Engine::new(
                            Inputs {
                                docs: &docs,
                                reader: Some(&mut reader),
                            },
                            &policy,
                            target,
                            budget,
                        )
                        .ok()?;
                        check.data(id, 0).ok()?;
                        check
                            .sources
                            .contains(&(id, source))
                            .then_some(check.source_reads.get(&id)?.byte_range)
                    });
                    result.context(Invalid)
                };
                (
                    *kind,
                    Usage::Bytes {
                        index: *start,
                        verify: RefCell::new(Box::new(verify)),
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

    pub fn overlaps(&self, id: Id, usage: &Json, doc: &Document) -> Result<bool> {
        let mut engine = self.engine.borrow_mut();
        let mut args = vec![self.correction.clone()];
        match &self.usage {
            Usage::Declared(kind) => {
                // A second, independently declared region cannot establish
                // that a correction misses the bytes the decoder actually read.
                ensure!(!doc.fields.contains_key("byte_range"), Invalid);
                args.push(engine.reported(*kind, usage, 0)?);
            }
            Usage::Bytes { index, verify } => {
                ensure!(
                    doc.kind == super::Kind::Occurrence
                        && usage.is_null()
                        && doc.fields.contains_key("byte_range"),
                    Invalid
                );
                let [start, end] = verify.borrow_mut()(id)?;
                for offset in [start, end] {
                    args.push(engine.reported(*index, &serde_json::json!([offset, 1]), 0)?);
                }
            }
        }
        engine.call(self.method, &args, 0)?.truth()
    }
}
