//! A correction can exclude evidence only under a separately authorized,
//! well-typed comparison. The first operand is always the correction.
use super::{Engine, Problem::*, Value, check_record};
use crate::prelude::*;
use crate::{evaluation::EvidenceView, store::ReadBudget};
use serde_json::Value as Json;
use std::cell::RefCell;

json_object! {
    pub(crate) struct Scope {
        pub profile: Id,
        #[serde(deserialize_with = "unique_json::value")]
        pub selector: Json,
    }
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

/// A single comparison bound to the receiver's view. Every use shares its
/// program budget and, for byte selectors, the verified windows at this cut.
type Comparison<'a> = dyn FnMut(Id, &Json, &Document) -> Result<bool> + 'a;
pub(crate) struct SelectorRule<'a>(RefCell<Box<Comparison<'a>>>);

impl Engine<'_> {
    /// Comparing two recomputed results requires the same independent
    /// authorization as comparing the portions of a source used as evidence.
    pub(super) fn selector(&mut self, method: Id) -> Result<std::rc::Rc<super::program::Program>> {
        ensure!(self.grants.selectors.contains(&method), Unadmitted(method));
        let rule = self.function(method, 0)?;
        rule.signature.parameters_for(None)?;
        Ok(rule)
    }
}

impl<'a> SelectorRule<'a> {
    pub fn bind(
        view: EvidenceView<'a, '_>,
        policy: &Document,
        notice: &'a Document,
        scope: &Scope,
        mut bytes: ReadBudget,
        budget: usize,
    ) -> Result<Self> {
        let method = scope.profile;
        let mut engine = Engine::new(
            &view.inventory.documents,
            super::Grants::read(policy)?,
            notice,
            budget,
        );
        let definition = engine.selector(method)?;
        let parameters = definition.signature.parameters.as_slice();
        let compare: Box<Comparison<'a>> = match *parameters {
            [(_, kind), (_, other)] if kind == other => {
                let correction = engine.reported(kind, &scope.selector, 0)?;
                Box::new(move |_, usage, doc| {
                    // A declared locator cannot override bytes the decoder actually read.
                    check_record(!doc.has_source_window(engine.docs))?;
                    let value = engine.reported(kind, usage, 0)?;
                    engine
                        .invoke(&definition, &[correction.clone(), value], 0)?
                        .truth()
                })
            }
            [(_, kind), (_, index), (_, end)] if index == end => {
                engine.types[&index].dimensionless()?;
                let source = notice.one("source-version")?;
                if source.is_record() {
                    engine.document(source)?.payload_header()?;
                }
                let correction = engine.reported(kind, &scope.selector, 0)?;
                let mut checked = BTreeMap::new();
                Box::new(move |id, usage, doc| {
                    check_record(
                        doc.kind == super::Kind::Occurrence
                            && usage.is_null()
                            && doc.has_source_window(engine.docs),
                    )?;
                    // A field alone cannot attest to a read. Recompute at the exact
                    // horizon even when an indexed query omits its operands.
                    let [start, end] = checked
                        .entry(id)
                        .or_insert_with(|| {
                            super::with_datum(
                                view.horizon,
                                || Ok(engine.grants.clone()),
                                id,
                                None,
                                budget,
                                &mut bytes,
                                |check, _| {
                                    let trace = check.trace;
                                    check_record(trace.sources.contains(&(id, source)))?;
                                    Ok(trace.source_reads.get(&id).context(Invalid)?.byte_range)
                                },
                            )
                            .ok()
                        })
                        .context(Invalid)?;
                    // Both offsets are dimensionless integers, charged like any two literals.
                    let mut offset = |n: usize| -> Result<_> {
                        engine.charge(0)?;
                        Ok(Value::normalized(
                            index,
                            super::Fraction::integer(n as i128),
                        ))
                    };
                    let args = [correction.clone(), offset(start)?, offset(end)?];
                    engine.invoke(&definition, &args, 0)?.truth()
                })
            }
            _ => bail!(Incompatible),
        };
        Ok(Self(RefCell::new(compare)))
    }

    pub fn overlaps(&self, id: Id, usage: &Json, doc: &Document) -> Result<bool> {
        self.0.borrow_mut()(id, usage, doc)
    }
}
