//! Only values reproduced during the current verification can cross a cut.
//! Part IDs name ordinary method derivations. The plan fixes the final root
//! and cumulative limits before any of the independent partial runs.
use super::{
    Calculation, Engine, Grants, MAX_ITEMS, MachineUse, Problem::*, Requirements, WasmUse,
};
use crate::{
    evaluation::{MAX_EVALUATION_BYTE_LIMIT, MAX_EVALUATION_STEPS},
    investigation::{Pending, ResearchEvent, ResearchResult, ResearchStep},
    prelude::*,
    store::{InventoryReader, ReadBudget},
};

#[derive(Default)]
pub(crate) struct Checkpoints(BTreeMap<Id, (Requirements, usize, usize)>);

/// Direct method inputs form the cut. Other data (observations, structures,
/// authorized mappings and audits) keep the ordinary datum semantics.
fn children(docs: &Documents, part: Id) -> Result<IdSet> {
    let doc = docs.get(&part).context(Invalid)?;
    ensure!(
        doc.kind == Kind::Derivation && doc.has_role("method"),
        Invalid
    );
    Ok(doc
        .roles("input")
        .filter(|id| {
            docs.get(id)
                .is_some_and(|d| d.kind == Kind::Derivation && d.has_role("method"))
        })
        .collect())
}

impl Checkpoints {
    pub(crate) fn compute(
        &mut self,
        docs: &Documents,
        (view, bytes): (&InventoryReader<'_>, &mut ReadBudget),
        (recipient, issuer): (&Document, &Document),
        (plan, part, contributions): (Id, Id, &IdSet),
        history: &[ResearchEvent],
        budget: usize,
    ) -> Result<(ResearchResult, usize)> {
        let contract = docs.get(&plan).context(Invalid)?;
        let target = docs.get(&part).context(Invalid)?;
        let root = contract.unqualified("calculation")?.context(Invalid)?;
        let operations: usize = contract.field("operations").context(Invalid)?;
        let byte_limit: usize = contract.field("read_bytes").context(Invalid)?;
        ensure!(
            contract.kind == Kind::Plan && target.same_context(contract),
            Invalid
        );
        ensure!(
            operations <= MAX_EVALUATION_STEPS && byte_limit <= MAX_EVALUATION_BYTE_LIMIT,
            Limit
        );
        let mut pending = vec![root];
        let mut seen = IdSet::new();
        while let Some(id) = pending.pop() {
            if seen.insert(id) {
                ensure!(seen.len() <= MAX_ITEMS, Limit);
                pending.extend(children(docs, id)?);
            }
        }
        ensure!(seen.contains(&part), Invalid);
        let mut missing = children(docs, part)?;
        let mut engine = Engine::new(docs, Grants::read(recipient)?, target, operations);
        let author = Grants::read(issuer)?;
        engine.trace.result_nodes = Some(0);
        let mut consumed = 0usize;
        for previous in history {
            let (
                ResearchStep::Compute {
                    plan: earlier,
                    part: input,
                    ..
                },
                ResearchResult::Computed {
                    calculation,
                    read_bytes,
                    ..
                },
            ) = (&previous.request, &previous.finding)
            else {
                bail!(Invalid)
            };
            ensure!(*earlier == plan, Invalid);
            let (requirements, steps, nodes) = self.0.get(input).context(Invalid)?;
            ensure!(
                calculation.granted_by(&author, docs, requirements.limits),
                Invalid
            );
            if contributions.contains(&previous.id) {
                ensure!(missing.remove(input), SelectionMismatch);
                engine
                    .operands
                    .insert(*input, Some(calculation.value.clone()));
                engine.trace.include_cost(calculation)?;
                engine.operation_limit = engine.operation_limit.min(*steps);
                engine.result_limit = engine.result_limit.min(*nodes);
                consumed = consumed.checked_add(*read_bytes).context(Budget)?;
            }
        }
        ensure!(missing.is_empty(), Pending);
        let spent = engine.trace.operations;
        engine.budget = engine
            .budget
            .min(engine.operation_limit)
            .min(spent + budget);
        ensure!(spent <= engine.budget, Budget);
        ensure!(
            engine.trace.result_nodes.unwrap_or(0) <= engine.result_limit,
            Limit
        );
        let allowance = byte_limit
            .checked_sub(consumed)
            .context(Budget)?
            .min(bytes.remaining());
        let mut reads = ReadBudget::new(allowance);
        let mut reader = (view, &mut reads);
        let mut engine = engine.reading(&mut reader);
        let value = engine.data(part, 0)?;
        ensure!(value.closed(), Pending);
        let limits = (engine.operation_limit, engine.result_limit);
        let mut nodes = super::MAX_RESULT_NODES;
        let (calculation, required) = engine.finish_bounded(value, &mut nodes)?;
        ensure!(
            calculation.granted_by(&author, docs, required.limits),
            Invalid
        );
        ensure!(
            self.0
                .insert(part, (required, limits.0, limits.1))
                .is_none(),
            SelectionMismatch
        );
        let read = allowance - reads.remaining();
        bytes.charge(read)?;
        let used = calculation.operations - spent;
        Ok((
            ResearchResult::Computed {
                calculation: Box::new(calculation),
                read_bytes: consumed + read,
                complete: part == root,
            },
            used,
        ))
    }
}

impl Calculation {
    /// Carry forward only meters. Evidence, admissions and source checks
    /// stay with the step that produced them, available in the event list.
    fn include_cost(&mut self, input: &Self) -> Result<()> {
        self.operations = self
            .operations
            .checked_add(input.operations)
            .context(Budget)?;
        let nodes = self.result_nodes.as_mut().context(Invalid)?;
        *nodes = nodes
            .checked_add(input.result_nodes.context(Invalid)?)
            .context(Limit)?;
        for (&id, m) in &input.machines {
            let total = self.machines.entry(id).or_insert(MachineUse {
                limit: m.limit,
                calls: 0,
                transitions: 0,
            });
            total.transitions += m.transitions;
            ensure!(total.transitions <= total.limit, MachineLimit(id));
            total.calls += m.calls;
        }
        for (&id, w) in &input.wasm {
            let total = self.wasm.entry(id).or_insert(WasmUse {
                limit: w.limit,
                calls: 0,
                fuel: 0,
                peak_pages: 0,
            });
            total.fuel += w.fuel;
            ensure!(total.fuel <= total.limit.fuel, ModuleLimit(id));
            total.calls += w.calls;
            total.peak_pages = total.peak_pages.max(w.peak_pages);
        }
        Ok(())
    }
}
