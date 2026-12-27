//! Interpret checked arguments as an additional measurement or as a typed judgment.
//! Fact labels come from the current assessment, never from a supplied transcript.
use super::{
    Calculation, Document, Engine, Id, Inputs, Kind, MAX_ITEMS, Members, Problem::*, Type, Value,
    label,
};
use crate::evaluation::{ArgumentEvidence, Receipt, ReceiptBranch, Standing};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// A policy-specific conclusion with its resolved inputs and calculation.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Synthesis {
    pub derivation: Id,
    pub facts: BTreeMap<String, String>,
    /// Ordered projections over all selected arguments, by parameter name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub series: BTreeMap<String, Id>,
    pub calculation: Calculation,
}

crate::profile::unique_json::exact_enum! {
    /// When the policy requests a typed judgment, no four-state result is substituted
    /// if a premise, an argument or the judgment itself cannot be checked.
    #[derive(Debug, PartialEq, Eq)]
    #[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Judgment {
        Open { derivation: Id },
        Issued(Box<Synthesis>),
    }
}

impl Judgment {
    pub fn issued(&self) -> Option<&Synthesis> {
        match self {
            Self::Issued(value) => Some(value),
            Self::Open { .. } => None,
        }
    }

    pub fn derivation(&self) -> Id {
        match self {
            Self::Issued(value) => value.derivation,
            Self::Open { derivation } => *derivation,
        }
    }
}

impl ArgumentEvidence {
    fn calculation<'a>(&self, receipt: &'a Receipt) -> Option<&'a Calculation> {
        self.branches_in(receipt)
            .ok()?
            .iter()
            .find_map(|branch| match branch {
                ReceiptBranch::Calculation { calculation } => Some(calculation.as_ref()),
                _ => None,
            })
    }

    fn source_bytes(&self, receipt: &Receipt) -> &'static str {
        match self.calculation(receipt) {
            _ if self.sources.is_empty() => "unknown",
            Some(c) if c.matched_source_bytes.len() == self.sources.len() => "all",
            Some(c) if !c.matched_source_bytes.is_empty() => "partial",
            _ => "unchecked",
        }
    }

    fn source_handling(&self, receipt: &Receipt) -> &'static str {
        let Some(calculation) = self.calculation(receipt) else {
            return "unknown";
        };
        let mut methods = self.sources.iter().map(|source| {
            if calculation.matched_source_bytes.contains(&source.record) {
                return "exact";
            }
            match calculation.source_reads.get(&source.record) {
                Some(read) if read.interpreter.is_some() => "interpreted",
                Some(read) if read.byte_range != [0, read.total_bytes] => "excerpt",
                // An audit of a reported scalar can read the original blob
                // without the value itself being a literal copy of the bytes.
                _ => "reported",
            }
        });
        let Some(first) = methods.next() else {
            return "unknown";
        };
        if methods.all(|method| method == first) {
            first
        } else {
            "mixed"
        }
    }
}

fn yes(test: bool) -> &'static str {
    if test { "yes" } else { "no" }
}

/// A calculation can precede a failed source check. Keep its transcript
/// visible to diagnostic programs, but never project it as a checked value.
#[derive(Clone, Copy)]
struct Selection<'a> {
    receipt: &'a Receipt,
    checked: &'a BTreeSet<Id>,
}

fn project<'a>(
    selection: Selection<'_>,
    sources: &BTreeMap<Id, BTreeSet<Id>>,
    operator: &str,
    a: &'a ArgumentEvidence,
    b: Option<&ArgumentEvidence>,
) -> Result<&'a str> {
    let receipt = selection.receipt;
    Ok(match (operator, b) {
        ("checked", None) => yes(selection.checked.contains(&a.argument)),
        ("standing", None) => a.result.context(Invalid)?.as_str(),
        ("conditional", None) => a.conditional_result.map(Standing::as_str).unwrap_or("none"),
        ("method", None) => a.method.as_deref().context(Invalid)?,
        ("source_bytes", None) => a.source_bytes(receipt),
        ("source_handling", None) => a.source_handling(receipt),
        ("execution" | "audit", None) => match a.calculation(receipt) {
            Some(c) if !a.sources.is_empty() => {
                let count = if operator == "audit" {
                    c.audits.len()
                } else {
                    c.executions.len()
                };
                match count {
                    0 => "unchecked",
                    n if n == a.sources.len() => "all",
                    _ => "partial",
                }
            }
            _ => "unknown",
        },
        ("cited", None) => yes(!a.sources.is_empty()),
        ("shared_source" | "same_citations", Some(b)) => {
            if a.sources.is_empty() || b.sources.is_empty() {
                "unknown"
            } else if operator == "same_citations" {
                yes(a.sources == b.sources)
            } else {
                // Source identity ignores the citing record only for this operator.
                yes(!sources[&a.argument].is_disjoint(&sources[&b.argument]))
            }
        }
        ("same_assumptions" | "shared_assumption" | "shared_derivation", Some(b)) => {
            let (Some(left), Some(right)) = (a.calculation(receipt), b.calculation(receipt)) else {
                return Ok("unknown");
            };
            match operator {
                "same_assumptions" => yes(left.assumptions == right.assumptions),
                "shared_derivation" => yes(left
                    .derivations
                    .keys()
                    .any(|id| right.derivations.contains_key(id))),
                _ => yes(!left.assumptions.is_disjoint(&right.assumptions)),
            }
        }
        _ => bail!(Invalid),
    })
}

impl Engine<'_> {
    /// Project the actual checked result or its evidence, without passing a
    /// caller-supplied estimate through a nominal standing.
    fn argument_value(
        &mut self,
        selection: Selection<'_>,
        proof: &ArgumentEvidence,
        operator: &str,
        schema: Id,
    ) -> Result<Value> {
        let receipt = selection.receipt;
        let checked = selection.checked.contains(&proof.argument);
        if operator == "value" {
            ensure!(checked, UncheckedArgument(proof.argument));
            let value = &proof.calculation(receipt).context(SelectionMismatch)?.value;
            ensure!(value.closed() && value.kind() == Some(schema), Incompatible);
            self.spend(1)?;
            return Ok(value.clone());
        }
        if operator == "evidence" {
            let checks = receipt.checks.get(proof.checks.clone()).context(Invalid)?;
            let branches = proof.branches_in(receipt)?;
            // These slices belong to this argument. Offsets into the full
            // receipt would reveal the order in which the caller listed proofs.
            let mut argument = serde_json::to_value(proof)?;
            argument["checks"] = json!(0..checks.len());
            argument["branches"] = json!(0..branches.len());
            return self.json_input(
                schema,
                json!({
                    "claim": self.target.fields,
                    "checked": checked,
                    "argument": argument,
                    "checks": checks,
                    "branches": branches
                }),
            );
        }
        let tag = project(selection, &BTreeMap::new(), operator, proof, None)?;
        self.literal(schema, &json!([tag]))
    }

    /// Recover a typed intermediate computed in this very assessment.
    /// A similarly named value or an unrelated derivation is insufficient.
    fn measure(
        &mut self,
        selection: Selection<'_>,
        argument: &ArgumentEvidence,
        id: Id,
        kind: Id,
    ) -> Result<Value> {
        ensure!(
            selection.checked.contains(&argument.argument),
            UncheckedArgument(argument.argument)
        );
        let value = argument
            .calculation(selection.receipt)
            .and_then(|c| c.derivations.get(&id))
            .context(SelectionMismatch)?;
        ensure!(self.document(id)?.same_context(self.target), OutsideScope);
        ensure!(value.kind() == Some(kind) && value.closed(), Incompatible);
        self.spend(1)?;
        Ok(value.clone())
    }

    fn series(
        &mut self,
        record: Id,
        schema: Id,
        selection: Selection<'_>,
        arguments: &BTreeMap<&str, &ArgumentEvidence>,
    ) -> Result<Value> {
        let Type::Sequence(item) = *self.types[&schema] else {
            bail!(Incompatible)
        };
        let doc = self.document(record)?;
        ensure!(
            doc.kind == Kind::Derivation && doc.fields.len() == 1,
            Invalid
        );
        ensure!(doc.same_context(self.target), OutsideScope);
        let operator = doc.text_field("fact").context(Invalid)?;
        let mut links = self.study_bindings(doc)?;
        let mut values = Vec::with_capacity(arguments.len());
        self.spend(arguments.len())?;
        for (&name, &argument) in arguments {
            let value = if operator == "derived" {
                self.measure(selection, argument, links.named("measure", name)?, item)?
            } else {
                self.argument_value(selection, argument, operator, item)?
            };
            values.push(value);
        }
        links.finish()?;
        Ok(self.group_value(schema, record, Members::Items(values.into())))
    }
}

/// Bind every selected argument once by name. Reversing query order cannot
/// silently change which argument is assigned to a program parameter.
pub(crate) fn synthesize<'a>(
    inputs: Inputs<'a>,
    policy: &Document,
    claim: &'a Document,
    derivation: Id,
    receipt: &Receipt,
    checked: &BTreeSet<Id>,
    budget: usize,
) -> Result<Synthesis> {
    let assessed = Selection { receipt, checked };
    let mut engine = Engine::new(inputs, policy, claim, budget)?;
    let document = engine.document(derivation)?;
    let all = document.fields.contains_key("all_arguments");
    ensure!(
        document.kind == Kind::Derivation
            && document.fields.len() == 1 + usize::from(all)
            && (!all || document.field::<bool>("all_arguments").context(Invalid)?),
        Invalid
    );
    ensure!(document.same_context(claim), OutsideScope);
    let mut facts: BTreeMap<&str, Vec<&str>> = document.field("facts").context(Invalid)?;
    let mut links = engine.study_bindings(document)?;
    let method = links.one("method")?;
    let mut selected = links.take("argument");
    let mut inputs = links.take("input");
    let mut series = links.take("series");
    let mut measures = links.take("measure");
    links.finish()?;
    // A reusable procedure can bind the full query in canonical ID order.
    // The query and the derivation together commit to exactly this input series.
    let names: Vec<_>;
    if all {
        ensure!(
            selected.is_empty() && facts.is_empty() && !series.is_empty(),
            Invalid
        );
        names = receipt
            .argument_evidence
            .iter()
            .map(|arg| arg.argument.to_string())
            .collect();
        for (alias, proof) in names.iter().zip(&receipt.argument_evidence) {
            selected.insert(alias, proof.argument);
        }
    }
    ensure!(
        (1..=engine.grants.limits.arity).contains(&(facts.len() + series.len())),
        Invalid
    );
    ensure!(selected.len() <= MAX_ITEMS, Limit);
    ensure!(
        !selected.is_empty() && selected.len() == receipt.argument_evidence.len(),
        SelectionMismatch
    );
    let mut proofs: BTreeMap<_, _> = receipt
        .argument_evidence
        .iter()
        .map(|p| (p.argument, p))
        .collect();
    let mut evidence = BTreeMap::new();
    for (name, id) in selected {
        ensure!(label(name), Invalid);
        let proof = proofs.remove(&id).context(SelectionMismatch)?;
        engine.spend(1 + proof.sources.len() + proof.branches.len())?;
        if let Some(c) = proof.calculation(receipt) {
            engine
                .spend(c.assumptions.len() + c.matched_source_bytes.len() + c.derivations.len())?;
        }
        evidence.insert(name, proof);
    }
    let definition = engine.definition(method, 0)?;
    let program = definition.function()?;
    let mut args = Vec::new();
    // This index also tracks which selected arguments the program actually uses.
    let mut sources = BTreeMap::new();
    let mut resolved = BTreeMap::new();
    let mut projections = BTreeMap::new();
    for (name, kind) in &program.signature.parameters {
        if let Some(record) = series.remove(name.as_str()) {
            args.push(engine.series(record, *kind, assessed, &evidence)?);
            projections.insert(name.clone(), record);
            continue;
        }
        let Some(selection) = facts.remove(name.as_str()) else {
            let input = inputs.remove(name.as_str()).context(Invalid)?;
            args.push(engine.data(input, 1)?);
            continue;
        };
        ensure!(matches!(selection.len(), 2 | 3), Invalid);
        let mut read = |key: &str| -> Result<_> {
            let &proof = evidence.get(key).context(Invalid)?;
            sources
                .entry(proof.argument)
                .or_insert_with(|| proof.sources.iter().map(|s| s.source).collect());
            Ok(proof)
        };
        let a = read(selection[1])?;
        if let [op @ ("value" | "evidence"), _] = selection.as_slice() {
            args.push(engine.argument_value(assessed, a, op, *kind)?);
            resolved.insert(name.clone(), a.argument.to_string());
            continue;
        }
        if let ["derived", _, metric] = selection.as_slice() {
            let id = measures.remove(*metric).context(Invalid)?;
            args.push(engine.measure(assessed, a, id, *kind)?);
            resolved.insert(name.clone(), id.to_string());
            continue;
        }
        let b = selection.get(2).copied().map(read).transpose()?;
        let tag = project(assessed, &sources, selection[0], a, b)?;
        args.push(engine.literal(*kind, &json!([tag]))?);
        resolved.insert(name.clone(), tag.to_owned());
    }
    ensure!(
        !projections.is_empty() || sources.len() == evidence.len(),
        SelectionMismatch
    );
    ensure!(
        inputs.is_empty() && facts.is_empty() && measures.is_empty() && series.is_empty(),
        Invalid
    );
    let value = engine.run(program, &args, 0, None)?;
    Ok(Synthesis {
        derivation,
        facts: resolved,
        series: projections,
        calculation: engine.finish(value)?,
    })
}
