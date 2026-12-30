//! Interpret checked arguments as an additional measurement or as a typed judgment.
//! Fact labels come from the current assessment, never from a supplied transcript.
use super::{
    Calculation, Engine, MAX_ITEMS, Problem::*, Type, Value, check_record, check_type, label,
};
use crate::evaluation::{ArgumentEvidence, ArgumentView, Receipt, ReceiptBranch};
use crate::prelude::*;
use std::borrow::Cow;

json_object! {
    /// A policy-specific conclusion with its resolved inputs and calculation.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Synthesis {
        pub derivation: Id,
        /// A declared condition is itself a checked argument of the method.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub condition: Option<Id>,
        /// Only a named comparison has two bindings to already issued readings.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub readings: BTreeMap<String, Id>,
        #[serde(deserialize_with = "unique_json::named")]
        pub facts: BTreeMap<String, String>,
        /// Ordered projections over all selected arguments, by parameter name.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "unique_json::named")]
        pub series: BTreeMap<String, Id>,
        pub calculation: Calculation,
    }
}

exact_enum! {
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

#[derive(Clone, Copy, Deserialize, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub(crate) enum Unary {
    Standing,
    Conditional,
    Score,
    Method,
    Checked,
    SourceBytes,
    SourceHandling,
    Execution,
    Audit,
    Cited,
    Value,
    Evidence,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "snake_case")]
pub(crate) enum Binary {
    SharedSource,
    SameCitations,
    SharedDerivation,
    SameAssumptions,
    SharedAssumption,
}

fn operator<'a, T: Deserialize<'a>>(name: &'a str) -> Result<T> {
    T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
        .context(Invalid)
}

fn yes(test: bool) -> &'static str {
    if test { "yes" } else { "no" }
}

/// A calculation can precede a failed source check. Keep its transcript
/// visible to diagnostic programs, but never project it as a checked value.
struct Selected<'a> {
    view: ArgumentView<'a>,
    calculation: Option<&'a Calculation>,
    checked: bool,
    sources: std::cell::OnceCell<IdSet>,
}

enum Fact<'a> {
    Label(&'a str),
    Calculated(Option<Id>),
    Evidence,
}

impl<'a> Selected<'a> {
    fn source_ids(&self) -> &IdSet {
        self.sources
            .get_or_init(|| self.view.proof.sources.iter().map(|s| s.source).collect())
    }

    fn compare(&self, op: Binary, other: &Self) -> &'static str {
        use Binary::*;
        let left = &self.view.proof.sources;
        let right = &other.view.proof.sources;
        let missing = left.is_empty() || right.is_empty();
        match (op, self.calculation, other.calculation) {
            (SharedSource | SameCitations, _, _) if missing => "unknown",
            (SharedSource, _, _) => yes(!self.source_ids().is_disjoint(other.source_ids())),
            (SameCitations, _, _) => yes(left == right),
            (_, None, _) | (_, _, None) => "unknown",
            (SameAssumptions, Some(a), Some(b)) => yes(a.assumptions == b.assumptions),
            (SharedAssumption, Some(a), Some(b)) => yes(!a.assumptions.is_disjoint(&b.assumptions)),
            (SharedDerivation, Some(a), Some(b)) => yes(a
                .derivations
                .keys()
                .any(|id| b.derivations.contains_key(id))),
        }
    }

    fn source_handling(&self) -> &'static str {
        let Some(calculation) = self.calculation else {
            return "unknown";
        };
        let methods = self.view.proof.sources.iter().map(|source| {
            if calculation.matched_source_bytes.contains(&source.record) {
                return "exact";
            }
            match calculation.source_reads.get(&source.record) {
                Some(read) if read.interpreter.is_some() => "interpreted",
                Some(read) if read.byte_range != [0, read.total_bytes] => "excerpt",
                // Reading the original during an audit does not make the reported scalar a copy.
                _ => "reported",
            }
        });
        methods
            .reduce(|a, b| if a == b { a } else { "mixed" })
            .unwrap_or("unknown")
    }

    fn unary(&self, op: Unary) -> Result<Fact<'a>> {
        use Unary::*;
        let a = self.view.proof;
        Ok(Fact::Label(match op {
            Value => return Ok(Fact::Calculated(None)),
            Evidence => return Ok(Fact::Evidence),
            Checked => yes(self.checked),
            Score => {
                ensure!(self.checked, UncheckedArgument(a.argument));
                self.view.score().as_str()
            }
            Standing => a.result.map_or("no_standing", |side| side.as_str()),
            Conditional => a.conditional_result.map(|s| s.as_str()).unwrap_or("none"),
            Method => a.method.as_deref().context(Invalid)?,
            Cited => yes(!a.sources.is_empty()),
            SourceHandling => self.source_handling(),
            SourceBytes | Execution | Audit => {
                let count = self.calculation.map(|c| match op {
                    Execution => c.executions.len(),
                    Audit => c.audits.len(),
                    _ => c.matched_source_bytes.len(),
                });
                match count {
                    _ if a.sources.is_empty() => "unknown",
                    None if !matches!(op, SourceBytes) => "unknown",
                    None | Some(0) => "unchecked",
                    Some(n) if n == a.sources.len() => "all",
                    _ => "partial",
                }
            }
        }))
    }
}

impl Engine<'_> {
    fn project(&mut self, argument: &Selected<'_>, fact: Fact<'_>, schema: Id) -> Result<Value> {
        let ArgumentView {
            proof,
            checks,
            branches,
        } = argument.view;
        match fact {
            Fact::Label(tag) => match &self.types[&schema] {
                Type::Datatype(_) => self.literal(schema, &json!([tag])),
                Type::Vocabulary(_) | Type::Text { .. } | Type::Json => {
                    self.literal(schema, &json!(tag))
                }
                _ => bail!(Incompatible),
            },
            Fact::Calculated(metric) => {
                ensure!(argument.checked, UncheckedArgument(proof.argument));
                let calculation = argument.calculation.context(SelectionMismatch)?;
                let value = if let Some(id) = metric {
                    let value = calculation
                        .derivations
                        .get(&id)
                        .context(SelectionMismatch)?;
                    ensure!(self.document(id)?.same_context(self.target), OutsideScope);
                    value
                } else {
                    &calculation.value
                };
                check_type(value.closed() && value.kind() == Some(schema))?;
                self.spend(1)?;
                Ok(value.clone())
            }
            Fact::Evidence => {
                // Rebase the slices to avoid revealing the order of the submitted arguments.
                let mut local = serde_json::to_value(proof)?;
                local["checks"] = json!(0..checks.len());
                local["branches"] = json!(0..branches.len());
                self.json_input(
                    schema,
                    json!({
                        "claim": self.target.fields, "checked": argument.checked,
                        "argument": local, "checks": checks, "branches": branches
                    }),
                )
            }
        }
    }

    fn series(
        &mut self,
        record: Id,
        schema: Id,
        arguments: &BTreeMap<Cow<'_, str>, Selected<'_>>,
    ) -> Result<Value> {
        let item = self.types[&schema].item()?;
        let doc = self.document(record)?;
        check_record(doc.kind == Kind::Derivation)?;
        self.data_fields(doc, &["fact"])?;
        ensure!(doc.same_context(self.target), OutsideScope);
        let name = doc.text_field("fact").context(Invalid)?;
        let mut links = self.study_bindings(doc)?;
        self.spend(arguments.len())?;
        let op = (name != "derived").then(|| operator(name)).transpose()?;
        let mut values = Vec::with_capacity(arguments.len());
        for (name, argument) in arguments {
            let fact = match op {
                Some(op) => argument.unary(op)?,
                None => Fact::Calculated(Some(links.named("measure", name)?)),
            };
            values.push(self.project(argument, fact, item)?);
        }
        links.finish()?;
        Ok(self.group_value(schema, record, values))
    }
}

/// Bind every selected argument once by name. Reversing query order cannot
/// silently change which argument is assigned to a program parameter.
pub(crate) fn synthesize<'r>(
    mut engine: Engine<'_>,
    derivation: Id,
    receipt: &'r Receipt,
    checked: &IdSet,
    remaining: &mut usize,
    named: bool,
) -> Result<(Synthesis, super::Requirements)> {
    let document = engine.document(derivation)?;
    check_record(document.kind == Kind::Derivation)?;
    ensure!(document.same_context(engine.target), OutsideScope);
    if document.has_role(super::COMPARE_READING_ROLE) {
        check_record(named && document.inputs.len() == 3)?;
        engine.data_fields(document, &[])?;
        let mut links = super::Bindings::new(document)?;
        let program = engine.function(links.one("method")?, 0)?;
        let readings = links.take(super::COMPARE_READING_ROLE);
        links.finish()?;
        check_record(
            readings.len() == 2
                && program.signature.parameters.len() == 2
                && readings.values().collect::<BTreeSet<_>>().len() == 2,
        )?;
        let mut condition = None;
        let args = super::program::values(&program.signature.parameters, |name, kind| {
            let id = readings.get(name).context(SelectionMismatch)?;
            for reading in receipt.typed_results() {
                engine.spend(1)?;
                if reading.derivation != *id {
                    continue;
                }
                let value = &reading.calculation.value;
                ensure!(
                    reading.readings.is_empty() && value.closed(),
                    JudgmentIncomplete
                );
                check_type(*condition.get_or_insert(reading.condition) == reading.condition)?;
                if let Value::Truth { value } = value {
                    return engine.symbol(kind, if *value { "true" } else { "false" });
                }
                check_type(value.kind() == Some(kind))?;
                return Ok(value.clone());
            }
            bail!(JudgmentIncomplete)
        })?;
        let result = engine.run_bound(&program, &args, 0)?;
        let (calculation, required) = engine.finish_bounded(result, remaining)?;
        return Ok((
            Synthesis {
                derivation,
                condition: condition.flatten(),
                readings: readings
                    .into_iter()
                    .map(|(name, id)| (name.to_owned(), id))
                    .collect(),
                facts: Default::default(),
                series: Default::default(),
                calculation,
            },
            required,
        ));
    }
    engine.data_fields(document, &["facts", "all_arguments"])?;
    let all: bool = document
        .field_or_default("all_arguments")
        .context(Invalid)?;
    let mut facts: BTreeMap<&str, Vec<&str>> =
        document.field_or_default("facts").context(Invalid)?;
    let mut links = engine.study_bindings(document)?;
    let method = links.one("method")?;
    let selected = links.take("argument");
    let mut inputs = links.take("input");
    let conditions = links.take("condition");
    check_record(conditions.len() <= 1)?;
    let condition = if let Some((name, id)) = conditions.into_iter().next() {
        check_record(inputs.insert(name, id).is_none())?;
        Some(id)
    } else {
        None
    };
    let mut series = links.take("series");
    let measures = links.take("measure");
    let mut used_measures = BTreeSet::new();
    links.finish()?;
    let proofs = &receipt.argument_evidence;
    let count = if all {
        check_record(selected.is_empty())?;
        proofs.len()
    } else {
        selected.len()
    };
    check_record(
        (facts.len() + series.len()) > 0 && engine.meter.arity.permits(facts.len() + series.len()),
    )?;
    ensure!(count <= MAX_ITEMS, Limit);
    ensure!(count > 0 && count == proofs.len(), SelectionMismatch);

    // Implicit series bind directly by canonical ID. Explicit aliases must
    // consume each proof once, in label order.
    let mut evidence = BTreeMap::new();
    let mut bind = |name, proof: &'r ArgumentEvidence| -> Result<()> {
        engine.spend(1 + proof.sources.len() + proof.branches.len())?;
        let view = proof.in_receipt(receipt)?;
        let calculation = view.branches.iter().find_map(ReceiptBranch::calculation);
        if let Some(c) = calculation {
            engine
                .spend(c.assumptions.len() + c.matched_source_bytes.len() + c.derivations.len())?;
        }
        evidence.insert(
            name,
            Selected {
                view,
                calculation,
                checked: checked.contains(&proof.argument),
                sources: Default::default(),
            },
        );
        Ok(())
    };
    if all {
        for proof in proofs {
            bind(Cow::Owned(proof.argument.to_string()), proof)?;
        }
    } else {
        let mut by_id: BTreeMap<_, _> = proofs.iter().map(|p| (p.argument, p)).collect();
        for (alias, id) in selected {
            check_record(label(alias))?;
            let proof = by_id.remove(&id).context(SelectionMismatch)?;
            bind(Cow::Borrowed(alias), proof)?;
        }
    }
    let program = engine.function(method, 0)?;
    let mut used = BTreeSet::new();
    let mut resolved = BTreeMap::new();
    let mut projections = BTreeMap::new();
    let args = super::program::values(&program.signature.parameters, |name, kind| {
        if let Some(record) = series.remove(name) {
            projections.insert(name.to_owned(), record);
            return engine.series(record, kind, &evidence);
        }
        let Some(selection) = facts.remove(name) else {
            return engine.parameter(inputs.remove(name).context(Invalid)?, kind, 1);
        };
        let [op, left, rest @ ..] = selection.as_slice() else {
            bail!(Invalid)
        };
        let mut read = |key: &str| -> Result<_> {
            let argument = evidence.get(key).context(Invalid)?;
            used.insert(argument.view.proof.argument);
            Ok(argument)
        };
        let a = read(left)?;
        let fact = match (*op, rest) {
            (name, []) => a.unary(operator(name)?)?,
            ("derived", [metric]) => {
                used_measures.insert(*metric);
                Fact::Calculated(Some(*measures.get(*metric).context(Invalid)?))
            }
            (name, [right]) => Fact::Label(a.compare(operator(name)?, read(right)?)),
            _ => bail!(Invalid),
        };
        let origin = match &fact {
            Fact::Label(tag) => (*tag).to_owned(),
            Fact::Calculated(Some(id)) => id.to_string(),
            Fact::Calculated(None) | Fact::Evidence => a.view.proof.argument.to_string(),
        };
        resolved.insert(name.to_owned(), origin);
        engine.project(a, fact, kind)
    })?;
    ensure!(
        !projections.is_empty() || used.len() == evidence.len(),
        SelectionMismatch
    );
    check_record(
        inputs.is_empty()
            && facts.is_empty()
            && used_measures.len() == measures.len()
            && series.is_empty(),
    )?;
    let value = engine.run_bound(&program, &args, 0)?;
    let (calculation, requirements) = engine.finish_bounded(value, remaining)?;
    Ok((
        Synthesis {
            derivation,
            condition,
            readings: Default::default(),
            facts: resolved,
            series: projections,
            calculation,
        },
        requirements,
    ))
}
