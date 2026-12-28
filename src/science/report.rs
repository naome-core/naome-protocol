//! Closed results of investigator-defined types. One rule checks the values in
//! each signed occurrence. Neither the rule nor a delegate may replace them.
use super::{
    Bindings, Document, Engine, Id, Kind, MAX_ITEMS, MAX_RESULT_NODES, Problem::*, Value, label,
    program::Program,
};
use crate::evaluation::ReceiptBranch;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

crate::profile::unique_json::json_object! {
    /// Values use reference units. The signed occurrence retains the reported
    /// precision and the original source locators, including for a missing value.
    #[derive(Clone, Debug, Serialize, Eq, PartialEq, Ord, PartialOrd)]
    #[serde(deny_unknown_fields)]
    pub struct Report {
        pub occurrence: Id,
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub values: BTreeMap<String, Value>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(deserialize_with = "crate::profile::unique_json::sets")]
        pub sources: BTreeMap<String, BTreeSet<Id>>,
    }
}

impl Document {
    pub(crate) fn report_rule(&self) -> bool {
        self.roles(super::REPORT_ROLE).next().is_some()
    }

    pub(crate) fn report_statement(&self) -> String {
        match self.fields.get("values") {
            Some(values) => format!("Reported values {values}"),
            None => "A source reports values under the declared rule.".into(),
        }
    }

    fn report_sources(&self) -> BTreeMap<String, BTreeSet<Id>> {
        let mut sources = BTreeMap::<_, BTreeSet<_>>::new();
        for edge in self.inputs.iter().filter(|e| e.role == "source-input") {
            sources
                .entry(edge.qualifier.clone())
                .or_default()
                .insert(edge.target);
        }
        sources
    }
}

impl Engine<'_> {
    fn report_values(
        &mut self,
        doc: &Document,
        schema: Id,
        remaining: &mut usize,
    ) -> Result<BTreeMap<String, Value>> {
        let raw = doc
            .fields
            .get("values")
            .and_then(|v| v.as_object())
            .context(Invalid)?;
        ensure!((1..=MAX_ITEMS).contains(&raw.len()), Invalid);
        raw.iter()
            .map(|(key, value)| {
                ensure!(label(key), Invalid);
                let value = self.reported(schema, value, 0)?;
                value.count_nodes(self.grants.limits.depth, remaining)?;
                // Include the enclosing list when an assessment forwards this report.
                value.check_json_depth(8)?;
                Ok((key.clone(), value))
            })
            .collect()
    }

    pub(super) fn reports(
        &mut self,
        program: &Program,
        argument: &Document,
        id: Id,
    ) -> Result<Vec<ReceiptBranch>> {
        let claim = self.target;
        let &[(_, schema)] = program.signature.parameters_for(None)? else {
            return Err(Incompatible.into());
        };
        ensure!(
            claim.fields.keys().all(|k| matches!(
                k.as_str(),
                "predicate"
                    | "score_only"
                    | "values"
                    | "witnesses"
                    | "mode"
                    | "event"
                    | "statement"
            )) && claim
                .inputs
                .iter()
                .filter(|e| e.role != "source-input")
                .all(|e| e.qualifier.is_empty())
                && argument.inputs.iter().all(|e| e.qualifier.is_empty()
                    && matches!(e.role.as_str(), "outcome" | "claim" | super::RULE_ROLE)),
            Invalid
        );
        self.argument_fields(argument)?;
        let mut remaining = MAX_RESULT_NODES;
        let expected = claim
            .fields
            .contains_key("values")
            .then(|| self.report_values(claim, schema, &mut remaining))
            .transpose()?;
        let required = claim.report_sources();
        let witnesses = if claim.fields.contains_key("witnesses") {
            let names = claim
                .field::<crate::profile::unique_json::UniqueSet<String>>("witnesses")
                .context(Invalid)?
                .0;
            ensure!(!names.is_empty(), Invalid);
            Some(names)
        } else {
            None
        };
        let mut conditions = claim.roles("condition").map(Some).collect::<BTreeSet<_>>();
        ensure!(conditions.len() <= MAX_ITEMS, Limit);
        if conditions.is_empty() {
            conditions.insert(None);
        }
        let mut reports = Vec::new();
        for record in argument.roles("outcome") {
            self.spend(1)?;
            let doc = self.observation(record)?;
            ensure!(
                doc.kind == Kind::Occurrence && doc.same_context(claim),
                OutsideScope
            );
            // A report may cite several sources for the same value. All
            // other bindings obey the ordinary study and uniqueness rules.
            let mut links = Bindings::select(doc, |role| role != "source-input")?;
            let condition = links.optional("condition")?;
            ensure!(
                conditions.remove(&condition)
                    && links.one("type")? == schema
                    && doc
                        .fields
                        .keys()
                        .all(|k| matches!(k.as_str(), "values" | "mode" | "event")),
                Invalid
            );
            self.bind_study(doc, &mut links)?;
            links.finish()?;
            let values = self.report_values(doc, schema, &mut remaining)?;
            let sources = doc.report_sources();
            ensure!(
                witnesses.as_ref().is_none_or(
                    |names| names.iter().eq(values.keys()) && names.iter().eq(sources.keys())
                ) && sources
                    .keys()
                    .all(|k| k.is_empty() || values.contains_key(k))
                    && required.iter().all(|(k, ids)| sources.get(k) == Some(ids)),
                SourceMismatch(record)
            );
            if let Some(expected) = &expected {
                ensure!(expected.keys().eq(values.keys()), ConclusionMismatch);
                for (left, right) in expected.values().zip(values.values()) {
                    ensure!(self.same(left, right)?, ConclusionMismatch);
                }
            }
            for v in values.values() {
                ensure!(
                    self.run(program, std::slice::from_ref(v), 0, None)?
                        .truth()?,
                    Prerequisite
                );
            }
            self.trace.sources.insert((id, record));
            for &source in sources.values().flatten() {
                self.spend(1)?;
                self.trace.sources.insert((record, source));
            }
            reports.push(ReceiptBranch::Report {
                report: Report {
                    occurrence: record,
                    values,
                    sources,
                },
                condition,
            });
        }
        ensure!(conditions.is_empty(), Invalid);
        Ok(reports)
    }
}
