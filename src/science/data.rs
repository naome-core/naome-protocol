//! A record can mix reported fields with independently sourced operands.
//! Only the declared slots of its structure become program inputs.
use super::{Bindings, Document, Engine, Id, Kind, MAX_ITEMS, Members, Problem::*, label};
use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeMap;

impl<'a> Engine<'a> {
    /// Reject inactive controls instead of treating them as descriptive fields.
    pub(super) fn data_fields(&mut self, doc: &Document, active: &[&str]) -> Result<()> {
        self.check_fields(doc, active, None)
    }

    fn check_fields(
        &mut self,
        doc: &Document,
        active: &[&str],
        structure: Option<&BTreeMap<String, Id>>,
    ) -> Result<()> {
        ensure!(doc.fields.len() <= MAX_ITEMS, Limit);
        for key in doc.fields.keys().map(String::as_str) {
            let member = structure.is_some_and(|fields| fields.contains_key(key));
            if active.contains(&key) || member && key == "value" {
                continue;
            }
            let reserved = match doc.kind {
                Kind::Occurrence => {
                    matches!(key, "value" | "values" | "byte_range" | "chunk_bytes")
                }
                Kind::Derivation => matches!(key, "value" | "fact" | "facts" | "all_arguments"),
                _ => false,
            };
            ensure!(label(key) && (!reserved || member), Invalid);
            self.spend(1)?;
        }
        Ok(())
    }

    pub(super) fn argument_fields(&mut self, doc: &Document) -> Result<()> {
        self.data_fields(doc, &["method", "origin"])?;
        ensure!(
            doc.fields
                .get("origin")
                .is_none_or(|v| v.as_str().is_some_and(label)),
            Invalid
        );
        Ok(())
    }

    pub(super) fn structure(
        &mut self,
        id: Id,
        doc: &'a Document,
        fields: &BTreeMap<String, Id>,
        links: &mut Bindings<'a>,
        depth: usize,
    ) -> Result<Members<'a>> {
        self.check_fields(doc, &[], Some(fields))?;
        let mut members = links.take("field");
        // The declared field map already supplies canonical name order.
        let mut values = Vec::with_capacity(fields.len());
        if members.len() < fields.len() {
            self.cite(id, links)?;
        }
        for (name, &kind) in fields {
            let (key, value) = match (
                members.remove_entry(name.as_str()),
                doc.fields.get_key_value(name),
            ) {
                (Some((key, child)), None) => (key, self.member(child, kind, depth)?),
                (None, Some((key, raw))) => (key.as_str(), self.reported(kind, raw, depth)?),
                _ => bail!(Invalid),
            };
            values.push((key, value));
        }
        ensure!(members.is_empty(), Invalid);
        Ok(Members::Fields(values))
    }

    pub(super) fn items(
        &mut self,
        id: Id,
        doc: &Document,
        kind: Id,
        links: &mut Bindings<'_>,
        depth: usize,
    ) -> Result<Members<'a>> {
        self.data_fields(doc, &["value"])?;
        let members = if let Some(raw) = doc.fields.get("value") {
            let items = raw.as_array().context(Invalid)?;
            ensure!(items.len() <= MAX_ITEMS, Limit);
            self.cite(id, links)?;
            items
                .iter()
                .map(|item| self.reported(kind, item, depth))
                .collect::<Result<Vec<_>>>()?
        } else {
            let items = links.indexed("item")?;
            ensure!(!items.is_empty(), Invalid);
            items
                .into_iter()
                .map(|id| self.member(id, kind, depth))
                .collect::<Result<Vec<_>>>()?
        };
        Ok(Members::Items(members.into()))
    }
}
