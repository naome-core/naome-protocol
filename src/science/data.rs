//! A record can mix reported fields with independently sourced operands.
//! Only the declared slots of its structure become program inputs.
use super::{
    Bindings, Document, Engine, Id, Kind, MAX_ITEMS, Problem::*, Value, check_record,
    definition::Structure, label,
};
use anyhow::{Context, Result, bail, ensure};

impl Engine<'_> {
    /// Reject inactive controls instead of treating them as descriptive fields.
    pub(super) fn data_fields(&mut self, doc: &Document, active: &[&str]) -> Result<()> {
        self.check_fields(doc, active, None)
    }

    fn check_fields(
        &mut self,
        doc: &Document,
        active: &[&str],
        structure: Option<&Structure>,
    ) -> Result<()> {
        ensure!(doc.fields.len() <= MAX_ITEMS, Limit);
        for key in doc.fields.keys().map(String::as_str) {
            let member = structure.is_some_and(|schema| schema.field(key).is_some());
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
            check_record(label(key) && (!reserved || member))?;
            self.spend(1)?;
        }
        Ok(())
    }

    pub(super) fn argument_fields(&mut self, doc: &Document) -> Result<()> {
        self.data_fields(doc, &["method", "origin"])?;
        check_record(
            doc.fields
                .get("origin")
                .is_none_or(|v| v.as_str().is_some_and(label)),
        )
    }

    pub(super) fn structure(
        &mut self,
        id: Id,
        doc: &Document,
        schema: &Structure,
        links: &mut Bindings<'_>,
        depth: usize,
    ) -> Result<Vec<Value>> {
        let fields = &schema.fields;
        self.check_fields(doc, &[], Some(schema))?;
        // bind_relations already checked each declared edge, including its
        // condition. Here the type also requires the exact declarations.
        for (role, relation) in &schema.relations {
            self.spend(1)?;
            check_record(links.relations.get(role.as_str()) == Some(relation))?;
        }
        let mut members = links.take("field");
        let mut values = Vec::with_capacity(fields.len());
        if members.len() < fields.len() {
            check_record(doc.kind == Kind::Occurrence)?;
            self.cite(id, links)?;
        }
        for (name, kind) in fields {
            let kind = *kind;
            values.push(
                match (members.remove(name.as_str()), doc.fields.get(name)) {
                    (Some(child), None) => self.member(child, kind, depth)?,
                    (None, Some(raw)) => self.reported(kind, raw, depth)?,
                    _ => bail!(Invalid),
                },
            );
        }
        check_record(members.is_empty())?;
        if let Some(check) = &schema.validator {
            ensure!(self.invoke(check, &values, depth)?.truth()?, Prerequisite);
        }
        Ok(values)
    }

    pub(super) fn items(
        &mut self,
        id: Id,
        doc: &Document,
        kind: Id,
        links: &mut Bindings<'_>,
        depth: usize,
    ) -> Result<Vec<Value>> {
        self.data_fields(doc, &["value"])?;
        if let Some(raw) = doc.fields.get("value") {
            let items = raw.as_array().context(Invalid)?;
            ensure!(items.len() <= MAX_ITEMS, Limit);
            self.cite(id, links)?;
            items
                .iter()
                .map(|item| self.reported(kind, item, depth))
                .collect()
        } else {
            let items = links.indexed("item")?;
            check_record(!items.is_empty())?;
            items
                .into_iter()
                .map(|id| self.member(id, kind, depth))
                .collect()
        }
    }
}
