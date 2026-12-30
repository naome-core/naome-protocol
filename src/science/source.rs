//! Two explicit boundaries for typed data. A source interpreter sees bytes of
//! the cited object only. A mapping imports one value under its original scope.
use super::{
    Bindings, Documents, Engine, Fraction, MAX_ITEMS, MAX_VALUE_BYTES, Problem::*, Type, Value,
    check_record, check_type,
};
use crate::prelude::*;
use crate::store::{InventoryBudgetExceeded, InventoryReader, ReadBudget};
use sha2::{Digest, Sha256};

/// A source has no path to a different archive view or an unmetered content read.
pub(crate) trait SourceReader {
    fn blob(&mut self, id: Id) -> Result<Vec<u8>>;
    fn length(&mut self, id: Id) -> Result<usize>;
    fn relation_input(
        &mut self,
        id: Id,
        at: Option<Id>,
        left: &mut usize,
    ) -> Result<Option<Document>>;
}

impl SourceReader for (&InventoryReader<'_>, &mut ReadBudget) {
    fn relation_input(
        &mut self,
        id: Id,
        at: Option<Id>,
        left: &mut usize,
    ) -> Result<Option<Document>> {
        // A historical reference must still be readable at the enclosing cut.
        let read = |view: &InventoryReader<'_>, bytes: &mut ReadBudget| {
            if id.is_record() {
                view.read_bounded(id, bytes).map(Some)
            } else {
                view.resolve_bounded(id, bytes).map(|_| None)
            }
        };
        match at {
            Some(manifest) => {
                let snapshot = self.0.bounded_horizon(manifest, left, self.1)?;
                read(
                    &self.0.archive.inventory(&snapshot)?,
                    &mut self.1.shared_allowance(),
                )
            }
            None => read(self.0, self.1),
        }
    }

    fn blob(&mut self, id: Id) -> Result<Vec<u8>> {
        check_record(!id.is_record())?;
        self.0
            .resolve_bounded(id, self.1)
            .map_err(|e| read_error(id, e))
    }

    fn length(&mut self, id: Id) -> Result<usize> {
        self.0
            .readable_bounded(id, self.1)
            .and_then(|_| self.0.archive.size(id))
            .map_err(|e| read_error(id, e))
    }
}

pub(crate) fn read_error(id: Id, error: anyhow::Error) -> anyhow::Error {
    if error.is::<InventoryBudgetExceeded>() {
        ByteBudget(id).into()
    } else {
        Unavailable(id).into()
    }
}

json_object! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SourceRead {
        pub byte_range: [usize; 2],
        pub total_bytes: usize,
        /// Present only for ordered chunks. False leaves the full digest unverified.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub payload_sha256_verified: Option<bool>,
        /// Deterministic partition of this range, starting at its first byte.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub chunk_bytes: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub interpreter: Option<Id>,
    }
}

impl Document {
    pub(super) fn source_byte_type(&self) -> bool {
        self.kind == Kind::Profile
            && self.scope == super::SCOPE
            && self.fields.get("definition").is_some_and(|body| {
                body.get("tokens").is_some()
                    || matches!(
                        body.get("type").and_then(|kind| kind.as_str()),
                        Some("bytes" | "format" | "json" | "text")
                    )
            })
    }

    fn byte_reader(&self, docs: &Documents) -> bool {
        self.has_role("interpret")
            || self
                .roles("type")
                .any(|id| docs.get(&id).is_none_or(Document::source_byte_type))
    }

    /// A structure member cannot select a shorter read, even during an audit.
    pub(crate) fn has_source_window(&self, docs: &Documents) -> bool {
        self.fields.contains_key("byte_range") && self.byte_reader(docs)
    }

    /// Neither an exact copy nor a whole-source read can be narrowed by
    /// a locator. A partial index may lack the original or its type.
    pub(crate) fn reads_whole_source(&self, source: Id, docs: &Documents) -> bool {
        if self.kind != Kind::Occurrence || self.has_source_window(docs) {
            return false;
        }
        if source.is_record()
            && self.fields.contains_key("value")
            && self
                .inputs
                .iter()
                .any(|e| matches!(e.role.as_str(), "unit" | "type"))
            && docs.get(&source).is_none_or(|doc| {
                matches!(
                    doc.kind,
                    Kind::Occurrence | Kind::Derivation | Kind::Mapping
                )
            })
        {
            return true;
        }
        self.byte_reader(docs)
    }
}

impl<'a> Engine<'a> {
    /// The verifier can accept the exact observed value or leave its use open.
    /// It can neither replace that value nor select a different source window.
    pub(super) fn audit(&mut self, audit: Id, id: Id, checker: Id, depth: usize) -> Result<Value> {
        ensure!(
            self.grants.auditors.contains(&checker),
            UnadmittedAuditor(checker)
        );
        let doc = self.document(id)?;
        check_record(doc.kind == Kind::Occurrence)?;
        let value = self.data(id, depth)?;
        let source = doc.one("source-input").context(Invalid)?;
        check_record(self.trace.sources.contains(&(id, source)))?;
        let definition = self.function(checker, depth)?;
        let kinds = definition.signature.parameters_for(None)?;
        let [(_, raw), (_, result), extra @ ..] = kinds else {
            return Err(Incompatible.into());
        };
        check_type(value.kind() == Some(*result) && matches!(extra.len(), 0 | 2))?;
        let interpreter = self.trace.source_reads.get(&id).and_then(|r| r.interpreter);
        let window = self.read_source(id, doc, source, interpreter)?;
        // Keep the read on the observation, but own the checker's input here.
        // Its sequence type can be identical to the one under review.
        let input = self.source_argument(audit, *raw, window, depth)?;
        let mut args = vec![input, value.clone()];
        if let [(_, metadata), (_, sequence)] = extra {
            let signature = *self
                .trace
                .executions
                .get(&id)
                .context(UnverifiedExecution(id))?;
            let proof = self.execution(signature)?;
            args.push(self.json_input(*metadata, &proof)?);
            let schema = self.types[sequence].item()?;
            check_type(self.types[&schema].accepts_bytes())?;
            let mut values = Vec::new();
            for &blob in proof.inputs.values() {
                let bytes = self.reader()?.blob(blob)?;
                self.check_source_bytes(bytes.len())?;
                values.push(self.typed_bytes(schema, bytes.into(), depth)?);
            }
            args.push(self.group_value(*sequence, signature, values));
        }
        ensure!(
            self.invoke(&definition, &args, depth)?.truth()?,
            AuditFailed(id)
        );
        self.trace.audits.entry(id).or_default().insert(checker);
        Ok(value)
    }

    fn execution(&self, signature: Id) -> Result<crate::execution::ExecutionEvidence> {
        self.grants
            .execution
            .check(self.docs, signature)
            .map_err(|_| InvalidExecution(signature).into())
    }

    pub(super) fn check_execution(&mut self, id: Id, source: Id, signature: Id) -> Result<()> {
        let proof = self.execution(signature)?;
        ensure!(
            proof.output == Some(source)
                && self.document(proof.occurrence)?.same_context(self.target),
            InvalidExecution(signature)
        );
        self.spend(8 + proof.inputs.len())?;
        // Premise traversal establishes reachability. Re-read the actual
        // artifacts under the calculation's byte budget before citing the run.
        for blob in proof
            .artifacts()
            .chain([source])
            .chain(proof.trace)
            .collect::<std::collections::BTreeSet<_>>()
        {
            self.reader()?.blob(blob)?;
        }
        self.trace.executions.insert(id, signature);
        Ok(())
    }

    fn reader(&mut self) -> Result<&mut (dyn SourceReader + 'a)> {
        self.reader.as_deref_mut().context(Invalid)
    }

    /// Limit what the method sees. The reader separately charges each
    /// complete blob it fetches, including intersecting file blocks.
    pub(super) fn check_source_bytes(&self, bytes: usize) -> Result<()> {
        ensure!(self.meter.source_bytes.permits(bytes), Limit);
        Ok(())
    }

    fn source_window(&self, doc: &Document, id: Id, total: usize) -> Result<[usize; 2]> {
        let [start, end] = if doc.has_source_window(self.docs) {
            let [start, end] = doc.field("byte_range").context(InvalidRange(id))?;
            ensure!(start < end && end <= total, InvalidRange(id));
            [start, end]
        } else {
            [0, total]
        };
        self.check_source_bytes(end - start)?;
        Ok([start, end])
    }

    /// Require the entire layout to be present and readable. Stored lengths
    /// establish offsets. Only intersecting chunks need their bytes verified.
    fn file_window(
        &mut self,
        source: Id,
        doc: &Document,
        id: Id,
    ) -> Result<(Vec<u8>, usize, [usize; 2])> {
        let file = self.document(source)?;
        let invalid = InvalidPayload(source);
        let (length, expected) = file.payload_header().context(invalid)?;
        let total = usize::try_from(length).context(invalid)?;
        let [start, end] = self.source_window(doc, id, total)?;
        self.spend(file.inputs.len())?;
        let mut bytes = Vec::new();
        let mut offset = 0usize;
        for edge in &file.inputs {
            let chunk = Document::chunk_at(edge, offset as u64).context(invalid)?;
            let size = self.reader()?.length(chunk)?;
            ensure!((1..=crate::wire::MAX_BYTES).contains(&size), invalid);
            let next = offset.checked_add(size).context(invalid)?;
            ensure!(next <= total, invalid);
            if offset < end && start < next {
                let block = self.reader()?.blob(chunk)?;
                ensure!(block.len() == size, invalid);
                bytes.extend_from_slice(
                    &block[start.saturating_sub(offset)..end.min(next) - offset],
                );
            }
            offset = next;
        }
        ensure!(offset == total && bytes.len() == end - start, invalid);
        if bytes.len() == total {
            ensure!(hex::encode(Sha256::digest(&bytes)) == expected, invalid);
        }
        Ok((bytes, total, [start, end]))
    }

    pub(super) fn read_source(
        &mut self,
        id: Id,
        doc: &Document,
        source: Id,
        interpreter: Option<Id>,
    ) -> Result<(Vec<u8>, SourceRead)> {
        let (bytes, total_bytes, byte_range) = if source.is_record() {
            self.file_window(source, doc, id)?
        } else {
            let total = self.reader()?.length(source)?;
            let [start, end] = self.source_window(doc, id, total)?;
            let mut bytes = self.reader()?.blob(source)?;
            ensure!(bytes.len() == total, InvalidPayload(source));
            bytes.copy_within(start..end, 0);
            bytes.truncate(end - start);
            (bytes, total, [start, end])
        };
        let chunk_bytes = if interpreter.is_some() && doc.fields.contains_key("chunk_bytes") {
            let size = doc.field::<usize>("chunk_bytes").context(Invalid)?;
            ensure!((1..=MAX_VALUE_BYTES).contains(&size), Limit);
            Some(size)
        } else {
            None
        };
        let read = SourceRead {
            byte_range,
            payload_sha256_verified: source.is_record().then_some(bytes.len() == total_bytes),
            total_bytes,
            chunk_bytes,
            interpreter,
        };
        self.trace.source_reads.insert(id, read);
        Ok((bytes, read))
    }

    pub(super) fn interpret_source(
        &mut self,
        id: Id,
        doc: &Document,
        links: &mut Bindings<'_>,
        depth: usize,
    ) -> Result<Value> {
        self.data_fields(doc, &["byte_range", "chunk_bytes", "value"])?;
        let source = self.cite(id, links)?;
        let method = links.one("interpret")?;
        let program = self.function(method, depth)?;
        let result = program.signature.output.context(Incompatible)?;
        let schema = program.signature.unary(Some(result))?;
        let window = self.read_source(id, doc, source, Some(method))?;
        let input = self.source_argument(id, schema, window, depth)?;
        let value = self.run(&program, &[input], depth, None)?;
        if let Some(expected) = doc.fields.get("value") {
            let expected = self.reported(result, expected, 0)?;
            ensure!(self.same(&value, &expected)?, SourceMismatch(id));
        }
        Ok(value)
    }

    /// The decoder and its checker see exactly the same partition. A fold
    /// can carry state through every block, including a short final block.
    fn source_argument(
        &mut self,
        owner: Id,
        schema: Id,
        (bytes, read): (Vec<u8>, SourceRead),
        depth: usize,
    ) -> Result<Value> {
        let values = match (self.types[&schema].clone(), read.chunk_bytes) {
            (Type::Sequence(item), Some(width)) => {
                let count = bytes.len().div_ceil(width);
                ensure!((1..=MAX_ITEMS).contains(&count), Limit);
                self.spend(count)?;
                bytes
                    .chunks(width)
                    .map(|part| self.typed_bytes(item, part.into(), depth))
                    .collect::<Result<Vec<_>>>()?
            }
            (Type::Sequence(quantity), None) => {
                self.types[&quantity].dimensionless()?;
                ensure!(!bytes.is_empty(), Limit);
                self.spend(bytes.len())?;
                bytes
                    .into_iter()
                    .map(|b| Value::normalized(quantity, Fraction::integer(b.into())))
                    .collect()
            }
            (kind, None) if kind.accepts_bytes() => {
                return self.typed_bytes(schema, bytes.into(), depth);
            }
            _ => return Err(Incompatible.into()),
        };
        Ok(self.group_value(schema, owner, values))
    }

    pub(super) fn mapped(
        &mut self,
        id: Id,
        doc: &Document,
        links: &mut Bindings<'_>,
        depth: usize,
    ) -> Result<Value> {
        ensure!(self.grants.mappings.contains(&id), UnadmittedMapping(id));
        let source = links.one("source-value")?;
        let original = self.document(source)?;
        self.data_fields(doc, &["source_subject", "source_scope", "basis"])?;
        check_record(
            doc.text_field("basis")
                .is_some_and(|s| !s.trim().is_empty()),
        )?;
        ensure!(
            doc.text_field("source_subject") == Some(&original.subject)
                && doc.text_field("source_scope") == Some(&original.scope),
            OutsideScope
        );
        // Keep the counters and provenance shared, but never reuse a definition
        // binding across domains. The destination must bind its own signature.
        let destination = std::mem::replace(&mut self.target, original);
        let destination_types = std::mem::take(&mut self.types);
        let imported = self.data(source, depth)?;
        let kind = self.datum_kind(source, &imported)?;
        self.target = destination;
        self.types = destination_types;
        let program = self.function(links.one("method")?, depth)?;
        check_type(program.signature.output.is_some())?;
        let mut parameters = program.signature.parameters.iter();
        check_type(parameters.next().context(Incompatible)?.1 == kind)?;
        let mut args = Vec::with_capacity(program.signature.parameters.len());
        args.push(imported);
        for (name, kind) in parameters {
            args.push(self.parameter(links.named("input", name)?, *kind, depth)?);
        }
        self.trace.mappings.insert(id, source);
        self.run_bound(&program, &args, depth)
    }
}
