//! Evidence operands are read only inside an assessment at its checked horizon.
//! Roles select records, never locators or policy grants as additional observations.
use super::{
    Bindings, Engine, Fraction, Problem::*, Receipt, Type, Value, check_record, check_type, label,
};
use crate::evaluation::{
    MeasurementInterval, ReceiptBranch, Standing, Status, check_operand,
    correction::calibration_operand, usage::CoordinateInput,
};
use crate::prelude::*;
use crate::profile::{audit_role, outcome_role};
use std::rc::Rc;

/// Bind the named imports once for the whole predicate. Individual reads
/// and ranges still check and charge their definitions in instruction order.
#[derive(Default)]
pub(super) struct Predicate {
    pub name: String,
    pub observations: ObservationRoles,
    pub units: BTreeMap<String, Id>,
    pub(super) endpoints: Option<([Rc<super::program::Program>; 2], Id)>,
}

/// Registration witnesses and tests of mere presence are not observations.
/// A calibrated range requires explicit coordinates on each of its members.
#[derive(Default)]
pub(crate) struct ObservationRoles {
    pub(super) records: BTreeSet<String>,
    pub(crate) recorded: BTreeSet<String>,
    pub(super) ranges: BTreeSet<String>,
    pub(super) unmeasured: BTreeSet<String>,
}

impl ObservationRoles {
    /// Concealment covers auxiliary observations even when only a certificate
    /// or the ranged readings determine the coordinates of a withdrawal.
    pub(crate) fn auxiliary(&self, role: &str) -> bool {
        self.records.contains(role) && !self.ranges.contains(role) && !outcome_role(role)
    }

    /// Only a pinned rule can classify an auxiliary role as a signal.
    /// A measurement or calibration on the record still takes precedence.
    pub(crate) fn signal(&self, role: &str, doc: &Document) -> bool {
        self.unmeasured.contains(role)
            && doc.kind == Kind::Occurrence
            && !doc.has_role("calibration")
            && !doc.has_role(crate::profile::MEASUREMENT_PROFILE)
    }

    pub(crate) fn inputs(&self, argument: &Document) -> Vec<(Id, CoordinateInput)> {
        let (roles, source) = match argument.calibrated() {
            false => (&self.records, CoordinateInput::Reading),
            true if !self.ranges.is_empty() => (&self.ranges, CoordinateInput::CalibratedReading),
            true => {
                return match argument.one("calibration") {
                    Ok(id) => vec![(id, CoordinateInput::Calibration)],
                    Err(_) => vec![],
                };
            }
        };
        argument
            .inputs
            .iter()
            .filter(|edge| roles.contains(&edge.role))
            .map(|edge| (edge.target, source))
            .collect()
    }
}

pub(super) struct Evidence<'a> {
    pub predicate: &'a Predicate,
    pub argument: &'a Document,
    pub id: Id,
    pub receipt: &'a mut Receipt,
    pub correction: Option<Id>,
    pub initial: bool,
    // The claim and argument are immutable across corrections. Only their
    // role membership is shared, never an observation or its standing.
    pub roles: &'a mut BTreeMap<String, Rc<IdSet>>,
    pub ranges: Option<Ranging>,
    pub score: Option<Status>,
}

/// Read a declared operand at the assessment horizon. The caller supplies
/// neither a copy of the value nor a choice of revision.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordInput {
    role: String,
    kind: Kind,
    field: Option<String>,
    index: Option<usize>,
    #[serde(default)]
    matching: BTreeMap<String, String>,
    #[serde(default)]
    links: Vec<String>,
    #[serde(default)]
    convert: bool,
    #[serde(default)]
    int64: bool,
}

impl RecordInput {
    pub(super) fn output(&self, schema: Id, ty: &Type) -> Id {
        match ty {
            Type::Unit(unit) if !self.convert => unit.quantity,
            _ => schema,
        }
    }

    pub fn field_operand(&self, roles: &mut ObservationRoles) -> Result<Option<&String>> {
        if self.kind == Kind::Occurrence {
            if self.field.is_some() && self.links.is_empty() {
                return Ok(Some(&self.role));
            }
            roles.records.insert(self.role.clone());
        }
        check_record(!roles.recorded.contains(&self.role))?;
        Ok(None)
    }

    pub fn bind(
        &self,
        links: &mut Bindings<'_>,
        predicate: &mut Predicate,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<()> {
        check_record(
            self.field.as_deref().is_none_or(label)
                && self.links.iter().all(|role| !audit_role(role))
                && (self.field.is_some() || self.index.is_none() && !self.convert && !self.int64),
        )?;
        if self.convert {
            if predicate.units.is_empty() {
                predicate.units = links
                    .take("source-unit")
                    .into_iter()
                    .map(|(name, id)| (name.to_owned(), id))
                    .collect();
                check_record(!predicate.units.is_empty())?;
            }
            for (symbol, &id) in &predicate.units {
                check_record(&engine.definition(id, depth)?.unit()?.symbol == symbol)?;
            }
        }
        check_record(match self.kind {
            Kind::Claim => self.role == "claim",
            Kind::Calibration => self.role == "calibration" && self.field.is_some(),
            Kind::Occurrence | Kind::Plan | Kind::Guarantee => operand(&self.role),
            _ => false,
        })
    }
}

vocabulary! {
    pub(super) enum Test, "test", OBSERVATIONS;
    "difference" => Difference {
        role: String,
        projection: Option<Projection>,
        field: String,
        unit: String,
        matching: Vec<String>,
        #[serde(default, deserialize_with = "present_field")]
        compare: Option<Comparison>,
    },
    "registration" => Registration { matching: Vec<String>, compare: Option<Comparison> },
    "distinct" => Distinct(Identities),
    "all" => All {
        role: String,
        count: Option<usize>,
        field: String,
        #[serde(deserialize_with = "unique_json::buffered")]
        value: serde_json::Value,
    },
    "present" => Present { role: String },
    "shared" => Shared { role: String, parent: String },
    "related" => Related { from: String, to: String },
    "embedding" => Embedding(EmbeddingTest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EmbeddingTest {
    source: String,
    target: String,
    samples: String,
    frame: String,
    projection: String,
    limit: String,
    unit: String,
    probe: Vec<Boundary>,
    #[serde(default, deserialize_with = "Fraction::optional")]
    ratio: Option<Fraction>,
    field: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Boundary {
    Low,
    High,
}

/// A count over an enumeration and pairwise distinctness of named operands
/// have different closure rules. An operand list is fixed by the program.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Identities {
    Count {
        role: String,
        key: String,
        subject: Option<String>,
        compare: Option<Comparison>,
    },
    Operands {
        roles: Vec<String>,
        #[serde(default, deserialize_with = "present_field")]
        key: Option<String>,
    },
}

// Only omission selects a default. A malformed field must not weaken a guard.
fn present_field<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn operand(role: &str) -> bool {
    label(role)
        && !audit_role(role)
        && !matches!(role, "claim" | super::RULE_ROLE | "input" | "calibration")
}

impl Test {
    /// Presence alone never supplies an occurrence. The identity guard must
    /// bind the records inspected elsewhere in the program, in any step order.
    pub fn field_operand<'a>(
        &'a self,
        arity: &super::policy::Ceiling,
        recorded: &BTreeSet<String>,
        required: &mut BTreeSet<&'a String>,
    ) -> Result<Option<&'a String>> {
        use Identities::*;
        use Test::*;
        // A field projection cannot satisfy an instruction that follows
        // links, even if another instruction reads that operand's fields.
        let linked = |role: &str| !recorded.contains(role);
        let role = match self {
            Difference { role, .. } | All { role, .. } | Distinct(Count { role, .. }) => Some(role),
            Embedding(spec) => {
                check_record(spec.probe.len() >= 2 && arity.permits(spec.probe.len()))?;
                check_record(linked(&spec.source) && linked(&spec.target))?;
                Some(&spec.samples)
            }
            Distinct(Operands { roles, key }) => {
                check_record(
                    roles.len() >= 2
                        && arity.permits(roles.len())
                        && key.as_deref().is_none_or(label),
                )?;
                let mut unique = BTreeSet::new();
                for role in roles {
                    check_record(operand(role) && unique.insert(role))?;
                }
                required.extend(unique);
                None
            }
            Related { from, to } => {
                check_record(
                    from != to && operand(from) && operand(to) && linked(from) && linked(to),
                )?;
                None
            }
            Registration { .. } => {
                check_record(linked("plan") && linked("release"))?;
                None
            }
            Shared { role, .. } => {
                check_record(linked(role))?;
                None
            }
            Present { .. } => None,
        };
        if let Some(role) = role {
            check_record(!recorded.contains(role) || operand(role))?;
        }
        Ok(role)
    }
}

#[derive(serde::Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Comparison {
    Above(String),
    Equal(String),
    Within(String),
}

/// Exact integer comparisons shared by observations and calibrated bounds.
/// An open enumeration cannot refute a claim solely by its upper bound.
pub(crate) enum IntervalTest {
    Above(i128),
    Within([i128; 2]),
}

impl IntervalTest {
    pub(crate) fn band(claim: &Document, name: &str) -> Result<Self> {
        let [a, b] = claim.field::<[i64; 2]>(name)?.map(i128::from);
        ensure!(a <= b, "reversed forecast band");
        Ok(Self::Within([a, b]))
    }

    pub(crate) fn test(&self, [low, high]: [i128; 2], closed: bool) -> Option<bool> {
        if low > high {
            return None;
        }
        match *self {
            Self::Above(t) if low > t => Some(true),
            Self::Above(t) if closed && high <= t => Some(false),
            Self::Within([a, b]) if low >= a && high <= b => Some(true),
            Self::Within([a, b]) if low > b || closed && high < a => Some(false),
            _ => None,
        }
    }
}

impl Comparison {
    pub(crate) fn field(&self) -> &str {
        match self {
            Self::Above(name) | Self::Within(name) | Self::Equal(name) => name,
        }
    }

    pub(crate) fn resolve(&self, claim: &Document) -> Result<IntervalTest> {
        let field = self.field();
        Ok(match self {
            Self::Above(_) => IntervalTest::Above(i128::from(claim.field::<i64>(field)?)),
            Self::Within(_) => IntervalTest::band(claim, field)?,
            Self::Equal(_) => IntervalTest::Within([i128::from(claim.field::<u64>(field)?); 2]),
        })
    }
}

impl Document {
    /// Preserve the first appearance of each target in the signed record.
    fn distinct_targets<'a>(&'a self, role: &'a str) -> impl Iterator<Item = Id> + 'a {
        let mut seen = BTreeSet::new();
        self.roles(role).filter(move |id| seen.insert(*id))
    }

    pub(crate) fn recorded_change(&self, field: &str) -> Result<i128> {
        let pair: [i64; 2] = self.field(field)?;
        Projection([Position::First, Position::Last]).apply(&pair)
    }
}

impl<'a> Engine<'a> {
    fn linked_source(&mut self, record: Id, id: Id) -> Result<Option<&'a Document>> {
        self.spend(1)?;
        self.trace.sources.insert((record, id));
        id.is_record().then(|| self.observation(id)).transpose()
    }

    fn source(&mut self, record: Id, id: Id) -> Result<&'a Document> {
        self.linked_source(record, id)?.context(Unavailable(id))
    }

    // Identity and calibration operands may name another subject in this
    // scope. Ordinary measurements also bind the subject of the claim.
    fn source_in_scope(&mut self, record: Id, id: Id, kind: Kind) -> Result<&'a Document> {
        let doc = self.source(record, id)?;
        ensure!(
            doc.kind == kind && doc.scope == self.target.scope,
            OutsideScope
        );
        Ok(doc)
    }

    fn scoped_source(&mut self, record: Id, id: Id, kind: Kind) -> Result<&'a Document> {
        let doc = self.source_in_scope(record, id, kind)?;
        ensure!(doc.subject == self.target.subject, OutsideScope);
        Ok(doc)
    }

    /// Follow raw copies, not transformations. A count can use a mapped
    /// identity without taking the mapping itself as another observation.
    fn check_quotes(&mut self, record: &Document) -> Result<()> {
        if record.kind != Kind::Occurrence || !record.has_role("source-input") {
            return Ok(());
        }
        let mut pending = vec![record];
        let mut visited = BTreeSet::new();
        while let Some(quote) = pending.pop() {
            for id in quote.roles("source-input").filter(|id| id.is_record()) {
                self.spend(1)?;
                let original = self.document(id)?;
                if original.kind == Kind::Occurrence {
                    ensure!(
                        quote.same_context(original)
                            && quote
                                .fields
                                .iter()
                                .all(|(k, v)| original.fields.get(k) == Some(v)),
                        UnboundEvidence(id)
                    );
                    if visited.insert(id) {
                        pending.push(original);
                    }
                }
            }
        }
        Ok(())
    }

    fn trace(&mut self, doc: &Document, field: &str) -> Result<Vec<i64>> {
        let raw = doc.raw_field(field)?;
        let invalid = || format!("invalid {field}");
        if let Some(items) = raw.as_array()
            && items.len() > self.remaining()
        {
            // Validate every member first, preserving malformed-input diagnostics
            // without materializing a trace that cannot be used.
            for item in items {
                i64::deserialize(item).with_context(invalid)?;
            }
            return Err(Budget.into());
        }
        let values = Vec::<i64>::deserialize(raw).with_context(invalid)?;
        self.spend(values.len())?;
        Ok(values)
    }
}

impl Evidence<'_> {
    // Validate the complete (target, qualifier) set before a particular
    // instruction selects a single link, a set, or an ordered series.
    fn bind_role(&mut self, claim: &Document, role: &str) -> Result<Rc<IdSet>> {
        if let Some(ids) = self.roles.get(role) {
            return Ok(ids.clone());
        }
        check_operand(claim, self.argument, role).context(Invalid)?;
        let ids = Rc::new(self.argument.roles(role).collect());
        self.roles.insert(role.to_owned(), Rc::clone(&ids));
        Ok(ids)
    }

    pub(super) fn read(
        &mut self,
        engine: &mut Engine<'_>,
        input: &RecordInput,
        schema: Id,
    ) -> Result<Value> {
        let role = &input.role;
        let claim = engine.target;
        let source = if input.kind == Kind::Claim {
            claim
        } else {
            let id = single(self.bind_role(claim, role)?)?;
            if input.kind == Kind::Calibration {
                let original = engine.source_in_scope(self.id, id, Kind::Calibration)?;
                let field = input.field.as_deref().context(Invalid)?;
                check_record(original.fields.contains_key(field) && calibration_operand(field))?;
                match self.correction {
                    Some(notice) => engine.observation(notice)?,
                    None => original,
                }
            } else {
                self.operand(engine, id, role, input.kind)?
            }
        };
        for key in &input.links {
            ensure!(source.one(key)? == self.argument.one(key)?, OutsideScope);
        }
        ensure!(
            input
                .matching
                .iter()
                .all(|(k, v)| source.text_field(k) == Some(v.as_str())),
            Prerequisite
        );
        let Some(field) = &input.field else {
            return engine.json_input(schema, &source.fields);
        };
        let raw = source.fields.get(field).context(Invalid)?;
        let raw = match input.index {
            Some(i) => raw.get(i).context(Invalid)?,
            None => raw,
        };
        check_record(!input.int64 || raw.as_i64().is_some())?;
        if input.convert || matches!(engine.types[&schema], Type::Unit(_)) {
            let actual = source.text_field("unit").context(Invalid)?;
            let unit = if input.convert {
                *self.predicate.units.get(actual).context(UnsupportedUnit)?
            } else {
                ensure!(
                    actual == engine.types[&schema].unit()?.symbol,
                    UnsupportedUnit
                );
                schema
            };
            let value = engine.normalize(unit, Fraction::deserialize(raw).context(Invalid)?, 1)?;
            check_type(!input.convert || value.kind() == Some(schema))?;
            return Ok(value);
        }
        engine.reported(schema, raw, 1)
    }

    fn operand<'a>(
        &self,
        engine: &mut Engine<'a>,
        id: Id,
        role: &str,
        kind: Kind,
    ) -> Result<&'a Document> {
        let source = engine.scoped_source(self.id, id, kind)?;
        self.check_origin(engine, source, role)?;
        Ok(source)
    }

    fn check_origin(&self, engine: &mut Engine<'_>, source: &Document, role: &str) -> Result<()> {
        if self.predicate.observations.recorded.contains(role) {
            return Ok(());
        }
        // A field on a summary does not verify its underlying observations.
        // Require each such record to be read directly by the same rule.
        engine.require_originals(source)?;
        engine.check_quotes(source)?;
        if let Some(id) = source.optional("calibration")? {
            ensure!(
                self.argument.optional("calibration")? == Some(id),
                UnboundEvidence(id)
            );
        }
        Ok(())
    }

    fn report(&mut self, details: serde_json::Value) {
        self.receipt
            .branches
            .push(ReceiptBranch::Diagnostic(details));
    }

    pub(super) fn inspect(
        &mut self,
        test: &Test,
        reference: Option<Id>,
        engine: &mut Engine<'_>,
    ) -> Result<Value> {
        use Identities::*;
        use Test::*;
        let claim = engine.target;
        let argument = self.argument;
        let argument_id = self.id;
        let recorded = &self.predicate.observations.recorded;
        let mut records = |role: &str| {
            check_record(operand(role))?;
            self.bind_role(claim, role)
        };
        let mut single = |role: &str| single(records(role)?);
        let value = match test {
            Registration { matching, compare } => {
                if let Some(expected) = compare {
                    check_record(claim.field::<Comparison>("compare")? == *expected)?;
                    expected.resolve(claim)?;
                }
                let (plan, release) = (single("plan")?, single("release")?);
                let registered = engine.scoped_source(self.id, plan, Kind::Plan)?;
                let witness = engine.scoped_source(self.id, release, Kind::Occurrence)?;
                engine.check_quotes(witness)?;
                ensure!(
                    claim.agrees_on(registered, matching) && witness.released(plan)?,
                    "plan or controlled release mismatch"
                );
                ensure!(engine.grants.custody, "no acquisition trust basis");
                if self.initial {
                    self.receipt.check(
                        "acquisition policy",
                        Status::Pass,
                        "accepted local custody provenance under the pinned policy",
                        &[release],
                    );
                }
                true
            }
            Related { from, to } => {
                let (owner, target) = (single(from)?, single(to)?);
                let source = engine.source(self.id, owner)?;
                let destination = engine.source(self.id, target)?;
                let relation = reference.context(Invalid)?;
                let matched = engine.related(relation, source, destination, target)?;
                self.report(
                    json!({"relation":relation,"from":owner,"to":target,"matched":matched}),
                );
                matched
            }
            Difference {
                role,
                field,
                projection,
                unit,
                matching,
                compare,
            } => {
                let id = single(role)?;
                let d = self.operand(engine, id, role, Kind::Occurrence)?;
                let symbol = d.field::<&str>(unit)?;
                ensure!(
                    symbol == claim.field::<&str>(unit)? && claim.agrees_on(d, matching),
                    OutsideScope
                );
                let delta = if let Some(projection) = projection {
                    let trace = engine.trace(d, field)?;
                    projection.apply(&trace)?
                } else {
                    d.recorded_change(field)?
                };
                self.report(json!({"difference":delta}));
                if let Some(test) = compare {
                    return Ok(Value::decision(test.resolve(claim)?.test([delta; 2], true)));
                }
                // A free program can use the same checked change as a quantity.
                // A point unit would add its offset to a displacement.
                let definition = engine.definition(reference.context(Invalid)?, 1)?;
                let scale = definition.unit()?;
                ensure!(scale.symbol == symbol, UnsupportedUnit);
                check_type(engine.types[&scale.quantity].scalar()?.1.is_none())?;
                return scale.normalize(Fraction::integer(delta));
            }
            Present { role } => {
                // Checking membership never witnesses a read under this role.
                check_record(operand(role))?;
                check_operand(claim, argument, role).context(Invalid)?;
                argument.has_role(role)
            }
            All {
                role,
                field,
                value,
                count,
            } => {
                let items = records(role)?;
                check_record(!items.is_empty() && count.is_none_or(|n| n == items.len()))?;
                let mut all = true;
                for &id in items.iter() {
                    let d = engine.source_in_scope(self.id, id, Kind::Occurrence)?;
                    self.check_origin(engine, d, role)?;
                    all &= d.fields.get(field) == Some(value);
                }
                all
            }
            Distinct(selection) => {
                let mut operands = BTreeMap::new();
                let mut originals = BTreeSet::new();
                let check_all = matches!(selection, Count { role, .. } if !recorded.contains(role));
                let (items, key, subject) = match selection {
                    Count {
                        role, key, subject, ..
                    } => (records(role)?, Some(key), subject.as_ref()),
                    Operands { roles, key } => {
                        engine.spend(roles.len())?;
                        for role in roles {
                            let id = single(role)?;
                            if !recorded.contains(role) {
                                originals.insert(id);
                            }
                            operands.insert(role, id);
                        }
                        (
                            Rc::new(operands.values().copied().collect()),
                            key.as_ref(),
                            None,
                        )
                    }
                };
                check_record(!items.is_empty())?;
                let mut known = BTreeSet::new();
                let mut missing = Vec::new();
                for &id in items.iter() {
                    let d = engine.source_in_scope(self.id, id, Kind::Occurrence)?;
                    if check_all || originals.contains(&id) {
                        engine.check_quotes(d)?;
                    }
                    let who = match subject {
                        Some(name) => d.field::<&str>(name)?,
                        None => &d.subject,
                    };
                    ensure!(who == claim.subject, OutsideScope);
                    if let Some(key) = key {
                        if let Some(k) = d.text_field(key).filter(|k| !k.trim().is_empty()) {
                            known.insert(k);
                        } else {
                            missing.push(id);
                        }
                    }
                }
                if let Some(key) = key
                    && !missing.is_empty()
                {
                    self.receipt.unknown(key, "missing identity", &missing);
                }
                let distinct = key.map_or(items.len(), |_| known.len());
                let mut report =
                    json!({"records":items.len(),"distinct":distinct,"missing":missing.len()});
                if !operands.is_empty() {
                    report["operands"] = json!(operands);
                    if let Some(key) = key {
                        report["key"] = json!(key);
                    }
                }
                self.report(report);
                let bounds = [distinct as i128, (distinct + missing.len()) as i128];
                let (test, closed) = match selection {
                    Count { compare: None, .. } => return Ok(Value::decision(Some(true))),
                    Count {
                        role,
                        compare: Some(test),
                        ..
                    } => (test.resolve(claim)?, claim.has_role(role)),
                    Operands { roles, .. } => {
                        (IntervalTest::Within([roles.len() as i128; 2]), true)
                    }
                };
                return Ok(Value::decision(test.test(bounds, closed)));
            }
            Shared { role, parent } => {
                check_record(!audit_role(parent))?;
                let roots = records(role)?;
                ensure!(roots.len() >= 2, "need more witnesses");
                // Reaching another root also counts, even before its own traversal.
                let mut other_lineages = roots.as_ref().clone();
                let mut direct = BTreeSet::new();
                let mut shared = None;
                let mut complete = true;
                for &root in roots.iter() {
                    let first = engine.scoped_source(self.id, root, Kind::Derivation)?;
                    if !first.has_role(parent) {
                        self.receipt.unknown(parent, "missing parent", &[root]);
                        complete = false;
                    }
                    // The queue deduplicates diamonds within this lineage.
                    // Only a different lineage establishes shared ancestry.
                    let mut lineage = crate::store::BreadthFirst::new([root]);
                    while let Some((child, _)) = lineage.pop() {
                        let doc = engine.document(child)?;
                        for id in doc.distinct_targets(parent) {
                            if !engine.linked_source(child, id)?.is_some_and(|d| {
                                matches!(d.kind, Kind::Occurrence | Kind::Derivation)
                            }) {
                                self.receipt.unknown(parent, "invalid parent", &[child, id]);
                                complete = false;
                                continue;
                            };
                            if child == root {
                                direct.insert(id);
                            }
                            if id != root && other_lineages.contains(&id) {
                                shared.get_or_insert(id);
                            } else {
                                lineage.extend([id]);
                            }
                        }
                    }
                    other_lineages.extend(lineage.seen);
                }
                self.report(json!({"records":roots.len(),"parents":direct.len(),"shared":shared}));
                return Ok(Value::decision(
                    shared.map(|_| true).or(complete.then_some(false)),
                ));
            }
            Embedding(spec) => {
                check_record(!audit_role(&spec.unit))?;
                let mut profile = |role: &str| -> Result<_> {
                    engine.scoped_source(argument_id, single(role)?, Kind::Profile)
                };
                let (a, b) = (profile(&spec.source)?, profile(&spec.target)?);
                let name = a.field::<&str>(&spec.frame)?;
                ensure!(
                    !name.trim().is_empty() && name == b.field::<&str>(&spec.frame)?,
                    OutsideScope
                );
                let f: Projection = a.field(&spec.projection)?;
                let g: Projection = b.field(&spec.projection)?;
                // Differences of signed positions span the full unsigned grid.
                // Compare in the projection's exact domain, including negative targets.
                let m = i128::from(a.field::<u64>(&spec.limit)?);
                let n = i128::from(b.field::<u64>(&spec.limit)?);
                let units = [a.one(&spec.unit)?, b.one(&spec.unit)?];
                let scale = engine.linear_ratio(units)?;
                let [ticks, denominator] = scale.into();
                let (factor, places) = if let Some(required) = spec.ratio {
                    check_type(required == scale)?;
                    (json!(scale), None)
                } else {
                    let p = ticks.checked_ilog10().context(Incompatible)?;
                    check_type(p <= 18 && denominator == 1 && ticks == 10_i128.pow(p))?;
                    (json!(ticks), Some(p))
                };
                let project = |trace: &[i64]| -> Result<_> {
                    let x = f.apply(trace)?;
                    ensure!((0..=m).contains(&x), "trace outside source domain");
                    Ok((x, if f == g { x } else { g.apply(trace)? }))
                };
                let witness = |trace: &[i64], x: i128, y: i128| json!({"trace":trace,"source_ticks":x,"target_ticks":y});
                let mut cases = Vec::new();
                let mut counter = None;
                for &id in records(&spec.samples)?.iter() {
                    let doc = engine.scoped_source(self.id, id, Kind::Occurrence)?;
                    if !recorded.contains(&spec.samples) {
                        engine.check_quotes(doc)?;
                    }
                    let trace = engine.trace(doc, &spec.field)?;
                    let (x, y) = project(&trace)?;
                    let inside = (0..=n).contains(&y);
                    let target = places.map_or_else(|| scale.in_units(y), |p| decimal(y, p));
                    cases.push(
                        json!({"source_ticks":x,"target":target,"within_target_grid":inside}),
                    );
                    if f != g && (x != y || !inside) {
                        counter = Some(witness(&trace, x, y));
                    }
                }
                self.report(json!({"reference_cases":cases,"units":units}));
                if f == g {
                    self.report(if m <= n {
                        json!({"mapping":"exact","domain_ticks":[0,m],"ticks_per_target_unit":factor})
                    } else {
                        json!({"mapping":"partial","domain_ticks":[0,n],"first_excluded_tick":n+1})
                    });
                    return Ok(Value::decision(Some(m <= n)));
                }
                // Validate the boundary witness with the same selectors as the samples.
                if counter.is_none() && n < m {
                    let span = n + 1;
                    let high = span.min(i128::from(i64::MAX));
                    let trace: Vec<_> = spec
                        .probe
                        .iter()
                        .map(|pos| match pos {
                            Boundary::Low => (high - span) as i64,
                            Boundary::High => high as i64,
                        })
                        .collect();
                    if let Ok((x, y)) = project(&trace)
                        && x > n
                    {
                        let mut example = witness(&trace, x, y);
                        example["basis"] = json!("declared-domain");
                        counter = Some(example);
                    }
                }
                let Some(witness) = counter else {
                    self.receipt
                        .open_named("definition-equivalence", &[], "different projections");
                    return Ok(Value::Unknown);
                };
                self.report(json!({"mapping":"counterexample","witness":witness}));
                false
            }
        };
        Ok(Value::decision(Some(value)))
    }
}

fn single(ids: Rc<IdSet>) -> Result<Id> {
    check_record(ids.len() == 1)?;
    ids.first().copied().context(Invalid)
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Position {
    First,
    Last,
    Min,
    Max,
    At(usize),
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
pub(super) struct Projection([Position; 2]);

impl Projection {
    fn apply(self, trace: &[i64]) -> Result<i128> {
        let [left, right] = self.0;
        let select = |pos| {
            match pos {
                Position::At(i) => trace.get(i),
                Position::First => trace.first(),
                Position::Last => trace.last(),
                Position::Min => trace.iter().min(),
                Position::Max => trace.iter().max(),
            }
            .copied()
            .map(i128::from)
            .context(Invalid)
        };
        Ok(select(right)? - select(left)?)
    }
}

fn decimal(value: i128, places: u32) -> String {
    if places == 0 {
        return value.to_string();
    }
    let places = places as usize;
    let mut digits = format!("{:0width$}", value.unsigned_abs(), width = places + 1);
    digits.insert(digits.len() - places, '.');
    if value < 0 {
        digits.insert(0, '-');
    }
    digits
}

/// Compute both endpoints independently for each member. The sequence exposes
/// the envelope followed by the intersection, including a reversed empty pair.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ranges {
    pub role: String,
    field: String,
    #[serde(default)]
    difference: bool,
    /// Per-observation parameters in both endpoint signatures, before shared arguments.
    #[serde(default)]
    context: Vec<String>,
    #[serde(default, deserialize_with = "present_field")]
    distinct: Option<String>,
    minimum: usize,
    pub args: Vec<usize>,
}

impl Ranges {
    pub fn bind(
        &self,
        links: &mut Bindings<'_>,
        predicate: &mut Predicate,
        engine: &mut Engine<'_>,
        depth: usize,
    ) -> Result<()> {
        check_record(
            operand(&self.role)
                && !predicate.observations.recorded.contains(&self.role)
                && label(&self.field)
                && self.distinct.as_deref().is_none_or(label)
                && self.minimum > 0
                && !self.context.contains(&self.field)
                && engine
                    .meter
                    .arity
                    .permits(1 + self.args.len() + self.context.len()),
        )?;
        let [lower, upper, unit] = match &predicate.endpoints {
            Some(([a, b], unit)) => [a.id, b.id, *unit],
            None => [
                links.one("lower")?,
                links.one("upper")?,
                links.one("range-unit")?,
            ],
        };
        let mut endpoint = |id| -> Result<_> {
            let program = engine.function(id, depth)?;
            if !self.context.is_empty() {
                let parameters = &program.signature.parameters;
                check_type(
                    parameters.len() == 1 + self.context.len() + self.args.len()
                        && parameters[1..=self.context.len()]
                            .iter()
                            .map(|(name, _)| name)
                            .eq(&self.context),
                )?;
            }
            Ok(program)
        };
        predicate.endpoints = Some(([endpoint(lower)?, endpoint(upper)?], unit));
        engine.definition(unit, depth)?.unit()?;
        Ok(())
    }
}

pub(super) struct Ranging {
    intervals: Vec<MeasurementInterval>,
    hull: [i128; 2],
    joint: [i128; 2],
}

impl Evidence<'_> {
    pub fn ranges(
        &mut self,
        engine: &mut Engine<'_>,
        spec: &Ranges,
        schema: Id,
        mut args: Vec<Value>,
    ) -> Result<Value> {
        let claim = engine.target;
        let argument = self.argument;
        self.bind_role(claim, &spec.role)?;
        let quantity = engine.types[&schema].item()?;
        let ([lower, upper], unit) = self.predicate.endpoints.as_ref().context(Invalid)?;
        let unit = engine.types[unit].unit()?.clone();
        check_type(
            unit.quantity == quantity
                && (!spec.difference || engine.types[&quantity].scalar()?.1.is_none()),
        )?;
        ensure!(
            claim.text_field("unit") == Some(&unit.symbol),
            UnsupportedUnit
        );
        let source = argument.optional("calibration")?;
        let coordinates = source
            .map(|id| {
                crate::evaluation::usage::MeasurementUse::calibration_use(
                    argument,
                    Some(engine.document(id)?),
                )
                .required()
            })
            .transpose()?;
        let mut distinct = BTreeSet::new();
        let mut intervals = Vec::new();
        args.splice(
            ..0,
            std::iter::repeat_n(Value::Unknown, 1 + spec.context.len()),
        );
        let ids: Vec<_> = argument.distinct_targets(&spec.role).collect();
        ensure!(ids.len() >= spec.minimum, Prerequisite);
        for &id in &ids {
            let doc = self.operand(engine, id, &spec.role, Kind::Occurrence)?;
            ensure!(
                doc.optional("calibration")? == source
                    && coordinates.is_none_or(|(mode, event)| doc.text_field("mode") == Some(mode)
                        && doc.field::<i64>("event").ok() == Some(event))
                    && doc.text_field("unit") == Some(&unit.symbol),
                OutsideScope
            );
            if let Some(key) = &spec.distinct {
                let v = doc.field::<&str>(key)?;
                ensure!(!v.trim().is_empty() && distinct.insert(v), Prerequisite);
            }
            let value = if spec.difference {
                Fraction::integer(doc.recorded_change(&spec.field)?)
            } else {
                doc.field(&spec.field)?
            };
            args[0] = unit.normalize(value)?;
            for (index, field) in spec.context.iter().enumerate() {
                let schema = lower.signature.parameters[index + 1].1;
                args[index + 1] =
                    engine.reported(schema, doc.raw_field(field).context(Invalid)?, 1)?;
            }
            let mut endpoint = |program: &Rc<_>| -> Result<i128> {
                let [n, d] = unit
                    .express(engine.invoke(program, &args, 1)?.number()?)?
                    .into();
                check_type(d == 1)?;
                Ok(n)
            };
            let pair = [endpoint(lower)?, endpoint(upper)?];
            check_record(pair[0] <= pair[1])?;
            intervals.push(MeasurementInterval(pair));
        }
        let mut hull = intervals[0].0;
        let mut joint = hull;
        for &MeasurementInterval([low, high]) in &intervals[1..] {
            hull = [hull[0].min(low), hull[1].max(high)];
            joint = [joint[0].max(low), joint[1].min(high)];
        }
        self.receipt.pass(
            "arithmetic replay",
            "evaluated both interval endpoints for each observation",
            &ids,
        );
        let values = hull
            .into_iter()
            .chain(joint)
            .map(|n| unit.normalize(Fraction::integer(n)))
            .collect::<Result<Vec<_>>>()?;
        self.ranges = Some(Ranging {
            intervals,
            hull,
            joint,
        });
        // Two ranges in one argument can have the same schema. Address the
        // transient sequence by its contents so later calls cannot replace
        // an earlier register. Only the observations are cited as evidence.
        let sequence = Id::blob(&serde_json::to_vec(&values)?);
        Ok(engine.group_value(schema, sequence, values))
    }

    pub fn score(&mut self, outcome: Option<bool>) {
        self.score = Some(match outcome {
            Some(true) => Status::Pass,
            Some(false) => Status::Fail,
            None => Status::Unknown,
        });
    }

    pub fn branch(self, engine: &Engine<'_>, result: Standing) -> Result<Option<ReceiptBranch>> {
        let claim = engine.target;
        if let Some(score) = self.score
            && claim.score_only()
        {
            self.receipt.check(
                "forecast score",
                score,
                "evaluated the registered criterion",
                &self.argument.roles("plan").collect::<Vec<_>>(),
            );
        }
        let Some(data) = self.ranges else {
            return Ok(match (self.correction, self.score) {
                (condition, Some(score)) => Some(ReceiptBranch::Score {
                    argument: self.id,
                    condition,
                    criterion: claim.field("predicate")?,
                    score,
                    result: (!claim.score_only()).then_some(result),
                }),
                (Some(condition), None) => Some(ReceiptBranch::Review { condition, result }),
                _ => None,
            });
        };
        let calibration = self.argument.optional("calibration")?;
        Ok(Some(ReceiptBranch::Measurement {
            calibration,
            event: calibration
                .map(|_| self.argument.field("event"))
                .transpose()?,
            hull: MeasurementInterval(data.hull),
            joint: MeasurementInterval(data.joint),
            intervals: data.intervals,
            mode: calibration
                .map(|id| engine.document(id)?.field("mode"))
                .transpose()?,
            notice: self.correction,
            physical: result,
            score: self.score.unwrap_or(Status::NotApplicable),
            unit: claim.field("unit")?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::decimal;

    #[test]
    fn signed_millimetres_preserve_the_full_micrometre_range() {
        for (value, expected) in [
            (i64::MIN, "-9223372036854775.808"),
            (-1001, "-1.001"),
            (-1000, "-1.000"),
            (-999, "-0.999"),
            (-125, "-0.125"),
            (-1, "-0.001"),
            (0, "0.000"),
            (1, "0.001"),
            (1000, "1.000"),
            (i64::MAX, "9223372036854775.807"),
        ] {
            assert_eq!(decimal(i128::from(value), 3), expected);
        }
    }
}
