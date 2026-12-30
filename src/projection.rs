use crate::prelude::*;
use crate::{
    evaluation::{Query, RebuiltReceipt, Receipt, ReceiptBranch, Status, default_byte_limit},
    profile::{
        FieldPart, MAX_JSON_DEPTH, PROFILE_ID, PUBLIC, PublicKey, RESEARCH_POLICY, attest, link,
    },
    science::Comparison,
    store::{Archive, ArchiveError, InventoryReader, ObjectAvailability, ReadBudget, Snapshot},
};
use serde_json::Value;

/// Signature role for a field selection. It confers no scoring authority.
pub const SELECTED_FIELDS: &str = "selected-fields";
/// The registered profile name is committed by signed arguments and receipts.
pub(crate) const REGISTERED: &str = "certified-hull";

json_object! {
    /// Public labels and an explicit allowlist. Paths remain in the private mapping.
    #[derive(Debug, Clone)]
    pub struct DisclosureSelection {
        pub subject: String,
        pub scope: String,
        #[serde(deserialize_with = "unique_json::named")]
        pub fields: BTreeMap<String, DisclosureField>,
        /// Reproduce a private interpretation using only these published fields.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub preserves: Option<Preservation>,
    }
}

json_object! {
    #[derive(Debug, Clone)]
    pub struct Preservation {
        pub interpretation: Id,
        pub method: Id,
    }
}

json_object! {
    #[derive(Debug, Clone)]
    pub struct DisclosureField {
        pub source: DisclosureSource,
        pub path: Vec<FieldPart>,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DisclosureSource {
    Receipt,
    Claim,
    Dependency(Id),
}

impl DisclosureSelection {
    fn projection(
        &self,
        receipt: &Document,
        evidence: &Receipt,
        horizon: &InventoryReader<'_>,
        budget: &mut ReadBudget,
        registered: Option<&Document>,
    ) -> Result<Document> {
        use ArchiveError::{DisclosureLimit, InvalidDisclosureSelection};
        ensure!(
            registered.is_some()
                || !self.fields.is_empty()
                    && !self.subject.trim().is_empty()
                    && !self.scope.trim().is_empty(),
            InvalidDisclosureSelection
        );
        ensure!(
            self.fields.len() <= crate::science::MAX_ITEMS,
            DisclosureLimit
        );
        let mut sources = BTreeMap::<_, Vec<_>>::new();
        for (name, field) in &self.fields {
            ensure!(
                crate::science::label(name) && field.path.len() <= MAX_JSON_DEPTH,
                InvalidDisclosureSelection
            );
            sources
                .entry(field.source)
                .or_default()
                .push((name, &field.path));
        }
        let mut values = serde_json::Map::new();
        // Bound repeated or overlapping selections before copying the values.
        let mut remaining = crate::wire::MAX_BYTES;
        for (source, paths) in sources {
            let loaded;
            let doc = match (source, registered) {
                (DisclosureSource::Receipt, _) => receipt,
                (DisclosureSource::Claim, Some(claim)) => claim,
                (DisclosureSource::Claim, None) => {
                    loaded = horizon.read_bounded(receipt.one("claim")?, budget)?;
                    ensure!(loaded.kind == Kind::Claim, InvalidDisclosureSelection);
                    &loaded
                }
                (DisclosureSource::Dependency(id), _) => {
                    ensure!(
                        id.is_record() && evidence.dependencies.contains(&id),
                        InvalidDisclosureSelection
                    );
                    loaded = horizon.read_bounded(id, budget)?;
                    &loaded
                }
            };
            for (name, path) in paths {
                let value = doc.field_at(path).context(InvalidDisclosureSelection)?;
                remaining = remaining
                    .checked_sub(serde_json::to_vec(value)?.len())
                    .context(DisclosureLimit)?;
                values.insert(name.clone(), value.clone());
            }
        }
        let fields = if registered.is_some() {
            values.insert(
                "omissions".into(),
                json!(["readings", "guarantees", "calibration", "physical verdicts"]),
            );
            Value::Object(values)
        } else {
            json!({"method":SELECTED_FIELDS,"values":values})
        };
        Document::new(Kind::Projection, &self.subject, &self.scope, fields, vec![])
    }
}

/// Serialization describes a completed disclosure. The archive is a separate artifact.
#[derive(Serialize)]
pub struct Projection {
    #[serde(skip)]
    pub archive: Archive,
    pub head: Id,
    pub projection: Id,
    pub attestation: Id,
    pub private_mapping: Id,
    pub queries: Vec<Query>,
}

/// Only this registration can authorize a criterion. A user-supplied selection
/// of the same fields has no such authority.
static CRITERIA: std::sync::LazyLock<[(&str, Comparison); 2]> = std::sync::LazyLock::new(|| {
    [
        ("above", Comparison::Above("threshold".into())),
        ("within", Comparison::Within("band".into())),
    ]
});

impl Comparison {
    pub(crate) fn disclosable(&self) -> bool {
        CRITERIA.iter().any(|(_, allowed)| allowed == self)
    }
}

pub(crate) fn registered(claim: &Document, source: &Document) -> bool {
    claim.agrees_on(source, &["unit"])
        && CRITERIA
            .iter()
            .all(|(_, rule)| claim.agrees_on(source, &[rule.field()]))
}

impl DisclosureSelection {
    /// Compile the restricted registration to the same field paths as any other
    /// disclosure. Read the branch from the verified receipt at its own horizon.
    fn registered(mut documents: Documents, replay: &RebuiltReceipt) -> Result<(Self, Document)> {
        use DisclosureSource::{Claim, Receipt};
        use FieldPart::{Index, Key};
        use ReceiptBranch::*;
        let incomplete = "projection needs one reproducible, complete measurement branch";
        let verified = &replay.receipt;
        ensure!(
            verified.horizon_complete && verified.argument_evidence.len() == 1,
            incomplete
        );
        let claim = documents.remove(&replay.query.target).context(incomplete)?;
        match verified.branches.as_slice() {
            [
                Measurement {
                    calibration: Some(_),
                    mode: Some(_),
                    event: Some(_),
                    ..
                },
                Calculation { .. },
            ] => {
                let argument = documents
                    .get(&verified.argument_evidence[0].argument)
                    .context(incomplete)?;
                let plan = documents.get(&argument.one("plan")?).context(incomplete)?;
                let release = argument.one("release")?;
                ensure!(
                    registered(&claim, plan)
                        && verified
                            .checks
                            .iter()
                            .any(|v| v.test == "acquisition policy"
                                && v.status == Status::Pass
                                && v.inputs == [release]),
                    "projection needs a verified registration"
                );
            }
            [CertifiedHull { .. }] => {}
            _ => bail!(incomplete),
        }
        ensure!(
            !claim.field::<&str>("unit")?.trim().is_empty(),
            "missing hull unit"
        );
        let mut fields = BTreeMap::new();
        let mut include = |name: &str, source| {
            let path = match source {
                Receipt => vec![
                    Key("original_transcript".into()),
                    Key("branches".into()),
                    Index(0),
                    Key(name.into()),
                ],
                _ => vec![Key(name.into())],
            };
            fields.insert(name.into(), DisclosureField { source, path });
        };
        for name in ["event", "mode", "hull"] {
            include(name, Receipt);
        }
        include("unit", Claim);
        for (_, test) in CRITERIA.iter() {
            if claim.fields.contains_key(test.field()) {
                test.resolve(&claim)?;
                include(test.field(), Claim);
            }
        }
        let selection = Self {
            subject: claim.subject.clone(),
            scope: claim.scope.clone(),
            preserves: None,
            fields,
        };
        Ok((selection, claim))
    }
}

fn registered_queries(
    archive: &Archive,
    disclosure: &Document,
    projection: Id,
    signer: &str,
    access: Id,
) -> Result<(Vec<Query>, Value)> {
    let rules = CRITERIA
        .iter()
        .filter(|(_, r)| disclosure.fields.contains_key(r.field()))
        .collect::<Vec<_>>();
    ensure!(!rules.is_empty(), "no registered hull criterion");
    let trust = json!({
        "keys": {"projection": [signer]},
        "basis": "recipient must admit the projection signer independently",
    });
    let policy = Document::new(Kind::Policy, signer, RESEARCH_POLICY, trust, vec![])?;
    let policy = archive.document(&policy, access)?;
    // The score and the independent physical question use identical operands.
    let mut claim = disclosure.clone();
    claim.kind = Kind::Claim;
    claim.fields.remove("hull");
    claim.fields.remove("omissions");
    let mut queries = vec![];
    for (prefix, score) in [("score-", true), ("", false)] {
        if score {
            claim.fields.insert("score_only".into(), json!(true));
        } else {
            claim.fields.remove("score_only");
        }
        for &(name, rule) in &rules {
            claim
                .fields
                .insert("predicate".into(), json!(format!("{prefix}{name}")));
            claim.fields.insert("compare".into(), json!(rule));
            let target = archive.document(&claim, access)?;
            let arg = archive.document(
                &Document::new(
                    Kind::Argument,
                    &claim.subject,
                    &claim.scope,
                    json!({"method":REGISTERED}),
                    vec![link("claim", target), link("projection", projection)],
                )?,
                access,
            )?;
            queries.push(Query {
                target,
                arguments: arg.into(),
                policy,
                budget: 10000,
                byte_limit: default_byte_limit(),
                previous_receipts: vec![],
                required_notices: vec![],
                current_at: None,
            });
        }
    }
    let mapping = json!({
        "method":REGISTERED,
        "preserves":rules.iter().map(|(name,_)|format!("score-{name}")).collect::<Vec<_>>(),
        "omits":["joint bounds","physical standing"]
    });
    Ok((queries, mapping))
}

impl Archive {
    /// Authenticate and recompute the stated equation on public values. This
    /// does not verify withheld inputs, present standing or absence of notices.
    pub fn verify_disclosure(
        &self,
        head: Id,
        policy: Id,
        projection: Id,
        attestation: Id,
        budget: usize,
    ) -> Result<crate::science::Calculation> {
        use crate::science::Problem::{ConclusionMismatch, Invalid};
        self.with_read_view(|| {
            let view = self.inventory_reader(head)?;
            let mut bytes = ReadBudget::standard();
            let doc = view.read_bounded(projection, &mut bytes)?;
            ensure!(
                doc.kind == Kind::Projection
                    && doc.inputs.is_empty()
                    && doc.fields.len() == 3
                    && doc.text_field("method") == Some(SELECTED_FIELDS),
                Invalid
            );
            let policy = view.read_bounded(policy, &mut bytes)?;
            let keys = policy.role_keys()?;
            view.read_bounded(attestation, &mut bytes)?.attested_by(
                projection,
                &doc.scope,
                SELECTED_FIELDS,
                Some(keys.get(SELECTED_FIELDS).context(Invalid)?),
            )?;
            let proof = doc.raw_field("preserves")?;
            let method = Id::deserialize(&proof["method"]).context(Invalid)?;
            let (expected, result) =
                doc.disclosure_proof(&view, method, &policy, budget, &mut bytes)?;
            ensure!(proof == &expected, ConclusionMismatch);
            Ok(result)
        })
    }

    /// Sign selected values or the registered scoring hull of a verified receipt.
    /// The caller retains the private mapping and publishes only the new archive.
    pub fn project(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
        access: Id,
        selection: Option<&DisclosureSelection>,
    ) -> Result<Projection> {
        self.deferred_batch(|| self.prepare_projection(s, receipt, key, access, selection))
    }

    pub(crate) fn prepare_projection(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
        access: Id,
        selection: Option<&DisclosureSelection>,
    ) -> Result<Projection> {
        debug_assert!(!self.db.is_autocommit());
        let (recorded, horizon, replay, documents) = self.verified_receipt(s, receipt)?;
        let mut budget = ReadBudget::new(replay.bytes_left);
        let grant = InventoryReader::materialized(self, s).projection_grant(
            receipt,
            access,
            &mut budget,
        )?;
        let reader = InventoryReader::materialized(self, &horizon);
        let evidence = &replay.receipt;
        let (preset, claim);
        let (fields, registration, role, title) = match (selection, documents) {
            (Some(fields), _) => (fields, None, SELECTED_FIELDS, SELECTED_FIELDS),
            (None, records) => {
                (preset, claim) = DisclosureSelection::registered(records, &replay)?;
                (&preset, Some(&claim), "projection", "certified hull")
            }
        };
        let mut doc = fields.projection(&recorded, evidence, &reader, &mut budget, registration)?;
        if let Some(proof) = &fields.preserves {
            let policy = reader.read_bounded(replay.query.policy, &mut budget)?;
            let (statement, calculation) = doc.disclosure_proof(
                &reader,
                proof.method,
                &policy,
                replay.query.budget,
                &mut budget,
            )?;
            ensure!(
                evidence.frontier.is_empty()
                    && evidence.horizon_complete
                    && evidence
                        .typed_results()
                        .any(|r| r.derivation == proof.interpretation
                            && r.calculation.value == calculation.value),
                crate::science::Problem::ConclusionMismatch
            );
            doc.fields.insert("preserves".into(), statement);
        }
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let access = archive.blob(&grant, public)?.id;
        let projection = archive.document(&doc, access)?;
        let attestation = archive.document(
            &attest(projection, &doc.scope, role, RESEARCH_POLICY, key)?,
            access,
        )?;
        let signer = PublicKey::from(key.verifying_key()).to_string();
        let (queries, mut mapping_fields) = if let Some(selection) = selection {
            (
                vec![],
                json!({"method":SELECTED_FIELDS,"selection":selection}),
            )
        } else {
            registered_queries(&archive, &doc, projection, &signer, access)?
        };
        mapping_fields["profile"] = json!(PROFILE_ID.to_string());
        let projected = archive.snapshot(title, BTreeSet::new())?;
        let source_head = self.deposit_manifest(s)?;
        let target_head = self.deposit_manifest(&projected)?;
        let private = self.blob(br#"{"purposes":["custody"],"version":1}"#, public)?;
        ensure!(
            private.availability == ObjectAvailability::Available,
            ArchiveError::ProjectionMappingAccessWithdrawn
        );
        let mapping = self.document(
            &Document::new(
                Kind::Mapping,
                &signer,
                &doc.scope,
                mapping_fields,
                vec![
                    link("source-inventory", source_head),
                    link("target-inventory", target_head),
                    link("source", receipt),
                    link("target", projection),
                ],
            )?,
            private.id,
        )?;
        Ok(Projection {
            archive,
            head: target_head,
            projection,
            attestation,
            queries,
            private_mapping: mapping,
        })
    }
}
