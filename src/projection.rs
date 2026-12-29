use crate::{
    evaluation::{Query, Receipt, ReceiptBranch, Status, default_byte_limit},
    profile::{
        Document, FieldPart, Kind, MAX_JSON_DEPTH, PROFILE_ID, PUBLIC, PublicKey, RESEARCH_POLICY,
        attest, link,
    },
    science::Comparison,
    store::{Archive, ArchiveError, InventoryReader, ObjectAvailability, ReadBudget, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Signature role for a field selection. It confers no scoring authority.
pub const SELECTED_FIELDS: &str = "selected-fields";
/// The registered profile name is committed by signed arguments and receipts.
pub(crate) const REGISTERED: &str = "certified-hull";

crate::profile::unique_json::json_object! {
    /// Public labels and an explicit allowlist. Paths remain in the private mapping.
    #[derive(Debug, Clone)]
    pub struct DisclosureSelection {
        pub subject: String,
        pub scope: String,
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub fields: BTreeMap<String, DisclosureField>,
    }
}

crate::profile::unique_json::json_object! {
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
    fn values(
        &self,
        receipt: &Document,
        evidence: &Receipt,
        horizon: &InventoryReader<'_>,
        budget: &mut ReadBudget,
        registered: Option<&Document>,
    ) -> Result<Value> {
        use ArchiveError::{DisclosureLimit, InvalidDisclosureSelection};
        if registered.is_none() {
            ensure!(
                !self.fields.is_empty()
                    && !self.subject.trim().is_empty()
                    && !self.scope.trim().is_empty(),
                InvalidDisclosureSelection
            );
        }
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
        Ok(Value::Object(values))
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
fn criteria() -> [(&'static str, Comparison); 2] {
    [
        ("above", Comparison::Above("threshold".into())),
        ("within", Comparison::Within("band".into())),
    ]
}

impl Comparison {
    fn field(&self) -> &str {
        match self {
            Self::Above(name) | Self::Within(name) | Self::Equal(name) => name,
        }
    }

    pub(crate) fn disclosable(&self) -> bool {
        criteria().iter().any(|(_, allowed)| allowed == self)
    }
}

pub(crate) fn registered(claim: &Document, source: &Document) -> bool {
    claim.agrees_on(source, &["unit"])
        && criteria()
            .iter()
            .all(|(_, rule)| claim.agrees_on(source, &[rule.field()]))
}

impl DisclosureSelection {
    /// Compile the restricted registration to the same field paths as any other
    /// disclosure. Read the branch from the verified receipt at its own horizon.
    fn registered(
        view: &InventoryReader<'_>,
        query: &Query,
        verified: &Receipt,
        claim: &Document,
    ) -> Result<Self> {
        use FieldPart::{Index, Key};
        use ReceiptBranch::*;
        let incomplete = "projection needs one reproducible, complete measurement branch";
        ensure!(
            verified.horizon_complete && verified.argument_evidence.len() == 1,
            incomplete
        );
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
                let argument = view.read(query.arguments[0])?;
                let plan = view.read(argument.one("plan")?)?;
                let release = argument.one("release")?;
                ensure!(
                    registered(claim, &plan)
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
            _ => anyhow::bail!(incomplete),
        }
        ensure!(
            !claim.field::<&str>("unit")?.trim().is_empty(),
            "missing hull unit"
        );
        let mut fields = BTreeMap::new();
        let mut add = |name: &str, source, path| {
            fields.insert(name.to_owned(), DisclosureField { source, path });
        };
        for name in ["event", "mode", "hull"] {
            add(
                name,
                DisclosureSource::Receipt,
                vec![
                    Key("original_transcript".into()),
                    Key("branches".into()),
                    Index(0),
                    Key(name.into()),
                ],
            );
        }
        add("unit", DisclosureSource::Claim, vec![Key("unit".into())]);
        for (_, test) in criteria() {
            let name = test.field();
            if claim.fields.contains_key(name) {
                test.resolve(claim)?;
                add(name, DisclosureSource::Claim, vec![Key(name.into())]);
            }
        }
        Ok(Self {
            subject: claim.subject.clone(),
            scope: claim.scope.clone(),
            fields,
        })
    }
}

fn registered_queries(
    archive: &Archive,
    disclosure: &Document,
    projection: Id,
    signer: &str,
    access: Id,
) -> Result<(Vec<Query>, Value)> {
    let rules = criteria()
        .into_iter()
        .filter(|(_, r)| disclosure.fields.contains_key(r.field()))
        .collect::<Vec<_>>();
    ensure!(!rules.is_empty(), "no registered hull criterion");
    let trust = json!({
        "keys": {"projection": [signer]},
        "basis": "recipient must admit the projection signer independently",
    });
    let policy = Document::new(Kind::Policy, signer, RESEARCH_POLICY, trust, vec![])?;
    let policy = archive.document(&policy, access)?;
    let mut context = disclosure.clone();
    context.kind = Kind::Claim;
    context.fields.remove("hull");
    context.fields.remove("omissions");
    let mut queries = vec![];
    for score in [true, false] {
        for (name, rule) in &rules {
            let mut claim = context.clone();
            let predicate = if score {
                format!("score-{name}")
            } else {
                name.to_string()
            };
            claim
                .fields
                .insert("predicate".into(), Value::String(predicate));
            claim.fields.insert("compare".into(), json!(rule));
            if score {
                claim.fields.insert("score_only".into(), json!(true));
            }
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
        let (recorded, horizon, replay) = self.verified_receipt(s, receipt)?;
        let mut budget = ReadBudget::new(replay.bytes_left);
        let grant = InventoryReader::materialized(self, s).projection_grant(
            receipt,
            access,
            &mut budget,
        )?;
        let reader = InventoryReader::materialized(self, &horizon);
        let claim;
        let preset;
        let (fields, registration) = if let Some(custom) = selection {
            (custom, None)
        } else {
            claim = reader.read(replay.query.target)?;
            preset =
                DisclosureSelection::registered(&reader, &replay.query, &replay.receipt, &claim)?;
            (&preset, Some(&claim))
        };
        let mut values = fields.values(
            &recorded,
            &replay.receipt,
            &reader,
            &mut budget,
            registration,
        )?;
        let (role, title) = if selection.is_some() {
            values = json!({"method":SELECTED_FIELDS,"values":values});
            (SELECTED_FIELDS, SELECTED_FIELDS)
        } else {
            values["omissions"] =
                json!(["readings", "guarantees", "calibration", "physical verdicts"]);
            ("projection", "certified hull")
        };
        let doc = Document::new(
            Kind::Projection,
            &fields.subject,
            &fields.scope,
            values,
            vec![],
        )?;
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
