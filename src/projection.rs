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

crate::profile::unique_json::json_object! {
    /// Public labels and an explicit allowlist. Paths remain in the private mapping.
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct DisclosureSelection {
        pub subject: String,
        pub scope: String,
        #[serde(deserialize_with = "crate::profile::unique_json::named")]
        pub fields: BTreeMap<String, DisclosureField>,
    }
}

crate::profile::unique_json::json_object! {
    #[derive(Debug, Clone, Serialize)]
    #[serde(deny_unknown_fields)]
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
    fn select(
        &self,
        receipt: &Document,
        evidence: &Receipt,
        horizon: &InventoryReader<'_>,
        budget: &mut ReadBudget,
    ) -> Result<Document> {
        use ArchiveError::{DisclosureLimit, InvalidDisclosureSelection};
        ensure!(
            !self.fields.is_empty()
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
            let doc = match source {
                DisclosureSource::Receipt => receipt,
                DisclosureSource::Claim => {
                    loaded = horizon.read_bounded(receipt.one("claim")?, budget)?;
                    ensure!(loaded.kind == Kind::Claim, InvalidDisclosureSelection);
                    &loaded
                }
                DisclosureSource::Dependency(id) => {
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
        Document::new(
            Kind::Projection,
            &self.subject,
            &self.scope,
            json!({"method":SELECTED_FIELDS, "values":values}),
            vec![],
        )
    }
}

pub struct Projection {
    pub archive: Archive,
    pub head: Id,
    pub projection: Id,
    pub attestation: Id,
    pub queries: Vec<Query>,
    pub private_mapping: Id,
}
/// A custodian may disclose only the two registered numerical fields.
fn permitted() -> [(&'static str, Comparison); 2] {
    [
        ("above", Comparison::Above("threshold".into())),
        ("within", Comparison::Within("band".into())),
    ]
}

impl Comparison {
    pub(crate) fn disclosed_field(&self) -> &str {
        match self {
            Self::Above(name) | Self::Within(name) | Self::Equal(name) => name,
        }
    }

    pub(crate) fn disclosable(&self) -> bool {
        permitted().iter().any(|(_, allowed)| allowed == self)
    }
}

pub(crate) fn registered(claim: &Document, source: &Document) -> bool {
    permitted()
        .iter()
        .all(|(_, comparison)| claim.agrees_on(source, &[comparison.disclosed_field()]))
        && claim.agrees_on(source, &["unit"])
}

struct Hull {
    context: Value,
    rules: Vec<(&'static str, Comparison, String)>,
}

impl Hull {
    fn prepare(
        store: &Archive,
        horizon: &Snapshot,
        original: &Query,
        verified: &Receipt,
    ) -> Result<(Document, Self)> {
        ensure!(
            verified.horizon_complete && verified.argument_evidence.len() == 1,
            "projection needs one reproducible, complete measurement branch"
        );
        let c = store.read(horizon, original.target, "read")?;
        let (mode, event, hull) = match verified.branches.as_slice() {
            [
                ReceiptBranch::Measurement {
                    calibration: Some(_),
                    mode: Some(mode),
                    event: Some(event),
                    hull,
                    ..
                },
                ReceiptBranch::Calculation { .. },
            ] => {
                let argument = store.read(horizon, original.arguments[0], "read")?;
                let plan = store.read(horizon, argument.one("plan")?, "read")?;
                let release = argument.one("release")?;
                ensure!(
                    registered(&c, &plan)
                        && verified
                            .checks
                            .iter()
                            .any(|v| v.test == "acquisition policy"
                                && v.status == Status::Pass
                                && v.inputs == [release]),
                    "projection needs a verified registration"
                );
                (mode, event, hull)
            }
            [
                ReceiptBranch::CertifiedHull {
                    mode, event, hull, ..
                },
            ] => (mode, event, hull),
            _ => anyhow::bail!("projection needs one reproducible, complete measurement branch"),
        };
        let unit = c.field::<&str>("unit")?;
        ensure!(!unit.trim().is_empty(), "missing hull unit");
        let mut context = json!({"unit": unit, "mode": mode, "event": event});
        let mut rules = Vec::new();
        for (name, compare) in permitted() {
            let field = compare.disclosed_field();
            if let Some(value) = c.fields.get(field) {
                compare.resolve(&c)?;
                context[field] = value.clone();
                rules.push((name, compare, format!("score-{name}")));
            }
        }
        ensure!(!rules.is_empty(), "no registered hull criterion");
        let mut disclosure = context.clone();
        disclosure["hull"] = json!(hull);
        disclosure["omissions"] =
            json!(["readings", "guarantees", "calibration", "physical verdicts"]);
        let doc = Document::new(Kind::Projection, &c.subject, &c.scope, disclosure, vec![])?;
        Ok((doc, Self { context, rules }))
    }

    fn queries(
        &self,
        archive: &Archive,
        document: &Document,
        projection: Id,
        signer: &str,
        access: Id,
    ) -> Result<Vec<Query>> {
        let doc = |kind, fields, edges| {
            archive.document(
                &Document::new(kind, &document.subject, &document.scope, fields, edges)?,
                access,
            )
        };
        let policy = archive.document(
            &Document::new(
                Kind::Policy,
                signer,
                RESEARCH_POLICY,
                json!({
                    "keys": {"projection":[signer]},
                    "basis": "recipient must admit the projection signer independently",
                }),
                vec![],
            )?,
            access,
        )?;
        let mut queries = vec![];
        for score_only in [true, false] {
            for (name, compare, score) in &self.rules {
                let mut fields = self.context.clone();
                fields["predicate"] = json!(if score_only { score.as_str() } else { name });
                fields["compare"] = json!(compare);
                if score_only {
                    fields["score_only"] = json!(true);
                }
                let target = doc(Kind::Claim, fields, vec![])?;
                let arg = doc(
                    Kind::Argument,
                    json!({"method":"certified-hull"}),
                    vec![link("claim", target), link("projection", projection)],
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
        Ok(queries)
    }
}

impl Archive {
    /// The custodian explicitly authorises publishing the hull, rules and measurement context.
    /// Build in a clean archive. Only the source custodian retains the mapping to raw evidence.
    pub fn project_hull(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<Projection> {
        self.project_hull_with_access(s, receipt, key, Id::blob(PUBLIC))
    }

    /// Sign a disclosure with the specified access descriptor on every scientific record.
    pub fn project_hull_with_access(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
        access: Id,
    ) -> Result<Projection> {
        self.project(s, receipt, key, access, None)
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
        let transaction = self.db.unchecked_transaction()?;
        let disclosure = self.prepare_projection(s, receipt, key, access, selection)?;
        transaction.commit()?;
        Ok(disclosure)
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
        let (doc, scoring) = if let Some(fields) = selection {
            let reader = InventoryReader::materialized(self, &horizon);
            (
                fields.select(&recorded, &replay.receipt, &reader, &mut budget)?,
                None,
            )
        } else {
            let (doc, hull) = Hull::prepare(self, &horizon, &replay.query, &replay.receipt)?;
            (doc, Some(hull))
        };
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let access = archive.blob(&grant, public)?.id;
        let projection = archive.document(&doc, access)?;
        let role = if scoring.is_some() {
            "projection"
        } else {
            SELECTED_FIELDS
        };
        let attestation = archive.document(
            &attest(projection, &doc.scope, role, RESEARCH_POLICY, key)?,
            access,
        )?;
        let signer = PublicKey::from(key.verifying_key()).to_string();
        let (title, queries, mut mapping_fields) = if let Some(hull) = scoring {
            let queries = hull.queries(&archive, &doc, projection, &signer, access)?;
            (
                "certified hull",
                queries,
                json!({
                    "method": "certified-hull",
                    "preserves": hull.rules.into_iter().map(|(_, _, score)| score).collect::<Vec<_>>(),
                    "omits": ["joint bounds","physical standing"],
                }),
            )
        } else {
            (
                SELECTED_FIELDS,
                vec![],
                json!({"method":SELECTED_FIELDS, "selection":selection}),
            )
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
