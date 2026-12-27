use crate::{
    evaluation::{Query, ReceiptBranch, Status, default_byte_limit},
    profile::{
        Document, Kind, PROFILE, PUBLIC, PublicKey, READ_ONLY, RESEARCH_POLICY, attest, link,
    },
    science::Comparison,
    store::{Archive, ArchiveError, Bundle, InventoryReader, ObjectAvailability, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Serialize)]
pub struct Projection {
    pub packet: Bundle,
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

impl Archive {
    /// The custodian explicitly authorises publishing the hull, rules and measurement context.
    /// Build in a clean archive. Only the source custodian retains the mapping to raw evidence.
    pub fn project_hull(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<Projection> {
        self.project_hull_with_access(s, receipt, key, Id::blob(READ_ONLY))
    }

    /// Sign a disclosure with the specified access descriptor on every scientific record.
    pub fn project_hull_with_access(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
        access: Id,
    ) -> Result<Projection> {
        let transaction = self.db.unchecked_transaction()?;
        let disclosure = self.prepare_hull_projection(s, receipt, key, access)?;
        transaction.commit()?;
        Ok(disclosure)
    }

    /// Deposit the private mapping in the caller's transaction.
    pub(crate) fn prepare_hull_projection(
        &self,
        s: &Snapshot,
        receipt: Id,
        key: &ed25519_dalek::SigningKey,
        access: Id,
    ) -> Result<Projection> {
        debug_assert!(!self.db.is_autocommit());
        let (r, horizon, replay) = self.verified_receipt(s, receipt)?;
        let verified = replay.receipt;
        ensure!(
            verified.horizon_complete && verified.argument_evidence.len() == 1,
            "projection needs one reproducible, complete measurement branch"
        );
        let original: Query = r.field("original_query")?;
        let c = self.read(&horizon, original.target, "read")?;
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
                let argument = self.read(&horizon, original.arguments[0], "read")?;
                let plan = self.read(&horizon, argument.one("plan")?, "read")?;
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
        let grant = InventoryReader::materialized(self, s).projection_grant(
            receipt,
            access,
            &mut crate::store::ReadBudget::new(replay.bytes_left),
        )?;
        let unit = c.field::<&str>("unit")?;
        ensure!(!unit.trim().is_empty(), "missing hull unit");
        let mut context = json!({"unit": unit, "mode": mode, "event": event});
        let mut rules = Vec::new();
        let mut scores = Vec::new();
        for (name, compare) in permitted() {
            let field = compare.disclosed_field();
            if let Some(value) = c.fields.get(field) {
                compare.resolve(&c)?;
                context[field] = value.clone();
                scores.push(format!("score-{name}"));
                rules.push((name, compare));
            }
        }
        ensure!(!rules.is_empty(), "no registered hull criterion");
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let disclosure_access = archive.blob(&grant, public)?.id;
        let doc = |kind, fields, edges| {
            archive.document(
                &Document::new(kind, &c.subject, &c.scope, fields, edges)?,
                disclosure_access,
            )
        };
        let mut disclosure = context.clone();
        disclosure["hull"] = json!(hull);
        disclosure["omissions"] =
            json!(["readings", "guarantees", "calibration", "physical verdicts"]);
        let projection = doc(Kind::Projection, disclosure, vec![])?;
        archive.document(
            &attest(projection, &c.scope, "projection", RESEARCH_POLICY, key)?,
            disclosure_access,
        )?;
        let signer = PublicKey::from(key.verifying_key()).to_string();
        let policy = archive.document(
            &Document::new(
                Kind::Policy,
                &signer,
                RESEARCH_POLICY,
                json!({
                    "keys": {"projection":[signer]},
                    "basis": "recipient must admit the projection signer independently",
                }),
                vec![],
            )?,
            disclosure_access,
        )?;
        let mut queries = vec![];
        for score_only in [true, false] {
            for ((name, compare), score) in rules.iter().zip(&scores) {
                let mut fields = context.clone();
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
        let projected = archive.snapshot("certified hull", BTreeSet::new())?;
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
                &c.scope,
                json!({
                    "method": "certified-hull",
                    "preserves": scores,
                    "omits": ["joint bounds","physical standing"],
                    "profile": Id::blob(PROFILE).to_string(),
                }),
                vec![
                    link("source-inventory", source_head),
                    link("target-inventory", target_head),
                    link("source", receipt),
                    link("target", projection),
                ],
            )?,
            private.id,
        )?;
        let packet = archive.export(&projected, "read")?;
        Ok(Projection {
            packet,
            queries,
            private_mapping: mapping,
        })
    }
}
