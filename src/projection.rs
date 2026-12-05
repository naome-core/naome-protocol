use crate::{
    evaluation::{Query, default_byte_limit},
    profile::{
        Document, Kind, PROFILE, PUBLIC, PublicKey, READ_ONLY, RESEARCH_POLICY, attest, link,
    },
    store::{Archive, Bundle, InventoryReader, Snapshot},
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
        let (r, horizon, mut replay) = self.verified_receipt(s, receipt)?;
        let verified = replay.receipt;
        ensure!(
            verified.horizon_complete && verified.branches.len() == 1,
            "projection needs one reproducible, complete measurement branch"
        );
        let grant = InventoryReader::materialized(self, s).projection_grant(
            receipt,
            access,
            &mut replay.bytes_left,
        )?;
        let original: Query = r.field("original_query")?;
        let (mode, event, hull) = match &verified.branches[0] {
            crate::evaluation::ReceiptBranch::Measurement {
                mode, event, hull, ..
            }
            | crate::evaluation::ReceiptBranch::CertifiedHull {
                mode, event, hull, ..
            } => (mode, event, hull),
            _ => anyhow::bail!("projection requires a measurement hull"),
        };
        let c = self.read(&horizon, original.target, "read")?;
        let threshold: i64 = c.field("threshold")?;
        let band: [i64; 2] = c.field("band")?;
        let archive = Archive::memory()?;
        let public = Id::blob(PUBLIC);
        let disclosure_access = archive.blob(&grant, public)?.id;
        let doc = |kind, fields, edges| {
            archive.document(
                &Document::new(kind, &c.subject, &c.scope, fields, edges)?,
                disclosure_access,
            )
        };
        let projection = doc(
            Kind::Projection,
            json!({
                "hull": hull,
                "unit": "um",
                "threshold": threshold,
                "band": band,
                "mode": mode,
                "event": event,
                "omissions": ["readings", "guarantees", "calibration", "physical verdicts"],
            }),
            vec![],
        )?;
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
        for predicate in ["score-above", "score-within", "above", "within"] {
            let target = doc(
                Kind::Claim,
                json!({
                    "predicate": predicate,
                    "unit": "um",
                    "threshold": threshold,
                    "band": band,
                    "mode": mode,
                    "event": event,
                }),
                vec![],
            )?;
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
        let projected = archive.snapshot("certified hull", BTreeSet::new())?;
        let source_head = self.deposit_manifest(s)?;
        let target_head = self.deposit_manifest(&projected)?;
        let private = self
            .blob(br#"{"purposes":["custody"],"version":1}"#, public)?
            .id;
        let mapping = self.document(
            &Document::new(
                Kind::Mapping,
                &signer,
                &c.scope,
                json!({
                    "method": "certified-hull",
                    "preserves": ["score-above","score-within"],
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
            private,
        )?;
        let packet = archive.export(&projected, "read")?;
        transaction.commit()?;
        Ok(Projection {
            packet,
            queries,
            private_mapping: mapping,
        })
    }
}
