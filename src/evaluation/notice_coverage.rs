//! Content-bound classifications for the notice search in a partial archive.

use crate::{
    profile::{Document, Kind, PUBLIC, PublicKey, RESEARCH_POLICY, attest},
    store::{Archive, InventoryReader, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;

pub(crate) const SCOPE: &str = "notice-coverage";
pub(crate) const ROLE: &str = "notice-search-exclusion";

fn verify_record(document: &Document) -> Result<()> {
    ensure!(
        document.notice_kind().is_none(),
        "record can contribute directly to the notice search"
    );
    Ok(())
}

pub(super) fn trusted_keys(policy: &Document) -> Result<Option<BTreeSet<PublicKey>>> {
    // Linked calibration identity discovery can depend on otherwise ordinary records.
    if policy.fields.contains_key("foreign_calibration_keys") {
        return Ok(None);
    }
    let keys = policy
        .fields
        .get("keys")
        .and_then(|keys| keys.get(ROLE))
        .map(crate::profile::unique_json::set)
        .transpose()?;
    Ok(keys.filter(|keys| !keys.is_empty()))
}

// A coverage signature discloses a classification of an identifier. Its signed
// message contains no value from the classified record, which can be absent.
pub(crate) fn is_classification(record: &crate::wire::Record) -> bool {
    if record.kind != Kind::Attestation as u64 || record.edges.len() != 1 {
        return false;
    }
    let Ok(doc) = Document::decode(record) else {
        return false;
    };
    let Ok(target) = doc.one("signed-original") else {
        return false;
    };
    target.is_record()
        && doc.scope == SCOPE
        && doc.fields.len() == 4
        && doc.inputs[0].qualifier.is_empty()
        && doc.attested_by(target, SCOPE, ROLE, None).is_ok()
}

impl Archive {
    /// Certify that an exact recognized record is outside direct notice discovery.
    pub fn certify_notice_search_exclusion(
        &self,
        snapshot: &Snapshot,
        target: Id,
        key: &SigningKey,
    ) -> Result<Id> {
        verify_record(&self.read(snapshot, target, "read")?)?;
        self.document(
            &attest(target, SCOPE, ROLE, RESEARCH_POLICY, key)?,
            Id::blob(PUBLIC),
        )
    }

    /// Verify the signed classification for a record whose bytes may be unavailable.
    pub fn verify_notice_search_exclusion(
        &self,
        snapshot: &Snapshot,
        target: Id,
        signature: Id,
        trusted: &BTreeSet<PublicKey>,
    ) -> Result<()> {
        self.with_read_view(|| {
            ensure!(
                snapshot.objects.contains(&target),
                "record outside snapshot"
            );
            let view = InventoryReader::materialized(self, snapshot);
            if view.readable(target).is_ok() {
                verify_record(&view.read(target)?).map_err(|error| {
                    error.context("notice exclusion contradicts the available record")
                })?;
            }
            let attestation = view.read(signature)?;
            ensure!(target.is_record(), "expected a record identifier");
            attestation
                .attested_by(target, SCOPE, ROLE, Some(trusted))
                .map(drop)
        })
    }
}
