//! Content-bound classifications for the notice search in a partial archive.

use crate::{
    profile::{
        CALIBRATION_EVENT_IDENTITY, Document, Kind, PUBLIC, PublicKey, RESEARCH_POLICY, attest,
        verify_attestation,
    },
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;

pub(crate) const SCOPE: &str = "notice-coverage";
pub(super) const FRESHNESS_SCOPE: &str = "notice-horizon";

pub(super) enum SearchRole {
    Notice,
    Attestation,
    IdentityCheck,
    Freshness,
    Evidence,
}

pub(super) fn search_role(document: &Document) -> SearchRole {
    match document.kind {
        Kind::Notice => SearchRole::Notice,
        Kind::Attestation => SearchRole::Attestation,
        Kind::Assessment
            if document
                .fields
                .get("test")
                .and_then(serde_json::Value::as_str)
                == Some(CALIBRATION_EVENT_IDENTITY) =>
        {
            SearchRole::IdentityCheck
        }
        Kind::Occurrence if document.scope == FRESHNESS_SCOPE => SearchRole::Freshness,
        Kind::Profile
        | Kind::Question
        | Kind::Plan
        | Kind::Occurrence
        | Kind::Derivation
        | Kind::Claim
        | Kind::Argument
        | Kind::Assessment
        | Kind::Decision
        | Kind::Mapping
        | Kind::Label
        | Kind::Manifest
        | Kind::Model
        | Kind::Calibration
        | Kind::Guarantee
        | Kind::Projection
        | Kind::Policy
        | Kind::Authority
        | Kind::Closure
        | Kind::Selection
        | Kind::Descriptor => SearchRole::Evidence,
    }
}

pub(crate) const ROLE: &str = "notice-search-exclusion";

fn verify_record(document: &Document) -> Result<()> {
    ensure!(
        matches!(search_role(document), SearchRole::Evidence),
        "record can contribute directly to the notice search"
    );
    Ok(())
}

fn trusted_keys(policy: &Document) -> Result<BTreeSet<PublicKey>> {
    policy
        .fields
        .get("keys")
        .and_then(|keys| keys.get(ROLE))
        .map(|keys| serde_json::from_value(keys.clone()).map_err(Into::into))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn verify_signature(
    attestation: &Document,
    target: Id,
    trusted: &BTreeSet<PublicKey>,
) -> Result<()> {
    ensure!(target.is_record(), "expected a record identifier");
    verify_attestation(attestation, target, SCOPE, ROLE, RESEARCH_POLICY, trusted)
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
    let Ok(signer) = doc.subject.parse() else {
        return false;
    };
    doc.scope == SCOPE
        && doc.fields.len() == 4
        && doc.inputs[0].qualifier.is_empty()
        && verify_signature(&doc, target, &[signer].into()).is_ok()
}

pub(super) struct CoverageAuthority {
    keys: BTreeSet<PublicKey>,
}

impl CoverageAuthority {
    pub(super) fn from_policy(policy: &Document) -> Result<Option<Self>> {
        // Linked calibration identity discovery can depend on otherwise ordinary records.
        if policy.fields.contains_key("foreign_calibration_keys") {
            return Ok(None);
        }
        let keys = trusted_keys(policy)?;
        Ok((!keys.is_empty()).then_some(Self { keys }))
    }

    pub(super) fn admits(&self, attestation: &Document, target: Id) -> bool {
        verify_signature(attestation, target, &self.keys).is_ok()
    }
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
            if self.readable(snapshot, target).is_ok() {
                verify_record(&self.read(snapshot, target, "read")?).map_err(|error| {
                    error.context("notice exclusion contradicts the available record")
                })?;
            }
            verify_signature(&self.read(snapshot, signature, "read")?, target, trusted)
        })
    }
}
