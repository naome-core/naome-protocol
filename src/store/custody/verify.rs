//! Independently verify explicitly named members at an immutable pin.
use super::{Descriptor, Head, Tree};
use crate::prelude::*;
use crate::profile::{PROFILE, PROFILE_ID};
use crate::store::{Archive, ArchiveFailure, ArchiveLimits, NotVisible, grant_chain, validate};

pub const MAX_VERIFY_PAGE: usize = 256;
pub const MAX_VERIFY_REQUEST: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPosition {
    pub request: Id,
    pub offset: usize,
}

#[derive(Debug, Serialize)]
pub struct VerifiedMember {
    pub id: Id,
    pub bytes: usize,
    pub access: Id,
    /// Only a supported and independently verified profile is named.
    pub verified_profile: Option<Id>,
    pub interpreted: bool,
    /// Whether all declared edge targets occur in the request, independent
    /// of their verification results. Blob members have no declared edges.
    pub inputs_selected: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct VerificationPage {
    pub head: Id,
    pub request: Id,
    pub after: Option<VerificationPosition>,
    pub verified: Vec<VerifiedMember>,
    pub unavailable: Vec<Id>,
    /// Do not expose proof costs for inaccessible members.
    pub used: Option<ArchiveLimits>,
}

impl Archive {
    /// Verify the selected bytes and committed access bindings in a read
    /// transaction. The exact ordered selection and access state bind the cursor.
    pub fn verify_members(
        &self,
        head: Id,
        members: &IdSet,
        after: Option<VerificationPosition>,
        limit: usize,
        mut allowance: ArchiveLimits,
    ) -> Result<VerificationPage> {
        ensure!(
            (1..=MAX_VERIFY_REQUEST).contains(&members.len())
                && (1..=MAX_VERIFY_PAGE).contains(&limit),
            ArchiveFailure::InvalidSelection
        );
        self.with_read_view(|| {
            let descriptor = self
                .descriptor(head, Descriptor::Header)
                .map_err(|_| ArchiveFailure::InvalidEvidence)?
                .context(ArchiveFailure::PinMismatch)?;
            let view = crate::store::search::read_visibility(&self.db, head)?;
            let request = Id::blob(&serde_json::to_vec(&(
                "verify-members-1",
                head,
                members,
                view,
            ))?);
            let start = after.map_or(0, |p| p.offset);
            ensure!(
                after.is_none_or(|p| p.request == request && (1..members.len()).contains(&start)),
                crate::store::ArchiveError::InvalidRecordCursor
            );
            let available = allowance;
            allowance.charge(serde_json::to_vec(&descriptor)?.len())?;
            let mut proof = Verification {
                archive: self,
                head,
                descriptor: &descriptor,
                selection: members,
                tree: Tree::new(&self.db),
                spent: &mut allowance,
                pages: BTreeSet::new(),
                grants: BTreeMap::new(),
                profile: None,
            };
            let mut verified = Vec::new();
            let mut unavailable = Vec::new();
            let mut next = start;
            for &id in members.iter().skip(start).take(limit) {
                match proof.member(id) {
                    Ok(Some(member)) => verified.push(member),
                    Ok(None) => unavailable.push(id),
                    Err(error) if error.is::<NotVisible>() => unavailable.push(id),
                    Err(error)
                        if next > start
                            && error.downcast_ref::<ArchiveFailure>().is_some_and(|e| {
                                matches!(e, ArchiveFailure::ByteLimit | ArchiveFailure::StepLimit)
                            }) =>
                    {
                        break;
                    }
                    Err(error) if error.is::<ArchiveFailure>() => return Err(error),
                    // This is a read of committed evidence, not a new submission.
                    // Do not surface the identity of a failed grant or witness.
                    Err(_) => return Err(ArchiveFailure::InvalidEvidence.into()),
                }
                next += 1;
            }
            let used =
                (unavailable.is_empty() && !descriptor.restricted).then_some(ArchiveLimits {
                    bytes: available.bytes - allowance.bytes,
                    steps: available.steps - allowance.steps,
                });
            Ok(VerificationPage {
                head,
                request,
                after: (next < members.len()).then_some(VerificationPosition {
                    request,
                    offset: next,
                }),
                verified,
                unavailable,
                used,
            })
        })
    }
}

struct Verification<'a> {
    archive: &'a Archive,
    head: Id,
    descriptor: &'a Head,
    selection: &'a IdSet,
    tree: Tree<'a>,
    spent: &'a mut ArchiveLimits,
    pages: IdSet,
    grants: BTreeMap<Id, bool>,
    profile: Option<bool>,
}

impl Verification<'_> {
    // Bind bytes and the policy to the requested pin even when the working
    // file claims that its local custody tree was previously reconstructed.
    fn binding(&mut self, id: Id, access: Id) -> Result<()> {
        self.tree
            .prove_member(self.descriptor, id, access, |key, page| {
                if self.pages.insert(key) {
                    self.spent.charge(serde_json::to_vec(page)?.len())?;
                } else {
                    self.spent.charge(0)?;
                }
                Ok(())
            })
    }

    fn allowed(&mut self, id: Id, access: Id) -> Result<bool> {
        if self.archive.requires_point(self.head, id, Some(access))?
            && self.archive.point_access(self.head, id)? != Some(access)
        {
            return Ok(false);
        }
        self.binding(id, access)?;
        for grant in grant_chain(access) {
            if !self.grants.contains_key(&grant) {
                self.spent.charge(self.archive.size(grant)?)?;
                let policy = self.archive.policy_bytes(grant, None)?;
                self.grants.insert(
                    grant,
                    policy.is_some_and(|bytes| crate::profile::allows(&bytes, "read")),
                );
            }
            if !self.grants[&grant] {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn member(&mut self, id: Id) -> Result<Option<VerifiedMember>> {
        self.spent.charge(0)?;
        let Some(access) = self.archive.catalog_access(id)? else {
            return Ok(None);
        };
        // Do not load payload bytes until the proof and grants have passed.
        if !self.allowed(id, access)? {
            return Ok(None);
        }
        self.spent.charge(self.archive.size(id)?)?;
        let Some((bytes, _)) = self.archive.catalog_read(id, None)? else {
            return Ok(None);
        };
        let record = validate(id, &bytes, access)?;
        let inputs_selected = record.as_ref().map(|record| {
            record
                .edges
                .iter()
                .all(|edge| self.selection.contains(&edge.target))
        });
        let mut verified_profile = None;
        let interpreted =
            if let Some(record) = record.filter(|record| record.profile == *PROFILE_ID) {
                let supported = if let Some(known) = self.profile {
                    known
                } else {
                    let profile = *PROFILE_ID;
                    let public = *crate::profile::PUBLIC_ID;
                    let present = match self.allowed(profile, public) {
                        Err(error) if error.is::<NotVisible>() => false,
                        result => result?,
                    };
                    let valid = if present {
                        self.spent.charge(self.archive.size(profile)?)?;
                        self.archive
                            .catalog_read(profile, None)?
                            .is_some_and(|(data, access)| access == public && data == PROFILE)
                    } else {
                        false
                    };
                    self.profile = Some(valid);
                    valid
                };
                verified_profile = supported.then_some(*PROFILE_ID);
                supported && Document::decode(&record).is_ok()
            } else {
                false
            };
        Ok(Some(VerifiedMember {
            id,
            bytes: bytes.len(),
            access,
            verified_profile,
            interpreted,
            inputs_selected,
        }))
    }
}
