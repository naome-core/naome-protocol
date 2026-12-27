//! Admission and publication use the same archive. The caller supplies the pin
//! and the scope. A foreign catalog never decides which evidence to admit.
use super::{
    Archive, Manifest, ObjectAvailability,
    custody::{self, Head, Item, tree::Tree},
    insert, insert_bytes, inventory, point, scalar, validate,
};
use crate::{
    profile::{Document, Kind, PROFILE, PUBLIC, allows, verify_attestation},
    wire::{Id, Record},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ArchiveLimits {
    pub bytes: u64,
    pub steps: u64,
}
impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            bytes: 1 << 30,
            steps: 2_000_000,
        }
    }
}

/// Downcast the merge error to this context to identify the failing input.
/// The underlying ArchiveFailure or ArchiveError remains available.
#[derive(Debug, thiserror::Error, Serialize)]
#[error("archive input {source_index} at {expected_head}")]
pub struct ArchiveInput {
    /// Zero-based position in the caller's source list.
    pub source_index: usize,
    pub expected_head: Id,
}

#[derive(Debug, thiserror::Error, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFailure {
    #[error("archive byte budget exhausted")]
    ByteLimit,
    #[error("archive work budget exhausted")]
    StepLimit,
    #[error("the expected snapshot is not in this archive")]
    PinMismatch,
    #[error("invalid archive selection or pin count")]
    InvalidSelection,
    #[error("a point grant cannot be forwarded or used outside its scope")]
    PointScope,
    #[error("invalid archive evidence")]
    InvalidEvidence,
    #[error("conflicting local access descriptor")]
    AccessConflict,
    #[error("output already exists")]
    OutputExists,
    #[error("publication requires a new .nao path")]
    InvalidOutput,
}

impl ArchiveFailure {
    fn evidence(error: anyhow::Error) -> anyhow::Error {
        if error.is::<Self>() || error.is::<super::ArchiveError>() {
            error
        } else {
            error.context(Self::InvalidEvidence)
        }
    }
}

impl ArchiveLimits {
    pub(super) fn charge(&mut self, n: usize) -> Result<()> {
        self.steps = self
            .steps
            .checked_sub(1)
            .context(ArchiveFailure::StepLimit)?;
        self.bytes = self
            .bytes
            .checked_sub(n as u64)
            .context(ArchiveFailure::ByteLimit)?;
        Ok(())
    }
}

/// A root selection keeps its original inventory, including evidence gaps.
/// A point selection grants only reading under this exact pin.
#[derive(Default, Debug)]
pub enum Selection {
    #[default]
    All,
    Roots(BTreeSet<Id>),
    Points(BTreeSet<Id>),
    Except(BTreeSet<Id>),
    Training,
}

#[derive(Debug, Serialize)]
pub struct ArchiveReport {
    pub head: Id,
    pub parents: BTreeSet<Id>,
    pub inventory: u64,
    pub supplied: u64,
    pub omitted: u64,
    pub external_references: u64,
    pub missing_histories: u64,
    pub gaps: BTreeMap<Id, &'static str>,
    pub point_read: bool,
    pub complete: bool,
    pub gaps_truncated: bool,
    pub used: ArchiveLimits,
    pub next_action: &'static str,
}

impl ArchiveReport {
    fn gap(&mut self, id: Id, reason: &'static str) {
        if self.gaps.len() < custody::MEMBERS {
            self.gaps.insert(id, reason);
        } else if !self.gaps.contains_key(&id) {
            self.gaps_truncated = true;
        }
    }
}

#[cfg(feature = "cli")]
pub(crate) fn archive_capabilities() -> serde_json::Value {
    use custody::tree;
    serde_json::json!({
        "format":".nao", "application_id":super::schema::APPLICATION_ID,
        "parents":inventory::MAX_MANIFEST_PARENTS, "manifest_bytes":Manifest::MAX_BYTES,"descriptor_bytes":custody::MAX_DESCRIPTOR_BYTES,
        "tree":{"depth":tree::MAX_DEPTH,"fanout":tree::FANOUT,"node_bytes":tree::MAX_PAGE},
        "custody":{"block_bytes":custody::BLOCK,"members":custody::MEMBERS,
            "batch_bytes":custody::BATCH_BYTES,"indexed_edges":custody::MAX_INDEXED_EDGES},
        "limits":ArchiveLimits::default()
    })
}

impl Archive {
    /// Open an untrusted file by rebuilding only the independently pinned cut.
    /// The returned working copy has no source-local decisions or writable link to the file.
    pub fn open_verified(
        path: impl AsRef<Path>,
        head: Id,
        limits: ArchiveLimits,
    ) -> Result<(Self, ArchiveReport)> {
        let source = Self::open_for_read(path)?;
        let copy = Self::init(Connection::open("")?)?;
        let report = copy.merge(&[(&source, head)], limits)?.remove(0);
        Ok((copy, report))
    }

    /// Check all inputs under stable SQLite read views. No per-source commits.
    pub fn merge(
        &self,
        sources: &[(&Archive, Id)],
        mut limits: ArchiveLimits,
    ) -> Result<Vec<ArchiveReport>> {
        ensure!(!sources.is_empty(), ArchiveFailure::InvalidSelection);
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let mut guards = Vec::new();
        for (source_index, &(src, expected_head)) in sources.iter().enumerate() {
            if src.db.is_autocommit() {
                guards.push(
                    src.db
                        .unchecked_transaction()
                        .context(super::ArchiveError::ArchiveReadFailed)
                        .context(ArchiveInput {
                            source_index,
                            expected_head,
                        })?,
                );
            }
        }
        let mut results = Vec::new();
        for (source_index, &(src, head)) in sources.iter().enumerate() {
            results.push(
                self.admit_view(src, head, &Selection::All, &mut limits, false)
                    .map_err(ArchiveFailure::evidence)
                    .context(ArchiveInput {
                        source_index,
                        expected_head: head,
                    })?,
            );
        }
        drop(guards);
        tx.commit()?;
        Ok(results)
    }

    /// Admit one pin using the default resource limits. Inspect merge for gap details.
    pub fn merge_head(&self, source: &Archive, head: Id) -> Result<Id> {
        Ok(self.merge(&[(source, head)], ArchiveLimits::default())?[0].head)
    }

    pub fn merge_points(
        &self,
        source: &Archive,
        head: Id,
        members: BTreeSet<Id>,
        mut limits: ArchiveLimits,
    ) -> Result<ArchiveReport> {
        self.with_writer(|| {
            source.with_read_view(|| {
                self.admit_view(
                    source,
                    head,
                    &Selection::Points(members),
                    &mut limits,
                    false,
                )
                .map_err(ArchiveFailure::evidence)
                .context(ArchiveInput {
                    source_index: 0,
                    expected_head: head,
                })
            })
        })
    }

    pub fn extract(
        &self,
        head: Id,
        path: impl AsRef<Path>,
        selection: &Selection,
        mut limits: ArchiveLimits,
    ) -> Result<ArchiveReport> {
        Self::fresh(path.as_ref(), |archive| {
            self.with_read_view(|| {
                archive.with_writer(|| {
                    if matches!(selection, Selection::Points(_)) {
                        self.active_manifest(head)
                            .context(ArchiveFailure::PointScope)?;
                    }
                    archive
                        .admit_view(self, head, selection, &mut limits, true)
                        .map_err(ArchiveFailure::evidence)
                })
            })
        })
    }

    /// Do not install a new database next to a different archive's recovery files.
    pub(crate) fn check_destination(path: &Path) -> Result<()> {
        ensure!(
            !path.as_os_str().is_empty() && path != Path::new(":memory:"),
            ArchiveFailure::InvalidOutput
        );
        super::schema::check_neighbors(path, true)
    }

    pub(crate) fn fresh<T>(path: &Path, run: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        ensure!(
            path.extension().is_some_and(|ext| ext == "nao"),
            ArchiveFailure::InvalidOutput
        );
        Self::check_destination(path)?;
        ensure!(!path.try_exists()?, ArchiveFailure::OutputExists);
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let file =
            tempfile::NamedTempFile::new_in(parent).context(ArchiveFailure::InvalidOutput)?;
        let archive = Self::init(Connection::open_with_flags(
            file.path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?)?;
        let result = run(&archive)?;
        drop(archive);
        file.as_file().sync_all()?;
        Self::check_destination(path)?;
        file.persist_noclobber(path).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::Error::from(ArchiveFailure::OutputExists)
            } else {
                e.error.into()
            }
        })?;
        Ok(result)
    }

    fn admit_view(
        &self,
        src: &Archive,
        head: Id,
        selection: &Selection,
        limits: &mut ArchiveLimits,
        publishing: bool,
    ) -> Result<ArchiveReport> {
        let before = *limits;
        src.check_schema()?;
        let descriptor = src
            .descriptor(head, false)?
            .context(ArchiveFailure::PinMismatch)?;
        limits.charge(serde_json::to_vec(&descriptor)?.len())?;
        let mut report = ArchiveReport {
            head,
            parents: descriptor.origins.clone(),
            inventory: descriptor.count,
            supplied: 0,
            omitted: 0,
            external_references: 0,
            missing_histories: 0,
            gaps: BTreeMap::new(),
            point_read: matches!(selection, Selection::Points(_)),
            complete: false,
            gaps_truncated: false,
            used: before,
            next_action: "obtain_missing_evidence",
        };
        let mut admission = Admission {
            src,
            dst: self,
            limits,
            tree: Tree::new(&src.db),
            report: &mut report,
        };
        match selection {
            Selection::Points(members) => admission.points(&descriptor, members, publishing)?,
            _ => admission.snapshot(&descriptor, selection, publishing)?,
        }
        report.used.bytes -= limits.bytes;
        report.used.steps -= limits.steps;
        report.omitted = report
            .inventory
            .checked_sub(report.supplied)
            .context(ArchiveFailure::InvalidEvidence)?;
        report.complete = !report.point_read
            && report.omitted == 0
            && report.external_references == 0
            && report.missing_histories == 0;
        report.next_action = if report.point_read {
            "read_at_pinned_head"
        } else if report.complete {
            "evaluate_under_local_policy"
        } else {
            "obtain_missing_evidence"
        };
        Ok(report)
    }
}

struct Admission<'a> {
    src: &'a Archive,
    dst: &'a Archive,
    limits: &'a mut ArchiveLimits,
    tree: Tree<'a>,
    report: &'a mut ArchiveReport,
}

impl Admission<'_> {
    fn keep_descriptor(&mut self, h: &Head) -> Result<()> {
        let data = serde_json::to_vec(h)?;
        self.dst
            .db
            .prepare_cached("INSERT OR IGNORE INTO custody_heads VALUES(?,?,0)")?
            .execute(params![h.manifest()?.id()?, data])?;
        Ok(())
    }

    /// Validate every ordered inventory page, including inherited key intervals.
    fn inventory(&mut self, manifest: &Manifest) -> Result<()> {
        manifest.pages(
            &self.src.db,
            |id, page| {
                self.limits.charge(serde_json::to_vec(page)?.len())?;
                inventory::install_page(&self.dst.db, id, page)
            },
            |_| Ok(()),
        )
    }

    fn access(&mut self, h: &Head, id: Id) -> Result<Id> {
        point::path(h.tree, &format!("o/{id}"), |key| {
            let previous = self.tree.io.read_bytes;
            let page = self.tree.cached(key)?;
            if self.tree.io.read_bytes != previous {
                self.limits
                    .charge((self.tree.io.read_bytes - previous) as usize)?;
                inventory::install_page(&self.dst.db, key, &page)?;
            }
            Ok(page)
        })
    }

    fn load(&mut self, id: Id) -> Result<Option<(Vec<u8>, Id)>> {
        self.limits.charge(self.src.size(id)?)?;
        self.src.raw_catalog_bytes(id)
    }

    fn check(&self, id: Id, bytes: &[u8], access: Id) -> Result<Option<Record>> {
        let record = validate(id, bytes, access)?;
        if let Some(record) = &record
            && record.profile == Id::blob(PROFILE)
            && record.kind == Kind::Attestation as u64
        {
            let d = Document::decode(record)?;
            verify_attestation(
                &d,
                d.one("signed-original")?,
                &d.scope,
                &d.field::<String>("role")?,
                &d.field::<String>("context")?,
                &[d.subject.parse()?].into(),
            )?;
        }
        let local: Option<Id> =
            scalar(&self.dst.db, "SELECT access FROM objects WHERE id=?", [id]).optional()?;
        ensure!(
            local.is_none_or(|a| a == access),
            ArchiveFailure::AccessConflict
        );
        Ok(record)
    }

    fn points(&mut self, h: &Head, ids: &BTreeSet<Id>, publishing: bool) -> Result<()> {
        ensure!(
            (1..=custody::MEMBERS).contains(&ids.len()),
            ArchiveFailure::InvalidSelection
        );
        self.keep_descriptor(h)?;
        let head = self.report.head;
        let native = self.src.registered_head(head)?;
        let mut pending: Vec<_> = ids.iter().copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let (bytes, access) = self.load(id)?.context("missing point member")?;
            // A re-disclosure from a working archive requires independent access
            // to every member, including the policy and profile. A point file
            // carries only the proofs for its original pin.
            if native {
                ensure!(
                    !self.src.point_only(id)? && !self.src.omitted(head, id)?,
                    ArchiveFailure::PointScope
                );
            } else {
                ensure!(
                    !publishing
                        && scalar::<bool>(
                            &self.src.db,
                            "SELECT EXISTS(SELECT 1 FROM archive_point_access WHERE head=? AND member=? AND access=? AND issued)",
                            params![head, id, access]
                        )?,
                    ArchiveFailure::PointScope
                );
            }
            self.tree.prove_member(h, id, access, |key, page| {
                self.limits.charge(serde_json::to_vec(page)?.len())?;
                inventory::install_page(&self.dst.db, key, page)
            })?;
            let (policy, outer) = self.load(access)?.context("missing point policy")?;
            ensure!(
                outer == Id::blob(PUBLIC) && allows(&policy, "read"),
                "point access denied"
            );
            if let Some(record) = self.check(id, &bytes, access)? {
                ensure!(
                    ids.contains(&id) && !record.profile.is_record(),
                    "invalid profile"
                );
                pending.push(record.profile);
            }
            pending.push(access);
            ensure!(
                insert_bytes(&self.dst.db, id, &bytes, access, true)?
                    == ObjectAvailability::Available,
                "withdrawn member"
            );
            self.dst
                .db
                .prepare_cached("INSERT OR IGNORE INTO archive_point_access VALUES(?,?,?,?)")?
                .execute(params![head, id, access, publishing])?;
            self.report.supplied += 1;
        }
        Ok(())
    }

    /// Keep a linked inventory as evidence, without registering an independent horizon.
    fn history(&mut self, id: Id, manifest: &Manifest) -> Result<()> {
        let Some(h) = self.src.descriptor(id, false)? else {
            self.report.missing_histories += 1;
            self.report.gap(id, "missing_history");
            return Ok(());
        };
        self.limits.charge(serde_json::to_vec(&h)?.len())?;
        self.keep_descriptor(&h)?;
        self.inventory(manifest)?;
        let admitted = self.dst.registered_head(id)?;
        manifest.pages(
            &self.src.db,
            |_, _| Ok(()),
            |member| {
                self.limits.charge(0)?;
                self.access(&h, member)?;
                if !admitted && self.src.omitted(id, member)? {
                    self.withhold(id, member)?;
                }
                Ok(())
            },
        )
    }

    fn withhold(&self, head: Id, id: Id) -> Result<()> {
        self.dst
            .db
            .prepare_cached("INSERT OR IGNORE INTO archive_omissions VALUES(?,?)")?
            .execute(params![head, id])?;
        Ok(())
    }

    /// Only explicitly grouped parent manifests travel. No parent labels,
    /// decisions or bytes from unrelated working history are discovered by scanning.
    fn groups(&mut self, parents: &BTreeSet<Id>) -> Result<()> {
        let mut todo: Vec<_> = parents.iter().copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = todo.pop() {
            if !seen.insert(id) {
                continue;
            }
            self.limits.charge(0)?;
            if let Some(group) = self.src.group_manifest(id)? {
                self.limits.charge(group.bytes()?.len())?;
                self.dst.keep_group(&group)?;
                todo.extend(group.parents);
            }
        }
        Ok(())
    }

    fn snapshot(&mut self, h: &Head, selection: &Selection, publishing: bool) -> Result<()> {
        let head = self.report.head;
        let manifest = h.manifest()?;
        ensure!(
            self.src.active_manifest(head)? == manifest,
            ArchiveFailure::PinMismatch
        );
        self.inventory(&manifest)?;
        let chosen = match selection {
            Selection::Roots(roots) => Some(self.related(h, roots)?),
            Selection::Except(ids) => {
                for &id in ids {
                    self.limits.charge(0)?;
                    ensure!(
                        self.tree.get(h.inventory, &id.to_string())? == Some(id),
                        ArchiveFailure::InvalidSelection
                    );
                }
                None
            }
            _ => None,
        };
        let known = self.dst.registered_head(head)?;
        // A supplement can finish an earlier selection. Count only previous
        // ordinary admissions at this pin, never a point read or matching bytes
        // from a different horizon. The input report still describes this file.
        let prior = known.then(|| super::InventoryReader::paged(self.dst, manifest.clone()));
        let mut reconstruct = true;
        manifest.pages(
            &self.src.db,
            |_, _| Ok(()),
            |id| {
                self.limits.charge(0)?;
                let access = self.access(h, id)?;
                let excluded = matches!(selection, Selection::Except(ids) if ids.contains(&id) || ids.contains(&access));
                let gap = if access == custody::absent_policy() {
                    Some("absent")
                } else if excluded || chosen.as_ref().is_some_and(|set| !set.contains(&id)) {
                    Some("not_selected")
                } else if self.src.omitted(head, id)? || self.src.point_only(id)? {
                    Some("withheld")
                } else {
                    self.copy_member(h, id, access, matches!(selection, Selection::Training))?
                };
                if let Some(reason) = gap {
                    self.report.gap(id, reason);
                    reconstruct = reconstruct && prior.as_ref().is_some_and(|reader| {
                        reader.read_access(id, false).is_ok_and(|bound| bound == access)
                    });
                    if !known {
                        self.withhold(head, id)?;
                    }
                } else {
                    self.dst.db.prepare_cached(
                        "DELETE FROM archive_omissions WHERE head=? AND member=?"
                    )?.execute(params![head, id])?;
                    self.report.supplied += 1;
                }
                Ok(())
            },
        )?;
        // A missing public header can only be derived by actually rebuilding
        // the predecessor. An input's local reconstruction flag is not proof.
        ensure!(
            publishing || reconstruct || self.src.registered_head(head)?,
            ArchiveFailure::PinMismatch
        );
        self.groups(&manifest.parents)?;
        self.lineage(h, reconstruct)?;
        self.dst.register_snapshot(&manifest, true)?;
        Ok(())
    }

    fn grant_issue(
        &mut self,
        h: &Head,
        id: Id,
        access: Id,
        training: bool,
    ) -> Result<Option<&'static str>> {
        let head = self.report.head;
        if self.tree.get(h.inventory, &access.to_string())? != Some(access)
            || self.src.omitted(head, access)?
            || self.src.point_only(access)?
        {
            return Ok(Some("missing_policy"));
        }
        ensure!(
            self.access(h, access)? == Id::blob(PUBLIC),
            "invalid policy binding"
        );
        let Some((policy, outer)) = self.load(access)? else {
            return Ok(Some("unavailable_policy"));
        };
        ensure!(outer == Id::blob(PUBLIC), "invalid policy access");
        if !allows(&policy, "read") {
            return Ok(Some("withheld"));
        }
        if training && (!allows(&policy, "train") || (id.is_record() && !self.trainable(h, id)?)) {
            return Ok(Some("training_withheld"));
        }
        Ok(None)
    }

    fn copy_member(
        &mut self,
        h: &Head,
        id: Id,
        access: Id,
        training: bool,
    ) -> Result<Option<&'static str>> {
        let Some((bytes, actual)) = self.load(id)? else {
            ensure!(
                scalar::<bool>(
                    &self.src.db,
                    "SELECT EXISTS(SELECT 1 FROM objects WHERE id=? AND data IS NULL)",
                    [id]
                )?,
                "missing object without omission"
            );
            return Ok(Some("withdrawn"));
        };
        ensure!(access == actual, "incorrect object access");
        if let Some(reason) = self.grant_issue(h, id, access, training)? {
            return Ok(Some(reason));
        }
        if let Some(record) = self.check(id, &bytes, access)? {
            for dep in record.inputs() {
                self.reference(h, dep)?;
            }
        }
        if insert(&self.dst.db, id, &bytes, access)? == ObjectAvailability::Withdrawn {
            return Ok(Some("locally_withdrawn"));
        }
        if let Some(m) = Manifest::from_blob(id, &bytes) {
            self.history(id, &m)?;
        }
        Ok(None)
    }

    fn reference(&mut self, h: &Head, dep: Id) -> Result<()> {
        self.limits.charge(0)?;
        if self.tree.get(h.inventory, &dep.to_string())? != Some(dep) {
            self.report.external_references += 1;
            self.report.gap(dep, "external_reference");
        }
        Ok(())
    }

    /// Reuse the ordinary training decision, including derived records and
    /// depth limits. Verify each grant against the source commitment as well.
    fn trainable(&mut self, h: &Head, id: Id) -> Result<bool> {
        let reader = self.src.inventory_reader(self.report.head)?;
        let walk =
            Archive::walk_inputs(&[id], reader.member_count(), super::EVIDENCE_DEPTH, |key| {
                self.limits.charge(self.src.size(key)?)?;
                let access = self.access(h, key)?;
                self.limits.charge(self.src.size(access)?)?;
                let (bytes, actual) = reader.resolve_for(key, "train")?;
                ensure!(
                    actual == access && self.access(h, access)? == Id::blob(PUBLIC),
                    "invalid training grant"
                );
                let mut next = Vec::new();
                if key.is_record() {
                    for input in Record::decode(&bytes)?.inputs() {
                        self.limits.charge(0)?;
                        next.push(input);
                    }
                }
                Ok(next)
            })?;
        Ok(walk.closure.frontier.is_empty())
    }

    /// Replay only the pinned physical lineage. Local tips, seals and decisions
    /// are never copied. Rebuilding commits the exact reverse links and positions.
    fn lineage(&mut self, h: &Head, full: bool) -> Result<()> {
        let mut chain = Vec::new();
        let mut next = Some(self.report.head);
        while let Some(id) = next {
            let desc = self
                .src
                .descriptor(id, false)?
                .context("missing custody predecessor")?;
            if id != self.report.head {
                self.limits.charge(serde_json::to_vec(&desc)?.len())?;
            }
            ensure!(
                desc.source == h.source
                    && desc.sequence.checked_add(chain.len() as u64) == Some(h.sequence),
                "invalid predecessor sequence"
            );
            for slot in desc
                .delta
                .iter()
                .filter_map(|member| member.position.as_ref())
            {
                self.reference(h, slot.stream)?;
            }
            if !full {
                self.keep_descriptor(&desc)?;
            }
            next = desc.parent;
            chain.push(id);
        }
        ensure!(chain.len() as u64 == h.sequence, "incomplete lineage");
        if !full {
            return Ok(());
        }
        for pin in chain.into_iter().rev() {
            let d = self
                .src
                .descriptor(pin, false)?
                .context("missing custody descriptor")?;
            let mut items = Vec::new();
            let mut total = 0;
            for member in d.delta {
                ensure!(
                    !member.absent
                        && self.tree.get(h.inventory, &member.id.to_string())? == Some(member.id),
                    "unexpected history member"
                );
                self.limits.charge(self.dst.size(member.id)?)?;
                let (bytes, access) = self
                    .dst
                    .raw(member.id)?
                    .context("unavailable history member")?;
                total += bytes.len();
                ensure!(
                    access == member.access && (items.is_empty() || total <= custody::BATCH_BYTES),
                    "invalid batch"
                );
                items.push(Item { member, bytes });
            }
            let rebuilt =
                self.dst
                    .admit_batch(&d.source, d.parent, &items, &d.origins, d.bootstrap)?;
            ensure!(rebuilt.head == pin, "inconsistent derived custody tree");
        }
        Ok(())
    }

    /// Do not traverse an unreadable record, even if an independent local
    /// horizon has a copy of the omitted member or its grant.
    fn selectable(&mut self, h: &Head, id: Id) -> Result<Option<(Id, Option<Record>)>> {
        if self.src.omitted(self.report.head, id)? || self.src.point_only(id)? {
            return Ok(None);
        }
        let access = self.access(h, id)?;
        if access == custody::absent_policy() || self.grant_issue(h, id, access, false)?.is_some() {
            return Ok(None);
        }
        let Some((bytes, actual)) = self.load(id)? else {
            return Ok(None);
        };
        ensure!(actual == access, "incorrect object access");
        Ok(Some((access, validate(id, &bytes, access)?)))
    }

    /// Discover notices and signatures from the records themselves, including
    /// notices about prior notices. Never follow unrelated records via a common profile.
    fn related(&mut self, h: &Head, roots: &BTreeSet<Id>) -> Result<BTreeSet<Id>> {
        ensure!(!roots.is_empty(), ArchiveFailure::InvalidSelection);
        let mut reverse = BTreeMap::<Id, Vec<Id>>::new();
        h.manifest()?.pages(
            &self.src.db,
            |_, _| Ok(()),
            |id| {
                if id.is_record()
                    && let Some((_, Some(r))) = self.selectable(h, id)?
                {
                    let notice = r.profile == Id::blob(PROFILE)
                        && matches!(Kind::decode(r.kind), Ok(Kind::Attestation | Kind::Notice));
                    for edge in r.edges {
                        self.limits.charge(0)?;
                        if notice || roots.contains(&edge.target) {
                            reverse.entry(edge.target).or_default().push(id);
                        }
                    }
                }
                Ok(())
            },
        )?;
        let mut todo: Vec<_> = roots.iter().copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = todo.pop() {
            if !seen.insert(id) {
                continue;
            }
            self.limits.charge(0)?;
            // A public notice about withheld or external evidence still matters.
            if let Some(ids) = reverse.remove(&id) {
                todo.extend(ids);
            }
            if self.tree.get(h.inventory, &id.to_string())? != Some(id) {
                ensure!(!roots.contains(&id), ArchiveFailure::InvalidSelection);
                continue;
            }
            if let Some((access, record)) = self.selectable(h, id)? {
                todo.push(access);
                if let Some(record) = record {
                    for input in record.inputs() {
                        self.limits.charge(0)?;
                        todo.push(input);
                    }
                }
            }
        }
        Ok(seen)
    }
}
