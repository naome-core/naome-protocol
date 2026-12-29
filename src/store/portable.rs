//! Admission and publication use the same archive. The caller supplies the pin
//! and the scope. A foreign catalog never decides which evidence to admit.
use super::{
    Archive, Manifest, ObjectAvailability,
    custody::{self, Descriptor, Head, Item, tree::Tree},
    insert, insert_bytes, inventory, point, scalar, validate,
};
use crate::{
    profile::{Document, Kind, PROFILE_ID, PUBLIC, allows},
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
#[cfg_attr(feature = "cli", derive(clap::Args))]
pub struct ArchiveLimits {
    /// Aggregate logical byte allowance for objects, policies, descriptors and inventory pages.
    #[cfg_attr(feature = "cli", arg(value_name = "MAX_BYTES", long = "max-bytes", default_value_t = Self::default().bytes))]
    pub bytes: u64,
    /// Aggregate allowance for inventory, history and dependency work.
    #[cfg_attr(feature = "cli", arg(value_name = "MAX_STEPS", long = "max-steps", default_value_t = Self::default().steps))]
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
    fn copy_page(&mut self, db: &Connection, expected: Id, page: &inventory::Page) -> Result<()> {
        page.store(db, |id, size| {
            self.charge(size)?;
            ensure!(id == expected, "invalid witness page");
            Ok(())
        })?;
        Ok(())
    }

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

// Exchange omissions refer to one selected input. Keep their codes distinct
// from the limits and access gaps reported by an evaluator's dependency walk.
#[derive(Clone, Copy, Serialize)]
struct Gap(&'static str);

impl Gap {
    const ABSENT: Self = Self("absent");
    const NOT_SELECTED: Self = Self("not_selected");
    const WITHHELD: Self = Self("withheld");
    const MISSING_POLICY: Self = Self("missing_policy");
    const UNAVAILABLE_POLICY: Self = Self("unavailable_policy");
    const WITHDRAWN: Self = Self("withdrawn");
    const LOCALLY_WITHDRAWN: Self = Self("locally_withdrawn");
    const MISSING_HISTORY: Self = Self("missing_history");
    const EXTERNAL_REFERENCE: Self = Self("external_reference");
}

impl ArchiveReport {
    const OBTAIN: &'static str = "obtain_missing_evidence";
    const READ: &'static str = "read_at_pinned_head";
    const EVALUATE: &'static str = "evaluate_under_local_policy";

    fn gap(&mut self, id: Id, reason: Gap) {
        if self.gaps.len() < custody::MEMBERS {
            self.gaps.insert(id, reason.0);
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
        "retired_profiles":*super::RETIRED_PROFILES,
        "parents":inventory::MAX_MANIFEST_PARENTS, "manifest_bytes":Manifest::MAX_BYTES,"descriptor_bytes":custody::MAX_DESCRIPTOR_BYTES,
        "tree":{"depth":tree::MAX_DEPTH,"fanout":tree::FANOUT,"node_bytes":tree::MAX_PAGE},
        "custody":{"block_bytes":custody::BLOCK,"members":custody::MEMBERS,
            "batch_bytes":custody::BATCH_BYTES,"indexed_edges":custody::MAX_INDEXED_EDGES},
        "limits":ArchiveLimits::default(),
        "gap_reasons":[Gap::ABSENT, Gap::NOT_SELECTED, Gap::WITHHELD, Gap::MISSING_POLICY, Gap::UNAVAILABLE_POLICY,
            Gap::WITHDRAWN, Gap::LOCALLY_WITHDRAWN, Gap::MISSING_HISTORY, Gap::EXTERNAL_REFERENCE],
        "next_actions":[ArchiveReport::OBTAIN,ArchiveReport::READ,ArchiveReport::EVALUATE]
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
        Self::stage(path, run)
    }

    /// Keep a first local write private until it succeeds. Only exchange
    /// destinations require the .nao suffix checked by fresh.
    #[cfg(feature = "cli")]
    pub(crate) fn update<T>(path: &Path, run: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        if path.try_exists()? {
            run(&Self::open_existing(path)?)
        } else {
            Self::stage(path, run)
        }
    }

    fn stage<T>(path: &Path, run: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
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
            .descriptor(head, Descriptor::Header)?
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
            next_action: ArchiveReport::OBTAIN,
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
            ArchiveReport::READ
        } else if report.complete {
            ArchiveReport::EVALUATE
        } else {
            ArchiveReport::OBTAIN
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
    fn keep_descriptor(&mut self, h: &Head, evidence: Descriptor) -> Result<()> {
        let (manifest, data) = h.commitment()?;
        self.dst
            .db
            .prepare_cached(
                "INSERT INTO custody_heads VALUES(?,?,?)
                ON CONFLICT(id) DO UPDATE SET rebuilt=excluded.rebuilt
                WHERE rebuilt < excluded.rebuilt",
            )?
            .execute(params![manifest.id()?, data, evidence as i64])?;
        Ok(())
    }

    /// Validate every ordered inventory page, including inherited key intervals.
    fn inventory(&mut self, manifest: &Manifest) -> Result<()> {
        manifest.pages(
            &self.src.db,
            |id, page| self.limits.copy_page(&self.dst.db, id, page),
            |_| Ok(()),
        )
    }

    fn access(&mut self, h: &Head, id: Id) -> Result<Id> {
        point::path(h.tree, &format!("o/{id}"), |key| {
            let previous = self.tree.io.read_bytes;
            let page = self.tree.cached(key)?;
            if self.tree.io.read_bytes != previous {
                self.limits.copy_page(&self.dst.db, key, &page)?;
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
            && record.profile == *PROFILE_ID
            && record.kind == Kind::Attestation as u64
        {
            let d = Document::decode(record)?;
            d.verify_signature(
                d.one("signed-original")?,
                &d.scope,
                d.field::<&str>("role")?,
                d.field::<&str>("context")?,
                None,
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
        self.keep_descriptor(h, Descriptor::Header)?;
        let head = self.report.head;
        let native = self.src.registered_head(head)?;
        super::reachable(ids.iter().copied(), |id, pending| {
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
                self.limits.copy_page(&self.dst.db, key, page)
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
            Ok(())
        })?;
        Ok(())
    }

    /// Keep a linked inventory as evidence, without registering an independent horizon.
    fn history(&mut self, id: Id, manifest: &Manifest) -> Result<()> {
        let Some(h) = self.src.descriptor(id, Descriptor::Inventory)? else {
            self.report.missing_histories += 1;
            self.report.gap(id, Gap::MISSING_HISTORY);
            return Ok(());
        };
        self.limits.charge(serde_json::to_vec(&h)?.len())?;
        self.keep_descriptor(&h, Descriptor::Inventory)?;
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
        super::reachable(parents.iter().copied(), |id, todo| {
            self.limits.charge(0)?;
            if let Some(group) = self.src.group_manifest(id)? {
                self.limits.charge(group.bytes()?.len())?;
                self.dst.keep_group(&group)?;
                todo.extend(group.parents);
            }
            Ok(())
        })?;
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
        // The public grant is also the access policy of every custom grant.
        let exclude_all =
            matches!(selection, Selection::Except(ids) if ids.contains(&Id::blob(PUBLIC)));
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
                    Some(Gap::ABSENT)
                } else if exclude_all || excluded || chosen.as_ref().is_some_and(|set| !set.contains(&id)) {
                    Some(Gap::NOT_SELECTED)
                } else if self.src.omitted(head, id)? || self.src.point_only(id)? {
                    Some(Gap::WITHHELD)
                } else {
                    self.copy_member(h, id, access)?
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
                    self.dst.mark_supplied(head, id)?;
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

    fn grant_issue(&mut self, h: &Head, access: Id) -> Result<Option<Gap>> {
        let head = self.report.head;
        for grant in super::grant_chain(access) {
            if self.tree.get(h.inventory, &grant.to_string())? != Some(grant)
                || self.src.omitted(head, grant)?
                || self.src.point_only(grant)?
            {
                return Ok(Some(Gap::MISSING_POLICY));
            }
            let binding = self.access(h, grant)?;
            if binding == custody::absent_policy() {
                return Ok(Some(Gap::MISSING_POLICY));
            }
            ensure!(binding == Id::blob(PUBLIC), "invalid policy binding");
        }
        let Some((policy, outer)) = self.load(access)? else {
            return Ok(Some(Gap::UNAVAILABLE_POLICY));
        };
        ensure!(outer == Id::blob(PUBLIC), "invalid policy access");
        if !allows(&policy, "read") {
            return Ok(Some(Gap::WITHHELD));
        }
        Ok(None)
    }

    fn copy_member(&mut self, h: &Head, id: Id, access: Id) -> Result<Option<Gap>> {
        let Some((bytes, actual)) = self.load(id)? else {
            ensure!(
                scalar::<bool>(
                    &self.src.db,
                    "SELECT EXISTS(SELECT 1 FROM objects WHERE id=? AND data IS NULL)",
                    [id]
                )?,
                "missing object without omission"
            );
            return Ok(Some(Gap::WITHDRAWN));
        };
        ensure!(access == actual, "incorrect object access");
        if let Some(reason) = self.grant_issue(h, access)? {
            return Ok(Some(reason));
        }
        if let Some(record) = self.check(id, &bytes, access)? {
            for dep in record.inputs() {
                self.reference(h, dep)?;
            }
        }
        if insert(&self.dst.db, id, &bytes, access)? == ObjectAvailability::Withdrawn {
            return Ok(Some(Gap::LOCALLY_WITHDRAWN));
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
            self.report.gap(dep, Gap::EXTERNAL_REFERENCE);
        }
        Ok(())
    }

    /// Replay only the pinned physical lineage. Local tips, seals and decisions
    /// are never copied. Rebuilding commits the exact reverse links and positions.
    fn lineage(&mut self, h: &Head, full: bool) -> Result<()> {
        let mut chain = Vec::new();
        let mut next = Some(self.report.head);
        while let Some(id) = next {
            let desc = self
                .src
                .descriptor(id, Descriptor::Header)?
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
                let evidence = if id == self.report.head {
                    Descriptor::Inventory
                } else {
                    Descriptor::Header
                };
                self.keep_descriptor(&desc, evidence)?;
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
                .descriptor(pin, Descriptor::Header)?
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
            let rebuilt = self.dst.admit_batch(
                &d.source,
                d.parent,
                &items,
                &d.origins,
                d.bootstrap,
                Some((self.report.head, self.limits)),
            )?;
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
        if access == custody::absent_policy() || self.grant_issue(h, access)?.is_some() {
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
                    let notice = r.profile == *PROFILE_ID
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
        super::reachable(roots.iter().copied(), |id, todo| {
            self.limits.charge(0)?;
            // A public notice about withheld or external evidence still matters.
            if let Some(ids) = reverse.remove(&id) {
                todo.extend(ids);
            }
            if self.tree.get(h.inventory, &id.to_string())? != Some(id) {
                ensure!(!roots.contains(&id), ArchiveFailure::InvalidSelection);
                return Ok(());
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
            Ok(())
        })
    }
}
