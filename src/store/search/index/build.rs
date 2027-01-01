//! Merge sorted posting runs in bounded pages. A checkpoint owns only the
//! active runs and any partially merged output, independent of evidence.
use super::{InvalidSearchIndex, SearchLimit, retire};
use crate::prelude::*;
use crate::store::{RecordCursor, UnscannedRecords, custody::tree::Tree};
use rusqlite::{Connection, OptionalExtension, params};

pub const MERGE_KEYS: usize = 8_192;
const MAX_LEVELS: usize = 64;
const MAX_STATE_BYTES: usize = 16 * 1024;

#[derive(Default, Deserialize, Serialize)]
pub(super) struct Build {
    position: Option<Id>,
    /// Attempted terms and links in the next record, before deduplication.
    offset: usize,
    scanned: bool,
    runs: Vec<Option<Id>>,
    carry: Option<(usize, Id)>,
    merge: Option<Merge>,
    pub records: usize,
    pub limited: bool,
}

#[derive(Deserialize, Serialize)]
struct Merge {
    level: usize,
    left: Id,
    right: Id,
    output: Option<Id>,
    after: Option<String>,
}

fn checksum(db: &Connection, head: Id, state: &[u8]) -> Result<Id> {
    let token = db
        .prepare_cached("SELECT token FROM archive_read_views WHERE scope=?")?
        .query_row([head], |row| row.get::<_, [u8; 16]>(0))
        .optional()?;
    Ok(Id::blob(&serde_json::to_vec(&(
        "search-build-3",
        head,
        token,
        char::UNICODE_VERSION,
        state,
    ))?))
}

impl Build {
    pub fn load(db: &Connection, head: Id) -> Result<Option<Self>> {
        let row: Option<(Option<Vec<u8>>, Id)> = db.prepare_cached(
            "SELECT CASE WHEN length(state)<=?2 THEN state END,checksum FROM search_builds WHERE head=?1",
        )?.query_row(params![head, MAX_STATE_BYTES as i64], |r| r.try_into()).optional()?;
        row.map(|(state, digest)| {
            let state = state.context(InvalidSearchIndex)?;
            ensure!(checksum(db, head, &state)? == digest, InvalidSearchIndex);
            let build: Self = serde_json::from_slice(&state).context(InvalidSearchIndex)?;
            ensure!(build.runs.len() <= MAX_LEVELS, InvalidSearchIndex);
            Ok(build)
        })
        .transpose()
    }

    fn roots(&self) -> impl Iterator<Item = Id> + '_ {
        self.runs
            .iter()
            .flatten()
            .copied()
            .chain(self.carry.map(|(_, id)| id))
            .chain(
                self.merge
                    .iter()
                    .flat_map(|m| [Some(m.left), Some(m.right), m.output])
                    .flatten(),
            )
    }

    fn replace_roots(db: &Connection, head: Id, retained: IdSet) -> Result<()> {
        let prior: IdSet = db
            .prepare_cached("SELECT root FROM search_build_roots WHERE head=?")?
            .query_map([head], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for id in prior.difference(&retained) {
            db.prepare_cached("DELETE FROM search_build_roots WHERE head=? AND root=?")?
                .execute(params![head, id])?;
            retire(db, *id)?;
        }
        for id in retained.difference(&prior) {
            db.prepare_cached("INSERT INTO search_build_roots VALUES(?,?)")?
                .execute(params![head, id])?;
        }
        Ok(())
    }

    pub fn clear(db: &Connection, head: Id) -> Result<()> {
        Self::replace_roots(db, head, IdSet::new())?;
        db.prepare_cached("DELETE FROM search_builds WHERE head=?")?
            .execute([head])?;
        Ok(())
    }

    pub fn save(self, db: &Connection, head: Id) -> Result<()> {
        Self::replace_roots(db, head, self.roots().collect())?;
        let state = serde_json::to_vec(&self)?;
        ensure!(state.len() <= MAX_STATE_BYTES, SearchLimit);
        db.prepare_cached(
            "INSERT INTO search_builds VALUES(?,?,?) ON CONFLICT(head)
             DO UPDATE SET state=excluded.state, checksum=excluded.checksum",
        )?
        .execute(params![head, state, checksum(db, head, &state)?])?;
        Ok(())
    }

    pub fn cursor(&self, head: Id) -> Option<RecordCursor> {
        self.position.map(|record| RecordCursor { head, record })
    }

    pub fn can_scan(&self) -> bool {
        !self.scanned && self.carry.is_none() && self.merge.is_none()
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn scanned(
        &mut self,
        root: Id,
        suffix: Option<UnscannedRecords>,
        previous: Option<RecordCursor>,
        offset: usize,
    ) -> Result<()> {
        if let Some(suffix) = suffix {
            ensure!(
                suffix.after != previous || offset > self.offset,
                SearchLimit
            );
            self.position = suffix.after.map(|cursor| cursor.record);
            self.offset = offset;
        } else {
            ensure!(offset == 0, InvalidSearchIndex);
            self.scanned = true;
        }
        self.install(0, root)
    }

    fn install(&mut self, level: usize, root: Id) -> Result<()> {
        ensure!(level < MAX_LEVELS, SearchLimit);
        if self.runs.len() <= level {
            self.runs.resize(level + 1, None);
        }
        if self.runs[level].is_some() {
            self.carry = Some((level, root));
        } else {
            self.runs[level] = Some(root);
        }
        Ok(())
    }

    pub fn finished(&self) -> Option<Id> {
        if !self.scanned || self.carry.is_some() || self.merge.is_some() {
            return None;
        }
        let mut runs = self.runs.iter().flatten().copied();
        let root = runs.next()?;
        runs.next().is_none().then_some(root)
    }

    pub fn compact(&mut self, tree: &mut Tree<'_>) -> Result<()> {
        let mut merge = if let Some(merge) = self.merge.take() {
            merge
        } else if let Some((level, right)) = self.carry.take() {
            Merge::start(
                level + 1,
                self.runs[level].take().context(InvalidSearchIndex)?,
                right,
            )
        } else {
            let mut active = self
                .runs
                .iter_mut()
                .enumerate()
                .filter(|(_, run)| run.is_some());
            let (_, left) = active.next().context(InvalidSearchIndex)?;
            let (level, right) = active.next().context(InvalidSearchIndex)?;
            Merge::start(level, left.take().unwrap(), right.take().unwrap())
        };
        let (output, complete) = merge.advance(tree)?;
        if complete {
            // If a merge starts and finishes in one block, its source roots
            // still belong to the previous persisted checkpoint.
            self.install(merge.level, output)?;
        } else {
            self.merge = Some(merge);
        }
        Ok(())
    }
}

impl Merge {
    fn start(level: usize, left: Id, right: Id) -> Self {
        Self {
            level,
            left,
            right,
            output: None,
            after: None,
        }
    }

    fn advance(&mut self, tree: &mut Tree<'_>) -> Result<(Id, bool)> {
        let after = self.after.as_deref();
        let mut left = tree
            .ordered_page(self.left, after, MERGE_KEYS + 1)?
            .into_iter()
            .peekable();
        let mut right = tree
            .ordered_page(self.right, after, MERGE_KEYS + 1)?
            .into_iter()
            .peekable();
        let mut rows = BTreeMap::new();
        // Request one lookahead on each side so every emitted row is within
        // the scanned extent of both runs, including their common empty suffix.
        while rows.len() < MERGE_KEYS {
            let next = match (left.peek(), right.peek()) {
                (Some(a), Some(b)) if a.0 == b.0 => {
                    ensure!(a.1 == b.1, InvalidSearchIndex);
                    right.next();
                    left.next()
                }
                (Some(a), Some(b)) if a.0 < b.0 => left.next(),
                (Some(_), Some(_)) | (None, Some(_)) => right.next(),
                _ => left.next(),
            };
            let Some((key, id)) = next else { break };
            rows.insert(key, id);
        }
        if let Some((key, _)) = rows.last_key_value() {
            self.after = Some(key.clone());
        }
        let output = tree.apply(self.output, rows)?;
        self.output = Some(output);
        Ok((output, left.peek().is_none() && right.peek().is_none()))
    }
}
