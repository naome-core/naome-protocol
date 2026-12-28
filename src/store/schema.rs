use anyhow::{Result, anyhow, ensure};
use rusqlite::{Connection, OpenFlags, ffi};
use sqlite3_parser::lexer::{Scanner, sql::Tokenizer};
use std::{io::Read, path::Path, sync::LazyLock};

pub(super) const APPLICATION_ID: u32 = u32::from_be_bytes(*b"NAOM");
pub(super) const ARCHIVE: &str = include_str!("schema.sql");
type Catalog = Vec<String>;

// SQLite stores each explicit table, index, view and trigger definition in its catalog.
static EXPECTED: LazyLock<Result<Catalog>> = LazyLock::new(|| {
    let db = Connection::open_in_memory()?;
    db.execute_batch(ARCHIVE)?;
    catalog(&db)
});

fn catalog(db: &Connection) -> Result<Catalog> {
    Ok(db
        .prepare(
            "SELECT sql FROM main.sqlite_schema
             WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name COLLATE NOCASE",
        )?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

// Compare the original token spans, including quoting, literals and compound operators.
// SQLite ignores comments, spacing and ASCII case in unquoted names and keywords.
fn same_definition(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let mut left_tokens = Scanner::new(Tokenizer::new());
    let mut right_tokens = Scanner::new(Tokenizer::new());
    loop {
        match (
            left_tokens.scan(left.as_bytes()),
            right_tokens.scan(right.as_bytes()),
        ) {
            (Ok((_, None, _)), Ok((_, None, _))) => return true,
            (Ok((start, Some(_), end)), Ok((other_start, Some(_), other_end))) => {
                let token = &left.as_bytes()[start..end];
                let other = &right.as_bytes()[other_start..other_end];
                if token != other
                    && !(token
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        && token.eq_ignore_ascii_case(other))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

pub(super) fn opening_error(error: anyhow::Error) -> anyhow::Error {
    if error.is::<super::ArchiveError>() {
        error
    } else {
        error.context(super::ArchiveError::ArchiveReadFailed)
    }
}

/// Never let SQLite adopt an unrelated file. A working archive can have
/// a live rollback journal or one left by an interrupted local transaction.
pub(super) fn check_neighbors(path: &Path, creating: bool) -> Result<()> {
    use super::{ArchiveError::UnsupportedArchiveSchema, ArchiveFailure::OutputExists};
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let meta = match std::fs::symlink_metadata(&name) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        ensure!(!creating, OutputExists);
        ensure!(
            suffix == "-journal" && meta.is_file(),
            UnsupportedArchiveSchema
        );
        if meta.len() != 0 {
            // SQLite leaves the first eight bytes zero until journal sync.
            let mut prefix = [0; 8];
            match std::fs::File::open(&name) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                file => file?.read_exact(&mut prefix)?,
            }
            ensure!(
                prefix == [0; 8] || prefix == [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7],
                UnsupportedArchiveSchema
            );
        }
    }
    Ok(())
}

/// Check the file format before SQLite reads the catalog. Even a read-only
/// connection to a WAL database can create or change adjacent files.
pub(super) fn existing(path: &Path, flags: OpenFlags) -> Result<Connection> {
    use super::ArchiveError::{ArchiveNotFound, ArchiveReadFailed, UnsupportedArchiveSchema};
    let meta = path.metadata().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ArchiveNotFound
        } else {
            ArchiveReadFailed
        }
    })?;
    ensure!(
        meta.is_file() && meta.len() >= 100,
        UnsupportedArchiveSchema
    );
    let resolved = path.canonicalize().map_err(|_| ArchiveReadFailed)?;
    check_neighbors(&resolved, false).map_err(opening_error)?;
    let db = Connection::open_with_flags(path, flags)
        .map_err(|e| anyhow::Error::from(e).context(ArchiveReadFailed))?;
    let mut header = [0u8; 20];
    let mut file: *mut ffi::sqlite3_file = std::ptr::null_mut();
    // SAFETY: the live, unshared connection owns this main VFS handle until
    // close. xRead writes at most header.len() bytes to the supplied buffer.
    // Opening and closing a second file descriptor here can drop POSIX locks
    // belonging to another connection to this same archive in this process.
    unsafe {
        let rc = ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_FILE_POINTER,
            std::ptr::from_mut(&mut file).cast(),
        );
        ensure!(rc == ffi::SQLITE_OK && !file.is_null(), ArchiveReadFailed);
        let read = (*file)
            .pMethods
            .as_ref()
            .and_then(|vfs| vfs.xRead)
            .ok_or(ArchiveReadFailed)?;
        ensure!(
            read(file, header.as_mut_ptr().cast(), header.len() as i32, 0) == ffi::SQLITE_OK,
            ArchiveReadFailed
        );
    }
    ensure!(
        &header[..16] == b"SQLite format 3\0" && header[18..] == [1, 1],
        UnsupportedArchiveSchema
    );
    super::Archive::configure(&db).map_err(opening_error)?;
    Ok(db)
}

pub(super) fn check(db: &Connection) -> Result<()> {
    let owner: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    ensure!(
        owner == i64::from(APPLICATION_ID)
            && db.pragma_query_value(None, "encoding", |r| r.get::<_, String>(0))? == "UTF-8",
        super::ArchiveError::UnsupportedArchiveSchema
    );
    let actual = catalog(db)?;
    let expected = EXPECTED
        .as_ref()
        .map_err(|e| anyhow!("cannot load the current archive schema: {e}"))?;
    ensure!(
        expected.len() == actual.len()
            && expected
                .iter()
                .zip(&actual)
                .all(|(a, b)| same_definition(a, b)),
        super::ArchiveError::UnsupportedArchiveSchema
    );
    // Current archives pin both bootstrap objects. Validate these bytes
    // before a writable opener can deposit anything into an earlier edition.
    let public = crate::wire::Id::blob(crate::profile::PUBLIC);
    for bytes in [crate::profile::PUBLIC, crate::profile::PROFILE] {
        let found: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM objects WHERE id=?1 AND access=?2 AND point_only=0 AND data=?3)",
            rusqlite::params![crate::wire::Id::blob(bytes), public, bytes],
            |row| row.get(0),
        )?;
        ensure!(found, super::ArchiveError::UnsupportedArchiveSchema);
    }
    Ok(())
}
