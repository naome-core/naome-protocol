use anyhow::{Result, anyhow, ensure};
use rusqlite::Connection;
use sqlite3_parser::lexer::{Scanner, sql::Tokenizer};
use std::sync::LazyLock;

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

pub(super) fn check(db: &Connection) -> Result<()> {
    let owner: i64 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
    ensure!(
        owner == i64::from(APPLICATION_ID),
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
    Ok(())
}
