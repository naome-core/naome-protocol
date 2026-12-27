//! Serialize the short publication step for one output directory. SQLite is the
//! durable source for a retry, including when a process dies before reporting success.
use super::*;
#[cfg(windows)]
mod windows;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{Dir, OpenOptions};
use std::io::ErrorKind;

const LOCK: &str = ".nao-project.lock";

#[derive(thiserror::Error, Debug, Serialize)]
pub(super) enum ProjectionError {
    #[serde(rename = "projection_output_busy")]
    #[error("projection output directory is busy; retry the request")]
    OutputBusy,
    #[serde(rename = "projection_output_exists")]
    #[error("projection destination already exists")]
    OutputExists,
    #[serde(rename = "projection_publication_pending")]
    #[error("mapping committed; retry projection publication")]
    PublicationPending,
}

struct Destination {
    directory: Dir,
    _lock: File,
}

impl Destination {
    fn lock(output: &Path) -> Result<Self> {
        let name = output.file_name().context("missing projection filename")?;
        ensure!(
            !name
                .as_encoded_bytes()
                .eq_ignore_ascii_case(LOCK.as_bytes()),
            "reserved projection lock filename"
        );
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = Dir::open_ambient_dir(parent, cap_std::ambient_authority())?;
        let mut options = OpenOptions::new();
        options.read(true).nonblock(true).follow(FollowSymlinks::No);
        // Create the lock atomically. Writers sharing a directory can reuse it read-only.
        let mut create = options.clone();
        let lock = match directory.open_with(LOCK, create.write(true).create_new(true)) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                directory.open_with(LOCK, &options)
            }
            other => other,
        }
        .context("opening projection directory lock")?
        .into_std();
        let metadata = lock.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() == 0,
            "expected an empty regular projection lock file"
        );
        // A persistent, empty file keeps the same lock identity across writers and process exits.
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(ProjectionError::OutputBusy.into());
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    fn already_published(&self, output: &Path, bytes: &[u8]) -> Result<bool> {
        let name = output.file_name().context("missing projection filename")?;
        let conflict = ProjectionError::OutputExists;
        match self.directory.symlink_metadata(name) {
            Ok(meta) => ensure!(meta.is_file() && meta.len() == bytes.len() as u64, conflict),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        let mut options = OpenOptions::new();
        options.read(true).nonblock(true).follow(FollowSymlinks::No);
        let mut file = self.directory.open_with(name, &options)?;
        ensure!(file.metadata()?.is_file(), conflict);
        let mut buffer = [0; 8192];
        for chunk in bytes.chunks(buffer.len()) {
            file.read_exact(&mut buffer[..chunk.len()])?;
            ensure!(*chunk == buffer[..chunk.len()], conflict);
        }
        ensure!(file.read(&mut buffer[..1])? == 0, conflict);
        Ok(true)
    }

    fn publish(
        &self,
        output: &Path,
        bytes: &[u8],
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let name = output.file_name().context("missing projection filename")?;
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|e| anyhow::anyhow!("creating projection staging name: {e}"))?;
        let staged = format!(".nao-project-{}.tmp", hex::encode(random));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        cap_std::fs::OpenOptionsExt::mode(&mut options, 0o600);
        #[cfg(windows)]
        cap_std::fs::OpenOptionsExt::access_mode(
            &mut options,
            windows_sys::Win32::Foundation::GENERIC_WRITE
                | windows_sys::Win32::Storage::FileSystem::DELETE,
        );
        let mut file = self.directory.open_with(&staged, &options)?;
        let result = commit().and_then(|()| {
            (|| -> Result<()> {
                file.write_all(bytes)?;
                file.sync_all()?;
                #[cfg(windows)]
                windows::install(&self.directory, &file, name)?;
                #[cfg(not(windows))]
                install(&self.directory, &staged, name)?;
                Ok(())
            })()
            .context(ProjectionError::PublicationPending)
        });
        if result.is_err() {
            #[cfg(windows)]
            windows::discard(&file);
            #[cfg(not(windows))]
            let _ = self.directory.remove_file(&staged);
        }
        result
    }
}

#[cfg(not(windows))]
fn install(dir: &Dir, staged: &str, name: &std::ffi::OsStr) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{RenameFlags, renameat_with};
        match renameat_with(dir, staged, dir, name, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(
                rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL | rustix::io::Errno::NOTSUP,
            ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    dir.hard_link(staged, dir, name)?;
    let _ = dir.remove_file(staged);
    Ok(())
}

pub(super) fn project(
    db: &Archive,
    head: Id,
    receipt: Id,
    key: &SigningKey,
    output: &Path,
    access: Id,
) -> Result<crate::projection::Projection> {
    ensure!(
        output.extension().is_some_and(|ext| ext == "nao"),
        crate::store::ArchiveFailure::InvalidOutput
    );
    let transaction =
        rusqlite::Transaction::new_unchecked(&db.db, rusqlite::TransactionBehavior::Exclusive)?;
    let mut disclosure = db.prepare_hull_projection(&db.head(head)?, receipt, key, access)?;
    let bytes = disclosure.archive.db.serialize(rusqlite::MAIN_DB)?;
    let destination = Destination::lock(output)?;
    Archive::check_destination(output)?;
    if destination.already_published(output, &bytes)? {
        transaction.rollback()?;
        // Release the destination before reading SQLite again. Another writer can now own the DB.
        drop(destination);
        ensure!(
            db.raw(disclosure.private_mapping)?.is_some(),
            ProjectionError::OutputExists
        );
    } else {
        destination.publish(output, &bytes, || Ok(transaction.commit()?))?;
    }
    drop(bytes);
    Ok(disclosure)
}

#[cfg(test)]
#[path = "../../tests/internal/projection.rs"]
mod tests;
