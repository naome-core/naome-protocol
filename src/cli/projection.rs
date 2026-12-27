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
mod tests {
    use super::*;
    use std::{env, fs, process::Command};

    #[cfg(unix)]
    #[test]
    fn publication_stays_with_the_opened_directory_after_a_move() -> Result<()> {
        let root = tempfile::tempdir()?;
        let original = root.path().join("original");
        let moved = root.path().join("moved");
        fs::create_dir(&original)?;
        let output = original.join("projection.nao");
        let destination = Destination::lock(&output)?;
        fs::rename(&original, &moved)?;
        fs::create_dir(&original)?;
        destination.publish(&output, b"test", || Ok(()))?;
        assert_eq!(fs::read(moved.join("projection.nao"))?, b"test");
        assert_eq!(fs::read_dir(original)?.count(), 0);
        Ok(())
    }

    #[test]
    fn publication_reports_contention_and_preserves_a_competing_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("projection.nao");
        let destination = Destination::lock(&output)?;
        let conflict = Destination::lock(&output)
            .err()
            .context("second lock acquired")?;
        assert_eq!(error_report(&conflict)["code"], "projection_output_busy");

        let failed = destination
            .publish(&output, b"test", || {
                // A writer outside nao can take the name even while we hold the lock.
                Ok(fs::write(&output, b"other")?)
            })
            .unwrap_err();
        assert_eq!(
            error_report(&failed)["code"],
            "projection_publication_pending"
        );
        assert_eq!(fs::read(&output)?, b"other");
        Ok(())
    }

    #[test]
    fn interrupted_projection_resumes_with_the_same_mapping() -> Result<()> {
        const ROOT: &str = "NAO_TEST_PROJECT_CRASH_DIR";
        let key = crate::fixture::fixture_key(3);
        let access = Id::blob(profile::READ_ONLY);
        if let Some(root) = env::var_os(ROOT) {
            let root = PathBuf::from(root);
            let db = Archive::open_existing(&root.join("source"))?;
            let head = env::var("NAO_TEST_PROJECT_HEAD")?.parse()?;
            let receipt = env::var("NAO_TEST_PROJECT_RECEIPT")?.parse()?;
            let output = root.join("projection.nao");
            let transaction = db.db.unchecked_transaction()?;
            let mut disclosure =
                db.prepare_hull_projection(&db.head(head)?, receipt, &key, access)?;
            let destination = Destination::lock(&output)?;
            destination.publish(
                &output,
                &disclosure.archive.db.serialize(rusqlite::MAIN_DB)?,
                || {
                    if env::var("NAO_TEST_PROJECT_BOUNDARY")? == "before" {
                        std::process::exit(81);
                    }
                    transaction.commit()?;
                    std::process::exit(82);
                },
            )?;
            anyhow::bail!("child survived its interruption")
        }
        let temp = tempfile::tempdir()?;
        let seed = temp.path().join("seed");
        let archive = Archive::open(&seed)?;
        let case = crate::fixture::seed(&archive)?;
        drop(archive);
        for (boundary, exit) in [("before", 81), ("after", 82)] {
            let root = temp.path().join(boundary);
            fs::create_dir(&root)?;
            let db_path = root.join("source");
            let output = root.join("projection.nao");
            fs::copy(&seed, &db_path)?;
            let child = Command::new(env::current_exe()?)
                .args([
                    "--exact",
                    "cli::projection::tests::interrupted_projection_resumes_with_the_same_mapping",
                ])
                .env(ROOT, &root)
                .env("NAO_TEST_PROJECT_BOUNDARY", boundary)
                .env("NAO_TEST_PROJECT_HEAD", case.published.to_string())
                .env("NAO_TEST_PROJECT_RECEIPT", case.receipts[0].to_string())
                .output()?;
            assert_eq!(child.status.code(), Some(exit), "{child:?}");
            assert!(!output.exists());
            // Only the empty reservation and an empty temporary file may exist at these boundaries.
            for entry in fs::read_dir(&root)? {
                let entry = entry?;
                if entry.file_name() != "source"
                    && !entry.file_name().to_string_lossy().starts_with("source-")
                {
                    assert_eq!(entry.metadata()?.len(), 0, "{entry:?}");
                }
            }
            let archive = Archive::open_existing(&db_path)?;
            let pending = archive.status()?.pending_objects;
            let source = Archive::open_for_read(&seed)?.status()?.pending_objects;
            if boundary == "before" {
                assert_eq!(pending, source);
            } else {
                assert!(pending > source);
            }
            let retry = || {
                project(
                    &archive,
                    case.published,
                    case.receipts[0],
                    &key,
                    &output,
                    access,
                )
            };
            let mut finished = retry()?;
            assert!(archive.raw(finished.private_mapping)?.is_some());
            let published = fs::read(&output)?;
            assert_eq!(
                published,
                finished.archive.db.serialize(rusqlite::MAIN_DB)?.to_vec()
            );
            let final_count = archive.status()?.pending_objects;
            assert_eq!(retry()?.private_mapping, finished.private_mapping);
            assert_eq!(archive.status()?.pending_objects, final_count);
            let (reopened, report) =
                Archive::open_verified(&output, finished.head, Default::default())?;
            assert!(report.complete);
            assert_eq!(reopened.head(finished.head)?.id()?, finished.head);
        }
        Ok(())
    }
}
