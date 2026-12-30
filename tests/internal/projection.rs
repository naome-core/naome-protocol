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
    destination.publish(b"test", || Ok(()))?;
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
        .publish(b"test", || {
            // A writer outside nao can take the name even while we hold the lock.
            Ok(fs::write(&output, b"other")?)
        })
        .unwrap_err();
    assert_eq!(
        error_report(&failed)["code"],
        "projection_publication_pending"
    );
    assert_eq!(error_report(&failed)["effect"], "mapping_committed");
    assert_eq!(error_report(&failed)["next_action"], "retry_publication");
    assert_eq!(fs::read(&output)?, b"other");
    Ok(())
}

#[test]
fn interrupted_projection_resumes_with_the_same_mapping() -> Result<()> {
    const ROOT: &str = "NAO_TEST_PROJECT_CRASH_DIR";
    let key = crate::test_support::fixture_key(3);
    let access = Id::blob(profile::PUBLIC);
    if let Some(root) = env::var_os(ROOT) {
        let root = PathBuf::from(root);
        let db = Archive::open_existing(&root.join("source"))?;
        let head = env::var("NAO_TEST_PROJECT_HEAD")?.parse()?;
        let receipt = env::var("NAO_TEST_PROJECT_RECEIPT")?.parse()?;
        let output = root.join("projection.nao");
        let transaction = db.db.unchecked_transaction()?;
        let mut disclosure = db.prepare_projection(&db.head(head)?, receipt, &key, access, None)?;
        let destination = Destination::lock(&output)?;
        destination.publish(&disclosure.archive.db.serialize(rusqlite::MAIN_DB)?, || {
            if env::var("NAO_TEST_PROJECT_BOUNDARY")? == "before" {
                std::process::exit(81);
            }
            transaction.commit()?;
            std::process::exit(82);
        })?;
        anyhow::bail!("child survived its interruption")
    }
    let temp = tempfile::tempdir()?;
    let seed = temp.path().join("seed");
    let archive = Archive::open(&seed)?;
    let case = crate::test_support::seed(&archive)?;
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
                None,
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
