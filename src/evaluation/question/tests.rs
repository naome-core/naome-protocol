use super::*;
use crate::profile::{PROFILE, PUBLIC, link};
use serde_json::json;

#[test]
fn cited_blob_bytes_are_charged_once_before_links_are_returned() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let bytes = b"source bytes";
    let source = archive.blob(bytes, public)?.id;
    let links = vec![link("source-input", source), link("evidence", source)];
    let question = archive.document(
        &Document::new(Kind::Question, "sources", "lab", json!({}), links.clone())?,
        public,
    )?;
    let snapshot = archive.snapshot("raw evidence", Default::default())?;
    let limit = archive.size(question)? + PROFILE.len() + PUBLIC.len() + bytes.len();
    let inspect = |limit| {
        archive.with_read_view(|| {
            archive.inspect_question(
                InventoryReader::materialized(&archive, &snapshot),
                question,
                1,
                limit,
                None,
            )
        })
    };
    let short = inspect(limit - 1)?;
    assert!(short.records[0].links.is_empty());
    assert_eq!(
        short.coverage_reasons,
        [QuestionCoverageReason::ByteBudget].into()
    );
    assert!(short.unavailable_inputs.is_empty());
    let exact = inspect(limit)?;
    assert_eq!(exact.records[0].links, links);
    assert!(!exact.limited_coverage);
    Ok(())
}

#[test]
fn question_budget_bounds_forward_blob_probes() -> Result<()> {
    let archive = Archive::memory()?;
    let members: Vec<_> = (0_u8..64).map(|n| Id::blob(&[n])).collect();
    let document = Document::new(
        Kind::Question,
        "question with unavailable evidence",
        "test",
        json!({}),
        members.iter().map(|&id| link("evidence", id)).collect(),
    )?;
    let question = archive.document(&document, Id::blob(PUBLIC))?;
    let snapshot = archive.snapshot("dependency budget", Default::default())?;
    let report = archive.question(&snapshot, question, 1, None)?;
    assert_eq!(report.unavailable_inputs, [members[0]].into());
    assert!(report.limited_coverage);
    let report = archive.question(&snapshot, question, members.len(), None)?;
    assert_eq!(report.unavailable_inputs, members.into_iter().collect());
    Ok(())
}

#[test]
fn payload_budget_charges_the_root_profile_and_reused_acl() -> Result<()> {
    let archive = Archive::memory()?;
    let public = Id::blob(PUBLIC);
    let policy =
        serde_json::to_vec(&json!({"version": 1, "purposes": ["read", "x".repeat(4096)]}))?;
    let acl = archive.blob(&policy, public)?.id;
    let question = archive.document(
        &Document::new(Kind::Question, "test question", "test", json!({}), vec![])?,
        acl,
    )?;
    let mut candidates = 0;
    for name in ["first plan", "second plan"] {
        let id = archive.document(
            &Document::new(
                Kind::Plan,
                name,
                "test",
                json!({}),
                vec![link("question", question)],
            )?,
            acl,
        )?;
        candidates += archive.size(id)?;
    }
    let snapshot = archive.snapshot("question scope", Default::default())?;
    let root_bytes = archive.size(question)? + policy.len() + PROFILE.len() + PUBLIC.len();
    let inspect = |bytes| {
        archive.with_read_view(|| {
            archive.inspect_question(
                InventoryReader::materialized(&archive, &snapshot),
                question,
                8,
                bytes,
                None,
            )
        })
    };
    assert!(matches!(inspect(root_bytes - 1), Err(error) if error.is::<InventoryBudgetExceeded>()));
    let limited = inspect(root_bytes + candidates - 1)?;
    assert_eq!(limited.records.len(), 2);
    assert_eq!(
        limited.coverage_reasons,
        [QuestionCoverageReason::ByteBudget].into()
    );
    assert!(limited.limited_coverage);
    let complete = inspect(root_bytes + candidates)?;
    assert_eq!(complete.records.len(), 3);
    assert!(!complete.limited_coverage);
    Ok(())
}
