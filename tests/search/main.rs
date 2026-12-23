use anyhow::Result;
use naome_protocol::{
    profile::{Document, Kind, PUBLIC, link},
    search::{Embedder, EmbeddingInput, ResultCoverage, SearchLocation, SearchMode, SearchOptions},
    store::Archive,
    wire::Id,
};
use serde_json::json;
use std::collections::BTreeSet;

mod lexical;
#[cfg(feature = "cli")]
mod local_archive;
mod preparation;
mod semantic;

fn claim(archive: &Archive, subject: &str, text: &str, access: Id) -> Result<Id> {
    let document = Document::new(Kind::Claim, subject, "test", json!({"text": text}), vec![])?;
    archive.document(&document, access)
}

struct TestEmbedder {
    id: Id,
    embedded_passages: usize,
}

impl Embedder for TestEmbedder {
    fn id(&self) -> Id {
        self.id
    }
    fn dimensions(&self) -> usize {
        2
    }
    fn embed(&mut self, input: EmbeddingInput, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if matches!(input, EmbeddingInput::Passage) {
            self.embedded_passages += texts.len();
        }
        Ok(texts
            .iter()
            .map(|text| {
                if text.contains("Vibration") || text.contains("振動") {
                    vec![1.0, 0.0]
                } else {
                    vec![0.0, 1.0]
                }
            })
            .collect())
    }
}
