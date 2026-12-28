//! Record proposed plans without choosing or carrying them out.
use crate::{
    profile::{Document, Kind, link},
    store::{Archive, ReadBudget},
    wire::Id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

crate::profile::unique_json::json_object! {
    /// Run a generator on one question and any explicitly bound observations.
    /// No list of candidate experiments is needed.
    #[derive(Debug, Serialize)]
    #[serde(deny_unknown_fields)]
    pub struct ProposalRequest {
        pub question: Id,
        pub generator: Id,
        #[serde(default, deserialize_with = "crate::profile::unique_json::named")]
        pub inputs: std::collections::BTreeMap<String, Id>,
        pub limit: usize,
        pub budget: usize,
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GeneratedPlans {
    pub generation: Id,
    pub proposals: Vec<Id>,
}

impl Archive {
    /// Generate and record proposals atomically at a pinned horizon.
    /// Each plan inherits the rights of the complete generation, including its policy.
    pub fn propose(
        &self,
        head: Id,
        policy: Id,
        request: &ProposalRequest,
    ) -> Result<GeneratedPlans> {
        use crate::science::{self, Problem};
        ensure!(
            (1..=science::MAX_ITEMS).contains(&request.limit)
                && request.inputs.len() < science::MAX_ITEMS,
            Problem::Limit
        );
        self.with_writer(|| {
            let inventory = self.inventory_reader(head)?;
            let mut bytes = ReadBudget::new(crate::evaluation::default_byte_limit());
            let grants = inventory
                .read_bounded(policy, &mut bytes)
                .context(Problem::Unavailable(policy))?;
            let mut roots = vec![request.question, request.generator];
            roots.extend(request.inputs.values().copied());
            let docs = science::load_inputs(&inventory, &roots, request.budget, &mut bytes)?;
            let question = docs.get(&request.question).context(Problem::Invalid)?;
            ensure!(question.kind == Kind::Question, Problem::Invalid);
            ensure!(
                question
                    .optional("generator")
                    .context(Problem::Invalid)?
                    .is_none_or(|id| id == request.generator),
                Problem::InvalidProposals(request.generator)
            );
            let (plans, calculation) = science::generate_plans(
                science::Inputs {
                    docs: &docs,
                    reader: Some(&mut (&inventory, &mut bytes)),
                },
                &grants,
                question,
                request,
            )?;
            let mut links = vec![
                link("question", request.question),
                link("generator", request.generator),
                link("policy", policy),
                link("snapshot", inventory.deposit_manifest()?),
            ];
            for (name, &id) in &request.inputs {
                let mut edge = link("input", id);
                edge.qualifier = name.clone();
                links.push(edge);
            }
            let mut fields = json!({
                "method": "generate-plans",
                "budget": request.budget,
                "limit": request.limit,
                "calculation": calculation,
            });
            if let Some(objective) = question.fields.get("objective") {
                fields["objective"] = objective.clone();
            }
            let report = Document::new(
                Kind::Derivation,
                &question.subject,
                &question.scope,
                fields,
                links,
            )?;
            // The generation and its children are outside the source snapshot.
            // Derive the grant once before issuing any of the new documents.
            let access = inventory.access_for_derivative(&report, &mut bytes, None)?;
            let generation = self.deposit_with_grant(&report, &access)?;
            let mut proposals = Vec::with_capacity(plans.len());
            let mut seen = BTreeSet::new();
            for plan in plans {
                let doc = Document::new(
                    Kind::Plan,
                    &question.subject,
                    &question.scope,
                    plan,
                    vec![
                        link("question", request.question),
                        link("generated-by", generation),
                    ],
                )?;
                let id = self.document(&doc, Id::blob(&access))?;
                ensure!(
                    seen.insert(id),
                    Problem::InvalidProposals(request.generator)
                );
                proposals.push(id);
            }
            Ok(GeneratedPlans {
                generation,
                proposals,
            })
        })
    }
}
