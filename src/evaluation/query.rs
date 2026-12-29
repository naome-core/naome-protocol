use super::default_byte_limit;
use crate::wire::Id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A requested assessment limit exceeds the evaluator's ceiling.
#[derive(thiserror::Error, Debug, Serialize)]
#[error("receipt evaluation budget exceeds the limit for {field} ({requested} > {maximum})")]
pub struct AssessmentLimitExceeded {
    pub field: &'static str,
    pub requested: usize,
    pub maximum: usize,
}

pub(crate) fn validate_limits(
    budget: usize,
    byte_limit: usize,
) -> Result<(), AssessmentLimitExceeded> {
    for (field, requested, maximum) in [
        ("budget", budget, super::MAX_EVALUATION_STEPS),
        ("byte_limit", byte_limit, super::MAX_EVALUATION_BYTE_LIMIT),
    ] {
        if requested > maximum {
            return Err(AssessmentLimitExceeded {
                field,
                requested,
                maximum,
            });
        }
    }
    Ok(())
}

#[derive(thiserror::Error, Debug)]
#[error("argument {0} occurs more than once")]
pub struct DuplicateArgument(pub Id);

/// The caller's evaluation order, with exactly one contribution per selected argument.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Id>")]
pub struct SelectedArguments(Vec<Id>);

impl TryFrom<Vec<Id>> for SelectedArguments {
    type Error = DuplicateArgument;

    fn try_from(ids: Vec<Id>) -> Result<Self, Self::Error> {
        let mut seen = BTreeSet::new();
        if let Some(id) = ids.iter().find(|&&id| !seen.insert(id)) {
            return Err(DuplicateArgument(*id));
        }
        Ok(Self(ids))
    }
}

impl From<Id> for SelectedArguments {
    fn from(id: Id) -> Self {
        Self(vec![id])
    }
}

impl std::ops::Deref for SelectedArguments {
    type Target = [Id];

    fn deref(&self) -> &[Id] {
        &self.0
    }
}

impl SelectedArguments {
    pub(super) fn include(&mut self, additions: SelectedArguments) {
        let selected: BTreeSet<_> = self.iter().copied().collect();
        self.0
            .extend(additions.0.into_iter().filter(|id| !selected.contains(id)));
    }

    pub fn reverse(&mut self) {
        self.0.reverse();
    }

    pub fn push(&mut self, id: Id) -> Result<(), DuplicateArgument> {
        if self.contains(&id) {
            return Err(DuplicateArgument(id));
        }
        self.0.push(id);
        Ok(())
    }
}

#[derive(thiserror::Error, Debug, Serialize)]
#[error("{id} occurs more than once in {field}")]
pub struct DuplicateQueryReference {
    pub field: &'static str,
    pub id: Id,
}

pub type Query = AssessmentQuery<SelectedArguments>;
pub(crate) type QueryInput = AssessmentQuery<Vec<Id>>;

crate::profile::unique_json::json_object! {
    #[derive(Debug, Serialize, Clone, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct AssessmentQuery<A> {
        pub target: Id,
        pub arguments: A,
        pub policy: Id,
        pub budget: usize,
        #[serde(default = "default_byte_limit")]
        pub byte_limit: usize,
        #[serde(default)]
        pub previous_receipts: Vec<Id>,
        /// Require a notice to apply or establish a signed withdrawal’s inapplicability.
        #[serde(default)]
        pub required_notices: Vec<Id>,
        #[serde(default)]
        pub current_at: Option<u64>,
    }
}

// Decode raw input at command and replay boundaries to retain the typed rejection.
impl TryFrom<QueryInput> for Query {
    type Error = DuplicateArgument;

    fn try_from(raw: QueryInput) -> Result<Self, Self::Error> {
        Ok(Self {
            target: raw.target,
            arguments: raw.arguments.try_into()?,
            policy: raw.policy,
            budget: raw.budget,
            byte_limit: raw.byte_limit,
            previous_receipts: raw.previous_receipts,
            required_notices: raw.required_notices,
            current_at: raw.current_at,
        })
    }
}
