//! Structured identities for unfinished work. Display messages may be translated independently.
use super::Receipt;
use crate::wire::Id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenTaskKey {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criterion: Option<String>,
    /// Named issuer whose notice inventory must be current.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub inputs: BTreeSet<Id>,
}

impl OpenTaskKey {
    pub(super) fn review_criterion(
        argument: Id,
        profile: Id,
        condition: Option<Id>,
        criterion: &str,
    ) -> Self {
        Self::new("review-criterion", Some(argument), &[profile]).criterion(condition, criterion)
    }

    pub(crate) fn new(code: &str, argument: Option<Id>, inputs: &[Id]) -> Self {
        Self {
            code: code.to_owned(),
            argument,
            condition: None,
            criterion: None,
            authority: None,
            inputs: inputs
                .iter()
                .copied()
                .filter(|id| Some(*id) != argument)
                .collect(),
        }
    }

    pub(crate) fn criterion(mut self, condition: Option<Id>, criterion: &str) -> Self {
        self.condition = condition;
        self.criterion = Some(criterion.to_owned());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenTask {
    pub key: OpenTaskKey,
    pub message: String,
}

impl Receipt {
    /// Distinct display messages for the structured tasks in this receipt.
    pub fn obligations(&self) -> BTreeSet<String> {
        self.open_tasks
            .iter()
            .map(|task| task.message.clone())
            .collect()
    }

    pub(super) fn open(&mut self, key: OpenTaskKey, message: &str) {
        self.open_tasks.insert(OpenTask {
            key,
            message: message.to_owned(),
        });
    }

    pub(super) fn finish_argument_tasks(&mut self, argument: Id, mut earlier: BTreeSet<OpenTask>) {
        for mut task in std::mem::take(&mut self.open_tasks) {
            task.key.argument = Some(argument);
            task.key.inputs.remove(&argument);
            earlier.insert(task);
        }
        self.open_tasks = earlier;
    }

    pub(super) fn open_named(&mut self, code: &str, inputs: &[Id], message: &str) {
        self.open(OpenTaskKey::new(code, None, inputs), message);
    }
}
