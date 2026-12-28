//! Structured identities for unfinished work. Display messages may be translated independently.
use super::Receipt;
use crate::wire::Id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

crate::profile::unique_json::json_object! {
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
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
        #[serde(deserialize_with = "crate::profile::unique_json::set")]
        pub inputs: BTreeSet<Id>,
    }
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

/// One display message per task identity, serialized in key order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenTasks(pub(super) BTreeMap<OpenTaskKey, String>);

impl OpenTasks {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::ops::Deref for OpenTasks {
    type Target = BTreeMap<OpenTaskKey, String>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

crate::profile::unique_json::json_object! {
    #[derive(Serialize)]
    #[serde(deny_unknown_fields)]
    struct TaskEntry<K, M> {
        key: K,
        message: M,
    }
}

impl Serialize for OpenTasks {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter().map(|(key, message)| TaskEntry { key, message }))
    }
}

impl<'de> Deserialize<'de> for OpenTasks {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let mut tasks = Self::default();
        for entry in Vec::<TaskEntry<OpenTaskKey, String>>::deserialize(decoder)? {
            if tasks.0.insert(entry.key, entry.message).is_some() {
                return Err(serde::de::Error::custom("duplicate open task key"));
            }
        }
        Ok(tasks)
    }
}

impl Receipt {
    /// Distinct display messages for the structured tasks in this receipt.
    pub fn obligations(&self) -> BTreeSet<String> {
        self.open_tasks.values().cloned().collect()
    }

    pub(super) fn open(&mut self, key: OpenTaskKey, message: &str) {
        self.open_tasks
            .0
            .entry(key)
            .or_insert_with(|| message.to_owned());
    }

    pub(super) fn finish_argument_tasks(&mut self, argument: Id, mut earlier: OpenTasks) {
        for (mut key, message) in std::mem::take(&mut self.open_tasks.0) {
            key.argument = Some(argument);
            key.inputs.remove(&argument);
            earlier.0.entry(key).or_insert(message);
        }
        self.open_tasks = earlier;
    }

    pub(crate) fn open_named(&mut self, code: &str, inputs: &[Id], message: &str) {
        self.open(OpenTaskKey::new(code, None, inputs), message);
    }
}
