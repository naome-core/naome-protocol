use super::{Standing, Status};
use crate::{training_target::AttestedTarget, wire::Id};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeSet;

/// Scientific branches retain the field names committed in historical receipts.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ReceiptBranch {
    Measurement {
        bias: i64,
        event: i64,
        hull: [i64; 2],
        intervals: Vec<[i64; 2]>,
        joint: [i64; 2],
        mode: String,
        #[serde(deserialize_with = "Option::deserialize")]
        notice: Option<Id>,
        physical: Standing,
        score: Status,
    },
    CertifiedHull {
        event: i64,
        hull: [i64; 2],
        mode: String,
        score: Status,
    },
    Review {
        condition: Id,
        result: Standing,
    },
    Delegated {
        condition: Id,
        #[serde(deserialize_with = "Option::deserialize")]
        conditional_result: Option<Standing>,
        result: Standing,
        /// Absence inherits the aggregate. An explicit null records missing attribution.
        #[serde(
            default,
            deserialize_with = "present_targets",
            serialize_with = "sorted_fields",
            skip_serializing_if = "Option::is_none"
        )]
        training_targets: Option<Option<BTreeSet<AttestedTarget>>>,
    },
    Target {
        #[serde(serialize_with = "sorted_fields")]
        training_target: AttestedTarget,
    },
    /// Other method-specific evidence has no conditional standing or measurement score.
    Diagnostic(#[serde(deserialize_with = "diagnostic")] Value),
}

// Receipt JSON historically ordered nested target fields lexicographically.
fn sorted_fields<T: Serialize, S: Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
    serde_json::to_value(value)
        .map_err(serde::ser::Error::custom)?
        .serialize(serializer)
}

fn present_targets<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<BTreeSet<AttestedTarget>>>, D::Error> {
    Option::deserialize(d).map(Some)
}

fn diagnostic<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    let value = Value::deserialize(d)?;
    let fields = value
        .as_object()
        .ok_or_else(|| serde::de::Error::custom("expected a branch object"))?;
    if fields.keys().any(|key| {
        matches!(
            key.as_str(),
            "score"
                | "hull"
                | "physical"
                | "notice"
                | "condition"
                | "result"
                | "conditional_result"
                | "training_target"
                | "training_targets"
        )
    }) {
        return Err(serde::de::Error::custom("invalid scientific branch"));
    }
    Ok(value)
}

impl ReceiptBranch {
    pub fn condition(&self) -> Option<Id> {
        match self {
            Self::Measurement { notice, .. } => *notice,
            Self::Review { condition, .. } | Self::Delegated { condition, .. } => Some(*condition),
            _ => None,
        }
    }

    pub fn standing(&self) -> Option<Standing> {
        match self {
            Self::Measurement { physical, .. } => Some(*physical),
            Self::Review { result, .. } | Self::Delegated { result, .. } => Some(*result),
            _ => None,
        }
    }

    pub fn score(&self) -> Option<Status> {
        match self {
            Self::Measurement { score, .. } | Self::CertifiedHull { score, .. } => Some(*score),
            _ => None,
        }
    }
}
