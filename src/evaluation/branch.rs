use super::{Standing, Status};
use crate::{training_target::AttestedTarget, wire::Id};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeSet;

/// Exact integer micrometres. Values outside the research profile's exact JSON
/// integer range are encoded as canonical decimal strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "[Value; 2]", into = "[Value; 2]")]
pub struct MeasurementInterval(pub [i128; 2]);

impl From<MeasurementInterval> for [Value; 2] {
    fn from(interval: MeasurementInterval) -> Self {
        interval.0.map(|x| {
            if let Ok(n) = i64::try_from(x) {
                n.into()
            } else if let Ok(n) = u64::try_from(x) {
                n.into()
            } else {
                Value::String(x.to_string())
            }
        })
    }
}

impl TryFrom<[Value; 2]> for MeasurementInterval {
    type Error = anyhow::Error;

    fn try_from([low, high]: [Value; 2]) -> Result<Self, Self::Error> {
        fn endpoint(value: Value) -> anyhow::Result<i128> {
            if let Some(n) = value.as_i64() {
                return Ok(n.into());
            }
            if let Some(n) = value.as_u64() {
                return Ok(n.into());
            }
            let text = value
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("expected an exact interval endpoint"))?;
            let n: i128 = text.parse()?;
            anyhow::ensure!(
                !(i128::from(i64::MIN)..=i128::from(u64::MAX)).contains(&n)
                    && n.to_string() == text,
                "noncanonical interval endpoint"
            );
            Ok(n)
        }
        Ok(Self([endpoint(low)?, endpoint(high)?]))
    }
}

/// Scientific branches retain the field names committed in historical receipts.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ReceiptBranch {
    Measurement {
        bias: i64,
        event: i64,
        hull: MeasurementInterval,
        intervals: Vec<MeasurementInterval>,
        joint: MeasurementInterval,
        mode: String,
        #[serde(deserialize_with = "Option::deserialize")]
        notice: Option<Id>,
        physical: Standing,
        score: Status,
    },
    CertifiedHull {
        event: i64,
        hull: MeasurementInterval,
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
