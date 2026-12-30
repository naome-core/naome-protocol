use super::{Standing, Status};
use crate::prelude::*;
use crate::{profile::unique_json::sorted_fields, science::Report};
use serde::Deserializer;
use serde_json::Value;

/// Exact interval endpoints in the declared reference unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementInterval(pub [i128; 2]);

// An untagged enum buffers arbitrary-precision numbers before checking its
// variants. Recover those tokens and let the ordinary i128 decoder check them.
fn endpoints<'de, D: Deserializer<'de>, T: serde::de::DeserializeOwned>(
    input: D,
) -> Result<T, D::Error> {
    T::deserialize(unique_json::buffered(input)?).map_err(serde::de::Error::custom)
}

exact_enum! {
    /// Scientific branches retain the field names committed in historical receipts.
    #[derive(Debug, PartialEq)]
    #[serde(untagged, deny_unknown_fields, expecting = "a valid scientific receipt branch")]
    pub enum ReceiptBranch {
        Measurement {
            #[serde(deserialize_with = "Option::deserialize")]
            calibration: Option<Id>,
            #[serde(deserialize_with = "Option::deserialize")]
            event: Option<i64>,
            #[serde(deserialize_with = "endpoints")]
            hull: MeasurementInterval,
            #[serde(deserialize_with = "endpoints")]
            intervals: Vec<MeasurementInterval>,
            #[serde(deserialize_with = "endpoints")]
            joint: MeasurementInterval,
            #[serde(deserialize_with = "Option::deserialize")]
            mode: Option<String>,
            #[serde(deserialize_with = "Option::deserialize")]
            notice: Option<Id>,
            physical: Standing,
            score: Status,
            unit: String,
        },
        Score {
            argument: Id,
            #[serde(deserialize_with = "Option::deserialize")]
            condition: Option<Id>,
            criterion: String,
            #[serde(deserialize_with = "Option::deserialize")]
            result: Option<Standing>,
            score: Status,
        },
        CertifiedHull {
            event: i64,
            #[serde(deserialize_with = "endpoints")]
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
            /// Absence inherits the aggregate. An explicit null records missing attribution.
            #[serde(
                default,
                deserialize_with = "present_reports",
                serialize_with = "sorted_fields",
                skip_serializing_if = "Option::is_none"
            )]
            reports: Option<Option<BTreeSet<Report>>>,
            result: Standing,
        },
        Report {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            condition: Option<Id>,
            #[serde(serialize_with = "sorted_fields")]
            report: Report,
        },
        Calculation {
            #[serde(serialize_with = "sorted_fields")]
            calculation: Box<crate::science::Calculation>,
        },
        /// Other method-specific evidence has no conditional standing or measurement score.
        Diagnostic(#[serde(deserialize_with = "diagnostic", serialize_with = "sorted_fields")] Value),
    }
}

fn present_reports<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<BTreeSet<Report>>>, D::Error> {
    Option::<unique_json::UniqueSet<Report>>::deserialize(d)
        .map(|reports| Some(reports.map(|set| set.0)))
}

fn diagnostic<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    let value = unique_json::buffered(d)?;
    let fields = value
        .as_object()
        .ok_or_else(|| serde::de::Error::custom("expected a branch object"))?;
    if fields
        .keys()
        .any(|key| ReceiptBranch::RESERVED_FIELDS.contains(&key.as_str()))
    {
        return Err(serde::de::Error::custom("invalid scientific branch"));
    }
    Ok(value)
}

impl ReceiptBranch {
    /// Diagnostic extensions cannot supply or impersonate current or retired results.
    pub const RESERVED_FIELDS: &[&str] = &[
        "score",
        "hull",
        "physical",
        "notice",
        "condition",
        "result",
        "conditional_result",
        "report",
        "reports",
        // Reject retired result envelopes before the diagnostic fallback.
        "training_target",
        "training_targets",
        "calculation",
    ];

    pub(crate) fn calculation(&self) -> Option<&crate::science::Calculation> {
        match self {
            Self::Calculation { calculation } => Some(calculation),
            _ => None,
        }
    }

    pub fn condition(&self) -> Option<Id> {
        match self {
            Self::Measurement { notice, .. } => *notice,
            Self::Report { condition, .. } | Self::Score { condition, .. } => *condition,
            Self::Review { condition, .. } | Self::Delegated { condition, .. } => Some(*condition),
            _ => None,
        }
    }

    pub fn standing(&self) -> Option<Standing> {
        match self {
            Self::Measurement { physical, .. } => Some(*physical),
            Self::Report { .. } => Some(Standing::Supported),
            Self::Score { result, .. } => *result,
            Self::Review { result, .. } | Self::Delegated { result, .. } => Some(*result),
            _ => None,
        }
    }

    pub fn score(&self) -> Option<Status> {
        match self {
            Self::Score { score, .. }
            | Self::Measurement { score, .. }
            | Self::CertifiedHull { score, .. }
                if *score != Status::NotApplicable =>
            {
                Some(*score)
            }
            _ => None,
        }
    }
}
