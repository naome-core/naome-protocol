use crate::{
    profile::{Document, Kind},
    wire::Id,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrainingTarget {
    Quantity {
        ticks: i64,
        scale: u8,
        unit: String,
    },
    Interval {
        lower: i64,
        upper: i64,
        scale: u8,
        unit: String,
        interpretation: IntervalMeaning,
    },
    TimeToEvent {
        time: u64,
        unit: String,
        status: EventStatus,
    },
    Readings {
        variants: Vec<Reading>,
    },
    Missing {
        reason: MissingReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntervalMeaning {
    AbsoluteBound,
    Confidence { level_ppm: u32 },
    Credible { level_ppm: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Event,
    RightCensored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingReason {
    NotSampled,
    Unavailable,
    Withdrawn,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    pub id: String,
    pub text: String,
    pub selector: String,
}

/// A profiled outcome together with the source versions named by each reading.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AttestedTarget {
    #[serde(flatten)]
    pub value: TrainingTarget,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reading_sources: BTreeMap<String, BTreeSet<Id>>,
}

impl AttestedTarget {
    pub(crate) fn reduced(mut self) -> Self {
        self.value = self.value.reduced();
        self
    }

    pub(crate) fn fully_bound(&self) -> bool {
        match &self.value {
            TrainingTarget::Readings { variants } => {
                let witnesses: BTreeSet<_> = variants.iter().map(|reading| &reading.id).collect();
                !witnesses.is_empty()
                    && witnesses.len() == variants.len()
                    && witnesses.into_iter().eq(self.reading_sources.keys())
                    && self
                        .reading_sources
                        .values()
                        .all(|sources| !sources.is_empty())
            }
            _ => self.reading_sources.is_empty(),
        }
    }

    pub(crate) fn reading_sources(document: &Document) -> BTreeMap<String, BTreeSet<Id>> {
        let mut sources = BTreeMap::<_, BTreeSet<_>>::new();
        for edge in document
            .inputs
            .iter()
            .filter(|edge| edge.role == "variant-source")
        {
            sources
                .entry(edge.qualifier.clone())
                .or_default()
                .insert(edge.target);
        }
        sources
    }

    pub(crate) fn from_occurrence(profile: &Document, outcome: &Document) -> Result<Self> {
        let value: TrainingTarget = outcome.field("target")?;
        value.check(profile, outcome)?;
        let reading_sources = if matches!(value, TrainingTarget::Readings { .. }) {
            Self::reading_sources(outcome)
        } else {
            BTreeMap::new()
        };
        let attested = Self {
            value,
            reading_sources,
        };
        ensure!(
            attested.fully_bound(),
            "each reading needs a unique identifier, source and selector"
        );
        Ok(attested)
    }
}

impl TrainingTarget {
    /// Normalize representation for comparison while retaining units, selectors and witness identity.
    pub(crate) fn reduced(mut self) -> Self {
        match &mut self {
            Self::Quantity { ticks, scale, .. } => {
                while *scale > 0 && *ticks % 10 == 0 {
                    *ticks /= 10;
                    *scale -= 1;
                }
            }
            Self::Interval {
                lower,
                upper,
                scale,
                ..
            } => {
                while *scale > 0 && *lower % 10 == 0 && *upper % 10 == 0 {
                    *lower /= 10;
                    *upper /= 10;
                    *scale -= 1;
                }
            }
            Self::Readings { variants } => variants.sort_by(|a, b| a.id.cmp(&b.id)),
            _ => {}
        }
        self
    }

    fn check(&self, profile: &Document, outcome: &Document) -> Result<()> {
        ensure!(
            profile.kind == Kind::Profile
                && profile.scope == "training-target"
                && outcome.kind == Kind::Occurrence,
            "unsupported target profile or evidence kind"
        );
        let expected: String = profile.field("target_type")?;
        let actual = match self {
            Self::Quantity { scale, unit, .. } => {
                ensure!(
                    *scale <= 18 && !unit.is_empty() && *unit == profile.field::<String>("unit")?,
                    "quantity grid or unit mismatch"
                );
                "quantity"
            }
            Self::Interval {
                lower,
                upper,
                scale,
                unit,
                interpretation,
            } => {
                ensure!(
                    lower <= upper
                        && *scale <= 18
                        && !unit.is_empty()
                        && *unit == profile.field::<String>("unit")?,
                    "invalid interval or unit"
                );
                let meaning = match interpretation {
                    IntervalMeaning::AbsoluteBound => "absolute_bound",
                    IntervalMeaning::Confidence { level_ppm }
                    | IntervalMeaning::Credible { level_ppm } => {
                        ensure!((1..1_000_000).contains(level_ppm), "invalid interval level");
                        if profile.fields.contains_key("level_ppm") {
                            ensure!(
                                profile.field::<u32>("level_ppm")? == *level_ppm,
                                "interval level differs from profile"
                            );
                        }
                        if matches!(interpretation, IntervalMeaning::Confidence { .. }) {
                            "confidence"
                        } else {
                            "credible"
                        }
                    }
                };
                ensure!(
                    meaning == profile.field::<String>("interval_meaning")?,
                    "interval interpretation differs from profile"
                );
                "interval"
            }
            Self::TimeToEvent { unit, .. } => {
                ensure!(
                    !unit.is_empty() && *unit == profile.field::<String>("unit")?,
                    "time unit differs from profile"
                );
                "time_to_event"
            }
            Self::Readings { variants } => {
                let ids: BTreeSet<_> = variants.iter().map(|reading| &reading.id).collect();
                ensure!(
                    !ids.is_empty()
                        && ids.len() == variants.len()
                        && variants.iter().all(|reading| !reading.id.trim().is_empty()
                            && (reading.text.is_empty() || !reading.text.trim().is_empty())
                            && !reading.selector.trim().is_empty()),
                    "each reading needs a unique identifier, source and selector"
                );
                "readings"
            }
            Self::Missing { .. } => {
                ensure!(
                    ["quantity", "interval", "time_to_event", "readings"]
                        .contains(&expected.as_str()),
                    "unknown missing target type"
                );
                return Ok(());
            }
        };
        ensure!(actual == expected, "target shape differs from profile");
        Ok(())
    }
}
