use super::CorrectionImpact;
use crate::{
    profile::{Document, INSTRUMENT_TIME, TABLE_ROWS},
    wire::Id,
};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeSet, sync::LazyLock};

static ROWS_ID: LazyLock<Id> = LazyLock::new(|| Id::blob(TABLE_ROWS));
static TIME_ID: LazyLock<Id> = LazyLock::new(|| Id::blob(INSTRUMENT_TIME));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    profile: String,
    #[serde(deserialize_with = "crate::profile::unique_json::value")]
    selector: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rows {
    ranges: Vec<[u64; 2]>,
    columns: Option<BTreeSet<String>>,
}

impl Rows {
    fn valid(&self) -> bool {
        !self.ranges.is_empty()
            && self.ranges.iter().all(|[start, end]| start < end)
            && self.ranges.windows(2).all(|pair| pair[0][1] <= pair[1][0])
            && self.columns.as_ref().is_none_or(|columns| {
                !columns.is_empty() && columns.iter().all(|name| !name.is_empty())
            })
    }

    fn overlaps(&self, other: &Self) -> bool {
        if let (Some(notice), Some(usage)) = (&self.columns, &other.columns)
            && notice.is_disjoint(usage)
        {
            return false;
        }
        let mut other = other.ranges.iter().peekable();
        for &[start, end] in &self.ranges {
            while other.next_if(|range| range[1] <= start).is_some() {}
            if other.peek().is_some_and(|range| range[0] < end) {
                return true;
            }
        }
        false
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InstrumentTime {
    time_basis: String,
    start: i64,
    end: i64,
    mode: String,
}

impl InstrumentTime {
    fn valid(&self) -> bool {
        self.start < self.end && !self.time_basis.is_empty() && !self.mode.is_empty()
    }
}

/// A comparison is implemented only for the exact published definition.
pub(super) enum Selector {
    Table(Rows),
    Time(InstrumentTime),
}

impl Scope {
    pub(super) fn bind(
        self,
        owner: &Document,
        readable: impl FnOnce(Id) -> bool,
    ) -> Option<Selector> {
        // The two published short names permanently denote the corresponding built-in rules.
        let definition = match self.profile.as_str() {
            "table-rows" => *ROWS_ID,
            "instrument-time" => *TIME_ID,
            pin => {
                let id = pin.parse().ok()?;
                if !owner.roles("selector-profile").any(|target| target == id) || !readable(id) {
                    return None;
                }
                id
            }
        };
        if definition == *ROWS_ID {
            let rows = Rows::deserialize(self.selector).ok()?;
            rows.valid().then_some(Selector::Table(rows))
        } else if definition == *TIME_ID {
            let time = InstrumentTime::deserialize(self.selector).ok()?;
            time.valid().then_some(Selector::Time(time))
        } else {
            None
        }
    }
}

impl Selector {
    pub(super) fn overlap(&self, usage: &Self) -> CorrectionImpact {
        use CorrectionImpact::{Affected, Open, Outside};
        let overlaps = match (self, usage) {
            (Self::Table(notice), Self::Table(usage)) => notice.overlaps(usage),
            (Self::Time(notice), Self::Time(usage)) if notice.time_basis == usage.time_basis => {
                notice.start < usage.end && usage.start < notice.end && notice.mode == usage.mode
            }
            _ => return Open,
        };
        if overlaps { Affected } else { Outside }
    }
}
