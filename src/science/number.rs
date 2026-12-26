//! Reduced fractions. Two i64 operands and their positive denominators fit
//! in i128 even for a sum of cross products. Narrow only after reduction.
use super::Problem::{Arithmetic, Invalid};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "[i64; 2]", into = "[i64; 2]")]
pub struct Fraction(i64, i64);

impl Fraction {
    pub const ZERO: Self = Self(0, 1);

    pub fn new(numerator: i64, denominator: i64) -> Result<Self> {
        Self::reduce(numerator.into(), denominator.into())
    }

    fn reduce(n: i128, d: i128) -> Result<Self> {
        ensure!(d != 0, Arithmetic);
        let (mut a, mut b) = (n.abs(), d.abs());
        while b != 0 {
            (a, b) = (b, a % b);
        }
        let divisor = a * d.signum();
        Ok(Self(
            (n / divisor).try_into().context(Arithmetic)?,
            (d / divisor).try_into().context(Arithmetic)?,
        ))
    }

    pub(super) fn plus(self, rhs: Self, subtract: bool) -> Result<Self> {
        let left = i128::from(self.0) * i128::from(rhs.1);
        let right = i128::from(rhs.0) * i128::from(self.1);
        Self::reduce(
            if subtract { left - right } else { left + right },
            i128::from(self.1) * i128::from(rhs.1),
        )
    }

    pub(super) fn product(self, rhs: Self, divide: bool) -> Result<Self> {
        let (n, d) = if divide {
            (rhs.1, rhs.0)
        } else {
            (rhs.0, rhs.1)
        };
        Self::reduce(
            i128::from(self.0) * i128::from(n),
            i128::from(self.1) * i128::from(d),
        )
    }
}

impl Ord for Fraction {
    fn cmp(&self, rhs: &Self) -> Ordering {
        (i128::from(self.0) * i128::from(rhs.1)).cmp(&(i128::from(rhs.0) * i128::from(self.1)))
    }
}
impl PartialOrd for Fraction {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

impl TryFrom<[i64; 2]> for Fraction {
    type Error = anyhow::Error;
    fn try_from([n, d]: [i64; 2]) -> Result<Self> {
        ensure!(d > 0 && Self::new(n, d)? == Self(n, d), Invalid);
        Ok(Self(n, d))
    }
}
impl From<Fraction> for [i64; 2] {
    fn from(v: Fraction) -> Self {
        [v.0, v.1]
    }
}
