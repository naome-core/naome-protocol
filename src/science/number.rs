//! Closed quantities use reduced signed 128-bit fractions. Exact intermediate
//! ratios also cover cancellation across a scale and its affine offset.
use super::{
    Problem::{Arithmetic, Invalid},
    check_record,
};
use anyhow::{Context, Result, ensure};
use num_bigint::BigInt;
use num_rational::BigRational;
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use serde_json::{Number, Value};
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Fraction(i128, i128);

impl Fraction {
    pub const ZERO: Self = Self::integer(0);

    pub(super) const fn integer(n: i128) -> Self {
        Self(n, 1)
    }

    pub fn new(numerator: impl Into<i128>, denominator: impl Into<i128>) -> Result<Self> {
        let (n, d) = (numerator.into(), denominator.into());
        ensure!(d != 0, Arithmetic);
        if d == 1 {
            return Ok(Self::integer(n));
        }
        Self::reduce(BigRational::new(n.into(), d.into()))
    }

    fn ratio(self) -> BigRational {
        BigRational::new_raw(self.0.into(), self.1.into())
    }

    fn reduce(r: BigRational) -> Result<Self> {
        Ok(Self(
            r.numer().try_into().context(Arithmetic)?,
            r.denom().try_into().context(Arithmetic)?,
        ))
    }

    fn decimal(n: &Number) -> Result<Self> {
        if let Some(i) = n.as_i128() {
            return Ok(Self::integer(i));
        }
        let (digits, power) = crate::profile::unique_json::decimal_parts(n)?;
        if digits.is_empty() {
            return Ok(Self::ZERO);
        }
        // A reduced decimal denominator divides a power of ten. Its largest
        // possible exponent is 126 (2^126). Reject larger work before allocation.
        ensure!(
            (-126..=38).contains(&power) && digits.len() <= 165,
            Arithmetic
        );
        let mut coeff = digits.parse::<BigInt>()?;
        if n.as_str().starts_with('-') {
            coeff = -coeff;
        }
        let scale = BigInt::from(10).pow(power.unsigned_abs() as u32);
        Self::reduce(if power < 0 {
            BigRational::new(coeff, scale)
        } else {
            BigRational::from_integer(coeff * scale)
        })
    }

    pub(super) fn in_units(self, ticks: i128) -> String {
        let v = BigRational::from_integer(ticks.into()) / self.ratio();
        format!("{}/{}", v.numer(), v.denom())
    }

    pub(super) fn plus(self, rhs: Self, subtract: bool) -> Result<Self> {
        if self.1 == 1 && rhs.1 == 1 {
            let exact = if subtract {
                self.0.checked_sub(rhs.0)
            } else {
                self.0.checked_add(rhs.0)
            };
            return exact.map(Self::integer).context(Arithmetic);
        }
        Self::reduce(if subtract {
            self.ratio() - rhs.ratio()
        } else {
            self.ratio() + rhs.ratio()
        })
    }

    pub(super) fn product(self, rhs: Self, divide: bool) -> Result<Self> {
        if !divide && self.1 == 1 && rhs.1 == 1 {
            return self
                .0
                .checked_mul(rhs.0)
                .map(Self::integer)
                .context(Arithmetic);
        }
        ensure!(!divide || rhs != Self::ZERO, Arithmetic);
        Self::reduce(if divide {
            self.ratio() / rhs.ratio()
        } else {
            self.ratio() * rhs.ratio()
        })
    }

    pub(super) fn scale(self, factor: Self, offset: Self, inverse: bool) -> Result<Self> {
        ensure!(factor > Self::ZERO, Arithmetic);
        if offset == Self::ZERO {
            return if factor == Self::integer(1) {
                Ok(self)
            } else {
                self.product(factor, inverse)
            };
        }
        Self::reduce(if inverse {
            (self.ratio() - offset.ratio()) / factor.ratio()
        } else {
            self.ratio() * factor.ratio() + offset.ratio()
        })
    }
}

impl Ord for Fraction {
    fn cmp(&self, rhs: &Self) -> Ordering {
        if self.1 == rhs.1 {
            self.0.cmp(&rhs.0)
        } else if let (Some(left), Some(right)) =
            (self.0.checked_mul(rhs.1), rhs.0.checked_mul(self.1))
        {
            left.cmp(&right)
        } else {
            self.ratio().cmp(&rhs.ratio())
        }
    }
}
impl PartialOrd for Fraction {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

impl<T: Into<i128>> TryFrom<[T; 2]> for Fraction {
    type Error = anyhow::Error;
    fn try_from([n, d]: [T; 2]) -> Result<Self> {
        let (n, d) = (n.into(), d.into());
        check_record(d > 0 && Self::new(n, d)? == Self(n, d))?;
        Ok(Self(n, d))
    }
}

impl From<Fraction> for [i128; 2] {
    fn from(v: Fraction) -> Self {
        [v.0, v.1]
    }
}

impl<'de> Deserialize<'de> for Fraction {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::decode(crate::profile::unique_json::value(d)?)
    }
}

impl Fraction {
    pub(super) fn buffered<'de, D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::decode(crate::profile::unique_json::buffered(d)?)
    }

    pub(super) fn optional<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Self>, D::Error> {
        let value = crate::profile::unique_json::buffered(d)?;
        (!value.is_null()).then(|| Self::decode(value)).transpose()
    }

    fn decode<E: Error>(input: Value) -> Result<Self, E> {
        match input {
            Value::Number(value) => Self::decimal(&value).map_err(E::custom),
            Value::Array(pair) if pair.len() == 2 => {
                let part = |i: usize| {
                    pair[i]
                        .as_number()
                        .and_then(Number::as_i128)
                        .ok_or_else(|| E::custom(Invalid))
                };
                Self::try_from([part(0)?, part(1)?]).map_err(E::custom)
            }
            _ => Err(E::custom(Invalid)),
        }
    }
}
