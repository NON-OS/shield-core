// NONOS Operating System (AGPL-3.0-or-later)

//! What constraint code needs of a field, so one AIR evaluates over F_p on the
//! domain and over F_p³ at the out-of-domain point.

use crate::fp::Fp;
use crate::fp3::Fp3;
use core::ops::{Add, Mul, Neg, Sub};

pub trait Field:
    Copy
    + PartialEq
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Neg<Output = Self>
    + From<Fp>
{
    const ZERO: Self;
    const ONE: Self;

    fn square(self) -> Self {
        self * self
    }
}

impl Field for Fp {
    const ZERO: Fp = Fp::ZERO;
    const ONE: Fp = Fp::ONE;
}

impl Field for Fp3 {
    const ZERO: Fp3 = Fp3::ZERO;
    const ONE: Fp3 = Fp3::ONE;
}
