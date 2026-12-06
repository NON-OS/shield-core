// NONOS Operating System (AGPL-3.0-or-later)

//! The cubic extension F_p³ = F_p[X]/(X³ - 2), about 2^192 elements. Two is
//! not a cube in Goldilocks (2^((p-1)/3) ≠ 1, and 3 divides p - 1), so X³ - 2
//! is irreducible. Multiplying by the non-residue is one doubling.

use crate::fp::Fp;
use core::ops::{Add, Mul, Neg, Sub};

/// `c0 + c1 X + c2 X²`.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Hash)]
pub struct Fp3 {
    pub c: [Fp; 3],
}

impl Fp3 {
    pub const ZERO: Fp3 = Fp3 { c: [Fp::ZERO; 3] };
    pub const ONE: Fp3 = Fp3 {
        c: [Fp::ONE, Fp::ZERO, Fp::ZERO],
    };

    #[inline]
    pub const fn new(c0: Fp, c1: Fp, c2: Fp) -> Fp3 {
        Fp3 { c: [c0, c1, c2] }
    }

    /// The base element `x` embedded.
    #[inline]
    pub const fn from_base(x: Fp) -> Fp3 {
        Fp3 {
            c: [x, Fp::ZERO, Fp::ZERO],
        }
    }

    /// Multiply by a base element.
    #[inline]
    pub fn scale(self, s: Fp) -> Fp3 {
        Fp3::new(self.c[0] * s, self.c[1] * s, self.c[2] * s)
    }

    #[inline]
    pub fn square(self) -> Fp3 {
        self * self
    }

    pub fn pow(self, mut e: u64) -> Fp3 {
        let (mut acc, mut b) = (Fp3::ONE, self);
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * b;
            }
            b = b.square();
            e >>= 1;
        }
        acc
    }

    /// The inverse through the norm: with σ the Frobenius, `x · σ(x) · σ²(x)`
    /// is in F_p, so `x⁻¹ = σ(x) σ²(x) / N(x)`. The adjugate below is that
    /// product written out for X³ = 2. Zero maps to zero.
    pub fn inv(self) -> Fp3 {
        let [a, b, c] = self.c;
        let two = Fp::new(2);
        // Cofactors of the multiplication-by-x matrix.
        let d0 = a * a - two * b * c;
        let d1 = two * c * c - a * b;
        let d2 = b * b - a * c;
        let norm = a * d0 + two * (c * d1 + b * d2);
        let ni = norm.inv();
        Fp3::new(d0 * ni, d1 * ni, d2 * ni)
    }
}

impl From<Fp> for Fp3 {
    fn from(x: Fp) -> Fp3 {
        Fp3::from_base(x)
    }
}

impl Add for Fp3 {
    type Output = Fp3;
    #[inline]
    fn add(self, o: Fp3) -> Fp3 {
        Fp3::new(self.c[0] + o.c[0], self.c[1] + o.c[1], self.c[2] + o.c[2])
    }
}

impl Sub for Fp3 {
    type Output = Fp3;
    #[inline]
    fn sub(self, o: Fp3) -> Fp3 {
        Fp3::new(self.c[0] - o.c[0], self.c[1] - o.c[1], self.c[2] - o.c[2])
    }
}

impl Neg for Fp3 {
    type Output = Fp3;
    #[inline]
    fn neg(self) -> Fp3 {
        Fp3::ZERO - self
    }
}

impl Mul for Fp3 {
    type Output = Fp3;
    /// Schoolbook with X³ = 2: the X³ and X⁴ terms fold back doubled.
    #[inline]
    fn mul(self, o: Fp3) -> Fp3 {
        let [a0, a1, a2] = self.c;
        let [b0, b1, b2] = o.c;
        let x3 = a1 * b2 + a2 * b1;
        let x4 = a2 * b2;
        Fp3::new(
            a0 * b0 + x3.double(),
            a0 * b1 + a1 * b0 + x4.double(),
            a0 * b2 + a1 * b1 + a2 * b0,
        )
    }
}
