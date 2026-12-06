// NONOS Operating System (AGPL-3.0-or-later)

//! Goldilocks, p = 2^64 - 2^32 + 1, held in canonical form `0 ≤ x < p`.

use core::ops::{Add, Mul, Neg, Sub};

/// The modulus.
pub const P: u64 = 0xFFFF_FFFF_0000_0001;
/// 2^64 mod p = 2^32 - 1.
const EPSILON: u64 = 0xFFFF_FFFF;

/// A field element in canonical form.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Hash)]
pub struct Fp(u64);

impl Fp {
    pub const ZERO: Fp = Fp(0);
    pub const ONE: Fp = Fp(1);
    /// A generator of the multiplicative group, of order p - 1 = 2^32 · 3 · 5 · 17 · 257 · 65537.
    pub const GENERATOR: Fp = Fp(7);
    /// The largest power-of-two subgroup has order 2^TWO_ADICITY.
    pub const TWO_ADICITY: u32 = 32;

    /// Reduce any u64.
    #[inline]
    pub const fn new(x: u64) -> Fp {
        Fp(if x >= P { x - P } else { x })
    }

    /// The canonical value.
    #[inline]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Reduce a 128-bit product. With `x = lo + 2^64 (hl + 2^32 hh)`:
    /// 2^64 ≡ EPSILON and 2^96 ≡ -1, so `x ≡ lo - hh + hl · EPSILON`.
    #[inline]
    pub const fn reduce128(x: u128) -> Fp {
        let lo = x as u64;
        let hi = (x >> 64) as u64;
        let (hh, hl) = (hi >> 32, hi & EPSILON);
        let (mut t, borrow) = lo.overflowing_sub(hh);
        if borrow {
            t = t.wrapping_sub(EPSILON);
        }
        let (r, carry) = t.overflowing_add(hl * EPSILON);
        Fp::new(if carry { r.wrapping_add(EPSILON) } else { r })
    }

    #[inline]
    pub fn square(self) -> Fp {
        self * self
    }

    #[inline]
    pub fn double(self) -> Fp {
        self + self
    }

    /// `self^e` by square and multiply.
    pub fn pow(self, mut e: u64) -> Fp {
        let (mut acc, mut b) = (Fp::ONE, self);
        while e > 0 {
            if e & 1 == 1 {
                acc = acc * b;
            }
            b = b.square();
            e >>= 1;
        }
        acc
    }

    /// The inverse, `self^(p-2)`; zero maps to zero.
    pub fn inv(self) -> Fp {
        self.pow(P - 2)
    }

    /// A primitive 2^k-th root of unity, k ≤ 32.
    pub fn root_of_unity(k: u32) -> Fp {
        assert!(k <= Self::TWO_ADICITY, "no 2^k-th root for k > 32");
        Fp::GENERATOR.pow((P - 1) >> k)
    }
}

impl Add for Fp {
    type Output = Fp;
    #[inline]
    fn add(self, o: Fp) -> Fp {
        let (s, c) = self.0.overflowing_add(o.0);
        let (s, c2) = s.overflowing_add(if c { EPSILON } else { 0 });
        Fp::new(if c2 { s + EPSILON } else { s })
    }
}

impl Sub for Fp {
    type Output = Fp;
    #[inline]
    fn sub(self, o: Fp) -> Fp {
        let (d, b) = self.0.overflowing_sub(o.0);
        Fp(if b { d.wrapping_add(P) } else { d })
    }
}

impl Neg for Fp {
    type Output = Fp;
    #[inline]
    fn neg(self) -> Fp {
        Fp::ZERO - self
    }
}

impl Mul for Fp {
    type Output = Fp;
    #[inline]
    fn mul(self, o: Fp) -> Fp {
        Fp::reduce128(self.0 as u128 * o.0 as u128)
    }
}
