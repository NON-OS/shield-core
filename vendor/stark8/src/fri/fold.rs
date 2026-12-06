// NONOS Operating System (AGPL-3.0-or-later)

//! One radix-8 fold. With f(X) = Σ_j X^j f_j(X^8), the next layer is
//! f'(y) = Σ_j β^j f_j(y). From the eight values v_k = f(x ζ^k):
//!
//!   f_j(x^8) = (1/8) x^{-j} Σ_k v_k ζ^{-jk},
//!
//! so f'(x^8) = (1/8) Σ_j (β / x)^j g_j with g_j = Σ_k v_k ζ^{-jk}.

use super::RADIX;
use crate::fp::Fp;
use crate::fp3::Fp3;

/// The folded value at x^8 from the leaf at x, for challenge β, given x⁻¹.
pub fn fold_leaf(v: &[Fp3; RADIX], x_inv: Fp, beta: Fp3) -> Fp3 {
    let zeta_inv = Fp::root_of_unity(3).inv();
    let mut zj = Fp::ONE; // ζ^{-j}
    let mut acc = Fp3::ZERO;
    let mut r = Fp3::ONE; // (β / x)^j
    let bx = beta.scale(x_inv);
    for _ in 0..RADIX {
        let mut g = Fp3::ZERO;
        let mut zjk = Fp::ONE; // ζ^{-jk}
        for vk in v {
            g = g + vk.scale(zjk);
            zjk = zjk * zj;
        }
        acc = acc + r * g;
        r = r * bx;
        zj = zj * zeta_inv;
    }
    acc.scale(Fp::new(RADIX as u64).inv())
}
