// NONOS Operating System (AGPL-3.0-or-later)
//! The base field against u128 arithmetic and against the format 7 engine's
//! Goldilocks, element for element; the cubic extension against its axioms.

use stark8::{fp::P, Fp, Fp3};

/// splitmix64: a fixed, dependency-free stream of test values.
fn stream(mut s: u64) -> impl FnMut() -> u64 {
    move || {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

const EDGES: [u64; 8] = [0, 1, 2, P - 1, P - 2, 0xFFFF_FFFF, 1 << 32, (1 << 63) + 5];

#[test]
fn base_field_matches_u128_and_the_reference() {
    use nonos_stark::field::Fp as Ref;
    let mut next = stream(1);
    let vals: Vec<u64> = EDGES
        .iter()
        .copied()
        .chain((0..2000).map(|_| next() % P))
        .collect();
    for &a in &vals {
        for &b in vals.iter().step_by(97) {
            let (x, y) = (Fp::new(a), Fp::new(b));
            let m = ((a as u128 * b as u128) % P as u128) as u64;
            assert_eq!((x * y).value(), m);
            assert_eq!(
                (x + y).value(),
                ((a as u128 + b as u128) % P as u128) as u64
            );
            assert_eq!(
                (x - y).value(),
                ((a as u128 + P as u128 - b as u128) % P as u128) as u64
            );
            assert_eq!(
                (x * y).value(),
                (Ref::from_u64(a) * Ref::from_u64(b)).to_u64()
            );
        }
        if a != 0 {
            assert_eq!(Fp::new(a) * Fp::new(a).inv(), Fp::ONE);
        }
    }
}

#[test]
fn roots_of_unity_have_exact_order() {
    for k in [1, 5, 17, 32] {
        let w = Fp::root_of_unity(k);
        assert_eq!(w.pow(1 << k), Fp::ONE);
        assert_ne!(w.pow(1 << (k - 1)), Fp::ONE);
    }
}

#[test]
fn two_is_not_a_cube_so_x3_minus_2_is_irreducible() {
    assert_ne!(Fp::new(2).pow((P - 1) / 3), Fp::ONE);
}

#[test]
fn cubic_extension_is_a_field() {
    let mut next = stream(7);
    let mut r = || Fp3::new(Fp::new(next()), Fp::new(next()), Fp::new(next()));
    for _ in 0..500 {
        let (a, b, c) = (r(), r(), r());
        assert_eq!(a * b, b * a);
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * (b + c), a * b + a * c);
        assert_eq!(a * a.inv(), Fp3::ONE);
        assert_eq!(a - a, Fp3::ZERO);
    }
    // X · X² = X³ = 2.
    let x = Fp3::new(Fp::ZERO, Fp::ONE, Fp::ZERO);
    assert_eq!(x * x * x, Fp3::from_base(Fp::new(2)));
    // The multiplicative group has order p³ - 1: Frobenius fixes exactly F_p.
    let a = r();
    let frob3 = a.pow(P).pow(P).pow(P);
    assert_eq!(frob3, a);
}
