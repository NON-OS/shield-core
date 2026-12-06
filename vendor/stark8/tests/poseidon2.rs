// NONOS Operating System (AGPL-3.0-or-later)
//! Poseidon2 against Plonky3's Goldilocks width-8 instance, on edge and random
//! states, and the same rounds over F_p³ embedding F_p.

use p3_field::PrimeField64;
use p3_goldilocks::{default_goldilocks_poseidon2_8, Goldilocks};
use p3_symmetric::Permutation;
use stark8::poseidon2::{compress, permute};
use stark8::{fp::P, Fp, Fp3};

fn stream(mut s: u64) -> impl FnMut() -> u64 {
    move || {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[test]
fn permutation_equals_plonky3() {
    let reference = default_goldilocks_poseidon2_8();
    let mut next = stream(2);
    let mut states: Vec<[u64; 8]> = vec![[0; 8], [P - 1; 8], core::array::from_fn(|i| i as u64)];
    states.extend((0..200).map(|_| core::array::from_fn(|_| next() % P)));
    for s in states {
        let mut r: [Goldilocks; 8] = s.map(Goldilocks::new);
        reference.permute_mut(&mut r);
        let ours = permute(s.map(Fp::new));
        assert_eq!(
            ours.map(|x| x.value()),
            r.map(|x| x.as_canonical_u64()),
            "{s:?}"
        );
    }
}

#[test]
fn the_rounds_lift_to_the_extension() {
    let mut next = stream(5);
    let s: [u64; 8] = core::array::from_fn(|_| next() % P);
    let base = permute(s.map(Fp::new));
    let lifted = permute(s.map(|v| Fp3::from_base(Fp::new(v))));
    assert_eq!(lifted, base.map(Fp3::from_base));
    let (l, r) = ([Fp::new(1); 4], [Fp::new(2); 4]);
    assert_eq!(
        compress(&l, &r),
        core::array::from_fn(|i| permute([l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3]])[i])
    );
}
