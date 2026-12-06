// NONOS Operating System (AGPL-3.0-or-later)
//! The Poseidon2 duplex: draws follow every absorb, grinds verify and refuse,
//! and indices stay below their bound.

use stark8::hash::{Challenger, Poseidon2Challenger as C};
use stark8::{fp::P, Fp};

#[test]
fn draws_follow_the_history_and_grinds_check() {
    let (mut a, mut b) = (C::new(b"t"), C::new(b"t"));
    assert_eq!(a.draw_fp3(), b.draw_fp3());
    a.absorb_fp(&[Fp::ONE]);
    b.absorb_fp(&[Fp::new(2)]);
    assert_ne!(a.draw_fp(), b.draw_fp());
    // Byte strings of different lengths never collide by padding.
    let (mut c, mut d) = (C::new(b"x"), C::new(b"x"));
    c.absorb(&[0]);
    d.absorb(&[0, 0]);
    assert_ne!(c.draw_fp(), d.draw_fp());
    let mut e = C::new(b"g");
    let mut v = e.clone();
    let n = e.grind(10);
    assert!(v.check_grind(n, 10));
    assert_eq!(e.draw_fp(), v.draw_fp());
    assert!(!C::new(b"g").check_grind(P, 0));
    let mut f = C::new(b"i");
    for _ in 0..500 {
        assert!(f.draw_index(13) < 1 << 13);
    }
}
