// NONOS Operating System (AGPL-3.0-or-later)
//! Draws depend on every absorb and on their position; grinds verify and a
//! wrong nonce is refused.

use stark8::transcript::Transcript;
use stark8::{fp::P, Fp};

#[test]
fn draws_follow_the_absorbed_history() {
    let mut a = Transcript::new(b"t");
    let mut b = Transcript::new(b"t");
    assert_eq!(a.draw_fp3(), b.draw_fp3());
    a.absorb(b"x");
    b.absorb(b"y");
    assert_ne!(a.draw_fp(), b.draw_fp());
    let mut c = Transcript::new(b"t");
    let (x, y) = (c.draw_fp(), c.draw_fp());
    assert_ne!(x, y);
    assert_ne!(
        Transcript::new(b"u").draw_fp(),
        Transcript::new(b"t").draw_fp()
    );
    for _ in 0..1000 {
        assert!(c.draw_fp().value() < P);
        assert!(c.draw_index(10) < 1024);
    }
    c.absorb_fp(&[Fp::ONE]);
}

#[test]
fn a_grind_verifies_and_a_wrong_nonce_is_refused() {
    let mut p = Transcript::new(b"g");
    let mut v = p.clone();
    let mut w = p.clone();
    let n = p.grind(12);
    assert!(v.check_grind(n, 12));
    assert_eq!(p.draw_fp(), v.draw_fp());
    // Some nonce below n fails, since n was the first to pass.
    if n > 0 {
        assert!(!w.check_grind(n - 1, 12));
    }
    assert!(!Transcript::new(b"g").check_grind(n, 65));
}
