// NONOS Operating System (AGPL-3.0-or-later)

//! Entropy at the engine: it moves every revealed value, it fixes the proof,
//! and two proofs of one statement share no digest.

mod common;

#[allow(unused_imports)]
use common::*;
#[allow(unused_imports)]
use stark8::air::{Air, Boundary};
#[allow(unused_imports)]
use stark8::field::Field;
#[allow(unused_imports)]
use stark8::stark::{prove, verify, Params, ProveError, Refusal};
#[allow(unused_imports)]
use stark8::Fp;

#[test]
fn entropy_moves_every_revealed_value_and_fixes_the_proof() {
    let a = air(6, true);
    let t = trace(6, true);
    let p1 = prove(&a, &t, &P, b"one").unwrap();
    let p2 = prove(&a, &t, &P, b"two").unwrap();
    assert_eq!(p1, prove(&a, &t, &P, b"one").unwrap());
    assert_eq!(verify(&a, &p2, &P), Ok(()));
    assert!(p1.trace_z.iter().zip(&p2.trace_z).all(|(x, y)| x != y));
    assert!(p1.comp_z.iter().zip(&p2.comp_z).all(|(x, y)| x != y));
    assert_ne!(p1.trace_root, p2.trace_root);
}

/// Every digest a proof carries or implies: the roots, every path element,
/// and every opened leaf recomputed from its salt and values.
fn digests(p: &stark8::stark::Proof) -> std::collections::HashSet<[u8; 32]> {
    use stark8::fri::leaf_row;
    use stark8::merkle::leaf;
    use stark8::stark::salt::salted;
    let mut d: std::collections::HashSet<[u8; 32]> =
        [p.trace_root, p.comp_root].into_iter().collect();
    d.extend(p.fri.roots.iter().copied());
    for r in p.trace_rows.iter().chain(&p.comp_rows) {
        d.insert(leaf(&salted(&r.salt, &r.values)));
        d.extend(r.path.iter().copied());
    }
    for o in p.fri.openings.iter().flatten() {
        d.insert(leaf(&salted(&o.salt, &leaf_row(&o.values))));
        d.extend(o.path.iter().copied());
    }
    d
}

#[test]
fn two_proofs_of_one_statement_share_no_digest() {
    let a = air(6, true);
    let t = trace(6, true);
    let (p1, p2) = (
        prove(&a, &t, &P, b"first").unwrap(),
        prove(&a, &t, &P, b"second").unwrap(),
    );
    let (d1, d2) = (digests(&p1), digests(&p2));
    assert!(d1.len() > 100);
    assert!(
        d1.is_disjoint(&d2),
        "{} shared",
        d1.intersection(&d2).count()
    );
}
