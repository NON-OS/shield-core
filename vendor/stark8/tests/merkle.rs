// NONOS Operating System (AGPL-3.0-or-later)
//! Every leaf opens at arity 2 and 4, odd depths included; any change to the
//! leaf, the index, a sibling or the path length is refused.

use stark8::merkle::{leaf, path_len, verify, Tree};
use stark8::Fp;

#[test]
fn every_leaf_opens_and_tampering_is_refused() {
    for a in [1, 2] {
        for d in 0..=7u32 {
            let leaves: Vec<_> = (0..1u64 << d)
                .map(|i| leaf(&[Fp::new(i), Fp::new(i * i + 1)]))
                .collect();
            let t = Tree::new(leaves.clone(), a);
            for (i, l) in leaves.iter().enumerate() {
                let p = t.path(i);
                assert_eq!(p.len(), path_len(d, a));
                assert!(verify(&t.root(), i, *l, &p, d, a), "a {a} d {d} i {i}");
                let mut bad = *l;
                bad[0] ^= 1;
                assert!(!verify(&t.root(), i, bad, &p, d, a));
                if d > 0 {
                    assert!(!verify(&t.root(), i ^ 1, *l, &p, d, a));
                    let mut q = p.clone();
                    q[0][31] ^= 0x80;
                    assert!(!verify(&t.root(), i, *l, &q, d, a));
                    assert!(!verify(&t.root(), i, *l, &p[1..], d, a));
                }
                assert!(!verify(&t.root(), i + (1 << d), *l, &p, d, a));
            }
        }
    }
    // Four children a node: an even depth halves the levels.
    assert_eq!(path_len(16, 2), 8 * 3);
    assert_eq!(path_len(17, 2), 8 * 3 + 1);
    assert_eq!(path_len(17, 1), 17);
}
