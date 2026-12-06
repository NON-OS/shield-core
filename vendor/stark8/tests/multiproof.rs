// NONOS Operating System (AGPL-3.0-or-later)
//! A multiproof opens any set of leaves, repeats included, with as many
//! digests as `len` says and never more than the separate paths; any change
//! to a leaf, an index or a digest, or a digest added or dropped, is refused.

use stark8::merkle::{leaf, node, Tree};
use stark8::multiproof::{len, open, verify};
use stark8::Fp;

fn rng(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

#[test]
fn random_sets_open_and_tampering_is_refused() {
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    for d in 0..=9u32 {
        let leaves: Vec<_> = (0..1u64 << d).map(|i| leaf(&[Fp::new(i)])).collect();
        let t = Tree::new(leaves.clone(), 1);
        for _ in 0..20 {
            let q = 1 + (rng(&mut s) % 12) as usize;
            let idx: Vec<usize> = (0..q).map(|_| (rng(&mut s) % (1 << d)) as usize).collect();
            let p = open(&t, &idx);
            assert_eq!(p.len(), len(&idx, d));
            assert!(p.len() <= q * d as usize);
            let claims: Vec<_> = idx.iter().map(|&i| (i, leaves[i])).collect();
            assert!(verify(&t.root(), &claims, &p, d, node), "d {d} {idx:?}");
            let mut bad = claims.clone();
            bad[0].1[3] ^= 1;
            assert!(!verify(&t.root(), &bad, &p, d, node));
            if d > 0 {
                let mut moved = claims.clone();
                moved[0].0 ^= 1;
                let ok = verify(&t.root(), &moved, &p, d, node);
                assert!(!ok || leaves[moved[0].0] == leaves[claims[0].0]);
            }
            if !p.is_empty() {
                let mut q2 = p.clone();
                q2[p.len() - 1][0] ^= 1;
                assert!(!verify(&t.root(), &claims, &q2, d, node));
                assert!(!verify(&t.root(), &claims, &p[..p.len() - 1], d, node));
            }
            let mut extra = p.clone();
            extra.push([0; 32]);
            assert!(!verify(&t.root(), &claims, &extra, d, node));
            let beyond = [(1usize << d, leaves[0])];
            assert!(!verify(&t.root(), &beyond, &p, d, node));
        }
    }
}

#[test]
fn one_index_with_two_leaves_is_refused() {
    let leaves: Vec<_> = (0..16u64).map(|i| leaf(&[Fp::new(i)])).collect();
    let t = Tree::new(leaves.clone(), 1);
    let p = open(&t, &[3, 3]);
    assert!(verify(
        &t.root(),
        &[(3, leaves[3]), (3, leaves[3])],
        &p,
        4,
        node
    ));
    assert!(!verify(
        &t.root(),
        &[(3, leaves[3]), (3, leaves[4])],
        &p,
        4,
        node
    ));
    assert!(!verify(&t.root(), &[], &[], 4, node));
}

#[test]
fn compress_and_expand_invert_each_other() {
    use stark8::multiproof::{compress, distinct, expand};
    let mut s = 0x2545_f491_4f6c_dd1du64;
    for d in 1..=10u32 {
        let leaves: Vec<_> = (0..1u64 << d).map(|i| leaf(&[Fp::new(i)])).collect();
        let t = Tree::new(leaves.clone(), 1);
        for _ in 0..20 {
            let q = 1 + (rng(&mut s) % 16) as usize;
            let raw: Vec<usize> = (0..q).map(|_| (rng(&mut s) % (1 << d)) as usize).collect();
            let idx = distinct(&raw);
            let paths: Vec<_> = idx.iter().map(|&i| t.path(i)).collect();
            let m = compress(&idx, &paths, d);
            assert_eq!(m, open(&t, &raw));
            let claims: Vec<_> = idx.iter().map(|&i| (i, leaves[i])).collect();
            assert_eq!(expand(&claims, &m, d, node), Some(paths));
            let mut short = m.clone();
            if short.pop().is_some() {
                assert_eq!(expand(&claims, &short, d, node), None);
            }
            let mut long = m.clone();
            long.push([7; 32]);
            assert_eq!(expand(&claims, &long, d, node), None);
        }
    }
}
