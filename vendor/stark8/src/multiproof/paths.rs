// NONOS Operating System (AGPL-3.0-or-later)

//! A multiproof to and from the separate paths it stands for.
//!
//! `compress` keeps, in canonical order, the siblings the paths hold that no
//! other known index gives. `expand` recomputes every known node from the
//! leaves and the multiproof and rebuilds each leaf's full path; it never
//! checks a root, which the verifier of the rebuilt paths does.

use crate::merkle::Digest;
use alloc::vec::Vec;

fn ascending(idx: &[usize]) -> bool {
    idx.windows(2).all(|w| w[0] < w[1])
}

/// The multiproof of the paths `paths[k]` of leaf `idx[k]`, the indices
/// distinct and ascending, in a binary tree over 2^log_n leaves.
#[allow(clippy::needless_range_loop)] // l is the level, not just an index
pub fn compress(idx: &[usize], paths: &[Vec<Digest>], log_n: u32) -> Vec<Digest> {
    assert!(ascending(idx) && idx.len() == paths.len());
    // Each known index with one leaf under it, whose path holds its sibling.
    let mut known: Vec<(usize, usize)> = idx.iter().copied().zip(0..).collect();
    let mut out = Vec::new();
    for l in 0..log_n as usize {
        let mut up = Vec::with_capacity(known.len());
        let mut k = 0;
        while k < known.len() {
            let (i, leaf) = known[k];
            if k + 1 < known.len() && known[k + 1].0 == i ^ 1 {
                k += 2;
            } else {
                out.push(paths[leaf][l]);
                k += 1;
            }
            up.push((i >> 1, leaf));
        }
        known = up;
    }
    out
}

/// The full path of each leaf `(idx, digest)`, the indices distinct and
/// ascending, from `proof`; None when it has too few or too many digests.
pub fn expand(
    leaves: &[(usize, Digest)],
    proof: &[Digest],
    log_n: u32,
    node: fn(&[Digest]) -> Digest,
) -> Option<Vec<Vec<Digest>>> {
    let idx: Vec<usize> = leaves.iter().map(|&(i, _)| i).collect();
    if !ascending(&idx) || log_n >= usize::BITS || idx.iter().any(|&i| i >> log_n != 0) {
        return None;
    }
    // Per level: each known index and its sibling's digest.
    let mut sibs: Vec<Vec<(usize, Digest)>> = Vec::with_capacity(log_n as usize);
    let (mut known, mut rest) = (leaves.to_vec(), proof);
    for _ in 0..log_n {
        let (mut up, mut here) = (Vec::new(), Vec::new());
        let mut k = 0;
        while k < known.len() {
            let (i, h) = known[k];
            let s = if k + 1 < known.len() && known[k + 1].0 == i ^ 1 {
                let s = known[k + 1].1;
                here.push((i ^ 1, h));
                k += 2;
                s
            } else {
                let (s, tail) = rest.split_first()?;
                rest = tail;
                k += 1;
                *s
            };
            here.push((i, s));
            let pair = if i & 1 == 0 { [h, s] } else { [s, h] };
            up.push((i >> 1, node(&pair)));
        }
        here.sort_unstable_by_key(|&(i, _)| i);
        sibs.push(here);
        known = up;
    }
    if !rest.is_empty() {
        return None;
    }
    let path = |j: usize| -> Vec<Digest> {
        sibs.iter()
            .enumerate()
            .map(|(l, lv)| {
                let at = lv.binary_search_by_key(&(j >> l), |&(i, _)| i);
                lv[at.unwrap_or(0)].1
            })
            .collect()
    };
    Some(idx.iter().map(|&j| path(j)).collect())
}
