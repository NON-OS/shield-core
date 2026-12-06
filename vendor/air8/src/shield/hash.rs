// NONOS Operating System (AGPL-3.0-or-later)

//! The note scheme's hashes, natively: a tagged Poseidon2 sponge and the tree
//! node (`docs/24-transfer-air.md`, section 1).
//!
//! `sponge(t, x)` starts from `[0; 8]` with lane 6 = t and lane 7 = |x|,
//! overwrites lanes 0..3 with each chunk of four inputs (the last padded
//! with zeros) and permutes after each; its output is lanes 0..3.

use stark8::poseidon2::{compress, permute, RATE, WIDTH};
use stark8::Fp;

pub type Digest = [Fp; RATE];

pub const CM: u64 = 1;
pub const NF: u64 = 2;
pub const NF_DUMMY: u64 = 3;
pub const NK: u64 = 4;
pub const PK: u64 = 5;

/// The tagged sponge over `x`.
pub fn sponge(tag: u64, x: &[Fp]) -> Digest {
    let mut s = [Fp::ZERO; WIDTH];
    s[6] = Fp::new(tag);
    s[7] = Fp::new(x.len() as u64);
    for chunk in x.chunks(RATE) {
        for (i, lane) in s.iter_mut().take(RATE).enumerate() {
            *lane = chunk.get(i).copied().unwrap_or(Fp::ZERO);
        }
        s = permute(s);
    }
    core::array::from_fn(|i| s[i])
}

/// A tree node: the untagged truncated permutation of (left ‖ right).
pub fn node(l: &Digest, r: &Digest) -> Digest {
    compress(l, r)
}

pub fn nk(sk: &Digest) -> Digest {
    sponge(NK, sk)
}

pub fn pk(nk: &Digest) -> Digest {
    sponge(PK, nk)
}

/// A note's asset as five 32-bit limbs, low first: an address, or zero for ETH.
pub type Asset = [Fp; 5];

/// A note's commitment: holder tag, value, asset id (0 ETH, 1 the pool's
/// token), blinding. The holder tag comes first, so the circuit absorbs it
/// straight from the permutation that computed it.
pub fn cm(v: u64, id: u64, pk: &Digest, rho: &Digest) -> Digest {
    let mut x = pk.to_vec();
    x.push(Fp::new(v));
    x.push(Fp::new(id));
    x.extend_from_slice(rho);
    sponge(CM, &x)
}

/// The asset id of a record's asset words: 0 for ETH (all zero), 1 for the
/// pool's token (the pool refuses any other).
pub fn id_of(asset: &Asset) -> u64 {
    asset.iter().any(|&a| a != Fp::ZERO) as u64
}

/// A spent note's nullifier: its holder's nk, its commitment, its position.
pub fn nf(nk: &Digest, cm: &Digest, pos: u64) -> Digest {
    let mut x = alloc::vec::Vec::with_capacity(9);
    x.extend_from_slice(nk);
    x.extend_from_slice(cm);
    x.push(Fp::new(pos));
    sponge(NF, &x)
}

/// A dummy input's nullifier: nf's shape, the seed in nk's place and zeros
/// for cm and pos, under its own tag.
pub fn nf_dummy(seed: &Digest) -> Digest {
    let mut x = seed.to_vec();
    x.extend_from_slice(&[Fp::ZERO; 5]);
    sponge(NF_DUMMY, &x)
}
