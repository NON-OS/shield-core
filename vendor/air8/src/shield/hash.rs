// NONOS Operating System (AGPL-3.0-or-later)

//! The note scheme's hashes, natively (docs/02, section 2.2): a tagged
//! Poseidon2 sponge, the tree node, keys, nullifiers, the owner tag and the
//! commitment.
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
/// The owner tag's sponge tag.
pub const T: u64 = 6;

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

/// An asset: three limbs of its address (56, 56, 48 bits, low first), all
/// zero for ETH.
pub type Asset = [Fp; 3];

pub const ETH: Asset = [Fp::ZERO; 3];

/// A note's owner tag, H_T(pk, r): four lanes, so a collision opening one
/// note under two keys costs 2^128.
pub fn tag(pk: &Digest, r: &Digest) -> Digest {
    let mut x = pk.to_vec();
    x.extend_from_slice(r);
    sponge(T, &x)
}

/// A note's commitment, H_CM(t, v, asset): eight inputs, two permutations.
pub fn cm(t: &Digest, v: u64, asset: &Asset) -> Digest {
    let mut x = t.to_vec();
    x.push(Fp::new(v));
    x.extend_from_slice(asset);
    sponge(CM, &x)
}

/// Whether an asset is a token rather than ETH.
pub fn is_token(asset: &Asset) -> bool {
    asset.iter().any(|&a| a != Fp::ZERO)
}
