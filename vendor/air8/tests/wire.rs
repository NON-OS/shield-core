// NONOS Operating System (AGPL-3.0-or-later)
//! Attestation proofs through the format 8 wire encoding at the pinned
//! parameter set: exact round trip, exact length, and refusal of every
//! truncation, extension, non-canonical element and wrong header.

use air8::attest::{trace, AttestAir, Statement, Witness, DEPTH};
use air8::poseidon::{Params, RATE};
use stark8::stark::{prove, verify, FORMAT8};
use stark8::wire::{decode, encode, Shape};
use stark8::Fp;

/// A tree of 256 distinct leaves with the slot at index 5.
fn fixture() -> (Statement, Witness) {
    let p = Params::new();
    let st0 = Statement {
        root: [Fp::ZERO; RATE],
        digest: [Fp::new(11), Fp::new(12), Fp::new(13), Fp::new(14)],
        kind: 0,
    };
    let mut level: Vec<[Fp; RATE]> = (0..1u64 << DEPTH)
        .map(|i| {
            if i == 5 {
                st0.leaf(&p)
            } else {
                [Fp::new(i), Fp::new(i * 3), Fp::ONE, Fp::ZERO]
            }
        })
        .collect();
    let (mut siblings, mut right, mut i) = (Vec::new(), Vec::new(), 5usize);
    while level.len() > 1 {
        siblings.push(level[i ^ 1]);
        right.push(i & 1 == 1);
        i >>= 1;
        level = level.chunks(2).map(|c| p.compress(&c[0], &c[1])).collect();
    }
    (
        Statement {
            root: level[0],
            ..st0
        },
        Witness { siblings, right },
    )
}

#[test]
fn round_trip_and_refusals_at_format_8() {
    let (st, w) = fixture();
    let air = AttestAir::new(st);
    let proof = prove(&air, &trace(&st, &w, &air.p).unwrap(), &FORMAT8, b"wire").unwrap();
    let shape = Shape::of(&air, &FORMAT8).unwrap();
    let bytes = encode(&proof);
    assert_eq!(bytes.len(), shape.bytes());
    println!("format 8 attestation proof: {} bytes", bytes.len());
    let back = decode(&bytes, &shape).expect("decodes");
    assert_eq!(back, proof);
    assert_eq!(verify(&air, &back, &FORMAT8), Ok(()));

    for cut in [0, 4, 5, 100, bytes.len() - 1] {
        assert!(decode(&bytes[..cut], &shape).is_none(), "cut at {cut}");
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(decode(&long, &shape).is_none());
    let mut magic = bytes.clone();
    magic[0] ^= 1;
    assert!(decode(&magic, &shape).is_none());
    let mut version = bytes.clone();
    version[4] = 2;
    assert!(decode(&version, &shape).is_none());
    // The first element of trace_z, set to p: not canonical.
    let mut big = bytes.clone();
    big[69..77].copy_from_slice(&stark8::fp::P.to_be_bytes());
    assert!(decode(&big, &shape).is_none());
    // A flipped bit anywhere is refused by the decoder or the verifier.
    for at in (5..bytes.len()).step_by(bytes.len() / 97) {
        let mut b = bytes.clone();
        b[at] ^= 0x10;
        let ok = decode(&b, &shape).is_some_and(|p| verify(&air, &p, &FORMAT8).is_ok());
        assert!(!ok, "byte {at}");
    }
}

#[test]
fn the_compact_encoding_round_trips_and_is_smaller() {
    use stark8::hash::Keccak;
    use stark8::wire::{decode_compact as dec, encode_compact as enc};
    let (st, w) = fixture();
    let air = AttestAir::new(st);
    let proof = prove(&air, &trace(&st, &w, &air.p).unwrap(), &FORMAT8, b"compact").unwrap();
    let bytes = enc::<Keccak, _>(&air, &FORMAT8, &proof).expect("binary trees");
    let full = Shape::of(&air, &FORMAT8).unwrap().bytes();
    println!("compact {} bytes, full {full}", bytes.len());
    assert!(bytes.len() * 10 < full * 9);
    let back = dec::<Keccak, _>(&bytes, &air, &FORMAT8).expect("decodes");
    assert_eq!(back, proof);
    assert_eq!(verify(&air, &back, &FORMAT8), Ok(()));
    for cut in [0, 5, 100, bytes.len() - 32, bytes.len() - 1] {
        assert!(dec::<Keccak, _>(&bytes[..cut], &air, &FORMAT8).is_none());
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(dec::<Keccak, _>(&long, &air, &FORMAT8).is_none());
    assert!(dec::<Keccak, _>(&encode(&proof), &air, &FORMAT8).is_none());
    for at in (5..bytes.len()).step_by(bytes.len() / 97) {
        let mut b = bytes.clone();
        b[at] ^= 0x10;
        let ok = dec::<Keccak, _>(&b, &air, &FORMAT8)
            .is_some_and(|p| verify(&air, &p, &FORMAT8).is_ok());
        assert!(!ok, "byte {at}");
    }
}
