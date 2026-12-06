// NONOS Operating System (AGPL-3.0-or-later)
//! Known answers for a format 8 attestation proof: every challenge its
//! transcript draws, in order (`stark8::stark::replay::checkpoints`).
//!
//!     emit_kat8 <proof.bin> <publics.json> > kat.txt
//!
//! The reference verifier replays the proof and must draw the same values.

use air8::attest::{AttestAir, Statement};
use stark8::hash::Keccak;
use stark8::stark::{replay::checkpoints, FORMAT8};
use stark8::wire::{decode, Shape};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 2 {
        eprintln!("usage: emit_kat8 <proof.bin> <publics.json>");
        std::process::exit(2);
    }
    let bytes = std::fs::read(&a[0]).unwrap_or_else(|e| panic!("{}: {e}", a[0]));
    let json = std::fs::read_to_string(&a[1]).unwrap_or_else(|e| panic!("{}: {e}", a[1]));
    let words: Vec<u64> = json
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|w| w.parse().ok())
        .collect();
    let air = AttestAir::new(Statement::from_words(&words).expect("nine words"));
    let shape = Shape::of(&air, &FORMAT8).expect("admitted");
    let proof = decode(&bytes, &shape).expect("an encoding");
    print!(
        "{}",
        checkpoints::<Keccak, _>(&air, &proof, &FORMAT8).expect("a shape")
    );
}
