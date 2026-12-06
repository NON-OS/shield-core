// NONOS Operating System (AGPL-3.0-or-later)
//! The known answers in spec/attest8/<slot>/kat.txt are the challenges the
//! pinned proofs' transcripts draw, so a change to the transcript, the
//! domains or the parameter set cannot pass with stale answers.

use air8::attest::{AttestAir, Statement};
use stark8::hash::Keccak;
use stark8::stark::{replay::checkpoints, FORMAT8};
use stark8::wire::{decode, Shape};

#[test]
fn every_slots_known_answers_are_its_transcripts() {
    for slot in ["kernel", "capsule", "bootloader"] {
        let dir = format!("{}/../spec/attest8/{slot}", env!("CARGO_MANIFEST_DIR"));
        let bytes = std::fs::read(format!("{dir}/proof.bin")).unwrap();
        let json = std::fs::read_to_string(format!("{dir}/publics.json")).unwrap();
        let words: Vec<u64> = json
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|w| w.parse().ok())
            .collect();
        let air = AttestAir::new(Statement::from_words(&words).unwrap());
        let shape = Shape::of(&air, &FORMAT8).unwrap();
        let proof = decode(&bytes, &shape).unwrap();
        let kat = std::fs::read_to_string(format!("{dir}/kat.txt")).unwrap();
        assert_eq!(
            checkpoints::<Keccak, _>(&air, &proof, &FORMAT8).unwrap(),
            kat,
            "{slot}"
        );
    }
}
