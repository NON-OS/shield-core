// NONOS Operating System (AGPL-3.0-or-later)
//! spec/transfer8 is what emit_transfer8 writes: the pinned transfer proof,
//! its words and its known answers regenerate byte for byte.

#[test]
fn the_pinned_transfer_proof_regenerates() {
    let dir = std::env::temp_dir().join(format!("transfer8-spec-{}", std::process::id()));
    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_emit_transfer8"))
        .arg(&dir)
        .status()
        .unwrap();
    assert!(ok.success());
    let spec = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/transfer8");
    for f in ["proof.bin", "words.json", "kat.txt", "MANIFEST.md"] {
        let fresh = std::fs::read(dir.join(f)).unwrap();
        let pinned = std::fs::read(format!("{spec}/{f}")).unwrap();
        assert!(fresh == pinned, "{f}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Rules are gathered on stand-ins, so equal words never merge two of them:
/// a statement whose two nullifiers, three commitments and roots coincide
/// has the same rules and row sets as any other.
#[test]
fn equal_words_keep_the_rules_shape() {
    use air8::shield::air::TransferAir;
    use stark8::air::Air;
    let generic = TransferAir::new(&air8::shield::fixture::example().words()).unwrap();
    let flat = TransferAir::new(&[0u64; air8::shield::layout::public::WORDS]).unwrap();
    assert_eq!(flat.row_sets(), generic.row_sets());
    assert_eq!(flat.row_constraints(), generic.row_constraints());
}

/// evm/vyper/transfer_rules.vy is what emit_vyper_transfer writes.
#[test]
fn the_vyper_rule_program_is_the_rules() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_emit_vyper_transfer"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let pinned = include_str!("../../evm/vyper/transfer_rules.vy");
    assert!(
        out.stdout == pinned.as_bytes(),
        "regenerate evm/vyper/transfer_rules.vy"
    );
}
