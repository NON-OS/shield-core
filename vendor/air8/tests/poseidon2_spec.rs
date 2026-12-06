// NONOS Operating System (AGPL-3.0-or-later)
//! spec/poseidon2 is what emit_poseidon2 writes from the engine, so the
//! constants and vectors a second implementation is checked against are
//! never stale.

#[test]
fn the_pinned_poseidon2_files_are_the_engines() {
    let dir = std::env::temp_dir().join(format!("poseidon2-spec-{}", std::process::id()));
    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_emit_poseidon2"))
        .arg(&dir)
        .status()
        .unwrap();
    assert!(ok.success());
    let spec = concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/poseidon2");
    for f in ["constants.txt", "vectors.json"] {
        let fresh = std::fs::read_to_string(dir.join(f)).unwrap();
        let pinned = std::fs::read_to_string(format!("{spec}/{f}")).unwrap();
        assert_eq!(fresh, pinned, "{f}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
