// NONOS Operating System (AGPL-3.0-or-later)
//! spec/shield/vectors.json is what emit_shield writes from the hashes, so
//! the answers a wallet is checked against are never stale.

#[test]
fn the_pinned_shield_vectors_are_the_hashes() {
    let dir = std::env::temp_dir().join(format!("shield-spec-{}", std::process::id()));
    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_emit_shield"))
        .arg(&dir)
        .status()
        .unwrap();
    assert!(ok.success());
    let fresh = std::fs::read_to_string(dir.join("vectors.json")).unwrap();
    let pinned = include_str!("../../spec/shield/vectors.json");
    assert_eq!(fresh, pinned);
    let _ = std::fs::remove_dir_all(dir);
}
