// NONOS Operating System (AGPL-3.0-or-later)
//! Keccak-256 against the Ethereum vectors and the format 7 engine's, at every
//! length across two rate boundaries.

use stark8::keccak::keccak256;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn known_answers() {
    assert_eq!(
        hex(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex(&keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn agrees_with_the_reference_at_every_length() {
    let data: Vec<u8> = (0..400u32).map(|i| (i * 31 + 7) as u8).collect();
    for n in 0..=data.len() {
        assert_eq!(
            keccak256(&data[..n]),
            nonos_stark::hash::keccak256(&data[..n]),
            "length {n}"
        );
    }
}
