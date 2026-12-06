// NONOS Operating System (AGPL-3.0-or-later)
//! Pinned format 8 attestation proofs: the kernel, capsule and bootloader slots
//! of format 7's fixture tree (`emit_attest`), the same digests, leaves and
//! root, proved at the format 8 set from fixed entropy.
//!
//!     emit_attest8 <out-dir>
//!
//! Each slot's directory holds `proof.bin`, `publics.json` (the nine words,
//! which equal format 7's for the same slot) and `kat.txt` (every challenge
//! drawn). A manifest lists every proof's size and keccak256; `poseidon.txt`
//! holds the AIR's constants.

use air8::attest::{trace, AttestAir, Statement, Witness, DEPTH};
use air8::poseidon::{Params, RATE};
use stark8::hash::Keccak;
use stark8::keccak::keccak256;
use stark8::stark::{prove, replay::checkpoints, verify, FORMAT8};
use stark8::wire::encode;
use stark8::Fp;
use std::fmt::Write as _;

const KIND_PAD: u64 = 2;

const KAT_NOTE: &str = "\nBeside each proof, `kat.txt` lists every challenge its transcript draws, in order: α, z, the DEEP coefficients γ, the folding challenges β and the query positions. `poseidon.txt` holds the attestation AIR's matrix and round constants. Tests hold both files to the engine, and the reference verifier (`ref/`) must reproduce both.\n";

/// A digest as four little-endian words, each reduced, as a gate reads it.
fn words(d: &[u8; 32]) -> [Fp; RATE] {
    core::array::from_fn(|i| {
        Fp::new(u64::from_le_bytes(
            d[8 * i..8 * i + 8].try_into().unwrap_or([0; 8]),
        ))
    })
}

fn leaf(p: &Params, kind: u64, d: &[u8; 32]) -> [Fp; RATE] {
    Statement {
        root: [Fp::ZERO; RATE],
        digest: words(d),
        kind,
    }
    .leaf(p)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: emit_attest8 <out-dir>");
        std::process::exit(2)
    });
    let p = Params::new();
    let slots = [
        ("kernel", 3usize, 0u64),
        ("capsule", 77, 1),
        ("bootloader", 200, 3),
    ];
    let digest = |name: &str| keccak256(format!("fixture {name}").as_bytes());
    let mut levels = vec![(0..1usize << DEPTH)
        .map(|i| match slots.iter().find(|s| s.1 == i) {
            Some((name, _, kind)) => leaf(&p, *kind, &digest(name)),
            None => leaf(
                &p,
                KIND_PAD,
                &keccak256(format!("fixture pad {i}").as_bytes()),
            ),
        })
        .collect::<Vec<_>>()];
    while levels.last().map_or(0, Vec::len) > 1 {
        let up = levels
            .last()
            .map(|l| l.chunks(2).map(|c| p.compress(&c[0], &c[1])).collect())
            .unwrap_or_default();
        levels.push(up);
    }
    let root = levels[DEPTH][0];
    let mut manifest = String::from(
        "# Format 8 attestation pinned proofs\n\nThe kernel, capsule and bootloader slots of format 7's fixture tree, at the format 8 set (`spec/format8/params.txt`), from the entropy `fixture <slot>`. Their public words equal format 7's for the same slots.\n\n| slot | kind | index | bytes | keccak256 |\n|---|---|---|---|---|\n",
    );
    for (name, index, kind) in slots {
        let st = Statement {
            root,
            digest: words(&digest(name)),
            kind,
        };
        let (mut siblings, mut right, mut i) = (Vec::new(), Vec::new(), index);
        for level in &levels[..DEPTH] {
            siblings.push(level[i ^ 1]);
            right.push(i & 1 == 1);
            i >>= 1;
        }
        let air = AttestAir::new(st);
        let t =
            trace(&st, &Witness { siblings, right }, &air.p).expect("the slot walks to the root");
        let proof =
            prove(&air, &t, &FORMAT8, format!("fixture {name}").as_bytes()).expect("proves");
        assert_eq!(verify(&air, &proof, &FORMAT8), Ok(()));
        let bytes = encode(&proof);
        let dir = format!("{out}/{name}");
        let ws: Vec<String> = st.words().iter().map(u64::to_string).collect();
        std::fs::create_dir_all(&dir)
            .and_then(|_| std::fs::write(format!("{dir}/proof.bin"), &bytes))
            .and_then(|_| {
                std::fs::write(
                    format!("{dir}/publics.json"),
                    format!("{{\"publics\": [{}]}}\n", ws.join(", ")),
                )
            })
            .and_then(|_| {
                let kat = checkpoints::<Keccak, _>(&air, &proof, &FORMAT8).expect("a shape");
                std::fs::write(format!("{dir}/kat.txt"), kat)
            })
            .unwrap_or_else(|e| panic!("{dir}: {e}"));
        let _ = writeln!(
            manifest,
            "| {name} | {kind} | {index} | {} | `{}` |",
            bytes.len(),
            hex(&keccak256(&bytes))
        );
        println!("{name:<11} {} bytes", bytes.len());
    }
    manifest.push_str(KAT_NOTE);
    std::fs::write(format!("{out}/MANIFEST.md"), manifest)
        .and_then(|_| std::fs::write(format!("{out}/poseidon.txt"), p.as_text()))
        .unwrap_or_else(|e| panic!("{out}: {e}"));
}
