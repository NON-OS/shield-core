// NONOS Operating System (AGPL-3.0-or-later)
//! A pinned format 8 transfer proof: the example transfer
//! (`air8::shield::fixture`) proved at the format 8 set from fixed entropy.
//!
//!     emit_transfer8 <out-dir>
//!
//! Writes `proof.bin`, `words.json` (the 66 public words) and `kat.txt`
//! (every challenge drawn), and a manifest with the proof's size and hash.

use air8::shield::{air::TransferAir, fixture::example, trace::trace};
use stark8::hash::Keccak;
use stark8::keccak::keccak256;
use stark8::stark::{prove, replay::checkpoints, verify, FORMAT8};
use stark8::wire::encode;

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: emit_transfer8 <out-dir>");
        std::process::exit(2)
    });
    let w = example();
    let words = w.words();
    let air = TransferAir::new(&words).expect("words");
    let proof = prove(&air, &trace(&w), &FORMAT8, b"fixture transfer").expect("proves");
    assert_eq!(verify(&air, &proof, &FORMAT8), Ok(()));
    let bytes = encode(&proof);
    let ws: Vec<String> = words.iter().map(u64::to_string).collect();
    let kat = checkpoints::<Keccak, _>(&air, &proof, &FORMAT8).expect("a shape");
    let hex: String = keccak256(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let manifest = format!(
        "# Format 8 transfer, pinned proof\n\nThe example transfer (`air8::shield::fixture`), proved at the format 8 set (`spec/format8/params.txt`) from the entropy `fixture transfer`. `words.json` holds its 66 public words, `kat.txt` every challenge its transcript draws. The reference verifier (`ref/`) must accept the proof and reproduce every draw.\n\n| bytes | keccak256 |\n|---|---|\n| {} | `{hex}` |\n",
        bytes.len()
    );
    std::fs::create_dir_all(&out)
        .and_then(|_| std::fs::write(format!("{out}/proof.bin"), &bytes))
        .and_then(|_| {
            std::fs::write(
                format!("{out}/words.json"),
                format!("{{\"words\": [{}]}}\n", ws.join(", ")),
            )
        })
        .and_then(|_| std::fs::write(format!("{out}/kat.txt"), kat))
        .and_then(|_| std::fs::write(format!("{out}/MANIFEST.md"), manifest))
        .unwrap_or_else(|e| panic!("{out}: {e}"));
    println!("{} bytes", bytes.len());
}
