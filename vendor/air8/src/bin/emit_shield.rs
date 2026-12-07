// NONOS Operating System (AGPL-3.0-or-later)
//! Known answers for the note scheme's hashes:
//!
//!     emit_shield <out-dir>
//!
//! writes `vectors.json`: notes (sk, r, v, the asset's three limbs, pos and
//! the nk, pk, owner tag t, cm and nf they give) and dummy nullifiers, every
//! element a canonical integer.

use air8::shield::hash::{cm, nf, nf_dummy, nk, pk, tag, Digest};
use stark8::Fp;

fn list(v: &[Fp]) -> String {
    let s: Vec<String> = v.iter().map(|x| x.value().to_string()).collect();
    format!("[{}]", s.join(", "))
}

fn d(a: [u64; 4]) -> Digest {
    a.map(Fp::new)
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: emit_shield <out-dir>");
        std::process::exit(2)
    });
    let m = stark8::fp::P - 1;
    let top = [(1u64 << 56) - 1, (1 << 56) - 1, (1 << 48) - 1];
    let notes: [(Digest, u64, [u64; 3], Digest, u64); 3] = [
        (d([1, 2, 3, 4]), 0, [0, 0, 0], d([5, 6, 7, 8]), 0),
        (
            d([m, m - 1, 7, 1 << 40]),
            (1 << 61) - 1,
            top,
            d([9, m, 11, 12]),
            (1 << 32) - 1,
        ),
        (
            d([42, 0, 0, 1]),
            1_000_000_000,
            [0x1234_5678, 0x9abc, 1],
            d([0, 0, 0, 0]),
            8 * 77 + 2,
        ),
    ];
    let mut rows = Vec::new();
    for (sk, v, a, r, pos) in notes {
        let (k, p) = (nk(&sk), pk(&nk(&sk)));
        let t = tag(&p, &r);
        let c = cm(&t, v, &a.map(Fp::new));
        rows.push(format!(
            "{{\"sk\": {}, \"r\": {}, \"v\": {v}, \"asset\": {}, \"pos\": {pos}, \"nk\": {}, \"pk\": {}, \"t\": {}, \"cm\": {}, \"nf\": {}}}",
            list(&sk), list(&r), list(&a.map(Fp::new)), list(&k), list(&p), list(&t), list(&c), list(&nf(&k, &c, pos))
        ));
    }
    let dummies: Vec<String> = [d([0, 0, 0, 0]), d([3, 1, 4, 1])]
        .iter()
        .map(|s| format!("{{\"seed\": {}, \"nf\": {}}}", list(s), list(&nf_dummy(s))))
        .collect();
    let json = format!(
        "{{\n  \"notes\": [\n    {}\n  ],\n  \"dummies\": [\n    {}\n  ]\n}}\n",
        rows.join(",\n    "),
        dummies.join(",\n    ")
    );
    std::fs::create_dir_all(&out)
        .and_then(|_| std::fs::write(format!("{out}/vectors.json"), json))
        .unwrap_or_else(|e| panic!("{out}: {e}"));
}
