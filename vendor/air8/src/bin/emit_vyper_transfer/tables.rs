// NONOS Operating System (AGPL-3.0-or-later)
//! The tables' encodings: 256-bit words in decimal, field elements four to a
//! word, the periodic columns' barycentric terms three to a word.

use stark8::fp::Fp;

/// A 256-bit word, given as its high and low halves, in decimal: Vyper reads
/// a 64-digit hex literal as bytes32.
pub fn decimal(hi: u128, lo: u128) -> String {
    let mut limbs = [
        (lo & 0xFFFF_FFFF_FFFF_FFFF) as u64,
        (lo >> 64) as u64,
        (hi & 0xFFFF_FFFF_FFFF_FFFF) as u64,
        (hi >> 64) as u64,
    ];
    let mut digits = Vec::new();
    while limbs.iter().any(|&l| l != 0) {
        let mut rem = 0u128;
        for l in limbs.iter_mut().rev() {
            let cur = (rem << 64) | *l as u128;
            *l = (cur / 10) as u64;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

/// Field elements four to a word, element i at bits 64 (i mod 4), so a table
/// costs a quarter of the code it would one to a word.
pub fn pack(v: &[String]) -> Vec<String> {
    v.chunks(4)
        .map(|c| {
            let x: Vec<u64> = c.iter().map(|s| s.parse().expect("a number")).collect();
            let lo = x
                .iter()
                .take(2)
                .enumerate()
                .fold(0u128, |a, (i, &e)| a | (e as u128) << (64 * i));
            let hi = x
                .iter()
                .skip(2)
                .enumerate()
                .fold(0u128, |a, (i, &e)| a | (e as u128) << (64 * i));
            decimal(hi, lo)
        })
        .collect()
}

/// Each column's nonzero values as barycentric terms: the distinct points
/// (w_m^i, and whether m is 64) as slots, and (c_i, slot, column).
pub fn barycentric(cols: &[Vec<Fp>]) -> (Vec<String>, Vec<(u64, usize, usize)>) {
    let (mut slots, mut terms) = (Vec::<(u64, bool)>::new(), Vec::new());
    for (c, col) in cols.iter().enumerate() {
        let m = col.len();
        assert!(m == 32 || m == 64, "periods 32 and 64 only");
        let w = Fp::root_of_unity(m.trailing_zeros());
        let inv_m = Fp::new(m as u64).inv();
        for (i, v) in col.iter().enumerate().filter(|(_, v)| **v != Fp::ZERO) {
            let pt = (w.pow(i as u64).value(), m == 64);
            let k = slots.iter().position(|s| *s == pt).unwrap_or_else(|| {
                slots.push(pt);
                slots.len() - 1
            });
            terms.push(((*v * w.pow(i as u64) * inv_m).value(), k, c));
        }
    }
    let slots = slots
        .iter()
        .map(|&(p, b)| (p as u128 | (b as u128) << 64).to_string())
        .collect();
    (slots, terms)
}

pub fn pack_terms(t: &[(u64, usize, usize)]) -> Vec<String> {
    t.chunks(3)
        .map(|c| {
            let e = |&(v, k, col): &(u64, usize, usize)| {
                v as u128 | (k as u128) << 64 | (col as u128) << 72
            };
            let x: Vec<u128> = c.iter().map(e).collect();
            let (a, b, d) = (x[0], *x.get(1).unwrap_or(&0), *x.get(2).unwrap_or(&0));
            // a at bit 0, b at bit 80, d at bit 160, as (hi, lo) halves.
            let lo = a | (b << 80);
            let hi = (b >> 48) | (d << 32);
            decimal(hi, lo)
        })
        .collect()
}

pub fn array(name: &str, ty: &str, v: &[String]) -> String {
    format!(
        "{name}: constant({ty}[{}]) = [\n    {},\n]\n",
        v.len(),
        v.join(",\n    ")
    )
}
