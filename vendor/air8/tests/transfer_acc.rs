// NONOS Operating System (AGPL-3.0-or-later)
//! The position a nullifier absorbs is the path's: from the path's last
//! level to the row the nullifier reads it, the accumulator cannot change.
//! For each lane and each row r of that window, raising the accumulator
//! from r through the reading row breaks some constraint of the trace.

use air8::shield::air::TransferAir;
use air8::shield::layout::{input_row, ACC, DEPTH, NF_BLOCK, PATH_BLOCK};
use air8::shield::trace::trace;
use stark8::air::Air;
use stark8::Fp;

/// Whether every transition and row constraint holds on the real rows.
fn holds(air: &TransferAir, t: &[Vec<Fp>]) -> bool {
    let (per, sets, which) = (air.periodic(), air.row_sets(), air.row_constraints());
    let mut out = vec![Fp::ZERO; air.constraints()];
    let mut rows = vec![Fp::ZERO; which.len()];
    let real = (1 << air.log_rows()) - 2 * 20 - 3;
    for i in 0..real {
        let cur: Vec<Fp> = t.iter().map(|c| c[i]).collect();
        let nxt: Vec<Fp> = t.iter().map(|c| c[i + 1]).collect();
        let pv: Vec<Fp> = per.iter().map(|c| c[i % c.len()]).collect();
        air.eval(&cur, &nxt, &pv, &mut out);
        air.eval_rows(&cur, &nxt, &pv, &mut rows);
        let row_ok = rows
            .iter()
            .zip(&which)
            .all(|(v, &s)| *v == Fp::ZERO || !sets[s].contains(&i));
        if out.iter().any(|v| *v != Fp::ZERO) || !row_ok {
            return false;
        }
    }
    true
}

#[test]
fn the_position_is_held_from_the_last_level_to_the_nullifier() {
    let w = air8::shield::fixture::example();
    let air = TransferAir::new(&w.words()).unwrap();
    let honest = trace(&w);
    assert!(holds(&air, &honest));
    // The last level's input row is set by the load row before it; the
    // nullifier's last absorption reads the accumulator on the load row
    // before block NF_BLOCK + 2.
    let first = input_row(PATH_BLOCK + DEPTH - 1);
    let read = input_row(NF_BLOCK + 2) - 1;
    for lane in 0..2 {
        for r in first..=read {
            let mut t = honest.clone();
            for v in &mut t[ACC[lane]][r..=read] {
                *v = *v + Fp::ONE;
            }
            assert!(!holds(&air, &t), "lane {lane} row {r}");
        }
    }
}
