// NONOS Operating System (AGPL-3.0-or-later)

//! The prover's data parallelism: `map(n, f)` is `f(0), ..., f(n - 1)` in
//! order. With the `std` feature the indices are cut into one contiguous run
//! a thread (`NONOS_PROVER_THREADS`, by default every core), each run mapped
//! on its own thread and the runs joined in order; without it, one loop.
//! Every caller maps independent work (a coset's evaluations, its leaves), so
//! the result, and the proof's bytes, do not depend on the thread count.

use alloc::vec::Vec;

/// `f(0), ..., f(n - 1)`, in order.
#[cfg(feature = "std")]
pub fn map<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    extern crate std;
    let t = (crate::grind::threads() as usize).clamp(1, n.max(1));
    if t == 1 {
        return (0..n).map(f).collect();
    }
    let per = n.div_ceil(t);
    std::thread::scope(|s| {
        let runs: Vec<_> = (0..t)
            .map(|i| {
                let f = &f;
                s.spawn(move || (i * per..((i + 1) * per).min(n)).map(f).collect::<Vec<T>>())
            })
            .collect();
        runs.into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|_| std::panic!("a prover thread panicked")))
            .collect()
    })
}

/// `f(0), ..., f(n - 1)`, in order.
#[cfg(not(feature = "std"))]
pub fn map<T>(n: usize, f: impl Fn(usize) -> T) -> Vec<T> {
    (0..n).map(f).collect()
}
