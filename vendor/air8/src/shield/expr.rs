// NONOS Operating System (AGPL-3.0-or-later)

//! Row rules as expressions over a two-row window: constants, cells of the
//! current row and of the next, sums, differences and products. A rule holds
//! where its expression vanishes. Expressions compare by structure, so the
//! same rule at many rows becomes one row set.

use alloc::boxed::Box;
use stark8::field::Field;
use stark8::Fp;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum E {
    /// A field constant, canonical.
    C(u64),
    /// A cell of the current row.
    Cur(usize),
    /// A cell of the next row.
    Next(usize),
    Add(Box<E>, Box<E>),
    Sub(Box<E>, Box<E>),
    Mul(Box<E>, Box<E>),
}

impl E {
    pub fn c(v: Fp) -> E {
        E::C(v.value())
    }

    pub fn plus(self, o: E) -> E {
        E::Add(Box::new(self), Box::new(o))
    }

    pub fn minus(self, o: E) -> E {
        E::Sub(Box::new(self), Box::new(o))
    }

    pub fn times(self, o: E) -> E {
        E::Mul(Box::new(self), Box::new(o))
    }

    /// `a + s (b - a)`: a when the selector s is 0, b when it is 1.
    pub fn select(s: E, a: E, b: E) -> E {
        a.clone().plus(s.times(b.minus(a)))
    }

    /// The degree in the trace's cells.
    pub fn degree(&self) -> usize {
        match self {
            E::C(_) => 0,
            E::Cur(_) | E::Next(_) => 1,
            E::Add(a, b) | E::Sub(a, b) => a.degree().max(b.degree()),
            E::Mul(a, b) => a.degree() + b.degree(),
        }
    }

    /// The same expression with every constant passed through `f`.
    pub fn map_consts(&self, f: &dyn Fn(u64) -> u64) -> E {
        match self {
            E::C(v) => E::C(f(*v)),
            E::Cur(i) => E::Cur(*i),
            E::Next(i) => E::Next(*i),
            E::Add(a, b) => E::Add(Box::new(a.map_consts(f)), Box::new(b.map_consts(f))),
            E::Sub(a, b) => E::Sub(Box::new(a.map_consts(f)), Box::new(b.map_consts(f))),
            E::Mul(a, b) => E::Mul(Box::new(a.map_consts(f)), Box::new(b.map_consts(f))),
        }
    }

    pub fn eval<F: Field>(&self, cur: &[F], next: &[F]) -> F {
        match self {
            E::C(v) => F::from(Fp::new(*v)),
            E::Cur(i) => cur[*i],
            E::Next(i) => next[*i],
            E::Add(a, b) => a.eval(cur, next) + b.eval(cur, next),
            E::Sub(a, b) => a.eval(cur, next) - b.eval(cur, next),
            E::Mul(a, b) => a.eval(cur, next) * b.eval(cur, next),
        }
    }
}

/// Rules gathered by row: each distinct expression with the rows it holds
/// on, and the distinct row sets they use.
#[derive(Default, Clone, Debug)]
pub struct Rules {
    pub rules: alloc::vec::Vec<(E, alloc::vec::Vec<usize>)>,
}

impl Rules {
    /// Require `e` to vanish on the window at `row`.
    pub fn at(&mut self, row: usize, e: E) {
        match self.rules.iter_mut().find(|(x, _)| *x == e) {
            Some((_, rows)) if !rows.contains(&row) => rows.push(row),
            Some(_) => {}
            None => self.rules.push((e, alloc::vec![row])),
        }
    }

    /// The distinct row sets, and for each rule the index of its set.
    pub fn sets(
        &self,
    ) -> (
        alloc::vec::Vec<alloc::vec::Vec<usize>>,
        alloc::vec::Vec<usize>,
    ) {
        let mut sets: alloc::vec::Vec<alloc::vec::Vec<usize>> = alloc::vec::Vec::new();
        let mut idx = alloc::vec::Vec::with_capacity(self.rules.len());
        for (_, rows) in &self.rules {
            let mut r = rows.clone();
            r.sort_unstable();
            match sets.iter().position(|s| *s == r) {
                Some(k) => idx.push(k),
                None => {
                    idx.push(sets.len());
                    sets.push(r);
                }
            }
        }
        (sets, idx)
    }
}
