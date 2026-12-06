# Withdrawals: the default flow

A withdrawal from the shielded pool is public: its amount, asset, recipient and time are on
chain. A withdrawal that matches one of the owner's own deposits in amount or timing links the
two, and undoes the privacy the pool gave. So the wallet acts on that by default, and the owner
can skip it only on purpose.

## The assessment

Before a withdrawal is proved, `core/src/v3/linkage.rs` checks it against the owner's deposits
in the same asset:

| Flag | Raised when |
|---|---|
| Amount | the withdrawal is within 1% of a deposit's amount |
| Timing | a deposit was made in the last 24 hours |

It also gives the anonymity set: the transfers the pool has settled since that deposit (or the
newest deposit in the asset when none matches), which is how many others the withdrawal hides
among.

## The default when a flag is raised

1. The amount is split into common amounts: 1, 2 or 5 times a power of ten, largest first.
   What is left below the smallest common amount stays in the pool.
2. Each part is withdrawn after its own random delay, drawn uniformly from one hour to one day
   by the platform's generator.
3. The screen shows the parts, their times and the anonymity set.

## The override

The owner can withdraw at once, as one amount, only with an explicit tap on a screen that names
the flag and the anonymity set. There is no setting that turns the default off for later
withdrawals: each one is assessed and each override is a separate tap.

## Status

The assessment, the split and the delay are built and tested
(`core/src/v3/linkage_test.rs`). The screen and the scheduling of delayed parts come with the
v3 wallet flow. The design is NON-OS/L1-Shield `docs/v4/speeds-and-recovery.md`.
