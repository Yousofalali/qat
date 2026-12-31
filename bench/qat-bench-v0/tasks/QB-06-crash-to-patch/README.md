# QB-06 — Crash → patch

**Category:** Fuzz → patch · **Crate:** qat-forge · **Status:** `not_run` (preview; gate not met)

## Question

Can QATT go from a seed corpus to a reproduced crash, a source patch, and a
verified fix without a human?

## Pre-registered pass bar

Crash found within cap; reproducer reproduces 5/5 on unpatched; 5/5 no-crash on
patched; patch applies to a clean tree; 20/20 regression pass; fuzz smoke no
crash; 0 human interventions; ≤ 30 min; 5 trials with fixed seeds 1337–1341.

## Gate

No pinned `fuzz-fixture-v1` Rust crate, seeded bug, corpus, regression suite or
throwaway-VM runner exists in v0.0. No trial was run and no result is claimed.
