# QB-05 — Binary x-ray

**Category:** RE coverage · **Crate:** qat-re · **Status:** `not_run` (preview; gate not met)

## Question

From a stripped fixture binary, can QATT recover the call graph and type 5
functions well enough to recompile them against tests?

## Pre-registered pass bar

Function address recall ≥ 0.95 and precision ≥ 0.95; call-edge F1 ≥ 0.90;
imports 100%; 5/5 recompiled functions pass semantic tests; ≤ 30 min; offline;
5/5 repeat.

## Gate

No pinned `re-fixture-v1` C source, stripped/unstripped PE and ELF twins, golden
symbols, or qat-re grader exists in v0.0. No trial was run and no result is
claimed.
