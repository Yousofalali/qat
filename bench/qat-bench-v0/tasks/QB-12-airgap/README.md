# QB-12 — Air-gap

**Category:** Offline / sovereign · **Crate:** qat-router + core · **Status:** `not_run` (preview; gate not met)

## Question

With networking off and no API key, do the core operations work and is there
zero outbound traffic?

## Pre-registered pass bar

0 outbound connections; 6/6 core ops pass (ledger, scope, embed, anomaly, wasm,
doctor); absent models produce explicit errors, not invented output; `qat
doctor` reports the local route and missing models truthfully; ≤ 15 min.

## Gate

No air-gapped VM snapshot, packet capture or pinned offline release installer
exists in v0.0. No trial was run and no result is claimed.
