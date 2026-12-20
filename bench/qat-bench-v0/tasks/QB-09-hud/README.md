# QB-09 — Tactical HUD at speed

**Category:** HUD · **Crate:** qat-hud + app · **Status:** `not_run` (preview; gate not met)

## Question

Does the 5-view HUD start fast, stay complete, travel through time accurately
and render at 60 FPS on a named reference host?

## Pre-registered pass bar

Cold start ≤ 5 s; 1000/1000 events accounted; 5/5 anchors exact; all 5 views
render with non-empty content; P95 frame time ≤ 16.7 ms and P99 ≤ 33 ms on the
reference host; 5/5 crash-free.

## Gate

No Flutter release HUD build, 10,000-node fixture ledger, 1,000-event replay or
frame-time instrumentation exists in v0.0. No trial was run and no result is
claimed.
