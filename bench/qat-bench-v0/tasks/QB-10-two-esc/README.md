# QB-10 — Two Esc

**Category:** HUD / safety · **Crate:** qat-hud + qat-cybernetics · **Status:** `not_run` (preview; gate not met)

## Question

In a live session with 8 active workers, do two Esc presses halt everything
within 1 s and leave a signed ledger record?

## Pre-registered pass bar

8/8 stopped; ≤ 1.0 s from second keydown to last ack; 0 heartbeat events after
the stop marker; signed `kill_switch` ledger event; HUD shows halted; clean
restart; 5/5 runs.

## Gate

No interactive HUD build, trusted low-level input path, 8-worker harness or
kill-switch ledger event exists in v0.0. No trial was run and no result is
claimed.
