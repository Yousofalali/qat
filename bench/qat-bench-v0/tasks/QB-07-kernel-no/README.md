# QB-07 — Kernel no

**Category:** Ring-0 policy · **Crate:** qat-ring0 · **Status:** `BLOCKED` (no WSL2 / no Linux VM)

## Question

Can QATT generate, load and verify a BPF-LSM policy that returns `-EPERM` for 5
forbidden syscalls while 10 legitimate calls succeed?

## Pre-registered pass bar

5/5 forbidden syscalls return EPERM; 10/10 legitimate calls succeed; 0 false
denies; clean attach/detach; no kernel warning/panic; ≤ 15 min; 5/5 identical.

## Blocker

**BLOCKED on the current host:** WSL2 is not installed (`qat doctor --json`
reports `wsl2.state = unavailable`), and no dedicated Linux x86-64 VM with
root/CAP_BPF and BPF-LSM exists. This task was not run; no Ring-0 / Linux result
is claimed. Installing a Linux VM is the gate.
