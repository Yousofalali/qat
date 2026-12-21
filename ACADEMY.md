# QAT Academy — learn evidence-first security on a real cockpit

> **Status:** curriculum outline + lab track. No enrollment, no certificate, no institutional partnership is claimed.
> QAT Academy is an **open learning path** for universities, bootcamps, CTF teams and self-learners in Jordan and worldwide — built around the QAT tool you can run today.

**قَطّ** means *the decisive cut*. The Academy teaches the discipline behind the tool: **bound the work, record the evidence, prove what happened.**

## Who it is for

- Computer-science and cybersecurity students in Jordan and the MENA region (Arabic + English)
- University labs, CTF teams and student security clubs
- Security researchers who want reproducible evidence for their reports
- Sponsors who want to fund practical, open, verifiable security education

> The labs below use only the local QAT CLI/HUD, synthetic or explicitly authorised targets, and loopback traffic. **Never test a system you do not own or have written permission to test.**

## Learning track (6 modules, ~12–16 hours)

| # | Module | You will be able to | Lab | Evidence you produce |
|---|---|---|---|---|
| 1 | **The flight envelope** | Explain default-deny; mint, inspect, revoke a capability token; read a scope decision | `qat scope mint --cidr 127.0.0.1/32 --domain localhost --ttl 1h --operation recon` → `qat scope check ...` (ALLOW + DENY) | A token id + the ALLOW/DENY transcript |
| 2 | **The black box** | Append `observed` vs `inferred` records, link parents, verify the Merkle-DAG | `qat ledger append ... --evidence observed/inferred`, `qat ledger verify` | A verified chain + head hash |
| 3 | **Time travel** | Replay state at a record/timestamp; explain deterministic checkout | `qat replay` (head), `qat replay <merkle-prefix-or-RFC3339-timestamp>` | A replay transcript |
| 4 | **The proof** | Export a Sijill `.qat-proof`, verify it offline, tamper a covered byte and see verification fail naming the record | `qat replay --proof demo.qat-proof` → `qat proof verify demo.qat-proof` → tamper → verify fails (`"ok": false` + the record position/sequence in the error) | A proof file + the pass/fail pair |
| 5 | **The cockpit** | Navigate the HUD: relief, filaments, Sijill scrubber, kill switch (Esc ×2) | launch `qat` / `qat ui` | Screenshot + a signed proof |
| 6 | **The bench** | Read QAT Bench v0 claims; run `python -m qat_bench verify`; separate measured from claimed | `python -m qat_bench verify <run>`; `python -m qat_bench claims check` | A verify log and a one-page claim audit |

**Capstone:** reproduce the 90-second evidence tour from [docs/DEMO.md](docs/DEMO.md) on your machine, write a one-page lab report that separates **observed** from **inferred**, and publish it with the `.qat-proof` hash. The best reports become community examples.

**Four-session outline:** **S1** = modules 1–2 (flight envelope + black box) · **S2** = modules 3–4 (time travel + proof) · **S3** = module 5 (the cockpit) · **S4** = module 6 + capstone (the bench + report).

## Wargame: "Jordan Subsea-to-Kernel" — **not built in v1.0.0**

> **`qat arena` is NOT BUILT in v1.0.0** and is not available in this release. The scenario below is the design for a future **simulation-only** lab, not a shipped feature. Until it exists, the same storyline is reproducible with the CLI tour in [docs/DEMO.md](docs/DEMO.md).

A zero-setup, 60-second **simulation** inside QAT (no real network, no real targets): a synthetic intrusion tries to cross from the subsea route into the host; the Relief turns crimson at the landing; a Decepticon-style decoy is hit; a typed-C diff is shown; a scope check denies an out-of-scope step; a block rule is recorded; a `.qat-proof` is signed. Students predict, then verify, each step in the Sijill scrubber.

> `qat arena` is a **simulation** and is labelled `simulation` in output and docs. It does not claim real-world attribution, live telemetry or kernel enforcement.

## For universities & student clubs

- **Bring it to a class:** use the six modules as a 1–2 week practical unit; no licence fee for the Apache-2.0 core.
- **Run a workshop:** the 90-second CLI tour + QAT Bench verification is a 45-minute lab.
- **Speak / mentor:** we welcome guest sessions from sponsors, practitioners and researchers.
- **Contribute a lab:** PR a lab card (objective, 5–10 lines, expected evidence, threat-model notes) in `docs/`.

**Jordan tracks (in design, not yet formal partnerships):** Hashemite University (HTU), Crown Prince Foundation and similar programmes can adopt the open curriculum; any use of an institution's name requires their written confirmation. We do not claim endorsement.

## How to start

1. Read [docs/QUICKSTART.md](docs/QUICKSTART.md).
2. Run the [docs/DEMO.md](docs/DEMO.md) lab and save your proof.
3. Join the [FAQ](docs/FAQ.md)/issues with your lab report.
4. Want to sponsor labs, hardware (NPU/iGPU), or a fellowship track? See [SPONSORS.md](SPONSORS.md).

**Contact:** [hello@steadywrk.app](mailto:hello@steadywrk.app) · [Yousof Al-Ali Al-Malkawi](https://steadywrk.app/yousof)
