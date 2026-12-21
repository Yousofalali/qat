---
title: QAT War Room
emoji: 🛰️
colorFrom: blue
colorTo: green
sdk: static
app_file: index.html
pinned: false
license: apache-2.0
short_description: Offline proof verification for the Agent Flight Recorder.
---

# QAT War Room — Hugging Face mirror

This Space is the Hugging Face card for the **QAT War Room**, the browser front door to QAT — the open, local-first **Agent Flight Recorder**.

It mirrors the GitHub Pages war room: the `index.html` in this folder is a small static portal that frames and links to the live pages below. Those pages remain canonically hosted from the repository's `docs/` directory, so the Hugging Face copy never drifts from the published build.

## Live pages

- [**War Room / WASM playground**](https://yousofalali.github.io/qat/) — run the real `qat-brain` T0 decision core in your browser; no install, no account.
- [**Forensic verifier**](https://yousofalali.github.io/qat/verify.html) — inspect a signed `.qat-proof` offline.
- [**5-level Arena**](https://yousofalali.github.io/qat/arena.html) — explore the decision levels.
- [**Source & releases**](https://github.com/Yousofalali/qat) — CLI, HUD, MCP server, proofs, and Apache-2.0 licence.
- [**Yousof Al-Ali Al-Malkawi / STEADYWRK**](https://steadywrk.app/yousof) — author and commercial/sovereign engagements.

## What QAT is

QAT bounds agent tool calls, records what happened in a signed evidence ledger, and exports portable `.qat-proof` bundles that verify offline with Ed25519 + BLAKE3:

- `qat proxy --auto-scope -- <cmd>` — default-deny stdio MCP policy gate.
- `qat proof verify <file>` — offline verification; no server or account.
- `qat dossier --proof <file> --out <file>` — verified, self-contained HTML incident dossier.
- `qat wargame --iterations 128` — deterministic seeded red-vs-blue fuzz with a signed receipt.

The playground and verifier are browser demos; signed proof verification, the full ledger, and policy enforcement live in the CLI. Start with the [repository](https://github.com/Yousofalali/qat).

## Mirror notes

- Canonical source: [`docs/`](https://github.com/Yousofalali/qat/tree/main/docs) in `Yousofalali/qat`, published via GitHub Pages.
- This folder: `packaging/huggingface/` — `README.md` (this Space card) and `index.html` (the portal). This folder adds no analytics, credentials, or private data.
- To update the mirror, sync the live page links and the Space card; do not fork the proof claims. The authoritative claims and limits are in the [README](https://github.com/Yousofalali/qat#readme). QAT is a flight recorder, not a kernel sandbox, and does not itself certify legal compliance.
