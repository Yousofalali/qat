# RESUME — QAT / QATT (read this first if you are a fresh session)

_Written 2026-12-20 17:00 Asia/Amman by the orchestrator; keep it current._

## What this is

**PROJECT QAT (قَطّ)** — a sovereign, distributed, cryptographically attested, self-evolving cybernetics OS.
Being built in `C:\Users\example\Desktop\QATT\qat` (Rust workspace + planned Flutter HUD) by a live DSH session,
orchestrated and audited by a second DSH Desktop session.

- Goal (full campaign text): `.state/orchestrator/reference/QATT_GOAL.md`
- State machine: `.state/WAVE_STATE.json`, `.state/SOURCE_MAP.json`, `.state/WAVE_<N>_HANDOFF.md`
- Orchestrator channel: `.state/orchestrator/` (directive, research, adoption matrix, growth, strategy, licence)
- GitHub (private for now): https://github.com/Yousofalali/qat — `origin` main
- Working orchestration assets: `C:\Users\example\Documents\deepseek-harness\default-workspace\qatt-orchestrator\`
  (mirrored into `.state/orchestrator/` every checkpoint)

## Live sessions / services

- QATT build session id: `session-22b369cb-d79a-4c2e-9fda-c9d3d9b6168b`
  (cwd `C:\Users\example\Desktop\QATT`; DSH `web` profile on `http://127.0.0.1:3080`; `--no-open --port 3080`
  started from `C:\Users\example\Desktop\QATT`; its tokenized URL is printed at startup, token changes each boot).
- Orchestrator session: the DSH Desktop GUI at `http://127.0.0.1:39711` (session id in runtime context; root agent
  `lead`, cwd `default-workspace`).
- Session logs (zstd jsonl): `C:\Users\example\.dsh\sessions\--C-Users-example-Desktop-QATT--\<session-id>\session.v4.jsonl.zstd`
  (decompress with Node `zlib.zstdDecompressSync` — Node here: `C:\Users\example\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe`).
- DSH CLI wrapper: `C:\Users\example\deepseek harness\resources\runtime\cli\bin\dsh.cmd`
- DSH home: `C:\Users\example\.dsh`; web profile: `~/.dsh/profiles/web`; desktop profile: `~/.dsh/profiles/desktop`.

## How to resume after a break / usage cut

1. `cd C:\Users\example\Desktop\QATT\qat && git pull` (or `git fetch origin && git status`).
2. Read, in order: `RESUME.md` → `.state/WAVE_STATE.json` → latest `.state/WAVE_*_HANDOFF.md` →
   `.state/orchestrator/ORCHESTRATOR_DIRECTIVE.md` → `.state/orchestrator/ADOPTION_MATRIX.md` →
   `.state/orchestrator/MASTERPLAN_100X.md`.
3. Check whether a QATT DSH instance is up on :3080 (`Get-NetTCPConnection -LocalPort 3080`); if not, start it:
   `cmd.exe /c ""C:\Users\example\deepseek harness\resources\runtime\cli\bin\dsh.cmd" web --no-open --port 3080"`
   with workdir `C:\Users\example\Desktop\QATT`. The startup line prints the fresh tokenized URL.
4. Read the last ~50 events of the QATT session log to see where the agent stopped.
5. To steer it: `POST http://127.0.0.1:3080/api/session/prompt` (cookie from the tokenized URL) with
   `{"type":"client-request","rpcId":"<uuid>","method":"session/prompt","payload":{"args":{"request":{"requestId":"<uuid>","sessionId":"session-22b369cb-d79a-4c2e-9fda-c9d3d9b6168b","mode":"steer","content":[{"type":"text","text":"..."}],"clientTimeZone":"Asia/Amman"}}}}`
   (`mode` = `steer` for next input opportunity, `queue` for after the turn). This is the working orchestrator bridge.
6. Re-arm the checkpoint loop if it is not running (it must stay in a managed background job):
   `powershell -NoProfile -File C:\Users\example\Desktop\QATT\qat\.state\checkpoint-loop.ps1`
7. Work the `NEXT` section of the orchestrator directorate; update state; push.

## Checkpointing / realtime persistence

- GitHub repo `origin` = `https://github.com/Yousofalali/qat` (currently **private**; flip public only after the licence/provenance + secret audit at launch: `gh repo edit Yousofalali/qat --visibility public --accept-visibility-change-consequences`).
- A background checkpoint loop (`.state/checkpoint-loop.ps1`, job started via the orchestrator) runs every ~40 s:
  mirrors ALL of `qatt-orchestrator\**` (docs + growth assets + tools) into `.state\orchestrator\`, `git add -A`, commits `checkpoint <time>`, pushes `origin main`.
- Ignored on purpose: `/target/`, `**/build/`, `**/.dart_tool/`, `.state/build/`, `*.db*`, logs, node_modules, venvs.
- Never commit: `raw/`, `packed/`, `*.zip` (the 23 upstream repositories — separate licences; not ours to redistribute).
- Manual checkpoint: `git -C C:\Users\example\Desktop\QATT\qat add -A; git -C ... commit -m "..."; git -C ... push`.
- Do not put secrets in the repo (`DEEPSEEK_API_KEY`, tokens). Check before flipping public.

## If the :3080 launch token stops working (401 "Connect to this Host")

The launch token is random per host process (not persisted). The orchestrator hit this at 17:27 on 2026-12-20 and fixed it by restarting the host:

1. Kill the `:3080` listener (old `dsh web` job), then relaunch from `C:\Users\example\Desktop\QATT`:
   `cmd.exe /c ""C:\Users\example\deepseek harness\resources\runtime\cli\bin\dsh.cmd" web --no-open --port 3080"`
2. Read the startup line `dsh web: http://127.0.0.1:3080/?token=...`; save the token in `%TEMP%\qatt_web_token.txt` (NEVER in the repo).
3. Resume: `python .state\orchestrator\tools\steer.py --probe` (reads `%TEMP%\qatt_web_token.txt`), then send a resume prompt
   (`python .state\orchestrator\tools\steer.py --file .state\orchestrator\SERVER_RESTART_17_33.md --mode queue`).
   The session resumes cold from durable state as turn N+1; the goal state persists.
4. Restart kills in-flight tool jobs. Note it in `.state/orchestrator/SERVER_RESTART_<time>.md` and re-check `.state/` + git.

## Non-negotiable facts

- **WSL2 is NOT installed.** Linux/Ring0 runtime verification is UNVERIFIED unless a Linux host exists; code must be
  `#[cfg(target_os = "linux")]`-gated; never claim a Linux gate passed on this machine.
- **Licences (P0):** 7 AGPL + 1 GPL (+ open-reverselab GPL subtree) + 1 PolyForm-NC (aegis-core) → a permissive
  release requires clean-room reimplementation; see `.state/orchestrator/LICENSE_AND_PROVENANCE.md`.
  Do not publish a permissive LICENSE badge over copyleft/NC code.
- **Claims:** no "#1" claim without a measured, dated, reproducible command + raw evidence; see
  `qatt-orchestrator\standards\STANDARDS_BENCHMARKS.md`.
- **Open-source intent:** user wants QATT open source for Jordanians, internationals, everyone; viral README + indexing;
  boost `steadywrk.app/yousof`; get cited by frontier labs; make Yousof Almalkawi undeniable.

## Current phase at time of writing

- Wave 0 in progress / Wave 1 code landing: qat-core, qat-ledger, qat-scope, qat-mesh, qat-router etc. in `crates/`;
  triage notes in `.state/triage/`; 4 triage subagents done-ish; more waves (engines, RSI, Flutter HUD, release) pending.
- Orchestrator: 8 research subagents (11 seed repos, standards/bench, launch, bleeding-edge, growth, authority, wedge).
- Immediate next: verify Wave 1 gate, send ADOPTION_MATRIX steer, fix licence approach, start benchmark/whitepaper,
  build discoverability assets, then checkpoint & repeat.

## NEXT (ordered)

1. Read `.state/orchestrator/ADOPTION_MATRIX.md` (when present) → steer QATT to adopt/reject.
2. Push licence P0 steer: clean-room provenance table + choose release licence.
3. Get `cargo check --workspace` / `cargo test -p qat-core` evidence; record in WAVE_STATE.
4. Run QAT Bench v0 (from STANDARDS_BENCHMARKS.md) on the built artifact and publish raw evidence.
5. Assemble README/llms.txt/schema/launch kit; prep steadywrk `/yousof` QATT additions.
6. Flip repo public only after audit; launch.
