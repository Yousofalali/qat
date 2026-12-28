# Linux kernel confinement runtime evidence — 2026-12-28

**Verdict:** the real Linux backends ran and passed on an Ubuntu 24.04 kernel, not a type-check or mock.

- **Workflow run:** `https://github.com/Yousofalali/qat/actions/runs/52232898293` (commit `5a4f03987902d329469a004f3f1dd0e5f129134f`)
- **Runner kernel:** `Linux 7.0.0-1018-aws #19~24.04.1-Ubuntu SMP PREEMPT x86_64`
- **Active LSMs:** `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`
- **BTF:** present
- **cgroup:** `cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot`
- **Raw artifact copy:** [`docs/release-evidence/linux-sandbox-5a4f039/`](release-evidence/linux-sandbox-5a4f039/)
- **Artifact sha256:** `linux-confinement.log` `f3de3f2c5740a7d6ad613fcb8cb6a86a3532a0fab5471565b396b23d7663d76d`; `bpf-backend.log` `53f5fe589cb5177511eb0b6d51ff62c54edbf204debd7548c70474c3367b0d29`

## Results

| Backend | Command | Result | Evidence |
|---|---|---|---|
| Landlock + seccomp (unprivileged) | `QAT_SANDBOX_REQUIRE=1 cargo test -p qat-sandbox --test linux_confinement --locked -- --nocapture --test-threads=1 --skip privileged_backend_denies_outside_connect_and_reports_it` | **5 passed, 0 failed, 1 filtered** | `linux-confinement.log`: file/process confinement, TCP bind/connect denial without scope, QAT home/proc/UDP hiding, required-confinement fail-closed |
| Landlock + seccomp + cgroup-scoped BPF-LSM (root) | `sudo -E env ... QAT_SANDBOX_REQUIRE=1 cargo test -p qat-sandbox --test linux_confinement --locked -- privileged_backend_denies_outside_connect_and_reports_it --nocapture --test-threads=1` | **1 passed, 0 failed** | `bpf-backend.log`: BPF LSM program attach + cgroup connect4 filter; outside read/connect denied and reported, loopback allowed and reported, host unaffected, relative program allowed |

The first CI attempt (`52232612353`) failed only because all tests including the root-requiring BPF test were run as `uid=1001`; its log is retained in the run history as evidence of the failure and the workflow was corrected to run the BPF test under `sudo` with an explicit cgroup-writable check.

## What this proves — and does not

- Proves that on this Linux kernel the `qat-sandbox` Landlock ABI negotiation, seccomp filter/supervisor and privileged cgroup/BPF-LSM programs actually install and enforce the tested operations.
- Does **not** prove the Windows AppContainer backend; Windows evidence is separate in `cargo test -p qat-aegis` / `cargo test -p qat-sandbox` on Windows, which measures the AppContainer SID inside signed receipts.
- Does **not** prove a hardened hostile-kernel threat model, a remote attestation of the runner, or full syscall/network completeness. Kernel self-report, CI runner trust, and the known limitations in `docs/SANDBOX.md` remain.
- BPF-LSM worked here because the runner kernel exposed `bpf` in the active LSM list, BTF, and a writable cgroup2 root. A kernel lacking those will honestly skip the privileged test; it is never counted as a pass.

Reproduce locally on Linux with root or the required BPF capabilities; see `.github/workflows/linux-sandbox.yml`.
