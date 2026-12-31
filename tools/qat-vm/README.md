# qat-vm — real QEMU guest proof, network namespace probe, overlay rollback, signed receipt

`tools/qat-vm/` runs a real Alpine Linux guest in QEMU on this Windows host, logs in over a
TCP serial console, executes a guest-side Linux network-namespace probe, proves qcow2 overlay
rollback with a second boot, and writes a canonical-JSON `qat-vm.receipt/1` signed with Ed25519.

It is a runnable local proof for one QEMU guest. It is **not** a host-wide sandbox, not a
hardened security boundary, not remote/hardware attestation, and not a claim that the Windows
host itself runs inside a VM.

## Verified locally (real execution, not a fixture)

Authoritative evidence in this directory: [`evidence/receipt.json`](evidence/receipt.json),
[`evidence/serial_summary.txt`](evidence/serial_summary.txt), and
[`evidence/qat-vm-public.pem`](evidence/qat-vm-public.pem).

| Item | Verified value |
|---|---|
| Host | Windows 11 (`Windows-11-10.0.26300-SP0`, AMD64), Python 3.12.10, Node v26.15.1 |
| QEMU | QEMU 11.2.0 (`qemu-system-x86_64` + `qemu-img`), installed with `winget install --id SoftwareFreedomConservancy.QEMU -e` |
| Guest image | Alpine Linux virt live ISO 3.20.9, 63,963,136 bytes, SHA-256 `0cc777ecd9220aca7fa8b91a8de73cd99ce2553329bf990abd19efd2c5c93508` (matches pinned value) |
| Primary run | `qatvm-20261228T054553Z-036f3c8c`, 2026-12-28T05:45:53Z, 18.47 s total |
| Accelerator | `-accel whpx`, variant `whpx-default`; guest `dmesg`: `Hypervisor detected: Microsoft Hyper-V` |
| Guest kernel | `Linux localhost 6.6.121-0-virt #1-Alpine SMP PREEMPT_DYNAMIC 2026-01-27 02:39:54 x86_64 Linux`, Alpine 3.20.9 |
| Guest probe | **PASS** — inside `unshare -n`: interfaces `lo` only, `lo` UP, local TCP round-trip `QAT_NETNS_LOOPBACK_OK`, external `1.1.1.1:443` TCP blocked, DNS via `1.1.1.1` blocked. Root namespace comparison: `eth0,lo`, DHCP `ok`, external TCP=1, external DNS=1 |
| Overlay rollback | **PASS** — boot 1 appended `mutation=boot1-in-guest-overlay` to `QATBASE.TXT`; boot 2 from a fresh overlay read only the original baseline; base digest unchanged; both overlays discarded |
| Receipt signature | Ed25519, `key_id` `09d3074bd213881981e26a2797c956ebff4289f95f7b4d6714a8137a6c28d8dc`; verify result **VERIFIED** (`key_source=adjacent-pinned`) |
| TCG fallback run | Also executed locally with `--accel tcg` (see [`evidence/tcg-fallback/`](evidence/tcg-fallback/)); details below |

Exact guest probe output from the primary receipt (this is real serial output, not typed in):

```text
QAT_NETNS_PROBE_BEGIN
probe_version=1
probe_ok=1
probe_error=none
netns_impl=unshare -n (busybox; ip link set lo up)
netns_unshare_rc=0
netns_ifaces=lo
netns_only_lo=1
netns_lo_up=1
netns_routes=none
netns_local_tcp=1
netns_loopback_payload=QAT_NETNS_LOOPBACK_OK
netns_external_tcp_1_1_1_1_443=0
netns_external_dns_example_com=0
root_ifaces=eth0,lo
root_dhcp=ok
root_external_tcp_1_1_1_1_443=1
root_external_dns_example_com=1
root_comparison_available=1
root_external_connectivity=1
QAT_NETNS_PROBE_END
```

Overlay rollback values from the primary receipt:

- Base disk `base.qcow2` (16 MiB qcow2 converted from a pure-Python FAT16 image) SHA-256 before and
  after both boots: `4b573cd323c343bbb8457b1b02e2645071f19fe487c2e3e875e39ff33c3d17bf`.
- Boot 1 overlay `overlay-boot1.qcow2`: SHA-256 before `b818d4e77f09592d6bf3a38792b161a1ab04c327d735b8a920e071026480731b`,
  after guest write `aa59fdeec33dcdef27769c9f4190314204d9b5f4cd6fff86cd74a54c0ea6d0ab`;
  `qemu-img check --output=json` reported `check-errors: 0`; file was deleted (`overlay_discarded: true`).
- Boot 2 overlay `overlay-boot2.qcow2`: newly created from `base.qcow2` with the same initial SHA-256
  `b818d4e7…`; guest read `QATBASE.TXT` and got exactly:

```text
QAT_VM_BASELINE v1
state=original
mutation=none
```

  The mutation line was absent; overlay 2 was also checked and deleted.

Run log excerpt (primary WHPX run):

```text
[qat-vm] guest image: alpine-virt-3.20.9-x86_64.iso sha256=0cc777ec…c93508 (63963136 bytes) verified
[qat-vm] boot 1: root login OK via whpx-default (whpx), 4.4s
[qat-vm] guest kernel: Linux localhost 6.6.121-0-virt #1-Alpine SMP PREEMPT_DYNAMIC 2026-01-27 02:39:54 x86_64 Linux
[qat-vm] guest hypervisor hint: [    0.000000] Hypervisor detected: Microsoft Hyper-V
[qat-vm] guest probe: PASS (rc=0, error=none, ifaces=lo, local_tcp=1, ext_tcp=0, ext_dns=0)
[qat-vm] boot 1 overlay write: visible (mounted=True, clean_unmount=True)
[qat-vm] boot 1 overlay discarded=True check_ok=True base_unchanged=True
[qat-vm] boot 2: starting fresh overlay from the untouched base
[qat-vm] boot 2: root login OK via whpx-default (whpx), 4.65s
[qat-vm] overlay rollback proof: PASS (boot2_saw_original=True, overlay1_changed=True, overlays_discarded=True)
[qat-vm] VERIFIED RUN COMPLETE in 18.47s
```

### TCG fallback run

The same two-boot demo was run with `--accel tcg` (no WHPX) and produced another passing,
signed bundle at [`evidence/tcg-fallback/receipt.json`](evidence/tcg-fallback/receipt.json).
That run (`qatvm-20261228T054614Z-cb692f81`, 2026-12-28T05:46:14Z) used variant
`tcg-thread-multi-cpu-max`, reached root login in 21.41 s and 16.71 s for the two boots
(48.17 s total), reported no hypervisor in guest `dmesg` (pure software emulation), and passed
both the probe and the overlay rollback proof. TCG was slower than WHPX on this host and its
receipt is committed alongside the WHPX one.

## Architecture

```text
Windows 11 host (trusted)
  └─ qat_vm.py  (stdlib Python 3.12 orchestrator)
       ├─ resolves QEMU/qemu-img/Node; verifies pinned Alpine ISO SHA-256
       ├─ builds 16 MiB FAT16 base.raw in Python → qemu-img convert → base.qcow2
       ├─ per boot: qemu-img create -f qcow2 -b base.qcow2 overlay-bootN.qcow2
       ├─ spawns QEMU:
       │    qemu-system-x86_64 -machine q35 -m 1024 -smp 2
       │      -accel whpx  (or -accel tcg,thread=multi -cpu max)
       │      -cdrom alpine-virt-3.20.9-x86_64.iso -boot d   (ISO read-only)
       │      -drive file=<fresh overlay>.qcow2,format=qcow2,if=virtio
       │      -nic user,model=virtio-net-pci                   (SLIRP, no hostfwd)
       │      -display none -monitor none
       │      -serial tcp:127.0.0.1:<ephemeral>,server=on,wait=on
       ├─ marker-based shell runner over the serial socket (root login on live ISO)
       │    ├─ uname / release / dmesg hypervisor hint / sha256 of uploaded probe
       │    ├─ upload guest/netns_probe.sh (base64 heredoc) → sh /tmp/qat_netns_probe.sh
       │    ├─ mount /dev/vda (FAT16) → read baseline → append mutation → sync → umount
       │    └─ poweroff -f; close socket/logs; hash full raw serial stream
       ├─ discard overlay 1; boot 2 with fresh overlay 2; read original baseline
       ├─ qemu-img check + base/overlay SHA-256 + rollback consistency gate
       └─ canonical JSON receipt → Node sign.mjs (Ed25519) → receipt.json
```

### Components

| Path | Role |
|---|---|
| [`qat_vm.py`](qat_vm.py) | Orchestrator, QEMU/serial session, marker runner, FAT16 image builder, probe parser, overlay builder, receipt builder/verifier, CLI |
| [`guest/netns_probe.sh`](guest/netns_probe.sh) | POSIX sh probe run inside Alpine as root. Creates `unshare -n`, brings up `lo` via BusyBox `ip` (or `ifconfig` fallback), runs a real local TCP round-trip, checks `/proc/net/dev` inside the namespace (not `/sys/class/net`, which can keep showing the initial namespace), tests external TCP/DNS, compares root namespace connectivity |
| [`sign.mjs`](sign.mjs) | Zero-dependency Node helper using `node:crypto`: `keygen`, `info`, `sign`, `verify` for Ed25519. Python signs exact canonical bytes; Node never re-serializes JSON |
| [`test_qat_vm.py`](test_qat_vm.py) | 43 unittest cases: canonical JSON, probe parser positives/negatives, SHA-256 enforcement, FAT16 round-trip, real `qemu-img` overlay path, persistent-overlay helper, rollback logic, signing/verification, tamper cases |
| [`evidence/`](evidence/) | Committed WHPX receipt + serial summary + public key; `evidence/tcg-fallback/` has the TCG run |
| `.github/workflows/qat-vm.yml` | In-tree CI workflow (not executed on GitHub from this local branch); local runs above are the proof |

## Commands

Prerequisites on this Windows host: Python 3.12, Node ≥ 18 (Node 26 verified), QEMU 11.2.0.

```powershell
# Already installed on this host for the verified run:
winget install --id SoftwareFreedomConservancy.QEMU -e --accept-package-agreements --accept-source-agreements

# Optional: inspect detected tools and image digest without booting
$env:QAT_VM_CACHE = "D:\SteadyWrk\qat-vm-cache"
python tools/qat-vm/qat_vm.py doctor

# Real two-boot demo (downloads/verifies ISO into the cache if absent; writes signed receipt)
python tools/qat-vm/qat_vm.py run --demo --receipt-out tools/qat-vm/evidence/receipt.json

# Verify signature + SHA-256 bindings + probe/rollback semantics
$env:QAT_VM_CACHE = "D:\SteadyWrk\qat-vm-cache"
python tools/qat-vm/qat_vm.py verify tools/qat-vm/evidence/receipt.json

# Full re-hash including the uncommitted raw serial logs (paths under the cache run directory)
python tools/qat-vm/qat_vm.py verify tools/qat-vm/evidence/receipt.json `
  --serial-log "D:\SteadyWrk\qat-vm-cache\runs\<run_id>\logs\boot1-try1-whpx-default-serial.log" `
  --serial-log-boot2 "D:\SteadyWrk\qat-vm-cache\runs\<run_id>\logs\boot2-try1-whpx-default-serial.log" `
  --image "D:\SteadyWrk\qat-vm-cache\images\alpine-virt-3.20.9-x86_64.iso"

# Force the TCG fallback path (slower; verified locally)
python tools/qat-vm/qat_vm.py run --demo --accel tcg --receipt-out D:\SteadyWrk\qat-vm-cache\tcg-evidence\receipt.json

# Self-test (canonical form, parser, FAT16, rollback logic, Ed25519, tamper cases); no boot
python tools/qat-vm/qat_vm.py --self-test
python tools/qat-vm/qat_vm.py run --demo --self-test   # same self-test via run parser

# Unit tests (QEMU only used for the real qemu-img overlay tests; skipped if absent)
python tools/qat-vm/test_qat_vm.py -v
```

`run --demo` options: `--qemu PATH`, `--image PATH` (still digest-verified), `--cache-dir DIR`,
`--key-dir DIR`, `--boot-timeout SECONDS`, `--receipt-out PATH`, `--public-key-out PATH`,
`--accel auto|whpx|tcg` (default `auto`: WHPX candidates first, then TCG candidates),
`--keep-overlay`, `--rollback`.

### Optional persistent overlay lifecycle

By default both boots use throwaway overlays and delete them after each boot. For an explicit
keep/rollback lifecycle:

- `run --demo --keep-overlay` copies the mutated boot-1 overlay **and** its `base.qcow2` sibling to
  `<cache-dir>/persistent/overlay.qcow2` before deleting the working overlay. The copy stays a valid
  qcow2 overlay (`qemu-img info` resolves its backing file, `qemu-img check` passes) and the normal
  two-boot rollback proof still runs.
- `run --demo --rollback` deletes `<cache-dir>/persistent/overlay.qcow2` first, records
  `snapshot.persistent_overlay.rollback` (existence, removed SHA-256, removed=true), then runs the
  fresh two-boot demo which reads the original baseline.

Both flags were exercised locally with real QEMU runs while building this branch (kept bundle and
rollback bundle in the cache outside git); the committed evidence was generated with the default
ephemeral mode.

## Receipt and verification

Primary receipt: [`evidence/receipt.json`](evidence/receipt.json) (`qat-vm.receipt/1`). It includes:

- `run_id`, `created_at`, `status`, `host`, `tool_version`
- `hypervisor`: QEMU/qemu-img versions, requested/used accelerator, per-boot attempts with stderr
  tails, guest `dmesg` hypervisor hint, guest CPU model
- `guest_image`: pinned URL, checksum URL, pinned/observed SHA-256, size, provenance note
- `cmdline`: the exact QEMU argv for boot 1 (boot 2 argv is in `snapshot.boots[1].cmdline`)
- `network`, `boot`, `guest` (kernel `uname`, Alpine release, CPU model, login method)
- `guest_probe`: script path/hash, guest-side hash, cleaned raw output, raw-output SHA-256, parsed
  key/value map, per-check booleans, pass flag
- `snapshot`: base disk hashes and content, per-boot overlay names/digests/check results/discard
  flags, full rollback consistency checks, optional persistent-overlay record, explanation
- `isolation`: explicit no-shares/no-hostfwd flag, host-wide enforcement=false, attestation=none,
  and the honest limits as data
- `transcript`: clean marker-extracted command/output pairs for both boots + `transcript_sha256`
- `serial`: full raw boot-1/boot-2 serial log SHA-256 and byte counts (full logs stay in cache),
  companion `serial_summary.txt` hash/size
- `signature`: Ed25519 key id, embedded public PEM, canonical payload SHA-256, signature

`verify <receipt>` checks, and prints PASS/FAIL/SKIP per item:

1. Receipt JSON loads, schema is `qat-vm.receipt/1`, required fields exist, status is `passed`.
2. Canonical payload SHA-256 matches; Ed25519 signature verifies; key ids bind across embedded,
   pinned (adjacent `qat-vm-public.pem` or `--public-key`), and verifier key.
3. `transcript_sha256` and `probe_output_sha256` recompute; raw probe output re-parses to the
   stored parsed map/checks/passed; required namespace booleans are re-gated.
4. Rollback consistency is recomputed from recorded base/overlay digests and boot-1/boot-2 contents
   (base unchanged, overlay changed, overlays discarded, fresh boot 2 saw original baseline).
5. Companion `serial_summary.txt` exists beside the receipt and its SHA-256 + byte count match.
   (A receipt named `receipt.json` uses `serial_summary.txt`; a custom name such as
   `keep-receipt.json` uses `<stem>.serial_summary.txt` so two receipts can share a directory.)
6. Optional `--serial-log` / `--serial-log-boot2` re-hash the full raw serial logs (SKIP when not
   supplied, because those logs are intentionally not committed).
7. Optional `--image` (or an ISO in the default cache) re-hashes the Alpine image (SKIP if absent).
8. Any missing/tampered shipped file or field makes the result `NOT VERIFIED` with exit code 1.

Trust note: the receipt's embedded public key makes verification self-consistent. The evidence
folder also ships `qat-vm-public.pem`; when it sits next to the receipt, `verify` treats it as a
pinned key (`key_source=adjacent-pinned`). The private key stays at `<cache>/keys/qat-vm-signing-key.pem`
(outside git). There is no external timestamp, transparency log, revocation, or hardware root.

Tamper self-test (`--self-test`) passed 25/25 checks on this host, including: probe bool/raw tamper,
transcript tamper, cmdline tamper, signature tamper, rollback tamper, serial summary tamper/missing,
wrong pinned key, and key-order-independent verification. Unit tests passed 43/43 locally.

## Limits and non-claims

- **Acceleration**: WHPX requires Windows Hypervisor Platform; on this host it worked and guest
  `dmesg` reported Microsoft Hyper-V. TCG fallback (`-accel tcg,thread=multi -cpu max`) also worked
  without WHPX, with slower boots and no hypervisor hint in `dmesg`. QEMU was installed from the
  official winget package `SoftwareFreedomConservancy.QEMU` (QEMU 11.2.0).
- **Networking**: only QEMU user-mode networking (SLIRP), `-nic user,model=virtio-net-pci`, no
  `hostfwd`, no tap/bridge, no host shares. SLIRP NATs guest outbound traffic through the host and
  rejects unsolicited inbound; it is not a firewall for host traffic.
- **Network namespace is guest-internal**: `guest/netns_probe.sh` runs `unshare -n` inside the
  Alpine guest. It proves that a fresh namespace has only `lo`, working loopback TCP, and no
  external TCP/DNS. It does not put the host, QEMU, or other guest processes into that namespace;
  the probe's `root_external_*` lines show the guest root namespace remains connected via SLIRP.
- **Not host-wide enforcement**: only commands explicitly run inside this guest are inside the VM.
  The Windows host, the orchestrator, and QEMU run on the host and remain trusted.
- **Virtualization boundary, not a hardened sandbox**: QEMU is not claimed to be secure against a
  malicious guest or a hostile host. No host filesystem shares are configured; ISO is read-only;
  writable state is an ephemeral qcow2 overlay.
- **Image provenance**: pinned URL + SHA-256 inline in `qat_vm.py`; HTTPS download from
  `dl-cdn.alpinelinux.org`; digest verified on download and before every boot. The detached Alpine
  GPG signature (`.asc`) chain is **not** verified, and there is no reproducible-build proof.
- **Rollback scope**: disk-state rollback is demonstrated by discarding an overlay on a small
  synthetic FAT16 base disk and booting a fresh overlay; it is not a host filesystem snapshot and
  says nothing about host-level rollback.
- **No attestation yet**: local Ed25519 signing only; no TPM, measured boot, remote attestation,
  nonce/replay service, revocation, or external witness. Verify with the embedded key is
  self-consistent; pin the public key out of band for tamper evidence.
- **Workflow**: `.github/workflows/qat-vm.yml` is included for convenience but was not executed on
  GitHub from this local branch. Local Windows WHPX + TCG runs and the 43 unit tests are the
  executed evidence.

## Cache layout (outside git)

`--cache-dir` (verified run: `D:\SteadyWrk\qat-vm-cache`) holds:

```text
images/alpine-virt-3.20.9-x86_64.iso   pinned guest image (63,963,136 bytes)
keys/qat-vm-signing-key.pem            Ed25519 private key (never commit)
keys/qat-vm-public.pem                 matching public key
runs/<run_id>/base.qcow2               16 MiB FAT16-derived base disk
runs/<run_id>/logs/boot*-serial.log    full raw serial logs (hashed by the receipt)
runs/<run_id>/...                      attempt stderr logs
persistent/                            optional --keep-overlay copy (base.qcow2 + overlay.qcow2)
```

Large ISOs, raw serial logs, base disks, overlays, and private keys are deliberately excluded
from git; committed evidence is limited to small JSON/text/PEM artifacts.
