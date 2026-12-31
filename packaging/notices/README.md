# Optional third-party notice texts (packaging drop point)

The release packagers copy every file placed in this directory (except this
README) into a `licenses/` directory inside `dist/qat/` (Windows) and the Linux
staging tree, and record its SHA-256 in the release manifest. Use this to ship
the full notice texts that `THIRD_PARTY_NOTICES.md` says are still missing.

The notice texts below are checked in, so the packagers no longer warn
about them; the manifest records any remaining gate under `notice_gaps`:

1. **ONNX Runtime `ThirdPartyNotices.txt` (v1.31.0)** — **CHECKED IN** at the
   path below. It was downloaded from
   `https://raw.githubusercontent.com/microsoft/onnxruntime/v1.31.0/ThirdPartyNotices.txt`
   (338,088 bytes; SHA-256
   `143764b952fdb1a7c69ce653bfba74a7744d6a8a573bfb73e235fba356c83de3`;
   git blob `75af6ad7e3db5c34e9ff923734ea49056c578d5f`). Required because
   `qat-router` statically links ONNX Runtime on Windows and macOS (on Linux it is
   opened at run time and not shipped); the packagers copy it into
   `licenses/` and stop emitting the ONNX Runtime gap.

   ```text
   packaging/notices/onnxruntime-ThirdPartyNotices.txt
   ```

   (The MIT licence text itself is already covered by `THIRD_PARTY_NOTICES.md`.)

2. **zword dependency notices (Windows)** — **CHECKED IN** at
   `tools/zword.THIRD-PARTY-NOTICES.txt` (2,030,858 bytes; SHA-256
   `98f94b256b9e527cc02cdae5619da0607fc990743c104a85a0afee6ff4d5a8fc`). The
   bundled `tools/zword.exe` needs the `THIRD-PARTY-NOTICES.txt` generated
   from the pinned zword source; `THIRD_PARTY_NOTICES.md` §2 records how this
   one was generated and how to regenerate it. The packager reads it from
   either of:

   ```text
   tools/zword.THIRD-PARTY-NOTICES.txt                  (canonical; outside packaging scope)
   packaging/zword/zword.THIRD-PARTY-NOTICES.txt        (alternate source)
   ```

   The Windows packager stages it as `tools/zword.THIRD-PARTY-NOTICES.txt`.
   The Linux zword fetch (`scripts/fetch-zword-linux.sh`) already extracts the
   upstream archive's notice and stages it as `tools/zword.THIRD-PARTY-NOTICES.txt`.

3. **DirectML** — `DirectML.dll` is **not bundled** (it is a Windows 10 1903+ /
   Windows 11 system component), so its proprietary licence text is not
   required for the current layout. If a future change starts bundling
   `DirectML.dll`, obtain the matching `Microsoft.AI.DirectML` NuGet licence
   terms, add them here, and update `THIRD_PARTY_NOTICES.md` before shipping.

4. **Rust crates** — **CHECKED IN** as `rust-crates.txt`: the licence texts of
   every crate in `Cargo.lock`, made by `python scripts/third_party_notices.py`.
   Run it again whenever `Cargo.lock` changes.

None of these files is a substitute for legal review. Record hashes in
`THIRD_PARTY_NOTICES.md` when the notices are added.
