# Optional third-party notice texts (packaging drop point)

The release packagers copy every file placed in this directory (except this
README) into a `licenses/` directory inside `dist/qat/` (Windows) and the Linux
staging tree, and record its SHA-256 in the release manifest. Use this to ship
the full notice texts that `THIRD_PARTY_NOTICES.md` says are still missing.

As of the 2026-12-20 snapshot the packagers still warn about these open notice
gates, and the manifest records them under `notice_gaps`:

1. **ONNX Runtime `ThirdPartyNotices.txt` (v1.31.0)** — required because
   `qat-router` statically links ONNX Runtime. Download it from the upstream
   v1.31.0 source tree and save it here as:

   ```text
   packaging/notices/onnxruntime-ThirdPartyNotices.txt
   ```

   When that file exists the packagers stop emitting the ONNX Runtime gap.
   (The MIT licence text itself is already covered by `THIRD_PARTY_NOTICES.md`.)

2. **zword dependency notices (Windows)** — the bundled `tools/zword.exe`
   needs the `THIRD-PARTY-NOTICES.txt` generated from the pinned zword source
   (see `THIRD_PARTY_NOTICES.md` §2). Put it at either of:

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

Neither file is a substitute for legal review. Record hashes in
`THIRD_PARTY_NOTICES.md` when the notices are added.
