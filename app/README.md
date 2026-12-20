# QAT Windows HUD

The Flutter desktop HUD for QAT, the open Agent Flight Recorder. It talks to
the Rust core through `flutter_rust_bridge` (`app/rust` → `crates/qat-ffi` →
`qat_core.dll` on Windows).

This HUD is a Windows 11 x64 application. Linux and macOS HUD builds are not
supported.

## What the HUD shows

- Ledger snapshot, chain verification, topology and timeline from `qatInit` /
  `qatSnapshot`.
- Proof export, scope list/mint, replay/checkout, zword analysis and RSI
  synthesis, when those engines succeed.
- The hardware double-Esc kill switch.

## Prerequisites

- Windows 11 x64
- Flutter 3.50.x (CI pins 3.50.3)
- Rust 1.92 or newer (CI pins 1.100.1)
- Visual Studio 2022 with the Desktop development with C++ workload

## Run

```powershell
cd app
flutter pub get
flutter run -d windows
```

`qat` with no arguments, or `qat ui`, launches the release HUD when it is
installed next to the CLI.

## Test

Widget and unit tests use a scripted Dart gateway and do not load Rust:

```powershell
cd app
flutter analyze
flutter test
```

The native path is covered by the integration test. It fails if
`qat_core.dll` is missing, `RustLib.init()` throws, or `qatInit` does not
return a verified snapshot:

```powershell
cd app
flutter test integration_test/hud_smoke_test.dart -d windows
```

The same Rust service layer can be exercised without Flutter:

```powershell
cargo test -p qat-ffi
cargo run -p qat-ffi --example ffi_smoke -- $env:TEMP\qat-ffi-smoke
```

## Honest limits

- Widget tests use a scripted Dart gateway. They do not prove the Rust
  library loaded.
- The HUD does not discover mesh peers.
- Audio capture is not wired; the command deck says so.
- Linux HUD runtime is unverified.
