# Install manifests

These files describe how to install the published QAT v2.5.0 CLI. They do not publish packages.

| File | What it installs |
| --- | --- |
| `Dockerfile` / `packaging/docker/Dockerfile` | Linux CLI image. Ubuntu 24.04, non-root `qat` user, `TARGETARCH` selects linux-x64 or linux-arm64. The build downloads the matching tarball and checks `CHECKSUMS.txt` or `SHA256SUMS.txt`. |
| `packaging/homebrew/qat.rb` | Homebrew formula for Linux x64 only. |
| `packaging/scoop/qat.json` | Scoop manifest for the Windows x64 zip. It depends on `extras/vcredist2022`. |
| `packaging/winget/` | winget manifests for the Windows x64 zip. They depend on `Microsoft.VCRedist.2015+.x64`. |

The v2.5.0 release includes Linux arm64 and macOS x64/arm64 CLI tarballs alongside the Windows x64 and Linux x64 assets. Homebrew remains Linux x64 only; on macOS or arm64 systems, use `install.sh` to install the release tarballs. The Windows zip needs the Microsoft Visual C++ 2015–2022 x64 Redistributable. Build the image with `docker build -t qat:2.5.0 .`

Checksums are the entries of the published `SHA256SUMS.txt`:

- Linux x64 tarball: `c189febd632225640b96784480042c8e6f873b62b7355c907547c51762f0adf3`
- Windows x64 zip: `97f12a0f6e28253a3e8ba2238b2462f40f5f0d7d8478c79b570e6363fe2b624b`

Digests exist only once a release is published. Right after publishing, move these files to it and merge the result:

```sh
python3 packaging/test_install_manifests.py --write
```

Without `--write` the script only checks. CI runs it, so main turns red while an install file still names an older release.

The owner publish step for Homebrew, Scoop, and winget is to submit these manifests to those package repositories after review. This change does not submit them.
