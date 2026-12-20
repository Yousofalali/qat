# Install manifests

These files describe how to install the published QAT v2.4.0 CLI. They do not publish packages.

| File | What it installs |
| --- | --- |
| `packaging/docker/Dockerfile` | Linux x64 CLI image. The base image is `linux/amd64`. The build downloads `qat-v2.4.0-linux-x64.tar.gz` and checks the pinned SHA-256 and the release `SHA256SUMS.txt`. |
| `packaging/homebrew/qat.rb` | Homebrew formula for Linux x64 only. |
| `packaging/scoop/qat.json` | Scoop manifest for the Windows x64 zip. It depends on `extras/vcredist2022`. |
| `packaging/winget/` | winget manifests for the Windows x64 zip. They depend on `Microsoft.VCRedist.2015+.x64`. |

macOS and Linux arm64 release assets are not published. The Homebrew formula refuses those platforms. The Windows zip needs the Microsoft Visual C++ 2015–2022 x64 Redistributable. A container build on this host was not run: Docker is not installed here. Build with `docker build --platform linux/amd64`.

Checksums are the published v2.4.0 `SHA256SUMS.txt` entries:

- Linux x64 tarball: `ff9a065e3ff9a7fc47b22877d1de33a2298016dbcb166bf44ee54b0b7393662d`
- Windows x64 zip: `caaa58f68d721529a42e41bbc66c2beb007f858d7c1244278c02fdd86e99b5a2`

```sh
python3 packaging/test_install_manifests.py
```

The owner publish step for Homebrew, Scoop, and winget is to submit these manifests to those package repositories after review. This change does not submit them.
