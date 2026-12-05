# gfpipe builds

Standalone builds of **gfpipe**, GpgFrontend's command-line helper. gfpipe
signs, verifies, encrypts and decrypts with the keys of a GpgFrontend key
package. It is meant for pipes, scripts and git, and runs without GpgFrontend
installed.

gfpipe is developed in [GpgFrontend](https://github.com/saturneric/GpgFrontend)
(`src/pipe`, with its logic in the Rust engine under `rust/`). This repository
only builds it for every platform and publishes the binaries as GitHub
releases.

## Download

| Platform | Latest release | Nightly |
|---|---|---|
| Linux x86_64 (glibc ≥ 2.28) | [gfpipe-linux-x86_64.tar.gz](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-x86_64.tar.gz) | [nightly](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-linux-x86_64.tar.gz) |
| Linux arm64 (glibc ≥ 2.28) | [gfpipe-linux-arm64.tar.gz](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-arm64.tar.gz) | [nightly](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-linux-arm64.tar.gz) |
| Windows x86_64 | [gfpipe-windows-x86_64.zip](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-windows-x86_64.zip) | [nightly](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-windows-x86_64.zip) |
| Windows arm64 | [gfpipe-windows-arm64.zip](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-windows-arm64.zip) | [nightly](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-windows-arm64.zip) |
| macOS 11+ universal | [gfpipe-macos-universal.tar.gz](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-macos-universal.tar.gz) | [nightly](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-macos-universal.tar.gz) |
| macOS 11+ arm64 / x86_64 | [arm64](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-macos-arm64.tar.gz), [x86_64](https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-macos-x86_64.tar.gz) | [arm64](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-macos-arm64.tar.gz), [x86_64](https://github.com/saturneric/gfpipe/releases/download/nightly/gfpipe-macos-x86_64.tar.gz) |

File names carry no version, so these links always point at the newest build.
The version is in the release title and in `gfpipe version`. Release builds
start with GpgFrontend 2.3.0, the first version that has gfpipe; until then
only nightlies exist.

```sh
curl -LO https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-x86_64.tar.gz
tar -xzf gfpipe-linux-x86_64.tar.gz
./gfpipe-linux-x86_64/gfpipe version
```

Every build is a single executable that needs nothing but the operating system:
- **Linux:** only glibc. libsecret and gcr are used when present, for the system key store.
- **Windows:** only Windows' own DLLs.
- **macOS:** only system frameworks.

macOS binaries are not notarized. If you download one in a browser, run
`xattr -d com.apple.quarantine gfpipe` once before using it.

## Verify

Each release has a `SHA256SUMS.txt` and a GitHub build provenance attestation:

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify gfpipe-linux-x86_64.tar.gz -R saturneric/gfpipe
```

## Releases

`.github/workflows/release.yml` decides what to publish:

| Trigger | GpgFrontend ref | Publishes |
|---|---|---|
| daily at 03:00 UTC | the newest tag `vX.Y.Z` not yet released here | release `vX.Y.Z` |
| | otherwise `main`, if it moved since the last nightly | `nightly` (one rolling prerelease) |
| manual (*Run workflow*) | any branch, tag or commit | none, nightly or release |
| push, pull request | `main` | nothing (build check only) |

Every release attaches:
- the binaries
- `gfpipe-src-<version>.tar.gz`, the exact GpgFrontend source they were built from
- `SHA256SUMS.txt`

The nightly notes record the GpgFrontend commit it was built from.

## Building locally

You need CMake 3.22 or later, Ninja, a C++17 compiler, a Rust toolchain
(edition 2024), and a GpgFrontend checkout with full history and tags.

```sh
git clone https://github.com/saturneric/GpgFrontend.git
git -C GpgFrontend submodule update --init third_party/corrosion
scripts/build.sh GpgFrontend linux x86_64 dist     # or macos / windows (MSYS2), arm64
```

`scripts/build.sh` configures the standalone `CMakeLists.txt`, builds gfpipe,
strips it, runs `scripts/smoke.sh` and writes `dist/gfpipe-<os>-<arch>.*`.
The smoke test checks two things:
- the binary links only system libraries
- `gfpipe version` names the expected version

| Leg | Runner | Toolchain |
|---|---|---|
| linux-x86_64, linux-arm64 | ubuntu-24.04(-arm) in `manylinux_2_28` | GCC, rustup stable |
| windows-x86_64 | windows-2022, MSYS2 MINGW64 | GCC, MSYS2 rust |
| windows-arm64 | windows-11-arm, MSYS2 CLANGARM64 | clang, MSYS2 rust |
| macos-x86_64, macos-arm64 | macos-15-intel, macos-15 | Apple clang, rustup stable |

The gfpipe target in `CMakeLists.txt` follows GpgFrontend's
`src/pipe/CMakeLists.txt`. When that file changes its sources or libraries,
change this one too.

## License

gfpipe is part of GpgFrontend and is licensed under the GNU General Public
License, version 3 or later. Each archive includes `COPYING`.
