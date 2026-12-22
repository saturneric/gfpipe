# gfpipe builds

Standalone builds of **gfpipe**, GpgFrontend's command-line helper. gfpipe
signs, verifies, encrypts and decrypts with the keys of a GpgFrontend key
package. It is made for scripts, pipes, CI pipelines and git, wherever the
desktop app cannot run, and needs no GpgFrontend installed.

gfpipe is not a separate OpenPGP implementation. It is developed in
[GpgFrontend][gpgfrontend] (`src/pipe`) and runs GpgFrontend's own rPGP
engine (`rust/`), so it has the same core, the same logic and the same
algorithm and safety policy as GpgFrontend.

GpgFrontend's main line already ships gfpipe with the app, on the platforms
the app supports. This repository is a supplement: it builds gfpipe on its
own for many more platforms, 32-bit ones included, tests every build and
publishes it as a GitHub release.

## Download

Release builds start with GpgFrontend 2.3.0, the first version that has
gfpipe. Until it is out, only the [nightly build][nightly] exists and the
links below do not work yet: take the same file from the nightly instead.

| Platform                   | Needs      | Download                 |
| -------------------------- | ---------- | ------------------------ |
| Linux x86_64               | glibc 2.17 | [linux-x86_64]           |
| Linux arm64                | glibc 2.17 | [linux-arm64]            |
| Linux armv7 (32-bit)       | glibc 2.17 | [linux-armv7]            |
| Linux i686 (32-bit)        | glibc 2.17 | [linux-i686]             |
| Linux riscv64              | glibc 2.27 | [linux-riscv64]          |
| Linux ppc64le              | glibc 2.32 | [linux-ppc64le]          |
| Linux s390x                | glibc 2.17 | [linux-s390x]            |
| Linux loongarch64          | glibc 2.36 | [linux-loongarch64]      |
| Linux x86_64, musl         | any Linux  | [linux-musl-x86_64]      |
| Linux arm64, musl          | any Linux  | [linux-musl-arm64]       |
| Linux armv7 (32-bit), musl | any Linux  | [linux-musl-armv7]       |
| Linux i686 (32-bit), musl  | any Linux  | [linux-musl-i686]        |
| Linux riscv64, musl        | any Linux  | [linux-musl-riscv64]     |
| Linux ppc64le, musl        | any Linux  | [linux-musl-ppc64le]     |
| Linux loongarch64, musl    | any Linux  | [linux-musl-loongarch64] |
| Windows x86_64             | Windows 10 | [windows-x86_64]         |
| Windows arm64              | Windows 10 | [windows-arm64]          |
| macOS universal            | macOS 11   | [macos-universal]        |
| macOS arm64                | macOS 11   | [macos-arm64]            |
| macOS x86_64               | macOS 11   | [macos-x86_64]           |

"Needs" is the oldest system each build runs on: glibc 2.17 is CentOS 7,
Debian 8 and Ubuntu 14.04, or anything newer.

File names carry no version, so the links always fetch the newest release;
the version is in the release title and in `gfpipe version`. The nightly has
the same file names (`gfpipe-<platform>.tar.gz`, or `.zip` for Windows): for
it, use `releases/download/nightly/` in place of `releases/latest/download/`.

```sh
base=https://github.com/saturneric/gfpipe/releases/latest/download
# the nightly: base=https://github.com/saturneric/gfpipe/releases/download/nightly
curl -LO "$base/gfpipe-linux-x86_64.tar.gz"
tar -xzf gfpipe-linux-x86_64.tar.gz
./gfpipe-linux-x86_64/gfpipe version
```

Every build is a single executable that needs nothing but the operating
system:

- **Linux (glibc):** only glibc. libsecret and gcr are used when present, so
  gfpipe can keep passphrases in the system key store.
- **Linux (musl):** nothing at all; fully static, for Alpine and other
  systems without glibc. It cannot use the system key store, so it asks for
  passphrases instead.
- **Windows:** only Windows' own DLLs.
- **macOS:** only system frameworks.

macOS binaries are not notarized. If you download one in a browser, run
`xattr -d com.apple.quarantine gfpipe` once before using it.

## Verify

Each release has a `SHA256SUMS.txt` and a GitHub build provenance
attestation. Download `SHA256SUMS.txt` next to the archive, then:

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify gfpipe-linux-x86_64.tar.gz -R saturneric/gfpipe
```

## Releases

`.github/workflows/release.yml` decides what to publish:

- **Daily at 03:00 UTC:**
  - If GpgFrontend has a newest tag `vX.Y.Z` that is not released here yet,
    it publishes release `vX.Y.Z`.
  - Otherwise, if GpgFrontend `main` has moved since the last nightly, it
    replaces the `nightly` prerelease (there is only ever one).
- **Manual** (*Run workflow*): builds any GpgFrontend branch, tag or commit
  and publishes nothing, a nightly or a release.
- **Push and pull request:** builds `main` as a check and publishes nothing.

Every release attaches:

- the binaries
- `gfpipe-src-<version>.tar.gz`, the exact GpgFrontend source they were
  built from
- `SHA256SUMS.txt`

The notes name the GpgFrontend commit the build came from; for the nightly,
the next scheduled run reads it to tell whether `main` has moved.

## Building locally

You need CMake 3.22 or later, Ninja, a Rust toolchain (edition 2024), and a
GpgFrontend checkout with full history and tags. Linux builds also need
[zig][zig] 0.17; macOS and Windows builds need the system's C++
compiler (Xcode, or MSYS2).

```sh
git clone https://github.com/saturneric/GpgFrontend.git
git -C GpgFrontend submodule update --init third_party/corrosion
scripts/build.sh GpgFrontend linux x86_64 dist
```

The arguments are the GpgFrontend checkout, the OS, the architecture and the
output folder:

- **OS:** `linux`, `linux-musl`, `macos` or `windows` (from an MSYS2 shell)
- **Architecture:** `x86_64` or `arm64` everywhere; on Linux also `armv7`,
  `i686`, `riscv64`, `ppc64le`, `s390x` (glibc only) and `loongarch64`

Linux builds cross-compile with zig from any machine, against the oldest
glibc each architecture allows. `scripts/build.sh` adds the Rust target with
rustup if it is missing. To run a build for another architecture, the smoke
test needs `qemu-user`, and for glibc builds that architecture's libc (the
Debian package `libc6-<arch>-cross`). Set `GFPIPE_SKIP_RUN=1` to skip running
it, or `GFPIPE_NO_ZIG=1` to build for the host with its own compiler.

Builds are optimized for size: the Rust engine with `opt-level = "s"`, fat
LTO and one codegen unit, the C++ host with `-Os`, dead code removed and the
binary stripped. That makes gfpipe about 40% smaller (5 MB instead of 8.4 MB
on x86_64) at the same start-up time; bulk encryption runs at about half the
speed of `opt-level = 3`. Set `GFPIPE_RUST_OPT_LEVEL=3` for a faster, larger
build. `"z"` is not worth it: barely smaller, and opening a key package takes
50 times longer.

`scripts/build.sh` configures the standalone `CMakeLists.txt`, builds gfpipe,
strips it, runs `scripts/smoke.sh` and writes `dist/gfpipe-<os>-<arch>.*`.
The smoke test checks that:

- the binary is for the right architecture
- it links only system libraries (or none, for musl)
- a glibc build needs no newer glibc than its floor
- `gfpipe version` names the expected version

CI builds each platform as its own job (`linux-*` covers both glibc and
musl builds):

| Platform       | Runner                           | Toolchain           |
| -------------- | -------------------------------- | ------------------- |
| linux-*        | ubuntu-24.04, debian:trixie      | zig, rustup stable  |
| windows-x86_64 | windows-2022, MSYS2 CLANG64      | clang, MSYS2 rust   |
| windows-arm64  | windows-11-arm, MSYS2 CLANGARM64 | clang, MSYS2 rust   |
| macos-x86_64   | macos-15-intel                   | Apple clang, rustup |
| macos-arm64    | macos-15                         | Apple clang, rustup |

## Tests

After the smoke test, `scripts/build.sh` runs the test suite in `tests/` on
the binary it is about to package, under qemu-user for another architecture.
CI does not run it for Windows and macOS x86_64; those builds get the smoke
test only.
The suite treats gfpipe as a black box: it runs the real executable and
compares it with GnuPG (`gpg`) and Sequoia (`sq`). It fails the build when
gfpipe:

- accepts what it must reject
- reports a good signature or a decryption that is not one
- crashes, hangs or exceeds its memory budget
- disagrees with the other two implementations

Each case belongs to a group, the first part of its name:

- `rfc9580`: RFC 9580 (OpenPGP v6). The Appendix A vectors; what gfpipe
  writes (v6 signatures, salts, SEIPD v2, no CRC on v6 armor); what it
  must accept or reject when reading.
- `interop`: signing and encryption in both directions with gpg and sq,
  over many payloads, keys, algorithms and modes.
- `git`: git's exact `gpg.program` command lines and the status lines git
  reads, with real git.
- `gnupg`: GnuPG's own regression vectors (`tests/vectors/gnupg`).
- `sq`: message-structure, armor, cleartext and signature attacks in the
  style of Sequoia's tests, built with sq at test time; rPGP's attack
  vectors.
- `robust`: every truncation and seeded mutations of signed and encrypted
  messages; compression bombs, deep nesting, huge packets.
- `cli`, `keypack`: options, files and pipes, passphrases; finding the key
  package; damaged, truncated and bit-flipped packages.
- `status`: the status lines callers parse, field by field against
  GnuPG's `doc/DETAILS`; injection of status lines through file names,
  user IDs, notations and arguments.
- `attack`: published attacks rebuilt packet by packet: signature-type
  confusion, Ed25519 malleability, planted subkeys, MDC and RSA-padding
  tampering, small-order points, Argon2 parameters, path traversal
  through the literal file name.
- `algo`: every key, hash, cipher and S2K gpg can make, in four
  directions, against gfpipe's algorithm policy.
- `keystate`: expired, revoked (hard and soft, before and after),
  flag-restricted, back-signature and SHA-1 bound keys.
- `opt`, `caller`: signer and recipient options, export, parsing, refused
  and ignored gpg options; the exact command lines of pass, mutt, rpm,
  Gradle, Maven, twine, debsign, git-crypt, duplicity, python-gnupg,
  gopass, sops and aerc.
- `vectors`: vendored vectors from GpgFrontend, rPGP, GnuPG, Sequoia, RNP,
  go-crypto, GopenPGP, OpenPGP.js, Google End-to-End's openpgp-interop
  and the OpenPGP interoperability test suite, each described by a
  `MANIFEST.tsv` (see `tests/vectors/README.md`).
- `craft`: self-tests of the packet builder (`tests/gfptest/craft.py`)
  the attack cases use: correctly made packets must be accepted.

Each security case states the safe behaviour. `tests/run.py --self-check`
runs them against two fake gfpipes, one that accepts everything and one that
echoes its input. Every case must fail against both, so no case passes
whatever gfpipe does.

Running the suite needs Python 3 (standard library only). It also needs gpg,
sq, git and the openssl command, and skips the cases whose tool is missing.
Set `GFPIPE_TEST_REQUIRE=gpg,sq,git,openssl` to fail instead of skipping, as
CI does.

```sh
scripts/build.sh GpgFrontend linux x86_64 dist    # builds gfpack-make too
python3 tests/run.py build/linux-x86_64/stage/gfpipe-linux-x86_64/gfpipe \
  --gfpack-make build/linux-x86_64/gfpack-make --tier quick 'rfc9580/*'
```

- **Tiers.** `--tier full` is the default on the host architecture; build.sh
  uses `quick` under an emulator.
- **Seeds.** Each run prints its seed, and `--seed N` replays the same
  generated cases. CI uses the run number as the seed.
- **Expected failures.** `tests/xfail.txt` lists cases expected to fail, one
  per line: `NAME CATEGORY: REASON`, where the category is `bug` (breaks
  gfpipe's own policy or a security property), `rfc` (breaks RFC 9580),
  `compat` (differs from gpg) or `gap` (a feature gfpipe lacks); `CATEGORY~`
  allows the case to pass too. A listed case that passes fails the run, and a
  name that is no case stops it. `--write-xfail` rewrites the file from a
  run: passing entries go, new failures come in as `untriaged`, to be given a
  category by hand. `--xfail-build TEXT` names the build in its header.
- **Build variables.** `GFPIPE_SKIP_TESTS=1` skips the suite;
  `GFPIPE_TEST_TIER` and `GFPIPE_TEST_SEED` set its tier and seed.

`gfpack-make` (`tests/tools`) writes the key packages the suite needs. It is
built only with `-DGFPIPE_BUILD_TEST_TOOLS=ON`, which build.sh sets, and is
never packaged. The vendored vectors keep their own licences; see the
README in each folder under `tests/vectors`.

The gfpipe target in `CMakeLists.txt` follows GpgFrontend's
`src/pipe/CMakeLists.txt`. When that file changes its sources or libraries,
change this one too.

## License

gfpipe is part of GpgFrontend and is licensed under the GNU General Public
License, version 3 or later. Each archive includes `COPYING`.

<!-- Links -->

[gpgfrontend]: https://github.com/saturneric/GpgFrontend
[zig]: https://ziglang.org/download/
[nightly]: https://github.com/saturneric/gfpipe/releases/tag/nightly

<!-- Latest release; nightly builds use releases/download/nightly/ -->

[linux-x86_64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-x86_64.tar.gz
[linux-arm64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-arm64.tar.gz
[linux-armv7]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-armv7.tar.gz
[linux-i686]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-i686.tar.gz
[linux-riscv64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-riscv64.tar.gz
[linux-ppc64le]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-ppc64le.tar.gz
[linux-s390x]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-s390x.tar.gz
[linux-loongarch64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-loongarch64.tar.gz
[linux-musl-x86_64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-x86_64.tar.gz
[linux-musl-arm64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-arm64.tar.gz
[linux-musl-armv7]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-armv7.tar.gz
[linux-musl-i686]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-i686.tar.gz
[linux-musl-riscv64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-riscv64.tar.gz
[linux-musl-ppc64le]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-ppc64le.tar.gz
[linux-musl-loongarch64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-linux-musl-loongarch64.tar.gz
[windows-x86_64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-windows-x86_64.zip
[windows-arm64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-windows-arm64.zip
[macos-universal]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-macos-universal.tar.gz
[macos-arm64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-macos-arm64.tar.gz
[macos-x86_64]: https://github.com/saturneric/gfpipe/releases/latest/download/gfpipe-macos-x86_64.tar.gz
