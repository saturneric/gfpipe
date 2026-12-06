#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build, check and package gfpipe for one platform.
#
#   scripts/build.sh GF_SOURCE_DIR OS ARCH OUT_DIR
#
#   OS    linux        glibc, dynamically linked (system key store works)
#         linux-musl   musl, fully static (runs on any Linux)
#         macos | windows
#   ARCH  x86_64 | arm64                                         (all)
#         armv7 | i686 | riscv64 | ppc64le | s390x | loongarch64 (linux)
#         armv7 | i686 | riscv64 | ppc64le | loongarch64         (linux-musl)
#
# Writes OUT_DIR/gfpipe-OS-ARCH.tar.gz (.zip on Windows), holding the binary,
# GpgFrontend's COPYING and a README. Asset names carry no version so that
# release download links stay the same from one release to the next.
#
# Linux builds are cross-compiled with zig for every architecture: glibc
# builds against the oldest glibc each architecture allows (2.17 where
# possible), musl builds fully static. A binary for another architecture is
# run for the smoke test under qemu-user (and, for glibc, with that
# architecture's libc from the libc6-<arch>-cross package).
#
#   GFPIPE_BUILD_DIR  build directory (default build/OS-ARCH)
#   GF_VERSION_REF    GpgFrontend branch the commit is on (main, release/X.Y);
#                     decides whether an untagged build bumps the minor or the
#                     patch. Default: the checkout's own branch, if any.
#   ZIG               zig to use (default: zig on PATH)
#   GFPIPE_NO_ZIG=1   linux only: build with the host compiler instead (host
#                     architecture and glibc only, no glibc floor)
#   GFPIPE_SKIP_RUN=1 do not run the binary (no smoke test, no test suite)
#   GFPIPE_SKIP_TESTS=1  skip the test suite (tests/run.py), keep the smoke test
#   GFPIPE_TEST_TIER  quick or full (default: full on the host architecture,
#                     quick under an emulator)
#   GFPIPE_TEST_SEED  seed for the suite's generated cases (default: random)
#   PYTHON            Python 3 for the test suite (default: python3)
#   GFPIPE_RUST_OPT_LEVEL  the engine's opt-level (default s, for size; 3 is
#                     faster and about half again as large)

set -euo pipefail

usage() {
  echo "usage: $0 GF_SOURCE_DIR linux|linux-musl|macos|windows ARCH OUT_DIR" >&2
  exit 2
}
fail() { echo "error: $*" >&2; exit 1; }
[[ $# -eq 4 ]] || usage

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GF_SRC="$(cd "$1" && pwd)"
OS="$2"
ARCH="$3"
mkdir -p "$4"
OUT="$(cd "$4" && pwd)"

case "$OS" in
  linux|linux-musl) ;;
  macos|windows) [[ "$ARCH" == x86_64 || "$ARCH" == arm64 ]] || usage ;;
  *) usage ;;
esac

LEG="$OS-$ARCH"
if [[ "$OS" == linux* && "${GFPIPE_NO_ZIG:-0}" == 1 ]]; then
  BUILD="${GFPIPE_BUILD_DIR:-$ROOT/build/$LEG-host}"
else
  BUILD="${GFPIPE_BUILD_DIR:-$ROOT/build/$LEG}"
fi
EXE=gfpipe
[[ "$OS" == windows ]] && EXE=gfpipe.exe
TESTS=1
[[ "${GFPIPE_SKIP_TESTS:-0}" != 1 && "${GFPIPE_SKIP_RUN:-0}" != 1 ]] || TESTS=0
CMAKE_EXTRA=()
EMULATOR=()
[[ -z "${GFPIPE_RUST_OPT_LEVEL:-}" ]] ||
  CMAKE_EXTRA+=(-DGFPIPE_RUST_OPT_LEVEL="$GFPIPE_RUST_OPT_LEVEL")

# --- Linux targets ------------------------------------------------------------
# Per architecture: Rust targets (glibc, musl), zig architecture, ABIs and
# CPU, the oldest glibc, the qemu-user name and the libc6-<arch>-cross
# directory.
#
# The glibc floor is the oldest glibc Rust's standard library and zig both
# support on that architecture: 2.17 for most; 2.32 for ppc64le, whose zig
# libc++ uses the IEEE 128-bit long double functions glibc added in 2.32;
# and the port's first glibc release for riscv64 (2.27) and loongarch64
# (2.36). Rust ships no musl standard library for s390x.
linux_target() {
  ZIG_GNU_ABI=gnu
  ZIG_MUSL_ABI=musl
  GLIBC=2.17
  case "$ARCH" in
    x86_64)
      RUST_GNU=x86_64-unknown-linux-gnu RUST_MUSL=x86_64-unknown-linux-musl
      ZIG_ARCH=x86_64 ZIG_CPU=x86_64
      QEMU=x86_64 SYSROOT=/usr/x86_64-linux-gnu ;;
    arm64)
      RUST_GNU=aarch64-unknown-linux-gnu RUST_MUSL=aarch64-unknown-linux-musl
      ZIG_ARCH=aarch64 ZIG_CPU=generic
      QEMU=aarch64 SYSROOT=/usr/aarch64-linux-gnu ;;
    armv7)
      RUST_GNU=armv7-unknown-linux-gnueabihf RUST_MUSL=armv7-unknown-linux-musleabihf
      # What Rust's armv7 targets assume: ARMv7-A, Thumb-2, VFPv3-D16, no NEON.
      ZIG_ARCH=arm ZIG_CPU=generic+v7a+thumb2+vfp3d16
      ZIG_GNU_ABI=gnueabihf ZIG_MUSL_ABI=musleabihf
      QEMU=arm SYSROOT=/usr/arm-linux-gnueabihf ;;
    i686)
      RUST_GNU=i686-unknown-linux-gnu RUST_MUSL=i686-unknown-linux-musl
      # Rust's i686 targets assume SSE2 (Pentium 4).
      ZIG_ARCH=x86 ZIG_CPU=pentium4
      QEMU=i386 SYSROOT=/usr/i686-linux-gnu ;;
    riscv64)
      RUST_GNU=riscv64gc-unknown-linux-gnu RUST_MUSL=riscv64gc-unknown-linux-musl
      ZIG_ARCH=riscv64 ZIG_CPU=baseline_rv64 GLIBC=2.27
      QEMU=riscv64 SYSROOT=/usr/riscv64-linux-gnu ;;
    ppc64le)
      RUST_GNU=powerpc64le-unknown-linux-gnu RUST_MUSL=powerpc64le-unknown-linux-musl
      ZIG_ARCH=powerpc64le ZIG_CPU=ppc64le GLIBC=2.32
      QEMU=ppc64le SYSROOT=/usr/powerpc64le-linux-gnu ;;
    s390x)
      RUST_GNU=s390x-unknown-linux-gnu RUST_MUSL=
      ZIG_ARCH=s390x ZIG_CPU=z10
      QEMU=s390x SYSROOT=/usr/s390x-linux-gnu ;;
    loongarch64)
      RUST_GNU=loongarch64-unknown-linux-gnu RUST_MUSL=loongarch64-unknown-linux-musl
      # Not generic_la64: zig's libunwind needs the FPU registers of baseline.
      ZIG_ARCH=loongarch64 ZIG_CPU=baseline GLIBC=2.36
      QEMU=loongarch64 SYSROOT=/usr/loongarch64-linux-gnu ;;
    *) usage ;;
  esac
  if [[ "$OS" == linux ]]; then
    RUST_TARGET="$RUST_GNU"
    ZIG_TARGET="$ZIG_ARCH-linux-$ZIG_GNU_ABI.$GLIBC"
  else
    [[ -n "$RUST_MUSL" ]] || fail "no musl build for $ARCH: Rust ships no musl standard library for it"
    RUST_TARGET="$RUST_MUSL"
    ZIG_TARGET="$ZIG_ARCH-linux-$ZIG_MUSL_ABI"
    unset GLIBC
  fi
}

host_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo x86_64 ;;
    aarch64|arm64) echo arm64 ;;
    *) uname -m ;;
  esac
}

# zig as the C and C++ compiler, through wrappers that fix the target. Rust's
# glibc targets ask for libgcc_s to unwind; zig has no libgcc, so the
# wrappers link its own libunwind (statically) in its place.
write_zig_toolchain() {
  local zig dir tool
  zig="$(command -v "${ZIG:-zig}")" ||
    fail "zig not found: set ZIG, or GFPIPE_NO_ZIG=1 for a host build"
  dir="$BUILD/zig"
  mkdir -p "$dir"
  for tool in cc c++; do
    cat >"$dir/$tool" <<WRAPPER
#!/usr/bin/env bash
args=()
for a in "\$@"; do
  case "\$a" in -lgcc_s|-lgcc_eh) args+=(-lunwind) ;; *) args+=("\$a") ;; esac
done
exec "$zig" $tool -target $ZIG_TARGET -mcpu=$ZIG_CPU "\${args[@]}"
WRAPPER
  done
  for tool in ar ranlib; do
    printf '#!/bin/sh\nexec "%s" %s "$@"\n' "$zig" "$tool" >"$dir/$tool"
  done
  chmod +x "$dir"/cc "$dir"/c++ "$dir"/ar "$dir"/ranlib
  cat >"$dir/toolchain.cmake" <<TOOLCHAIN
# Written by scripts/build.sh: cross-compile for $ZIG_TARGET with zig.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR $ARCH)
set(CMAKE_C_COMPILER "$dir/cc")
set(CMAKE_CXX_COMPILER "$dir/c++")
set(CMAKE_AR "$dir/ar" CACHE FILEPATH "" FORCE)
set(CMAKE_RANLIB "$dir/ranlib" CACHE FILEPATH "" FORCE)
TOOLCHAIN
  echo "zig $("$zig" version): $ZIG_TARGET, cpu $ZIG_CPU; Rust $RUST_TARGET"
}

if [[ "$OS" == linux* ]]; then
  linux_target
  if [[ "${GFPIPE_NO_ZIG:-0}" == 1 ]]; then
    [[ "$OS" == linux && "$ARCH" == "$(host_arch)" ]] ||
      fail "GFPIPE_NO_ZIG=1 builds only linux $(host_arch)"
    unset GLIBC
  else
    write_zig_toolchain
    if command -v rustup >/dev/null &&
      ! rustup target list --installed | grep -qx "$RUST_TARGET"; then
      rustup target add "$RUST_TARGET"
    fi
    CMAKE_EXTRA+=(
      -DCMAKE_TOOLCHAIN_FILE="$BUILD/zig/toolchain.cmake"
      -DRust_CARGO_TARGET="$RUST_TARGET"
      -DGFPIPE_STRIP_AT_LINK=ON
      -DGFPIPE_LINKER_ICF=OFF
    )
    # Another architecture runs under qemu-user; for glibc, with that
    # architecture's libc.
    if [[ "$ARCH" != "$(host_arch)" && "${GFPIPE_SKIP_RUN:-0}" != 1 ]]; then
      qemu="$(command -v "qemu-$QEMU")" ||
        fail "qemu-$QEMU not found: install qemu-user, or set GFPIPE_SKIP_RUN=1"
      EMULATOR=("$qemu")
      if [[ "$OS" == linux ]]; then
        [[ -d "$SYSROOT" ]] ||
          fail "$SYSROOT not found: install its libc6-*-cross package, or set GFPIPE_SKIP_RUN=1"
        EMULATOR+=(-L "$SYSROOT")
      fi
    fi
  fi
fi

# GitVersion.cmake asks GITHUB_REF for the branch first, but in this repo's CI
# that names a branch of gfpipe, not of GpgFrontend.
unset GITHUB_REF

# Under MSYS2, hand the native CMake Windows paths rather than relying on
# MSYS2's automatic argument conversion.
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }

# CMake keeps the compiler of the first configure and ignores a new toolchain
# file, so a build directory is never reused with another compiler.
if [[ "$OS" == linux* ]]; then
  have_cxx="$(sed -n 's/^set(CMAKE_CXX_COMPILER "\(.*\)")$/\1/p' \
    "$BUILD"/CMakeFiles/*/CMakeCXXCompiler.cmake 2>/dev/null | head -n1 || true)"
  if [[ "${GFPIPE_NO_ZIG:-0}" == 1 ]]; then
    stale=$([[ "$have_cxx" == */zig/c++ ]] && echo 1 || echo 0)
  else
    stale=$([[ -n "$have_cxx" && "$have_cxx" != "$BUILD/zig/c++" ]] && echo 1 || echo 0)
  fi
  [[ "$stale" == 0 ]] || fail "$BUILD was configured with $have_cxx; remove it or set GFPIPE_BUILD_DIR"
fi

echo "== configure $LEG"
cmake -S "$(native "$ROOT")" -B "$(native "$BUILD")" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DGF_SOURCE_DIR="$(native "$GF_SRC")" \
  -DGPGFRONTEND_VERSION_REF="${GF_VERSION_REF:-}" \
  -DGFPIPE_BUILD_TEST_TOOLS="$([[ "$TESTS" == 1 ]] && echo ON || echo OFF)" \
  ${CMAKE_EXTRA[@]+"${CMAKE_EXTRA[@]}"}

echo "== build $LEG"
cmake --build "$(native "$BUILD")" --target gfpipe
# gfpack-make makes the suite's key packages; it is never staged.
[[ "$TESTS" == 0 ]] || cmake --build "$(native "$BUILD")" --target gfpack-make

# The version core is what `gfpipe version` prints.
VERSION_CORE="$(sed -n 's/^CMAKE_PROJECT_VERSION:STATIC=//p' "$BUILD/CMakeCache.txt")"
[[ -n "$VERSION_CORE" ]] || fail "no project version in $BUILD/CMakeCache.txt"

STAGE="$BUILD/stage/gfpipe-$LEG"
rm -rf "${STAGE:?}"
mkdir -p "$STAGE"
cp "$BUILD/$EXE" "$STAGE/$EXE"

# zig builds were stripped when linked: the host's strip may not know their
# architecture.
if ! grep -q '^GFPIPE_STRIP_AT_LINK:BOOL=ON' "$BUILD/CMakeCache.txt"; then
  echo "== strip"
  STRIP="strip"
  command -v strip >/dev/null || STRIP=llvm-strip
  case "$OS" in
    macos) "$STRIP" -x "$STAGE/$EXE" ;;
    *) "$STRIP" "$STAGE/$EXE" ;;
  esac
fi

echo "== smoke test"
GFPIPE_MAX_GLIBC="${GLIBC:-${GFPIPE_MAX_GLIBC:-}}" \
GFPIPE_EMULATOR="${EMULATOR[*]+${EMULATOR[*]}}" \
  "$ROOT/scripts/smoke.sh" "$STAGE/$EXE" "$OS" "$ARCH" "$VERSION_CORE"

if [[ "$TESTS" == 1 ]]; then
  echo "== test suite"
  tier="${GFPIPE_TEST_TIER:-full}"
  [[ -n "${GFPIPE_TEST_TIER:-}" || ${#EMULATOR[@]} -eq 0 ]] || tier=quick
  test_args=(--gfpack-make "$(native "$BUILD/gfpack-make${EXE#gfpipe}")" --tier "$tier")
  [[ ${#EMULATOR[@]} -eq 0 ]] || test_args+=(--emulator "${EMULATOR[*]}")
  [[ -z "${GFPIPE_TEST_SEED:-}" ]] || test_args+=(--seed "$GFPIPE_TEST_SEED")
  "${PYTHON:-python3}" "$ROOT/tests/run.py" "$(native "$STAGE/$EXE")" "${test_args[@]}"
fi

case "$OS" in
  linux) runs_on="Linux with glibc ${GLIBC:-of the build host} or later" ;;
  linux-musl) runs_on="any Linux; statically linked, so without the system key store" ;;
  macos) runs_on="macOS ${MACOSX_DEPLOYMENT_TARGET:-of the build host} or later" ;;
  windows) runs_on="Windows 10 or later" ;;
esac

cp "$GF_SRC/COPYING" "$STAGE/COPYING"
cat >"$STAGE/README.txt" <<README
gfpipe $VERSION_CORE ($LEG)

gfpipe is GpgFrontend's command line helper: basic OpenPGP operations
(sign, verify, encrypt, decrypt) with the keys of a GpgFrontend key package,
for pipes and for git. Run "gfpipe --help" for its usage.

Runs on $runs_on.

Built from GpgFrontend commit $(git -C "$GF_SRC" rev-parse HEAD 2>/dev/null || echo unknown).
Source: https://github.com/saturneric/GpgFrontend
Builds: https://github.com/saturneric/gfpipe/releases

gfpipe is free software under the GNU General Public License, version 3 or
later; see COPYING.
README

echo "== package"
NAME="gfpipe-$LEG"
cd "$BUILD/stage"
if [[ "$OS" == windows ]]; then
  rm -f "${OUT:?}/${NAME:?}.zip"
  zip -9 -r -X "$OUT/$NAME.zip" "$NAME"
  echo "wrote $OUT/$NAME.zip"
else
  rm -f "${OUT:?}/${NAME:?}.tar.gz"
  tar -czf "$OUT/$NAME.tar.gz" "$NAME"
  echo "wrote $OUT/$NAME.tar.gz"
fi
