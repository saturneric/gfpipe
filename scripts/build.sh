#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build, check and package gfpipe for one platform.
#
#   scripts/build.sh GF_SOURCE_DIR OS ARCH OUT_DIR
#
#   OS    linux | macos | windows
#   ARCH  x86_64 | arm64
#
# Writes OUT_DIR/gfpipe-OS-ARCH.tar.gz (.zip on Windows), holding the binary,
# GpgFrontend's COPYING and a README. Asset names carry no version so that
# release download links stay the same from one release to the next.
#
#   GFPIPE_BUILD_DIR  build directory (default build/OS-ARCH)
#   GF_VERSION_REF    GpgFrontend branch the commit is on (main, release/X.Y);
#                     decides whether an untagged build bumps the minor or the
#                     patch. Default: the checkout's own branch, if any.

set -euo pipefail

usage() { echo "usage: $0 GF_SOURCE_DIR linux|macos|windows x86_64|arm64 OUT_DIR" >&2; exit 2; }
[[ $# -eq 4 ]] || usage

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GF_SRC="$(cd "$1" && pwd)"
OS="$2"
ARCH="$3"
mkdir -p "$4"
OUT="$(cd "$4" && pwd)"

case "$OS" in linux|macos|windows) ;; *) usage ;; esac
case "$ARCH" in x86_64|arm64) ;; *) usage ;; esac

LEG="$OS-$ARCH"
BUILD="${GFPIPE_BUILD_DIR:-$ROOT/build/$LEG}"
EXE=gfpipe
[[ "$OS" == windows ]] && EXE=gfpipe.exe

# GitVersion.cmake asks GITHUB_REF for the branch first, but in this repo's CI
# that names a branch of gfpipe, not of GpgFrontend.
unset GITHUB_REF

# Under MSYS2, hand the native CMake Windows paths rather than relying on
# MSYS2's automatic argument conversion.
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }

echo "== configure $LEG"
cmake -S "$(native "$ROOT")" -B "$(native "$BUILD")" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DGF_SOURCE_DIR="$(native "$GF_SRC")" \
  -DGPGFRONTEND_VERSION_REF="${GF_VERSION_REF:-}"

echo "== build $LEG"
cmake --build "$(native "$BUILD")" --target gfpipe

# The version core is what `gfpipe version` prints.
VERSION_CORE="$(sed -n 's/^CMAKE_PROJECT_VERSION:STATIC=//p' "$BUILD/CMakeCache.txt")"
[[ -n "$VERSION_CORE" ]] || { echo "error: no project version in $BUILD/CMakeCache.txt" >&2; exit 1; }

STAGE="$BUILD/stage/gfpipe-$LEG"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$BUILD/$EXE" "$STAGE/$EXE"

echo "== strip"
STRIP="strip"
command -v strip >/dev/null || STRIP=llvm-strip
case "$OS" in
  macos) "$STRIP" -x "$STAGE/$EXE" ;;
  *) "$STRIP" "$STAGE/$EXE" ;;
esac

echo "== smoke test"
"$ROOT/scripts/smoke.sh" "$STAGE/$EXE" "$OS" "$ARCH" "$VERSION_CORE"

cp "$GF_SRC/COPYING" "$STAGE/COPYING"
cat >"$STAGE/README.txt" <<README
gfpipe $VERSION_CORE ($LEG)

gfpipe is GpgFrontend's command line helper: basic OpenPGP operations
(sign, verify, encrypt, decrypt) with the keys of a GpgFrontend key package,
for pipes and for git. Run "gfpipe --help" for its usage.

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
  rm -f "$OUT/$NAME.zip"
  zip -9 -r -X "$OUT/$NAME.zip" "$NAME"
  echo "wrote $OUT/$NAME.zip"
else
  rm -f "$OUT/$NAME.tar.gz"
  tar -czf "$OUT/$NAME.tar.gz" "$NAME"
  echo "wrote $OUT/$NAME.tar.gz"
fi
