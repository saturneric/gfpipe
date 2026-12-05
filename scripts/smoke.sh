#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Check that a gfpipe binary runs on its own and names the right version.
#
#   scripts/smoke.sh GFPIPE OS ARCH VERSION_CORE
#
#   OS    linux | macos | windows
#   ARCH  x86_64 | arm64 | universal (macos only)
#
#   GFPIPE_MAX_GLIBC  Linux only: fail if the binary needs a newer glibc
#                     symbol version than this (e.g. 2.28)

set -euo pipefail

[[ $# -eq 4 ]] || { echo "usage: $0 GFPIPE OS ARCH VERSION_CORE" >&2; exit 2; }
BIN="$1"
OS="$2"
ARCH="$3"
VERSION_CORE="$4"

[[ -f "$BIN" ]] || { echo "error: $BIN not found" >&2; exit 1; }
fail() { echo "error: $*" >&2; exit 1; }
indent() { sed 's/^/  /'; }

objdump_tool() {
  if command -v objdump >/dev/null; then echo objdump
  elif command -v llvm-objdump >/dev/null; then echo llvm-objdump
  else fail "neither objdump nor llvm-objdump found"
  fi
}

case "$OS" in
  linux)
    # Only glibc's own parts (split into libdl, libpthread, librt and libutil
    # before 2.34): libstdc++ is linked in, and libsecret and gcr are opened
    # at runtime. libgcc_s stays: the Rust standard library asks for it to
    # unwind, and every glibc system has it (glibc itself loads it).
    needed="$(objdump -p "$BIN" | awk '$1 == "NEEDED" { print $2 }')"
    echo "NEEDED:"; indent <<<"$needed"
    bad="$(grep -Ev '^(libc\.so\.6|libm\.so\.6|libdl\.so\.2|libpthread\.so\.0|librt\.so\.1|libutil\.so\.1|libgcc_s\.so\.1|ld-linux[-a-z0-9_]*\.so\.[0-9]+)$' <<<"$needed" || true)"
    [[ -z "$bad" ]] || fail "unexpected shared libraries: $(tr '\n' ' ' <<<"$bad")"

    glibc="$(objdump -T "$BIN" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n1)"
    echo "highest glibc symbol version: ${glibc:-none}"
    if [[ -n "${GFPIPE_MAX_GLIBC:-}" && -n "$glibc" ]]; then
      top="$(printf '%s\n%s\n' "$glibc" "$GFPIPE_MAX_GLIBC" | sort -V | tail -n1)"
      [[ "$top" == "$GFPIPE_MAX_GLIBC" ]] || fail "needs glibc $glibc, more than $GFPIPE_MAX_GLIBC"
    fi

    case "$ARCH" in
      x86_64) want='x86-64' ;;
      arm64) want='aarch64' ;;
      *) fail "unknown arch $ARCH" ;;
    esac
    file_fmt="$(objdump -f "$BIN" | sed -n 's/.*architecture: \([^,]*\).*/\1/p')"
    echo "architecture: $file_fmt"
    [[ "$file_fmt" == *"$want"* ]] || fail "expected $want, got $file_fmt"
    ;;

  windows)
    # Only Windows' own DLLs: anything named lib*.dll is a MinGW runtime
    # (libstdc++, libgcc_s, libwinpthread, libc++, libunwind) that would have
    # to sit beside the exe.
    dlls="$("$(objdump_tool)" -p "$BIN" | sed -n 's/.*DLL Name: *//p' | tr -d '\r')"
    echo "DLL imports:"; indent <<<"$dlls"
    bad="$(grep -i '^lib' <<<"$dlls" || true)"
    [[ -z "$bad" ]] || fail "imports non-system DLLs: $(tr '\n' ' ' <<<"$bad")"

    case "$ARCH" in
      x86_64) want='x86-64|x86_64|amd64' ;;
      arm64) want='aarch64|arm64' ;;
      *) fail "unknown arch $ARCH" ;;
    esac
    file_fmt="$("$(objdump_tool)" -f "$BIN" | tr -d '\r' | grep -iE 'architecture|file format' | tr '\n' ' ')"
    echo "format: $file_fmt"
    grep -qiE "$want" <<<"$file_fmt" || fail "expected $ARCH, got $file_fmt"
    ;;

  macos)
    # Library lines are indented; a universal binary has one header line per
    # architecture.
    libs="$(otool -L "$BIN" | awk '/^[[:space:]]/ { print $1 }' | sort -u)"
    echo "linked libraries:"; indent <<<"$libs"
    bad="$(grep -Ev '^(/usr/lib/|/System/Library/)' <<<"$libs" || true)"
    [[ -z "$bad" ]] || fail "links libraries outside the system: $(tr '\n' ' ' <<<"$bad")"

    archs="$(lipo -archs "$BIN")"
    echo "architectures: $archs"
    case "$ARCH" in
      x86_64) [[ "$archs" == "x86_64" ]] ;;
      arm64) [[ "$archs" == "arm64" ]] ;;
      universal) [[ "$archs" == *x86_64* && "$archs" == *arm64* ]] ;;
      *) false ;;
    esac || fail "expected $ARCH, got $archs"
    ;;

  *) fail "unknown OS $OS" ;;
esac

# Run a copy from an empty folder with nothing but the system on PATH, so it
# cannot pick up a library or DLL from the build tree.
run_dir="$(mktemp -d)"
trap 'rm -rf "$run_dir"' EXIT
cp "$BIN" "$run_dir/"
name="$(basename "$BIN")"
case "$OS" in
  windows) sys_path="/c/Windows/System32:/c/Windows" ;;
  *) sys_path="/usr/bin:/bin" ;;
esac

# Windows keeps its environment (SystemRoot and friends are needed to start a
# process); elsewhere the environment is emptied.
if [[ "$OS" == windows ]]; then
  got="$(cd "$run_dir" && PATH="$sys_path" GFPIPE_NO_KEYSTORE=1 GFPIPE_NO_PROMPT=1 \
    "./$name" version | tr -d '\r')"
else
  got="$(cd "$run_dir" && env -i PATH="$sys_path" HOME="$run_dir" \
    GFPIPE_NO_KEYSTORE=1 GFPIPE_NO_PROMPT=1 "./$name" version)"
fi
want="gfpipe (GpgFrontend) $VERSION_CORE"
echo "version:"; indent <<<"$got"
[[ "$(head -n1 <<<"$got")" == "$want" ]] || fail "expected the first line to be '$want'"

echo "smoke test passed: $BIN ($OS-$ARCH)"
