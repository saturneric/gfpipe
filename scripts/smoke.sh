#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Check that a gfpipe binary runs on its own and names the right version.
#
#   scripts/smoke.sh GFPIPE OS ARCH VERSION_CORE
#
#   OS    linux | linux-musl | macos | windows
#   ARCH  x86_64 | arm64 | armv7 | i686 | riscv64 | ppc64le | s390x |
#         loongarch64 (linux) | universal (macos)
#
#   GFPIPE_MAX_GLIBC  linux only: fail if the binary needs a newer glibc
#                     symbol version than this (e.g. 2.17)
#   GFPIPE_EMULATOR   command to run the binary with, for another
#                     architecture (e.g. "qemu-ppc64le -L /usr/powerpc64le-linux-gnu")
#   GFPIPE_SKIP_RUN=1 check the binary only, do not run it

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
  linux|linux-musl)
    # readelf, unlike objdump, reads every architecture.
    case "$ARCH" in
      x86_64)      machine='Advanced Micro Devices X86-64'; class=ELF64 ;;
      arm64)       machine='AArch64';     class=ELF64 ;;
      armv7)       machine='ARM';         class=ELF32 ;;
      i686)        machine='Intel 80386'; class=ELF32 ;;
      riscv64)     machine='RISC-V';      class=ELF64 ;;
      ppc64le)     machine='PowerPC64*';  class=ELF64 ;;
      s390x)       machine='IBM S/390';   class=ELF64 ;;
      loongarch64) machine='LoongArch';   class=ELF64 ;;
      *) fail "unknown arch $ARCH" ;;
    esac
    header="$(readelf -hW "$BIN")"
    got_machine="$(sed -n 's/^ *Machine: *//p' <<<"$header")"
    got_class="$(sed -n 's/^ *Class: *//p' <<<"$header")"
    got_data="$(sed -n 's/^ *Data: *//p' <<<"$header")"
    echo "ELF: $got_class, $got_data, $got_machine"
    # shellcheck disable=SC2053 # $machine is a pattern
    [[ "$got_machine" == $machine && "$got_class" == "$class" ]] ||
      fail "expected $class $machine for $ARCH"
    [[ "$ARCH" != ppc64le || "$got_data" == *little* ]] || fail "expected little endian"

    needed="$(readelf -dW "$BIN" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')"
    interp="$(readelf -lW "$BIN" | sed -n 's/.*Requesting program interpreter: \(.*\)\]/\1/p')"
    if [[ "$OS" == linux-musl ]]; then
      # Fully static: no loader and no shared library at all.
      [[ -z "$needed" && -z "$interp" ]] ||
        fail "not static: interpreter '${interp}', needs $(tr '\n' ' ' <<<"$needed")"
      echo "statically linked"
    else
      # Only glibc's own parts (split into libdl, libpthread, librt and
      # libutil before 2.34): the C++ runtime is linked in, and libsecret and
      # gcr are opened at runtime. libgcc_s is allowed for host builds with
      # GCC, where the Rust standard library asks for it to unwind; every
      # glibc system has it (glibc itself loads it).
      echo "interpreter: $interp"
      echo "NEEDED:"; indent <<<"$needed"
      bad="$(grep -Ev '^(libc\.so\.6|libm\.so\.6|libdl\.so\.2|libpthread\.so\.0|librt\.so\.1|libutil\.so\.1|libgcc_s\.so\.1|ld(64)?(-linux)?[-a-z0-9_]*\.so\.[0-9]+)$' <<<"$needed" || true)"
      [[ -z "$bad" ]] || fail "unexpected shared libraries: $(tr '\n' ' ' <<<"$bad")"

      glibc="$(readelf -VW "$BIN" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)*' | sed 's/GLIBC_//' | sort -uV | tail -n1)"
      echo "highest glibc symbol version: ${glibc:-none}"
      if [[ -n "${GFPIPE_MAX_GLIBC:-}" && -n "$glibc" ]]; then
        top="$(printf '%s\n%s\n' "$glibc" "$GFPIPE_MAX_GLIBC" | sort -V | tail -n1)"
        [[ "$top" == "$GFPIPE_MAX_GLIBC" ]] || fail "needs glibc $glibc, more than $GFPIPE_MAX_GLIBC"
      fi
    fi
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

if [[ "${GFPIPE_SKIP_RUN:-0}" == 1 ]]; then
  echo "smoke test passed without running: $BIN ($OS-$ARCH)"
  exit 0
fi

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
emulator=()
[[ -z "${GFPIPE_EMULATOR:-}" ]] || read -ra emulator <<<"$GFPIPE_EMULATOR"
[[ ${#emulator[@]} -eq 0 ]] || echo "running under: ${emulator[*]}"

# Windows keeps its environment (SystemRoot and friends are needed to start a
# process); elsewhere the environment is emptied.
if [[ "$OS" == windows ]]; then
  got="$(cd "$run_dir" && PATH="$sys_path" GFPIPE_NO_KEYSTORE=1 GFPIPE_NO_PROMPT=1 \
    "./$name" version | tr -d '\r')"
else
  got="$(cd "$run_dir" && env -i PATH="$sys_path" HOME="$run_dir" \
    GFPIPE_NO_KEYSTORE=1 GFPIPE_NO_PROMPT=1 ${emulator[@]+"${emulator[@]}"} "./$name" version)"
fi
want="gfpipe (GpgFrontend) $VERSION_CORE"
echo "version:"; indent <<<"$got"
[[ "$(head -n1 <<<"$got")" == "$want" ]] || fail "expected the first line to be '$want'"

echo "smoke test passed: $BIN ($OS-$ARCH)"
