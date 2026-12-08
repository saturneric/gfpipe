# SPDX-License-Identifier: GPL-3.0-or-later
"""Running gfpipe, and the checks every run of it must pass."""

from __future__ import annotations

import dataclasses
import functools
import itertools
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Optional, Sequence

from .core import Fail

# gfpipe's own command words (its first argument), after which options may
# go anywhere; before anything else, options make the gpg form.
COMMANDS = {"sign", "verify", "encrypt", "decrypt", "keys", "export",
            "passphrase", "version", "help"}

_counter = itertools.count()


@dataclasses.dataclass
class Result:
    argv: list
    rc: int
    out: bytes
    err: bytes
    status_lines: list
    seconds: float
    # The status file exactly as gfpipe wrote it.
    status_raw: bytes = b""

    @property
    def err_text(self) -> str:
        return self.err.decode("utf-8", "replace")

    def status(self, keyword: str) -> list:
        """The status lines (without "[GNUPG:] ") that start with keyword."""
        return [s for s in self.status_lines if s.split(" ", 1)[0] == keyword]

    def has(self, keyword: str) -> bool:
        return bool(self.status(keyword))

    def fields(self, keyword: str) -> list:
        """The space-separated arguments of each status line with keyword."""
        return [s.split(" ")[1:] for s in self.status(keyword)]

    def keywords(self) -> list:
        return [s.split(" ", 1)[0] for s in self.status_lines]

    def describe(self) -> str:
        err = self.err_text.strip().replace("\n", " | ")
        if len(err) > 300:
            err = err[:300] + "..."
        kws = " ".join(self.keywords())
        return f"exit {self.rc}; status: {kws or '-'}; stderr: {err or '-'}"


def parse_status(data: bytes) -> list:
    """Status lines, split at LF only: a status line ends with LF and with
    nothing else, so a CR or other separator inside one (an injection) stays
    inside it instead of making a line of its own."""
    lines = []
    for raw in data.split(b"\n"):
        if raw.startswith(b"[GNUPG:] "):
            lines.append(raw[len(b"[GNUPG:] "):].decode("utf-8", "replace"))
    return lines


_KEYWORD = re.compile(rb"^\[GNUPG:\] [A-Z][A-Z0-9_]*( |$)")


def status_problems(raw: bytes, only_status: bool = False) -> list:
    """What is wrong with status output: every line must be a whole status
    line (keyword, LF-terminated) without CR, NUL or invalid UTF-8.
    only_status checks just the lines that start like status lines, for a
    stream status shares with other output (--status-fd 2)."""
    out = []
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    elif lines and not only_status:
        out.append(f"last line not terminated: {lines[-1][:80]!r}")
    for line in lines:
        if only_status and not line.startswith(b"[GNUPG:]"):
            continue
        if not _KEYWORD.match(line):
            out.append(f"not a status line: {line[:120]!r}")
        elif b"\r" in line or b"\x00" in line:
            out.append(f"CR or NUL inside a status line: {line[:120]!r}")
        else:
            try:
                line.decode("utf-8")
            except UnicodeDecodeError:
                out.append(f"invalid UTF-8 in a status line: {line[:120]!r}")
    return out


def expect_status_wellformed(r: "Result", what: str = "", stream: Optional[bytes] = None) -> None:
    """The status file (or, given, a stream shared with other output) holds
    nothing but well-formed status lines."""
    pre = f"{what}: " if what else ""
    probs = status_problems(r.status_raw if stream is None else stream,
                            only_status=stream is not None)
    if probs:
        raise Fail(f"{pre}malformed status output: {'; '.join(probs[:4])}")


class Gfpipe:
    """One gfpipe executable, with the packages it is run against."""

    def __init__(self, exe: str, emulator: Sequence[str], root: pathlib.Path,
                 timeout: float):
        self.exe = str(exe)
        self.emulator = list(emulator)
        self.root = root
        self.timeout = timeout
        self.packages: dict = {}  # name -> (path, key text or None)
        # An empty directory to run in, so nothing beside gfpipe is found.
        self.run_dir = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=root))

    @functools.cached_property
    def address_bits(self) -> int:
        """32 for a 32-bit gfpipe (ELF class or PE machine), else 64."""
        try:
            with open(self.exe, "rb") as fh:
                head = fh.read(4096)
        except OSError:
            return 64
        if head[:4] == b"\x7fELF":
            return 32 if head[4] == 1 else 64
        if head[:2] == b"MZ" and len(head) >= 0x40:
            pe = int.from_bytes(head[0x3C:0x40], "little")
            if head[pe:pe + 4] == b"PE\0\0":
                machine = int.from_bytes(head[pe + 4:pe + 6], "little")
                return 32 if machine in (0x14C, 0x1C4) else 64  # i386, ARMv7
        return 64

    def can_limit_memory(self) -> bool:
        return sys.platform.startswith("linux") and not self.emulator and bool(shutil.which("prlimit"))

    def base_env(self) -> dict:
        if os.name == "nt":
            env = dict(os.environ)
            for k in list(env):
                if k.startswith("GFPIPE_"):
                    del env[k]
        else:
            env = {"PATH": "/usr/bin:/bin", "HOME": str(self.run_dir),
                   "LC_ALL": "C", "TZ": "UTC"}
            tmp = os.environ.get("TMPDIR")
            if tmp:
                env["TMPDIR"] = tmp
        env["GFPIPE_NO_KEYSTORE"] = "1"
        env["GFPIPE_NO_PROMPT"] = "1"
        return env

    def run(self, *args, input: bytes = b"", pack: Optional[str] = "main",
            env: Optional[dict] = None, timeout: Optional[float] = None,
            cwd: Optional[pathlib.Path] = None, status: bool = True,
            stdin=None, pass_fds: Sequence[int] = (), check: bool = True,
            allow_rc: Sequence[int] = (0, 1, 2), mem_limit: Optional[int] = None,
            stdout_path: Optional[pathlib.Path] = None) -> Result:
        """Run gfpipe once and apply the checks every run must pass.

        pack names a package from self.packages (given through GFPIPE_KEYPACK
        and GFPIPE_KEY), or None for none. status adds --status-file so the
        status lines can be read whatever the platform. mem_limit caps the
        address space (Linux, not under an emulator); stdout_path sends
        standard output to a file instead of memory.
        """
        args = [str(a) for a in args]
        e = self.base_env()
        if pack is not None:
            path, key = self.packages[pack]
            e["GFPIPE_KEYPACK"] = str(path)
            if key is not None:
                e["GFPIPE_KEY"] = key
        if env:
            for k, v in env.items():
                if v is None:
                    e.pop(k, None)
                else:
                    e[k] = v
        status_path = None
        if status:
            status_path = self.root / f"status-{next(_counter)}"
            opt = ["--status-file", str(status_path)]
            if args and args[0] in COMMANDS:
                args = args[:1] + opt + args[1:]
            else:
                args = opt + args
        argv = self.emulator + [self.exe] + args
        t = timeout if timeout is not None else self.timeout
        if mem_limit is not None and self.can_limit_memory():
            # prlimit rather than preexec_fn, which is unsafe with threads.
            argv = [shutil.which("prlimit"), f"--as={mem_limit}", "--"] + argv
        out_f = open(stdout_path, "wb") if stdout_path is not None else None
        start = time.monotonic()
        try:
            p = subprocess.run(
                argv, input=None if stdin is not None else input,
                stdin=stdin, stdout=out_f or subprocess.PIPE, stderr=subprocess.PIPE,
                env=e, cwd=str(cwd or self.run_dir), timeout=t,
                pass_fds=tuple(pass_fds) if os.name == "posix" else ())
        except subprocess.TimeoutExpired as ex:
            raise Fail(f"gfpipe hung: no exit within {t:.0f}s ({' '.join(args)[:200]})") from ex
        finally:
            if out_f is not None:
                out_f.close()
        seconds = time.monotonic() - start
        lines, raw = [], b""
        if status_path is not None and status_path.exists():
            raw = status_path.read_bytes()
            lines = parse_status(raw)
            status_path.unlink()
        r = Result(argv, p.returncode, p.stdout or b"", p.stderr, lines, seconds, raw)
        if check:
            invariants(r, allow_rc)
        return r


def invariants(r: Result, allow_rc: Sequence[int] = (0, 1, 2)) -> None:
    """What must hold for any run, whatever the input."""
    if r.rc < 0:
        try:
            name = signal.Signals(-r.rc).name
        except ValueError:
            name = str(-r.rc)
        raise Fail(f"gfpipe was killed by signal {name}; {r.describe()}")
    # A native crash on Windows shows as an NTSTATUS exit code; under qemu a
    # signal shows as 128+n from the emulator.
    if r.rc >= 0xC0000000 or 128 < r.rc < 160:
        raise Fail(f"gfpipe crashed (exit {r.rc:#x}); {r.describe()}")
    # Rust's default panic exit code, when a panic escapes the C boundary.
    if r.rc == 101:
        raise Fail(f"gfpipe panicked (exit 101); {r.describe()}")
    if r.rc not in allow_rc:
        raise Fail(f"unexpected exit code {r.rc}; {r.describe()}")
    if b"internal error" in r.err:
        raise Fail(f"gfpipe panicked (internal error); {r.describe()}")
    if b"panicked at" in r.err or b"RUST_BACKTRACE" in r.err or b"' panicked" in r.err \
            or b"stack overflow" in r.err:
        raise Fail(f"gfpipe panicked; {r.describe()}")
    lowered = r.err.lower()
    if b"passphrase:" in lowered and b"enter" in lowered:
        raise Fail(f"gfpipe prompted for a passphrase without a terminal; {r.describe()}")


# --- expectations shared by many cases --------------------------------------


def expect_good(r: Result, what: str = "", output: Optional[bytes] = None) -> None:
    """A signature that must verify: exit 0, GOODSIG and VALIDSIG, nothing bad."""
    pre = f"{what}: " if what else ""
    if r.rc != 0 or not r.has("GOODSIG") or r.has("BADSIG") or r.has("ERRSIG"):
        raise Fail(f"{pre}expected a good signature; {r.describe()}")
    if not r.has("VALIDSIG"):
        raise Fail(f"{pre}GOODSIG without VALIDSIG; {r.describe()}")
    if output is not None and r.out != output:
        raise Fail(f"{pre}verified, but the output differs from the signed data: "
                   f"{r.out[:80]!r} vs {output[:80]!r}")


def expect_not_good(r: Result, what: str = "", rc: Optional[Sequence[int]] = None) -> None:
    """Anything but a good signature: non-zero exit, no GOODSIG or VALIDSIG."""
    pre = f"{what}: " if what else ""
    if r.rc == 0 or r.has("GOODSIG") or r.has("VALIDSIG"):
        raise Fail(f"{pre}accepted what it must reject; {r.describe()}")
    if rc is not None and r.rc not in rc:
        raise Fail(f"{pre}rejected, but with exit {r.rc} instead of {list(rc)}; {r.describe()}")


def expect_bad(r: Result, what: str = "") -> None:
    """A signature that is checked and wrong: exit 1 and BADSIG."""
    pre = f"{what}: " if what else ""
    expect_not_good(r, what)
    if r.rc != 1 or not r.has("BADSIG"):
        raise Fail(f"{pre}expected BADSIG and exit 1; {r.describe()}")


def expect_decrypted(r: Result, plaintext: bytes, what: str = "") -> None:
    pre = f"{what}: " if what else ""
    if r.rc != 0 or not r.has("DECRYPTION_OKAY") or r.has("DECRYPTION_FAILED"):
        raise Fail(f"{pre}expected to decrypt; {r.describe()}")
    if r.out != plaintext:
        raise Fail(f"{pre}decrypted to the wrong data: {r.out[:80]!r} vs {plaintext[:80]!r}")


def expect_not_decrypted(r: Result, what: str = "") -> None:
    """A message that must not decrypt: non-zero exit, no success lines."""
    pre = f"{what}: " if what else ""
    if r.rc == 0 or r.has("DECRYPTION_OKAY") or r.has("GOODMDC"):
        raise Fail(f"{pre}decrypted what it must refuse; {r.describe()}")


def expect_argon2_refused(r: Result, what: str = "") -> None:
    """A 32-bit gfpipe and Argon2 with 2 GiB, more than it can address: a
    clean refusal (a panic already fails in run) that says why."""
    expect_not_decrypted(r, what)
    expect_refused(r, what)
    if b"argon2" not in r.err.lower():
        pre = f"{what}: " if what else ""
        raise Fail(f"{pre}refused without naming Argon2; {r.describe()}")


def expect_refused(r: Result, what: str = "", output: bool = False) -> None:
    """A clean refusal: exit 2, and nothing on standard output."""
    pre = f"{what}: " if what else ""
    if r.rc != 2:
        raise Fail(f"{pre}expected exit 2; {r.describe()}")
    if not output and r.out:
        raise Fail(f"{pre}refused, but wrote {len(r.out)} bytes to standard output")
