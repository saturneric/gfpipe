# SPDX-License-Identifier: GPL-3.0-or-later
"""The reference implementations: GnuPG (gpg) and Sequoia (sq), and git."""

from __future__ import annotations

import contextlib
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading
from typing import Optional, Sequence


class ToolError(RuntimeError):
    pass


class Done:
    def __init__(self, argv, rc, out, err):
        self.argv, self.rc, self.out, self.err = argv, rc, out, err

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def text(self) -> str:
        return self.err.decode("utf-8", "replace")


def _run(argv, input: bytes = b"", env=None, check: bool = True, timeout: float = 300,
         cwd=None) -> Done:
    p = subprocess.run(argv, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=env, timeout=timeout, cwd=cwd)
    d = Done(argv, p.returncode, p.stdout, p.stderr)
    if check and p.returncode != 0:
        raise ToolError(f"{' '.join(map(str, argv))[:300]} failed ({p.returncode}): "
                        f"{d.text()[-800:]}")
    return d


class _SharedLock:
    """Many readers or one writer, writers first; the writer's own thread
    may read while it writes."""

    def __init__(self):
        self._cond = threading.Condition()
        self._readers = 0
        self._writer: Optional[int] = None
        self._waiting = 0

    @contextlib.contextmanager
    def shared(self):
        me = threading.get_ident()
        if self._writer == me:
            yield
            return
        with self._cond:
            while self._writer is not None or self._waiting:
                self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._cond:
                self._readers -= 1
                self._cond.notify_all()

    @contextlib.contextmanager
    def exclusive(self):
        with self._cond:
            self._waiting += 1
            while self._writer is not None or self._readers:
                self._cond.wait()
            self._waiting -= 1
            self._writer = threading.get_ident()
        try:
            yield
        finally:
            with self._cond:
                self._writer = None
                self._cond.notify_all()


class Gpg:
    """gpg with a private home of its own.

    Cases share the home and run gpg at once. gpg replaces its keyring
    file by renaming, so a gpg that reads while another writes can find no
    keyring at all ("keydb_search failed: No such file or directory").
    Every run therefore holds the home's lock shared, and whatever changes
    the keyring while cases run holds it with writing().
    """

    def __init__(self, exe: str, root: pathlib.Path):
        self.exe = exe
        # Short, so gpg-agent's socket path stays within the limit.
        base = None if os.name == "nt" else "/tmp"
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="gfpt-gpg-", dir=base))
        os.chmod(self.home, 0o700)
        # default-preference-list: gpg's own default without OCB ("A2").
        # Upstream gnupg 2.4 and 2.5 (Homebrew's) give new keys the AEAD
        # feature flag and then encrypt to them with OCB, the non-standard
        # packet 20 gfpipe refuses; Debian's gnupg is patched not to. Keys
        # without the flag get SEIPD v1 from every gnupg.
        (self.home / "gpg.conf").write_text(
            "trust-model always\nno-auto-key-retrieve\n"
            "default-preference-list AES256 AES192 AES 3DES SHA512 SHA384 SHA256 SHA224 SHA1"
            " ZLIB BZIP2 ZIP Uncompressed\n")
        # auto-expand-secmem: with many cases decrypting at once, the agent's
        # fixed secure memory runs out ("Cannot allocate memory").
        (self.home / "gpg-agent.conf").write_text("allow-loopback-pinentry\nauto-expand-secmem 0x30000\n")
        self.env = dict(os.environ, GNUPGHOME=str(self.home), LC_ALL="C", TZ="UTC")
        out = _run([exe, "--version"]).out.decode()
        self.version = tuple(int(x) for x in out.split()[2].split(".")[:2])
        self._lock = _SharedLock()

    def reading(self):
        """Hold the home for a gpg started some other way (by git)."""
        return self._lock.shared()

    def writing(self):
        """Hold the home alone, to change the keyring while cases run."""
        return self._lock.exclusive()

    def run(self, *args, input: bytes = b"", passphrase: Optional[str] = "",
            check: bool = True, cwd=None, faked_time: Optional[str] = None) -> Done:
        """faked_time: gpg's --faked-system-time (e.g. 20200101T000000!)."""
        argv = [self.exe, "--batch", "--yes", "--no-tty", "--quiet"]
        if faked_time:
            argv += ["--faked-system-time", faked_time]
        if passphrase is not None:
            argv += ["--pinentry-mode", "loopback", "--passphrase", passphrase]
        argv += [str(a) for a in args]
        with self._lock.shared():
            return _run(argv, input=input, env=self.env, check=check, cwd=cwd)

    def verify(self, sig_or_msg: pathlib.Path, data: Optional[pathlib.Path] = None) -> Done:
        args = ["--status-fd", "1", "--verify", str(sig_or_msg)]
        if data is not None:
            args.append(str(data))
        return self.run(*args, check=False)

    def close(self) -> None:
        gpgconf = shutil.which("gpgconf")
        if gpgconf:
            _run([gpgconf, "--kill", "all"], env=self.env, check=False)
        shutil.rmtree(self.home, ignore_errors=True)


class Sq:
    """sq without a home: every key and certificate is given as a file."""

    def __init__(self, exe: str):
        self.exe = exe
        out = _run([exe, "version"]).err.decode() + _run([exe, "version"]).out.decode()
        self.version = out.split("\n", 1)[0]
        self.env = dict(os.environ, LC_ALL="C", TZ="UTC")

    def run(self, *args, input: bytes = b"", check: bool = True,
            password_file: Optional[pathlib.Path] = None) -> Done:
        argv = [self.exe, "--home=none", "--batch"]
        if password_file is not None:
            argv += ["--password-file", str(password_file)]
        argv += [str(a) for a in args]
        return _run(argv, input=input, env=self.env, check=check)


class Tools:
    def __init__(self, root: pathlib.Path, required: Sequence[str]):
        self.paths = {t: shutil.which(t) for t in ("gpg", "sq", "git", "openssl")}
        missing = [t for t in required if not self.paths.get(t)]
        if missing:
            raise ToolError(f"required tools not found: {', '.join(missing)}")
        self.gpg = Gpg(self.paths["gpg"], root) if self.paths["gpg"] else None
        self.sq = Sq(self.paths["sq"]) if self.paths["sq"] else None
        self.git = self.paths["git"]
        self.openssl = self.paths["openssl"]

    def have(self, tool: str) -> bool:
        return bool(self.paths.get(tool))

    def close(self) -> None:
        if self.gpg:
            self.gpg.close()
