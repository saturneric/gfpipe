# SPDX-License-Identifier: GPL-3.0-or-later
"""Operations with gfpipe, gpg and sq that many case modules share.

Every helper takes the case's Ctx and writes its files into ctx.tmp. The
gfpipe helpers return proc.Result (checked by the per-run invariants); the
gpg and sq helpers return tools.Done or bytes and raise on failure unless
check=False.
"""

from __future__ import annotations

import pathlib
from typing import Optional, Sequence

from gfptest import craft, pgp
from gfptest.core import Fail, Skip
from gfptest.fixtures import Key

_n = 0


def _name(ctx, stem: str) -> pathlib.Path:
    global _n
    _n += 1
    return ctx.tmp / f"{stem}-{_n}"


def passphrase_args(ctx, key: Key) -> list:
    if not key.passphrase:
        return []
    return ["--passphrase-file", ctx.write(f"pp-{key.name}", key.passphrase + "\n")]


# --- gfpipe ---------------------------------------------------------------------

def gfp_sign(ctx, key: Key, data: bytes, mode: str = "inline", armor: bool = False,
             pack: str = "main", extra: Sequence[str] = ()):
    """mode: inline (-s), detach (-b) or clear (--clearsign)."""
    flag = {"inline": "-s", "detach": "-b", "clear": "--clearsign"}[mode]
    args = list(extra) + passphrase_args(ctx, key) + [flag, "-u", key.fpr]
    if armor:
        args.append("-a")
    return ctx.gfp.run(*args, input=data, pack=pack)


def gfp_signed(ctx, key: Key, data: bytes, mode: str = "inline", armor: bool = False,
               pack: str = "main") -> bytes:
    r = gfp_sign(ctx, key, data, mode, armor, pack)
    if r.rc != 0 or not r.out:
        raise Fail(f"gfpipe could not sign with {key.name} ({mode}); {r.describe()}")
    return r.out


def gfp_verify(ctx, sig: bytes, data: Optional[bytes] = None, pack: str = "main",
               extra: Sequence[str] = ()):
    """Verify a message (its content comes back in .out) or, with data, a
    detached signature."""
    s = ctx.write(f"{_name(ctx, 'sig').name}.asc", sig)
    if data is not None:
        d = ctx.write(f"{_name(ctx, 'data').name}", data)
        return ctx.gfp.run(*extra, "--verify", s, d, pack=pack)
    out = _name(ctx, "verified")
    r = ctx.gfp.run(*extra, "-o", out, "--verify", s, pack=pack)
    r.out = out.read_bytes() if out.exists() else b""
    return r


def gfp_encrypt(ctx, recipients: Sequence[Key], data: bytes, armor: bool = False,
                signer: Optional[Key] = None, pack: str = "main", extra: Sequence[str] = ()):
    args = list(extra)
    for k in recipients:
        args += ["-r", k.fpr]
    if signer is not None:
        args += passphrase_args(ctx, signer) + ["-s", "-u", signer.fpr]
    args.append("-e")
    if armor:
        args.append("-a")
    return ctx.gfp.run(*args, input=data, pack=pack)


def gfp_encrypted(ctx, recipients, data, **kw) -> bytes:
    r = gfp_encrypt(ctx, recipients, data, **kw)
    if r.rc != 0 or not r.out:
        raise Fail(f"gfpipe could not encrypt to {[k.name for k in recipients]}; {r.describe()}")
    return r.out


def gfp_decrypt(ctx, msg: bytes, pack: str = "main", key: Optional[Key] = None,
                passphrase: Optional[str] = None, extra: Sequence[str] = (),
                to_file: bool = False):
    m = ctx.write(f"{_name(ctx, 'msg').name}.asc", msg)
    args = list(extra)
    if key is not None:
        args += passphrase_args(ctx, key)
    if passphrase is not None:
        args += ["--passphrase-file", ctx.write(_name(ctx, "pp").name, passphrase + "\n")]
    if to_file:
        out = _name(ctx, "plain")
        r = ctx.gfp.run(*args, "-o", out, "-d", m, pack=pack)
        r.out = out.read_bytes() if out.exists() else b""
        r.out_path = out
        return r
    return ctx.gfp.run(*args, "-d", m, pack=pack)


def gfp_symmetric(ctx, data: bytes, passphrase: str, armor: bool = False,
                  extra: Sequence[str] = ()) -> bytes:
    pp = ctx.write(_name(ctx, "pp").name, passphrase + "\n")
    args = list(extra) + ["--passphrase-file", pp, "-c"]
    if armor:
        args.append("-a")
    r = ctx.gfp.run(*args, input=data, pack="main")
    if r.rc != 0 or not r.out:
        raise Fail(f"gfpipe -c failed; {r.describe()}")
    return r.out


# --- gpg ------------------------------------------------------------------------

def need_gpg_key(ctx, key: Key, secret: bool = False) -> None:
    ctx.need("gpg")
    if not (key.gpg_secret if secret else key.gpg_public):
        raise Skip(f"gpg cannot use {key.name} (v{key.version})")


def gpg_sign(ctx, key: Key, data: bytes, mode: str = "inline", armor: bool = False,
             extra: Sequence[str] = ()) -> bytes:
    need_gpg_key(ctx, key, secret=True)
    flag = {"inline": "-s", "detach": "-b", "clear": "--clearsign"}[mode]
    args = list(extra) + ["-u", key.fpr, flag]
    if armor:
        args.append("-a")
    return ctx.gpg.run(*args, input=data, passphrase=key.passphrase or "").out


def gpg_verify(ctx, sig: bytes, data: Optional[bytes] = None):
    ctx.need("gpg")
    s = ctx.write(f"{_name(ctx, 'gsig').name}.asc", sig)
    d = ctx.write(_name(ctx, "gdata").name, data) if data is not None else None
    return ctx.gpg.verify(s, d)


def gpg_good(done, fpr: str) -> bool:
    out = done.out.decode(errors="replace")
    return done.rc == 0 and "[GNUPG:] GOODSIG" in out and fpr in out


def gpg_encrypt(ctx, recipients: Sequence[Key], data: bytes, armor: bool = False,
                signer: Optional[Key] = None, extra: Sequence[str] = ()) -> bytes:
    for k in recipients:
        need_gpg_key(ctx, k)
    args = list(extra)
    for k in recipients:
        args += ["-r", k.fpr]
    if signer is not None:
        need_gpg_key(ctx, signer, secret=True)
        args += ["-s", "-u", signer.fpr]
    args.append("-e")
    if armor:
        args.append("-a")
    pp = signer.passphrase if signer is not None and signer.passphrase else ""
    return ctx.gpg.run(*args, input=data, passphrase=pp).out


def gpg_decrypt(ctx, msg: bytes, key: Optional[Key] = None, check: bool = True):
    ctx.need("gpg")
    pp = key.passphrase if key is not None and key.passphrase else ""
    return ctx.gpg.run("--status-fd", "2", "-d", input=msg, passphrase=pp, check=check)


# --- sq -------------------------------------------------------------------------

def sq_sign(ctx, key: Key, data: bytes, mode: str = "inline", armor: bool = True,
            extra: Sequence[str] = ()) -> bytes:
    ctx.need("sq")
    if key.passphrase:
        raise Skip("sq is given no passphrase for protected keys")
    d = ctx.write(_name(ctx, "sqdata").name, data)
    out = _name(ctx, "sqsig")
    args = ["sign", "--signer-file", key.sec, "--output", out] + list(extra)
    if mode == "detach":
        args += ["--signature-file", out]
        args.remove("--output")
        args.remove(out)
    elif mode == "clear":
        args.append("--cleartext")
    else:
        args.append("--message")
    if not armor and mode != "clear":
        args.append("--binary")
    ctx.sq.run(*args, d)
    return out.read_bytes()


def sq_verify(ctx, cert: Key, sig: bytes, data: Optional[bytes] = None):
    ctx.need("sq")
    s = ctx.write(f"{_name(ctx, 'sqv').name}.asc", sig)
    if data is not None:
        d = ctx.write(_name(ctx, "sqvd").name, data)
        return ctx.sq.run("verify", "--signer-file", cert.cert, "--signature-file", s, d,
                          check=False)
    return ctx.sq.run("verify", "--signer-file", cert.cert, "--message", s, check=False)


def sq_cleartext_verify(ctx, cert: Key, msg: bytes):
    ctx.need("sq")
    s = ctx.write(f"{_name(ctx, 'sqc').name}.asc", msg)
    return ctx.sq.run("verify", "--signer-file", cert.cert, "--cleartext", s, check=False)


def sq_encrypt(ctx, recipients: Sequence[Key], data: bytes, armor: bool = True,
               signer: Optional[Key] = None, profile: Optional[str] = None,
               extra: Sequence[str] = ()) -> bytes:
    ctx.need("sq")
    d = ctx.write(_name(ctx, "sqe").name, data)
    out = _name(ctx, "sqenc")
    args = ["encrypt", "--output", out] + list(extra)
    for k in recipients:
        args += ["--for-file", k.cert]
    if signer is not None:
        args += ["--signer-file", signer.sec]
    else:
        args.append("--without-signature")
    if profile:
        args += ["--profile", profile]
    if not armor:
        args.append("--binary")
    ctx.sq.run(*args, d)
    return out.read_bytes()


def sq_decrypt(ctx, key: Key, msg: bytes, check: bool = False, signer: Optional[Key] = None):
    ctx.need("sq")
    m = ctx.write(f"{_name(ctx, 'sqd').name}.asc", msg)
    args = ["decrypt", "--recipient-file", key.sec]
    if signer is not None:
        args += ["--signer-file", signer.cert]
    return ctx.sq.run(*args, m, check=check)


def sq_session_key(ctx, key: Key, msg: bytes) -> Optional[int]:
    """The symmetric algorithm ID of a message's session key, from sq."""
    ctx.need("sq")
    m = ctx.write(f"{_name(ctx, 'sqsk').name}.asc", msg)
    d = ctx.sq.run("decrypt", "--recipient-file", key.sec, "--dump-session-key", m, check=False)
    for line in (d.err + d.out).decode(errors="replace").splitlines():
        line = line.strip()
        if line.lower().startswith("session key:"):
            v = line.split(":", 1)[1].strip()
            if ":" in v:
                return int(v.split(":", 1)[0])
    return None


# --- crafting from fixture keys ----------------------------------------------------

class RsaParts:
    """A fixture RSA key taken apart: its packets, its primary key pair and
    its subkey pairs, so cases can sign and bind anything with them."""

    def __init__(self, key: Key):
        self.key = key
        self.packets = pgp.parse(key.sec.read_bytes())
        self.primary = craft.rsa_secret(next(p.body for p in self.packets if p.tag == pgp.SECKEY))
        self.subkeys = [craft.rsa_secret(p.body) for p in self.packets if p.tag == pgp.SECSUB]

    def cert_packets(self) -> list:
        return craft.public_packets(self.packets)


def rsa_parts(ctx, name: str = "rsa") -> RsaParts:
    ctx.need("openssl")
    k = ctx.fx.key(name)
    if k.passphrase:
        raise Skip(f"{name} is passphrase protected")
    return RsaParts(k)


def gfp_named(ctx, argv0: str):
    """gfpipe started under another name (a symlink, or a copy on Windows):
    its messages carry that name, as callers that grep for 'gpg:' expect."""
    import os
    import shutil as _sh
    from gfptest import proc
    d = ctx.tmp / "bin"
    d.mkdir(exist_ok=True)
    target = d / (argv0 + (".exe" if os.name == "nt" else ""))
    if not target.exists():
        if os.name == "nt":
            _sh.copy(ctx.gfp.exe, target)
        else:
            target.symlink_to(os.path.abspath(ctx.gfp.exe))
    g = proc.Gfpipe(str(target), ctx.gfp.emulator, ctx.gfp.root, ctx.gfp.timeout)
    g.packages = ctx.gfp.packages
    return g


# --- message shapes ---------------------------------------------------------------

def packets(data: bytes) -> list:
    return pgp.parse(pgp.binary(data))


def sig_packets(data: bytes) -> list:
    return [pgp.parse_sig(p.body) for p in pgp.flatten(packets(data)) if p.tag == pgp.SIG]


PAYLOADS = {
    "empty": b"",
    "one-byte": b"x",
    "text-lf": b"line one\nline two\n",
    "text-no-final-newline": b"no newline at the end",
    "text-crlf": b"windows\r\nline endings\r\n",
    "text-bare-cr": b"old mac\rline endings\r",
    "text-mixed-endings": b"a\nb\r\nc\nd",
    "trailing-whitespace": b"spaces   \ntabs\t\t\nboth \t \n",
    "dash-lines": b"- dash\n-- double\n-----BEGIN PGP SIGNATURE-----\nFrom the start\n",
    "utf8": "grüße — 日本\n".encode(),
    "not-utf8": b"\xff\xfe\x80 latin-1 \xe9\n",
    "nul-bytes": b"a\x00b\x00\x00c",
}


def payload(name: str, rng=None) -> bytes:
    if name in PAYLOADS:
        return PAYLOADS[name]
    # random-N: N random bytes (GnuPG's data-500 and friends).
    n = int(name.split("-", 1)[1])
    import random as _r
    g = rng or _r.Random(n)
    return g.randbytes(n)
