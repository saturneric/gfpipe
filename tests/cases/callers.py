# SPDX-License-Identifier: GPL-3.0-or-later
"""gfpipe in place of gpg for the programs that run gpg: their exact
command lines (from their sources, cited per case), and what each program
then reads from the result.

git has its own module (git_compat.py). Three callers are refused by
design, and the cases assert a clean refusal naming the option: GPGME and
Emacs EasyPG drive gpg interactively (--command-fd), and apt runs gpgv
with its own keyrings (--keyring). The rest are expected to work; where
they need something gfpipe lacks, the case fails and xfail.txt says so.
"""

from __future__ import annotations

import os
import re

from gfptest import pgp
from gfptest.core import case, check
from gfptest.fixtures import PASSPHRASE
from gfptest.proc import expect_decrypted, expect_good, parse_status

from . import common as C

DATA = b"From: a@example.org\nSubject: test\n\nA message body.\n"


def _fd_with(data: bytes) -> int:
    """A descriptor that reads `data` and ends (a pipe, written and closed)."""
    r, w = os.pipe()
    os.write(w, data)
    os.close(w)
    return r


def _run_fd(g, *args, fd_data: bytes, **kw):
    """Run with `fd_data` readable on a descriptor of its own (POSIX); the
    argument "{FD}" becomes its number."""
    src = _fd_with(fd_data)
    try:
        return g.run(*[a.replace("{FD}", str(src)) if isinstance(a, str) else a for a in args],
                     pass_fds=(src,), **kw)
    finally:
        os.close(src)


# --- pass (password-store 1.7.4, src/password-store.sh) ----------------------------

PASS_OPTS = ["--quiet", "--yes", "--compress-algo=none", "--no-encrypt-to"]


@case("caller/pass/insert-and-show", ref="password-store.sh cmd_insert, cmd_show")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    f = ctx.tmp / "site.gpg"
    r = g.run("-e", "-r", k.fpr, "-o", f, *PASS_OPTS, input=b"hunter2\n")
    check(r.rc == 0 and f.exists(), f"pass insert; {r.describe()}")
    r = g.run("-d", *PASS_OPTS, f)
    check(r.rc == 0 and r.out == b"hunter2\n", f"pass show; {r.describe()}")


@case("caller/pass/encryption-subkeys", ref="password-store.sh set_gpg_recipients (sub:...:e)")
def _(ctx):
    """pass finds encryption subkeys with a sed over --with-colons."""
    g = C.gfp_named(ctx, "gpg")
    for name in ("ed", "rsa", "v6"):
        k = ctx.fx.key(name)
        r = g.run("--list-keys", "--with-colons", k.fpr)
        rx = re.compile(r"^sub:[^idr:]*:[^:]*:[^:]*:([^:]*):[^:]*:[^:]*:[^:]*:[^:]*:[^:]*:[^:]*:[a-zA-Z]*e[a-zA-Z]*:")
        ids = [m.group(1) for ln in r.out.decode().splitlines() if (m := rx.match(ln))]
        check(r.rc == 0 and ids, f"{name}: no encryption subkey for pass's pattern; {r.out[:400]!r}")
        check(all(any(f.endswith(i) or f.startswith(i) for f in k.fprs) for i in ids),
              f"{name}: subkey IDs {ids} are not {k.fprs}")


@case("caller/pass/reencrypt-list-only", ref="password-store.sh reencrypt_path")
def _(ctx):
    """pass compares recipients with: gpg -v --no-secmem-warning
    --no-permission-warning --decrypt --list-only --keyid-format long FILE,
    and sed 's/^gpg: public key is ([A-F0-9]+)$/'."""
    g = C.gfp_named(ctx, "gpg")
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    f = ctx.write("p.gpg", C.gfp_encrypted(ctx, [a, b], b"pw\n"))
    r = g.run("-v", "--no-secmem-warning", "--no-permission-warning", "--decrypt", "--list-only",
              "--keyid-format", "long", f)
    ids = re.findall(rb"^gpg: public key is ([A-F0-9]+)$", r.err, re.M)
    check(len(ids) == 2, f"pass would see recipients {ids}; {r.err[-400:]!r}")


# --- mutt (contrib/gpg.rc) ------------------------------------------------------------

MUTT_PRE = ["--no-verbose", "--batch", "--quiet", "--output", "-"]


@case("caller/mutt/sign-and-verify", ref="mutt contrib/gpg.rc pgp_sign_command, pgp_verify_command")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    body = ctx.write("body", DATA.replace(b"\n", b"\r\n"))
    r = g.run(*MUTT_PRE, "--armor", "--detach-sign", "--textmode", "-u", k.fpr, body)
    check(r.rc == 0 and r.out.startswith(b"-----BEGIN PGP SIGNATURE-----"), f"sign; {r.describe()}")
    sig = ctx.write("body.asc", r.out)
    v = g.run("--status-fd=2", *MUTT_PRE[:3], "--output", "-", "--verify", sig, body, status=False)
    check(v.rc == 0 and re.search(rb"^\[GNUPG:\] GOODSIG", v.err, re.M), f"verify; {v.describe()}")


@case("caller/mutt/textmode-signature-survives-crlf", needs=("gpg",),
      ref="mutt pgp_sign_command --textmode; RFC 3156 5")
def _(ctx):
    """mutt asks for a text signature (--textmode): a receiver that turns
    the line ends to CRLF, as MIME does, must still find it good."""
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    body = ctx.write("body", DATA)
    r = g.run(*MUTT_PRE, "--armor", "--detach-sign", "--textmode", "-u", k.fpr, body)
    check(r.rc == 0, r.describe())
    crlf = DATA.replace(b"\n", b"\r\n")
    check(C.gpg_good(C.gpg_verify(ctx, r.out, crlf), k.fpr),
          "the signature does not hold over the CRLF form (not a text signature)")


@case("caller/mutt/clearsign", ref="mutt contrib/gpg.rc pgp_clearsign_command")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    body = ctx.write("body", DATA)
    r = g.run(*MUTT_PRE, "--armor", "--textmode", "--clearsign", "-u", k.fpr, body)
    check(r.rc == 0 and r.out.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"), r.describe())
    expect_good(C.gfp_verify(ctx, r.out))


@case("caller/mutt/encrypt-sign-decode", ref="mutt contrib/gpg.rc pgp_encrypt_sign_command, pgp_decode_command")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k, me = ctx.fx.key("rsa"), ctx.fx.key("pw")
    body = ctx.write("body", DATA)
    # pgpewrap turns "-- -r %r -- %f" into -r KEY... FILE.
    r = g.run("--passphrase-fd", "0", "--batch", "--quiet", "--no-verbose", "--textmode", "--output", "-",
              "--encrypt", "--sign", "-u", me.fpr, "--armor", "--always-trust", "-r", k.fpr, "-r", me.fpr,
              body, input=(PASSPHRASE + "\n").encode())
    check(r.rc == 0 and r.out.startswith(b"-----BEGIN PGP MESSAGE-----"), f"encrypt+sign; {r.describe()}")
    m = ctx.write("m.asc", r.out)
    d = g.run("--status-fd=2", "--no-verbose", "--quiet", "--batch", "--output", "-", m, status=False)
    st = parse_status(d.err)
    check(d.rc == 0 and d.out == DATA, f"decode; {d.describe()}")
    check("DECRYPTION_OKAY" in [s.split()[0] for s in st] and any(s.startswith("GOODSIG") for s in st),
          f"mutt looks for DECRYPTION_OKAY and GOODSIG: {st}")


@case("caller/mutt/list-pubring", ref="mutt contrib/gpg.rc pgp_list_pubring_command")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    r = g.run("--no-verbose", "--batch", "--quiet", "--with-colons", "--with-fingerprint",
              "--with-fingerprint", "--list-keys", "example.org")
    lines = r.out.decode().splitlines()
    check(r.rc == 0 and any(ln.startswith("pub:") for ln in lines) and any(ln.startswith("fpr:") for ln in lines)
          and any(ln.startswith("uid:") for ln in lines), f"{r.describe()}")


# --- rpm (macros.in %__gpg_sign_cmd) ----------------------------------------------------

@case("caller/rpm/sign-4.16", ref="rpm macros.in %__gpg_sign_cmd (4.16+)")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("rsa")
    data = ctx.write("header", os.urandom(4096))
    sig = ctx.tmp / "header.sig"
    r = g.run("--no-verbose", "--no-armor", "--no-secmem-warning", "--digest-algo=sha256",
              "-u", k.fpr, "-sbo", sig, "--", data)
    check(r.rc == 0 and sig.exists(), f"rpm signing; {r.describe()}")
    check(not pgp.is_armored(sig.read_bytes()), "rpm wants a binary signature")
    expect_good(ctx.gfp.run("--verify", sig, data), "rpm's signature")


@case("caller/rpm/sign-4.11-passphrase-fd3", posix=True, ref="rpm 4.11 macros.in --passphrase-fd 3, data on stdin")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("pw")
    data = os.urandom(4096)
    sig = ctx.tmp / "header.sig"
    r = _run_fd(g, "--batch", "--no-verbose", "--no-armor", "--passphrase-fd", "{FD}", "--no-secmem-warning",
                "-u", k.fpr, "-sbo", str(sig), "--", "-", fd_data=(PASSPHRASE + "\n").encode(), input=data)
    check(r.rc == 0 and sig.exists(), f"rpm 4.11 signing; {r.describe()}")
    expect_good(C.gfp_verify(ctx, sig.read_bytes(), data))


# --- build tools -----------------------------------------------------------------------

@case("caller/gradle/passphrase-then-data-on-stdin", ref="Gradle GnupgSignatory (passphrase line before the data)")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("pw")
    payload = os.urandom(10000)
    r = g.run("--use-agent", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
              "--local-user", k.fpr, "--armor", "--detach-sign", "--output", "-",
              input=(PASSPHRASE + "\n").encode() + payload)
    check(r.rc == 0 and r.out, f"gradle signing; {r.describe()}")
    expect_good(C.gfp_verify(ctx, r.out, payload), "signature over the data after the passphrase line")


@case("caller/maven/sign", ref="maven-gpg-plugin GpgSigner")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("pw")
    jar = ctx.write("a.jar", os.urandom(5000))
    out = ctx.tmp / "a.jar.asc"
    r = g.run("--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
              "--local-user", k.fpr, "--armor", "--detach-sign", "--output", out, jar,
              input=(PASSPHRASE + "\n").encode())
    check(r.rc == 0 and out.exists(), f"maven signing; {r.describe()}")
    expect_good(ctx.gfp.run("--verify", out, jar), "maven's signature")


@case("caller/maven/version-banner", ref="maven-gpg-plugin GpgVersionParser")
def _(ctx):
    """maven reads the version from the first line of gpg --version, as
    'gpg (GnuPG) X.Y.Z', to choose its options."""
    g = C.gfp_named(ctx, "gpg")
    r = g.run("--version")
    first = r.out.split(b"\n", 1)[0]
    check(r.rc == 0 and re.match(rb"^gpg \(GnuPG[^)]*\) \d+\.\d+\.\d+", first),
          f"first line {first!r}")


@case("caller/twine/sign", ref="twine package.py sign: gpg --detach-sign [--local-user ID] -a FILE")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    whl = ctx.write("pkg-1.0-py3-none-any.whl", os.urandom(3000))
    r = g.run("--detach-sign", "--local-user", k.fpr, "-a", whl)
    asc = ctx.tmp / (whl.name + ".asc")
    check(r.rc == 0 and asc.exists(), f"twine; {r.describe()}")
    expect_good(ctx.gfp.run("--verify", asc, whl), "twine's signature")


@case("caller/debsign/clearsign", ref="devscripts debsign signfile()")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("rsa")
    dsc = ctx.write("p_1.0.dsc", b"Format: 3.0 (quilt)\nSource: p\nVersion: 1.0\n")
    out = ctx.tmp / "p_1.0.dsc.asc"
    r = g.run("--local-user", k.fpr, "--clearsign", "--list-options", "no-show-policy-urls", "--armor",
              "--textmode", "--output", out, dsc)
    check(r.rc == 0 and out.exists(), f"debsign; {r.describe()}")
    expect_good(C.gfp_verify(ctx, out.read_bytes()), "debsign's signature")


@case("caller/git-crypt/add-gpg-user", ref="git-crypt gpg.cpp gpg_encrypt_to_file, gpg_decrypt_from_file")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("rsa")
    key = os.urandom(148)
    r = g.run("--batch", "-o", "-", "-r", "0x" + k.fpr, "-e", input=key)
    check(r.rc == 0, f"git-crypt encrypt (it adds --trust-model always only if asked); {r.describe()}")
    r2 = g.run("--batch", "--trust-model", "always", "-o", "-", "-r", "0x" + k.fpr, "-e", input=key)
    check(r2.rc == 0, r2.describe())
    d = g.run("-q", "-d", ctx.write("k.gpg", r.out))
    check(d.rc == 0 and d.out == key, f"git-crypt decrypt; {d.describe()}")


@case("caller/duplicity/symmetric-fd3", posix=True, ref="duplicity gpg.py GPGFile (passphrase on a descriptor)")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    vol = os.urandom(200000)
    out = ctx.tmp / "vol.gpg"
    r = _run_fd(g, "--no-secmem-warning", "--batch", "--no-tty", "--passphrase-fd", "{FD}", "--symmetric",
                "--cipher-algo", "AES256", "--compress-algo", "ZLIB", "-o", str(out), fd_data=b"backup pw\n",
                input=vol)
    check(r.rc == 0 and out.exists(), f"duplicity encrypt; {r.describe()}")
    d = _run_fd(g, "--no-secmem-warning", "--batch", "--no-tty", "--passphrase-fd", "{FD}", "--decrypt",
                str(out), fd_data=b"backup pw\n")
    check(d.rc == 0 and d.out == vol, f"duplicity decrypt; {d.describe()}")


# --- libraries ---------------------------------------------------------------------------

PYGNUPG = ["--status-fd", "2", "--no-tty", "--no-verbose", "--fixed-list-mode", "--batch", "--with-colons"]


@case("caller/python-gnupg/version", ref="python-gnupg GPG.__init__: --list-config --with-colons")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    r = g.run(*PYGNUPG, "--list-config", status=False)
    check(r.rc == 0 and re.search(rb"^cfg:version:\d+\.\d+", r.out, re.M), f"{r.describe()}")


@case("caller/python-gnupg/encrypt-verify", ref="python-gnupg GPG.encrypt, GPG.verify_file")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    r = g.run(*PYGNUPG, "--encrypt", "--recipient", k.fpr, "--always-trust", input=DATA, status=False)
    check(r.rc == 0 and b"[GNUPG:] END_ENCRYPTION" in r.err, f"encrypt; {r.describe()}")
    d = g.run(*PYGNUPG, "--decrypt", ctx.write("m.gpg", r.out), status=False)
    check(d.rc == 0 and d.out == DATA and b"[GNUPG:] DECRYPTION_OKAY" in d.err, f"decrypt; {d.describe()}")
    sig = ctx.write("s.sig", C.gfp_signed(ctx, k, DATA, "detach"))
    v = g.run(*PYGNUPG, "--verify", sig, "-", input=DATA, status=False)
    check(v.rc == 0 and b"[GNUPG:] VALIDSIG" in v.err, f"verify_file; {v.describe()}")


@case("caller/gopass/encrypt", ref="gopass internal/backend/crypto/gpg/cli: --no-auto-check-trustdb")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    r = g.run("--quiet", "--yes", "--compress-algo=none", "--no-encrypt-to", "--no-auto-check-trustdb",
              "--encrypt", "--recipient", k.fpr, input=b"secret\n")
    check(r.rc == 0 and r.out, f"gopass encrypt; {r.describe()}")


@case("caller/sops/encrypt-decrypt", ref="sops pgp/keysource.go encryptWithGnuPG, decryptWithGnuPG")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("rsa")
    datakey = os.urandom(32)
    r = g.run("--no-default-keyring", "--batch", "-a", "-e", "-r", k.fpr, "--trusted-key", k.fpr[-16:],
              "--no-encrypt-to", input=datakey)
    check(r.rc == 0 and r.out, f"sops encrypt; {r.describe()}")
    d = g.run("--use-agent", "-d", input=r.out)
    check(d.rc == 0 and d.out == datakey, f"sops decrypt; {d.describe()}")


@case("caller/aerc/verify-and-sign", ref="aerc lib/crypto/gpg/gpgbin")
def _(ctx):
    g = C.gfp_named(ctx, "gpg")
    k = ctx.fx.key("ed")
    r = g.run("--status-fd", "1", "--log-file", "/dev/null", "--armor", "--detach-sign", "--default-key", k.fpr,
              input=DATA, status=False)
    check(r.rc == 0 and b"[GNUPG:] SIG_CREATED" in r.out and b"-----BEGIN PGP SIGNATURE-----" in r.out,
          f"aerc sign (status and signature share stdout); {r.describe()}")
    sig = r.out[r.out.index(b"-----BEGIN PGP SIGNATURE-----"):]
    end = sig.index(b"-----END PGP SIGNATURE-----") + len(b"-----END PGP SIGNATURE-----\n")
    s = ctx.write("s.asc", sig[:end])
    v = g.run("--status-fd", "1", "--log-file", "/dev/null", "--batch", "--verify", s, "-", input=DATA, status=False)
    check(v.rc == 0 and b"[GNUPG:] GOODSIG" in v.out, f"aerc verify; {v.describe()}")


# --- refused by design ----------------------------------------------------------------------

def _refused(ctx, args, option, input=b""):
    g = C.gfp_named(ctx, "gpg")
    r = g.run(*args, input=input, status=False)
    # A status line may go to standard output (--status-fd 1); nothing else.
    rest = [ln for ln in r.out.split(b"\n") if ln and not ln.startswith(b"[GNUPG:] ")]
    check(r.rc == 2 and not rest, f"{option}: {r.describe()}")
    check(option.encode() in r.err, f"the refusal does not name {option}: {r.err[-300:]!r}")


@case("caller/refused/gpgme", ref="gpgme src/engine-gpg.c")
def _(ctx):
    _refused(ctx, ["--status-fd", "2", "--no-tty", "--charset", "utf8", "--enable-progress-filter",
                   "--command-fd", "0", "--batch", "--verify", "-"], "--enable-progress-filter")


@case("caller/refused/easypg", ref="emacs lisp/epg.el epg--start")
def _(ctx):
    _refused(ctx, ["--no-tty", "--status-fd", "1", "--yes", "--command-fd", "0", "--decrypt", "--", "-"],
             "--command-fd")


@case("caller/refused/apt-gpgv-keyring", ref="apt apt-pkg/contrib/gpgv.cc")
def _(ctx):
    g = C.gfp_named(ctx, "gpgv")
    r = g.run("--homedir", "/nonexistent", "--keyring", "/etc/apt/trusted.gpg", "--status-fd", "3",
              "Release.gpg", "Release")
    check(r.rc == 2 and not r.out, r.describe())
    check(b"--homedir" in r.err or b"--keyring" in r.err, f"{r.err[-300:]!r}")
