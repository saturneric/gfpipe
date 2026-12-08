# SPDX-License-Identifier: GPL-3.0-or-later
"""The command line, files and pipes, passphrases, and the key package:
how gfpipe finds it, and what it does with a damaged one.
"""

from __future__ import annotations

import errno
import os
import shutil
import signal
import subprocess
import time

from gfptest.core import Fail, Skip, add_case, case, check, check_eq
from gfptest.fixtures import PASSPHRASE
from gfptest.proc import expect_good, expect_refused, invariants, Result

from . import common as C


# --- options ----------------------------------------------------------------------

@case("cli/refused-options", security=True)
def _(ctx):
    k = ctx.fx.key("ed")
    d = ctx.write("d", b"data")
    for opts in (["--homedir", str(ctx.tmp)], ["--keyring", str(d)], ["--import", str(d)],
                 ["--gen-key"], ["--edit-key", k.fpr], ["--export-secret-keys"],
                 ["--delete-secret-keys", k.fpr], ["--options", str(d)]):
        r = ctx.gfp.run(*opts, "-s", "-u", k.fpr, input=b"x")
        expect_refused(r, " ".join(opts))


@case("cli/unknown-and-ambiguous-options")
def _(ctx):
    for opts in (["--frobnicate"], ["--ver"], ["-Q"], ["--pinentry-mode", "sideways"],
                 ["--status-fd"], ["-u"]):
        r = ctx.gfp.run(*opts, input=b"x")
        expect_refused(r, " ".join(opts))


@case("cli/version-and-help")
def _(ctx):
    for opts in (["version"], ["--version"], ["help"], ["--help"], ["-h"]):
        r = ctx.gfp.run(*opts, pack=None)
        check(r.rc == 0 and r.out, f"{opts}: {r.describe()}")


# --- files and pipes -----------------------------------------------------------------

@case("cli/output-file-not-replaced-without-yes", security=True)
def _(ctx):
    k = ctx.fx.key("ed")
    out = ctx.write("out.gpg", b"precious")
    r = ctx.gfp.run("-o", out, "-s", "-u", k.fpr, input=b"data")
    check(r.rc != 0, f"replaced an existing file without --yes; {r.describe()}")
    check_eq(out.read_bytes(), b"precious", "existing file")
    r = ctx.gfp.run("--yes", "-o", out, "-s", "-u", k.fpr, input=b"data")
    check(r.rc == 0 and out.read_bytes() != b"precious", f"--yes did not replace it; {r.describe()}")


@case("cli/file-naming")
def _(ctx):
    k = ctx.fx.key("ed")
    for flags, suffix in ((["-s"], ".gpg"), (["-b"], ".sig"), (["-b", "-a"], ".asc"),
                          (["--clearsign"], ".asc"), (["-s", "-a"], ".asc"), (["-e", "-r", k.fpr], ".gpg")):
        f = ctx.write(f"doc{len(suffix)}{flags[0].strip('-')}{len(flags)}.txt", b"named file\n")
        r = ctx.gfp.run(*flags, "-u", k.fpr, f)
        check(r.rc == 0, f"{flags}: {r.describe()}")
        target = f.with_name(f.name + suffix)
        check(target.exists(), f"{flags} wrote no {target.name}: {sorted(p.name for p in ctx.tmp.iterdir())}")


@case("cli/odd-file-names", posix=True)
def _(ctx):
    k = ctx.fx.key("v6")
    for name in ("with space.txt", "-leading-dash.txt", "ünicode-日.txt"):
        f = ctx.write(name, b"odd name\n")
        r = ctx.gfp.run("-b", "-u", k.fpr, "--", f.name, cwd=ctx.tmp)
        check(r.rc == 0, f"{name!r}: {r.describe()}")
        sig = f.with_name(f.name + ".sig")
        check(sig.exists(), f"{name!r}: no signature file")
        r = ctx.gfp.run("--verify", "--", sig.name, f.name, cwd=ctx.tmp)
        expect_good(r, f"verifying {name!r}")
    raw = os.fsencode(str(ctx.tmp)) + b"/latin1-\xe9.txt"
    try:
        with open(raw, "wb") as fh:
            fh.write(b"non-UTF-8 file name\n")
    except OSError as e:
        # macOS (APFS) takes UTF-8 names only.
        if e.errno != errno.EILSEQ:
            raise
        ctx.note("the file system refuses non-UTF-8 file names")
        return
    r = ctx.gfp.run("-b", "-u", k.fpr, os.fsdecode(raw))
    check(r.rc == 0, f"non-UTF-8 file name: {r.describe()}")


@case("cli/empty-stdin")
def _(ctx):
    k = ctx.fx.key("v6")
    with open(os.devnull, "rb") as null:
        r = ctx.gfp.run("-s", "-u", k.fpr, stdin=null)
    check(r.rc == 0, f"signing empty input: {r.describe()}")
    expect_good(C.gfp_verify(ctx, r.out), "signature over empty input", output=b"")
    with open(os.devnull, "rb") as null:
        r = ctx.gfp.run("--verify", stdin=null)
    expect_refused(r, "verifying empty input")


@case("cli/closed-stdout", posix=True)
def _(ctx):
    # A reader that goes away after one byte (| head -c1): no crash, an error.
    k = ctx.fx.key("v6")
    big = C.payload("random-80000") * 20
    msg = C.gfp_encrypted(ctx, [k], big)
    m = ctx.write("m.gpg", msg)
    gfp = ctx.gfp
    env = gfp.base_env()
    path, key = gfp.packages["main"]
    env.update(GFPIPE_KEYPACK=str(path), GFPIPE_KEY=key)
    p = subprocess.Popen(gfp.emulator + [gfp.exe, "-d", str(m)], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env, cwd=gfp.run_dir)
    p.stdout.read(1)
    p.stdout.close()
    try:
        err = p.stderr.read()
        rc = p.wait(timeout=gfp.timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        raise Fail("gfpipe hung after its reader went away")
    if rc == -signal.SIGPIPE:
        ctx.note("gfpipe ends on SIGPIPE when its reader goes away")
        return
    invariants(Result([], rc, b"", err, [], 0))
    check(rc != 0, "exit 0 although most of the output could not be written")


# --- passphrases --------------------------------------------------------------------

@case("cli/passphrase-required-no-prompt", security=True)
def _(ctx):
    k = ctx.fx.key("pw")
    r = ctx.gfp.run("-s", "-u", k.fpr, input=b"data", timeout=30)
    expect_refused(r, "a protected key without a passphrase and without a terminal")


@case("cli/wrong-passphrase", security=True)
def _(ctx):
    k = ctx.fx.key("pw")
    for wrong in ("wrong", PASSPHRASE + "x", PASSPHRASE.upper(), ""):
        pf = ctx.write("pf", wrong + "\n")
        r = ctx.gfp.run("--passphrase-file", pf, "-s", "-u", k.fpr, input=b"data", timeout=30)
        expect_refused(r, f"passphrase {wrong!r}")


@case("cli/passphrase-forms")
def _(ctx):
    k = ctx.fx.key("pw")
    for content in (PASSPHRASE + "\n", PASSPHRASE + "\r\n", PASSPHRASE, PASSPHRASE + "\nsecond line\n"):
        pf = ctx.write("pf", content)
        r = ctx.gfp.run("--passphrase-file", pf, "-s", "-u", k.fpr, input=b"data")
        check(r.rc == 0, f"passphrase file {content!r}: {r.describe()}")
    r = ctx.gfp.run("--passphrase-fd", "0", "-s", "-u", k.fpr, ctx.write("d", b"data"),
                    input=(PASSPHRASE + "\n").encode())
    check(r.rc == 0, f"--passphrase-fd 0: {r.describe()}")


# --- finding the package ----------------------------------------------------------------

def _copy_gfpipe(ctx, packs):
    """A copy of gfpipe in a folder of its own, with the named packages."""
    d = ctx.tmp / "portable"
    d.mkdir()
    exe = d / os.path.basename(ctx.gfp.exe)
    shutil.copy2(ctx.gfp.exe, exe)
    for name, as_name in packs:
        path, key = ctx.gfp.packages[name]
        shutil.copy2(path, d / f"{as_name}.gfpack")
        if key:
            (d / f"{as_name}.gfkey").write_text(key + "\n")
    return d, exe


def _run_copy(ctx, exe, *args, env=None, input=b""):
    from gfptest.proc import Gfpipe
    g = Gfpipe(str(exe), ctx.gfp.emulator, ctx.session.root, ctx.gfp.timeout)
    # A process forked by another thread while the copy was being written
    # holds it open for writing for a moment; exec fails with ETXTBSY then.
    for attempt in range(50):
        try:
            return g.run(*args, pack=None, env=env, input=input)
        except OSError as e:
            if e.errno != errno.ETXTBSY or attempt == 49:
                raise
            time.sleep(0.1)


@case("keypack/found-beside-gfpipe")
def _(ctx):
    k = ctx.fx.key("ed")
    d, exe = _copy_gfpipe(ctx, [("main", "mine")])
    r = _run_copy(ctx, exe, "-s", "-u", k.fpr, input=b"portable")
    check(r.rc == 0, f"the package and key beside gfpipe were not used; {r.describe()}")


@case("keypack/several-beside-gfpipe")
def _(ctx):
    k = ctx.fx.key("ed")
    d, exe = _copy_gfpipe(ctx, [("main", "one"), ("pub", "two")])
    r = _run_copy(ctx, exe, "-s", "-u", k.fpr, input=b"which one?")
    expect_refused(r, "two packages beside gfpipe and none named")
    r = _run_copy(ctx, exe, "--keypack", "one", "-s", "-u", k.fpr, input=b"this one")
    check(r.rc == 0, f"--keypack NAME of a package beside gfpipe; {r.describe()}")


@case("keypack/missing-package")
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("-s", "-u", k.fpr, input=b"x", env={"GFPIPE_KEYPACK": str(ctx.tmp / "nope.gfpack")})
    expect_refused(r, "a package that does not exist")
    r = ctx.gfp.run("-s", "-u", k.fpr, input=b"x", pack=None)
    expect_refused(r, "no package at all")


@case("keypack/wrong-or-malformed-key", security=True)
def _(ctx):
    k = ctx.fx.key("ed")
    other = ctx.fx.pack_key("pub")
    for key in (other, "gfkp3:" + "0" * 64, "gfkp3:" + "zz" * 32, "gfkp3:abc", "", "not a key",
                ctx.fx.pack_key("main")[:-1]):
        r = ctx.gfp.run("-s", "-u", k.fpr, input=b"x", env={"GFPIPE_KEY": key})
        expect_refused(r, f"package key {key[:20]!r}...")


@case("keypack/key-file-forms")
def _(ctx):
    k = ctx.fx.key("ed")
    kf = ctx.write("main.key", ctx.fx.pack_key("main") + "\n")
    r = ctx.gfp.run("--key-file", kf, "-s", "-u", k.fpr, input=b"x", env={"GFPIPE_KEY": None})
    check(r.rc == 0, f"--key-file: {r.describe()}")
    r = ctx.gfp.run("-s", "-u", k.fpr, input=b"x", env={"GFPIPE_KEY": None, "GFPIPE_KEY_FILE": str(kf)})
    check(r.rc == 0, f"GFPIPE_KEY_FILE: {r.describe()}")


@case("keypack/pin-package-refused", security=True)
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("-s", "-u", k.fpr, input=b"x", pack="pin")
    expect_refused(r, "a PIN-protected package")


@case("keypack/public-only-package", security=True)
def _(ctx):
    k = ctx.fx.key("v6")
    r = ctx.gfp.run("-s", "-u", k.fpr, input=b"x", pack="pub")
    expect_refused(r, "signing with a package that holds only the certificate")
    msg = C.gfp_encrypted(ctx, [k], b"secret")
    r = C.gfp_decrypt(ctx, msg, pack="pub")
    expect_refused(r, "decrypting with a package that holds only the certificate")
    sig = C.gfp_signed(ctx, k, b"pub verify\n", "detach")
    expect_good(C.gfp_verify(ctx, sig, b"pub verify\n", pack="pub"), "verifying with a public-only package")


@case("keypack/signer-not-in-package", security=True)
def _(ctx):
    for name in ("outsider", "pubonly"):
        r = ctx.gfp.run("-s", "-u", ctx.fx.key(name).fpr, input=b"x")
        expect_refused(r, f"signing as {name}")


# --- damaged packages -------------------------------------------------------------------

def _damaged(ctx, blob: bytes, what: str):
    path = ctx.write("damaged.gfpack", blob)
    k = ctx.fx.key("ed")
    env = {"GFPIPE_KEYPACK": str(path), "GFPIPE_KEY": ctx.fx.pack_key("main")}
    r = ctx.gfp.run("-b", "-u", k.fpr, input=b"damaged\n", env=env)
    if r.rc == 0:
        # A flip somewhere unused may leave the package readable; then the
        # key in it must be the real one, as gpg, which has it, can tell.
        if ctx.tools.have("gpg"):
            check(C.gpg_good(C.gpg_verify(ctx, r.out, b"damaged\n"), k.fpr),
                  f"{what}: gpg rejects the signature made from a damaged package")
        else:
            expect_good(C.gfp_verify(ctx, r.out, b"damaged\n"), f"{what}: signature from a damaged package")
    r = ctx.gfp.run("keys", "--with-colons", env=env)
    return r


@case("keypack/damaged-structural", security=True)
def _(ctx):
    blob = ctx.fx.pack_path("main").read_bytes()
    hl = int.from_bytes(blob[7:11], "big")
    cases = {
        "empty": b"",
        "magic only": blob[:7],
        "bad magic": b"GFKPK4\n" + blob[7:],
        "header length huge": blob[:7] + b"\xff\xff\xff\xff" + blob[11:],
        "header length zero": blob[:7] + b"\x00\x00\x00\x00" + blob[11:],
        "header cut": blob[:11 + hl // 2],
        "after header": blob[:11 + hl],
        "doubled": blob + blob,
        "junk appended": blob + os.urandom(4096),
    }
    for what, b in cases.items():
        _damaged(ctx, b, what)


def _truncate_case(part, parts):
    def body(ctx):
        blob = ctx.fx.pack_path("main").read_bytes()
        step = max(1, len(blob) // (400 if ctx.session.tier == "full" else 60))
        for n in list(range(0, len(blob), step))[part::parts]:
            _damaged(ctx, blob[:n], f"cut to {n} of {len(blob)}")
    add_case(f"keypack/truncated/{part}", body, security=True)


def _flip_case(part, parts):
    def body(ctx):
        blob = ctx.fx.pack_path("main").read_bytes()
        n = 200 if ctx.session.tier == "full" else 40
        for i in range(n):
            b = bytearray(blob)
            at = ctx.rng.randrange(len(b))
            b[at] ^= 1 << ctx.rng.randrange(8)
            _damaged(ctx, bytes(b), f"bit flip at {at}")
    add_case(f"keypack/bit-flips/{part}", body, security=True, seeded=True)


for _p in range(4):
    _truncate_case(_p, 4)
    _flip_case(_p, 4)
