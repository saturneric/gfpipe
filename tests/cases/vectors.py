# SPDX-License-Identifier: GPL-3.0-or-later
"""Cases from the vendored vectors' manifests (see gfptest/vectors.py):
one case per manifest line, named vectors/<source>/<name>."""

from __future__ import annotations

import hashlib
import shutil

from gfptest import vectors as V
from gfptest.core import Fail, add_case, check
from gfptest.fixtures import VECTORS, PackRefused, read_key_material, split_keys
from gfptest.proc import expect_argon2_refused, expect_good

ALL = V.load_all(VECTORS)


def _package(ctx, v: V.Vector) -> str:
    if v.main_pack:
        return "main"
    if not v.keys:
        _no_keys(ctx)
        return "pub-none"
    blobs = _blobs(v, v.keys)
    name = "vec-" + hashlib.sha256(b"\0".join(blobs)).hexdigest()[:16]
    return ctx.fx.pack_blobs(name, blobs)


def _no_keys(ctx) -> None:
    """A package of one unrelated key: vectors that need no keys still run
    against a package, so 'no key' means no key of theirs."""
    if "pub-none" not in ctx.fx.gfp.packages:
        ctx.fx.package("pub-none", [ctx.fx.key("outsider").cert])


def _blobs(v: V.Vector, files) -> list:
    """The transferable keys in `files`, one per primary key: a file that
    holds a key's public and secret blocks (as OpenKeychain exports them)
    gives the secret one."""
    from gfptest import craft, pgp
    by_primary = {}
    for f in files:
        for b in split_keys(read_key_material(v.path(f))):
            first = pgp.parse(b)[0]
            try:
                fpr = craft.fingerprint(craft.public_part(first.body))
            except ValueError:  # a key craft cannot read (v5): keep it as it is
                fpr = hashlib.sha256(b).digest()
            if fpr not in by_primary or first.tag == pgp.SECKEY:
                by_primary[fpr] = b
    return list(by_primary.values())


# Status lines that show gfpipe read the message and reached a verdict.
_VERDICTS = ("DECRYPTION_OKAY", "DECRYPTION_FAILED", "NO_SECKEY", "NODATA", "BADSIG", "ERRSIG",
             "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "FAILURE")


def _sig_fprs(r) -> list:
    return [(f[0], f[9]) for f in r.fields("VALIDSIG") if len(f) >= 10]


def _check_signatures(v, r):
    goods = r.status("GOODSIG")
    newsig = len(r.status("NEWSIG"))
    check(r.rc == 0 and goods and len(goods) == max(newsig, 1) and not r.has("BADSIG"),
          f"want every signature good; {r.describe()}")
    if v.fprs:
        got = _sig_fprs(r)
        for f in v.fprs:
            check(any(f in pair for pair in got), f"no good signature by {f}; VALIDSIG {got}")
        check(len(got) == len(v.fprs), f"want {len(v.fprs)} signatures, VALIDSIG {got}")


def _run(ctx, v: V.Vector):
    if v.op == "keys" or v.expect in ("pack-ok", "pack-refused"):
        blobs = _blobs(v, [v.input[0]] + v.keys)
        name = "vec-" + hashlib.sha256(b"\0".join(blobs)).hexdigest()[:16]
        try:
            ctx.fx.pack_blobs(name, blobs)
        except PackRefused as e:
            check(v.expect == "pack-refused", f"gfpack-make refused it: {str(e)[-300:]}")
            return
        check(v.expect == "pack-ok", "gfpack-make packaged what it should refuse")
        return
    try:
        pack = _package(ctx, v)
    except PackRefused as e:
        raise Fail(f"gfpack-make refused the vector's keys: {str(e)[-300:]}")
    pw = []
    if v.passphrase is not None:
        pw = ["--pinentry-mode", "loopback", "--passphrase-file", ctx.write("pw", v.passphrase + "\n")]
    out = ctx.tmp / "out"
    first = v.path(v.input[0])
    if v.op == "detached":
        r = ctx.gfp.run(*pw, "--verify", first, v.path(v.input[1]), pack=pack)
    elif v.op == "verify":
        r = ctx.gfp.run(*pw, "-o", out, "--verify", first, pack=pack)
        r.out = out.read_bytes() if out.exists() else b""
    elif v.op == "decrypt":
        r = ctx.gfp.run(*pw, "-o", out, "-d", first, pack=pack)
        r.out = out.read_bytes() if out.exists() else b""
    elif v.op == "listonly":
        r = ctx.gfp.run(*pw, "--list-only", "-d", first, pack=pack)
    else:  # default
        local = ctx.tmp / first.name
        shutil.copyfile(first, local)
        r = ctx.gfp.run(*pw, local.name, pack=pack, cwd=ctx.tmp)
    e = v.expect
    if v.bigmem and ctx.gfp.address_bits == 32 and e in ("good", "expkeysig", "decrypt", "decrypt-errsig"):
        expect_argon2_refused(r, "Argon2 with 2 GiB, 32-bit")
        return
    if e == "good":
        _check_signatures(v, r)
    elif e == "onegood":
        got = _sig_fprs(r)
        check(len(r.status("GOODSIG")) == 1 and len(got) == 1 and (not v.fprs or v.fprs[0] in got[0]),
              f"want exactly one good signature; {r.describe()}")
        check(r.rc != 0, f"exit 0 although a signature is not good; {r.describe()}")
    elif e == "expkeysig":
        check(r.rc == 0 and r.has("EXPKEYSIG") and not r.has("BADSIG"), f"want EXPKEYSIG; {r.describe()}")
    elif e == "revkeysig":
        check(r.rc == 1 and r.has("REVKEYSIG") and not r.has("GOODSIG"), f"want REVKEYSIG; {r.describe()}")
    elif e == "expsig":
        check(r.rc == 1 and r.has("EXPSIG") and not r.has("GOODSIG"), f"want EXPSIG; {r.describe()}")
    elif e == "bad":
        check(r.rc == 1 and r.has("BADSIG") and not r.has("GOODSIG"), f"want BADSIG; {r.describe()}")
    elif e == "nokey":
        check(r.rc == 2 and (r.has("NO_PUBKEY") or r.has("ERRSIG")) and not r.has("GOODSIG"),
              f"want no key; {r.describe()}")
    elif e == "errsig":
        check(r.rc == 2 and r.has("ERRSIG") and not r.has("BADSIG"),
              f"want a signature that cannot be checked, none bad; {r.describe()}")
    elif e == "notgood":
        check(not (r.rc == 0 and r.has("GOODSIG")) and not r.has("GOODSIG") and not r.has("EXPKEYSIG"),
              f"accepted what it must reject; {r.describe()}")
        check(r.rc != 0 or v.op in ("decrypt", "default"), f"exit 0; {r.describe()}")
        # Silence is no verdict: gfpipe must say what it made of the message.
        check(any(r.has(k) for k in _VERDICTS), f"no status line saying what happened; {r.describe()}")
    elif e == "decrypt":
        check(r.rc == 0 and r.has("DECRYPTION_OKAY") and not r.has("DECRYPTION_FAILED"),
              f"want it decrypted; {r.describe()}")
    elif e == "decrypt-errsig":
        check(r.rc == 2 and r.has("DECRYPTION_OKAY") and not r.has("DECRYPTION_FAILED")
              and r.has("ERRSIG") and not r.has("BADSIG") and not r.has("GOODSIG"),
              f"want it decrypted, with a signature that cannot be checked; {r.describe()}")
    elif e == "notdecrypted":
        check(r.rc != 0 and not r.has("DECRYPTION_OKAY") and not r.has("GOODMDC") and not r.out,
              f"want it refused, with no output; {r.describe()}")
        if v.op == "default" and first.suffix in (".gpg", ".pgp", ".asc"):
            check(not (ctx.tmp / first.stem).exists(), "the default action left an output file")
    elif e == "refused":
        check(r.rc == 2 and not r.out, f"want exit 2 and no output; {r.describe()}")
    if e in ("good", "expkeysig", "decrypt", "decrypt-errsig") and v.output is not None:
        if v.op == "default":
            target = ctx.tmp / first.stem
            got = target.read_bytes() if target.exists() else b""
        else:
            got = r.out
        check(v.output_ok(got), f"wrong output: {got[:120]!r}")
    if v.note:
        ctx.note(v.note)


for _v in ALL:
    add_case(_v.case_name, lambda ctx, v=_v: _run(ctx, v), tier=_v.tier, posix=_v.posix,
             needs=_v.needs, bigmem=_v.bigmem,
             ref=_v.ref or f"{_v.source}/MANIFEST.tsv:{_v.line}",
             security=_v.expect in V.REJECTING)
