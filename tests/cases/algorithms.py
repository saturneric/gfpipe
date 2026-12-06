# SPDX-License-Identifier: GPL-3.0-or-later
"""Every public-key, hash and cipher algorithm gpg can make, through gfpipe.

POLICY says what gfpipe does with each kind of key, as GpgFrontend's engine
decides it (rust/src/crypto/{encrypt,verify}.rs): RFC 9580 12.4 and 12.5
keep sub-2048-bit RSA and DSA keys from encrypting or authorising
signatures; ElGamal and ECDH over Brainpool cannot be encrypted to; rPGP
has no Brainpool ECDSA and no ECDH over secp256k1, so gfpack-make refuses a
key with a secp256k1 encryption subkey (gpg's k256); v5 keys (gpg's Ed448)
are not OpenPGP. Those refusals are
asserted as intended behaviour: the cases fail if gfpipe does more, or
less, than the table says.

For each key, four directions: gfpipe signs and gpg verifies, gpg signs and
gfpipe verifies, gfpipe encrypts and gpg decrypts, gpg encrypts and gfpipe
decrypts.
"""

from __future__ import annotations

import re

from gfptest import pgp
from gfptest.core import Fail, Skip, add_case, case, check
from gfptest.fixtures import PackRefused
from gfptest.proc import expect_decrypted, expect_good, expect_not_decrypted, expect_not_good

from . import common as C
from gfptest.tools import ToolError

DATA = b"algorithm matrix\n"

# key: (package, gfpipe signs, gfpipe accepts gpg's signature, gfpipe
#       encrypts to it, gfpipe decrypts gpg's message to it)
POLICY = {
    "p384": ("ok", True, True, True, True),
    "p521": ("ok", True, True, True, True),
    "rsa4k": ("ok", True, True, True, True),
    "bp256": ("ok", False, False, False, False),
    "bp384": ("ok", False, False, False, False),
    "bp512": ("ok", False, False, False, False),
    "k256": ("refused", False, False, False, False),
    "dsa": ("ok", False, False, False, False),
    "rsa1k": ("ok", False, False, False, True),
    "ed448": ("refused", False, False, False, False),
}


def _key(ctx, name):
    ctx.need("gpg")
    try:
        return ctx.fx.extra(name)
    except ToolError as e:
        raise Skip(f"gpg cannot make {name}: {str(e)[-200:]}")


def _pack(ctx, name):
    k = _key(ctx, name)
    want = POLICY[name][0]
    try:
        pack = ctx.fx.extra_pack(name)
    except PackRefused as e:
        if want == "refused":
            raise Skip(f"{name}: no package, as intended")
        raise Fail(f"gfpack-make refused {name}: {str(e)[-300:]}")
    return k, pack


def _package(ctx, name):
    k = _key(ctx, name)
    want = POLICY[name][0]
    try:
        pack = ctx.fx.extra_pack(name)
    except PackRefused:
        check(want == "refused", f"gfpack-make refused {name}")
        return
    if want == "refused":
        # Packaged anyway: then gfpipe must not use the key.
        r = ctx.gfp.run("-b", "-u", k.fpr, input=DATA, pack=pack)
        check(r.rc == 2 and not r.out, f"{name} is not OpenPGP, yet gfpipe signs with it; {r.describe()}")
        r = ctx.gfp.run("-e", "-r", k.fpr, input=DATA, pack=pack)
        check(r.rc == 2 and not r.out, f"{name}: gfpipe encrypts to it; {r.describe()}")


def _gfp_signs(ctx, name):
    k, pack = _pack(ctx, name)
    want = POLICY[name][1]
    r = ctx.gfp.run("-b", "-u", k.fpr, input=DATA, pack=pack)
    if not want:
        check(r.rc == 2 and not r.out, f"gfpipe signs with {name}; {r.describe()}")
        check(r.has("INV_SGNR"), f"no INV_SGNR for {name}; {r.describe()}")
        return
    check(r.rc == 0 and r.out, f"gfpipe cannot sign with {name}; {r.describe()}")
    check(C.gpg_good(C.gpg_verify(ctx, r.out, DATA), k.fpr), f"gpg rejects gfpipe's {name} signature")


def _gfp_verifies(ctx, name):
    k, pack = _pack(ctx, name)
    want = POLICY[name][2]
    sig = C.gpg_sign(ctx, k, DATA, "detach")
    r = C.gfp_verify(ctx, sig, DATA, pack=pack)
    if want:
        expect_good(r, f"gpg's {name} signature")
    else:
        expect_not_good(r, f"gpg's {name} signature")
        check(r.rc != 0, r.describe())


def _gfp_encrypts(ctx, name):
    k, pack = _pack(ctx, name)
    want = POLICY[name][3]
    r = ctx.gfp.run("-e", "-r", k.fpr, input=DATA, pack=pack)
    if not want:
        check(r.rc == 2 and not r.out, f"gfpipe encrypts to {name}; {r.describe()}")
        check(r.has("INV_RECP"), f"no INV_RECP for {name}; {r.describe()}")
        return
    check(r.rc == 0 and r.out, f"gfpipe cannot encrypt to {name}; {r.describe()}")
    d = ctx.gpg.run("-d", input=r.out, check=False)
    check(d.rc == 0 and d.out == DATA, f"gpg cannot decrypt gfpipe's message to {name}: {d.text()[-300:]}")


def _gfp_decrypts(ctx, name):
    k, pack = _pack(ctx, name)
    want = POLICY[name][4]
    msg = C.gpg_encrypt(ctx, [k], DATA)
    r = C.gfp_decrypt(ctx, msg, pack=pack)
    if want:
        expect_decrypted(r, DATA, f"gpg's message to {name}")
    else:
        expect_not_decrypted(r, f"gpg's message to {name}")
        check(r.rc == 2 and not r.out, r.describe())


for _n in POLICY:
    add_case(f"algo/key/{_n}/package", lambda ctx, n=_n: _package(ctx, n), needs=("gpg",))
    add_case(f"algo/key/{_n}/gfpipe-signs", lambda ctx, n=_n: _gfp_signs(ctx, n), needs=("gpg",))
    add_case(f"algo/key/{_n}/gfpipe-verifies", lambda ctx, n=_n: _gfp_verifies(ctx, n), needs=("gpg",),
             security=not POLICY[_n][2])
    add_case(f"algo/key/{_n}/gfpipe-encrypts", lambda ctx, n=_n: _gfp_encrypts(ctx, n), needs=("gpg",))
    add_case(f"algo/key/{_n}/gfpipe-decrypts", lambda ctx, n=_n: _gfp_decrypts(ctx, n), needs=("gpg",))


def _unsupported_is_errsig(ctx, name):
    """A signature gfpipe cannot check is not a forged one: gpg reports
    ERRSIG with reason 4 (unsupported algorithm) and exits 2; BADSIG would
    tell the user someone tampered with the data."""
    k, pack = _pack(ctx, name)
    r = C.gfp_verify(ctx, C.gpg_sign(ctx, k, DATA, "detach"), DATA, pack=pack)
    expect_not_good(r, name)
    check(not r.has("BADSIG") and r.rc == 2,
          f"a valid {name} signature reported as bad; {r.describe()}")
    e = r.fields("ERRSIG")
    check(len(e) == 1 and e[0][5] == "4", f"want ERRSIG ... 4; {r.status('ERRSIG')}")


for _n in ("bp256", "bp384", "bp512"):
    add_case(f"algo/key/{_n}/unsupported-is-errsig", lambda ctx, n=_n: _unsupported_is_errsig(ctx, n),
             needs=("gpg",), ref="gnupg doc/DETAILS ERRSIG rc 4")


@case("algo/key/unsupported-among-others", needs=("gpg",), ref="CVE-2025-30258 class")
def _(ctx):
    """A keyring that also holds keys gfpipe cannot use (secp256k1, v5
    Ed448, Brainpool, DSA) still packages, and its other keys work."""
    names = [n for n in ("k256", "ed448", "bp256", "dsa")]
    keys = [_key(ctx, n) for n in names]
    ed = ctx.fx.key("ed")
    pack = "x-mixed"
    if pack not in ctx.fx.gfp.packages:
        try:
            ctx.fx.package(pack, [k.sec for k in keys] + [ed.sec])
        except PackRefused as e:
            raise Fail(f"one unusable key keeps the whole keyring from packaging: {str(e)[-300:]}")
    sig = C.gfp_signed(ctx, ed, DATA, "detach", pack=pack)
    expect_good(C.gfp_verify(ctx, sig, DATA, pack=pack), "ed in a mixed package")
    r = ctx.gfp.run("-e", "-r", ed.fpr, input=DATA, pack=pack)
    check(r.rc == 0, r.describe())


# --- hashes ---------------------------------------------------------------------

HASHES = {"MD5": False, "SHA1": False, "RIPEMD160": False,
          "SHA224": True, "SHA256": True, "SHA384": True, "SHA512": True}


def _hash(ctx, algo, good):
    ctx.need("gpg")
    k = ctx.fx.key("rsa")
    try:
        sig = C.gpg_sign(ctx, k, DATA, "detach",
                         extra=["--digest-algo", algo, "--allow-weak-digest-algos"])
    except ToolError as e:
        raise Skip(f"gpg cannot sign with {algo}: {str(e)[-200:]}")
    h = pgp.parse_sig(pgp.parse(pgp.binary(sig))[0].body).hash_algo
    check(pgp.HASHES.get(h) == algo, f"gpg used {pgp.HASHES.get(h)} for {algo}")
    r = C.gfp_verify(ctx, sig, DATA)
    if good:
        expect_good(r, algo)
    else:
        expect_not_good(r, algo)
        check(r.rc != 0, f"{algo}: {r.describe()}")


for _h, _g in HASHES.items():
    add_case(f"algo/hash/{_h.lower()}", lambda ctx, h=_h, g=_g: _hash(ctx, h, g), needs=("gpg",),
             security=not _g, ref="GpgFrontend verify.rs weak hashes; RFC 9580 9.5")


# --- ciphers --------------------------------------------------------------------

# gpg's name: gfpipe decrypts it
CIPHERS = {"IDEA": True, "3DES": True, "CAST5": True, "BLOWFISH": True,
           "AES": True, "AES192": True, "AES256": True, "TWOFISH": True,
           "CAMELLIA128": True, "CAMELLIA192": True, "CAMELLIA256": True}


def _cipher(ctx, algo, ok, mode):
    ctx.need("gpg")
    extra = ["--cipher-algo", algo, "--allow-old-cipher-algos"]
    if mode == "symmetric":
        d = ctx.gpg.run(*extra, "-c", input=DATA, passphrase="pw", check=False)
    else:
        C.need_gpg_key(ctx, ctx.fx.key("ed"))
        d = ctx.gpg.run(*extra, "-e", "-r", ctx.fx.key("ed").fpr, input=DATA, check=False)
    if d.rc != 0 or not d.out:
        raise Skip(f"gpg cannot encrypt with {algo}: {d.text()[-200:]}")
    r = C.gfp_decrypt(ctx, d.out, passphrase="pw" if mode == "symmetric" else None)
    if ok:
        expect_decrypted(r, DATA, f"{algo} ({mode})")
    else:
        expect_not_decrypted(r, f"{algo} ({mode})")


for _c, _ok in CIPHERS.items():
    for _m in ("symmetric", "public-key"):
        add_case(f"algo/cipher/{_c.lower()}-{_m}", lambda ctx, c=_c, ok=_ok, m=_m: _cipher(ctx, c, ok, m),
                 needs=("gpg",), ref="RFC 9580 9.3")


# --- string-to-key ------------------------------------------------------------

def _s2k(ctx, mode, digest):
    ctx.need("gpg")
    d = ctx.gpg.run("--s2k-mode", str(mode), "--s2k-digest-algo", digest, "--allow-weak-digest-algos",
                    "-c", input=DATA, passphrase="pw", check=False)
    if d.rc != 0:
        raise Skip(f"gpg cannot use S2K mode {mode}: {d.text()[-200:]}")
    pk = [p for p in pgp.parse(d.out) if p.tag == pgp.SKESK][0]
    check(pk.body[2] == mode, f"gpg wrote S2K mode {pk.body[2]}")
    return C.gfp_decrypt(ctx, d.out, passphrase="pw")


@case("algo/s2k/iterated-salted", needs=("gpg",), ref="RFC 9580 3.7.1.3")
def _(ctx):
    for digest in ("SHA256", "SHA512", "SHA1"):
        expect_decrypted(_s2k(ctx, 3, digest), DATA, f"mode 3 {digest}")


@case("algo/s2k/salted", needs=("gpg",), ref="RFC 9580 3.7.1.2")
def _(ctx):
    expect_decrypted(_s2k(ctx, 1, "SHA256"), DATA, "mode 1")


@case("algo/s2k/simple", needs=("gpg",), ref="RFC 9580 3.7.1.1, 3.7.2.1")
def _(ctx):
    """Simple S2K: RFC 9580 forbids generating it for an SKESK but a reader
    MAY still accept it."""
    r = _s2k(ctx, 0, "SHA256")
    if r.rc == 0:
        expect_decrypted(r, DATA, "mode 0")
    else:
        expect_not_decrypted(r, "mode 0")
        ctx.note("simple S2K refused")


# --- what gfpipe makes -----------------------------------------------------------

def _gpg_packets(ctx, msg: bytes) -> str:
    d = ctx.gpg.run("--list-packets", input=msg, check=False)
    return d.out.decode(errors="replace") + d.err.decode(errors="replace")


@case("algo/produce/signatures-use-sha512", ref="GpgFrontend sign.rs")
def _(ctx):
    for name in ("ed", "rsa", "p256", "v6", "v6rsa", "sqv4"):
        k = ctx.fx.key(name)
        for mode in ("detach", "inline", "clear"):
            out = C.gfp_signed(ctx, k, DATA, mode)
            if mode == "clear":
                check(b"Hash: SHA512" in out or b"Hash:" not in out, f"{name} clear: {out[:120]!r}")
                body = pgp.binary(out[out.index(b"-----BEGIN PGP SIGNATURE"):])
            else:
                body = pgp.binary(out)
            sigs = [p for p in pgp.flatten(pgp.parse(body)) if p.tag == pgp.SIG]
            check(sigs, f"{name} {mode}: no signature packet")
            for s in sigs:
                h = pgp.parse_sig(s.body).hash_algo
                check(h == 10, f"{name} {mode}: hash {pgp.HASHES.get(h, h)}, want SHA512")


@case("algo/produce/never-compresses", needs=("gpg",), ref="GpgFrontend encrypt.rs")
def _(ctx):
    k = ctx.fx.key("ed")
    big = b"compressible " * 10000
    msg = C.gfp_encrypted(ctx, [k], big, signer=ctx.fx.key("rsa"))
    text = _gpg_packets(ctx, msg)
    check("literal data packet" in text, f"gpg cannot read the message: {text[-300:]}")
    check("compressed packet" not in text, "gfpipe compressed the message")
    out = C.gfp_signed(ctx, k, big, "inline")
    check(not any(p.tag == pgp.COMP for p in pgp.parse(pgp.binary(out))), "gfpipe compressed a signed message")


@case("algo/produce/symmetric-shape", ref="RFC 9580 3.7.2, 5.3.2, 5.13.2, 13.7")
def _(ctx):
    """-c writes what RFC 9580 recommends: a v6 SKESK with AES-256, OCB and an
    Argon2 S2K, then a SEIPD v2 (gpg 2.4 cannot read it)."""
    r = ctx.gfp.run("-c", "--batch", "--passphrase", "pw", input=DATA)
    check(r.rc == 0, r.describe())
    pk = pgp.parse(r.out)
    tags = [p.tag for p in pk]
    check(tags == [pgp.SKESK, pgp.SEIPD], f"packets {tags}")
    # v6 SKESK: version, field count, cipher, AEAD, S2K length, S2K.
    sk = pk[0].body
    check(sk[0] == 6 and sk[2] == 9 and sk[3] == 2, f"SKESK v{sk[0]} cipher {sk[2]} AEAD {sk[3]}")
    # Argon2 (type 4): 16 octets of salt, then t, p and the memory exponent.
    check(sk[5] == 4, f"S2K type {sk[5]}")
    check(sk[24] >= 16, f"Argon2 memory 2^{sk[24]} KiB is low")
    sd = pk[1].body
    check(sd[0] == 2 and sd[1] == 9 and sd[2] == 2, f"SEIPD v{sd[0]} cipher {sd[1]} AEAD {sd[2]}")
    d = ctx.gfp.run("-d", "--batch", "--passphrase", "pw", input=r.out)
    check(d.rc == 0 and d.out == DATA, f"it does not decrypt: {d.describe()}")

