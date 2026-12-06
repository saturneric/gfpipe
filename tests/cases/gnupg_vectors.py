# SPDX-License-Identifier: GPL-3.0-or-later
"""GnuPG's regression vectors, run through gfpipe.

The vectors are GnuPG's own (tests/openpgp, GPL-3.0-or-later), vendored in
tests/vectors/gnupg by its extract.py. The structure attacks must be rejected
exactly as GnuPG rejects them. GnuPG's "valid" legacy vectors are DSA keys
with SHA-1 from 2001 and 2006; RFC 9580 forbids verifying those (9.5, 12.5),
so gfpipe must not call them good, and it may never be more lenient than gpg.
"""

from __future__ import annotations

from gfptest.core import Skip, add_case, case, check, check_eq
from gfptest.fixtures import VECTORS, split_keys
from gfptest.proc import (expect_decrypted, expect_good, expect_not_decrypted,
                          expect_not_good)

from . import common as C

G = VECTORS / "gnupg"


def vec(rel: str) -> bytes:
    return (G / rel).read_bytes()


def msg(name: str) -> str:
    """The file of a Scheme string: multisig.scm names its sig-* strings
    with dashes, signed-messages.scm its msg_* and bad_* with underscores."""
    if name.startswith("sig_"):
        return f"multisig/{name.replace('_', '-')}.asc"
    return f"signed-messages/{name}.asc"


# verify.scm: "an invalid signature is verified as such", and several
# messages in one stream; multisig.scm: ambiguous packet orders.
REJECT = {
    "bad_ls_asc": "literal + signature without a one-pass packet",
    "bad_fols_asc": "an unsigned literal injected before a signed message",
    "bad_olsf_asc": "an unsigned literal appended after the signature",
    "bad_ools_asc": "two one-pass packets, one signature",
    "msg_olsols_asc_multiple": "two signed messages in one stream",
    "sig_1ls1ls_valid": "two one-pass signed messages in one stream",
    "sig_ls_valid": "literal + signature (no one-pass)",
    "sig_1lsls_invalid": "one-pass, literal, signature, literal, signature",
    "sig_lsls_invalid": "literal, signature, literal, signature",
    "sig_lss_invalid": "literal and two signatures",
    "sig_slsl_invalid": "signature, literal, signature, literal",
    "sig_11lss11lss_valid_but_is_not": "two doubly signed messages in one stream",
}


def _reject(name, why):
    def body(ctx):
        r = C.gfp_verify(ctx, vec(msg(name)), pack="gnupg-demo")
        expect_not_good(r, f"{name}: {why}")
        if ctx.tools.have("gpg"):
            g = C.gpg_verify(ctx, vec(msg(name)))
            check(g.rc != 0, f"gpg accepts {name}, so the vector is not what it claims")
    add_case(f"gnupg/verify/{name}", body, security=True, ref="gnupg verify.scm, multisig.scm")


for _n, _w in REJECT.items():
    _reject(_n, _w)


@case("gnupg/verify/msg_clsclss_multiple", security=True, ref="gnupg verify.scm")
def _(ctx):
    both = vec(msg("msg_cls_asc")) + vec(msg("msg_clss_asc"))
    r = C.gfp_verify(ctx, both, pack="gnupg-demo")
    expect_not_good(r, "two cleartext-signed messages in one stream")


@case("gnupg/verify/bogus-signature", security=True, ref="gnupg verify.scm")
def _(ctx):
    data = C.payload("random-500")
    for byte in (0x2D, 0xCA):
        r = C.gfp_verify(ctx, bytes([byte]) * 64, data, pack="gnupg-demo")
        expect_not_good(r, f"64 bytes of {byte:#x} as a signature")


@case("gnupg/verify/ed25519-short-s", ref="gnupg verify.scm (msg_ed25519_sshort)")
def _(ctx):
    expect_good(C.gfp_verify(ctx, vec(msg("msg_ed25519_sshort")), pack="gnupg-demo"),
                "Ed25519 signature with a 248-bit S")


@case("gnupg/verify/ed25519-short-r", ref="gnupg verify.scm (msg_ed25519_rshort)")
def _(ctx):
    # gpg 2.4 itself rejects this vector as committed; gfpipe must at least
    # not be more lenient than gpg.
    r = C.gfp_verify(ctx, vec(msg("msg_ed25519_rshort")), pack="gnupg-demo")
    if ctx.tools.have("gpg"):
        g = C.gpg_verify(ctx, vec(msg("msg_ed25519_rshort")))
        if g.rc != 0:
            expect_not_good(r, "a signature gpg rejects")
            ctx.note("gpg rejects this vector too")
            return
    expect_good(r, "Ed25519 signature with a 247-bit R")


LEGACY = ["msg_ols_asc", "msg_cols_asc", "msg_sl_asc", "msg_oolss_asc", "msg_cls_asc",
          "msg_clss_asc", "sig_sl_valid", "sig_11lss_valid_but_is_not", "sig_ssl_valid_but_is_not"]


@case("gnupg/verify/legacy-dsa-sha1-not-trusted", security=True, ref="RFC 9580 9.5, 12.5")
def _(ctx):
    for name in LEGACY:
        r = C.gfp_verify(ctx, vec(msg(name)), pack="gnupg-demo")
        expect_not_good(r, f"{name} (DSA with SHA-1)")
        check(r.has("BADSIG") or r.has("ERRSIG") or r.rc == 2, f"{name}: no verdict; {r.describe()}")


@case("gnupg/verify/forged-keyring", security=True, ref="gnupg gpgv-forged-keyring.scm")
def _(ctx):
    # A demo key whose key material was swapped for another key's. Refusing
    # it when packaging is as good as refusing the signature.
    keys = split_keys((G / "forged-keyring.gpg").read_bytes())
    try:
        ctx.fx.package("forged", ctx.fx._write_all("forged", keys))
    except Exception as e:
        ctx.note(f"the forged key cannot be packaged: {str(e)[-120:]}")
        return
    r = C.gfp_verify(ctx, vec("gpgv-forged-keyring/msg_signed_asc.asc"), pack="forged")
    expect_not_good(r, "a message signed by the key the forged material was taken from")


@case("gnupg/armor/key-of-8192-bytes", ref="gnupg armor.scm (armored_key_8192)")
def _(ctx):
    f = ctx.write("key8192.asc", vec("armor/armored_key_8192.asc"))
    r = ctx.gfp.run(f, pack="gnupg-demo")
    check(r.rc == 0, f"cannot read an armored key of exactly 8192 bytes; {r.describe()}")
    check(b"8C45D3765B3907517FA5F866DEEC8C09DE415B0E" in r.out, f"key not listed: {r.out[:200]!r}")


@case("gnupg/armor/nopad-message", ref="gnupg armor.scm (bug 1179)")
def _(ctx):
    # Encrypted to Alpha's ElGamal subkey. gfpipe may lack ElGamal; the case
    # is about the armor: the CRC line must not be taken for data.
    r = C.gfp_decrypt(ctx, vec("armor/nopad_armored_msg.asc"), pack="gnupg-alpha", passphrase="abc")
    if r.rc != 0:
        check(b"armor" not in r.err.lower() and b"crc" not in r.err.lower(),
              f"the armor of a block-multiple message without padding was misread; {r.describe()}")
        check(r.has("ENC_TO"), f"the PKESK was not read; {r.describe()}")
        ctx.note("ElGamal decryption is not supported; the armor parsed")


@case("gnupg/decrypt/symmetric-samples", ref="gnupg decrypt-sym.scm")
def _(ctx):
    for name in ("enc-sym-cfb-1", "enc-sym-cfb-2"):
        expect_decrypted(C.gfp_decrypt(ctx, vec(f"samplemsgs/{name}.asc"), passphrase="password"),
                         b"Hello, world!\n", name)
    for name in ("enc-sym-ocb-1", "enc-sym-ocb-2"):
        # GnuPG's OCB packet (tag 20) is not RFC 9580: decrypt it or refuse cleanly.
        r = C.gfp_decrypt(ctx, vec(f"samplemsgs/{name}.asc"), passphrase="password")
        if r.rc == 0:
            expect_decrypted(r, b"Hello, world!\n", name)
        else:
            expect_not_decrypted(r, name)
            check(not r.out, f"{name}: refused but wrote output")


@case("gnupg/decrypt/one-byte-input", security=True, ref="gnupg issue2419")
def _(ctx):
    msg = vec("samplemsgs/issue2419.asc")
    for args in (["--verify"], ["-d"], []):
        f = ctx.write("i2419.asc", msg)
        r = ctx.gfp.run(*args, f, pack="gnupg-demo")
        check(r.rc == 2, f"{args or 'default action'} on a one-byte packet: {r.describe()}")
        check(not r.has("GOODSIG") and not r.has("DECRYPTION_OKAY"), "success reported for one byte")


@case("gnupg/cli/invalid-descriptors", security=True, posix=True, ref="gnupg issue2941")
def _(ctx):
    k = ctx.fx.key("ed")
    for opt in ("--status-fd", "--passphrase-fd"):
        for fd in ("233", "-1", "abc", "99999999999"):
            r = ctx.gfp.run(f"{opt}={fd}", "-s", "-u", k.fpr, input=b"data", status=False)
            check(r.rc == 2, f"{opt}={fd}: expected exit 2; {r.describe()}")
            check(not r.out, f"{opt}={fd}: signed anyway ({len(r.out)} bytes)")


@case("gnupg/verify/huge-signature-packet", needs=("sq",), ref="gnupg issue8049")
def _(ctx):
    # gpg 2.4 no longer writes this; sq does.
    k = ctx.fx.key("sqv4")
    data = b"plain-3\n"
    sig = C.sq_sign(ctx, k, data, "inline",
                    extra=["--signature-notation", "alpha@example.net", "G" * 29894])
    r = C.gfp_verify(ctx, sig)
    # A valid signature with a 30 KB notation: verify it, or refuse it, but
    # cleanly and without calling it bad.
    if r.rc == 0:
        expect_good(r, "signature with a 30 KB notation", output=data)
    else:
        check(not r.has("BADSIG") and r.rc == 2, f"a valid but huge signature judged bad; {r.describe()}")
        ctx.note(f"refused: {r.err_text.strip().splitlines()[-1][:120] if r.err else ''}")
