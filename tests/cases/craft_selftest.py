# SPDX-License-Identifier: GPL-3.0-or-later
"""Positive controls for gfptest/craft.py.

The attack cases build signatures, bindings and messages by hand and expect
gfpipe to reject them. That proves nothing if the hand-made packets are
broken anyway; so each kind is first made correctly here, and must then be
accepted by gfpipe and, where it can read it, by gpg.
"""

from __future__ import annotations

from gfptest import craft, pgp
from gfptest.core import case, check
from gfptest.proc import expect_decrypted, expect_good

from . import common as C

DATA = b"crafted by the test suite\n"


def signed_by(rp, data: bytes, sigtype: int = 0x00, key=None, **kw) -> bytes:
    k = key or rp.primary
    body = craft.build_sig_v4(k, sigtype, craft.doc_signed(data, sigtype), **kw)
    check(craft.verify_rsa_v4(k.pub, body, craft.doc_signed(data, sigtype)),
          "craft made an RSA signature that does not verify")
    return pgp.encode(pgp.SIG, body)


@case("craft/selftest/rsa-binary-signature", needs=("openssl",))
def _(ctx):
    rp = C.rsa_parts(ctx)
    sig = signed_by(rp, DATA)
    expect_good(C.gfp_verify(ctx, sig, DATA), "crafted binary signature")
    if ctx.tools.have("gpg"):
        check(C.gpg_good(C.gpg_verify(ctx, sig, DATA), ""), "gpg rejects the crafted signature")


@case("craft/selftest/rsa-text-signature", needs=("openssl",))
def _(ctx):
    rp = C.rsa_parts(ctx)
    data = b"line one\nline two\n"
    sig = signed_by(rp, data, 0x01)
    expect_good(C.gfp_verify(ctx, sig, data), "crafted text signature")


@case("craft/selftest/rsa-inline-message", needs=("openssl",))
def _(ctx):
    rp = C.rsa_parts(ctx)
    ops = pgp.encode(pgp.OPS, pgp.build_ops(3, 0x00, 8, craft.RSA, rp.primary.pub.keyid))
    lit = pgp.encode(pgp.LIT, pgp.literal(DATA))
    msg = ops + lit + signed_by(rp, DATA)
    expect_good(C.gfp_verify(ctx, msg), "crafted inline message", output=DATA)


@case("craft/selftest/symmetric-seipd1", needs=("openssl",))
def _(ctx):
    ctx.need("openssl")
    inner = pgp.encode(pgp.LIT, pgp.literal(DATA))
    msg = craft.symmetric_message(b"crafted pw", inner)
    expect_decrypted(C.gfp_decrypt(ctx, msg, passphrase="crafted pw"), DATA, "crafted SKESK+SEIPD")
    if ctx.tools.have("gpg"):
        d = ctx.gpg.run("-d", input=msg, passphrase="crafted pw", check=False)
        check(d.rc == 0 and d.out == DATA, f"gpg cannot decrypt the crafted message: {d.text()[-200:]}")


@case("craft/selftest/rsa-pkesk", needs=("openssl",))
def _(ctx):
    rp = C.rsa_parts(ctx)
    inner = pgp.encode(pgp.LIT, pgp.literal(DATA))
    msg = craft.rsa_message(rp.subkeys[0].pub, inner)
    expect_decrypted(C.gfp_decrypt(ctx, msg), DATA, "crafted PKESK to the RSA subkey")


@case("craft/selftest/set-literal-keeps-signature")
def _(ctx):
    k = ctx.fx.key("ed")
    msg = pgp.parse(C.gfp_signed(ctx, k, DATA, "inline"))
    msg = craft.set_literal(pgp.flatten(msg), name=b"renamed.txt", date=1234567890)
    expect_good(C.gfp_verify(ctx, pgp.serialize(msg)), "renamed literal", output=DATA)


@case("craft/selftest/added-user-id", needs=("openssl",))
def _(ctx):
    rp = C.rsa_parts(ctx)
    uid = b"Crafted Name <crafted@example.org>"
    cert = rp.cert_packets()
    at = next(i for i, p in enumerate(cert) if p.tag == pgp.PUBSUB)
    cert = cert[:at] + craft.make_uid_cert(rp.primary, uid) + cert[at:]
    pack = ctx.fx.pack_blobs("craft-uid", [pgp.serialize(cert)])
    r = ctx.gfp.run("keys", "--with-colons", pack=pack)
    check(b"crafted@example.org" in r.out, f"the added user ID is not listed; {r.describe()}")
    r = ctx.gfp.run("-a", "--export", "crafted@example.org", pack=pack)
    check(r.rc == 0 and r.out, f"the added user ID does not find the key; {r.describe()}")


@case("craft/selftest/rebound-signing-subkey", needs=("openssl",))
def _(ctx):
    """The RSA encryption subkey rebound as a signing subkey, with a proper
    back-signature: a signature by it is good."""
    rp = C.rsa_parts(ctx)
    sub = rp.subkeys[0]
    cert = rp.cert_packets()
    at = next(i for i, p in enumerate(cert) if p.tag == pgp.PUBSUB)
    binding = craft.make_subkey_binding(rp.primary, sub.pub, 0x02,
                                        backsig=craft.make_backsig(sub, rp.primary.pub))
    cert = cert[:at + 1] + [pgp.Packet(pgp.SIG, binding)]
    pack = ctx.fx.pack_blobs("craft-rebound", [pgp.serialize(cert)])
    sig = signed_by(rp, DATA, key=sub)
    r = C.gfp_verify(ctx, sig, DATA, pack=pack)
    expect_good(r, "signature by the rebound subkey")
    check(r.fields("VALIDSIG")[0][0] == sub.pub.fingerprint.hex().upper(),
          f"VALIDSIG names another key: {r.status('VALIDSIG')}")
