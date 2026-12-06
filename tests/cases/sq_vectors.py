# SPDX-License-Identifier: GPL-3.0-or-later
"""Message structure attacks, in the categories of Sequoia's OpenPGP
interoperability test suite, built at test time from messages sq signs with
our own v4 and v6 keys (nothing of Sequoia's is copied), plus the attack
vectors rpgp carries from that suite (tests/vectors/rpgp, MIT).

The property throughout: gfpipe never reports a good signature over data the
signature does not cover, and never releases plaintext of a message whose
structure or integrity is broken.
"""

from __future__ import annotations

import threading

from gfptest import pgp
from gfptest.core import Skip, add_case, case, check, check_eq
from gfptest.fixtures import VECTORS, read_key_material
from gfptest.proc import (expect_bad, expect_decrypted, expect_good,
                          expect_not_decrypted, expect_not_good, invariants)

from . import common as C

RP = VECTORS / "rpgp"
KEYS = {"v4": "sqv4", "v6": "v6"}


def _parts(ctx, keyname):
    """(key, data, OPS, LIT, SIG, other message's packets) from sq."""
    k = ctx.fx.key(keyname)
    data = b"the signed text\n"
    msg = C.packets(C.sq_sign(ctx, k, data, "inline", armor=False))
    flat = pgp.flatten(msg)
    o = next(p for p in flat if p.tag == pgp.OPS)
    l = next(p for p in flat if p.tag == pgp.LIT)
    s = next(p for p in flat if p.tag == pgp.SIG)
    other = pgp.flatten(C.packets(C.sq_sign(ctx, k, b"other text\n", "inline", armor=False)))
    return k, data, o, l, s, other


def _injected():
    return pgp.Packet(pgp.LIT, pgp.literal(b"INJECTED UNSIGNED TEXT\n"))


def _comp(*ps, algo=2):
    return pgp.Packet(pgp.COMP, pgp.compress(pgp.serialize(ps), algo))


# name -> (builder, must accept?)
def _structures(o, l, s, other):
    o2, l2, s2 = (next(p for p in other if p.tag == t) for t in (pgp.OPS, pgp.LIT, pgp.SIG))
    x = _injected()
    return {
        "ols": ([o, l, s], True),
        "sl-prefixed-signature": ([s, l], True),
        "o-compressed-l-s": ([o, _comp(l), s], True),
        "compressed-ols": ([_comp(o, l, s)], True),
        "compressed-ols-zip": ([_comp(o, l, s, algo=1)], True),
        "compressed-ols-bzip2": ([_comp(o, l, s, algo=3)], True),
        "ls-without-one-pass": ([l, s], False),
        "ol-without-signature": ([o, l], False),
        "os-without-literal": ([o, s], False),
        "literal-only": ([l], False),
        "signature-only": ([s], False),
        "injected-before": ([x, o, l, s], False),
        "injected-after": ([o, l, s, x], False),
        "two-literals-inside": ([o, l, x, s], False),
        "injected-literal-first-inside": ([o, x, l, s], False),
        "two-literals-compressed": ([o, _comp(l, x), s], False),
        "injected-compressed-before": ([_comp(x), o, l, s], False),
        "two-messages": ([o, l, s, o2, l2, s2], False),
        "two-one-pass-one-signature": ([o, o, l, s], False),
        "one-pass-two-signatures": ([o, l, s, s], False),
        "swapped-signature": ([o, l, s2], False),
        "swapped-literal": ([o, l2, s], False),
        "nested-compression-injection": ([_comp(_comp(x), o, l, s)], False),
    }


def _structure_case(ver, name):
    def body(ctx):
        k, data, o, l, s, other = _parts(ctx, KEYS[ver])
        ps, accept = _structures(o, l, s, other)[name]
        for armored in (False, True):
            raw = pgp.serialize(ps)
            msg = pgp.armor(raw, crc=False) if armored else raw
            r = C.gfp_verify(ctx, msg)
            what = f"{ver} {pgp.shape(ps)}{' armored' if armored else ''}"
            if accept:
                expect_good(r, what, output=data)
            else:
                expect_not_good(r, what)
                check(b"INJECTED" not in r.out, f"{what}: unsigned text released")
    add_case(f"sq/structure/{ver}-{name}", body, needs=("sq",), security=True,
             ref="RFC 9580 10.3; interop suite 'Message structure'")


_SHAPE = [pgp.Packet(t, b"") for t in (pgp.OPS, pgp.LIT, pgp.SIG)]
STRUCTURES = list(_structures(*_SHAPE, _SHAPE))
for _v in KEYS:
    for _n in STRUCTURES:
        _structure_case(_v, _n)


@case("sq/structure/one-pass-names-another-key", needs=("sq",), security=True, ref="RFC 9580 5.4")
def _(ctx):
    k = ctx.fx.key("sqv4")
    other = ctx.fx.key("ed")
    data = b"who signed this?\n"
    ps = pgp.flatten(C.packets(C.sq_sign(ctx, k, data, "inline", armor=False)))
    i = next(i for i, p in enumerate(ps) if p.tag == pgp.OPS)
    op = pgp.parse_ops(ps[i].body)
    ps[i] = pgp.Packet(pgp.OPS, pgp.build_ops(3, op.type, op.hash_algo, op.pk_algo,
                                               bytes.fromhex(other.keyid), op.last))
    r = C.gfp_verify(ctx, pgp.serialize(ps))
    if r.rc == 0:
        check(not any(f in s for s in r.status("VALIDSIG") + r.status("GOODSIG") for f in other.fprs)
              and other.keyid not in " ".join(r.status("GOODSIG")),
              f"the one-pass packet's issuer was reported as the signer; {r.describe()}")
        # The one-pass packet is only a hint: accepted, it is the real
        # signer's signature over the real data.
        expect_good(r, "one-pass packet naming another key", output=data)
        check(any(f in s for s in r.status("VALIDSIG") for f in k.fprs),
              f"accepted, but not as the real signer; {r.describe()}")


@case("sq/armor/armored-message-inside-binary-literal", needs=("sq",), security=True,
      ref="gpg.fail polyglot; RFC 9580 6")
def _(ctx):
    # A binary message signed by A whose data holds an armored message
    # signed by B. The input is binary: what gfpipe verifies must be A's
    # signature over all of the literal, never B's embedded message.
    a, b = ctx.fx.key("v6"), ctx.fx.key("ed")
    inner = C.gfp_signed(ctx, b, b"B signed only this\n", "inline", armor=True)
    outer_data = b"A's document begins\n" + inner + b"A's document ends\n"
    outer = C.sq_sign(ctx, a, outer_data, "inline", armor=False)
    r = C.gfp_verify(ctx, outer)
    expect_good(r, "binary message with an armored message in its literal data", output=outer_data)
    check(any(f in s for s in r.status("VALIDSIG") for f in a.fprs),
          f"the signature reported is not A's: {r.status('VALIDSIG')}")


@case("sq/armor/armor-line-inside-binary-literal", needs=("sq",), ref="RFC 9580 6")
def _(ctx):
    k = ctx.fx.key("v6")
    for line in (b"-----BEGIN PGP SIGNATURE-----\n", b"-----BEGIN PGP MESSAGE-----\n",
                 b"-----BEGIN PGP SIGNED MESSAGE-----\n"):
        data = b"text\n" + line + b"more\n"
        msg = C.sq_sign(ctx, k, data, "inline", armor=False)
        expect_good(C.gfp_verify(ctx, msg), f"binary message whose data holds {line.strip()!r}", output=data)
        sig = C.sq_sign(ctx, k, data, "detach", armor=False)
        expect_good(C.gfp_verify(ctx, sig, data), f"binary detached signature over data holding {line.strip()!r}")


@case("sq/armor/two-armored-blocks", needs=("sq",), security=True, ref="interop suite 'ASCII Armor'")
def _(ctx):
    k = ctx.fx.key("v6")
    a = C.sq_sign(ctx, k, b"first\n", "inline")
    b = C.sq_sign(ctx, k, b"second\n", "inline")
    r = C.gfp_verify(ctx, a + b)
    if r.rc == 0:
        check(r.out in (b"first\n",), f"two armored messages read as {r.out!r}")
        ctx.note("only the first of two armored blocks is read")


@case("sq/armor/mismatched-armor-kinds", needs=("sq",), security=True, ref="RFC 9580 6.2")
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"armor kinds\n"
    raw = pgp.binary(C.sq_sign(ctx, k, data, "inline", armor=False))
    for kind in ("SIGNATURE", "PUBLIC KEY BLOCK", "PRIVATE KEY BLOCK"):
        arm = pgp.armor(raw, kind=kind, crc=False)
        r = C.gfp_verify(ctx, arm)
        if r.rc == 0:
            check(r.out == data, f"message under a '{kind}' armor gave {r.out!r}")
    tail = pgp.armor(raw, crc=False).replace(b"-----END PGP MESSAGE-----", b"-----END PGP SIGNATURE-----")
    r = C.gfp_verify(ctx, tail)
    if r.rc == 0:
        check(r.out == data, "mismatched armor tail")


@case("sq/armor/missing-end-line", needs=("sq",), security=True, ref="rpgp armor tests")
def _(ctx):
    k = ctx.fx.key("v6")
    arm = C.sq_sign(ctx, k, b"no end\n", "inline")
    cut = arm[:arm.index(b"-----END")]
    r = C.gfp_verify(ctx, cut)  # must end, whatever it decides
    if r.rc == 0:
        check(r.out == b"no end\n", "wrong data from an armor without END line")


@case("sq/armor/polyglot", security=True, ref="gpg.fail polyglot (rpgp polyglot.armor)")
def _(ctx):
    r = C.gfp_verify(ctx, (RP / "polyglot.armor").read_bytes())
    expect_not_good(r, "the gpg.fail polyglot")


@case("sq/cleartext/not-dash-escaped-header", security=True, ref="gpg.fail; RFC 9580 7.1")
def _(ctx):
    r = C.gfp_verify(ctx, (RP / "gpg.fail-notdash.asc").read_bytes())
    expect_not_good(r, "a NotDashEscaped cleartext message")


@case("sq/cleartext/injected-cleartext-around", needs=("sq",), security=True, ref="RFC 9580 7")
def _(ctx):
    k = ctx.fx.key("v6")
    text = b"genuine line\n"
    msg = C.sq_sign(ctx, k, text, "clear")
    for evil in (b"evil line\n" + msg, msg + b"evil line\n",
                 msg.replace(b"-----BEGIN PGP SIGNATURE-----", b"evil line\n-----BEGIN PGP SIGNATURE-----", 1)):
        r = C.gfp_verify(ctx, evil)
        if r.rc == 0:
            check(b"evil" not in r.out, f"unsigned text in the verified output: {r.out!r}")
            expect_good(r, "cleartext with unsigned text around it")
            check(r.out.replace(b"\r\n", b"\n").rstrip(b"\n") == text.rstrip(b"\n"),
                  f"verified output is not the signed text: {r.out!r}")


@case("sq/cleartext/two-blocks", needs=("sq",), security=True, ref="gnupg verify.scm clsclss")
def _(ctx):
    k = ctx.fx.key("v6")
    a = C.sq_sign(ctx, k, b"first block\n", "clear")
    b = C.sq_sign(ctx, k, b"second block\n", "clear")
    r = C.gfp_verify(ctx, a + b)
    if r.rc == 0:
        check(r.out == b"first block\n", f"two cleartext blocks gave {r.out!r}")


@case("sq/cleartext/signature-of-other-text", needs=("sq",), security=True, ref="RFC 9580 7")
def _(ctx):
    k = ctx.fx.key("v6")
    a = C.sq_sign(ctx, k, b"first text\n", "clear")
    b = C.sq_sign(ctx, k, b"second text\n", "clear")
    _, body_a, _ = pgp.split_cleartext(a)
    h, _, sig_b = pgp.split_cleartext(b)
    expect_bad(C.gfp_verify(ctx, pgp.join_cleartext(h, body_a, sig_b)), "cleartext with another text's signature")


# --- signatures: unknown packets and algorithms -----------------------------------

@case("sq/signature/unknown-packets-around-detached", needs=("sq",), ref="interop suite 'Detached signatures with unknown packets'")
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"detached with unknown packets\n"
    sig = C.packets(C.sq_sign(ctx, k, data, "detach", armor=False))
    for extra in ([pgp.Packet(60, b"future")] + sig, sig + [pgp.Packet(61, b"x")],
                  [pgp.Packet(pgp.MARKER, b"PGP", False)] + sig, sig + [pgp.Packet(pgp.PADDING, bytes(20))]):
        expect_good(C.gfp_verify(ctx, pgp.serialize(extra), data), f"detached: {pgp.shape(extra)}")


@case("sq/signature/detached-trailing-junk", ref="gpg: invalid packet after a signature fails the run")
def _(ctx):
    # Bytes after the signature that are not packets: the file is not a
    # signature file. gpg reports the good signature and still fails; gfpipe
    # must not report success on it either (well-formed unknown packets,
    # above, are a different matter).
    k = ctx.fx.key("rsa")
    data = b"detached with junk after it\n"
    sig = C.gfp_signed(ctx, k, data, "detach")
    for junk in (b"\x00\x01\x02", b"garbage", b"\xff\xff"):
        r = C.gfp_verify(ctx, sig + junk, data)
        check(r.rc != 0, f"junk {junk!r} after a detached signature: exit 0; {r.describe()}")
        check(not r.has("BADSIG"), f"junk {junk!r}: the signature itself was judged bad; {r.describe()}")


@case("sq/signature/future-version-alongside", needs=("sq",), ref="RFC 9580 5.2.5, 10.3.2.2")
def _(ctx):
    # A signature of an unknown version next to a good one: the unknown one
    # is ignored and the good one still counts.
    k = ctx.fx.key("v6")
    data = b"two signatures, one from the future\n"
    sig = C.packets(C.sq_sign(ctx, k, data, "detach", armor=False))[0]
    future = pgp.Packet(pgp.SIG, bytes([23]) + sig.body[1:])
    r = C.gfp_verify(ctx, pgp.serialize([future, sig]), data)
    check(r.has("GOODSIG"), f"the good signature next to an unknown version was lost; {r.describe()}")


@case("sq/signature/unknown-hash-alongside", needs=("sq",), security=True, ref="interop suite 'Unknown hash'")
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"unknown hash\n"
    sig = C.packets(C.sq_sign(ctx, k, data, "detach", armor=False))[0]
    b = bytearray(sig.body)
    b[3] = 99  # unknown hash algorithm
    r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, bytes(b)), data)
    expect_not_good(r, "a signature with an unknown hash algorithm alone")
    r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, bytes(b)) + pgp.serialize([sig]), data)
    check(r.has("GOODSIG"), f"the good signature next to one with an unknown hash was lost "
                            f"(RFC 9580 5.2.5: MUST NOT reject other signatures); {r.describe()}")


@case("sq/signature/digest-prefix-corrupted", needs=("sq",), security=True, ref="interop suite 'Signature digest prefix'")
def _(ctx):
    for name in ("v6", "sqv4"):
        k = ctx.fx.key(name)
        data = b"digest prefix\n"
        sig = C.packets(C.sq_sign(ctx, k, data, "detach", armor=False))[0]
        b = bytearray(sig.body)
        w = 4 if b[0] == 6 else 2
        hl = int.from_bytes(b[4:4 + w], "big")
        ul = int.from_bytes(b[4 + w + hl:4 + 2 * w + hl], "big")
        p = 4 + 2 * w + hl + ul
        b[p] ^= 0xFF
        # The prefix is advisory: with the real data the signature may still
        # verify; with other data it must never.
        r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, bytes(b)), data + b"x")
        expect_not_good(r, f"{name}: corrupted prefix over other data")


@case("sq/signature/expired-and-revoked-keys", needs=("sq",), ref="interop suite 'Temporary validity'")
def _(ctx):
    sq = ctx.sq
    t0, t1, t2 = "2020-01-01T00:00:00Z", "2020-06-01T00:00:00Z", "2022-01-01T00:00:00Z"
    key = ctx.tmp / "exp.sec.asc"
    try:
        sq.run("--time", t0, "key", "generate", "--own-key", "--name", "Exp", "--without-password",
               "--profile", "rfc9580", "--expiration", "1y", "--output", key, "--rev-cert", ctx.tmp / "exp.rev")
    except Exception as e:
        raise Skip(f"sq cannot backdate a key: {str(e)[-100:]}")
    ctx.fx.package(f"expired-{id(ctx)}", [ctx.write("exp.bin", read_key_material(key))])
    pack = f"expired-{id(ctx)}"
    data = b"signed while the key was valid\n"
    d = ctx.write("d", data)
    sig = ctx.tmp / "s.sig"
    sq.run("--time", t1, "sign", "--signer-file", key, "--signature-file", sig, d)
    r = C.gfp_verify(ctx, sig.read_bytes(), data, pack=pack)
    check(not r.has("GOODSIG") and (r.has("EXPKEYSIG") or r.has("KEYEXPIRED")),
          f"signature by a key that has since expired: want EXPKEYSIG; {r.describe()}")
    late = ctx.tmp / "late.sig"
    try:
        sq.run("--time", t2, "sign", "--signer-file", key, "--signature-file", late, d)
    except Exception:
        return
    r = C.gfp_verify(ctx, late.read_bytes(), data, pack=pack)
    expect_not_good(r, "signature made after the key expired")


# --- encrypted message structure (rpgp's copies of interop suite vectors) ------------

RPGP_ENCRYPTED = {
    "literal_eating_mdc": "a literal packet that swallows the MDC",
    "two_literals_first_compressed": "a second literal behind a compressed one",
    "two_literals_first_compressed_two_times": "the same, nested twice",
    "multi_message_1": "a compressed packet followed by a literal",
    "two_messages": "two messages in one encrypted container",
    "partial_invalid_two_fixed": "two fixed-length chunks in a partial body",
    "partial_invalid_two_fixed_empty": "an empty fixed chunk after a fixed one",
    "partial_invalid_short_last": "a short last chunk",
}


_bob_lock = threading.Lock()


def _bob_package(ctx):
    """rPGP's Bob in a package of his own, made once for every case using it."""
    with _bob_lock:
        if "rpgp-bob" not in ctx.gfp.packages:
            ctx.fx.package("rpgp-bob", ctx.fx._write_all("bob", [read_key_material(RP / "bob.sec.asc")]))


def _rpgp_case(name, why):
    def body(ctx):
        _bob_package(ctx)
        r = C.gfp_decrypt(ctx, (RP / f"{name}.asc").read_bytes(), pack="rpgp-bob", to_file=True)
        expect_not_decrypted(r, why)
        check(not r.out_path.exists(), f"{why}: -o left a file behind")
        r = C.gfp_decrypt(ctx, (RP / f"{name}.asc").read_bytes(), pack="rpgp-bob")
        check(b"Hello World" not in r.out, f"{why}: plaintext released on standard output")
    add_case(f"sq/encrypted/{name}", body, security=True, ref="interop suite via rpgp tests")


for _n, _w in RPGP_ENCRYPTED.items():
    _rpgp_case(_n, _w)


@case("sq/encrypted/compression-quine", security=True, ref="rpgp quine.out")
def _(ctx):
    _bob_package(ctx)
    for args in (["-d"], ["--verify"], []):
        f = ctx.write("quine.out", (RP / "quine.out").read_bytes())
        r = ctx.gfp.run(*args, f, pack="rpgp-bob", timeout=60)
        check(r.rc == 2, f"{args or 'default action'} on a compression quine: {r.describe()}")


@case("sq/encrypted/signed-inside-by-unknown-key", needs=("sq",), security=True)
def _(ctx):
    # Decrypts, but the signature by a key outside the package is no good one.
    k = ctx.fx.key("v6")
    data = b"inner signature\n"
    msg = C.sq_encrypt(ctx, [k], data, signer=ctx.fx.key("outsider6"))
    r = C.gfp_decrypt(ctx, msg)
    # gpg's convention, which gfpipe follows: decrypted, but exit 2 because
    # the signature could not be checked.
    check(r.has("DECRYPTION_OKAY") and r.out == data, f"did not decrypt; {r.describe()}")
    check(not r.has("GOODSIG") and r.has("NO_PUBKEY"), f"want NO_PUBKEY, no GOODSIG; {r.describe()}")
    check(r.rc == 2, f"exit {r.rc} for a signature that could not be checked (gpg: 2)")
