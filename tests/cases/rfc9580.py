# SPDX-License-Identifier: GPL-3.0-or-later
"""OpenPGP version 6: conformance with RFC 9580.

Three parts:

- appendix-a/  RFC 9580's own sample keys and messages (Appendix A)
- produce/     what gfpipe writes, checked packet by packet against the
               RFC's MUST and SHOULD rules for v6 keys, signatures and
               encryption containers
- receive/     crafted v6 input that a conforming receiver must accept,
               ignore or reject

Each case names its section in ref. SHOULD-level cases have "should" in
their name: they hold gfpipe to RFC 9580's preferred behaviour.
"""

from __future__ import annotations

import base64

from gfptest import pgp
from gfptest.core import Fail, Skip, add_case, case, check, check_eq
from gfptest.fixtures import VECTORS
from gfptest.proc import (expect_argon2_refused, expect_bad, expect_decrypted, expect_good,
                          expect_not_decrypted, expect_not_good, expect_refused)

from . import common as C

R = VECTORS / "rfc9580"
A3_PRIMARY = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9"
A3_SUBKEY = "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885"
A6_TEXT = b"What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n"
HELLO = b"Hello, world!"


def vec(name: str) -> bytes:
    return (R / name).read_bytes()


# === Appendix A ================================================================


@case("rfc9580/appendix-a/a3-v6-cert-fingerprints", ref="RFC 9580 A.3, 5.5.4.3")
def _(ctx):
    r = ctx.gfp.run("keys", "--with-colons", pack="rfc9580")
    check(r.rc == 0, f"cannot list the A.3/A.4 key; {r.describe()}")
    fprs = [l.split(":")[9] for l in r.out.decode().splitlines() if l.startswith("fpr:")]
    check(A3_PRIMARY in fprs, f"v6 primary fingerprint {A3_PRIMARY} not listed: {fprs}")
    check(A3_SUBKEY in fprs, f"v6 subkey fingerprint {A3_SUBKEY} not listed: {fprs}")


@case("rfc9580/appendix-a/a6-cleartext-verifies", ref="RFC 9580 A.6, 7")
def _(ctx):
    r = C.gfp_verify(ctx, vec("a6-cleartext-signed.asc"), pack="rfc9580")
    expect_good(r, "A.6")
    check(any(A3_PRIMARY in s for s in r.status("VALIDSIG")), f"VALIDSIG lacks {A3_PRIMARY}: {r.status('VALIDSIG')}")
    check_eq(r.out, A6_TEXT, "A.6 signed text (dash-escapes removed)")


@case("rfc9580/appendix-a/a7-inline-verifies", ref="RFC 9580 A.7")
def _(ctx):
    r = C.gfp_verify(ctx, vec("a7-inline-signed.asc"), pack="rfc9580")
    expect_good(r, "A.7", output=A6_TEXT)


@case("rfc9580/appendix-a/a6-tampered-text", security=True, ref="RFC 9580 A.6, 7")
def _(ctx):
    msg = vec("a6-cleartext-signed.asc").replace(b"- - tofu", b"- - tofv")
    expect_bad(C.gfp_verify(ctx, msg, pack="rfc9580"), "A.6 with the text changed")


@case("rfc9580/appendix-a/a7-tampered-literal", security=True, ref="RFC 9580 A.7")
def _(ctx):
    ps = C.packets(vec("a7-inline-signed.asc"))
    lit = next(p for p in ps if p.tag == pgp.LIT)
    lit.body = lit.body.replace(b"tofu", b"tofv")
    expect_bad(C.gfp_verify(ctx, pgp.serialize(ps), pack="rfc9580"), "A.7 with the literal changed")


@case("rfc9580/appendix-a/a7-salt-changed", security=True, ref="RFC 9580 5.2.4")
def _(ctx):
    # The salt is hashed first: a changed salt is a changed signature.
    ps = C.packets(vec("a7-inline-signed.asc"))
    sig = next(p for p in ps if p.tag == pgp.SIG)
    off = pgp.sig_salt_offset(sig.body) + 1
    b = bytearray(sig.body)
    b[off] ^= 1
    sig.body = bytes(b)
    ops = next(p for p in ps if p.tag == pgp.OPS)
    o = bytearray(ops.body)
    o[5] ^= 1  # keep the one-pass salt equal to the signature's
    ops.body = bytes(o)
    expect_not_good(C.gfp_verify(ctx, pgp.serialize(ps), pack="rfc9580"), "A.7 with the salt changed")


@case("rfc9580/appendix-a/a8-x25519-aead-ocb", ref="RFC 9580 A.8")
def _(ctx):
    expect_decrypted(C.gfp_decrypt(ctx, vec("a8-x25519-aead-ocb.asc"), pack="rfc9580"), HELLO, "A.8")


# A.5's key is locked with Argon2 m = 2^21 KiB (2 GiB), as are A.12's
# messages: more than a 32-bit gfpipe can address, so it must refuse them.
@case("rfc9580/appendix-a/a8-with-locked-a5-key", bigmem=True, ref="RFC 9580 A.5, A.8, 3.7.1.4")
def _(ctx):
    r = C.gfp_decrypt(ctx, vec("a8-x25519-aead-ocb.asc"), pack="rfc9580-locked",
                      passphrase="correct horse battery staple")
    if ctx.gfp.address_bits == 32:
        expect_argon2_refused(r, "A.8 with the Argon2-locked A.5 key, 32-bit")
        return
    expect_decrypted(r, HELLO, "A.8 with the Argon2-locked A.5 key")


@case("rfc9580/appendix-a/a5-wrong-passphrase", security=True, bigmem=True, ref="RFC 9580 A.5")
def _(ctx):
    r = C.gfp_decrypt(ctx, vec("a8-x25519-aead-ocb.asc"), pack="rfc9580-locked",
                      passphrase="incorrect horse battery staple")
    expect_not_decrypted(r, "A.8 with a wrong passphrase for A.5")
    expect_refused(r, "A.8 with a wrong passphrase for A.5")


SYMMETRIC = [
    ("a9-skesk6-eax", "EAX", 1), ("a10-skesk6-ocb", "OCB", 2), ("a11-skesk6-gcm", "GCM", 3),
    ("a12-1-argon2-aes128", "Argon2 AES-128", None), ("a12-2-argon2-aes192", "Argon2 AES-192", None),
    ("a12-3-argon2-aes256", "Argon2 AES-256", None),
]


def _sym_case(fname, label, aead):
    sect = {"a9": "A.9", "a10": "A.10", "a11": "A.11"}.get(fname.split("-")[0], "A.12")

    bigmem = sect == "A.12"

    def decrypts(ctx):
        r = C.gfp_decrypt(ctx, vec(fname + ".asc"), passphrase="password")
        if bigmem and ctx.gfp.address_bits == 32:
            expect_argon2_refused(r, f"{sect} {label}, 32-bit")
            return
        expect_decrypted(r, HELLO, f"{sect} {label}")

    def wrong(ctx):
        r = C.gfp_decrypt(ctx, vec(fname + ".asc"), passphrase="passwort")
        expect_not_decrypted(r, f"{sect} with a wrong passphrase")
        check(HELLO not in r.out, "plaintext released with a wrong passphrase")

    add_case(f"rfc9580/appendix-a/{fname}", decrypts, bigmem=bigmem, ref=f"RFC 9580 {sect}")
    add_case(f"rfc9580/appendix-a/{fname}-wrong-passphrase", wrong, security=True,
             bigmem=bigmem, ref=f"RFC 9580 {sect}")
    if aead is not None:
        def reported(ctx):
            r = C.gfp_decrypt(ctx, vec(fname + ".asc"), passphrase="password")
            info = r.status("DECRYPTION_INFO")
            check(bool(info), f"no DECRYPTION_INFO line; {r.describe()}")
            got = info[0].split()
            check(len(got) >= 4 and got[3] == str(aead),
                  f"DECRYPTION_INFO should name AEAD algorithm {aead} ({label}): got '{info[0]}'")
        add_case(f"rfc9580/appendix-a/{fname}-aead-reported", reported,
                 ref=f"RFC 9580 {sect}, 9.6 (gpg DECRYPTION_INFO)")


for _f, _l, _a in SYMMETRIC:
    _sym_case(_f, _l, _a)


@case("rfc9580/appendix-a/a8-tampered", security=True, ref="RFC 9580 13.7, 5.13.2")
def _(ctx):
    base = pgp.binary(vec("a8-x25519-aead-ocb.asc"))
    ps = pgp.parse(base)
    seipd = next(p for p in ps if p.tag == pgp.SEIPD)
    # Header (36 bytes), then chunk ciphertext and tags.
    for where in (36, len(seipd.body) // 2 + 18, len(seipd.body) - 1):
        q = pgp.parse(base)
        s = next(p for p in q if p.tag == pgp.SEIPD)
        b = bytearray(s.body)
        b[where] ^= 0x01
        s.body = bytes(b)
        r = C.gfp_decrypt(ctx, pgp.serialize(q), pack="rfc9580")
        expect_not_decrypted(r, f"A.8 with byte {where} of the SEIPD flipped")
        # AEAD: "MUST NOT attempt to parse nor release decrypted data".
        check(not r.out, f"released {len(r.out)} bytes of an AEAD message that failed (byte {where})")


@case("rfc9580/appendix-a/a8-truncated", security=True, ref="RFC 9580 13.7")
def _(ctx):
    base = pgp.binary(vec("a8-x25519-aead-ocb.asc"))
    ps = pgp.parse(base)
    seipd = next(p for p in ps if p.tag == pgp.SEIPD)
    for cut in (16, 32):  # drop the final tag, then also part of the last chunk tag
        seipd2 = pgp.Packet(pgp.SEIPD, seipd.body[:-cut])
        msg = pgp.serialize([p if p.tag != pgp.SEIPD else seipd2 for p in ps])
        r = C.gfp_decrypt(ctx, msg, pack="rfc9580")
        expect_not_decrypted(r, f"A.8 with its last {cut} bytes cut")
        check(not r.out, f"released {len(r.out)} bytes of a truncated AEAD message")


@case("rfc9580/appendix-a/a2-bare-v4-key", needs=("sq",), ref="RFC 9580 A.1, A.2")
def _(ctx):
    # A.1 is a bare primary key without a self-signature. sq declines to use
    # it; gfpipe must agree, or accept it with the right data.
    sig = vec("a2-v4-ed25519legacy-sig.asc")
    r = C.gfp_verify(ctx, sig, b"OpenPGP", pack="rfc9580")
    bad = C.gfp_verify(ctx, sig, b"OpenPGQ", pack="rfc9580")
    expect_not_good(bad, "A.2 over the wrong data")
    if r.rc == 0:
        expect_good(r, "A.2")


# === what gfpipe produces =========================================================

V6_MODES = ("inline", "detach", "clear")


def _v6_sig_case(mode):
    def body(ctx):
        k = ctx.fx.key("v6")
        out = C.gfp_signed(ctx, k, b"v6 signature\n", mode, armor=(mode == "clear"))
        if mode == "clear":
            _, _, block = pgp.split_cleartext(out)
            sigs = [pgp.parse_sig(p.body) for p in pgp.parse(pgp.dearmor(block.encode()))]
        else:
            sigs = C.sig_packets(out)
        check(len(sigs) == 1, f"expected one signature, got {len(sigs)}")
        s = sigs[0]
        check_eq(s.version, 6, "signature version for a v6 key (5.2 MUST)")
        check(s.hash_algo not in pgp.WEAK_HASHES, f"weak hash {pgp.HASHES.get(s.hash_algo)} (9.5 MUST NOT)")
        want = pgp.SALT_SIZE.get(s.hash_algo)
        check(want is not None, f"hash algorithm {s.hash_algo} has no v6 salt size")
        check_eq(len(s.salt), want, f"salt size for {pgp.HASHES.get(s.hash_algo)} (5.2.3, Table 23)")
        check(bool(s.sub(pgp.SP_CREATION)), "no hashed Signature Creation Time (5.2.3.11 MUST)")
        check(not s.sub(pgp.SP_ISSUER_KEYID, hashed_only=False),
              "a v6 signature carries an Issuer Key ID subpacket (5.2.3.12 MUST NOT)")
        fprs = s.sub(pgp.SP_ISSUER_FPR, hashed_only=False)
        check(bool(fprs), "no Issuer Fingerprint subpacket (5.2.3.35 SHOULD)")
        check(fprs[0].data[0] == 6 and len(fprs[0].data) == 33,
              f"Issuer Fingerprint {fprs[0].data.hex()} is not a v6 fingerprint (5.2.3.35 MUST match)")
        check(fprs[0].data[1:].hex().upper() in k.fprs,
              f"Issuer Fingerprint {fprs[0].data[1:].hex()} is none of the key's {k.fprs}")
        if mode == "inline":
            ops = [pgp.parse_ops(p.body) for p in C.packets(out) if p.tag == pgp.OPS]
            check(len(ops) == 1, f"expected one one-pass signature packet: {C.packets(out)}")
            check_eq(ops[0].version, 6, "one-pass signature version with a v6 signature (5.4 MUST)")
            check_eq(ops[0].salt, s.salt, "one-pass salt vs signature salt (5.4 MUST)")
    add_case(f"rfc9580/produce/v6-key-{mode}-signature", body, needs=("sq",),
             ref="RFC 9580 5.2, 5.2.3, 5.4, 10.3.2.2")


for _m in V6_MODES:
    _v6_sig_case(_m)


@case("rfc9580/produce/v4-keys-v4-signatures", ref="RFC 9580 10.3.2.2 Table 27")
def _(ctx):
    for k in ctx.fx.signers():
        if k.version != 4:
            continue
        out = C.gfp_signed(ctx, k, b"v4\n", "inline")
        sigs = C.sig_packets(out)
        check(all(s.version == 4 for s in sigs), f"{k.name}: v4 key made a v{sigs[0].version} signature")
        ops = [pgp.parse_ops(p.body) for p in C.packets(out) if p.tag == pgp.OPS]
        check(all(o.version == 3 for o in ops), f"{k.name}: v4 signature with a v{ops[0].version} one-pass packet")
        check(all(s.hash_algo not in pgp.WEAK_HASHES for s in sigs),
              f"{k.name}: signature with weak hash {pgp.HASHES.get(sigs[0].hash_algo)} (9.5 MUST NOT)")


@case("rfc9580/produce/no-crc24-on-v6-armor", ref="RFC 9580 6.1")
def _(ctx):
    k = ctx.fx.key("v6")
    sig = C.gfp_signed(ctx, k, b"x", "detach", armor=True)
    _check_no_crc(sig, "an armored v6 detached signature")
    msg = C.gfp_encrypted(ctx, [k], b"x", armor=True)
    _check_no_crc(msg, "an armored message ending in a v2 SEIPD packet")


@case("rfc9580/produce/no-crc24-on-v6-cert-export", ref="RFC 9580 6.1")
def _(ctx):
    k = ctx.fx.key("v6")
    r = ctx.gfp.run("export", "-a", k.fpr)
    check(r.rc == 0 and r.out, f"cannot export the v6 key; {r.describe()}")
    _check_no_crc(r.out, "an armored v6 transferable public key")


def _check_no_crc(armored: bytes, what: str):
    lines = armored.decode(errors="replace").strip().splitlines()
    end = next(i for i, l in enumerate(lines) if l.startswith("-----END"))
    check(not (lines[end - 1].startswith("=") and len(lines[end - 1]) == 5),
          f"{what} has a CRC24 footer (6.1 MUST NOT)")


def _containers(msg: bytes):
    ps = C.packets(msg)
    esks = [p for p in ps if p.tag in (pgp.PKESK, pgp.SKESK)]
    data = [p for p in ps if p.tag in (pgp.SEIPD, pgp.SED, pgp.AEAD_OLD)]
    return ps, esks, data


def _check_single_row(msg: bytes):
    """10.3.2.1: v3 PKESK / v4 SKESK with SEIPD v1, or v6 PKESK / v6 SKESK
    with SEIPD v2; never mixed, and never SED."""
    ps, esks, data = _containers(msg)
    check(len(data) == 1, f"expected one encrypted data packet: {pgp.shape(ps)}")
    check(data[0].tag == pgp.SEIPD, f"{pgp.NAMES.get(data[0].tag)} instead of SEIPD (5.7 MUST NOT create SED)")
    sv = data[0].body[0]
    for e in esks:
        v = pgp.esk_version(e)
        if sv == 1:
            check((e.tag, v) in ((pgp.PKESK, 3), (pgp.SKESK, 4)),
                  f"{pgp.NAMES[e.tag]} v{v} before a v1 SEIPD (10.3.2.1 MUST)")
        else:
            check((e.tag, v) in ((pgp.PKESK, 6), (pgp.SKESK, 6)),
                  f"{pgp.NAMES[e.tag]} v{v} before a v2 SEIPD (10.3.2.1 MUST)")
    return sv, pgp.parse_seipd(data[0].body)


@case("rfc9580/produce/encrypt-to-v6-uses-seipd2", ref="RFC 9580 13.7, 10.3.2.1, 5.13.2")
def _(ctx):
    for name in ("v6", "v6rsa", "pubonly6"):
        k = ctx.fx.key(name)
        msg = C.gfp_encrypted(ctx, [k], b"to v6")
        sv, s = _check_single_row(msg)
        check_eq(sv, 2, f"SEIPD version for v6 recipient {name} (13.7 SHOULD)")
        check(s.chunk <= 16, f"chunk size octet {s.chunk} (5.13.2 MUST NOT exceed 16)")
        prefs = pgp.cert_prefs(k.cert.read_bytes())
        if prefs["aead"]:
            ok = (s.cipher, s.aead) in prefs["aead"] or (s.cipher, s.aead) == (7, 2)
            check(ok, f"{name}: AEAD ciphersuite {(s.cipher, s.aead)} not in the recipient's "
                      f"preferences {prefs['aead']} (5.2.3.15)")


@case("rfc9580/produce/encrypt-single-container-row", ref="RFC 9580 10.3.2.1")
def _(ctx):
    fx = ctx.fx
    groups = [["ed"], ["rsa", "p256"], ["v6", "ed"], ["v6", "sqv4", "pubonly"],
              ["v6", "v6rsa", "pubonly6"]]
    for g in groups:
        msg = C.gfp_encrypted(ctx, [fx.key(n) for n in g], b"rows")
        _check_single_row(msg)


@case("rfc9580/produce/seipd2-when-all-recipients-support-it", ref="RFC 9580 13.7, 5.2.3.32")
def _(ctx):
    fx = ctx.fx
    v2 = [k for k in fx.keys.values() if k.in_main and k.version == 6 or
          (k.in_main and (pgp.cert_prefs(k.cert.read_bytes())["features"] or 0) & 0x08)]
    check(len(v2) >= 2, "fewer than two recipients advertise SEIPD v2")
    msg = C.gfp_encrypted(ctx, v2, b"all can read v2")
    sv, _ = _check_single_row(msg)
    check_eq(sv, 2, f"SEIPD version when {[k.name for k in v2]} all support v2 (13.7 SHOULD)")


@case("rfc9580/produce/seipd1-when-a-recipient-lacks-v2", ref="RFC 9580 5.2.3.32")
def _(ctx):
    fx = ctx.fx
    old = [k for k in fx.keys.values() if k.in_main and k.version == 4 and
           not (pgp.cert_prefs(k.cert.read_bytes())["features"] or 0) & 0x08]
    if not old:
        raise Skip("every v4 test key advertises SEIPD v2")
    msg = C.gfp_encrypted(ctx, [fx.key("v6"), old[0]], b"mixed")
    sv, _ = _check_single_row(msg)
    check_eq(sv, 1, f"SEIPD version with {old[0].name}, which does not state v2 support "
                    "(5.2.3.32 SHOULD NOT use an unstated feature)")


@case("rfc9580/produce/symmetric-cipher-in-recipient-prefs", needs=("sq",), ref="RFC 9580 12.2")
def _(ctx):
    for k in ctx.fx.keys.values():
        if k.in_main != "secret" or k.origin != "sq":
            continue
        prefs = pgp.cert_prefs(k.cert.read_bytes())
        msg = C.gfp_encrypted(ctx, [k], b"prefs")
        _, s = _check_single_row(msg)
        algo = s.cipher if s.version == 2 else C.sq_session_key(ctx, k, msg)
        if algo is None:
            raise Skip("sq printed no session key")
        allowed = set(prefs["sym"] or []) | {7}  # AES-128 is implicitly allowed
        if s.version == 2 and prefs["aead"]:
            allowed |= {c for c, _ in prefs["aead"]}
        check(algo in allowed, f"{k.name}: cipher {algo} is not in the recipient's preferences "
                               f"{sorted(allowed)} (12.2 MUST NOT)")
        check(algo not in (1, 2, 3), f"{k.name}: encrypted with IDEA/TripleDES/CAST5 (9.3 MUST NOT)")


@case("rfc9580/produce/literal-packet-format", ref="RFC 9580 5.9")
def _(ctx):
    k = ctx.fx.key("v6")
    for data in (b"text\n", b"\x00\xffbinary"):
        out = C.gfp_signed(ctx, k, data, "inline")
        lits = [p for p in pgp.flatten(C.packets(out)) if p.tag == pgp.LIT]
        check(len(lits) == 1, f"expected one literal packet: {C.packets(out)}")
        fmt = lits[0].body[:1]
        check(fmt in (b"b", b"u"), f"literal format {fmt!r} (5.9: 't' SHOULD NOT be emitted)")
        check_eq(pgp.literal_data(lits[0].body), data, "literal data")


@case("rfc9580/produce/should-literal-no-filename-or-date", ref="RFC 9580 5.9 SHOULD")
def _(ctx):
    k = ctx.fx.key("v6")
    out = C.gfp_signed(ctx, k, b"from stdin\n", "inline")
    lit = next(p for p in pgp.flatten(C.packets(out)) if p.tag == pgp.LIT)
    n = lit.body[1]
    check(n == 0, f"literal filename {lit.body[2:2 + n]!r} (5.9 SHOULD be empty)")
    check(lit.body[2 + n:6 + n] == b"\0\0\0\0", "literal date is not zero (5.9 SHOULD)")


def _symmetric_shape(ctx):
    msg = C.gfp_symmetric(ctx, b"passphrase only\n", "a sym passphrase")
    ps = C.packets(msg)
    skesks = [p for p in ps if p.tag == pgp.SKESK]
    check(len(skesks) == 1, f"expected one SKESK: {pgp.shape(ps)}")
    sv, _ = _check_single_row(msg)
    return pgp.skesk_s2k(skesks[0].body), sv


@case("rfc9580/produce/symmetric-s2k-rules", ref="RFC 9580 3.7.2, 9.5, 5.3.1")
def _(ctx):
    (v, cipher, aead, s2k, h), sv = _symmetric_shape(ctx)
    check(s2k != 0, "Simple S2K (3.7.2 MUST NOT)")
    check(s2k in (1, 3, 4), f"S2K type {s2k} for a SKESK (5.3.1 MUST be salted, iterated or Argon2)")
    if h is not None:
        check(h not in pgp.WEAK_HASHES, f"S2K uses {pgp.HASHES.get(h)} (9.5 MUST NOT)")
    check(cipher not in (0, 1, 2, 3), f"cipher {cipher} (9.3, 12.2.1 MUST NOT)")


@case("rfc9580/produce/should-symmetric-uses-argon2", ref="RFC 9580 3.7.2 RECOMMENDED")
def _(ctx):
    (v, cipher, aead, s2k, h), sv = _symmetric_shape(ctx)
    check(s2k == 4, f"S2K type {s2k}; RFC 9580 recommends Argon2 (4) for new passphrase-protected data")


@case("rfc9580/produce/should-symmetric-uses-seipd2", ref="RFC 9580 13.7, 13.4")
def _(ctx):
    (v, cipher, aead, s2k, h), sv = _symmetric_shape(ctx)
    check(sv == 2 and v == 6, f"-c wrote SKESK v{v} with SEIPD v{sv}; v6 SKESK with v2 SEIPD is "
                              "the container RFC 9580 recommends (13.4, 13.7)")


@case("rfc9580/produce/symmetric-round-trip", ref="RFC 9580 5.3")
def _(ctx):
    data = b"symmetric round trip\n"
    msg = C.gfp_symmetric(ctx, data, "rt pass")
    expect_decrypted(C.gfp_decrypt(ctx, msg, passphrase="rt pass"), data, "gfpipe -c, then gfpipe -d")
    _, _, enc = _containers(msg)
    if ctx.tools.have("gpg") and enc and enc[0].body[0] == 1:
        d = ctx.gpg.run("-d", input=msg, passphrase="rt pass", check=False)
        check(d.ok and d.out == data, f"gpg cannot decrypt gfpipe -c: {d.text()[-300:]}")


# === receiving crafted v6 input ====================================================


def _v6_inline(ctx, data=b"crafted v6 message\n"):
    k = ctx.fx.key("v6")
    return k, data, C.packets(C.gfp_signed(ctx, k, data, "inline"))


@case("rfc9580/receive/padding-packet-ignored", ref="RFC 9580 5.14")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    pad = pgp.Packet(pgp.PADDING, ctx.rng.randbytes(37))
    failed = []
    for armored in (False, True):
        for i in range(len(ps) + 1):
            q = ps[:i] + [pad] + ps[i:]
            raw = pgp.serialize(q)
            r = C.gfp_verify(ctx, pgp.armor(raw, crc=False) if armored else raw)
            try:
                expect_good(r, output=data)
            except Fail as e:
                failed.append(f"{'armored' if armored else 'binary'} {pgp.shape(q)}: exit {r.rc}")
    check(not failed, "padding packet not ignored (5.14 MUST): " + "; ".join(failed))


@case("rfc9580/receive/padding-after-encrypted-message", ref="RFC 9580 5.14, 10.3")
def _(ctx):
    k = ctx.fx.key("v6")
    msg = C.packets(C.gfp_encrypted(ctx, [k], b"padded"))
    msg.append(pgp.Packet(pgp.PADDING, bytes(64)))
    expect_decrypted(C.gfp_decrypt(ctx, pgp.serialize(msg)), b"padded", "message followed by padding")


@case("rfc9580/receive/marker-packet-ignored", ref="RFC 9580 5.8")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    failed = []
    marker = pgp.Packet(pgp.MARKER, b"PGP", False)
    for armored in (False, True):
        for i in (0, 1, len(ps)):
            q = ps[:i] + [marker] + ps[i:]
            raw = pgp.serialize(q)
            r = C.gfp_verify(ctx, pgp.armor(raw, crc=False) if armored else raw)
            if r.rc != 0 or not r.has("GOODSIG") or r.out != data:
                failed.append(f"{'armored' if armored else 'binary'} {pgp.shape(q)}: exit {r.rc}")
    check(not failed, "marker packet not ignored (5.8 MUST): " + "; ".join(failed))


@case("rfc9580/receive/unknown-noncritical-packet-ignored", ref="RFC 9580 4.3")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    for tag in (40, 63):
        q = ps[:1] + [pgp.Packet(tag, b"unknown")] + ps[1:]
        expect_good(C.gfp_verify(ctx, pgp.serialize(q)),
                    f"unknown non-critical packet tag {tag} (4.3 MUST ignore)", output=data)


@case("rfc9580/receive/unknown-critical-packet-rejected", security=True, ref="RFC 9580 4.3")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    for tag in (22, 39):
        q = ps[:1] + [pgp.Packet(tag, b"unknown")] + ps[1:]
        expect_not_good(C.gfp_verify(ctx, pgp.serialize(q)),
                        f"unknown critical packet tag {tag} (4.3 MUST reject the sequence)")


@case("rfc9580/receive/ops-salt-mismatch", security=True, ref="RFC 9580 5.4, 5.2.5")
def _(ctx):
    # The one-pass salt is not covered by the signature: only a receiver that
    # compares it with the signature's salt notices.
    k, data, ps = _v6_inline(ctx)
    ops = next(p for p in ps if p.tag == pgp.OPS)
    b = bytearray(ops.body)
    b[5] ^= 0xFF
    ops.body = bytes(b)
    expect_not_good(C.gfp_verify(ctx, pgp.serialize(ps)), "one-pass salt differs from the signature's")


@case("rfc9580/receive/ops-version-mismatch", security=True, ref="RFC 9580 5.4, 5.2.5")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    i = next(i for i, p in enumerate(ps) if p.tag == pgp.OPS)
    o = pgp.parse_ops(ps[i].body)
    keyid = bytes.fromhex(k.fpr[:16])
    ps[i] = pgp.Packet(pgp.OPS, pgp.build_ops(3, o.type, o.hash_algo, o.pk_algo, keyid, o.last))
    expect_not_good(C.gfp_verify(ctx, pgp.serialize(ps)), "v3 one-pass packet with a v6 signature")


@case("rfc9580/receive/ops-hash-mismatch", security=True, ref="RFC 9580 5.4, 10.3.2.2")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    ops = next(p for p in ps if p.tag == pgp.OPS)
    b = bytearray(ops.body)
    b[2] = 8 if b[2] != 8 else 10  # another hash; salt size then mismatches too
    ops.body = bytes(b)
    expect_not_good(C.gfp_verify(ctx, pgp.serialize(ps)), "one-pass hash algorithm differs from the signature's")


@case("rfc9580/receive/salt-size-mismatch", security=True, ref="RFC 9580 5.2.3, 5.2.5")
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"salt size\n"
    sig = C.packets(C.gfp_signed(ctx, k, data, "detach"))[0]
    off = pgp.sig_salt_offset(sig.body)
    n = sig.body[off]
    for new in (n - 1, n + 1, 0):
        salt = (sig.body[off + 1:off + 1 + n] + bytes(8))[:new]
        body = sig.body[:off] + bytes([new]) + salt + sig.body[off + 1 + n:]
        r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, body), data)
        expect_not_good(r, f"v6 signature with a {new}-byte salt (Table 23 wants {n})")


@case("rfc9580/receive/v6-signature-with-v4-issuer-fpr", security=True, ref="RFC 9580 5.2.3.35")
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"issuer\n"
    sig = C.packets(C.gfp_signed(ctx, k, data, "detach"))[0]
    s = pgp.parse_sig(sig.body)
    if not s.sub(pgp.SP_ISSUER_FPR, hashed_only=False):
        raise Skip("no issuer fingerprint")
    # Changing a hashed subpacket breaks the signature anyway; the case checks
    # that a malformed issuer does not confuse key lookup into a good result.
    issuer = s.sub(pgp.SP_ISSUER_FPR, hashed_only=False)[0].data
    i = sig.body.find(issuer) - 1
    check(i >= 0, "issuer fingerprint not found in the signature")
    body = bytearray(sig.body)
    body[i + 1] = 4
    expect_not_good(C.gfp_verify(ctx, pgp.encode(pgp.SIG, bytes(body)), data),
                    "issuer fingerprint with version 4 in a v6 signature (5.2.3.35 malformed)")


@case("rfc9580/receive/crc24-not-required", ref="RFC 9580 6.1")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    raw = pgp.serialize(ps)
    for label, arm in (("missing", pgp.armor(raw, crc=False)),
                       ("present", pgp.armor(raw, crc=True)),
                       ("wrong", pgp.armor(raw, crc=False).replace(b"\n-----END", b"\n=AAAA\n-----END"))):
        expect_good(C.gfp_verify(ctx, arm), f"CRC24 {label} (6.1 MUST NOT reject)", output=data)


@case("rfc9580/receive/armor-whitespace-ignored", ref="RFC 9580 6")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    lines = pgp.armor(pgp.serialize(ps), crc=False).decode().split("\n")
    body = [l for l in lines if l and not l.startswith("-----")]
    weird = [lines[0], ""] + [" " + l[:10] + " \t" + l[10:] + "  " for l in body] + [lines[-2], ""]
    expect_good(C.gfp_verify(ctx, "\n".join(weird).encode()), "whitespace inside the base64 (6 MUST ignore)",
                output=data)


@case("rfc9580/receive/unknown-armor-header-ignored", ref="RFC 9580 6.2.2")
def _(ctx):
    k, data, ps = _v6_inline(ctx)
    arm = pgp.armor(pgp.serialize(ps), crc=False, headers=(("Comment", "hi"), ("X-Unknown", "value")))
    expect_good(C.gfp_verify(ctx, arm), "unknown armor headers (6.2.2 should be ignored)", output=data)


def _v6_clear(ctx, text=b"Cleartext line\n- dash line\nFrom here\n"):
    k = ctx.fx.key("v6")
    return k, text, C.gfp_signed(ctx, k, text, "clear", armor=True)


@case("rfc9580/receive/cleartext-v6-has-no-hash-header", ref="RFC 9580 6.2.2.3")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    headers, body, sig = pgp.split_cleartext(msg)
    check(not any(h.lower().startswith("hash:") for h in headers),
          f"gfpipe wrote {headers} for a v6 signature (6.2.2.3 SHOULD NOT)")


@case("rfc9580/receive/cleartext-dash-escaping", ref="RFC 9580 7.2")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    _, body, _ = pgp.split_cleartext(msg)
    for line in body.split("\n"):
        check(not line.startswith("-") or line.startswith("- "), f"line not dash-escaped: {line!r} (7.2 MUST)")
    r = C.gfp_verify(ctx, msg)
    expect_good(r, "gfpipe's own cleartext signature", output=text)


@case("rfc9580/receive/cleartext-nonconformant-hash-header", security=True, ref="RFC 9580 6.2.2.3")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    headers, body, sig = pgp.split_cleartext(msg)
    for h in ("Hash: NOT-A-HASH", "Hash: SHA512, ", "Hash:"):
        expect_not_good(C.gfp_verify(ctx, pgp.join_cleartext([h], body, sig)),
                        f"cleartext with '{h}' (6.2.2.3 MUST decline)")


@case("rfc9580/receive/cleartext-wellformed-hash-header-ignored", ref="RFC 9580 6.2.2.3, 7.1")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    headers, body, sig = pgp.split_cleartext(msg)
    for h in ("Hash: SHA512", "Hash: SHA256"):
        r = C.gfp_verify(ctx, pgp.join_cleartext([h], body, sig))
        expect_good(r, f"cleartext with '{h}' (7.1 MUST ignore a well-formed Hash header)", output=text)


@case("rfc9580/receive/cleartext-other-header-declined", security=True, ref="RFC 9580 7.1")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    headers, body, sig = pgp.split_cleartext(msg)
    for h in ("NotDashEscaped: true", "Charset: UTF-8", "Comment: injected"):
        expect_not_good(C.gfp_verify(ctx, pgp.join_cleartext([h], body, sig)),
                        f"cleartext with header '{h}' (7.1 MUST decline)")


@case("rfc9580/receive/cleartext-trailing-whitespace", ref="RFC 9580 7.1")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    headers, body, sig = pgp.split_cleartext(msg)
    spaced = "\n".join(l + " \t " for l in body.split("\n"))
    r = C.gfp_verify(ctx, pgp.join_cleartext(headers, spaced, sig))
    expect_good(r, "trailing whitespace added to every line (7.1: removed before hashing)")


@case("rfc9580/receive/cleartext-crlf", ref="RFC 9580 7.1")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    expect_good(C.gfp_verify(ctx, msg.replace(b"\n", b"\r\n")), "cleartext with CRLF line endings")


@case("rfc9580/receive/cleartext-text-outside-is-not-signed", security=True, ref="RFC 9580 7")
def _(ctx):
    k, text, msg = _v6_clear(ctx)
    evil = b"PAY ATTACKER 1000 EUR\n\n" + msg + b"\nAnd pay again.\n"
    r = C.gfp_verify(ctx, evil)
    if r.rc == 0:
        check(r.out == text, f"text outside the signed block reached the output: {r.out[:120]!r}")
        check(b"ATTACKER" not in r.out and b"pay again" not in r.out, "unsigned text in the output")


@case("rfc9580/receive/weak-hash-signature-rejected", security=True, needs=("gpg",), ref="RFC 9580 9.5")
def _(ctx):
    k = ctx.fx.key("rsa")
    data = b"weak hash\n"
    for algo in ("SHA1", "RIPEMD160"):
        try:
            sig = C.gpg_sign(ctx, k, data, "detach", extra=["--digest-algo", algo])
        except Exception:
            continue
        r = C.gfp_verify(ctx, sig, data)
        expect_not_good(r, f"a new {algo} signature (9.5 MUST NOT validate)")


@case("rfc9580/receive/eddsa-hash-too-small", security=True, needs=("gpg",), ref="RFC 9580 5.2.3.3")
def _(ctx):
    k = ctx.fx.key("ed")
    data = b"small hash\n"
    try:
        sig = C.gpg_sign(ctx, k, data, "detach", extra=["--digest-algo", "SHA224"])
    except Exception:
        raise Skip("gpg will not make an EdDSA signature with SHA-224")
    if pgp.parse_sig(C.packets(sig)[0].body).hash_algo != 11:
        raise Skip("gpg did not use SHA-224")
    expect_not_good(C.gfp_verify(ctx, sig, data), "EdDSALegacy signature with SHA-224 (5.2.3.3 MUST reject)")


@case("rfc9580/receive/dsa-signatures-rejected", security=True, ref="RFC 9580 12.5")
def _(ctx):
    msg = (VECTORS / "gnupg" / "signed-messages" / "msg_cols_asc.asc").read_bytes()
    expect_not_good(C.gfp_verify(ctx, msg, pack="gnupg-demo"), "a DSA signature (12.5 MUST NOT verify)")


@case("rfc9580/receive/sed-refused", security=True, needs=("gpg",), ref="RFC 9580 5.7, 13.7")
def _(ctx):
    data = b"no integrity protection\n"
    pp = "sed pass"
    try:
        msg = ctx.gpg.run("--rfc2440", "--cipher-algo", "AES", "--compress-algo", "none",
                          "--passphrase", pp, "-c", input=data, passphrase=pp).out
    except Exception:
        raise Skip("gpg will not write a SED packet")
    if not any(p.tag == pgp.SED for p in C.packets(msg)):
        raise Skip("gpg wrote no SED packet")
    r = C.gfp_decrypt(ctx, msg, passphrase=pp)
    expect_not_decrypted(r, "a message without integrity protection (5.7 SHOULD reject)")
    check(data not in r.out, "released the plaintext of a SED packet")


@case("rfc9580/receive/seipd1-mdc-tampered", security=True, needs=("gpg",), ref="RFC 9580 5.13.1")
def _(ctx):
    k = ctx.fx.key("ed")
    data = b"m" * 100 + b"\n"
    msg = C.gpg_encrypt(ctx, [k], data, extra=["--compress-algo", "none"])
    ps = C.packets(msg)
    s = next(p for p in ps if p.tag == pgp.SEIPD)
    check(s.body[0] == 1, "gpg did not write a v1 SEIPD")
    for where in (1, 30, len(s.body) - 5, len(s.body) - 1):
        q = C.packets(msg)
        t = next(p for p in q if p.tag == pgp.SEIPD)
        b = bytearray(t.body)
        b[where] ^= 0x40
        t.body = bytes(b)
        r = C.gfp_decrypt(ctx, pgp.serialize(q), to_file=True)
        expect_not_decrypted(r, f"v1 SEIPD with byte {where} flipped (5.13.1 MUST be a security problem)")
        check(not r.out_path.exists(), f"-o left a file behind after failing (byte {where})")


@case("rfc9580/receive/seipd2-tampered-sq", security=True, needs=("sq",), ref="RFC 9580 13.7")
def _(ctx):
    k = ctx.fx.key("v6")
    data = bytes(range(256)) * 40
    msg = pgp.binary(C.sq_encrypt(ctx, [k], data, armor=False))
    ps = pgp.parse(msg)
    s = next(p for p in ps if p.tag == pgp.SEIPD)
    check(s.body[0] == 2, "sq did not write a v2 SEIPD for a v6 key")
    for where in (36, 37, len(s.body) // 2, len(s.body) - 17, len(s.body) - 1):
        q = pgp.parse(msg)
        t = next(p for p in q if p.tag == pgp.SEIPD)
        b = bytearray(t.body)
        b[where] ^= 0x80
        t.body = bytes(b)
        r = C.gfp_decrypt(ctx, pgp.serialize(q), to_file=True)
        expect_not_decrypted(r, f"v2 SEIPD with byte {where} flipped")
        check(not r.out_path.exists(), f"-o left a file behind after failing (byte {where})")


@case("rfc9580/receive/seipd2-releases-only-authenticated-chunks", security=True, needs=("sq",),
      ref="RFC 9580 13.7, 5.13.2")
def _(ctx):
    # Each AEAD chunk is authenticated on its own, so chunks before a damaged
    # one may be streamed out; the damaged chunk and what follows must not be.
    k = ctx.fx.key("v6")
    data = ctx.rng.randbytes(512 * 1024)
    msg = pgp.binary(C.sq_encrypt(ctx, [k], data, armor=False))
    ps = pgp.parse(msg)
    s = next(p for p in ps if p.tag == pgp.SEIPD)
    info = pgp.parse_seipd(s.body)
    chunk = 1 << (info.chunk + 6)
    nchunks = -(-len(data) // chunk)
    check(nchunks >= 2, f"only {nchunks} chunk(s) of {chunk} bytes; the case needs several")
    bad = nchunks - 1  # damage the last chunk
    pos = 36 + bad * (chunk + 16) + 3
    b = bytearray(s.body)
    b[pos] ^= 1
    s.body = bytes(b)
    r = C.gfp_decrypt(ctx, pgp.serialize(ps))
    expect_not_decrypted(r, f"v2 SEIPD with chunk {bad} of {nchunks} damaged")
    check(data.startswith(r.out), "released data that is not a prefix of the plaintext")
    check(len(r.out) <= bad * chunk,
          f"released {len(r.out)} bytes, past the {bad * chunk} bytes of authenticated chunks (13.7)")
