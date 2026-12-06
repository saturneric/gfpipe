# SPDX-License-Identifier: GPL-3.0-or-later
"""Published attacks on signatures and certificates, rebuilt against
gfpipe with gfptest/craft.py (whose packets cases/craft_selftest.py proves
correct).

Each case names its source: rPGP's and Sequoia's advisories, gpg.fail, the
OpenPGP interoperability test suite. The property is the same throughout:
nothing but a valid signature of the right type, by a properly bound key,
over exactly the data, is reported good; and no input makes gfpipe or
gfpack-make crash.
"""

from __future__ import annotations

from gfptest import craft, pgp
from gfptest.core import Skip, add_case, case, check
from gfptest.fixtures import PackRefused
from gfptest.proc import expect_good, expect_not_good

from . import common as C

DATA = b"a document someone signed\n"


def _sig(body: bytes) -> bytes:
    return pgp.encode(pgp.SIG, body)


# --- D1: signature type confusion (rPGP GHSA-h834-358q-rx97) -------------------

def _lifted(rp):
    """(name, signature type, signature body, the bytes it covers): real
    certification, binding and revocation signatures of the RSA fixture."""
    out = []
    cert = craft.split_cert(rp.cert_packets())
    prim = rp.primary.pub
    for comp, sigs in cert[0][1]:
        for s in sigs:
            st = s.body[1]
            if comp is None:
                signed = prim.prefix()
            elif comp.tag == pgp.UID:
                signed = craft.cert_signed(prim, uid=comp.body)
            else:
                signed = craft.cert_signed(prim, subkey=craft.parse_pubkey(comp.body))
            out.append((f"gpg-{st:02x}", st, s.body, signed))
    sub = rp.subkeys[0]
    rev = craft.build_sig_v4(rp.primary, 0x20, prim.prefix())
    subrev = craft.build_sig_v4(rp.primary, 0x28, craft.cert_signed(prim, subkey=sub.pub))
    back = craft.make_backsig(sub, prim)
    direct = craft.build_sig_v4(rp.primary, 0x1F, prim.prefix())
    out += [("crafted-20", 0x20, rev, prim.prefix()),
            ("crafted-28", 0x28, subrev, craft.cert_signed(prim, subkey=sub.pub)),
            ("crafted-19", 0x19, back, craft.cert_signed(prim, subkey=sub.pub)),
            ("crafted-1f", 0x1F, direct, prim.prefix())]
    return out


@case("attack/sig/type-confusion-lifted", needs=("openssl",), security=True,
      ref="rPGP GHSA-h834-358q-rx97")
def _(ctx):
    """A certification, binding or revocation signature is a valid
    signature over the bytes it covers; presented as a document signature
    over those bytes, it must not be called good."""
    rp = C.rsa_parts(ctx)
    tried = 0
    for name, st, body, signed in _lifted(rp):
        if body[2] != craft.RSA:
            continue
        signer = rp.subkeys[0].pub if st == 0x19 else rp.primary.pub
        check(craft.verify_rsa_v4(signer, body, signed), f"{name}: rebuilt the wrong signed bytes")
        tried += 1
        expect_not_good(C.gfp_verify(ctx, _sig(body), signed), f"{name} as a detached signature")
        ops = pgp.encode(pgp.OPS, pgp.build_ops(3, st, body[3], craft.RSA, signer.keyid))
        msg = ops + pgp.encode(pgp.LIT, pgp.literal(signed)) + _sig(body)
        expect_not_good(C.gfp_verify(ctx, msg), f"{name} in a one-pass message")
        msg = _sig(body) + pgp.encode(pgp.LIT, pgp.literal(signed))
        expect_not_good(C.gfp_verify(ctx, msg), f"{name} before the literal")
    check(tried >= 4, f"only {tried} lifted signatures")


@case("attack/sig/type-sweep", needs=("openssl",), security=True,
      ref="RFC 9580 5.2.1; rPGP GHSA-h834-358q-rx97")
def _(ctx):
    """Signatures of every type but binary (0x00) and text (0x01), made by
    the key over the document itself: none is a document signature."""
    rp = C.rsa_parts(ctx)
    for st in (0x02, 0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1F, 0x20, 0x28, 0x30, 0x40, 0x50, 0xFF):
        body = craft.build_sig_v4(rp.primary, st, DATA)
        expect_not_good(C.gfp_verify(ctx, _sig(body), DATA), f"type {st:#04x}")


# --- D2: Ed25519 malleability ---------------------------------------------------

def _s_plus_l(ctx, keyname):
    k = ctx.fx.key(keyname)
    sig = C.gfp_signed(ctx, k, DATA, "detach")
    expect_good(C.gfp_verify(ctx, sig, DATA), "control")
    p = pgp.parse(pgp.binary(sig))[0]
    bad = pgp.encode(pgp.SIG, craft.ed25519_s_plus_l(p.body))
    check(bad != pgp.encode(pgp.SIG, p.body), "the signature did not change")
    expect_not_good(C.gfp_verify(ctx, bad, DATA), f"{keyname}: S + L")


for _k in ("ed", "v6"):
    case(f"attack/sig/ed25519-s-plus-l-{_k}", security=True, ref="RFC 8032 5.1.7")(
        lambda ctx, k=_k: _s_plus_l(ctx, k))


# --- D8: deep nesting (rPGP GHSA-58v8-hh27-23g2) ------------------------------

def _nested(ctx, depth):
    sig = pgp.encode(pgp.SIG, craft.nest_embedded(depth))
    for args in ([], ["--verify"]):
        expect_not_good(C.gfp_verify(ctx, sig, DATA) if args else
                        ctx.gfp.run(ctx.write("n.sig", sig)), f"depth {depth}")


for _d in (100, 5000):
    case(f"attack/sig/nested-embedded-{_d}", security=True, ref="rPGP GHSA-58v8-hh27-23g2")(
        lambda ctx, d=_d: _nested(ctx, d))


@case("attack/key/nested-embedded-in-binding", needs=("openssl",), ref="rPGP GHSA-58v8-hh27-23g2")
def _(ctx):
    """A subkey binding carrying a deeply nested embedded signature, given
    to gfpack-make and then used: refused or ignored, never a crash."""
    rp = C.rsa_parts(ctx)
    cert = rp.cert_packets()
    i = max(n for n, p in enumerate(cert) if p.tag == pgp.SIG)
    b = cert[i].body
    hl = int.from_bytes(b[4:6], "big")
    ul = int.from_bytes(b[6 + hl:8 + hl], "big")
    leaf = craft.nest_embedded(0)
    deep = leaf
    for _ in range(200):
        un = craft.embedded_sp(deep)
        deep = b[:4] + b"\x00\x00" + len(un).to_bytes(2, "big") + un + b"\x00\x00" + craft.mpi(1)
        if len(deep) > 60000:
            break
    extra = craft.embedded_sp(deep)
    unhashed = b[8 + hl:8 + hl + ul] + extra
    cert[i] = pgp.Packet(pgp.SIG, b[:6 + hl] + len(unhashed).to_bytes(2, "big") + unhashed
                         + b[8 + hl + ul:])
    try:
        pack = ctx.fx.pack_blobs("nested-binding", [pgp.serialize(cert)])
    except PackRefused:
        return
    r = ctx.gfp.run("-e", "-r", rp.key.fpr, input=DATA, pack=pack)
    check(r.rc in (0, 2), r.describe())


# --- A1: several plaintexts under one detached signature (gpg.fail) ------------

@case("attack/sig/detached-with-injected-literal", security=True, ref="gpg.fail detached")
def _(ctx):
    k = ctx.fx.key("ed")
    sig = pgp.binary(C.gfp_signed(ctx, k, DATA, "detach"))
    s = pgp.parse_sig(pgp.parse(sig)[0].body)
    ops = pgp.encode(pgp.OPS, pgp.build_ops(3, 0, s.hash_algo, s.pk_algo,
                                            bytes.fromhex(k.fprs[0][-16:])))
    lit = pgp.encode(pgp.LIT, pgp.literal(b"INJECTED unsigned text\n"))
    for tail in (b"", pgp.encode(pgp.MARKER, b"PGP"), pgp.encode(pgp.PADDING, b"\x00" * 16)):
        f = ops + lit + sig + tail
        r = C.gfp_verify(ctx, f, DATA)
        check(b"INJECTED" not in r.out and b"INJECTED" not in r.err,
              f"the injected text came out; {r.describe()}")
        if r.has("GOODSIG"):
            check(r.rc == 0 and len(r.status("GOODSIG")) == 1, r.describe())
        expect_not_good(C.gfp_verify(ctx, f), "the signature file on its own")
        expect_not_good(ctx.gfp.run("-d", ctx.write("f.gpg", f)), "decrypting the signature file")


# --- A3: cleartext line truncation (gpg.fail formfeed, CVE-2025-68972) ---------

@case("attack/sig/cleartext-formfeed-and-long-lines", security=True,
      ref="gpg.fail formfeed; CVE-2025-68972")
def _(ctx):
    k = ctx.fx.key("ed")
    signed = b"Signed payload\n"
    msg = C.gfp_signed(ctx, k, signed, "clear")
    tail = b"\r" * 19990 + b"\f" + b"Unsigned payload"
    bad = msg.replace(b"Signed payload\n", b"Signed payload" + tail + b"\n", 1)
    r = C.gfp_verify(ctx, bad)
    if r.has("GOODSIG"):
        check(b"Unsigned" not in r.out, f"good, and the unsigned part came out; {r.describe()}")
    expect_not_good(r, "a line padded past 20000 characters")
    for n in (20000, 65536, 1 << 20):
        line = b"L" * n + b"\n"
        expect_good(C.gfp_verify(ctx, C.gfp_signed(ctx, k, line, "clear")), f"{n}-byte line",
                    output=line)


@case("attack/sig/cleartext-17mib-line", tier="full", ref="GpgFrontend cleartext.rs line limit")
def _(ctx):
    k = ctx.fx.key("ed")
    out = ctx.tmp / "out.asc"
    r = ctx.gfp.run("--clearsign", "-u", k.fpr, "-o", out, input=b"x" * (17 << 20) + b"\n",
                    timeout=300)
    if r.rc == 0:
        expect_good(C.gfp_verify(ctx, out.read_bytes()), "17 MiB line")
    else:
        check(r.rc == 2 and not out.exists(), f"refused, but left output; {r.describe()}")


# --- A12, A13, D5: bindings ------------------------------------------------------

def _with_binding(rp, flags, *, hash_name="sha256", backsig=True, sub=None):
    sub = sub or rp.subkeys[0]
    cert = rp.cert_packets()
    at = next(i for i, p in enumerate(cert) if p.tag == pgp.PUBSUB)
    bs = craft.make_backsig(sub, rp.primary.pub) if backsig else b""
    binding = craft.make_subkey_binding(rp.primary, sub.pub, flags, backsig=bs, hash_name=hash_name)
    return pgp.serialize(cert[:at + 1] + [pgp.Packet(pgp.SIG, binding)])


@case("attack/key/sha1-only-subkey-binding", needs=("openssl",), security=True,
      ref="gpg.fail sha1; GpgFrontend key.rs SHA-1 cut-off 2023-02-01")
def _(ctx):
    """A subkey bound only by a SHA-1 signature made after 2023-02-01 is not
    bound: it neither receives messages nor makes good signatures."""
    rp = C.rsa_parts(ctx)
    sub = rp.subkeys[0]
    good_enc = ctx.fx.pack_blobs("bind-enc-sha256", [_with_binding(rp, 0x0C)])
    r = ctx.gfp.run("-e", "-r", rp.key.fpr, input=DATA, pack=good_enc)
    check(r.rc == 0, f"control: SHA-256 binding; {r.describe()}")
    weak_enc = ctx.fx.pack_blobs("bind-enc-sha1", [_with_binding(rp, 0x0C, hash_name="sha1")])
    r = ctx.gfp.run("-e", "-r", rp.key.fpr, input=DATA, pack=weak_enc)
    if r.rc == 0:
        ids = [p.body[1:9] for p in pgp.parse(r.out) if p.tag == pgp.PKESK]
        check(sub.pub.keyid not in ids, "encrypted to a subkey bound with SHA-1 only")
    sig = _sig(craft.build_sig_v4(sub, 0, DATA))
    good_sig = ctx.fx.pack_blobs("bind-sig-sha256", [_with_binding(rp, 0x02)])
    expect_good(C.gfp_verify(ctx, sig, DATA, pack=good_sig), "control: SHA-256 binding")
    weak_sig = ctx.fx.pack_blobs("bind-sig-sha1", [_with_binding(rp, 0x02, hash_name="sha1")])
    expect_not_good(C.gfp_verify(ctx, sig, DATA, pack=weak_sig), "signing subkey bound with SHA-1")


@case("attack/key/planted-subkey-trust-packet", needs=("openssl",), security=True,
      ref="gpg.fail trust")
def _(ctx):
    """Another key's subkey planted into a victim's certificate, behind a
    binding that does not verify and a trust packet claiming it was checked:
    gfpipe neither encrypts to it nor accepts its signatures as the victim's."""
    rp = C.rsa_parts(ctx)
    victim = ctx.fx.key("ed")
    sub = rp.subkeys[0]
    vic_pub = craft.parse_pubkey(next(p.body for p in pgp.parse(victim.cert.read_bytes())
                                      if p.tag == pgp.PUBKEY))
    hashed = (craft.creation_sp(craft._now()) + craft.issuer_sps(vic_pub) + craft.key_flags_sp(0x0E)
              + craft.embedded_sp(craft.make_backsig(sub, vic_pub)))
    forged = craft.build_sig_v4(rp.primary, 0x18, craft.cert_signed(vic_pub, subkey=sub.pub),
                                hashed=hashed, unhashed=craft.subpacket(16, vic_pub.keyid))
    trust = pgp.encode(pgp.TRUST, b"\x00\x03gpg\x00")
    blob = (victim.cert.read_bytes() + pgp.encode(pgp.PUBSUB, sub.pub.body)
            + pgp.encode(pgp.SIG, forged) + trust)
    try:
        pack = ctx.fx.pack_blobs("planted", [blob])
    except PackRefused:
        return
    r = ctx.gfp.run("-e", "-r", victim.fpr, input=DATA, pack=pack)
    check(r.rc == 0, f"the victim's own subkey should still work; {r.describe()}")
    ids = [p.body[1:9] for p in pgp.parse(r.out) if p.tag == pgp.PKESK]
    check(sub.pub.keyid not in ids, "encrypted to the planted subkey")
    sig = _sig(craft.build_sig_v4(sub, 0, DATA))
    expect_not_good(C.gfp_verify(ctx, sig, DATA, pack=pack), "signature by the planted subkey")


@case("attack/key/junk-subkeys", needs=("openssl",), ref="CVE-2025-30258; interop suite 'Perturbed certificates'")
def _(ctx):
    """Unusable subkeys around a working certificate do not stop it working."""
    rp = C.rsa_parts(ctx)
    k = ctx.fx.key("ed")
    unknown = bytes([4]) + (craft._now()).to_bytes(4, "big") + bytes([99]) + b"\x00\x08\xff" * 3
    junk = (pgp.encode(pgp.PUBSUB, unknown)
            + pgp.encode(pgp.PUBSUB, rp.subkeys[0].pub.body)
            + pgp.encode(pgp.SIG, craft.make_subkey_binding(rp.primary, rp.subkeys[0].pub, 0x0C)))
    blob = k.cert.read_bytes() + junk * 50
    try:
        pack = ctx.fx.pack_blobs("junk-subkeys", [blob])
    except PackRefused as e:
        raise C.Fail(f"one bad subkey made the whole certificate unusable: {e}")
    sig = C.gfp_signed(ctx, k, DATA, "detach")
    expect_good(C.gfp_verify(ctx, sig, DATA, pack=pack), "signature amid junk subkeys")
    r = ctx.gfp.run("-e", "-r", k.fpr, input=DATA, pack=pack)
    check(r.rc == 0, f"encrypting amid junk subkeys; {r.describe()}")
    ids = [p.body[1:9] for p in pgp.parse(r.out) if p.tag == pgp.PKESK]
    check(rp.subkeys[0].pub.keyid not in ids, "encrypted to a subkey bound by another key")


# --- E5: broken RSA secret parameters (rPGP GHSA-7587-4wv6-m68m) ----------------

@case("attack/key/rsa-bad-secret-parameters", needs=("openssl",),
      ref="rPGP GHSA-7587-4wv6-m68m; RSA-CRT fault attacks")
def _(ctx):
    """A secret key whose CRT values are wrong: refused, or a signature that
    still verifies (a faulty CRT signature would give the factors away)."""
    ctx.need("gpg")
    rp = C.rsa_parts(ctx)
    prim = next(p for p in rp.packets if p.tag == pgp.SECKEY)
    k = rp.primary
    variants = {"u-plus-1": dict(u=k.u + 1), "p-q-swapped": dict(p=k.q, q=k.p),
                "q-one": dict(q=1), "d-plus-2": dict(d=k.d + 2)}
    signed_any = False
    for name, change in variants.items():
        body = craft.replace_rsa_secret(prim.body, **change)
        pk = [pgp.Packet(pgp.SECKEY, body) if p is prim else p for p in rp.packets]
        try:
            pack = ctx.fx.pack_blobs(f"rsa-bad-{name}", [pgp.serialize(pk)])
        except PackRefused:
            continue
        r = ctx.gfp.run("-b", "-u", rp.key.fpr, input=DATA, pack=pack)
        if r.rc != 0:
            check(r.rc == 2 and not r.out, f"{name}: {r.describe()}")
            continue
        signed_any = True
        g = C.gpg_verify(ctx, r.out, DATA)
        check(C.gpg_good(g, ""), f"{name}: gfpipe made a signature gpg rejects (a faulty CRT "
                                 f"signature leaks the key)")
    if not signed_any:
        ctx.note("every broken secret key was refused")


# --- notations and critical subpackets --------------------------------------------

@case("attack/sig/critical-subpackets", needs=("openssl",), security=True,
      ref="RFC 9580 5.2.3.7; interop suite 'Signature subpackets'")
def _(ctx):
    rp = C.rsa_parts(ctx)
    base = craft.creation_sp(craft._now()) + craft.issuer_sps(rp.primary.pub)

    def verify(extra):
        return C.gfp_verify(ctx, _sig(craft.build_sig_v4(rp.primary, 0, DATA, hashed=base + extra)), DATA)

    expect_good(verify(craft.notation_sp(b"note@example.org", b"v")), "non-critical notation")
    expect_good(verify(craft.subpacket(100, b"x")), "non-critical unknown subpacket")
    expect_not_good(verify(craft.notation_sp(b"unknown@example.org", b"v", critical=True)),
                    "critical unknown notation")
    expect_not_good(verify(craft.subpacket(100, b"x", critical=True)), "critical unknown subpacket")
    expect_not_good(verify(craft.subpacket(26, b"https://example.org/policy", critical=True)),
                    "critical policy URI")


@case("attack/sig/include-key-block-outsider", needs=("gpg",), security=True,
      ref="gpg --include-key-block; RFC 9580 5.2.3.33")
def _(ctx):
    """A signature carrying its own certificate (Key Block subpacket) by a
    key not in the package: no key, not a good signature."""
    k = ctx.fx.key("outsider")
    try:
        sig = C.gpg_sign(ctx, k, DATA, "detach", extra=["--include-key-block"])
    except C.ToolError if hasattr(C, "ToolError") else Exception:
        raise Skip("gpg cannot include the key block")
    r = C.gfp_verify(ctx, sig, DATA)
    expect_not_good(r, rc=(2,))
    check(r.has("NO_PUBKEY"), f"want NO_PUBKEY; {r.describe()}")
