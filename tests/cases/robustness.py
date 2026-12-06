# SPDX-License-Identifier: GPL-3.0-or-later
"""Malformed and hostile input: truncation, seeded mutation, resource limits.

Every run must pass the per-run checks (no crash, no hang, no panic, exit
0, 1 or 2). On top of that, the crypto property: whenever gfpipe reports
success on damaged input, the data it hands back is exactly the original.
Anything else is a forgery and fails the suite.

Mutations are seeded from --seed and the case name, so a failing case is
replayed by running it again with the seed the run printed.
"""

from __future__ import annotations

import os
import pathlib
import zlib

from gfptest import pgp
from gfptest.core import Fail, Skip, add_case, case, check
from gfptest.proc import Result

from . import common as C

DATA = b"The quick brown fox signs over the lazy dog.\n" * 3


DETACHED_SIGNER = "rsa"


def _base(ctx, kind: str):
    """(message, mode, plaintext, detached data) for one kind of input."""
    fx = ctx.fx
    if kind == "signed-v6":
        return C.gfp_signed(ctx, fx.key("v6"), DATA, "inline"), "verify", DATA, None
    if kind == "signed-v4":
        return C.gfp_signed(ctx, fx.key("ed"), DATA, "inline"), "verify", DATA, None
    if kind == "signed-armored":
        return C.gfp_signed(ctx, fx.key("v6"), DATA, "inline", armor=True), "verify", DATA, None
    if kind == "clearsigned":
        return C.gfp_signed(ctx, fx.key("v6"), DATA, "clear", armor=True), "verify", DATA, None
    if kind == "detached":
        return C.gfp_signed(ctx, fx.key(DETACHED_SIGNER), DATA, "detach"), "detach", None, DATA
    if kind == "encrypted-v6":
        return C.gfp_encrypted(ctx, [fx.key("v6")], DATA), "decrypt", DATA, None
    if kind == "encrypted-signed-v6":
        return C.gfp_encrypted(ctx, [fx.key("v6")], DATA, signer=fx.key("v6")), "decrypt", DATA, None
    if kind == "encrypted-v4":
        ctx.need("gpg")
        return (C.gpg_encrypt(ctx, [fx.key("ed")], DATA, extra=["--compress-algo", "zlib"]),
                "decrypt", DATA, None)
    if kind == "symmetric":
        return C.gfp_symmetric(ctx, DATA, "mutate"), "decrypt", DATA, None
    raise ValueError(kind)


KINDS = ["signed-v6", "signed-v4", "signed-armored", "clearsigned", "detached",
         "encrypted-v6", "encrypted-signed-v6", "encrypted-v4", "symmetric"]


def _try(ctx, msg: bytes, mode: str, plain, detached, what: str) -> Result:
    if mode == "verify":
        r = C.gfp_verify(ctx, msg)
    elif mode == "detach":
        r = C.gfp_verify(ctx, msg, detached)
    else:
        # The passphrase only matters for the symmetric message.
        r = C.gfp_decrypt(ctx, msg, passphrase="mutate")
    if r.rc == 0 and mode != "detach":
        canon = (lambda b: b.replace(b"\r\n", b"\n").rstrip(b"\n")) if b"SIGNED MESSAGE" in msg[:64] else (lambda b: b)
        if canon(r.out) != canon(plain):
            raise Fail(f"forgery: {what} gave exit 0 with different data {r.out[:80]!r}; {r.describe()}")
    if mode in ("verify", "detach") and r.rc == 0 and not r.has("GOODSIG"):
        raise Fail(f"{what}: exit 0 without a good signature; {r.describe()}")
    if mode == "detach" and r.rc == 0:
        # A changed detached signature may still be valid (an unhashed
        # subpacket, say), but then it must be the signer's, and an
        # independent implementation must agree that it is good.
        k = ctx.fx.key(DETACHED_SIGNER)
        if not any(f in s for s in r.status("VALIDSIG") for f in k.fprs):
            raise Fail(f"forgery: {what} verified, but not as {k.name}; {r.describe()}")
        if ctx.tools.have("gpg"):
            # gpg's verdict on the signature, not on the file: gpg reports
            # GOODSIG and still fails on junk after a good signature, which
            # is a separate case (sq/signature/detached-trailing-junk).
            # The unhashed area is not signed, so gpg is asked about the
            # signature without it: gpg rejects an unknown critical
            # subpacket there, which RFC 9580 leaves open, and which forges
            # nothing.
            g = C.gpg_verify(ctx, _without_unhashed(msg), detached).out.decode(errors="replace")
            if "[GNUPG:] GOODSIG" not in g or k.fpr not in g:
                raise Fail(f"forgery: {what} verified, but gpg finds no good signature in it; {r.describe()}")
    return r


def _without_unhashed(msg: bytes) -> bytes:
    """msg with the unhashed subpacket area of each v4 or v6 signature
    emptied; msg itself if it does not parse."""
    try:
        packets = pgp.parse(pgp.binary(msg))
    except (pgp.FramingError, ValueError, IndexError):
        return msg
    out = []
    for pk in packets:
        b = pk.body
        if pk.tag == pgp.SIG and b[:1] in (b"\x04", b"\x06"):
            n = 2 if b[0] == 4 else 4
            hashed = int.from_bytes(b[4:4 + n], "big")
            at = 4 + n + hashed
            unhashed = int.from_bytes(b[at:at + n], "big")
            if at + n + unhashed <= len(b):
                b = b[:at] + bytes(n) + b[at + n + unhashed:]
        out.append(pgp.Packet(pk.tag, b, pk.new_format))
    return pgp.serialize(out)


CHUNK = 48


def _truncation_case(kind, part, parts):
    def body(ctx):
        msg, mode, plain, det = _base(ctx, kind)
        step = 1 if ctx.session.tier == "full" else 4
        cuts = list(range(0, len(msg), step))
        mine = cuts[part::parts]
        for n in mine:
            _try(ctx, msg[:n], mode, plain, det, f"{kind} cut to {n} of {len(msg)} bytes")
    add_case(f"robust/truncate/{kind}/{part}", body, security=True)


for _k in KINDS:
    for _p in range(4):
        _truncation_case(_k, _p, 4)


def _mutate(rng, msg: bytes) -> tuple:
    b = bytearray(msg)
    op = rng.randrange(9)
    i = rng.randrange(len(b)) if b else 0
    if op == 0:
        b[i] ^= 1 << rng.randrange(8)
        d = f"flip bit at {i}"
    elif op == 1:
        b[i] = rng.choice((0x00, 0xFF, 0x80, 0x7F))
        d = f"set byte {i}"
    elif op == 2:
        b.insert(i, rng.randrange(256))
        d = f"insert at {i}"
    elif op == 3:
        del b[i]
        d = f"delete at {i}"
    elif op == 4:
        j = min(len(b), i + rng.randrange(1, 32))
        b[i:i] = b[i:j]
        d = f"duplicate {i}:{j}"
    elif op == 5:
        n = rng.randrange(1, 64)
        b[i:i + n] = rng.randbytes(n)
        d = f"overwrite {n} at {i}"
    elif op == 6:
        b += rng.randbytes(rng.randrange(1, 64))
        d = "append junk"
    elif op == 7:
        # A packet length field: the header byte after a CTB.
        ctbs = [k for k in range(len(b) - 1) if b[k] & 0x80]
        k = rng.choice(ctbs) + 1 if ctbs else i
        b[k] = (b[k] + rng.choice((1, -1, 64, 128))) & 0xFF
        d = f"length byte {k}"
    else:
        j = rng.randrange(len(b))
        b[i], b[j] = b[j], b[i]
        d = f"swap {i},{j}"
    return bytes(b), d


def _mutation_case(kind, part):
    def body(ctx):
        msg, mode, plain, det = _base(ctx, kind)
        n = 60 if ctx.session.tier == "full" else 12
        # Binary messages mutate in binary; armored ones mutate either way.
        if pgp.is_armored(msg) and b"SIGNED MESSAGE" not in msg[:64]:
            raw = pgp.dearmor(msg)
        else:
            raw = msg
        for i in range(n):
            m, d = _mutate(ctx.rng, raw)
            if ctx.rng.random() < 0.3:  # stack a second mutation
                m, d2 = _mutate(ctx.rng, m)
                d += ", " + d2
            _try(ctx, m, mode, plain, det, f"{kind} mutation {i} ({d})")
    add_case(f"robust/mutate/{kind}/{part}", body, security=True, seeded=True)


for _k in KINDS:
    for _p in range(8):
        _mutation_case(_k, _p)


# --- resource limits -------------------------------------------------------------

MEM = 768 * 1024 * 1024


def _bomb(total: int) -> bytes:
    """A Compressed Data packet holding a literal of `total` zero bytes."""
    c = zlib.compressobj(9)
    lit_header = b"b\x00\x00\x00\x00\x00"
    # The literal inside needs a length: use partial lengths of 1 GiB-sized
    # chunks would be too big; a 5-octet length fits up to 4 GiB - 1.
    head = bytes([0xC0 | pgp.LIT, 0xFF]) + (len(lit_header) + total).to_bytes(4, "big") + lit_header
    out = [b"\x02", c.compress(head)]
    block = bytes(1 << 20)
    for _ in range(total >> 20):
        out.append(c.compress(block))
    out.append(c.flush())
    return pgp.encode(pgp.COMP, b"".join(out))


@case("robust/limits/compression-bomb", security=True, posix=True)
def _(ctx):
    total = (2 << 30) if ctx.session.tier == "full" else (256 << 20)
    bomb = ctx.write("bomb.gpg", _bomb(total))
    for args in (["--verify"], ["-d"]):
        r = ctx.gfp.run(*args, bomb, mem_limit=MEM, timeout=max(ctx.gfp.timeout, 300),
                        stdout_path=pathlib.Path(os.devnull))
        check(r.rc != 0 or args == ["-d"], f"{args}: an unsigned bomb verified; {r.describe()}")
        ctx.note(f"{args[0]} on a {total >> 20} MiB bomb, memory capped at {MEM >> 20} MiB: "
                 f"exit {r.rc} in {r.seconds:.1f}s")


@case("robust/limits/deep-compression-nesting", security=True)
def _(ctx):
    for depth in (64, 1000, 20000):
        inner = pgp.encode(pgp.LIT, pgp.literal(b"deep\n"))
        for _ in range(depth):
            inner = pgp.encode(pgp.COMP, b"\x00" + inner)
        f = ctx.write(f"deep{depth}.gpg", inner)
        for args in (["--verify"], ["-d"], []):
            r = ctx.gfp.run(*args, f)
            check(not r.has("GOODSIG"), f"nesting {depth}: good signature from nothing")
            if args == ["--verify"]:
                check(r.rc != 0, f"nesting {depth}: --verify of an unsigned message exits 0; {r.describe()}")


@case("robust/limits/many-one-pass-packets", security=True)
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"many one-pass packets\n"
    ps = C.packets(C.gfp_signed(ctx, k, data, "inline"))
    o, l, s = (next(p for p in ps if p.tag == t) for t in (pgp.OPS, pgp.LIT, pgp.SIG))
    for n in (2, 100, 1000):
        msg = pgp.serialize([o] * n + [l] + [s] * n)
        r = C.gfp_verify(ctx, msg)
        if r.rc == 0:
            check(r.out == data, f"{n} one-pass packets: output differs")
        ctx.note(f"{n} one-pass + {n} signatures: exit {r.rc} in {r.seconds:.1f}s")


@case("robust/limits/partial-length-framing", security=True)
def _(ctx):
    k = ctx.fx.key("v6")
    data = C.payload("random-80000")
    ps = C.packets(C.gfp_signed(ctx, k, data, "inline"))
    o, l, s = (next(p for p in ps if p.tag == t) for t in (pgp.OPS, pgp.LIT, pgp.SIG))
    for chunk in (512, 1024, 1 << 16):
        msg = pgp.encode(pgp.OPS, o.body) + pgp.encode(pgp.LIT, l.body, partial=chunk) + pgp.encode(pgp.SIG, s.body)
        r = C.gfp_verify(ctx, msg)
        if r.rc != 0 or r.out != data:
            raise Fail(f"literal in partial chunks of {chunk}: {r.describe()}")
    for chunk in (1, 2, 256):  # first partial chunk under 512 octets (RFC 9580 4.2.1.4)
        msg = pgp.encode(pgp.OPS, o.body) + pgp.encode(pgp.LIT, l.body, partial=chunk) + pgp.encode(pgp.SIG, s.body)
        r = C.gfp_verify(ctx, msg, )
        if r.rc == 0:
            check(r.out == data, f"partial chunks of {chunk}: output differs")


@case("robust/limits/oversized-detached-signature", security=True)
def _(ctx):
    data = b"data\n"
    sig = ctx.write("huge.sig", b"\xc2" + b"\xff" + (17 << 20).to_bytes(4, "big") + bytes(17 << 20))
    d = ctx.write("d", data)
    r = ctx.gfp.run("--verify", sig, d)
    check(r.rc == 2 and not r.has("GOODSIG"), f"17 MiB detached signature; {r.describe()}")


@case("robust/limits/long-armor-line", security=True)
def _(ctx):
    k = ctx.fx.key("v6")
    data = b"long line\n"
    raw = pgp.binary(C.gfp_signed(ctx, k, data, "inline"))
    import base64
    one_line = b"-----BEGIN PGP MESSAGE-----\n\n" + base64.b64encode(raw) + b"\n-----END PGP MESSAGE-----\n"
    r = C.gfp_verify(ctx, one_line)
    check(r.rc == 0 and r.out == data, f"armor on one line: {r.describe()}")
    junk = b"-----BEGIN PGP MESSAGE-----\n\n" + b"A" * (8 << 20) + b"\n-----END PGP MESSAGE-----\n"
    r = C.gfp_verify(ctx, junk)
    check(r.rc != 0, "8 MiB of 'A' verified")


@case("robust/limits/garbage-input", security=True)
def _(ctx):
    for name, blob in (("zeros", bytes(1 << 20)), ("random", ctx.rng.randbytes(1 << 20)),
                       ("ctb-storm", b"\xff" * (1 << 16)), ("old-indeterminate", b"\xa3\x01" + bytes(1000)),
                       ("text", b"hello\n" * 1000), ("empty", b"")):
        for args in (["--verify"], ["-d"], [], ["keys"]):
            f = ctx.write(f"g-{name}", blob)
            if args == ["keys"]:
                r = ctx.gfp.run("--with-colons", f)
            else:
                r = ctx.gfp.run(*args, f)
            check(not r.has("GOODSIG") and not r.has("DECRYPTION_OKAY"), f"{name} {args}: success reported")
            if args in (["--verify"], ["-d"]):
                check(r.rc != 0, f"{name} {args}: exit 0 on garbage; {r.describe()}")


@case("robust/stream/large-round-trip", tier="full", posix=True)
def _(ctx):
    # 64 MiB through gfpipe, encrypted and signed, under a memory cap: the
    # pipe must stream (or spool to disk), not hold it all in memory.
    k = ctx.fx.key("v6")
    big = ctx.tmp / "big"
    with open(big, "wb") as f:
        for i in range(64):
            f.write(ctx.rng.randbytes(1 << 20))
    enc = ctx.tmp / "big.gpg"
    r = ctx.gfp.run("-r", k.fpr, "-s", "-u", k.fpr, "-e", "-o", enc, big, mem_limit=MEM,
                    timeout=max(ctx.gfp.timeout, 600))
    check(r.rc == 0 and enc.exists(), f"encrypting 64 MiB: {r.describe()}")
    out = ctx.tmp / "big.out"
    r = ctx.gfp.run("-d", enc, mem_limit=MEM, stdout_path=out, timeout=max(ctx.gfp.timeout, 600))
    check(r.rc == 0 and r.has("GOODSIG"), f"decrypting 64 MiB: {r.describe()}")
    check(out.read_bytes() == big.read_bytes(), "64 MiB round trip changed the data")
