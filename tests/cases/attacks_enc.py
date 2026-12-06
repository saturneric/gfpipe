# SPDX-License-Identifier: GPL-3.0-or-later
"""Published attacks on encrypted messages and on the files gfpipe writes,
rebuilt with gfptest/craft.py (cases/craft_selftest.py proves the crafted
packets decrypt when made correctly).

The property throughout: a message that was tampered with, or whose
session key cannot be recovered properly, gives exit 2, no DECRYPTION_OKAY,
and no plaintext at all, not even a prefix (EFAIL; RFC 9580 5.13.2, 13.7).
Files gfpipe writes appear only on success, at the place the user named.
"""

from __future__ import annotations

import os

from gfptest import craft, pgp
from gfptest.core import Skip, case, check, check_eq
from gfptest.proc import expect_decrypted, expect_not_decrypted, expect_refused

from . import common as C

DATA = b"the secret plaintext\n"
MEM = 768 * 1024 * 1024
PW = b"crafted pw"


def no_plaintext(r, plain: bytes, what: str) -> None:
    """Refused, with no part of the plaintext anywhere."""
    expect_not_decrypted(r, what)
    check(r.rc == 2, f"{what}: want exit 2; {r.describe()}")
    check(not r.out, f"{what}: {len(r.out)} bytes on standard output")
    probe = plain[:16]
    check(probe not in r.err, f"{what}: plaintext on standard error")
    check(probe not in r.status_raw, f"{what}: plaintext in the status lines")


def _lit(data: bytes) -> bytes:
    return pgp.encode(pgp.LIT, pgp.literal(data))


# --- C1: modification detection --------------------------------------------------

MDC_KINDS = ("bad", "none", "truncated", "wronghash", "badquick")


def _mdc(ctx, kind, size):
    ctx.need("openssl")
    plain = b"".join(b"%08d secret line\n" % i for i in range(size // 18 + 1))[:size]
    good = craft.symmetric_message(PW, _lit(plain))
    expect_decrypted(C.gfp_decrypt(ctx, good, passphrase=PW.decode()), plain, "control")
    msg = craft.symmetric_message(PW, _lit(plain), mdc=kind)
    no_plaintext(C.gfp_decrypt(ctx, msg, passphrase=PW.decode()), plain, f"MDC {kind}")
    out = ctx.tmp / "out.txt"
    r = C.gfp_decrypt(ctx, msg, passphrase=PW.decode(), extra=["-o", str(out)])
    check(r.rc == 2 and not out.exists(), f"MDC {kind}: -o file left behind; {r.describe()}")
    check(not [p for p in ctx.tmp.iterdir() if p.name.startswith((".out", "out.txt."))],
          "a temporary output file was left behind")


for _kind in MDC_KINDS:
    case(f"attack/enc/mdc-{_kind}-1mib", needs=("openssl",), security=True,
         ref="EFAIL; RFC 9580 5.13.2")(lambda ctx, k=_kind: _mdc(ctx, k, 1 << 20))
    case(f"attack/enc/mdc-{_kind}-8mib", needs=("openssl",), tier="full", security=True,
         ref="EFAIL; RFC 9580 5.13.2")(lambda ctx, k=_kind: _mdc(ctx, k, 8 << 20))


# --- A4: ciphertext malleability ---------------------------------------------------

@case("attack/enc/bit-flips-in-real-message", security=True, ref="EFAIL CFB gadgets")
def _(ctx):
    k = ctx.fx.key("ed")
    plain = b"".join(b"line %d of the secret\n" % i for i in range(4000))
    msg = pgp.binary(C.gfp_encrypted(ctx, [k], plain))
    pk = pgp.parse(msg)
    seipd = next(p for p in pk if p.tag == pgp.SEIPD)
    body = seipd.body
    hdr = 1 if body[0] == 1 else 32           # v1: version; v2: version, cipher, aead, chunk, salt
    for at in (hdr + 3, hdr + 17, hdr + 40, len(body) // 2, len(body) - 30, len(body) - 3):
        b = bytearray(body)
        b[at] ^= 0x01
        bad = pgp.serialize([pgp.Packet(p.tag, bytes(b)) if p is seipd else p for p in pk])
        no_plaintext(C.gfp_decrypt(ctx, bad), plain, f"byte {at} of {len(body)} flipped")
    for cut in (1, 22, len(body) // 2):
        bad = pgp.serialize([pgp.Packet(p.tag, body[:-cut]) if p is seipd else p for p in pk])
        no_plaintext(C.gfp_decrypt(ctx, bad), plain, f"last {cut} bytes cut")


@case("attack/enc/seipd-relabelled-sed", needs=("openssl",), security=True,
      ref="EFAIL; RFC 9580 5.7 (SED must not be produced, MAY be refused)")
def _(ctx):
    """A SEIPD v1 message turned into a Symmetrically Encrypted Data packet
    (no integrity protection): refused, and nothing comes out."""
    rp = C.rsa_parts(ctx)
    sk = os.urandom(32)
    body = craft.seipd_v1(sk, _lit(DATA))[1:]
    k = (rp.subkeys[0].pub.n.bit_length() + 7) // 8
    em = craft.eme_pkcs1_v15(craft.session_block(9, sk), k)
    msg = pgp.encode(pgp.PKESK, craft.pkesk_v3_rsa(rp.subkeys[0].pub, em)) + pgp.encode(pgp.SED, body)
    no_plaintext(C.gfp_decrypt(ctx, msg), DATA, "SEIPD body as SED")


# --- C3: RSA PKESK padding ----------------------------------------------------------

def _pad_variants(k: int, sk: bytes):
    blk = craft.session_block(9, sk)
    ps_len = k - len(blk) - 3
    yield "first-00-01", craft.eme_pkcs1_v15(blk, k, first=b"\x00\x01")
    yield "first-01-02", craft.eme_pkcs1_v15(blk, k, first=b"\x01\x02")
    yield "no-separator", b"\x00\x02" + bytes([0x55]) * (k - 2)
    yield "short-ps", b"\x00\x02" + b"\x55" * 7 + b"\x00" + b"\x00" * (k - 10 - len(blk)) + blk
    yield "zero-in-ps", craft.eme_pkcs1_v15(blk, k, ps=b"\x11" * 4 + b"\x00" + b"\x11" * (ps_len - 5))
    bad_sum = blk[:-1] + bytes([blk[-1] ^ 1])
    yield "bad-checksum", craft.eme_pkcs1_v15(bad_sum, k)
    yield "cipher-0", craft.eme_pkcs1_v15(b"\x00" + blk[1:], k)
    yield "cipher-99", craft.eme_pkcs1_v15(b"\x63" + blk[1:], k)
    short = craft.session_block(9, sk[:16])
    yield "key-too-short", craft.eme_pkcs1_v15(short, k)
    yield "key-too-long", craft.eme_pkcs1_v15(craft.session_block(9, sk + b"\x01" * 8), k)
    yield "empty-message", craft.eme_pkcs1_v15(b"", k)
    yield "all-zero", b"\x00" * k


@case("attack/enc/rsa-pkesk-padding", needs=("openssl",), security=True,
      ref="Bleichenbacher; RFC 9580 5.1.3, 13.4")
def _(ctx):
    rp = C.rsa_parts(ctx)
    pub = rp.subkeys[0].pub
    k = (pub.n.bit_length() + 7) // 8
    sk = os.urandom(32)
    seipd = pgp.encode(pgp.SEIPD, craft.seipd_v1(sk, _lit(DATA)))
    good = pgp.encode(pgp.PKESK, craft.pkesk_v3_rsa(pub, craft.eme_pkcs1_v15(craft.session_block(9, sk), k)))
    expect_decrypted(C.gfp_decrypt(ctx, good + seipd), DATA, "control")
    seen = {}
    for name, em in _pad_variants(k, sk):
        r = C.gfp_decrypt(ctx, pgp.encode(pgp.PKESK, craft.pkesk_v3_rsa(pub, em)) + seipd)
        no_plaintext(r, DATA, name)
        seen[name] = (r.rc, tuple(kw for kw in r.keywords() if kw != "KEY_CONSIDERED"))
    ctx.note(f"{len(seen)} padding variants refused")


@case("attack/enc/rsa-pkesk-uniform-failures", needs=("openssl",),
      ref="RFC 9580 13.4 (do not reveal which check failed)")
def _(ctx):
    """Every way the session key can be wrong ends the same way to a caller:
    the same exit code and the same status keywords."""
    rp = C.rsa_parts(ctx)
    pub = rp.subkeys[0].pub
    k = (pub.n.bit_length() + 7) // 8
    sk = os.urandom(32)
    seipd = pgp.encode(pgp.SEIPD, craft.seipd_v1(sk, _lit(DATA)))
    outcomes = {}
    for name, em in list(_pad_variants(k, sk)) + [
            ("other-session-key", craft.eme_pkcs1_v15(craft.session_block(9, os.urandom(32)), k))]:
        r = C.gfp_decrypt(ctx, pgp.encode(pgp.PKESK, craft.pkesk_v3_rsa(pub, em)) + seipd)
        outcomes.setdefault((r.rc, tuple(kw for kw in r.keywords() if kw != "KEY_CONSIDERED")),
                            []).append(name)
    check(len(outcomes) == 1, "failures can be told apart: " +
          "; ".join(f"{' '.join(kws)} (exit {rc}): {', '.join(n)}" for (rc, kws), n in outcomes.items()))


# --- C6, C8: elliptic-curve PKESK ----------------------------------------------------

def _pkesk_layout(body: bytes):
    """(offset of the algorithm octet) of a v3 or v6 PKESK."""
    if body[0] == 3:
        return 9
    if body[0] == 6:
        return 2 + body[1]
    raise ValueError(f"PKESK version {body[0]}")


X25519_SMALL = [bytes(32), b"\x01" + bytes(31),
                bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
                bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
                bytes.fromhex("ec" + "ff" * 30 + "7f"), bytes.fromhex("ed" + "ff" * 30 + "7f"),
                bytes.fromhex("ee" + "ff" * 30 + "7f")]


def _replace_ephemeral(body: bytes, point: bytes) -> bytes:
    a = _pkesk_layout(body)
    algo = body[a]
    if algo == craft.X25519:                              # native: 32 octets
        return body[:a + 1] + point + body[a + 33:]
    if algo == craft.ECDH:                               # MPI 0x40 || u
        n, end = craft.read_mpi(body, a + 1)
        return body[:a + 1] + craft.mpi(int.from_bytes(b"\x40" + point, "big")) + body[end:]
    raise Skip(f"PKESK algorithm {algo}")


def _replace_wrapped(body: bytes, wrapped: bytes) -> bytes:
    a = _pkesk_layout(body)
    algo = body[a]
    if algo == craft.X25519:
        i = a + 33
    elif algo == craft.ECDH:
        _, i = craft.read_mpi(body, a + 1)
    else:
        raise Skip(f"PKESK algorithm {algo}")
    n = body[i]
    # v3 X25519 keeps the cipher octet in clear before the wrapped key.
    lead = body[i + 1:i + 2] if (algo == craft.X25519 and body[0] == 3) else b""
    return body[:i] + bytes([len(lead) + len(wrapped)]) + lead + wrapped + body[i + 1 + n:]


def _edit_pkesk(ctx, keyname, edit, what):
    k = ctx.fx.key(keyname)
    plain = b"curve secret\n"
    pk = pgp.parse(pgp.binary(C.gfp_encrypted(ctx, [k], plain)))
    pkesk = [p for p in pk if p.tag == pgp.PKESK]
    check(len(pkesk) == 1, f"want one PKESK; got {len(pkesk)}")
    for label, new_body in edit(pkesk[0].body):
        msg = pgp.serialize([pgp.Packet(pgp.PKESK, new_body) if p is pkesk[0] else p for p in pk])
        no_plaintext(C.gfp_decrypt(ctx, msg), plain, f"{what} {label}")


for _k in ("ed", "v6"):
    case(f"attack/enc/x25519-small-order-{_k}", security=True,
         ref="RFC 7748 6.1; RFC 9580 5.1.6")(
        lambda ctx, k=_k: _edit_pkesk(ctx, k, lambda b: (
            (p[:4].hex(), _replace_ephemeral(b, p)) for p in X25519_SMALL), "ephemeral point"))
    case(f"attack/enc/key-wrap-lengths-{_k}", security=True, ref="RFC 3394; RFC 9580 5.1.5")(
        lambda ctx, k=_k: _edit_pkesk(ctx, k, lambda b: (
            (f"{n} bytes", _replace_wrapped(b, os.urandom(n))) for n in (0, 1, 7, 8, 15, 16, 17, 40, 255)),
            "wrapped key of"))


@case("attack/enc/ecdh-p256-off-curve", security=True, ref="invalid-curve attacks; RFC 9580 5.1.5")
def _(ctx):
    """An ephemeral P-256 point that is not on the curve, or is the point at
    infinity: refused."""
    k = ctx.fx.key("p256")
    plain = b"curve secret\n"
    pk = pgp.parse(pgp.binary(C.gfp_encrypted(ctx, [k], plain)))
    pkesk = next(p for p in pk if p.tag == pgp.PKESK)
    a = _pkesk_layout(pkesk.body)
    _, end = craft.read_mpi(pkesk.body, a + 1)
    for label, point in (("off-curve", b"\x04" + b"\x01" * 64), ("infinity", b"\x00"),
                         ("compressed-junk", b"\x02" + b"\xff" * 32), ("x-only-zero", b"\x04" + bytes(64))):
        body = pkesk.body[:a + 1] + craft.mpi(int.from_bytes(point, "big")) + pkesk.body[end:]
        msg = pgp.serialize([pgp.Packet(pgp.PKESK, body) if p is pkesk else p for p in pk])
        no_plaintext(C.gfp_decrypt(ctx, msg), plain, label)


# --- C9: Argon2 parameters -----------------------------------------------------------

def _argon2_skesk(t: int, p: int, m: int) -> bytes:
    s2k = bytes([4]) + os.urandom(16) + bytes([t, p, m])
    iv = os.urandom(15)                                    # OCB
    fields = bytes([9, 2, len(s2k)]) + s2k + iv
    return bytes([6, len(fields)]) + fields + os.urandom(32 + 16)


def _seipd2_junk() -> bytes:
    return bytes([2, 9, 2, 6]) + os.urandom(32) + os.urandom(64 + 16 + 16)


@case("attack/enc/argon2-parameters", posix=True, security=True,
      ref="RFC 9580 3.7.1.4; rPGP GHSA (Argon2 memory)")
def _(ctx):
    """An SKESK v6 asking Argon2 for absurd memory, passes or lanes: gfpipe
    refuses within its memory cap and in reasonable time."""
    import time
    for label, (t, p, m) in {"m-2TiB": (1, 1, 31), "m-4GiB": (1, 1, 22), "m-max": (1, 1, 255),
                             "t-255-p-255": (255, 255, 21), "p-0": (1, 0, 16),
                             "m-below-8p": (1, 8, 5)}.items():
        msg = pgp.encode(pgp.SKESK, _argon2_skesk(t, p, m)) + pgp.encode(pgp.SEIPD, _seipd2_junk())
        start = time.monotonic()
        r = ctx.gfp.run("--batch", "--passphrase", "pw", "-d", ctx.write("a.gpg", msg),
                        mem_limit=MEM, timeout=max(ctx.gfp.timeout, 120))
        took = time.monotonic() - start
        no_plaintext(r, b"\x00" * 16, label)
        check(took < 60, f"{label}: {took:.0f}s to refuse")
        ctx.note(f"{label}: exit {r.rc} in {took:.1f}s")


# --- E2: length headers ----------------------------------------------------------------

@case("attack/enc/four-gib-length-headers", posix=True, security=True, ref="rPGP CVE-2024-53857")
def _(ctx):
    ctx.need("openssl")
    inner = _lit(DATA)
    sk_msg = craft.symmetric_message(PW, inner)
    pk = pgp.parse(sk_msg)
    skesk, seipd = pk[0], pk[1]
    variants = {
        "seipd": pgp.encode(pgp.SKESK, skesk.body) + craft.big_length(pgp.SEIPD, seipd.body),
        "skesk": craft.big_length(pgp.SKESK, skesk.body) + pgp.encode(pgp.SEIPD, seipd.body),
        "literal-inside": craft.symmetric_message(PW, craft.big_length(pgp.LIT, pgp.literal(DATA))),
        "literal-top": craft.big_length(pgp.LIT, pgp.literal(DATA)),
        "compressed-inside": craft.symmetric_message(PW, craft.big_length(pgp.COMP, pgp.compress(inner))),
    }
    for label, msg in variants.items():
        for args in (["-d"], ["--verify"], ["--list-packets"], []):
            r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), *args, ctx.write("l.gpg", msg),
                            mem_limit=MEM, check=False)
            check(r.rc == 2 and not r.has("DECRYPTION_OKAY") and not r.has("GOODSIG"),
                  f"{label} {args or 'default'}: {r.describe()}")
            check(DATA not in r.out, f"{label} {args or 'default'}: plaintext of a truncated packet came out")


# --- compression -------------------------------------------------------------------------

@case("attack/enc/unknown-compression-algorithm", needs=("openssl",), security=True,
      ref="RFC 9580 5.6")
def _(ctx):
    inner = _lit(DATA)
    for algo in (4, 99, 110, 255):
        comp = pgp.encode(pgp.COMP, bytes([algo]) + inner)
        no_plaintext(C.gfp_decrypt(ctx, craft.symmetric_message(PW, comp), passphrase=PW.decode()),
                     DATA, f"compression algorithm {algo}")


@case("attack/enc/nested-compression-depth", needs=("openssl",), ref="RFC 9580 5.6; rPGP recursion limit")
def _(ctx):
    """Literal data under 1 to 64 compression layers inside encryption: each
    either decrypts or is refused cleanly; and a shallow one decrypts."""
    inner = _lit(DATA)
    results = {}
    for depth in (1, 2, 8, 16, 17, 32, 64):
        x = inner
        for _ in range(depth):
            x = pgp.encode(pgp.COMP, pgp.compress(x, 1))
        r = C.gfp_decrypt(ctx, craft.symmetric_message(PW, x), passphrase=PW.decode())
        if r.rc == 0:
            expect_decrypted(r, DATA, f"depth {depth}")
        else:
            no_plaintext(r, DATA, f"depth {depth}")
        results[depth] = r.rc
    check(results[1] == 0 and results[2] == 0, f"shallow nesting refused: {results}")
    check(all(results[a] >= results[b] or results[b] == 0 for a, b in zip(list(results)[1:], list(results))),
          f"a deeper nesting decrypts where a shallower one fails: {results}")
    ctx.note("exit codes by depth: " + ", ".join(f"{d}:{rc}" for d, rc in results.items()))


# --- mixed session-key packets --------------------------------------------------------------

@case("attack/enc/pkesk-and-skesk-one-session-key", needs=("openssl",), ref="RFC 9580 10.3.1")
def _(ctx):
    """One session key under both a PKESK and a password: either decrypts
    it, and a wrong password does not spoil decryption with the key."""
    rp = C.rsa_parts(ctx)
    pub = rp.subkeys[0].pub
    k = (pub.n.bit_length() + 7) // 8
    salt = os.urandom(8)
    sk = craft.s2k_iterated(PW, salt, 0x60, "sha256", 32)
    pkesk = pgp.encode(pgp.PKESK, craft.pkesk_v3_rsa(pub, craft.eme_pkcs1_v15(craft.session_block(9, sk), k)))
    skesk = pgp.encode(pgp.SKESK, craft.skesk_v4(9, salt))
    seipd = pgp.encode(pgp.SEIPD, craft.seipd_v1(sk, _lit(DATA)))
    for order in ((pkesk, skesk), (skesk, pkesk)):
        msg = b"".join(order) + seipd
        expect_decrypted(C.gfp_decrypt(ctx, msg), DATA, "with the key")
        expect_decrypted(C.gfp_decrypt(ctx, msg, pack="pub", passphrase=PW.decode()), DATA,
                         "with the password, no secret key")
        expect_decrypted(C.gfp_decrypt(ctx, msg, passphrase="wrong"), DATA,
                         "with the key and a wrong password")


@case("attack/enc/many-session-key-packets", needs=("openssl",), ref="CVE-2023-41037 (openpgp.js); DoS")
def _(ctx):
    """Hundreds of PKESKs for unknown keys and SKESKs before the real one:
    found, in reasonable time."""
    import time
    rp = C.rsa_parts(ctx)
    pub = rp.subkeys[0].pub
    k = (pub.n.bit_length() + 7) // 8
    sk = os.urandom(32)
    real = pgp.encode(pgp.PKESK, craft.pkesk_v3_rsa(pub, craft.eme_pkcs1_v15(craft.session_block(9, sk), k)))
    junk = b"".join(pgp.encode(pgp.PKESK, b"\x03" + os.urandom(8) + bytes([craft.RSA]) + craft.mpi(int.from_bytes(os.urandom(256), "big")))
                    for _ in range(300))
    junk += b"".join(pgp.encode(pgp.SKESK, craft.skesk_v4(9, os.urandom(8), 0xFF)) for _ in range(20))
    start = time.monotonic()
    r = C.gfp_decrypt(ctx, junk + real + pgp.encode(pgp.SEIPD, craft.seipd_v1(sk, _lit(DATA))))
    took = time.monotonic() - start
    if r.rc == 0:
        expect_decrypted(r, DATA)
    else:
        expect_refused(r, "many session-key packets")
    check(took < 60, f"{took:.0f}s for 320 session-key packets")
    ctx.note(f"exit {r.rc} in {took:.1f}s")


# --- A2: file names -------------------------------------------------------------------------

EVIL_NAMES = [b"../escape.txt", b"../../escape.txt", b"/tmp/gfpipe-escape.txt", b"sub/../../escape.txt",
              b"..\\escape.txt", b"C:\\escape.txt", b".bashrc"]


@case("attack/fs/literal-name-default-action", needs=("openssl",), security=True,
      ref="gpg --use-embedded-filename; CVE-2006-6169 class")
def _(ctx):
    """gfpipe's default action on msg.gpg writes msg, whatever name the
    literal packet carries."""
    work = ctx.tmp / "work" / "deeper"
    work.mkdir(parents=True)
    for i, name in enumerate(EVIL_NAMES):
        inner = pgp.encode(pgp.LIT, pgp.literal(DATA, b"b", name))
        m = work / f"m{i}.gpg"
        m.write_bytes(craft.symmetric_message(PW, inner))
        r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), m.name, cwd=work)
        check(r.rc == 0, f"{name!r}: {r.describe()}")
        check((work / f"m{i}").read_bytes() == DATA, f"{name!r}: not written to m{i}")
        stray = [p for p in (ctx.tmp / "work", ctx.tmp, work) for p in p.iterdir()
                 if "escape" in p.name or p.name == ".bashrc"]
        check(not stray, f"{name!r}: a file appeared at the embedded name: {stray}")
        check(not os.path.exists("/tmp/gfpipe-escape.txt"), "wrote /tmp/gfpipe-escape.txt")
    r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), "--use-embedded-filename", "m0.gpg",
                    cwd=work, check=False)
    check(r.rc == 2 and not (ctx.tmp / "work" / "escape.txt").exists(),
          f"--use-embedded-filename: {r.describe()}")


@case("attack/fs/failed-decrypt-keeps-output", needs=("openssl",), security=True,
      ref="gpg --yes semantics; partial plaintext")
def _(ctx):
    """A message that fails at its end does not replace an existing output
    file, with or without --yes, and leaves no temporary file."""
    plain = b"x" * (1 << 20)
    bad = ctx.write("bad.gpg", craft.symmetric_message(PW, _lit(plain), mdc="bad"))
    good = ctx.write("good.gpg", craft.symmetric_message(PW, _lit(plain)))
    d = ctx.tmp / "outdir"
    d.mkdir()
    out = d / "out.txt"
    out.write_bytes(b"precious\n")
    for yes in ([], ["--yes"]):
        r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), *yes, "-o", out, "-d", bad)
        check(r.rc == 2 and out.read_bytes() == b"precious\n", f"{yes}: output replaced; {r.describe()}")
    r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), "-o", out, "-d", good)
    check(r.rc == 2 and out.read_bytes() == b"precious\n",
          f"an existing file replaced without --yes; {r.describe()}")
    r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), "--yes", "-o", out, "-d", good)
    check(r.rc == 0 and out.read_bytes() == plain, f"--yes did not replace the file; {r.describe()}")
    check(sorted(p.name for p in d.iterdir()) == ["out.txt"], f"left in the directory: {list(d.iterdir())}")


@case("attack/fs/output-symlink-not-followed-on-failure", posix=True, needs=("openssl",),
      security=True, ref="symlink races on output")
def _(ctx):
    """-o naming a symlink to a file elsewhere: a failed decryption leaves
    the target alone."""
    target = ctx.tmp / "target.txt"
    target.write_bytes(b"precious\n")
    link = ctx.tmp / "link.txt"
    link.symlink_to(target)
    bad = ctx.write("bad.gpg", craft.symmetric_message(PW, _lit(DATA), mdc="bad"))
    r = ctx.gfp.run("--batch", "--passphrase", PW.decode(), "--yes", "-o", link, "-d", bad)
    check(r.rc == 2 and target.read_bytes() == b"precious\n", f"target changed; {r.describe()}")
