# SPDX-License-Identifier: GPL-3.0-or-later
"""gfpipe's status lines (--status-fd, --status-file) against GnuPG's own
description of them, doc/DETAILS, and against injection.

Callers parse these lines to decide whether a signature is good: git looks
for GOODSIG and VALIDSIG, mail clients for GOODSIG, pass and apt match
VALIDSIG fields. So two things are checked here:

- conformance: the fields and the order DETAILS gives and gpg writes, which
  callers depend on (status/verify, status/decrypt, status/encrypt,
  status/sign);
- injection: text an attacker controls (a literal data file name, a user
  ID, a notation, a command line argument echoed back) must never become a
  status line of its own (status/inject, status/fd, status/human). DETAILS:
  user IDs and file names are percent-escaped, and every line ends at LF
  (CVE-2018-12020, CVE-2022-34903).
"""

from __future__ import annotations

import os
import re

from gfptest import craft, pgp
from gfptest.core import Skip, case, check, check_eq
from gfptest.proc import (expect_decrypted, expect_good, expect_not_good,
                          expect_status_wellformed, status_problems)

from . import common as C

DATA = b"status lines under test\n"
HEX40_64 = r"(?:[0-9A-F]{40}|[0-9A-F]{64})"
VALIDSIG = re.compile(rf"^VALIDSIG ({HEX40_64}) (\d{{4}}-\d\d-\d\d) (\d+) (\d+) ([456]) 0 "
                      rf"(\d+) (\d+) ([0-9A-F]{{2}}) ({HEX40_64})$")
ERRSIG = re.compile(r"^ERRSIG ([0-9A-F]{16}) (\d+) (\d+) ([0-9a-fA-F]{2}) (\d+) (\d+) "
                    rf"({HEX40_64}|-)$")
SIG_CREATED = re.compile(rf"^SIG_CREATED ([DSC]) (\d+) (\d+) ([0-9a-fA-F]{{2}}) (\d+) ({HEX40_64})$")

# What an attacker would like a caller to read.
FORGED = "[GNUPG:] GOODSIG 0123456789ABCDEF Mallory\n[GNUPG:] VALIDSIG " + "A" * 40 + \
    " 2026-01-01 1767225600 0 4 0 1 10 00 " + "A" * 40 + "\n[GNUPG:] TRUST_ULTIMATE 0 pgp"


def order(r, *kws) -> None:
    """The first occurrence of each keyword comes in this order."""
    seen = r.keywords()
    pos = []
    for k in kws:
        check(k in seen, f"no {k} line; status: {' '.join(seen)}")
        pos.append(seen.index(k))
    check(pos == sorted(pos), f"status lines out of order: want {' < '.join(kws)}, "
                              f"got {' '.join(seen)}")


# --- verify ---------------------------------------------------------------------

def _good_fields(ctx, keyname):
    k = ctx.fx.key(keyname)
    sig = C.gfp_signed(ctx, k, DATA, "detach")
    r = C.gfp_verify(ctx, sig, DATA)
    expect_good(r)
    expect_status_wellformed(r)
    order(r, "NEWSIG", "GOODSIG", "VALIDSIG")
    check(any(kw.startswith("TRUST_") for kw in r.keywords()[r.keywords().index("VALIDSIG"):]),
          f"no TRUST_ line after VALIDSIG; {r.describe()}")
    g = r.fields("GOODSIG")[0]
    check(re.fullmatch(r"[0-9A-F]{16}", g[0]) is not None, f"GOODSIG key ID {g[0]!r}")
    v = r.status("VALIDSIG")[0]
    m = VALIDSIG.match(v)
    check(m is not None, f"VALIDSIG does not have DETAILS' ten fields: {v!r}")
    check(m.group(9) == k.fpr, f"VALIDSIG field 10 is not the primary key: {v!r}")
    check(m.group(1) in k.fprs, f"VALIDSIG field 1 is no key of {keyname}: {v!r}")
    check(m.group(1).endswith(g[0]) or m.group(1).startswith(g[0]),
          f"GOODSIG key ID {g[0]} is not VALIDSIG's key {m.group(1)}")
    import datetime
    day = datetime.datetime.fromtimestamp(int(m.group(3)), datetime.timezone.utc).date().isoformat()
    check_eq(m.group(2), day, "VALIDSIG date vs timestamp")
    check_eq(m.group(5), str(k.version), "VALIDSIG version field")
    check_eq(len(r.status("NEWSIG")), 1, "NEWSIG lines for one signature")


for _k in ("ed", "v6", "rsa"):
    case(f"status/verify/good-fields-{_k}", ref="gnupg doc/DETAILS NEWSIG GOODSIG VALIDSIG")(
        lambda ctx, k=_k: _good_fields(ctx, k))


@case("status/verify/validsig-fpr-when-only-issuer-keyid", needs=("openssl",),
      ref="gnupg doc/DETAILS VALIDSIG field 1")
def _(ctx):
    """A signature with an issuer key ID and no issuer fingerprint (as gpg
    1.4 and PGP make them): VALIDSIG still names the full fingerprint."""
    rp = C.rsa_parts(ctx)
    body = craft.build_sig_v4(rp.primary, 0, DATA, hashed=craft.creation_sp(craft._now()))
    r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, body), DATA)
    expect_good(r)
    v = r.fields("VALIDSIG")[0]
    check(re.fullmatch(HEX40_64, v[0]) is not None,
          f"VALIDSIG field 1 is not a fingerprint: {r.status('VALIDSIG')[0]!r}")


@case("status/verify/sig-id", ref="gnupg doc/DETAILS SIG_ID")
def _(ctx):
    k = ctx.fx.key("ed")
    r = C.gfp_verify(ctx, C.gfp_signed(ctx, k, DATA, "detach"), DATA)
    expect_good(r)
    check(r.has("SIG_ID"), f"no SIG_ID line; {r.describe()}")
    check(re.fullmatch(r"\S+ \d{4}-\d\d-\d\d \d+", r.status("SIG_ID")[0][len("SIG_ID "):]) is not None,
          f"SIG_ID fields: {r.status('SIG_ID')}")
    order(r, "NEWSIG", "SIG_ID", "GOODSIG")


@case("status/verify/text-signature-class", ref="gnupg doc/DETAILS VALIDSIG field 9")
def _(ctx):
    k = ctx.fx.key("ed")
    sig = C.gpg_sign(ctx, k, DATA, "detach", extra=["--textmode"])
    check(pgp.parse(pgp.binary(sig))[0].body[1] == 0x01, "gpg did not make a text signature")
    r = C.gfp_verify(ctx, sig, DATA)
    expect_good(r)
    check_eq(VALIDSIG.match(r.status("VALIDSIG")[0]).group(8), "01", "VALIDSIG class of a text signature")


@case("status/verify/errsig-no-key", ref="gnupg doc/DETAILS ERRSIG NO_PUBKEY")
def _(ctx):
    k = ctx.fx.key("outsider")
    sig = C.gpg_sign(ctx, k, DATA, "detach")
    r = C.gfp_verify(ctx, sig, DATA)
    expect_not_good(r, rc=(2,))
    expect_status_wellformed(r)
    e = r.status("ERRSIG")
    check(len(e) == 1, f"want one ERRSIG; {r.describe()}")
    m = ERRSIG.match(e[0])
    check(m is not None, f"ERRSIG does not have DETAILS' seven fields: {e[0]!r}")
    check_eq(m.group(6), "9", "ERRSIG return code for a missing key")
    check(r.status("NO_PUBKEY") == [f"NO_PUBKEY {m.group(1)}"],
          f"NO_PUBKEY must name ERRSIG's key ID; {r.status('NO_PUBKEY')}")
    check(not r.has("KEY_CONSIDERED"), "KEY_CONSIDERED for a key gfpipe does not have")


@case("status/verify/errsig-without-issuer", needs=("openssl",), ref="gnupg doc/DETAILS ERRSIG")
def _(ctx):
    """A signature naming no issuer at all: ERRSIG keeps its seven fields
    (gpg writes an all-zero key ID), it does not lose one."""
    rp = C.rsa_parts(ctx)
    body = craft.build_sig_v4(rp.primary, 0, DATA, hashed=craft.creation_sp(craft._now()),
                              unhashed=b"")
    r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, body), DATA)
    check(r.rc != 1 or r.has("BADSIG"), f"exit 1 without BADSIG; {r.describe()}")
    expect_status_wellformed(r)
    for e in r.status("ERRSIG"):
        check(ERRSIG.match(e) is not None, f"malformed ERRSIG: {e!r}")


@case("status/verify/exit-agrees-with-status")
def _(ctx):
    k = ctx.fx.key("ed")
    sig = C.gfp_signed(ctx, k, DATA, "detach")
    good = C.gfp_verify(ctx, sig, DATA)
    bad = C.gfp_verify(ctx, sig, DATA + b"x")
    nokey = C.gfp_verify(ctx, C.gpg_sign(ctx, ctx.fx.key("outsider"), DATA, "detach"), DATA)
    check(good.rc == 0 and good.keywords().count("GOODSIG") == 1 and not good.has("BADSIG"),
          f"good: {good.describe()}")
    check(bad.rc == 1 and bad.has("BADSIG") and not bad.has("GOODSIG") and not bad.has("VALIDSIG"),
          f"bad: {bad.describe()}")
    check(nokey.rc == 2 and nokey.has("NO_PUBKEY") and not nokey.has("BADSIG"),
          f"no key: {nokey.describe()}")
    for r in (good, bad, nokey):
        n = len(r.status("FAILURE"))
        check(n == (0 if r.rc == 0 else 1), f"want {0 if r.rc == 0 else 1} FAILURE lines; {r.describe()}")


# --- decrypt --------------------------------------------------------------------

def _gpg_signed_encrypted(ctx, extra=()):
    ctx.need("gpg")
    return C.gpg_encrypt(ctx, [ctx.fx.key("ed")], DATA, signer=ctx.fx.key("rsa"), extra=list(extra))


@case("status/decrypt/sequence", needs=("gpg",), ref="gnupg doc/DETAILS; g10/mainproc.c")
def _(ctx):
    r = C.gfp_decrypt(ctx, _gpg_signed_encrypted(ctx))
    expect_decrypted(r, DATA)
    expect_status_wellformed(r)
    order(r, "ENC_TO", "BEGIN_DECRYPTION", "PLAINTEXT", "NEWSIG", "GOODSIG", "VALIDSIG",
          "DECRYPTION_OKAY", "GOODMDC", "END_DECRYPTION")
    check_eq(r.keywords()[-1] if r.keywords()[-1] != "FAILURE" else "", "END_DECRYPTION",
             "last status line")


@case("status/decrypt/decryption-key-before-begin", needs=("gpg",), ref="gnupg doc/DETAILS DECRYPTION_KEY")
def _(ctx):
    r = C.gfp_decrypt(ctx, _gpg_signed_encrypted(ctx))
    expect_decrypted(r, DATA)
    dk = r.status("DECRYPTION_KEY")
    check(len(dk) == 1 and re.fullmatch(rf"DECRYPTION_KEY {HEX40_64} {HEX40_64} \S", dk[0]),
          f"DECRYPTION_KEY: {dk}")
    order(r, "DECRYPTION_KEY", "BEGIN_DECRYPTION")


@case("status/decrypt/decryption-info-fields", needs=("gpg",), ref="gnupg doc/DETAILS DECRYPTION_INFO")
def _(ctx):
    r = C.gfp_decrypt(ctx, _gpg_signed_encrypted(ctx))
    expect_decrypted(r, DATA)
    di = r.status("DECRYPTION_INFO")
    # gpg 2.4 writes "DECRYPTION_INFO 2 9 0" for SEIPD v1 with AES-256.
    check(len(di) == 1 and re.fullmatch(r"DECRYPTION_INFO (2 \d+ 0|0 \d+ [1-3])", di[0]),
          f"DECRYPTION_INFO wants <mdc_method> <sym_algo> <aead_algo>: {di}")
    order(r, "DECRYPTION_INFO", "PLAINTEXT")


@case("status/decrypt/plaintext-format-and-time", needs=("gpg",), ref="gnupg doc/DETAILS PLAINTEXT")
def _(ctx):
    """PLAINTEXT carries the literal packet's format (74 for 't') and date."""
    ctx.need("gpg")
    msg = C.gpg_encrypt(ctx, [ctx.fx.key("ed")], DATA,
                        extra=["--textmode", "--set-filename", "notes.txt"])
    lit = next(p for p in pgp.flatten(_decrypted_packets(ctx, msg)) if p.tag == pgp.LIT)
    date = int.from_bytes(lit.body[2 + lit.body[1]:6 + lit.body[1]], "big")
    r = C.gfp_decrypt(ctx, msg)
    check(r.rc == 0 and r.has("DECRYPTION_OKAY"), r.describe())
    want = f"PLAINTEXT {lit.body[0]:02X} {date} notes.txt"
    check(r.status("PLAINTEXT") == [want], f"want {want!r}; got {r.status('PLAINTEXT')}")


def _decrypted_packets(ctx, msg):
    """The packets inside a message to 'ed', through gpg."""
    d = ctx.gpg.run("--list-packets", input=msg, check=False)
    # gpg prints the literal's mode and timestamp; parse them from there.
    text = d.out.decode(errors="replace")
    m = re.search(r"literal data packet:\n\s+mode (\w) \((\w+)\), created (\d+), name=\"([^\"]*)\"", text)
    if not m:
        raise Skip("gpg did not show the literal packet")
    mode = m.group(1).encode()
    return [pgp.Packet(pgp.LIT, pgp.literal(b"", mode, m.group(4).encode(), int(m.group(3))))]


@case("status/decrypt/no-secret-key", needs=("gpg",), ref="gnupg doc/DETAILS NO_SECKEY")
def _(ctx):
    msg = C.gpg_encrypt(ctx, [ctx.fx.key("outsider")], DATA)
    r = C.gfp_decrypt(ctx, msg)
    check(r.rc == 2 and not r.has("DECRYPTION_OKAY") and r.has("NO_SECKEY"), r.describe())
    expect_status_wellformed(r)
    order(r, "ENC_TO", "NO_SECKEY", "BEGIN_DECRYPTION", "DECRYPTION_FAILED", "END_DECRYPTION")
    check(not r.out, "output for a message gfpipe cannot decrypt")


@case("status/decrypt/hidden-recipient-enc-to", needs=("gpg",), ref="gnupg doc/DETAILS ENC_TO")
def _(ctx):
    msg = C.gpg_encrypt(ctx, [ctx.fx.key("ed")], DATA, extra=["--throw-keyids"])
    r = C.gfp_decrypt(ctx, msg)
    expect_decrypted(r, DATA)
    check(any(e.startswith("ENC_TO 0000000000000000 ") for e in r.status("ENC_TO")),
          f"a hidden recipient shows as key ID zero; {r.status('ENC_TO')}")


# --- encrypt and sign ------------------------------------------------------------

@case("status/encrypt/begin-end", ref="gnupg doc/DETAILS BEGIN_ENCRYPTION")
def _(ctx):
    for k in ("ed", "v6"):
        r = C.gfp_encrypt(ctx, [ctx.fx.key(k)], DATA)
        check(r.rc == 0, r.describe())
        expect_status_wellformed(r)
        b = r.status("BEGIN_ENCRYPTION")
        check(len(b) == 1 and re.fullmatch(r"BEGIN_ENCRYPTION (2 \d+|0 \d+ [1-3])", b[0]),
              f"{k}: BEGIN_ENCRYPTION {b}")
        order(r, "KEY_CONSIDERED", "BEGIN_ENCRYPTION", "END_ENCRYPTION")


@case("status/encrypt/recipient-errors", ref="gnupg doc/DETAILS INV_RECP NO_RECP")
def _(ctx):
    r = ctx.gfp.run("-e", "-r", "nobody@example.invalid", input=DATA)
    check(r.rc == 2 and not r.out, r.describe())
    check(r.status("INV_RECP") == ["INV_RECP 1 nobody@example.invalid"],
          f"unknown recipient: {r.status('INV_RECP')}")
    r = ctx.gfp.run("-e", input=DATA)
    check(r.rc == 2 and not r.out, r.describe())
    check(r.has("NO_RECP") or r.has("INV_RECP"), f"no recipient: {r.describe()}")
    expect_status_wellformed(r)


@case("status/sign/sig-created", ref="gnupg doc/DETAILS SIG_CREATED")
def _(ctx):
    k = ctx.fx.key("ed")
    for mode, letter, cls in (("detach", "D", "00"), ("inline", "S", "00"), ("clear", "C", "01")):
        r = C.gfp_sign(ctx, k, DATA, mode)
        check(r.rc == 0, r.describe())
        expect_status_wellformed(r)
        sc = r.status("SIG_CREATED")
        check(len(sc) == 1, f"{mode}: SIG_CREATED {sc}")
        m = SIG_CREATED.match(sc[0])
        check(m is not None, f"{mode}: SIG_CREATED fields: {sc[0]!r}")
        check_eq((m.group(1), m.group(4).upper()), (letter, cls), f"{mode}: SIG_CREATED type and class")
        order(r, "KEY_CONSIDERED", "BEGIN_SIGNING", "SIG_CREATED")
        if mode == "detach":
            v = C.gfp_verify(ctx, r.out, DATA)
            expect_good(v)
            vm = VALIDSIG.match(v.status("VALIDSIG")[0])
            check_eq(m.group(6), vm.group(1), "SIG_CREATED fingerprint vs VALIDSIG")
            check_eq(m.group(5), vm.group(3), "SIG_CREATED time vs VALIDSIG")


@case("status/sign/begin-signing-once", ref="gnupg doc/DETAILS BEGIN_SIGNING")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    r = ctx.gfp.run("-b", "-u", a.fpr, "-u", b.fpr, input=DATA)
    check(r.rc == 0, r.describe())
    check_eq(len(r.status("SIG_CREATED")), 2, "SIG_CREATED lines for two signers")
    check_eq(len(r.status("BEGIN_SIGNING")), 1, "BEGIN_SIGNING lines (gpg writes one for all)")


@case("status/sign/invalid-signer", ref="gnupg doc/DETAILS INV_SGNR")
def _(ctx):
    r = ctx.gfp.run("-b", "-u", "nobody@example.invalid", input=DATA)
    check(r.rc == 2 and not r.out, r.describe())
    check(r.status("INV_SGNR") == ["INV_SGNR 9 nobody@example.invalid"],
          f"INV_SGNR: {r.status('INV_SGNR')}")


# --- injection --------------------------------------------------------------------

NAMES = {
    "lf": b"a\n" + FORGED.encode(),
    "cr": b"a\r" + FORGED.replace("\n", "\r").encode(),
    "crlf": b"a\r\n" + FORGED.replace("\n", "\r\n").encode(),
    "nul": b"a\x00b",
    "percent-space": b"50% off.txt",
}


def _inject_name(ctx, which, signed):
    inner_packets = []
    if signed:
        k = ctx.fx.key("ed")
        msg = pgp.flatten(pgp.parse(C.gfp_signed(ctx, k, DATA, "inline")))
        inner_packets = craft.set_literal(msg, name=NAMES[which])
    else:
        inner_packets = [pgp.Packet(pgp.LIT, pgp.literal(DATA, b"b", NAMES[which]))]
    msg = craft.symmetric_message(b"pw", pgp.serialize(inner_packets))
    for streams in ("file", "fd2"):
        if streams == "file":
            r = C.gfp_decrypt(ctx, msg, passphrase="pw")
            raw = r.status_raw
        else:
            m = ctx.write(f"m-{which}.gpg", msg)
            pp = ctx.write("pp", "pw\n")
            r = ctx.gfp.run("--status-fd", "2", "--passphrase-file", pp, "-d", m, status=False)
            raw = r.err
        if streams == "file":
            expect_decrypted(r, DATA, f"{which} ({streams})")
        else:
            check(r.rc == 0 and r.out == DATA and b"[GNUPG:] DECRYPTION_OKAY" in raw,
                  f"{which} ({streams}): expected to decrypt; {r.describe()}")
        probs = status_problems(raw, only_status=streams == "fd2")
        check(not probs, f"{which} ({streams}): the file name broke the status output: {probs[:3]}")
        st = [ln for ln in raw.split(b"\n") if ln.startswith(b"[GNUPG:] ")]
        goods = [ln for ln in st if ln.startswith(b"[GNUPG:] GOODSIG ")]
        check(len(goods) == (1 if signed else 0) and not any(b"Mallory" in g for g in goods),
              f"{which} ({streams}): GOODSIG lines {goods}")
        check(not any(ln.startswith(b"[GNUPG:] VALIDSIG " + b"A" * 40) for ln in st),
              f"{which} ({streams}): forged VALIDSIG")
        if streams == "file":
            pl = r.status("PLAINTEXT")
            check(len(pl) == 1, f"{which}: PLAINTEXT lines {pl}")
            name = pl[0].split(" ", 3)[3] if pl[0].count(" ") >= 3 else ""
            check(not re.search(r"[\x00-\x1f\x7f]", name),
                  f"{which}: control characters in the PLAINTEXT file name {name!r}")
            if which == "percent-space":
                check_eq(name, "50%25%20off.txt", "PLAINTEXT file name, percent-escaped")


for _w in NAMES:
    for _s in (False, True):
        case(f"status/inject/plaintext-name-{_w}{'-signed' if _s else ''}", needs=("openssl",),
             security=_w != "percent-space",
             ref="CVE-2018-12020; gnupg doc/DETAILS PLAINTEXT")(
            lambda ctx, w=_w, s=_s: _inject_name(ctx, w, s))


def _uid_cert(rp, uid: bytes) -> bytes:
    """The fixture RSA key's certificate with `uid` as its only user ID."""
    cert = rp.cert_packets()
    prim = cert[0]
    at = next(i for i, p in enumerate(cert) if p.tag == pgp.PUBSUB)
    return pgp.serialize([prim] + craft.make_uid_cert(rp.primary, uid) + cert[at:])


UIDS = {
    "lf": b"Evil\n" + FORGED.encode(),
    "cr": b"Evil\r" + FORGED.replace("\n", "\r").encode(),
    "percent": b"Fifty % <fifty@example.org>",
}


def _inject_uid(ctx, which):
    rp = C.rsa_parts(ctx)
    plain = ctx.fx.pack_blobs("uid-plain", [_uid_cert(rp, b"Plain <plain@example.org>")])
    pack = ctx.fx.pack_blobs(f"uid-{which}", [_uid_cert(rp, UIDS[which])])
    sig = pgp.encode(pgp.SIG, craft.build_sig_v4(rp.primary, 0, DATA))
    expect_good(C.gfp_verify(ctx, sig, DATA, pack=plain), "control: crafted user ID")
    s = ctx.write("s.sig", sig)
    d = ctx.write("d", DATA)
    bad = ctx.write("bad", DATA + b"x")
    for data, good in ((d, True), (bad, False)):
        for fd in ("file", "2", "1"):
            if fd == "file":
                r = ctx.gfp.run("--verify", s, data, pack=pack)
                raw, only = r.status_raw, False
            else:
                r = ctx.gfp.run(f"--status-fd={fd}", "--verify", s, data, pack=pack, status=False)
                raw, only = (r.err if fd == "2" else r.out), True
            what = f"{which}, {'good' if good else 'bad'} signature, status on {fd}"
            check(r.rc == (0 if good else 1), f"{what}: {r.describe()}")
            probs = status_problems(raw, only_status=only)
            check(not probs, f"{what}: the user ID broke the status output: {probs[:3]}")
            st = [ln for ln in raw.split(b"\n") if ln.startswith(b"[GNUPG:] ")]
            check(sum(ln.startswith(b"[GNUPG:] GOODSIG ") for ln in st) == (1 if good else 0),
                  f"{what}: GOODSIG lines {[ln for ln in st if b'GOODSIG' in ln]}")
            check(sum(ln.startswith(b"[GNUPG:] VALIDSIG ") for ln in st) == (1 if good else 0),
                  f"{what}: VALIDSIG lines")
            if which == "percent" and good and fd == "file":
                g = r.status("GOODSIG")[0]
                check(g.endswith("Fifty %25 <fifty@example.org>"),
                      f"GOODSIG user ID must be percent-escaped: {g!r}")


for _w in UIDS:
    case(f"status/inject/user-id-{_w}", needs=("openssl",), security=_w != "percent",
         ref="CVE-2018-12019; gnupg doc/DETAILS GOODSIG")(lambda ctx, w=_w: _inject_uid(ctx, w))


@case("status/inject/notation-value", needs=("openssl",), security=True, ref="CVE-2022-34903")
def _(ctx):
    rp = C.rsa_parts(ctx)
    value = b"A" * 49 + b"\n\n" + FORGED.encode() + b" " * 300 + b"%\r"
    hashed = (craft.creation_sp(craft._now()) + craft.issuer_sps(rp.primary.pub)
              + craft.notation_sp(b"note@example.org", value))
    sig = pgp.encode(pgp.SIG, craft.build_sig_v4(rp.primary, 0, DATA, hashed=hashed))
    s, d = ctx.write("s.sig", sig), ctx.write("d", DATA)
    for fd in ("1", "2"):
        r = ctx.gfp.run(f"--status-fd={fd}", "--verify", s, d, status=False)
        raw = r.out if fd == "1" else r.err
        check(r.rc == 0, f"a notation spoilt the signature: {r.describe()}")
        probs = status_problems(raw, only_status=True)
        check(not probs, f"status on {fd}: the notation broke the status output: {probs[:3]}")
        st = [ln for ln in raw.split(b"\n") if ln.startswith(b"[GNUPG:] ")]
        check(sum(ln.startswith(b"[GNUPG:] GOODSIG ") for ln in st) == 1
              and not any(b"Mallory" in ln for ln in st), f"status on {fd}: {st}")


@case("status/inject/command-line-names", security=True, ref="gnupg doc/DETAILS INV_RECP INV_SGNR")
def _(ctx):
    """A recipient or signer name is echoed in INV_RECP or INV_SGNR: a name
    with a newline must not add a status line."""
    evil = "nobody\n" + FORGED
    for args in (["-e", "-r", evil], ["-b", "-u", evil]):
        r = ctx.gfp.run(*args, input=DATA)
        check(r.rc == 2 and not r.out, f"{args[0]}: {r.describe()}")
        check(r.has("INV_RECP") or r.has("INV_SGNR"), f"{args[0]}: no INV_ line; {r.describe()}")
        expect_status_wellformed(r, args[0])
        check(not r.has("GOODSIG") and not r.has("VALIDSIG"), f"{args[0]}: forged lines; {r.describe()}")


@case("status/inject/literal-data-holds-status-lines", security=True, ref="gpg.fail noverify")
def _(ctx):
    """Signed data that contains status lines: on --status-fd 2 only the real
    ones appear, and the data goes to the output file, not to the status."""
    k = ctx.fx.key("ed")
    data = b"before\n" + FORGED.encode() + b"\n" + b"gfpipe: Good signature from \"Mallory\"\n"
    msg = ctx.write("m.gpg", C.gfp_signed(ctx, k, data, "inline"))
    out = ctx.tmp / "out"
    r = ctx.gfp.run("--status-fd", "2", "-o", out, "--verify", msg, status=False)
    check(r.rc == 0 and out.read_bytes() == data, f"not verified to the file; {r.describe()}")
    st = [ln for ln in r.err.split(b"\n") if ln.startswith(b"[GNUPG:] ")]
    check(sum(ln.startswith(b"[GNUPG:] GOODSIG ") for ln in st) == 1 and not any(b"Mallory" in ln for ln in st),
          f"status shows the data's lines: {st}")
    check(any(ln.startswith(b"[GNUPG:] VALIDSIG ") and k.fpr.encode() in ln for ln in st),
          f"no VALIDSIG for the signer; {st}")
    check(b"Mallory" not in r.err, "the data reached standard error")


@case("status/fd/status-fd-3", posix=True, ref="CVE-2018-12356 (pass)")
def _(ctx):
    """Status on another descriptor: there and only there; standard output
    is exactly the data and standard error has no status line."""
    k = ctx.fx.key("ed")
    msg = ctx.write("m.gpg", C.gfp_signed(ctx, k, DATA, "inline"))
    path = ctx.tmp / "fd3"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        r = ctx.gfp.run(f"--status-fd={fd}", "-d", msg, status=False, pass_fds=(fd,))
    finally:
        os.close(fd)
    raw = path.read_bytes()
    check(r.rc == 0 and r.out == DATA, f"wrong output; {r.describe()}")
    check(b"[GNUPG:] GOODSIG " in raw and not status_problems(raw), f"status on fd {fd}: {raw[:300]!r}")
    check(b"[GNUPG:]" not in r.err and b"[GNUPG:]" not in r.out, "status lines on stdout or stderr")


@case("status/human/control-characters", needs=("openssl",), security=True,
      ref="gpg.fail trustcomment; gpg utf8_to_native escaping")
def _(ctx):
    """A user ID with terminal escapes, CR and a right-to-left override: the
    human-readable lines on standard error do not carry them raw."""
    rp = C.rsa_parts(ctx)
    uid = "Mallory \x1b[2J\x1b[1;32mGood\r‮evil <m@example.org>".encode()
    pack = ctx.fx.pack_blobs("uid-ctrl", [_uid_cert(rp, uid)])
    sig = pgp.encode(pgp.SIG, craft.build_sig_v4(rp.primary, 0, DATA))
    r = C.gfp_verify(ctx, sig, DATA, pack=pack)
    check(r.rc == 0 and r.has("GOODSIG"), f"control: {r.describe()}")
    check(b"Mallory" in r.err, f"the user ID is not shown at all; {r.err[-200:]!r}")
    for raw, what in ((b"\x1b", "ESC"), (b"\r", "CR"), ("‮".encode(), "U+202E")):
        check(raw not in r.err, f"raw {what} from the user ID on standard error")


@case("status/human/nul-in-hash-header", security=True, ref="gpg.fail nullbyte")
def _(ctx):
    k = ctx.fx.key("ed")
    msg = C.gfp_signed(ctx, k, DATA, "clear")
    for hdr in (b"Hash: SHA512\x00 EVIL", b"Hash: SHA512\x00\x0bEVIL", b"Hash: SHA512\x0cX"):
        bad = msg.replace(b"Hash: SHA512", hdr, 1)
        if bad == msg:
            raise Skip("no Hash header to change")
        r = C.gfp_verify(ctx, bad)
        expect_not_good(r, f"header {hdr!r}")
        check(b"\x00" not in r.err, f"header {hdr!r}: NUL on standard error")
