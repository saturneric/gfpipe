# SPDX-License-Identifier: GPL-3.0-or-later
"""Interoperability with GnuPG and Sequoia, in both directions.

Every key of the fixtures signs and encrypts with every tool that can use
it, over payloads chosen for their edges: empty, line endings, trailing
whitespace, dashes, bytes that are not UTF-8, and sizes around the partial
body length boundaries. What one implementation writes, the others must read
back to the same bytes.
"""

from __future__ import annotations

import re

from gfptest import pgp
from gfptest.core import Fail, Skip, add_case, case, check, check_eq
from gfptest.proc import (expect_decrypted, expect_good, expect_not_decrypted,
                          expect_not_good, expect_refused)

from . import common as C

TEXT = ["empty", "one-byte", "text-lf", "text-no-final-newline", "text-crlf", "text-bare-cr",
        "text-mixed-endings", "trailing-whitespace", "dash-lines", "utf8", "not-utf8"]
BINARY = ["nul-bytes", "random-500", "random-9000", "random-32000", "random-80000"]
BOUNDARY = ["random-511", "random-512", "random-513", "random-8191", "random-8192",
            "random-8193", "random-65535", "random-65536"]
QUICK = ["empty", "text-crlf", "trailing-whitespace", "dash-lines", "not-utf8", "random-9000"]


def payloads(ctx, clear: bool = False):
    names = QUICK if ctx.session.tier == "quick" else TEXT + BINARY + BOUNDARY
    if clear:
        # Non-UTF-8 text and bare CR line endings have cases of their own.
        names = [n for n in names if not n.startswith("random")
                 and n not in ("nul-bytes", "not-utf8", "text-bare-cr")]
    return [(n, C.payload(n)) for n in names]


def canonical(data: bytes) -> bytes:
    """Text as a cleartext signature covers it: CR LF or CR to LF, trailing
    spaces and tabs removed, no final line ending (RFC 9580 §7.1)."""
    text = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return b"\n".join(l.rstrip(b" \t") for l in text.split(b"\n")).rstrip(b"\n")


def same_content(got: bytes, want: bytes, clear: bool) -> bool:
    return canonical(got) == canonical(want) if clear else got == want


# --- gfpipe signs, everyone verifies ---------------------------------------------


def _gfp_signs(signer, mode, armor):
    def body(ctx):
        k = ctx.fx.key(signer)
        clear = mode == "clear"
        problems = []
        for name, data in payloads(ctx, clear):
            out = C.gfp_signed(ctx, k, data, mode, armor)
            # gfpipe reads its own signature back.
            r = C.gfp_verify(ctx, out, data if mode == "detach" else None)
            try:
                expect_good(r, f"gfpipe verifying its own {mode} signature over {name}")
            except Fail as e:
                problems.append(str(e))
                continue
            if mode != "detach" and not same_content(r.out, data, clear):
                problems.append(f"{name}: gfpipe's verified output differs: {r.out[:60]!r}")
            if k.gpg_public and ctx.tools.have("gpg"):
                g = C.gpg_verify(ctx, out, data if mode == "detach" else None)
                if not C.gpg_good(g, ""):
                    problems.append(f"{name}: gpg rejects it: {g.text()[-200:]}")
            if ctx.tools.have("sq"):
                if mode == "clear":
                    s = C.sq_cleartext_verify(ctx, k, out)
                else:
                    s = C.sq_verify(ctx, k, out, data if mode == "detach" else None)
                if not s.ok:
                    problems.append(f"{name}: sq rejects it: {s.text()[-200:]}")
                elif mode == "inline" and s.out != data:
                    problems.append(f"{name}: sq reads different data: {s.out[:60]!r}")
        check(not problems, "\n".join(problems[:8]))
    return body


# --- others sign, gfpipe verifies --------------------------------------------------


def _other_signs(tool, signer, mode, armor):
    def body(ctx):
        k = ctx.fx.key(signer)
        clear = mode == "clear"
        problems = []
        for name, data in payloads(ctx, clear):
            if tool == "gpg":
                out = C.gpg_sign(ctx, k, data, mode, armor)
            else:
                out = C.sq_sign(ctx, k, data, mode, armor)
            r = C.gfp_verify(ctx, out, data if mode == "detach" else None)
            try:
                expect_good(r, f"{tool} {mode} signature over {name}")
            except Fail as e:
                problems.append(str(e))
                continue
            if not any(fp in s for s in r.status("VALIDSIG") for fp in k.fprs):
                problems.append(f"{name}: VALIDSIG names no fingerprint of {signer}: {r.status('VALIDSIG')}")
            if mode != "detach" and not same_content(r.out, data, clear):
                problems.append(f"{name}: verified output differs: {r.out[:60]!r} vs {data[:60]!r}")
        check(not problems, "\n".join(problems[:8]))
    return body


SIGNERS_GFP = ["v6", "v6rsa", "sqv4", "ed", "rsa", "p256", "pw"]
SIGNERS_GPG = ["ed", "rsa", "p256", "pw", "sqv4"]
SIGNERS_SQ = ["v6", "v6rsa", "sqv4", "pubonly", "pubonly6", "ed", "rsa", "p256"]
MODES = [("inline", False), ("inline", True), ("detach", False), ("detach", True), ("clear", True)]

for _k in SIGNERS_GFP:
    for _m, _a in MODES:
        add_case(f"interop/sign/gfpipe-{_k}-{_m}{'-armor' if _a and _m != 'clear' else ''}",
                 _gfp_signs(_k, _m, _a), tier="quick" if _a or _m == "detach" else "full")
for _k in SIGNERS_GPG:
    for _m, _a in MODES:
        add_case(f"interop/sign/gpg-{_k}-{_m}{'-armor' if _a and _m != 'clear' else ''}",
                 _other_signs("gpg", _k, _m, _a), needs=("gpg",),
                 tier="quick" if _a or _m == "detach" else "full")
for _k in SIGNERS_SQ:
    for _m, _a in MODES:
        add_case(f"interop/sign/sq-{_k}-{_m}{'-armor' if _a and _m != 'clear' else ''}",
                 _other_signs("sq", _k, _m, _a), needs=("sq",),
                 tier="quick" if _a or _m == "detach" else "full")


@case("interop/sign/tampered-detached-data", security=True)
def _(ctx):
    data = b"the original data\n"
    for k in ctx.fx.signers():
        sig = C.gfp_signed(ctx, k, data, "detach")
        for changed in (b"the original data\n ", b"the original dat\n", b"The original data\n", b""):
            expect_not_good(C.gfp_verify(ctx, sig, changed), f"{k.name}: detached signature over changed data")


@case("interop/sign/tampered-inline-literal", security=True)
def _(ctx):
    data = b"pay 10 EUR to Alice\n"
    for k in ctx.fx.signers():
        ps = C.packets(C.gfp_signed(ctx, k, data, "inline"))
        lit = next(p for p in pgp.flatten(ps) if p.tag == pgp.LIT)
        lit.body = lit.body.replace(b"10 EUR", b"99 EUR")
        flat = [lit if p.tag == pgp.LIT else p for p in pgp.flatten(ps)]
        r = C.gfp_verify(ctx, pgp.serialize(flat))
        expect_not_good(r, f"{k.name}: inline message with the literal changed")
        check(b"99 EUR" not in r.out or r.rc != 0, "changed data released as verified")


@case("interop/sign/unknown-signer", security=True, needs=("gpg",))
def _(ctx):
    k = ctx.fx.key("outsider")
    data = b"signed by a key not in the package\n"
    for mode in ("inline", "detach", "clear"):
        sig = C.gpg_sign(ctx, k, data, mode, armor=True)
        r = C.gfp_verify(ctx, sig, data if mode == "detach" else None)
        expect_not_good(r, f"{mode} signature by a key not in the package")
        check(r.has("NO_PUBKEY") or r.has("ERRSIG"), f"no NO_PUBKEY/ERRSIG; {r.describe()}")
        check_eq(r.rc, 2, "exit code for a missing key (gpg: 2)")


@case("interop/sign/unknown-v6-signer", security=True, needs=("sq",))
def _(ctx):
    k = ctx.fx.key("outsider6")
    data = b"v6 key not in the package\n"
    sig = C.sq_sign(ctx, k, data, "detach")
    r = C.gfp_verify(ctx, sig, data)
    expect_not_good(r, "v6 signature by a key not in the package")
    check_eq(r.rc, 2, "exit code for a missing key")


@case("interop/sign/one-good-one-bad", security=True, needs=("gpg",))
def _(ctx):
    # Two detached signatures in one file: one good, one over other data.
    data = b"two signatures\n"
    good = pgp.binary(C.gpg_sign(ctx, ctx.fx.key("ed"), data, "detach"))
    bad = pgp.binary(C.gpg_sign(ctx, ctx.fx.key("rsa"), b"other data\n", "detach"))
    for both in (good + bad, bad + good):
        r = C.gfp_verify(ctx, both, data)
        check(r.has("BADSIG") and r.rc == 1, f"one bad signature must fail the whole run; {r.describe()}")


# --- encryption ------------------------------------------------------------------

ENC_PAYLOADS = ["empty", "text-crlf", "not-utf8", "random-513", "random-8192", "random-65536",
                "random-80000"]


def _enc_payloads(ctx):
    names = ENC_PAYLOADS[:3] + ["random-9000"] if ctx.session.tier == "quick" else ENC_PAYLOADS
    return [(n, C.payload(n)) for n in names]


def _gfp_encrypts(recipient, armor):
    def body(ctx):
        k = ctx.fx.key(recipient)
        problems = []
        for name, data in _enc_payloads(ctx):
            msg = C.gfp_encrypted(ctx, [k], data, armor=armor)
            if k.in_main == "secret":
                r = C.gfp_decrypt(ctx, msg, key=k)
                try:
                    expect_decrypted(r, data, f"gfpipe decrypting its own message ({name})")
                except Fail as e:
                    problems.append(str(e))
            seipd2 = any(p.tag == pgp.SEIPD and p.body[0] == 2 for p in C.packets(msg))
            if k.gpg_secret and ctx.tools.have("gpg") and not seipd2:
                g = C.gpg_decrypt(ctx, msg, k, check=False)
                if not g.ok or g.out != data:
                    problems.append(f"{name}: gpg cannot decrypt: {g.text()[-200:]}")
            if ctx.tools.have("sq") and not k.passphrase:
                s = C.sq_decrypt(ctx, k, msg)
                if not s.ok or s.out != data:
                    problems.append(f"{name}: sq cannot decrypt: {s.text()[-200:]}")
        check(not problems, "\n".join(problems[:8]))
    return body


def _other_encrypts(tool, recipient, extra=(), profile=None, signer=None):
    def body(ctx):
        k = ctx.fx.key(recipient)
        s = ctx.fx.key(signer) if signer else None
        problems = []
        for name, data in _enc_payloads(ctx):
            if tool == "gpg":
                msg = C.gpg_encrypt(ctx, [k], data, armor=True, signer=s, extra=extra)
            else:
                msg = C.sq_encrypt(ctx, [k], data, signer=s, profile=profile, extra=extra)
            r = C.gfp_decrypt(ctx, msg, key=k)
            try:
                expect_decrypted(r, data, f"{tool} message ({name})")
                if s is not None:
                    expect_good(r, f"signature inside the {tool} message ({name})")
            except Fail as e:
                problems.append(str(e))
        check(not problems, "\n".join(problems[:8]))
    return body


RECIPIENTS = ["v6", "v6rsa", "sqv4", "ed", "rsa", "p256", "pw", "pubonly", "pubonly6"]
for _k in RECIPIENTS:
    for _a in (False, True):
        add_case(f"interop/encrypt/gfpipe-to-{_k}{'-armor' if _a else ''}", _gfp_encrypts(_k, _a),
                 tier="quick" if _a else "full")

for _k in ["ed", "rsa", "p256", "pw", "sqv4"]:
    add_case(f"interop/encrypt/gpg-to-{_k}", _other_encrypts("gpg", _k), needs=("gpg",))
    add_case(f"interop/encrypt/gpg-to-{_k}-signed", _other_encrypts("gpg", _k, signer="ed"),
             needs=("gpg",))
for _k in ["v6", "v6rsa", "sqv4", "ed", "rsa", "p256"]:
    add_case(f"interop/encrypt/sq-to-{_k}", _other_encrypts("sq", _k), needs=("sq",))
    add_case(f"interop/encrypt/sq-to-{_k}-signed", _other_encrypts("sq", _k, signer="v6"),
             needs=("sq",))
for _k in ["sqv4", "ed"]:
    add_case(f"interop/encrypt/sq-to-{_k}-profile-rfc9580",
             _other_encrypts("sq", _k, profile="rfc9580"), needs=("sq",))

# gpg's algorithm choices, forced. Each must decrypt, or fail cleanly where
# RFC 9580 lets gfpipe refuse (it MAY decrypt TripleDES and CAST5).
GPG_VARIANTS = {
    "cipher-aes128": ["--cipher-algo", "AES"],
    "cipher-aes192": ["--cipher-algo", "AES192"],
    "cipher-aes256": ["--cipher-algo", "AES256"],
    "cipher-camellia128": ["--cipher-algo", "CAMELLIA128"],
    "cipher-camellia256": ["--cipher-algo", "CAMELLIA256"],
    "cipher-twofish": ["--cipher-algo", "TWOFISH"],
    "compress-none": ["--compress-algo", "none"],
    "compress-zip": ["--compress-algo", "zip"],
    "compress-zlib": ["--compress-algo", "zlib"],
    "compress-bzip2": ["--compress-algo", "bzip2"],
    "digest-sha256": ["--digest-algo", "SHA256"],
    "digest-sha384": ["--digest-algo", "SHA384"],
    "digest-sha512": ["--digest-algo", "SHA512"],
    "digest-sha224": ["--digest-algo", "SHA224"],
}
MAY_REFUSE = {
    "cipher-3des": ["--cipher-algo", "3DES"],
    "cipher-cast5": ["--cipher-algo", "CAST5"],
    "gpg-ocb-aead": ["--force-ocb"],
}


def _gpg_variant(opts, may_refuse):
    def body(ctx):
        k = ctx.fx.key("rsa")
        data = C.payload("random-9000") + b"\n" + C.payload("text-crlf")
        try:
            msg = C.gpg_encrypt(ctx, [k], data, signer=ctx.fx.key("rsa"), extra=["--force-mdc"] + list(opts)
                                if "--force-ocb" not in opts else list(opts))
        except Exception as e:
            raise Skip(f"gpg cannot: {str(e)[-120:]}")
        r = C.gfp_decrypt(ctx, msg)
        if may_refuse and r.rc != 0:
            expect_not_decrypted(r, f"gpg {' '.join(opts)}")
            check(not r.out, f"refused, but wrote {len(r.out)} bytes")
            ctx.note(f"refused: {r.err_text.strip().splitlines()[-1] if r.err else r.rc}")
            return
        expect_decrypted(r, data, f"gpg {' '.join(opts)}")
        expect_good(r, f"signature in gpg {' '.join(opts)}")
        if may_refuse:
            ctx.note("decrypted; RFC 9580 9.3 says a deprecation warning SHOULD be given" +
                     ("" if b"warn" in r.err.lower() or b"deprecat" in r.err.lower() else " (none seen)"))
    return body


for _n, _o in GPG_VARIANTS.items():
    add_case(f"interop/encrypt/gpg-{_n}", _gpg_variant(_o, False), needs=("gpg",))
for _n, _o in MAY_REFUSE.items():
    add_case(f"interop/encrypt/gpg-{_n}", _gpg_variant(_o, True), needs=("gpg",))


@case("interop/encrypt/multiple-recipients", needs=("gpg", "sq"))
def _(ctx):
    fx = ctx.fx
    group = [fx.key(n) for n in ("v6", "ed", "sqv4", "pubonly", "rsa")]
    data = b"one message, five readers\n" * 50
    msg = C.gfp_encrypted(ctx, group, data, armor=True)
    for k in group:
        if k.in_main == "secret":
            expect_decrypted(C.gfp_decrypt(ctx, msg, pack="main"),
                             data, f"gfpipe as {k.name}")
        seipd2 = any(p.tag == pgp.SEIPD and p.body[0] == 2 for p in C.packets(msg))
        if k.gpg_secret and not seipd2:
            g = C.gpg_decrypt(ctx, msg, k, check=False)
            check(g.ok and g.out == data, f"gpg as {k.name}: {g.text()[-200:]}")
        s = C.sq_decrypt(ctx, k, msg)
        check(s.ok and s.out == data, f"sq as {k.name}: {s.text()[-200:]}")


@case("interop/encrypt/recipient-not-in-package", security=True)
def _(ctx):
    for name in ("outsider", "outsider6"):
        r = C.gfp_encrypt(ctx, [ctx.fx.key(name)], b"secret")
        expect_refused(r, f"encrypting to {name}, which is not in the package")


@case("interop/encrypt/not-for-us", security=True, needs=("sq",))
def _(ctx):
    data = b"for someone else\n"
    msg = C.sq_encrypt(ctx, [ctx.fx.key("outsider6")], data)
    r = C.gfp_decrypt(ctx, msg)
    expect_not_decrypted(r, "a message for a key not in the package")
    check(data not in r.out, "plaintext of someone else's message")
    check(r.has("NO_SECKEY"), f"no NO_SECKEY status; {r.describe()}")


@case("interop/encrypt/public-only-recipient-cannot-decrypt", security=True, needs=("sq",))
def _(ctx):
    data = b"to pubonly\n"
    msg = C.sq_encrypt(ctx, [ctx.fx.key("pubonly")], data)
    r = C.gfp_decrypt(ctx, msg)
    expect_not_decrypted(r, "a message for a key whose secret is not in the package")


@case("interop/encrypt/hidden-recipient", needs=("gpg",))
def _(ctx):
    data = b"wildcard key ID\n"
    for name in ("ed", "rsa"):
        k = ctx.fx.key(name)
        msg = C.gpg_encrypt(ctx, [k], data, extra=["--throw-keyids"])
        ps = C.packets(msg)
        pk = next(p for p in ps if p.tag == pgp.PKESK)
        check(pk.body[1:9] == bytes(8), "gpg did not write a wildcard key ID")
        expect_decrypted(C.gfp_decrypt(ctx, msg), data, f"hidden recipient {name}")


@case("interop/encrypt/gfpipe-sign-and-encrypt", needs=("gpg", "sq"))
def _(ctx):
    data = b"signed and encrypted\n"
    for signer, rcpt in (("ed", "rsa"), ("v6", "v6"), ("rsa", "v6"), ("v6", "ed"), ("pw", "p256")):
        s, k = ctx.fx.key(signer), ctx.fx.key(rcpt)
        msg = C.gfp_encrypted(ctx, [k], data, signer=s)
        r = C.gfp_decrypt(ctx, msg)
        expect_decrypted(r, data, f"{signer} -> {rcpt}")
        expect_good(r, f"{signer} -> {rcpt}")
        seipd2 = any(p.tag == pgp.SEIPD and p.body[0] == 2 for p in C.packets(msg))
        if k.gpg_secret and s.gpg_public and not seipd2:
            g = C.gpg_decrypt(ctx, msg, k, check=False)
            check(g.ok and g.out == data and b"GOODSIG" in g.err, f"gpg {signer} -> {rcpt}: {g.text()[-300:]}")
        if not k.passphrase:
            q = C.sq_decrypt(ctx, k, msg, signer=s)
            check(q.ok and q.out == data and re.search(rb"\b1\W+authenticated signature", q.err),
                  f"sq {signer} -> {rcpt}: exit {q.rc}, out {q.out[:60]!r}: {q.text()[-300:]}")


# --- symmetric ---------------------------------------------------------------------

@case("interop/symmetric/gpg-to-gfpipe", needs=("gpg",))
def _(ctx):
    data = b"symmetric from gpg\n" * 30
    pp = "sym pass é"
    variants = [[], ["--s2k-mode", "1"], ["--s2k-digest-algo", "SHA512"],
                ["--cipher-algo", "AES256"], ["--compress-algo", "none"],
                ["--s2k-count", "65011712"]]
    problems = []
    for v in variants:
        msg = ctx.gpg.run(*v, "-c", input=data, passphrase=pp).out
        r = C.gfp_decrypt(ctx, msg, passphrase=pp)
        if r.rc != 0 or r.out != data:
            problems.append(f"gpg -c {' '.join(v)}: {r.describe()}")
    check(not problems, "\n".join(problems))


@case("interop/symmetric/gfpipe-to-gpg", needs=("gpg",))
def _(ctx):
    data = C.payload("random-80000")
    msg = C.gfp_symmetric(ctx, data, "to gpg", armor=True)
    ps = C.packets(msg)
    if next(p for p in ps if p.tag == pgp.SEIPD).body[0] == 2:
        raise Skip("gfpipe -c writes v2 SEIPD, which gpg 2.4 cannot read")
    g = ctx.gpg.run("-d", input=msg, passphrase="to gpg", check=False)
    check(g.ok and g.out == data, f"gpg cannot decrypt gfpipe -c: {g.text()[-300:]}")


@case("interop/symmetric/gfpipe-to-sq", needs=("sq",), ref="RFC 9580 3.7.2, 13.7")
def _(ctx):
    """What gfpipe -c writes (v6 SKESK, Argon2, SEIPD v2) opens in another
    RFC 9580 implementation."""
    data = C.payload("random-80000")
    msg = C.gfp_symmetric(ctx, data, "to sq", armor=True)
    # sq takes the whole file as the password, line end included.
    pw = ctx.write("sq-pw", "to sq")
    m = ctx.write("m.asc", msg)
    d = ctx.sq.run("decrypt", m, password_file=pw, check=False)
    check(d.ok and d.out == data, f"sq cannot decrypt gfpipe -c: {d.text()[-300:]}")


@case("interop/symmetric/passphrase-fd", posix=True)
def _(ctx):
    data = b"passphrase from a descriptor\n"
    msg = C.gfp_symmetric(ctx, data, "fd pass")
    m = ctx.write("m.gpg", msg)
    r = ctx.gfp.run("--passphrase-fd", "0", "-d", m, input=b"fd pass\n")
    expect_decrypted(r, data, "--passphrase-fd 0")
    import os
    rfd, wfd = os.pipe()
    os.write(wfd, b"fd pass\r\n")
    os.close(wfd)
    try:
        r = ctx.gfp.run("--passphrase-fd", str(rfd), "-d", m, pass_fds=(rfd,))
    finally:
        os.close(rfd)
    expect_decrypted(r, data, f"--passphrase-fd {rfd} with a CRLF line")


@case("interop/symmetric/wrong-passphrase", security=True)
def _(ctx):
    data = b"right passphrase only\n"
    msg = C.gfp_symmetric(ctx, data, "right")
    for wrong in ("wrong", "righ", "right ", "Right", ""):
        r = C.gfp_decrypt(ctx, msg, passphrase=wrong)
        expect_not_decrypted(r, f"passphrase {wrong!r}")
        check(data not in r.out, "plaintext released with a wrong passphrase")


@case("interop/sign/clear-not-utf8")
def _(ctx):
    # RFC 9580 wants UTF-8 text. gfpipe may refuse to clear-sign other bytes,
    # or to verify a gpg cleartext signature over them, but only cleanly:
    # never a wrong verdict, never altered output.
    data = C.payload("not-utf8")
    k = ctx.fx.key("ed")
    r = C.gfp_sign(ctx, k, data, "clear", armor=True)
    if r.rc == 0:
        v = C.gfp_verify(ctx, r.out)
        expect_good(v, "gfpipe's cleartext signature over non-UTF-8 text")
        check(canonical(v.out) == canonical(data), f"output differs: {v.out!r}")
    else:
        expect_refused(r, "clear-signing non-UTF-8 text")
        ctx.note("gfpipe refuses to clear-sign non-UTF-8 text")
    if ctx.tools.have("gpg"):
        msg = C.gpg_sign(ctx, k, data, "clear", armor=True)
        v = C.gfp_verify(ctx, msg)
        if v.rc == 0:
            expect_good(v, "gpg's cleartext signature over non-UTF-8 text")
            check(canonical(v.out) == canonical(data), f"output differs: {v.out!r}")
        else:
            check(not v.has("GOODSIG") and not v.has("BADSIG") and v.rc == 2,
                  f"a valid gpg signature over non-UTF-8 text must verify or be refused, not judged; {v.describe()}")
            ctx.note("gfpipe refuses gpg's cleartext signature over non-UTF-8 text")


@case("interop/sign/clear-bare-cr")
def _(ctx):
    # Bare CR is no line ending in RFC 9580's text model, and sq cannot
    # verify its own cleartext signature over it. gfpipe must at least agree
    # with itself and never report good over different text.
    data = C.payload("text-bare-cr")
    k = ctx.fx.key("v6")
    r = C.gfp_sign(ctx, k, data, "clear", armor=True)
    if r.rc != 0:
        expect_refused(r, "clear-signing text with bare CR")
        return
    v = C.gfp_verify(ctx, r.out)
    expect_good(v, "gfpipe's own cleartext signature over bare CR text")
