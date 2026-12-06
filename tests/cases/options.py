# SPDX-License-Identifier: GPL-3.0-or-later
"""gfpipe's command line beyond the basic operations: choosing signers and
recipients the ways gpg allows, --list-only, export, how options are
parsed, the gpg options it refuses, and the gpg options it accepts but
ignores, where ignoring must not weaken anything (--ignore-mdc-error,
--allow-weak-digest-algos, --ignore-time-conflict, --always-trust).
"""

from __future__ import annotations

import os

from gfptest import craft, pgp
from gfptest.core import Skip, add_case, case, check, check_eq
from gfptest.proc import expect_decrypted, expect_good, expect_not_decrypted, expect_not_good

from . import common as C

DATA = b"command line under test\n"


def _keyids(msg: bytes) -> list:
    """The recipient key IDs (or v6 fingerprints) of a message, as hex."""
    out = []
    for p in pgp.parse(pgp.binary(msg)):
        if p.tag != pgp.PKESK:
            continue
        b = p.body
        if b[0] == 3:
            out.append(b[1:9].hex().upper())
        else:
            out.append(b[3:2 + b[1]].hex().upper() if b[1] else "")
    return out


def _sig_issuers(sig: bytes) -> list:
    return [pgp.parse_sig(p.body) for p in pgp.flatten(pgp.parse(pgp.binary(sig))) if p.tag == pgp.SIG]


# --- signers ----------------------------------------------------------------------

@case("opt/sign/two-signers", ref="gpg -u A -u B")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    for flag in ("-b", "-s", "--clearsign"):
        r = ctx.gfp.run(flag, "-u", a.fpr, "-u", b.fpr, input=DATA)
        check(r.rc == 0, f"{flag}: {r.describe()}")
        v = C.gfp_verify(ctx, r.out, DATA if flag == "-b" else None)
        check(v.rc == 0 and len(v.status("GOODSIG")) == 2, f"{flag}: want two good signatures; {v.describe()}")
        g = C.gpg_verify(ctx, r.out, DATA if flag == "-b" else None)
        check(g.rc == 0 and g.out.count(b"[GNUPG:] GOODSIG") == 2, f"{flag}: gpg: {g.text()[-300:]}")


@case("opt/sign/same-signer-twice")
def _(ctx):
    a = ctx.fx.key("ed")
    r = ctx.gfp.run("-b", "-u", a.fpr, "-u", a.email, input=DATA)
    check(r.rc == 0, r.describe())
    check(len(_sig_issuers(r.out)) == 1, f"{len(_sig_issuers(r.out))} signatures by one key named twice")


@case("opt/sign/exact-subkey-with-bang", ref="gpg KEYID! syntax")
def _(ctx):
    """-u FPR! signs with exactly that (sub)key."""
    k = ctx.fx.key("v6")
    for fpr in k.fprs:
        r = ctx.gfp.run("-b", "-u", fpr + "!", input=DATA)
        if r.rc != 0:
            continue
        v = C.gfp_verify(ctx, r.out, DATA)
        expect_good(v)
        check_eq(v.fields("VALIDSIG")[0][0], fpr, "VALIDSIG key for -u FPR!")
        return
    raise C.Fail(f"no fingerprint of v6 works with '!': {k.fprs}")


@case("opt/sign/bang-on-encryption-subkey")
def _(ctx):
    k = ctx.fx.key("ed")
    enc = k.fprs[-1]
    r = ctx.gfp.run("-b", "-u", enc + "!", input=DATA)
    check(r.rc == 2 and not r.out, f"signed with an encryption subkey named with '!'; {r.describe()}")


@case("opt/sign/default-key")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    r = ctx.gfp.run("-b", "--default-key", a.fpr, input=DATA)
    check(r.rc == 0, r.describe())
    v = C.gfp_verify(ctx, r.out, DATA)
    check_eq(v.fields("VALIDSIG")[0][9], a.fpr, "signer from --default-key")
    r = ctx.gfp.run("-b", "--default-key", a.fpr, "-u", b.fpr, input=DATA)
    v = C.gfp_verify(ctx, r.out, DATA)
    check_eq([f[9] for f in v.fields("VALIDSIG")], [b.fpr], "-u wins over --default-key")


@case("opt/sign/several-secret-keys-need-u")
def _(ctx):
    r = ctx.gfp.run("-b", input=DATA)
    check(r.rc == 2 and not r.out, f"chose a signer among several; {r.describe()}")


@case("opt/sign/only-secret-key-is-default")
def _(ctx):
    r = ctx.gfp.run("-b", input=DATA, pack="v6only")
    check(r.rc == 0, f"the package's only secret key should sign; {r.describe()}")
    expect_good(C.gfp_verify(ctx, r.out, DATA))


@case("opt/sign/public-only-key")
def _(ctx):
    k = ctx.fx.key("pubonly")
    r = ctx.gfp.run("-b", "-u", k.fpr, input=DATA)
    check(r.rc == 2 and not r.out and r.has("INV_SGNR"), r.describe())


# --- recipients -----------------------------------------------------------------------

@case("opt/encrypt/hidden-recipient")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    for flag in ("-R", "--hidden-recipient"):
        r = ctx.gfp.run("-e", flag, a.fpr, "-r", b.fpr, input=DATA)
        check(r.rc == 0, f"{flag}: {r.describe()}")
        ids = _keyids(r.out)
        check(len(ids) == 2 and ids.count("0" * 16) == 1, f"{flag}: recipient IDs {ids}")
        expect_decrypted(C.gfp_decrypt(ctx, r.out), DATA, flag)


@case("opt/encrypt/throw-keyids")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("v6")
    r = ctx.gfp.run("-e", "--throw-keyids", "-r", a.fpr, "-r", b.fpr, input=DATA)
    check(r.rc == 0, r.describe())
    ids = _keyids(r.out)
    check(all(set(i) <= {"0"} for i in ids), f"key IDs left in: {ids}")
    expect_decrypted(C.gfp_decrypt(ctx, r.out), DATA, "--throw-keyids")
    r = ctx.gfp.run("-e", "--throw-keyids", "--no-throw-keyids", "-r", a.fpr, input=DATA)
    check(any(set(i) - {"0"} for i in _keyids(r.out)), "--no-throw-keyids did not undo it")


@case("opt/encrypt/encrypt-to")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    r = ctx.gfp.run("-e", "-r", a.fpr, "--encrypt-to", b.fpr, input=DATA)
    check(r.rc == 0 and len(_keyids(r.out)) == 2, f"--encrypt-to; {r.describe()}")
    r = ctx.gfp.run("-e", "-r", a.fpr, "--hidden-encrypt-to", b.fpr, input=DATA)
    ids = _keyids(r.out)
    check(r.rc == 0 and len(ids) == 2 and ids.count("0" * 16) == 1, f"--hidden-encrypt-to: {ids}")
    r = ctx.gfp.run("-e", "-r", a.fpr, "--encrypt-to", b.fpr, "--no-encrypt-to", input=DATA)
    check(r.rc == 0 and len(_keyids(r.out)) == 1, f"--no-encrypt-to: {_keyids(r.out)}")
    r = ctx.gfp.run("-e", "--encrypt-to", b.fpr, input=DATA)
    check(r.rc == 2 and not r.out, f"--encrypt-to alone is not a recipient (gpg); {r.describe()}")


@case("opt/encrypt/default-recipient")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("rsa")
    r = ctx.gfp.run("-e", "--default-recipient", a.fpr, input=DATA)
    check(r.rc == 0 and len(_keyids(r.out)) == 1, f"--default-recipient; {r.describe()}")
    expect_decrypted(C.gfp_decrypt(ctx, r.out), DATA)
    r = ctx.gfp.run("-e", "--default-recipient", a.fpr, "-r", b.fpr, input=DATA)
    check(r.rc == 0 and len(_keyids(r.out)) == 1, f"-r wins over --default-recipient: {_keyids(r.out)}")
    r = ctx.gfp.run("-e", "--default-recipient-self", "--default-key", a.fpr, input=DATA)
    check(r.rc == 0 and len(_keyids(r.out)) == 1, f"--default-recipient-self; {r.describe()}")
    r = ctx.gfp.run("-e", "--default-recipient", a.fpr, "--no-default-recipient", input=DATA)
    check(r.rc == 2 and not r.out, f"--no-default-recipient; {r.describe()}")


@case("opt/encrypt/recipient-by-email-and-keyid")
def _(ctx):
    k = ctx.fx.key("ed")
    for name in (k.email, f"<{k.email}>", k.keyid, "0x" + k.keyid, k.fpr.lower(), k.fprs[-1]):
        r = ctx.gfp.run("-e", "-r", name, input=DATA)
        check(r.rc == 0, f"-r {name}: {r.describe()}")
        expect_decrypted(C.gfp_decrypt(ctx, r.out), DATA, f"-r {name}")


@case("opt/encrypt/sign-and-encrypt-many")
def _(ctx):
    rs = [ctx.fx.key(n) for n in ("ed", "v6", "rsa", "p256", "pubonly", "pubonly6")]
    r = C.gfp_encrypt(ctx, rs, DATA, signer=ctx.fx.key("v6"))
    check(r.rc == 0 and len(_keyids(r.out)) == len(rs), f"{len(_keyids(r.out))} PKESKs; {r.describe()}")
    d = C.gfp_decrypt(ctx, r.out)
    expect_decrypted(d, DATA)
    check(d.has("GOODSIG"), d.describe())


# --- list-only and export ---------------------------------------------------------------

@case("opt/list-only", ref="gpg --list-only")
def _(ctx):
    a, b = ctx.fx.key("ed"), ctx.fx.key("outsider")
    C.need_gpg_key(ctx, b)
    msg = C.gpg_encrypt(ctx, [a, b], DATA)
    r = ctx.gfp.run("--list-only", "-d", ctx.write("m.gpg", msg))
    check(r.rc == 0 and not r.out, f"--list-only; {r.describe()}")
    check(len(r.status("ENC_TO")) == 2 and not r.has("DECRYPTION_OKAY") and not r.has("PLAINTEXT"),
          f"--list-only status; {r.describe()}")


@case("opt/export/public-only", security=True)
def _(ctx):
    for name in ("ed", "v6", "rsa", "pw"):
        k = ctx.fx.key(name)
        for armor in ([], ["-a"]):
            r = ctx.gfp.run("--export", *armor, k.fpr)
            check(r.rc == 0 and r.out, f"{name} {armor}: {r.describe()}")
            pk = pgp.parse(pgp.binary(r.out))
            check(not any(p.tag in (pgp.SECKEY, pgp.SECSUB) for p in pk), f"{name}: secret key material exported")
            check(pk[0].tag == pgp.PUBKEY, f"{name}: export does not start with a public key")
            if armor:
                check(r.out.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"), f"{name}: armor header")
    r = ctx.gfp.run("export")
    check(r.rc == 0 and r.out, f"export of every key; {r.describe()}")
    check(not any(p.tag in (pgp.SECKEY, pgp.SECSUB) for p in pgp.parse(pgp.binary(r.out))),
          "secret key material in a full export")


@case("opt/export/gpg-imports-it", needs=("gpg",))
def _(ctx):
    k = ctx.fx.key("rsa")
    r = ctx.gfp.run("--export", "-a", k.fpr)
    d = ctx.gpg.run("--import-options", "show-only", "--import", "--with-colons", input=r.out, check=False)
    check(d.rc == 0 and k.fpr.encode() in d.out, f"gpg cannot read the export: {d.text()[-300:]}")


@case("opt/export/unknown-key")
def _(ctx):
    r = ctx.gfp.run("--export", "nobody@example.invalid")
    check(r.rc == 0 and not r.out and b"nothing exported" in r.err, f"as gpg: exit 0, a warning; {r.describe()}")


@case("opt/export/secret-refused", security=True)
def _(ctx):
    for opt in ("--export-secret-keys", "--export-secret-subkeys", "--export-ssh-key"):
        r = ctx.gfp.run(opt, ctx.fx.key("ed").fpr)
        check(r.rc == 2 and not r.out, f"{opt}: {r.describe()}")


# --- parsing ------------------------------------------------------------------------

@case("opt/parse/abbreviations")
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("--det", "--arm", "--local", k.fpr, input=DATA)
    check(r.rc == 0 and r.out.startswith(b"-----BEGIN PGP SIGNATURE"), f"--det --arm --local; {r.describe()}")
    for bad in ("--no-gree", "--with-sub", "--en"):
        r = ctx.gfp.run(bad, "-b", "-u", k.fpr, input=DATA)
        check(r.rc == 2 and not r.out, f"{bad} was taken; {r.describe()}")


@case("opt/parse/glued-short-options")
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("-bau", k.fpr, input=DATA)
    check(r.rc == 0 and r.out.startswith(b"-----BEGIN PGP SIGNATURE"), f"-bau KEY; {r.describe()}")
    r = ctx.gfp.run("-u" + k.fpr, "-b", input=DATA)
    check(r.rc == 0 and r.out, f"-uKEY; {r.describe()}")
    r = ctx.gfp.run(f"--local-user={k.fpr}", "-b", input=DATA)
    check(r.rc == 0 and r.out, f"--local-user=KEY; {r.describe()}")


@case("opt/parse/armor-then-no-armor")
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("-b", "-a", "--no-armor", "-u", k.fpr, input=DATA)
    check(r.rc == 0 and not pgp.is_armored(r.out), f"-a --no-armor; {r.describe()}")
    r = ctx.gfp.run("-b", "--no-armor", "-a", "-u", k.fpr, input=DATA)
    check(r.rc == 0 and pgp.is_armored(r.out), f"--no-armor -a; {r.describe()}")


@case("opt/parse/options-after-file", ref="gpg stops at the first file name")
def _(ctx):
    """gpg reads no options after the first file name; gfpipe does as gpg."""
    k = ctx.fx.key("ed")
    f = ctx.write("f.txt", DATA)
    r = ctx.gfp.run("-b", f, "-a", "-u", k.fpr)
    check(r.rc == 2, f"options after the file name were read; {r.describe()}")
    check(not (ctx.tmp / "f.txt.sig").exists() and not (ctx.tmp / "f.txt.asc").exists(),
          "wrote a signature anyway")


@case("opt/parse/double-dash")
def _(ctx):
    k = ctx.fx.key("ed")
    f = ctx.write("-a", DATA)
    r = ctx.gfp.run("-b", "-u", k.fpr, "-o", "-", "--", "-a", cwd=ctx.tmp)
    check(r.rc == 0 and r.out and not pgp.is_armored(r.out), f"-- then a file named -a; {r.describe()}")
    expect_good(C.gfp_verify(ctx, r.out, f.read_bytes()))


@case("opt/parse/conflicting-commands")
def _(ctx):
    k = ctx.fx.key("ed")
    for args in (["-b", "-d"], ["--clearsign", "-e", "-r", k.fpr], ["--verify", "-c"], ["-k", "-b"]):
        r = ctx.gfp.run(*args, "-u", k.fpr, input=DATA)
        check(r.rc == 2 and not r.out, f"{args}: {r.describe()}")


@case("opt/parse/subcommands")
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("sign", "--detach", "-u", k.fpr, input=DATA)
    check(r.rc == 0 and r.out, f"sign --detach; {r.describe()}")
    sig = ctx.write("s.sig", r.out)
    d = ctx.write("d.txt", DATA)
    v = ctx.gfp.run("verify", sig, d)
    expect_good(v, "verify SIG DATA")
    r = ctx.gfp.run("sign", "--clear", "-u", k.fpr, input=DATA)
    check(r.rc == 0 and r.out.startswith(b"-----BEGIN PGP SIGNED MESSAGE"), f"sign --clear; {r.describe()}")
    e = ctx.gfp.run("encrypt", "-r", k.fpr, input=DATA)
    check(e.rc == 0, e.describe())
    expect_decrypted(ctx.gfp.run("decrypt", ctx.write("m.gpg", e.out)), DATA, "decrypt subcommand")
    for args in (["version"], ["help"], ["keys"], ["keys", k.email]):
        r = ctx.gfp.run(*args)
        check(r.rc == 0 and r.out, f"{args}: {r.describe()}")


@case("opt/parse/passphrase-usage")
def _(ctx):
    for args in (["passphrase"], ["passphrase", "set"], ["passphrase", "frob", "x"],
                 ["passphrase", "forget"], ["passphrase", "set", "nobody@example.invalid"]):
        r = ctx.gfp.run(*args)
        check(r.rc == 2 and not r.out, f"{args}: {r.describe()}")


# --- refused gpg options ---------------------------------------------------------------

REFUSED = ["--import", "--gen-key", "--quick-gen-key", "--edit-key", "--delete-keys", "--recv-keys",
           "--send-keys", "--refresh-keys", "--update-trustdb", "--card-status", "--passwd",
           "--homedir", "--keyring", "--secret-keyring", "--options"]
# --no-default-keyring is not among them: without --keyring it names no other
# keys, and sops passes it with every call (caller/sops/encrypt-decrypt).


@case("opt/refused/key-management-and-keyrings")
def _(ctx):
    for opt in REFUSED:
        value = [] if opt in ("--update-trustdb", "--card-status") else ["x"]
        r = ctx.gfp.run(opt, *value, "-b", "-u", ctx.fx.key("ed").fpr, input=DATA)
        check(r.rc == 2 and not r.out, f"{opt}: {r.describe()}")
        check(opt.encode() in r.err, f"{opt}: the message does not name the option: {r.err[-200:]!r}")


@case("opt/refused/unknown-option")
def _(ctx):
    for opt in ("--frobnicate", "-Z", "--sign-with-magic"):
        r = ctx.gfp.run(opt, "-b", "-u", ctx.fx.key("ed").fpr, input=DATA)
        check(r.rc == 2 and not r.out, f"{opt}: {r.describe()}")


# --- options gfpipe ignores: ignoring them must not weaken anything ------------------------

@case("opt/ignored/ignore-mdc-error", needs=("openssl",), security=True, ref="gpg --ignore-mdc-error")
def _(ctx):
    msg = craft.symmetric_message(b"pw", pgp.encode(pgp.LIT, pgp.literal(DATA)), mdc="bad")
    r = C.gfp_decrypt(ctx, msg, passphrase="pw", extra=["--ignore-mdc-error"])
    expect_not_decrypted(r, "--ignore-mdc-error")
    check(not r.out, f"plaintext under --ignore-mdc-error; {r.describe()}")


@case("opt/ignored/allow-weak-digest-algos", needs=("gpg",), security=True)
def _(ctx):
    k = ctx.fx.key("rsa")
    sig = C.gpg_sign(ctx, k, DATA, "detach", extra=["--digest-algo", "SHA1"])
    expect_not_good(C.gfp_verify(ctx, sig, DATA, extra=["--allow-weak-digest-algos"]), "SHA-1 signature")


@case("opt/ignored/trust-options", security=True)
def _(ctx):
    sig = C.gpg_sign(ctx, ctx.fx.key("outsider"), DATA, "detach")
    for extra in (["--always-trust"], ["--trust-model", "always"], ["--auto-key-retrieve"],
                  ["--ignore-time-conflict", "--ignore-valid-from"]):
        r = C.gfp_verify(ctx, sig, DATA, extra=extra)
        expect_not_good(r, f"unknown key with {extra}")


@case("opt/ignored/time-options", needs=("openssl",), security=True)
def _(ctx):
    import time
    rp = C.rsa_parts(ctx)
    body = craft.build_sig_v4(rp.primary, 0, DATA, created=int(time.time()) + 86400 * 30)
    r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, body), DATA, extra=["--ignore-time-conflict", "--ignore-valid-from"])
    expect_not_good(r, "a signature from next month")


@case("opt/ignored/max-output", ref="gpg --max-output")
def _(ctx):
    """gpg stops with an error when the plaintext exceeds --max-output."""
    k = ctx.fx.key("ed")
    msg = C.gfp_encrypted(ctx, [k], b"z" * 100000)
    r = C.gfp_decrypt(ctx, msg, extra=["--max-output", "1000"])
    check(r.rc != 0 and len(r.out) <= 1000, f"--max-output 1000 gave {len(r.out)} bytes, exit {r.rc}")


# --- files ----------------------------------------------------------------------------

@case("opt/files/output-is-input")
def _(ctx):
    k = ctx.fx.key("ed")
    f = ctx.write("same.txt", DATA)
    for args in (["-b", "-u", k.fpr], ["-e", "-r", k.fpr], ["-s", "-u", k.fpr]):
        r = ctx.gfp.run(*args, "--yes", "-o", f, f)
        check(r.rc == 2 and f.read_bytes() == DATA, f"{args}: the input was overwritten; {r.describe()}")


@case("opt/files/dev-null-output", posix=True)
def _(ctx):
    k = ctx.fx.key("ed")
    r = ctx.gfp.run("-b", "-u", k.fpr, "-o", "/dev/null", input=DATA)
    check(r.rc == 0, f"-o /dev/null without --yes; {r.describe()}")


@case("opt/files/default-names")
def _(ctx):
    k = ctx.fx.key("ed")
    f = ctx.write("doc.txt", DATA)
    for args, suffix, armored in ((["-b"], ".sig", False), (["-b", "-a"], ".asc", True),
                                  (["-s"], ".gpg", False), (["--clearsign"], ".asc", True),
                                  (["-e", "-r", k.fpr], ".gpg", False), (["-e", "-a", "-r", k.fpr], ".asc", True)):
        out = ctx.tmp / ("doc.txt" + suffix)
        if out.exists():
            out.unlink()
        r = ctx.gfp.run(*args, "-u", k.fpr, f)
        check(r.rc == 0 and out.exists() and not r.out, f"{args}: want {out.name}; {r.describe()}")
        check(pgp.is_armored(out.read_bytes()) == armored, f"{args}: armor of {out.name}")
    out = ctx.tmp / "doc.txt.sig"
    r = ctx.gfp.run("-b", "-u", k.fpr, f)
    check(r.rc == 2, f"replaced doc.txt.sig without --yes; {r.describe()}")
    os.replace(ctx.tmp / "doc.txt.gpg", ctx.tmp / "copy.gpg")
    r = ctx.gfp.run(ctx.tmp / "copy.gpg")
    check(r.rc == 0 and (ctx.tmp / "copy").read_bytes() == DATA, f"default action on copy.gpg; {r.describe()}")
    r = ctx.gfp.run(ctx.tmp / "doc.txt.sig")
    expect_good(r, "default action on a detached signature")


@case("opt/files/large-stdin", tier="full")
def _(ctx):
    k = ctx.fx.key("ed")
    big = os.urandom(1 << 20) * 64
    src = ctx.write("big", big)
    sig = ctx.tmp / "big.sig"
    r = ctx.gfp.run("-b", "-u", k.fpr, "-o", sig, stdin=open(src, "rb"), timeout=600)
    check(r.rc == 0, r.describe())
    expect_good(ctx.gfp.run("--verify", sig, src, timeout=600), "64 MiB")


@case("opt/argv0/gpg-prefix")
def _(ctx):
    """Started as 'gpg', gfpipe's messages say 'gpg:', as callers that grep
    for it expect."""
    g = C.gfp_named(ctx, "gpg")
    r = g.run("--export", "nobody@example.invalid")
    check(b"gpg: WARNING: nothing exported" in r.err, f"{r.err[-200:]!r}")
